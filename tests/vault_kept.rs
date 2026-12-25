//! Vault entries that are kept sealed or encrypted: every way in and
//! every way out, next to a plain entry that must behave the same.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::thread;
use std::time::Duration;

use vault_lib::{
    Cipher, CipherError, Clock, EntryBuilder, Error, Event, EventKind, ExposeSecret, Kdf, KdfError,
    Protection, Sealed, Secret, SecretBytes, SecretString, Store, StoreError, Vault, Wipe,
};

/// How an entry is kept.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Form {
    Plain,
    Sealed,
    Encrypted,
}

/// Whether this platform can seal at all.
fn sealing() -> bool {
    Sealed::new([0u8; 4]).is_ok()
}

/// The forms this platform can keep an entry in.
fn forms() -> Vec<Form> {
    let mut forms = vec![Form::Plain, Form::Encrypted];
    if sealing() {
        forms.push(Form::Sealed);
    }
    forms
}

fn kept<'a>(vault: &'a Vault, name: &'a str, form: Form) -> EntryBuilder<'a> {
    let entry = vault.entry(name);
    match form {
        Form::Plain => entry,
        Form::Sealed => entry.sealed(),
        Form::Encrypted => entry.encrypted(),
    }
}

/// What the test can see and steer of a cipher it has given away.
#[derive(Default)]
struct Dials {
    seals: AtomicUsize,
    opens: AtomicUsize,
    refuse_seal: AtomicBool,
    refuse_open: AtomicBool,
}

/// A stand-in with the shape of a real cipher: a keyed stream, a nonce
/// that changes with every seal, and a check value. It protects
/// nothing; the tests are about what the vault does around it.
#[derive(Default, Clone)]
struct Toy(Arc<Dials>);

impl Toy {
    fn stream(nonce: u8, at: usize) -> u8 {
        (at as u8).wrapping_mul(31).wrapping_add(nonce) ^ 0xC3
    }

    fn check(nonce: u8, body: &[u8]) -> u8 {
        body.iter()
            .fold(nonce, |sum, byte| sum.rotate_left(1) ^ byte)
    }
}

impl Cipher for Toy {
    fn overhead(&self) -> usize {
        2
    }

    fn seal(&self, plain: &[u8], sealed: &mut [u8]) -> Result<(), CipherError> {
        if self.0.refuse_seal.load(Ordering::SeqCst) {
            return Err(CipherError);
        }
        let nonce = (self.0.seals.fetch_add(1, Ordering::SeqCst) as u8).wrapping_add(1);
        let (body, extra) = sealed.split_at_mut(plain.len());
        for (at, (to, from)) in body.iter_mut().zip(plain).enumerate() {
            *to = from ^ Self::stream(nonce, at);
        }
        extra[0] = nonce;
        extra[1] = Self::check(nonce, body);
        Ok(())
    }

    fn open(&self, sealed: &[u8], plain: &mut [u8]) -> Result<(), CipherError> {
        let _ = self.0.opens.fetch_add(1, Ordering::SeqCst);
        let (body, extra) = sealed.split_at(plain.len());
        if self.0.refuse_open.load(Ordering::SeqCst) || extra[1] != Self::check(extra[0], body) {
            return Err(CipherError);
        }
        for (at, (to, from)) in plain.iter_mut().zip(body).enumerate() {
            *to = from ^ Self::stream(extra[0], at);
        }
        Ok(())
    }
}

/// Not a key derivation function: it only makes the output depend on
/// every input byte, so the tests can tell inputs apart.
struct Mix;

impl Kdf for Mix {
    fn derive(&self, secret: &[u8], label: &[u8], out: &mut [u8]) -> Result<(), KdfError> {
        let mut state = 0xcbf2_9ce4_8422_2325u64;
        for &byte in secret.iter().chain([0xffu8].iter()).chain(label) {
            state = (state ^ u64::from(byte)).wrapping_mul(0x0000_0100_0000_01b3);
        }
        for byte in out.iter_mut() {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1);
            *byte = (state >> 56) as u8;
        }
        Ok(())
    }
}

/// A clock the test moves by hand.
#[derive(Clone, Default)]
struct TestClock(Arc<AtomicU64>);

impl Clock for TestClock {
    fn now(&self) -> Duration {
        Duration::from_secs(self.0.load(Ordering::SeqCst))
    }
}

#[derive(Clone, Default)]
struct MemoryStore {
    kept: Arc<Mutex<HashMap<String, Vec<u8>>>>,
    broken: Arc<AtomicBool>,
}

impl Store for MemoryStore {
    fn save(&self, name: &str, secret: &[u8]) -> Result<(), StoreError> {
        if self.broken.load(Ordering::SeqCst) {
            return Err(StoreError);
        }
        let _ = self
            .kept
            .lock()
            .unwrap()
            .insert(name.to_owned(), secret.to_vec());
        Ok(())
    }

    fn load(&self, name: &str) -> Result<Option<SecretBytes>, StoreError> {
        if self.broken.load(Ordering::SeqCst) {
            return Err(StoreError);
        }
        Ok(self
            .kept
            .lock()
            .unwrap()
            .get(name)
            .map(|bytes| SecretBytes::from(bytes.as_slice())))
    }

    fn delete(&self, name: &str) -> Result<(), StoreError> {
        let _ = self.kept.lock().unwrap().remove(name);
        Ok(())
    }
}

/// Counts how many times it has been wiped.
struct Probe(Arc<AtomicUsize>);

impl Wipe for Probe {
    fn wipe(&mut self) {
        let _ = self.0.fetch_add(1, Ordering::SeqCst);
    }
}

fn probe() -> (Secret<Probe>, Arc<AtomicUsize>) {
    let wipes = Arc::new(AtomicUsize::new(0));
    (Secret::from(Probe(Arc::clone(&wipes))), wipes)
}

type Seen = Arc<Mutex<Vec<(EventKind, String)>>>;

struct Kit {
    vault: Vault,
    dials: Arc<Dials>,
    clock: TestClock,
    store: MemoryStore,
    seen: Seen,
}

fn kit() -> Kit {
    let toy = Toy::default();
    let dials = Arc::clone(&toy.0);
    let clock = TestClock::default();
    let store = MemoryStore::default();
    let seen: Seen = Arc::default();
    let sink = Arc::clone(&seen);
    let vault = Vault::builder()
        .cipher(toy)
        .kdf(Mix)
        .clock(clock.clone())
        .store(store.clone())
        .observer(move |event: &Event<'_>| {
            sink.lock()
                .unwrap()
                .push((event.kind, event.name.to_owned()));
        })
        .build();
    Kit {
        vault,
        dials,
        clock,
        store,
        seen,
    }
}

#[test]
fn test_every_form_reads_text_by_every_route() {
    for form in forms() {
        let Kit { vault, .. } = kit();
        kept(&vault, "db.password", form).insert("hunter2").unwrap();
        assert_eq!(vault.len(), 1, "{form:?}");
        assert!(vault.contains("db.password"));
        assert_eq!(
            vault.with("db.password", |text: &str| text.to_owned()),
            Ok("hunter2".to_owned()),
            "{form:?}"
        );
        {
            let guard = vault.get::<str>("db.password").unwrap();
            assert_eq!(guard.expose_secret(), "hunter2", "{form:?}");
            // A read while a guard is out, and a second guard.
            assert_eq!(vault.with("db.password", str::len), Ok(7));
            let second = vault.get::<str>("db.password").unwrap();
            assert_eq!(second.expose_secret(), "hunter2");
            drop(guard);
            assert_eq!(second.expose_secret(), "hunter2");
        }
        let handle = vault.handle::<str>("db.password").unwrap();
        assert_eq!(handle.with(str::len), Ok(7), "{form:?}");
        assert_eq!(handle.get().unwrap().expose_secret(), "hunter2");
        assert_eq!(vault.matches("db.password", "hunter2"), Ok(true));
        assert_eq!(vault.matches("db.password", "hunter3"), Ok(false));
        assert_eq!(vault.matches("db.password", "hunter"), Ok(false));
        let taken = vault.take::<str>("db.password").unwrap();
        assert_eq!(taken.expose_secret(), "hunter2", "{form:?}");
        assert!(vault.is_empty());
        assert_eq!(handle.with(str::len), Err(Error::NotFound));
    }
}

#[test]
fn test_every_form_reads_bytes_by_every_route() {
    let key: Vec<u8> = (0..=255u8).collect();
    for form in forms() {
        let Kit { vault, .. } = kit();
        kept(&vault, "key", form).insert(key.clone()).unwrap();
        assert_eq!(
            vault.with("key", |bytes: &[u8]| bytes.to_vec()),
            Ok(key.clone()),
            "{form:?}"
        );
        assert_eq!(vault.get::<[u8]>("key").unwrap().expose_secret(), &key[..]);
        let handle = vault.handle::<[u8]>("key").unwrap();
        assert_eq!(handle.with(<[u8]>::len), Ok(256));
        assert_eq!(handle.get().unwrap().expose_secret(), &key[..]);
        assert_eq!(vault.matches("key", &key), Ok(true));
        assert_eq!(vault.matches("key", &key[..255]), Ok(false));
        // Asked for as the wrong type, it is refused and left alone.
        assert_eq!(vault.with("key", str::len), Err(Error::WrongType));
        assert_eq!(vault.get::<str>("key").err(), Some(Error::WrongType));
        assert_eq!(vault.take::<str>("key").err(), Some(Error::WrongType));
        assert_eq!(
            vault.take::<[u8]>("key").unwrap().expose_secret(),
            &key[..],
            "{form:?}"
        );
    }
}

#[test]
fn test_every_way_in_can_be_kept_in_every_form() {
    for form in forms() {
        let Kit { vault, .. } = kit();
        kept(&vault, "a", form).insert("text").unwrap();
        kept(&vault, "b", form)
            .insert(String::from("text"))
            .unwrap();
        kept(&vault, "c", form)
            .insert(String::from("text").into_boxed_str())
            .unwrap();
        kept(&vault, "d", form)
            .insert(SecretString::from("text"))
            .unwrap();
        for name in ["a", "b", "c", "d"] {
            assert_eq!(
                vault.with(name, |text: &str| text.to_owned()),
                Ok("text".to_owned()),
                "{form:?} {name}"
            );
        }
        kept(&vault, "e", form).insert(vec![1u8, 2, 3]).unwrap();
        kept(&vault, "f", form).insert(&[1u8, 2, 3][..]).unwrap();
        kept(&vault, "g", form).insert([1u8, 2, 3]).unwrap();
        let borrowed: &[u8; 3] = &[1, 2, 3];
        kept(&vault, "h", form).insert(borrowed).unwrap();
        kept(&vault, "i", form)
            .insert(vec![1u8, 2, 3].into_boxed_slice())
            .unwrap();
        kept(&vault, "j", form)
            .insert(SecretBytes::from(vec![1u8, 2, 3]))
            .unwrap();
        for name in ["e", "f", "g", "h", "i", "j"] {
            assert_eq!(
                vault.with(name, |bytes: &[u8]| bytes.to_vec()),
                Ok(vec![1, 2, 3]),
                "{form:?} {name}"
            );
        }
        // Nothing at all is a value too.
        kept(&vault, "k", form).insert("").unwrap();
        kept(&vault, "l", form).insert(Vec::<u8>::new()).unwrap();
        assert_eq!(vault.with("k", str::len), Ok(0), "{form:?}");
        assert_eq!(vault.with("l", <[u8]>::len), Ok(0), "{form:?}");
        assert_eq!(vault.matches("k", ""), Ok(true));
        assert_eq!(vault.get::<str>("k").unwrap().expose_secret(), "");
        assert_eq!(vault.take::<[u8]>("l").unwrap().expose_secret(), &[0u8; 0]);
    }
}

#[test]
fn test_a_sealed_entry_can_be_any_type() {
    if !sealing() {
        return;
    }
    let vault = Vault::new();
    vault
        .entry("count")
        .sealed()
        .insert(Secret::<u64>::from(41))
        .unwrap();
    assert_eq!(vault.with("count", |count: &u64| *count + 1), Ok(42));
    assert_eq!(*vault.get::<u64>("count").unwrap().expose_secret(), 41);
    assert_eq!(vault.matches("count", "41"), Err(Error::NotBytes));
    assert_eq!(*vault.take::<u64>("count").unwrap().expose_secret(), 41);

    vault
        .entry("words")
        .sealed()
        .insert(Secret::<[u32]>::from(vec![1u32, 2, 3]))
        .unwrap();
    assert_eq!(
        vault.with("words", |words: &[u32]| words.iter().sum::<u32>()),
        Ok(6)
    );

    let (secret, wipes) = probe();
    vault.entry("probe").sealed().insert(secret).unwrap();
    assert_eq!(vault.with("probe", |_: &Probe| ()), Ok(()));
    assert_eq!(wipes.load(Ordering::SeqCst), 0);
    assert!(vault.remove("probe"));
    assert_eq!(wipes.load(Ordering::SeqCst), 1);

    // Taken out, it is the caller's to wipe.
    let (secret, wipes) = probe();
    vault.entry("probe").sealed().insert(secret).unwrap();
    let taken = vault.take::<Probe>("probe").unwrap();
    assert_eq!(wipes.load(Ordering::SeqCst), 0);
    drop(taken);
    assert_eq!(wipes.load(Ordering::SeqCst), 1);

    // Dropped with the vault, it is wiped once.
    let (secret, wipes) = probe();
    vault.entry("probe").sealed().insert(secret).unwrap();
    drop(vault);
    assert_eq!(wipes.load(Ordering::SeqCst), 1);
}

#[test]
fn test_an_encrypted_entry_is_text_or_bytes_only() {
    let Kit { vault, dials, .. } = kit();
    let (secret, wipes) = probe();
    assert_eq!(
        vault.entry("probe").encrypted().insert(secret),
        Err(Error::NotBytes)
    );
    // Refused, wiped, and nothing kept.
    assert_eq!(wipes.load(Ordering::SeqCst), 1);
    assert!(vault.is_empty());
    assert_eq!(
        vault
            .entry("count")
            .encrypted()
            .insert(Secret::<u64>::from(1)),
        Err(Error::NotBytes)
    );
    assert_eq!(dials.seals.load(Ordering::SeqCst), 0);
}

#[test]
fn test_an_encrypted_entry_needs_a_cipher() {
    let vault = Vault::new();
    assert_eq!(
        vault.entry("a").encrypted().insert("hunter2"),
        Err(Error::NoCipher)
    );
    assert_eq!(
        vault.entry("a").encrypted().scoped("hunter2").err(),
        Some(Error::NoCipher)
    );
    assert!(vault.is_empty());
    // The same vault still keeps a plain entry of that name.
    assert_eq!(vault.insert("a", "hunter2"), Ok(()));
}

#[test]
fn test_an_encrypted_entry_is_sealed_once_and_opened_once_per_read() {
    let Kit { vault, dials, .. } = kit();
    vault.entry("a").encrypted().insert("hunter2").unwrap();
    assert_eq!(dials.seals.load(Ordering::SeqCst), 1);
    assert_eq!(dials.opens.load(Ordering::SeqCst), 0);
    assert_eq!(vault.with("a", str::len), Ok(7));
    assert_eq!(dials.opens.load(Ordering::SeqCst), 1);
    assert_eq!(vault.matches("a", "hunter2"), Ok(true));
    assert_eq!(dials.opens.load(Ordering::SeqCst), 2);
    let guard = vault.get::<str>("a").unwrap();
    assert_eq!(dials.opens.load(Ordering::SeqCst), 3);
    // A guard reads its own copy as often as it likes.
    assert_eq!(guard.expose_secret(), "hunter2");
    assert_eq!(guard.expose_secret(), "hunter2");
    assert_eq!(dials.opens.load(Ordering::SeqCst), 3);
    // And keeps it when the entry goes.
    assert!(vault.remove("a"));
    assert_eq!(guard.expose_secret(), "hunter2");
}

#[test]
fn test_a_cipher_that_fails_is_reported() {
    let Kit { vault, dials, .. } = kit();
    dials.refuse_seal.store(true, Ordering::SeqCst);
    assert_eq!(
        vault.entry("a").encrypted().insert("hunter2"),
        Err(Error::Cipher)
    );
    assert!(vault.is_empty());
    dials.refuse_seal.store(false, Ordering::SeqCst);
    vault.entry("a").encrypted().insert("hunter2").unwrap();
    dials.refuse_open.store(true, Ordering::SeqCst);
    assert_eq!(vault.with("a", str::len), Err(Error::Cipher));
    assert_eq!(vault.get::<str>("a").err(), Some(Error::Cipher));
    assert_eq!(vault.matches("a", "hunter2"), Err(Error::Cipher));
    assert_eq!(
        vault.derive("b", "a", "label", 16),
        Err(Error::Cipher),
        "a source that cannot be read"
    );
    assert!(!vault.contains("b"));
    // The entry is still there for when the cipher works again.
    dials.refuse_open.store(false, Ordering::SeqCst);
    assert_eq!(vault.with("a", str::len), Ok(7));
    dials.refuse_open.store(true, Ordering::SeqCst);
    assert_eq!(vault.take::<str>("a").err(), Some(Error::Cipher));
    assert!(vault.is_empty());
}

#[test]
fn test_the_option_asked_for_last_is_the_one_used() {
    if !sealing() {
        return;
    }
    let Kit { vault, dials, .. } = kit();
    vault
        .entry("a")
        .encrypted()
        .sealed()
        .insert("hunter2")
        .unwrap();
    assert_eq!(dials.seals.load(Ordering::SeqCst), 0);
    vault
        .entry("b")
        .sealed()
        .encrypted()
        .insert("hunter2")
        .unwrap();
    assert_eq!(dials.seals.load(Ordering::SeqCst), 1);
    assert_eq!(vault.with("a", str::len), Ok(7));
    assert_eq!(vault.with("b", str::len), Ok(7));
}

#[test]
fn test_one_time_entries_in_every_form() {
    for form in forms() {
        let Kit { vault, .. } = kit();
        // Used up by a read.
        kept(&vault, "a", form).once().insert("hunter2").unwrap();
        assert_eq!(vault.with("a", str::len), Ok(7), "{form:?}");
        assert_eq!(vault.with("a", str::len), Err(Error::NotFound));
        assert!(vault.is_empty());
        // Owned by the guard that fetched it.
        kept(&vault, "a", form).once().insert("hunter2").unwrap();
        let guard = vault.get::<str>("a").unwrap();
        assert!(!vault.contains("a"), "{form:?}");
        assert_eq!(guard.expose_secret(), "hunter2");
        assert_eq!(vault.get::<str>("a").err(), Some(Error::NotFound));
        drop(guard);
        // Through a handle.
        kept(&vault, "a", form).once().insert("hunter2").unwrap();
        let handle = vault.handle::<str>("a").unwrap();
        assert_eq!(handle.get().unwrap().expose_secret(), "hunter2");
        assert_eq!(handle.with(str::len), Err(Error::NotFound));
        // Taken.
        kept(&vault, "a", form).once().insert("hunter2").unwrap();
        assert_eq!(vault.take::<str>("a").unwrap().expose_secret(), "hunter2");
        assert!(vault.is_empty());
        // A wrong guess leaves it, the right one uses it up.
        kept(&vault, "a", form).once().insert("hunter2").unwrap();
        assert_eq!(vault.matches("a", "nope"), Ok(false));
        assert_eq!(vault.with("a", <[u8]>::len), Err(Error::WrongType));
        assert_eq!(vault.matches("a", "hunter2"), Ok(true), "{form:?}");
        assert_eq!(vault.matches("a", "hunter2"), Err(Error::NotFound));
        assert!(vault.is_empty());
    }
}

#[test]
fn test_timed_entries_in_every_form() {
    for form in forms() {
        let Kit { vault, clock, .. } = kit();
        kept(&vault, "a", form)
            .expires_in(Duration::from_secs(10))
            .insert("hunter2")
            .unwrap();
        let handle = vault.handle::<str>("a").unwrap();
        clock.0.store(9, Ordering::SeqCst);
        assert_eq!(vault.with("a", str::len), Ok(7), "{form:?}");
        let guard = vault.get::<str>("a").unwrap();
        clock.0.store(10, Ordering::SeqCst);
        // A guard taken in time keeps what it has.
        assert_eq!(guard.expose_secret(), "hunter2");
        assert_eq!(vault.with("a", str::len), Err(Error::Expired), "{form:?}");
        assert_eq!(handle.with(str::len), Err(Error::Expired));
        assert_eq!(vault.matches("a", "hunter2"), Err(Error::NotFound));
        assert!(vault.is_empty());
        drop(guard);
        kept(&vault, "b", form)
            .expires_in(Duration::from_secs(1))
            .insert("hunter2")
            .unwrap();
        clock.0.store(20, Ordering::SeqCst);
        assert_eq!(vault.purge_expired(), 1, "{form:?}");
    }
}

#[test]
fn test_private_entries_in_every_form() {
    for form in forms() {
        let Kit { vault, .. } = kit();
        kept(&vault, "pepper", form)
            .private()
            .insert("s3cr3t pepper")
            .unwrap();
        assert_eq!(vault.with("pepper", str::len), Err(Error::Private));
        assert_eq!(vault.get::<str>("pepper").err(), Some(Error::Private));
        assert_eq!(vault.take::<str>("pepper").err(), Some(Error::Private));
        assert_eq!(vault.handle::<str>("pepper").err(), Some(Error::Private));
        // Still good for matching and for deriving.
        assert_eq!(vault.matches("pepper", "s3cr3t pepper"), Ok(true));
        assert_eq!(vault.matches("pepper", "pepper"), Ok(false));
        vault.derive("key", "pepper", "label", 32).unwrap();
        assert_eq!(vault.with("key", <[u8]>::len), Ok(32), "{form:?}");
    }
}

#[test]
fn test_derive_gives_the_same_key_whatever_form_the_source_is_in() {
    let mut keys = Vec::new();
    let mut joined = Vec::new();
    for form in forms() {
        let Kit { vault, .. } = kit();
        kept(&vault, "master", form).insert(vec![7u8; 32]).unwrap();
        kept(&vault, "salt", form).insert("pepper").unwrap();
        vault.derive("one", "master", "session", 32).unwrap();
        vault
            .derive("two", ["master", "salt"], "session", 48)
            .unwrap();
        keys.push(vault.with("one", |key: &[u8]| key.to_vec()).unwrap());
        joined.push(vault.with("two", |key: &[u8]| key.to_vec()).unwrap());
    }
    assert!(keys.windows(2).all(|pair| pair[0] == pair[1]));
    assert!(joined.windows(2).all(|pair| pair[0] == pair[1]));
    assert_eq!(keys[0].len(), 32);
    assert_ne!(keys[0][..], joined[0][..32]);
}

#[test]
fn test_a_derived_key_can_be_kept_in_every_form() {
    let mut keys = Vec::new();
    for form in forms() {
        let Kit { vault, .. } = kit();
        vault.insert("master", vec![7u8; 32]).unwrap();
        kept(&vault, "session", form)
            .derive("master", "session", 32)
            .unwrap();
        keys.push(vault.with("session", |key: &[u8]| key.to_vec()).unwrap());
        // One source, used up by the derivation that kept its key.
        kept(&vault, "seed", form).once().insert("seed").unwrap();
        kept(&vault, "child", form)
            .derive("seed", "child", 16)
            .unwrap();
        assert!(!vault.contains("seed"), "{form:?}");
        assert_eq!(
            vault.get::<[u8]>("child").unwrap().expose_secret().len(),
            16
        );
    }
    assert!(keys.windows(2).all(|pair| pair[0] == pair[1]));
}

#[test]
fn test_saved_entries_reach_the_store_as_they_were_given() {
    for form in forms() {
        let Kit { vault, store, .. } = kit();
        kept(&vault, "token", form)
            .saved()
            .insert("abc123")
            .unwrap();
        assert_eq!(
            store.kept.lock().unwrap().get("token").map(Vec::as_slice),
            Some(&b"abc123"[..]),
            "{form:?}"
        );
        // Replacing saves the new value before the old one goes.
        kept(&vault, "token", form)
            .saved()
            .replace()
            .insert("def456")
            .unwrap();
        assert_eq!(
            store.kept.lock().unwrap().get("token").map(Vec::as_slice),
            Some(&b"def456"[..]),
            "{form:?}"
        );
        assert_eq!(vault.matches("token", "def456"), Ok(true));
        // A store that fails keeps nothing new, in either order.
        store.broken.store(true, Ordering::SeqCst);
        assert_eq!(
            kept(&vault, "other", form).saved().insert("x"),
            Err(Error::Store),
            "{form:?}"
        );
        assert!(!vault.contains("other"));
        assert_eq!(
            kept(&vault, "token", form).saved().replace().insert("x"),
            Err(Error::Store)
        );
        assert_eq!(vault.matches("token", "def456"), Ok(true), "{form:?}");
        store.broken.store(false, Ordering::SeqCst);
        // What comes back from the store is the same text.
        assert!(vault.remove("token"));
        vault.load("token").unwrap();
        assert_eq!(vault.matches("token", "def456"), Ok(true));
    }
}

#[test]
fn test_a_saved_secret_comes_back_with_the_options_asked_for() {
    for form in forms() {
        let Kit {
            vault,
            store,
            clock,
            ..
        } = kit();
        vault.entry("token").saved().insert("abc123").unwrap();
        // The name is taken, and loading does not push past that.
        assert_eq!(
            kept(&vault, "token", form).load(),
            Err(Error::AlreadyExists)
        );
        assert!(vault.remove("token"));
        kept(&vault, "token", form)
            .private()
            .expires_in(Duration::from_secs(5))
            .saved()
            .load()
            .unwrap();
        assert_eq!(vault.with("token", <[u8]>::len), Err(Error::Private));
        assert_eq!(vault.matches("token", "abc123"), Ok(true), "{form:?}");
        clock.0.store(5, Ordering::SeqCst);
        assert_eq!(vault.matches("token", "abc123"), Err(Error::Expired));
        // Still in the store, and brought back over an entry on request.
        vault.insert("token", "stale").unwrap();
        kept(&vault, "token", form).replace().load().unwrap();
        assert_eq!(
            vault.with("token", |bytes: &[u8]| bytes.to_vec()),
            Ok(b"abc123".to_vec()),
            "{form:?}"
        );
        assert_eq!(kept(&vault, "nothing", form).load(), Err(Error::NotFound));
        // A store that fails leaves the entry that is there.
        store.broken.store(true, Ordering::SeqCst);
        assert_eq!(
            kept(&vault, "token", form).replace().load(),
            Err(Error::Store)
        );
        assert_eq!(vault.matches("token", "abc123"), Ok(true), "{form:?}");
    }
    let vault = Vault::new();
    assert_eq!(vault.entry("token").load(), Err(Error::NoStore));
}

#[test]
fn test_a_saved_entry_that_is_not_text_or_bytes_is_refused() {
    if !sealing() {
        return;
    }
    let Kit { vault, .. } = kit();
    assert_eq!(
        vault
            .entry("count")
            .sealed()
            .saved()
            .insert(Secret::<u64>::from(1)),
        Err(Error::NotBytes)
    );
    assert!(vault.is_empty());
}

#[test]
fn test_replacing_between_forms() {
    let forms = forms();
    for &from in &forms {
        for &to in &forms {
            let Kit { vault, .. } = kit();
            kept(&vault, "a", from).insert("old value").unwrap();
            assert_eq!(
                kept(&vault, "a", to).insert("new"),
                Err(Error::AlreadyExists),
                "{from:?} to {to:?}"
            );
            let guard = vault.get::<str>("a").unwrap();
            let handle = vault.handle::<str>("a").unwrap();
            kept(&vault, "a", to).replace().insert("new").unwrap();
            // Whoever held the old value finishes with the old value.
            assert_eq!(guard.expose_secret(), "old value", "{from:?} to {to:?}");
            assert_eq!(handle.with(str::len), Err(Error::NotFound));
            assert_eq!(
                vault.with("a", |text: &str| text.to_owned()),
                Ok("new".to_owned()),
                "{from:?} to {to:?}"
            );
            drop(guard);
            assert_eq!(vault.len(), 1);
            // The type can change with the form.
            kept(&vault, "a", to)
                .replace()
                .insert(vec![1u8, 2])
                .unwrap();
            assert_eq!(vault.with("a", <[u8]>::len), Ok(2));
        }
    }
}

#[test]
fn test_scoped_entries_in_every_form() {
    for form in forms() {
        let Kit { vault, .. } = kit();
        {
            let _scope = kept(&vault, "request.token", form)
                .scoped("abc123")
                .unwrap();
            assert_eq!(vault.with("request.token", str::len), Ok(6), "{form:?}");
            assert_eq!(vault.matches("request.token", "abc123"), Ok(true));
        }
        assert!(!vault.contains("request.token"), "{form:?}");
    }
}

#[test]
fn test_a_guard_keeps_a_sealed_entry_open_and_closes_it_after() {
    if !sealing() {
        return;
    }
    let vault = Vault::new();
    vault.entry("key").sealed().insert(vec![9u8; 64]).unwrap();
    let first = vault.get::<[u8]>("key").unwrap();
    let second = vault.get::<[u8]>("key").unwrap();
    assert_eq!(first.expose_secret(), &[9u8; 64]);
    drop(first);
    // Still open for the guard that is left.
    assert_eq!(second.expose_secret()[63], 9);
    // Taking it while a guard is out is refused, and the entry goes.
    assert_eq!(vault.take::<[u8]>("key").err(), Some(Error::InUse));
    assert!(vault.is_empty());
    assert_eq!(second.expose_secret(), &[9u8; 64]);
    drop(second);

    // Removed under a guard, the guard still reads.
    vault.entry("key").sealed().insert(vec![3u8; 16]).unwrap();
    let guard = vault.get::<[u8]>("key").unwrap();
    assert!(vault.remove("key"));
    assert_eq!(guard.expose_secret(), &[3u8; 16]);
    drop(guard);

    // A guard from a handle, with the vault's own handle gone.
    vault.entry("key").sealed().insert(vec![5u8; 16]).unwrap();
    let handle = vault.handle::<[u8]>("key").unwrap();
    drop(vault);
    let guard = handle.get();
    if let Ok(guard) = guard {
        assert_eq!(guard.expose_secret(), &[5u8; 16]);
    }
}

#[test]
fn test_a_read_inside_a_read_of_the_same_entry() {
    for form in forms() {
        let Kit { vault, .. } = kit();
        kept(&vault, "a", form).insert("hunter2").unwrap();
        let both = vault.with("a", |outer: &str| {
            let inner = vault.with("a", |inner: &str| inner.len()).unwrap();
            let guard = vault.get::<str>("a").unwrap();
            outer.len() + inner + guard.expose_secret().len()
        });
        assert_eq!(both, Ok(21), "{form:?}");
        // Removed from inside its own read, it is gone after.
        let seen = vault.with("a", |text: &str| {
            assert!(vault.remove("a"));
            text.len()
        });
        assert_eq!(seen, Ok(7), "{form:?}");
        assert!(vault.is_empty());
    }
}

#[test]
fn test_a_panic_in_a_read_leaves_the_entry_usable() {
    for form in forms() {
        let Kit { vault, .. } = kit();
        kept(&vault, "a", form).insert("hunter2").unwrap();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = vault.with("a", |_: &str| panic!("on purpose"));
        }));
        assert!(result.is_err());
        assert_eq!(vault.with("a", str::len), Ok(7), "{form:?}");
        assert_eq!(vault.take::<str>("a").unwrap().expose_secret(), "hunter2");
    }
}

#[test]
fn test_events_are_the_same_in_every_form() {
    let mut all = Vec::new();
    for form in forms() {
        let Kit { vault, seen, .. } = kit();
        kept(&vault, "a", form).insert("hunter2").unwrap();
        let _ = vault.with("a", str::len);
        let _ = vault
            .get::<str>("a")
            .map(|guard| guard.expose_secret().len());
        let _ = vault.matches("a", "nope");
        let _ = vault.take::<str>("a");
        let events = seen.lock().unwrap().clone();
        // Where memory can be locked at all, keeping an entry sealed or
        // encrypted is not a lock that failed.
        if SecretString::from("x").protection().locked {
            assert!(
                events
                    .iter()
                    .all(|(kind, _)| *kind != EventKind::LockFailed),
                "{form:?}: {events:?}"
            );
        }
        all.push(events);
    }
    assert!(all.windows(2).all(|pair| pair[0] == pair[1]), "{all:?}");
    assert!(!all[0].is_empty());
}

#[test]
fn test_a_strict_vault_and_the_other_forms() {
    let toy = Toy::default();
    let vault = Vault::builder().strict(true).cipher(toy).build();
    let lockable = SecretString::from("x").protection().locked;
    // An encrypted entry is as good as the memory it is read into.
    let stored = vault.entry("a").encrypted().insert("hunter2");
    assert_eq!(stored.is_ok(), lockable, "{stored:?}");
    if !sealing() {
        return;
    }
    // A sealed entry is kept where sealed pages stay locked.
    let sealed_stays_locked = Sealed::new([0u8; 4])
        .map(|sealed| sealed.protection().locked)
        .unwrap_or(false);
    let stored = vault.entry("b").sealed().insert("hunter2");
    assert_eq!(stored.is_ok(), sealed_stays_locked, "{stored:?}");
    if !sealed_stays_locked {
        let expected = if Protection::supported().locked {
            Error::LockRefused
        } else {
            Error::LockUnsupported
        };
        assert_eq!(stored, Err(expected));
        assert!(!vault.contains("b"));
    }
}

#[test]
fn test_debug_output_has_no_secrets_in_any_form() {
    for form in forms() {
        let Kit { vault, .. } = kit();
        kept(&vault, "a", form).insert("hunter2").unwrap();
        let guard = vault.get::<str>("a").unwrap();
        let handle = vault.handle::<str>("a").unwrap();
        let shown = format!("{vault:?} {guard:?} {handle:?}");
        assert!(!shown.contains("hunter2"), "{form:?}: {shown}");
    }
}

#[test]
fn test_many_threads_read_entries_in_every_form() {
    let threads = if cfg!(miri) { 3 } else { 8 };
    let rounds = if cfg!(miri) { 20 } else { 2_000 };
    for form in forms() {
        let Kit { vault, .. } = kit();
        let vault = Arc::new(vault);
        kept(&vault, "key", form).insert(vec![0xA5u8; 48]).unwrap();
        let start = Arc::new(Barrier::new(threads + 1));
        let stop = Arc::new(AtomicBool::new(false));
        let readers: Vec<_> = (0..threads)
            .map(|id| {
                let vault = Arc::clone(&vault);
                let start = Arc::clone(&start);
                thread::spawn(move || {
                    let handle = vault.handle::<[u8]>("key").ok();
                    let _ = start.wait();
                    let mut good = 0usize;
                    for round in 0..rounds {
                        // Every value ever stored is one byte repeated.
                        let whole =
                            |key: &[u8]| key.len() == 48 && key.iter().all(|b| *b == key[0]);
                        let seen = match (id + round) % 4 {
                            0 => vault.with("key", whole).ok(),
                            1 => vault
                                .get::<[u8]>("key")
                                .ok()
                                .map(|guard| whole(guard.expose_secret())),
                            2 => handle.as_ref().and_then(|handle| handle.with(whole).ok()),
                            _ => vault.matches("key", [0xA5u8; 48]).ok().map(|_| true),
                        };
                        if let Some(whole) = seen {
                            assert!(whole, "a torn read");
                            good += 1;
                        }
                    }
                    good
                })
            })
            .collect();
        let writer = {
            let vault = Arc::clone(&vault);
            let start = Arc::clone(&start);
            let stop = Arc::clone(&stop);
            thread::spawn(move || {
                let _ = start.wait();
                let mut byte = 0u8;
                while !stop.load(Ordering::SeqCst) {
                    byte = byte.wrapping_add(1);
                    kept(&vault, "key", form)
                        .replace()
                        .insert(vec![byte; 48])
                        .unwrap();
                    thread::yield_now();
                }
            })
        };
        let good: usize = readers
            .into_iter()
            .map(|reader| reader.join().unwrap())
            .sum();
        stop.store(true, Ordering::SeqCst);
        writer.join().unwrap();
        assert!(good > 0, "{form:?}");
        assert_eq!(vault.len(), 1);
    }
}

#[test]
fn test_a_one_time_entry_goes_to_one_thread_in_every_form() {
    let threads = if cfg!(miri) { 3 } else { 8 };
    let rounds = if cfg!(miri) { 5 } else { 200 };
    for form in forms() {
        let Kit { vault, .. } = kit();
        let vault = Arc::new(vault);
        for _ in 0..rounds {
            kept(&vault, "ticket", form)
                .once()
                .insert("one use")
                .unwrap();
            let start = Arc::new(Barrier::new(threads));
            let winners: usize = (0..threads)
                .map(|id| {
                    let vault = Arc::clone(&vault);
                    let start = Arc::clone(&start);
                    thread::spawn(move || {
                        let _ = start.wait();
                        let got = match id % 3 {
                            0 => vault.with("ticket", |text: &str| text.to_owned()).ok(),
                            1 => vault
                                .get::<str>("ticket")
                                .ok()
                                .map(|guard| guard.expose_secret().to_owned()),
                            _ => vault
                                .take::<str>("ticket")
                                .ok()
                                .map(|secret| secret.expose_secret().to_owned()),
                        };
                        if let Some(text) = &got {
                            assert_eq!(text, "one use");
                        }
                        usize::from(got.is_some())
                    })
                })
                .collect::<Vec<_>>()
                .into_iter()
                .map(|thread| thread.join().unwrap())
                .sum();
            assert!(winners <= 1, "{form:?}: {winners} threads got it");
            assert!(vault.is_empty(), "{form:?}");
        }
    }
}
