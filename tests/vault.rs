//! How the vault behaves: lifetimes, private entries, matching,
//! derivation, the store and the event hook.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use vault_lib::{
    Clock, Error, Event, EventKind, ExposeSecret, Guard, Handle, Kdf, KdfError, Protection, Scope,
    Secret, SecretBytes, SecretString, Store, StoreError, Vault, Wipe,
};

/// A clock the test moves by hand.
#[derive(Clone, Default)]
struct TestClock(Arc<AtomicU64>);

impl TestClock {
    fn advance(&self, seconds: u64) {
        let _ = self.0.fetch_add(seconds, Ordering::SeqCst);
    }
}

impl Clock for TestClock {
    fn now(&self) -> Duration {
        Duration::from_secs(self.0.load(Ordering::SeqCst))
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

struct Refuses;

impl Kdf for Refuses {
    fn derive(&self, _: &[u8], _: &[u8], _: &mut [u8]) -> Result<(), KdfError> {
        Err(KdfError)
    }
}

#[derive(Clone, Default)]
struct MemoryStore {
    kept: Arc<Mutex<HashMap<String, Vec<u8>>>>,
    broken: Arc<AtomicBool>,
}

impl MemoryStore {
    fn check(&self) -> Result<(), StoreError> {
        if self.broken.load(Ordering::SeqCst) {
            Err(StoreError)
        } else {
            Ok(())
        }
    }
}

impl Store for MemoryStore {
    fn save(&self, name: &str, secret: &[u8]) -> Result<(), StoreError> {
        self.check()?;
        let _ = self
            .kept
            .lock()
            .unwrap()
            .insert(name.to_owned(), secret.to_vec());
        Ok(())
    }

    fn load(&self, name: &str) -> Result<Option<SecretBytes>, StoreError> {
        self.check()?;
        Ok(self
            .kept
            .lock()
            .unwrap()
            .get(name)
            .map(|bytes| SecretBytes::from(bytes.as_slice())))
    }

    fn delete(&self, name: &str) -> Result<(), StoreError> {
        self.check()?;
        let _ = self.kept.lock().unwrap().remove(name);
        Ok(())
    }
}

type Seen = Arc<Mutex<Vec<(EventKind, String)>>>;

fn watched() -> (Vault, Seen, TestClock) {
    let seen: Seen = Arc::default();
    let sink = Arc::clone(&seen);
    let clock = TestClock::default();
    let vault = Vault::builder()
        .clock(clock.clone())
        .kdf(Mix)
        .observer(move |event: &Event<'_>| {
            sink.lock()
                .unwrap()
                .push((event.kind, event.name.to_owned()));
        })
        .build();
    (vault, seen, clock)
}

/// A vault that derives with [`Mix`].
fn deriving() -> Vault {
    Vault::builder().kdf(Mix).build()
}

fn text(value: &str) -> SecretString {
    SecretString::from(value)
}

#[test]
fn test_insert_then_read_by_every_route() {
    let vault = Vault::new();
    vault.insert("a", text("alpha")).unwrap();
    vault
        .insert("b", SecretBytes::from(vec![1u8, 2, 3]))
        .unwrap();
    vault.insert("n", Secret::<u64>::from(42)).unwrap();

    assert_eq!(vault.with("a", |s: &str| s.to_owned()).unwrap(), "alpha");
    assert_eq!(vault.with("b", |b: &[u8]| b.to_vec()).unwrap(), [1, 2, 3]);
    assert_eq!(vault.with("n", |n: &u64| *n).unwrap(), 42);
    assert_eq!(vault.get::<str>("a").unwrap().expose_secret(), "alpha");
    let handle = vault.handle::<str>("a").unwrap();
    assert_eq!(handle.with(str::len).unwrap(), 5);
    assert_eq!(handle.get().unwrap().expose_secret(), "alpha");
    assert!(handle.is_live());
    assert_eq!(vault.len(), 3);
    assert!(!vault.is_empty());
    assert!(vault.contains("a"));
    assert!(!vault.contains("z"));
}

#[test]
fn test_missing_name_is_not_found() {
    let vault = Vault::new();
    assert_eq!(vault.with("nope", |s: &str| s.len()), Err(Error::NotFound));
    assert_eq!(vault.get::<str>("nope").err(), Some(Error::NotFound));
    assert_eq!(vault.take::<str>("nope").err(), Some(Error::NotFound));
    assert_eq!(vault.handle::<str>("nope").err(), Some(Error::NotFound));
    assert_eq!(vault.matches("nope", "x"), Err(Error::NotFound));
    assert!(!vault.remove("nope"));
}

#[test]
fn test_wrong_type_is_refused_and_does_not_use_up_the_entry() {
    let vault = Vault::new();
    vault.entry("a").once().insert(text("alpha")).unwrap();
    assert_eq!(vault.with("a", |b: &[u8]| b.len()), Err(Error::WrongType));
    assert_eq!(vault.get::<u64>("a").err(), Some(Error::WrongType));
    assert_eq!(vault.take::<String>("a").err(), Some(Error::WrongType));
    assert_eq!(vault.handle::<[u8]>("a").err(), Some(Error::WrongType));
    assert_eq!(vault.with("a", |s: &str| s.len()), Ok(5));
}

#[test]
fn test_existing_name_is_refused_unless_replaced() {
    let vault = Vault::new();
    vault.insert("a", text("one")).unwrap();
    assert_eq!(vault.insert("a", text("two")), Err(Error::AlreadyExists));
    assert_eq!(vault.with("a", |s: &str| s.to_owned()).unwrap(), "one");

    let old = vault.handle::<str>("a").unwrap();
    vault.entry("a").replace().insert(text("two")).unwrap();
    assert_eq!(vault.with("a", |s: &str| s.to_owned()).unwrap(), "two");
    assert_eq!(old.with(str::len), Err(Error::NotFound));
    assert!(!old.is_live());
    assert_eq!(vault.len(), 1);
}

#[test]
fn test_replace_can_change_the_type() {
    let vault = Vault::new();
    vault.insert("a", text("one")).unwrap();
    vault
        .entry("a")
        .replace()
        .insert(Secret::<u64>::from(7))
        .unwrap();
    assert_eq!(vault.with("a", |n: &u64| *n), Ok(7));
    assert_eq!(vault.with("a", |s: &str| s.len()), Err(Error::WrongType));
}

#[test]
fn test_remove_wipes_once() {
    let vault = Vault::new();
    let (secret, wipes) = probe();
    vault.insert("p", secret).unwrap();
    assert_eq!(wipes.load(Ordering::SeqCst), 0);
    assert!(vault.remove("p"));
    assert_eq!(wipes.load(Ordering::SeqCst), 1);
    assert!(!vault.remove("p"));
    assert_eq!(wipes.load(Ordering::SeqCst), 1);
}

#[test]
fn test_dropping_the_vault_wipes_what_is_left() {
    let (secret, wipes) = probe();
    {
        let vault = Vault::new();
        let other = vault.clone();
        vault.insert("p", secret).unwrap();
        drop(vault);
        assert_eq!(wipes.load(Ordering::SeqCst), 0);
        assert!(other.contains("p"));
    }
    assert_eq!(wipes.load(Ordering::SeqCst), 1);
}

#[test]
fn test_clear_wipes_everything() {
    let vault = Vault::new();
    let (first, first_wipes) = probe();
    let (second, second_wipes) = probe();
    vault.insert("p", first).unwrap();
    vault.insert("q", second).unwrap();
    vault.clear();
    assert!(vault.is_empty());
    assert_eq!(first_wipes.load(Ordering::SeqCst), 1);
    assert_eq!(second_wipes.load(Ordering::SeqCst), 1);
}

#[test]
fn test_guard_keeps_the_secret_until_it_is_dropped() {
    let vault = Vault::new();
    let (secret, wipes) = probe();
    vault.insert("p", secret).unwrap();
    let guard = vault.get::<Probe>("p").unwrap();
    assert!(vault.remove("p"));
    assert_eq!(vault.get::<Probe>("p").err(), Some(Error::NotFound));
    assert_eq!(wipes.load(Ordering::SeqCst), 0);
    assert_eq!(guard.expose_secret().0.load(Ordering::SeqCst), 0);
    drop(guard);
    assert_eq!(wipes.load(Ordering::SeqCst), 1);
}

#[test]
fn test_remove_from_inside_a_read_does_not_block() {
    let vault = Vault::new();
    let (secret, wipes) = probe();
    vault.insert("p", secret).unwrap();
    let inside = vault
        .with("p", |p: &Probe| {
            assert!(vault.remove("p"));
            assert_eq!(vault.with("p", |_: &Probe| ()), Err(Error::NotFound));
            p.0.load(Ordering::SeqCst)
        })
        .unwrap();
    assert_eq!(inside, 0);
    assert_eq!(wipes.load(Ordering::SeqCst), 1);
}

#[test]
fn test_a_panic_in_a_read_leaves_the_vault_usable() {
    let vault = Vault::new();
    let (secret, wipes) = probe();
    vault.insert("p", secret).unwrap();
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = vault.with("p", |_: &Probe| panic!("on purpose"));
    }));
    assert!(result.is_err());
    assert!(vault.contains("p"));
    assert!(vault.remove("p"));
    assert_eq!(wipes.load(Ordering::SeqCst), 1);
}

#[test]
fn test_take_moves_the_secret_out() {
    let vault = Vault::new();
    vault.insert("a", text("alpha")).unwrap();
    let taken = vault.take::<str>("a").unwrap();
    assert_eq!(taken.expose_secret(), "alpha");
    assert!(!vault.contains("a"));
    assert_eq!(vault.take::<str>("a").err(), Some(Error::NotFound));
}

#[test]
fn test_take_while_borrowed_reports_in_use_and_still_removes() {
    let vault = Vault::new();
    let (secret, wipes) = probe();
    vault.insert("p", secret).unwrap();
    let guard = vault.get::<Probe>("p").unwrap();
    assert_eq!(vault.take::<Probe>("p").err(), Some(Error::InUse));
    assert!(!vault.contains("p"));
    assert_eq!(wipes.load(Ordering::SeqCst), 0);
    drop(guard);
    assert_eq!(wipes.load(Ordering::SeqCst), 1);
}

#[test]
fn test_one_time_entry_is_used_up_by_a_read() {
    let vault = Vault::new();
    vault.entry("once").once().insert(text("code")).unwrap();
    assert!(vault.contains("once"));
    assert_eq!(vault.with("once", |s: &str| s.to_owned()).unwrap(), "code");
    assert_eq!(vault.with("once", |s: &str| s.len()), Err(Error::NotFound));
    assert!(vault.is_empty());
}

#[test]
fn test_one_time_entry_through_a_guard_and_a_handle() {
    let vault = Vault::new();
    let (secret, wipes) = probe();
    vault.entry("once").once().insert(secret).unwrap();
    let handle = vault.handle::<Probe>("once").unwrap();
    let guard = vault.get::<Probe>("once").unwrap();
    assert!(!vault.contains("once"));
    assert_eq!(handle.with(|_| ()), Err(Error::NotFound));
    assert_eq!(wipes.load(Ordering::SeqCst), 0);
    drop(guard);
    assert_eq!(wipes.load(Ordering::SeqCst), 1);
}

#[test]
fn test_one_time_entry_survives_failed_matches_only() {
    let vault = Vault::new();
    vault
        .entry("code")
        .once()
        .private()
        .insert(text("481516"))
        .unwrap();
    assert_eq!(vault.matches("code", "000000"), Ok(false));
    assert_eq!(vault.matches("code", "48151"), Ok(false));
    assert_eq!(vault.matches("code", "481516"), Ok(true));
    assert_eq!(vault.matches("code", "481516"), Err(Error::NotFound));
}

#[test]
fn test_timed_entry_expires_on_the_vault_clock() {
    let (vault, seen, clock) = watched();
    vault
        .entry("otp")
        .expires_in(Duration::from_secs(30))
        .insert(text("123456"))
        .unwrap();
    let handle = vault.handle::<str>("otp").unwrap();
    clock.advance(29);
    assert_eq!(vault.with("otp", |s: &str| s.len()), Ok(6));
    assert!(handle.is_live());
    clock.advance(1);
    assert!(!handle.is_live());
    assert_eq!(handle.with(str::len), Err(Error::Expired));
    assert_eq!(vault.with("otp", |s: &str| s.len()), Err(Error::NotFound));
    assert_eq!(vault.matches("otp", "123456"), Err(Error::NotFound));
    assert!(vault.is_empty());
    let expired = seen
        .lock()
        .unwrap()
        .iter()
        .filter(|(kind, _)| *kind == EventKind::Expired)
        .count();
    assert_eq!(expired, 1);
}

#[test]
fn test_expired_entry_reports_expired_by_name_and_frees_the_name() {
    let (vault, _, clock) = watched();
    vault
        .entry("otp")
        .expires_in(Duration::from_secs(5))
        .insert(text("1"))
        .unwrap();
    clock.advance(5);
    assert_eq!(vault.insert("otp", text("2")), Ok(()));
    assert_eq!(vault.with("otp", |s: &str| s.to_owned()).unwrap(), "2");

    vault
        .entry("gone")
        .expires_in(Duration::from_secs(1))
        .insert(text("x"))
        .unwrap();
    clock.advance(1);
    assert_eq!(vault.get::<str>("gone").err(), Some(Error::Expired));
    assert_eq!(vault.get::<str>("gone").err(), Some(Error::NotFound));
}

#[test]
fn test_purge_removes_only_what_has_expired() {
    let (vault, seen, clock) = watched();
    let (secret, wipes) = probe();
    vault
        .entry("short")
        .expires_in(Duration::from_secs(10))
        .insert(secret)
        .unwrap();
    vault
        .entry("long")
        .expires_in(Duration::from_secs(100))
        .insert(text("b"))
        .unwrap();
    vault.insert("forever", text("c")).unwrap();
    assert_eq!(vault.purge_expired(), 0);
    clock.advance(10);
    assert_eq!(vault.len(), 3);
    assert_eq!(wipes.load(Ordering::SeqCst), 0);
    assert_eq!(vault.purge_expired(), 1);
    assert_eq!(wipes.load(Ordering::SeqCst), 1);
    assert_eq!(vault.len(), 2);
    clock.advance(1000);
    assert_eq!(vault.purge_expired(), 1);
    assert!(vault.contains("forever"));
    assert_eq!(
        *seen.lock().unwrap(),
        [
            (EventKind::Expired, "short".to_owned()),
            (EventKind::Expired, "long".to_owned())
        ]
    );
}

#[test]
fn test_scope_removes_its_entry_and_only_its_entry() {
    let vault = Vault::new();
    let (secret, wipes) = probe();
    let scope = vault.scoped("req", secret).unwrap();
    assert_eq!(scope.name(), "req");
    assert!(vault.contains("req"));
    drop(scope);
    assert!(!vault.contains("req"));
    assert_eq!(wipes.load(Ordering::SeqCst), 1);

    let old = vault.scoped("req", text("one")).unwrap();
    vault.entry("req").replace().insert(text("two")).unwrap();
    drop(old);
    assert_eq!(vault.with("req", |s: &str| s.to_owned()).unwrap(), "two");

    let options = vault.entry("req2").private().scoped(text("three")).unwrap();
    assert_eq!(vault.matches("req2", "three"), Ok(true));
    drop(options);
    assert_eq!(vault.matches("req2", "three"), Err(Error::NotFound));
}

#[test]
fn test_private_entry_is_never_fetched() {
    let vault = Vault::new();
    vault
        .entry("master")
        .private()
        .insert(text("root key"))
        .unwrap();
    assert_eq!(vault.with("master", |s: &str| s.len()), Err(Error::Private));
    assert_eq!(vault.get::<str>("master").err(), Some(Error::Private));
    assert_eq!(vault.take::<str>("master").err(), Some(Error::Private));
    assert_eq!(vault.handle::<str>("master").err(), Some(Error::Private));
    // Asking with the wrong type gives nothing away either.
    assert_eq!(
        vault.with("master", |b: &[u8]| b.len()),
        Err(Error::Private)
    );
    assert!(vault.contains("master"));
    assert_eq!(vault.matches("master", "root key"), Ok(true));
}

#[test]
fn test_matches_text_and_bytes_and_refuses_other_types() {
    let vault = Vault::new();
    vault.insert("t", text("token")).unwrap();
    vault
        .insert("b", SecretBytes::from(vec![0u8, 1, 2]))
        .unwrap();
    vault.insert("n", Secret::<u64>::from(1)).unwrap();
    assert_eq!(vault.matches("t", "token"), Ok(true));
    assert_eq!(vault.matches("t", b"token"), Ok(true));
    assert_eq!(vault.matches("t", "tokem"), Ok(false));
    assert_eq!(vault.matches("t", ""), Ok(false));
    assert_eq!(vault.matches("b", [0u8, 1, 2]), Ok(true));
    assert_eq!(vault.matches("b", [0u8, 1]), Ok(false));
    assert_eq!(vault.matches("n", [1u8]), Err(Error::NotBytes));
}

#[test]
fn test_derive_depends_on_source_and_label() {
    let vault = deriving();
    vault
        .entry("master")
        .private()
        .insert(SecretBytes::from(vec![9u8; 32]))
        .unwrap();
    vault
        .entry("other")
        .private()
        .insert(SecretBytes::from(vec![8u8; 32]))
        .unwrap();
    vault.derive("k1", "master", "one", 32).unwrap();
    // A list of one name is the same as the name.
    vault.derive("k1-again", ["master"], b"one", 32).unwrap();
    vault.derive("k2", "master", "two", 32).unwrap();
    vault.derive("k3", "other", "one", 32).unwrap();
    let read = |name: &str| vault.with(name, |k: &[u8]| k.to_vec()).unwrap();
    assert_eq!(read("k1").len(), 32);
    assert_eq!(read("k1"), read("k1-again"));
    assert_ne!(read("k1"), read("k2"));
    assert_ne!(read("k1"), read("k3"));
    assert!(vault.contains("master"));
}

#[test]
fn test_derive_from_several_sources_keeps_them_apart() {
    let vault = deriving();
    vault.insert("ab", text("ab")).unwrap();
    vault.insert("c", text("c")).unwrap();
    vault.insert("a", text("a")).unwrap();
    vault.insert("bc", text("bc")).unwrap();
    // A borrowed list is taken as well as an owned one.
    let names = ["ab", "c"];
    #[allow(clippy::needless_borrows_for_generic_args)]
    vault.derive("left", &names, "l", 16).unwrap();
    assert_eq!(names.len(), 2);
    vault.derive("right", ["a", "bc"], "l", 16).unwrap();
    // Names held as a `String` and a `Vec` are taken too.
    let owned = String::from("a");
    vault.derive("from-string", &owned, "l", 16).unwrap();
    let listed = vec!["a", "bc"];
    vault.derive("from-vec", &listed, "l", 16).unwrap();
    let same = |a: &str, b: &str| {
        vault.with(a, |x: &[u8]| x.to_vec()).unwrap()
            == vault.with(b, |x: &[u8]| x.to_vec()).unwrap()
    };
    assert!(same("right", "from-vec"));
    assert!(!same("right", "from-string"));
    let swapped: &[&str] = &["c", "ab"];
    vault.derive("swapped", swapped, "l", 16).unwrap();
    let read = |name: &str| vault.with(name, |k: &[u8]| k.to_vec()).unwrap();
    assert_ne!(read("left"), read("right"));
    assert_ne!(read("left"), read("swapped"));

    // The joined input is each source behind its length, eight bytes
    // big-endian.
    struct Capture(Arc<Mutex<Vec<u8>>>);
    impl Kdf for Capture {
        fn derive(&self, secret: &[u8], _: &[u8], _: &mut [u8]) -> Result<(), KdfError> {
            *self.0.lock().unwrap() = secret.to_vec();
            Ok(())
        }
    }
    let seen = Arc::new(Mutex::new(Vec::new()));
    let vault = Vault::builder().kdf(Capture(Arc::clone(&seen))).build();
    vault.insert("ab", "ab").unwrap();
    vault.insert("c", "c").unwrap();
    vault.derive("seen", ["ab", "c"], "l", 4).unwrap();
    let mut expected = Vec::new();
    expected.extend_from_slice(&2u64.to_be_bytes());
    expected.extend_from_slice(b"ab");
    expected.extend_from_slice(&1u64.to_be_bytes());
    expected.extend_from_slice(b"c");
    assert_eq!(*seen.lock().unwrap(), expected);
}

#[test]
fn test_derive_errors() {
    let vault = deriving();
    vault.insert("m", text("master")).unwrap();
    vault.insert("n", Secret::<u64>::from(1)).unwrap();
    let none: &[&str] = &[];
    assert_eq!(vault.derive("k", none, "l", 8), Err(Error::NotFound));
    assert_eq!(vault.derive("k", "nope", "l", 8), Err(Error::NotFound));
    assert_eq!(
        vault.derive("k", ["m", "nope"], "l", 8),
        Err(Error::NotFound)
    );
    assert_eq!(vault.derive("k", "n", "l", 8), Err(Error::NotBytes));
    assert_eq!(vault.derive("m", "m", "l", 8), Err(Error::AlreadyExists));
    assert!(!vault.contains("k"));
    vault.derive("empty", "m", "l", 0).unwrap();
    assert_eq!(vault.with("empty", |k: &[u8]| k.len()), Ok(0));

    let refusing = Vault::builder().kdf(Refuses).build();
    refusing.insert("m", "master").unwrap();
    assert_eq!(refusing.derive("k", "m", "l", 8), Err(Error::Kdf));
    assert_eq!(refusing.derive("k", ["m", "m"], "l", 8), Err(Error::Kdf));
    assert!(!refusing.contains("k"));
}

#[test]
fn test_derived_entry_takes_the_entry_options() {
    let (vault, _, clock) = watched();
    vault.entry("m").private().insert(text("master")).unwrap();
    vault.entry("p").private().derive("m", "l", 8).unwrap();
    assert_eq!(vault.with("p", |k: &[u8]| k.len()), Err(Error::Private));
    vault.entry("o").once().derive("m", "l", 8).unwrap();
    assert_eq!(vault.with("o", |k: &[u8]| k.len()), Ok(8));
    assert_eq!(vault.with("o", |k: &[u8]| k.len()), Err(Error::NotFound));
    vault
        .entry("t")
        .expires_in(Duration::from_secs(1))
        .derive("m", "l", 8)
        .unwrap();
    clock.advance(1);
    assert_eq!(vault.with("t", |k: &[u8]| k.len()), Err(Error::Expired));
    vault.derive("r", "m", "one", 8).unwrap();
    let before = vault.with("r", |k: &[u8]| k.to_vec()).unwrap();
    vault.entry("r").replace().derive("m", "two", 8).unwrap();
    assert_ne!(vault.with("r", |k: &[u8]| k.to_vec()).unwrap(), before);
}

#[test]
fn test_derive_uses_up_a_one_time_source() {
    let vault = deriving();
    vault
        .entry("seed")
        .once()
        .private()
        .insert(text("seed"))
        .unwrap();
    vault.derive("k", "seed", "l", 8).unwrap();
    assert!(!vault.contains("seed"));
    assert_eq!(vault.derive("k2", "seed", "l", 8), Err(Error::NotFound));
}

#[test]
fn test_saved_entry_round_trips_through_the_store() {
    let store = MemoryStore::default();
    let vault = Vault::builder().store(store.clone()).build();
    vault.entry("tok").saved().insert(text("s3cr3t")).unwrap();
    assert_eq!(store.kept.lock().unwrap().get("tok").unwrap(), b"s3cr3t");
    assert!(vault.remove("tok"));
    assert_eq!(store.kept.lock().unwrap().len(), 1);
    vault.load("tok").unwrap();
    assert_eq!(vault.with("tok", |b: &[u8]| b.to_vec()).unwrap(), b"s3cr3t");
    // Loading again replaces the entry.
    vault.load("tok").unwrap();
    assert_eq!(vault.len(), 1);
    vault.erase("tok").unwrap();
    assert!(!vault.contains("tok"));
    assert!(store.kept.lock().unwrap().is_empty());
    assert_eq!(vault.load("tok"), Err(Error::NotFound));
    vault.erase("tok").unwrap();
}

#[test]
fn test_store_errors() {
    let vault = Vault::new();
    assert_eq!(
        vault.entry("a").saved().insert(text("x")),
        Err(Error::NoStore)
    );
    assert_eq!(vault.load("a"), Err(Error::NoStore));
    assert_eq!(vault.erase("a"), Err(Error::NoStore));
    assert!(vault.is_empty());

    let store = MemoryStore::default();
    let vault = Vault::builder().store(store.clone()).build();
    assert_eq!(
        vault.entry("n").saved().insert(Secret::<u64>::from(1)),
        Err(Error::NotBytes)
    );
    assert!(vault.is_empty());

    vault.entry("keep").saved().insert(text("old")).unwrap();
    assert_eq!(
        vault.entry("keep").saved().insert(text("clash")),
        Err(Error::AlreadyExists)
    );
    assert_eq!(store.kept.lock().unwrap().get("keep").unwrap(), b"old");

    store.broken.store(true, Ordering::SeqCst);
    assert_eq!(
        vault.entry("new").saved().insert(text("x")),
        Err(Error::Store)
    );
    assert!(!vault.contains("new"));
    assert_eq!(
        vault.entry("keep").saved().replace().insert(text("newer")),
        Err(Error::Store)
    );
    assert_eq!(vault.with("keep", |s: &str| s.to_owned()).unwrap(), "old");
    assert_eq!(vault.load("keep"), Err(Error::Store));
    assert_eq!(vault.erase("keep"), Err(Error::Store));
    assert!(!vault.contains("keep"));
}

#[test]
fn test_observer_sees_names_and_kinds() {
    let (vault, seen, _) = watched();
    vault.insert("a", text("alpha")).unwrap();
    let _ = vault.with("a", |s: &str| s.len()).unwrap();
    drop(vault.get::<str>("a").unwrap());
    assert_eq!(vault.matches("a", "wrong"), Ok(false));
    assert_eq!(vault.matches("a", "alpha"), Ok(true));
    let _ = vault.with("a", |b: &[u8]| b.len());
    let _ = vault.take::<str>("a").unwrap();
    let _ = vault.with("a", |s: &str| s.len());
    assert_eq!(
        *seen.lock().unwrap(),
        [
            (EventKind::Read, "a".to_owned()),
            (EventKind::Read, "a".to_owned()),
            (EventKind::MatchFailed, "a".to_owned()),
            (EventKind::Read, "a".to_owned()),
        ]
    );
}

#[test]
fn test_strict_vault_only_keeps_locked_secrets() {
    let seen: Seen = Arc::default();
    let sink = Arc::clone(&seen);
    let vault = Vault::builder()
        .strict(true)
        .observer(move |event: &Event<'_>| {
            sink.lock()
                .unwrap()
                .push((event.kind, event.name.to_owned()));
        })
        .build();
    let secret = text("s3cr3t");
    let locked = secret.protection().locked;
    let stored = vault.insert("a", secret);
    if locked {
        assert_eq!(stored, Ok(()));
        assert!(seen.lock().unwrap().is_empty());
    } else {
        let expected = if Protection::supported().locked {
            Error::LockRefused
        } else {
            Error::LockUnsupported
        };
        assert_eq!(stored, Err(expected));
        assert!(vault.is_empty());
        assert_eq!(
            *seen.lock().unwrap(),
            [(EventKind::StrictRefused, "a".to_owned())]
        );
    }
}

#[test]
fn test_debug_output_has_no_secrets() {
    let vault = Vault::new();
    vault
        .insert("name-of-entry", text("VALUE-OF-ENTRY"))
        .unwrap();
    let guard = vault.get::<str>("name-of-entry").unwrap();
    let handle = vault.handle::<str>("name-of-entry").unwrap();
    let scope = vault.scoped("scoped", text("VALUE-OF-ENTRY")).unwrap();
    let all = format!(
        "{vault:?} {guard:?} {handle:?} {scope:?} {:?} {:?}",
        vault.entry("x"),
        Vault::builder()
    );
    assert!(!all.contains("VALUE"), "{all}");
    assert_eq!(format!("{guard:?}"), "[REDACTED]");
    assert!(all.contains("name-of-entry"));
}

#[test]
fn test_types_cross_threads() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<Vault>();
    assert_send_sync::<Handle<str>>();
    assert_send_sync::<Guard<'static, [u8]>>();
    assert_send_sync::<Scope>();
}

#[test]
fn test_names_can_be_any_text() {
    let vault = Vault::new();
    for name in ["", " ", "a/b", "ключ", "a\0b"] {
        vault.insert(name, text(name)).unwrap();
    }
    for name in ["", " ", "a/b", "ключ", "a\0b"] {
        assert_eq!(vault.with(name, |s: &str| s == name), Ok(true));
    }
    assert_eq!(vault.len(), 5);
}

#[cfg(not(feature = "crypt-io"))]
#[test]
fn test_derive_without_a_kdf_says_so() {
    let vault = Vault::new();
    vault.insert("m", "master").unwrap();
    assert_eq!(vault.derive("k", "m", "l", 8), Err(Error::NoKdf));
    assert_eq!(
        vault.entry("k").private().derive(["m", "m"], "l", 8),
        Err(Error::NoKdf)
    );
    assert!(!vault.contains("k"));
}

#[test]
fn test_insert_takes_text_and_bytes_as_they_are() {
    let vault = Vault::new();
    vault.insert("str", "alpha").unwrap();
    vault.insert("string", String::from("beta")).unwrap();
    vault
        .insert("boxed-str", Box::<str>::from("gamma"))
        .unwrap();
    vault.insert("vec", vec![1u8, 2, 3]).unwrap();
    vault
        .insert("boxed", vec![4u8, 5].into_boxed_slice())
        .unwrap();
    vault.insert("slice", &[6u8, 7, 8, 9][..]).unwrap();
    vault.insert("array", [10u8; 5]).unwrap();
    vault.insert("array-ref", b"sixsix").unwrap();
    vault.insert("secret", Secret::from(7u32)).unwrap();

    let text = |name: &str| vault.with(name, |s: &str| s.to_owned()).unwrap();
    assert_eq!(text("str"), "alpha");
    assert_eq!(text("string"), "beta");
    assert_eq!(text("boxed-str"), "gamma");
    let bytes = |name: &str| vault.with(name, |b: &[u8]| b.to_vec()).unwrap();
    assert_eq!(bytes("vec"), [1, 2, 3]);
    assert_eq!(bytes("boxed"), [4, 5]);
    assert_eq!(bytes("slice"), [6, 7, 8, 9]);
    assert_eq!(bytes("array"), [10; 5]);
    assert_eq!(bytes("array-ref"), b"sixsix");
    assert_eq!(vault.with("secret", |n: &u32| *n), Ok(7));

    // The entry options and the scoped form take the same things.
    vault.entry("once").once().insert("code").unwrap();
    assert_eq!(vault.matches("once", "code"), Ok(true));
    assert!(!vault.contains("once"));
    let scope = vault.scoped("scoped", [1u8; 4]).unwrap();
    assert_eq!(vault.with("scoped", |b: &[u8]| b.len()), Ok(4));
    drop(scope);
    assert!(!vault.contains("scoped"));
    let scope = vault.entry("scoped").private().scoped("token").unwrap();
    assert_eq!(scope.name(), "scoped");
}

/// RFC 5869, appendix A.3: SHA-256 with no salt and no info.
#[cfg(feature = "crypt-io")]
#[test]
fn test_hkdf_sha256_matches_rfc_5869() {
    let vault = Vault::new();
    vault
        .entry("ikm")
        .private()
        .insert(SecretBytes::from(vec![0x0bu8; 22]))
        .unwrap();
    // HKDF-SHA256 is the vault's own with the `crypt-io` feature.
    vault.derive("okm", "ikm", "", 42).unwrap();
    let expected: [u8; 42] = [
        0x8d, 0xa4, 0xe7, 0x75, 0xa5, 0x63, 0xc1, 0x8f, 0x71, 0x5f, 0x80, 0x2a, 0x06, 0x3c, 0x5a,
        0x31, 0xb8, 0xa1, 0x1f, 0x5c, 0x5e, 0xe1, 0x87, 0x9e, 0xc3, 0x45, 0x4e, 0x5f, 0x3c, 0x73,
        0x8d, 0x2d, 0x9d, 0x20, 0x13, 0x95, 0xfa, 0xa4, 0xb6, 0x1a, 0x96, 0xc8,
    ];
    assert_eq!(
        vault.with("okm", |okm: &[u8]| okm.to_vec()).unwrap(),
        expected
    );
}

#[cfg(feature = "crypt-io")]
#[test]
fn test_hkdf_refuses_more_than_it_can_give() {
    let vault = Vault::new();
    vault
        .insert("ikm", SecretBytes::from(vec![7u8; 32]))
        .unwrap();
    let too_long = vault.derive("k", "ikm", "l", 255 * 32 + 1);
    assert_eq!(too_long, Err(Error::Kdf));
    vault.derive("k256", "ikm", "l", 255 * 32).unwrap();
    let wide = Vault::builder().kdf(vault_lib::HkdfSha512).build();
    wide.insert("ikm", vec![7u8; 32]).unwrap();
    wide.derive("k512", "ikm", "l", 64).unwrap();
    let short = vault.with("k256", |k: &[u8]| k[..32].to_vec()).unwrap();
    let wide = wide.with("k512", |k: &[u8]| k[..32].to_vec()).unwrap();
    assert_ne!(short, wide);
}

#[test]
fn test_two_vaults_with_the_same_names_stay_apart() {
    let first = Vault::new();
    let second = Vault::new();
    first.insert("k", text("first")).unwrap();
    second.insert("k", text("second")).unwrap();
    for _ in 0..3 {
        assert_eq!(first.with("k", |s: &str| s.to_owned()).unwrap(), "first");
        assert_eq!(second.with("k", |s: &str| s.to_owned()).unwrap(), "second");
        assert_eq!(first.get::<str>("k").unwrap().expose_secret(), "first");
        assert_eq!(second.matches("k", "second"), Ok(true));
    }
    assert!(first.remove("k"));
    assert_eq!(first.with("k", |s: &str| s.len()), Err(Error::NotFound));
    assert_eq!(second.with("k", |s: &str| s.len()), Ok(6));
}

#[test]
fn test_a_new_vault_never_sees_an_old_vaults_entries() {
    // Vaults made one after another tend to land at the same address;
    // what this thread remembers of the old one must not leak across.
    for round in 0..200u64 {
        let vault = Vault::new();
        assert_eq!(vault.with("k", |n: &u64| *n), Err(Error::NotFound));
        assert!(!vault.contains("k"));
        vault.insert("k", Secret::<u64>::from(round)).unwrap();
        assert_eq!(vault.with("k", |n: &u64| *n), Ok(round));
        assert_eq!(*vault.get::<u64>("k").unwrap().expose_secret(), round);
    }
}

#[test]
fn test_reads_by_name_follow_removal_and_reinsertion() {
    let vault = Vault::new();
    for round in 0..50u64 {
        vault.insert("k", Secret::<u64>::from(round)).unwrap();
        assert_eq!(vault.with("k", |n: &u64| *n), Ok(round));
        assert_eq!(vault.with("k", |n: &u64| *n), Ok(round));
        if round % 2 == 0 {
            assert!(vault.remove("k"));
            assert_eq!(vault.with("k", |n: &u64| *n), Err(Error::NotFound));
        } else {
            vault
                .entry("k")
                .replace()
                .insert(Secret::<u64>::from(round + 1000))
                .unwrap();
            assert_eq!(vault.with("k", |n: &u64| *n), Ok(round + 1000));
            vault.clear();
        }
        assert!(!vault.contains("k"));
    }
}

#[test]
fn test_reading_inside_a_read_of_the_same_name() {
    let vault = Vault::new();
    vault.insert("k", text("value")).unwrap();
    let nested = vault
        .with("k", |outer: &str| {
            let inner = vault.with("k", |inner: &str| inner.len()).unwrap();
            let guard = vault.get::<str>("k").unwrap();
            outer.len() + inner + guard.expose_secret().len()
        })
        .unwrap();
    assert_eq!(nested, 15);
    assert_eq!(vault.with("k", |s: &str| s.len()), Ok(5));
}
