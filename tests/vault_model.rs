//! Random sequences of vault calls, checked against a plain model of
//! the lifetime rules.
//!
//! The generator is a small fixed-seed one written here, so the test
//! needs no other crate and a failure prints the seed and the step to
//! run it again.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stderr
)]

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use vault_lib::{
    Cipher, CipherError, Clock, Error, ExposeSecret, Sealed, Secret, SecretString, Vault,
};

/// Not a cipher: it only makes what is kept differ from what was given.
struct Flip;

impl Cipher for Flip {
    fn overhead(&self) -> usize {
        0
    }

    fn seal(&self, plain: &[u8], sealed: &mut [u8]) -> Result<(), CipherError> {
        for (to, from) in sealed.iter_mut().zip(plain) {
            *to = !from;
        }
        Ok(())
    }

    fn open(&self, sealed: &[u8], plain: &mut [u8]) -> Result<(), CipherError> {
        self.seal(sealed, plain)
    }
}

#[derive(Clone, Default)]
struct TestClock(Arc<AtomicU64>);

impl Clock for TestClock {
    fn now(&self) -> Duration {
        Duration::from_secs(self.0.load(Ordering::SeqCst))
    }
}

/// SplitMix64.
struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, limit: u64) -> u64 {
        self.next() % limit
    }

    fn chance(&mut self, one_in: u64) -> bool {
        self.below(one_in) == 0
    }
}

/// What the model remembers about an entry.
#[derive(Clone, Debug)]
struct Model {
    /// `Some` for a text entry, `None` for a number entry.
    text: Option<String>,
    number: u64,
    once: bool,
    private: bool,
    deadline: Option<u64>,
}

struct World {
    vault: Vault,
    clock: TestClock,
    /// Whether this platform can keep an entry sealed.
    sealing: bool,
    model: HashMap<&'static str, Model>,
}

const NAMES: [&str; 5] = ["a", "b", "c", "d", "e"];

impl World {
    fn new() -> Self {
        let clock = TestClock::default();
        let vault = Vault::builder().clock(clock.clone()).cipher(Flip).build();
        Self {
            vault,
            clock,
            sealing: Sealed::new([0u8; 4]).is_ok(),
            model: HashMap::new(),
        }
    }

    fn now(&self) -> u64 {
        self.clock.0.load(Ordering::SeqCst)
    }

    fn expired(&self, entry: &Model) -> bool {
        entry
            .deadline
            .is_some_and(|deadline| self.now() >= deadline)
    }

    /// What every lookup by name does first: missing is `NotFound`, an
    /// entry out of time is `Expired` once and gone after that.
    fn live(&mut self, name: &'static str) -> Result<Model, Error> {
        let entry = self.model.get(name).cloned().ok_or(Error::NotFound)?;
        if self.expired(&entry) {
            let _ = self.model.remove(name);
            return Err(Error::Expired);
        }
        Ok(entry)
    }

    /// The model's answer to a fetch of a text entry.
    fn fetch_text(&mut self, name: &'static str, remove: bool) -> Result<String, Error> {
        let entry = self.live(name)?;
        if entry.private {
            return Err(Error::Private);
        }
        let text = entry.text.ok_or(Error::WrongType)?;
        if entry.once || remove {
            let _ = self.model.remove(name);
        }
        Ok(text)
    }

    fn step(&mut self, random: &mut Random) {
        let name = NAMES[random.below(NAMES.len() as u64) as usize];
        match random.below(12) {
            0..=2 => {
                let once = random.chance(4);
                let private = random.chance(5);
                let replace = random.chance(3);
                let ttl = if random.chance(3) {
                    Some(1 + random.below(5))
                } else {
                    None
                };
                let number = random.below(1000);
                let as_text = !random.chance(6);
                // The rules are the same however the entry is kept.
                let form = random.below(3);
                let mut builder = self.vault.entry(name);
                if form == 1 && self.sealing {
                    builder = builder.sealed();
                }
                if form == 2 && as_text {
                    builder = builder.encrypted();
                }
                if once {
                    builder = builder.once();
                }
                if private {
                    builder = builder.private();
                }
                if replace {
                    builder = builder.replace();
                }
                if let Some(ttl) = ttl {
                    builder = builder.expires_in(Duration::from_secs(ttl));
                }
                let got = if as_text {
                    builder.insert(SecretString::from(number.to_string()))
                } else {
                    builder.insert(Secret::<u64>::from(number))
                };
                let occupied = self.model.get(name).is_some_and(|held| !self.expired(held));
                let want = if occupied && !replace {
                    Err(Error::AlreadyExists)
                } else {
                    Ok(())
                };
                assert_eq!(got, want, "insert {name}");
                if want.is_ok() {
                    let entry = Model {
                        text: as_text.then(|| number.to_string()),
                        number,
                        once,
                        private,
                        deadline: ttl.map(|ttl| self.now() + ttl),
                    };
                    let _ = self.model.insert(name, entry);
                }
            }
            3 | 4 => {
                let got = self.vault.with(name, |text: &str| text.to_owned());
                let want = self.fetch_text(name, false);
                assert_eq!(got, want, "with {name}");
            }
            5 => {
                let got = self
                    .vault
                    .get::<str>(name)
                    .map(|guard| guard.expose_secret().to_owned());
                let want = self.fetch_text(name, false);
                assert_eq!(got, want, "get {name}");
            }
            6 => {
                let got = self
                    .vault
                    .take::<str>(name)
                    .map(|secret| secret.expose_secret().to_owned());
                let want = self.fetch_text(name, true);
                assert_eq!(got, want, "take {name}");
            }
            7 => {
                let got = self.vault.with(name, |number: &u64| *number);
                let want = self.live(name).and_then(|entry| {
                    if entry.private {
                        Err(Error::Private)
                    } else if entry.text.is_some() {
                        Err(Error::WrongType)
                    } else {
                        Ok(entry.number)
                    }
                });
                if want.is_ok() && self.model.get(name).is_some_and(|entry| entry.once) {
                    let _ = self.model.remove(name);
                }
                assert_eq!(got, want, "with number {name}");
            }
            8 => {
                let right = random.chance(2);
                let known = self.model.get(name).map_or(0, |entry| entry.number);
                let candidate = if right {
                    known.to_string()
                } else {
                    format!("{known}x")
                };
                let got = self.vault.matches(name, &candidate);
                let want = self.live(name).and_then(|entry| {
                    let text = entry.text.ok_or(Error::NotBytes)?;
                    Ok(text == candidate)
                });
                if want == Ok(true) && self.model.get(name).is_some_and(|entry| entry.once) {
                    let _ = self.model.remove(name);
                }
                assert_eq!(got, want, "matches {name}");
            }
            9 => {
                let got = self.vault.remove(name);
                let want = self.model.remove(name).is_some();
                assert_eq!(got, want, "remove {name}");
            }
            10 => {
                let got = self.vault.contains(name);
                let want = self.live(name).is_ok();
                assert_eq!(got, want, "contains {name}");
            }
            _ => {
                if random.chance(2) {
                    let _ = self
                        .clock
                        .0
                        .fetch_add(1 + random.below(3), Ordering::SeqCst);
                } else {
                    let now = self.now();
                    let before = self.model.len();
                    self.model
                        .retain(|_, entry| !entry.deadline.is_some_and(|deadline| now >= deadline));
                    let want = before - self.model.len();
                    assert_eq!(self.vault.purge_expired(), want, "purge");
                }
            }
        }
        assert_eq!(self.vault.len(), self.model.len(), "len");
    }
}

fn run(seed: u64, steps: usize) {
    let mut world = World::new();
    let mut random = Random(seed);
    for step in 0..steps {
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            world.step(&mut random);
        }));
        if let Err(cause) = result {
            eprintln!("vault model: seed {seed}, step {step}");
            std::panic::resume_unwind(cause);
        }
    }
}

#[test]
fn test_vault_follows_the_lifetime_model() {
    let (seeds, steps) = if cfg!(miri) { (4, 150) } else { (300, 500) };
    for seed in 0..seeds {
        run(seed, steps);
    }
}

#[test]
fn test_a_handle_never_outlives_its_entry() {
    let (seeds, steps) = if cfg!(miri) { (2, 100) } else { (100, 300) };
    for seed in 0..seeds {
        let clock = TestClock::default();
        let vault = Vault::builder().clock(clock.clone()).build();
        let mut random = Random(seed ^ 0x5eed);
        let mut handle = None;
        let mut value = 0u64;
        let mut deadline = None;
        for step in 0..steps {
            match random.below(6) {
                0 => {
                    value = random.next();
                    let ttl = random.chance(2).then(|| 1 + random.below(4));
                    let mut builder = vault.entry("k").replace();
                    if let Some(ttl) = ttl {
                        builder = builder.expires_in(Duration::from_secs(ttl));
                    }
                    builder.insert(Secret::<u64>::from(value)).unwrap();
                    deadline = ttl.map(|ttl| clock.0.load(Ordering::SeqCst) + ttl);
                    handle = Some(vault.handle::<u64>("k").unwrap());
                }
                1 => {
                    let removed = vault.remove("k");
                    assert_eq!(removed, handle.is_some(), "seed {seed} step {step}");
                    handle = None;
                }
                2 => {
                    let _ = clock.0.fetch_add(1, Ordering::SeqCst);
                }
                _ => {}
            }
            let now = clock.0.load(Ordering::SeqCst);
            let live = handle.is_some() && !deadline.is_some_and(|deadline| now >= deadline);
            if let Some(held) = &handle {
                let got = held.with(|number| *number);
                if live {
                    assert_eq!(got, Ok(value), "seed {seed} step {step}");
                } else {
                    assert_eq!(got, Err(Error::Expired), "seed {seed} step {step}");
                    // Out of time: gone from the vault as well.
                    assert!(!vault.contains("k"));
                    handle = None;
                }
            } else {
                assert!(!vault.contains("k"), "seed {seed} step {step}");
            }
        }
    }
}
