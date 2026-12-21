//! The places a vault hands work to code outside the crate: the clock,
//! key derivation, storage and the event hook.

use core::fmt;
use core::time::Duration;
use std::sync::OnceLock;
use std::time::Instant;

use crate::secret::SecretBytes;

/// A monotonic clock, for [timed](crate::EntryBuilder::expires_in)
/// entries.
///
/// `now` returns the time since some fixed point. It must never go
/// backwards; it does not have to mean anything as a date. The default
/// is the system's monotonic clock (`std::time::Instant`). Supply your
/// own to test expiry without waiting, or on a platform without one,
/// such as `wasm32-unknown-unknown`.
///
/// ```
/// use std::sync::atomic::{AtomicU64, Ordering};
/// use std::sync::Arc;
/// use std::time::Duration;
/// use vault_lib::{Clock, Error, SecretString, Vault};
///
/// #[derive(Clone, Default)]
/// struct TestClock(Arc<AtomicU64>);
/// impl Clock for TestClock {
///     fn now(&self) -> Duration {
///         Duration::from_secs(self.0.load(Ordering::SeqCst))
///     }
/// }
///
/// let clock = TestClock::default();
/// let vault = Vault::builder().clock(clock.clone()).build();
/// vault.entry("otp").expires_in(Duration::from_secs(30)).insert(SecretString::from("123456"))?;
/// assert!(vault.contains("otp"));
///
/// clock.0.store(31, Ordering::SeqCst);
/// assert_eq!(vault.with("otp", |s: &str| s.len()), Err(Error::Expired));
/// # Ok::<(), vault_lib::Error>(())
/// ```
pub trait Clock: Send + Sync {
    /// The time since a fixed point in the past.
    fn now(&self) -> Duration;
}

/// The system's monotonic clock, started the first time it is read. A
/// vault with no timed entries never reads it.
#[derive(Default)]
pub(crate) struct Monotonic(OnceLock<Instant>);

impl Clock for Monotonic {
    fn now(&self) -> Duration {
        self.0.get_or_init(Instant::now).elapsed()
    }
}

/// A key derivation function, for [derived](crate::EntryBuilder::derive)
/// entries.
///
/// `vault-lib` has no cryptography of its own, so the derivation is
/// yours to supply. Use a function made for the job: HKDF (RFC 5869)
/// with `secret` as the input keying material and `label` as the info,
/// or BLAKE3's `derive_key` with `label` as the context. Do not use a
/// bare hash, and do not write your own.
///
/// `derive` must fill all of `out`, and must give the same output for
/// the same inputs.
///
/// ```
/// use vault_lib::{Kdf, KdfError};
///
/// struct Hkdf;
///
/// impl Kdf for Hkdf {
///     fn derive(&self, secret: &[u8], label: &[u8], out: &mut [u8]) -> Result<(), KdfError> {
///         // Call your HKDF here, for example:
///         // hkdf::Hkdf::<Sha256>::new(None, secret).expand(label, out).map_err(|_| KdfError)
///         # let _ = (secret, label, out);
///         Err(KdfError)
///     }
/// }
/// ```
pub trait Kdf {
    /// Fill `out` with key material derived from `secret` for the
    /// purpose named by `label`.
    ///
    /// # Errors
    ///
    /// [`KdfError`] if the function cannot produce that much output or
    /// otherwise refuses.
    fn derive(&self, secret: &[u8], label: &[u8], out: &mut [u8]) -> Result<(), KdfError>;
}

/// A [`Kdf`] could not derive the key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct KdfError;

impl fmt::Display for KdfError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the key derivation function failed")
    }
}

impl std::error::Error for KdfError {}

/// Somewhere to keep [saved](crate::EntryBuilder::saved) secrets
/// between runs.
///
/// This is only the seam. `vault-lib` has no file format, no encryption
/// at rest and no hardware backend: the store receives the secret's
/// bytes and is responsible for what happens to them. Implement it over
/// the operating system's keychain, a hardware module, or a file you
/// encrypt yourself.
///
/// ```
/// use std::collections::HashMap;
/// use std::sync::Mutex;
/// use vault_lib::{ExposeSecret, SecretBytes, SecretString, Store, StoreError, Vault};
///
/// // An in-memory store, to show the shape. A real one would encrypt.
/// #[derive(Default)]
/// struct MemoryStore(Mutex<HashMap<String, SecretBytes>>);
///
/// impl Store for MemoryStore {
///     fn save(&self, name: &str, secret: &[u8]) -> Result<(), StoreError> {
///         let mut map = self.0.lock().map_err(|_| StoreError)?;
///         map.insert(name.to_owned(), SecretBytes::from(secret));
///         Ok(())
///     }
///     fn load(&self, name: &str) -> Result<Option<SecretBytes>, StoreError> {
///         let map = self.0.lock().map_err(|_| StoreError)?;
///         Ok(map.get(name).map(|s| SecretBytes::from(s.expose_secret())))
///     }
///     fn delete(&self, name: &str) -> Result<(), StoreError> {
///         let mut map = self.0.lock().map_err(|_| StoreError)?;
///         map.remove(name);
///         Ok(())
///     }
/// }
///
/// let vault = Vault::builder().store(MemoryStore::default()).build();
/// vault.entry("api.token").saved().insert(SecretString::from("s3cr3t"))?;
///
/// // Later, or in another run: gone from memory, still in the store.
/// vault.remove("api.token");
/// vault.load("api.token")?;
/// assert!(vault.matches("api.token", "s3cr3t")?);
/// # Ok::<(), vault_lib::Error>(())
/// ```
pub trait Store: Send + Sync {
    /// Keep `secret` under `name`, replacing what was there.
    ///
    /// # Errors
    ///
    /// [`StoreError`] if it could not be kept.
    fn save(&self, name: &str, secret: &[u8]) -> Result<(), StoreError>;

    /// The secret kept under `name`, or `None` if there is none.
    ///
    /// # Errors
    ///
    /// [`StoreError`] if the store could not be read.
    fn load(&self, name: &str) -> Result<Option<SecretBytes>, StoreError>;

    /// Forget what is kept under `name`. Not an error if nothing is.
    ///
    /// # Errors
    ///
    /// [`StoreError`] if the store could not be changed.
    fn delete(&self, name: &str) -> Result<(), StoreError>;
}

/// A [`Store`] operation failed.
///
/// It carries no detail on purpose: what a store knows about a failure
/// may be sensitive, and the store is the place to log it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct StoreError;

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the secret store failed")
    }
}

impl std::error::Error for StoreError {}

/// What happened, in an [`Event`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum EventKind {
    /// A secret was read, borrowed or taken.
    Read,
    /// A timed entry ran out of time and was removed.
    Expired,
    /// A presented value did not match the stored one.
    MatchFailed,
    /// A secret was stored, but the operating system would not lock its
    /// memory.
    LockFailed,
    /// A strict vault refused a secret because its memory is not locked.
    StrictRefused,
}

/// Something that happened in a vault.
///
/// An event has the entry's name and what happened. It never has any
/// part of a secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Event<'a> {
    /// What happened.
    pub kind: EventKind,
    /// The name of the entry it happened to.
    pub name: &'a str,
}

/// Told about what happens in a vault: reads, expiries, failed matches
/// and refused locks.
///
/// A vault with no observer pays nothing for the hook. With one,
/// `on_event` runs on the thread that caused the event, inside that
/// vault call, so keep it short: bump a counter, push to a queue. It
/// must not call back into the same entry.
///
/// Any closure of the right shape is an observer:
///
/// ```
/// use std::sync::atomic::{AtomicUsize, Ordering};
/// use std::sync::Arc;
/// use vault_lib::{Event, EventKind, SecretString, Vault};
///
/// let failures = Arc::new(AtomicUsize::new(0));
/// let seen = Arc::clone(&failures);
/// let vault = Vault::builder()
///     .observer(move |event: &Event<'_>| {
///         if event.kind == EventKind::MatchFailed {
///             seen.fetch_add(1, Ordering::Relaxed);
///         }
///     })
///     .build();
///
/// vault.insert("api.token", SecretString::from("s3cr3t"))?;
/// assert!(!vault.matches("api.token", "guess")?);
/// assert_eq!(failures.load(Ordering::Relaxed), 1);
/// # Ok::<(), vault_lib::Error>(())
/// ```
pub trait Observer: Send + Sync {
    /// Called once for each event.
    fn on_event(&self, event: &Event<'_>);
}

impl<F: Fn(&Event<'_>) + Send + Sync> Observer for F {
    fn on_event(&self, event: &Event<'_>) {
        self(event);
    }
}
