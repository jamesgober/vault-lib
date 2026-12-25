//! A vault of named secrets.

mod cache;
mod gate;
#[cfg(feature = "crypt-io")]
mod hkdf;
mod keep;
mod seams;
mod sync;

use core::any::TypeId;
use core::fmt;
use core::marker::PhantomData;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use core::time::Duration;
use std::collections::HashMap;
use std::sync::{Arc, PoisonError, RwLock};

#[cfg(feature = "crypt-io")]
#[cfg_attr(docsrs, doc(cfg(feature = "crypt-io")))]
pub use self::hkdf::{HkdfSha256, HkdfSha512};
pub use self::seams::{Clock, Event, EventKind, Kdf, KdfError, Observer, Store, StoreError};

use self::gate::{Gate, Readers, Ticket};
use self::keep::{bytes_of, Bytes, Coded, Keep, SharedCipher, Stored};
use self::seams::Monotonic;
use crate::buffer::SecretBuffer;
use crate::ct::constant_time_eq;
use crate::encrypted::Cipher;
use crate::sealed::Sealed;
use crate::secret::{ExposeSecret, ExposeSecretMut, Secret, SecretBytes};
use crate::sys::SEAL_KEEPS_LOCK;
use crate::wipe::{wipe_bytes, Wipe};
use crate::{Error, Protection};

/// Reads what a plain entry keeps as bytes.
type View = fn(&Stored) -> &[u8];

fn view_text(stored: &Stored) -> &[u8] {
    match stored.downcast_ref::<Secret<str>>() {
        Some(secret) => secret.expose_secret().as_bytes(),
        None => &[],
    }
}

fn view_raw(stored: &Stored) -> &[u8] {
    match stored.downcast_ref::<SecretBytes>() {
        Some(secret) => secret.expose_secret(),
        None => &[],
    }
}

/// Turns what an entry keeps into a plain `Secret<T>`, for a guard to
/// own. Made where the entry is, which is where `T` is known to be fit
/// to cross threads.
type Unpack = fn(Stored) -> Result<Stored, Error>;

fn unpack_as<T>(stored: Stored) -> Result<Stored, Error>
where
    T: ?Sized + Wipe + Send + Sync + 'static,
{
    let secret: Stored = Box::new(keep::into_secret::<T>(stored)?);
    Ok(secret)
}

type Map = HashMap<Arc<str>, Arc<Entry>>;

/// Reader slots per vault. A thread beyond this many shares a slot with
/// another, or falls back to a counter on the entry.
const SLOTS: usize = 64;
/// Independent maps the names are spread over.
const SHARDS: usize = 16;

/// A small number that differs between threads, to pick a reader slot.
fn hint() -> usize {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    std::thread_local! {
        static HINT: usize = NEXT.fetch_add(1, Ordering::Relaxed);
    }
    HINT.try_with(|hint| *hint).unwrap_or(0)
}

struct Entry {
    name: Arc<str>,
    gate: Gate<Stored>,
    /// The `T` of the secret inside.
    kind: TypeId,
    /// Whether that is text or bytes, if it is either.
    bytes: Option<Bytes>,
    /// How the secret is kept.
    keep: Keep,
    /// Reads a plain text or bytes entry as bytes. `None` for any other
    /// entry, which goes the long way round.
    view: Option<View>,
    /// Turns what is kept into a plain secret of the entry's type.
    unpack: Unpack,
    private: bool,
    once: bool,
    /// Set by whoever uses up a one-time entry.
    used: AtomicBool,
    /// When the entry stops being valid, on the vault's clock.
    deadline: Option<Duration>,
}

struct Shared {
    shards: Box<[RwLock<Map>]>,
    readers: Readers,
    clock: Box<dyn Clock>,
    observer: Option<Box<dyn Observer>>,
    store: Option<Box<dyn Store>>,
    kdf: Option<Box<dyn Kdf>>,
    cipher: Option<SharedCipher>,
    strict: bool,
}

/// FNV-1a over the name. It only spreads names over the vault's maps
/// and the per-thread slots; each map hashes the name again with the
/// standard keyed hasher.
fn spread(name: &str) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for &byte in name.as_bytes() {
        hash = (hash ^ u64::from(byte)).wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

impl Shared {
    /// What tells this vault's remembered entries from another's. A
    /// later vault can reuse the address, but by then every entry of
    /// this one is closed, and a closed entry is never trusted.
    fn id(&self) -> usize {
        self as *const Self as usize
    }

    fn shard(&self, name: &str) -> &RwLock<Map> {
        &self.shards[(spread(name) % self.shards.len() as u64) as usize]
    }

    fn emit(&self, kind: EventKind, name: &str) {
        if let Some(observer) = &self.observer {
            observer.on_event(&Event { kind, name });
        }
    }

    fn lookup(&self, name: &str) -> Option<Arc<Entry>> {
        self.shard(name)
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(name)
            .cloned()
    }

    /// Hand an entry back to this thread's memory of names.
    fn remember(&self, entry: Arc<Entry>) {
        if entry.gate.is_open() {
            cache::put(self.id(), spread(&entry.name), entry);
        }
    }

    /// Look `name` up in the map and, before letting go of the map,
    /// announce a reader of the entry found.
    ///
    /// Doing both under the map's read lock is what keeps a replaced
    /// entry from ever looking like a missing one. A replacement puts
    /// the new entry in the map, under the write lock, before it closes
    /// the old one. So the entry found here cannot be closed by a
    /// replacement until the lock is let go, and by then the reader is
    /// announced and the value stays until it leaves. Looking up first
    /// and announcing afterwards leaves a gap, and a writer that
    /// replaces the entry in a loop can land in that gap as many times
    /// in a row as a reader cares to retry.
    ///
    /// An entry that is in the map and already closed is on its way
    /// out, by removal, expiry or use, and counts as not found.
    fn admit(&self, name: &str) -> Result<(Arc<Entry>, Ticket), Error> {
        let (entry, entered) = {
            let map = self
                .shard(name)
                .read()
                .unwrap_or_else(PoisonError::into_inner);
            let entry = map.get(name).cloned().ok_or(Error::NotFound)?;
            let entered = entry.gate.try_enter(&self.readers, hint());
            (entry, entered)
        };
        // A value this reader ended up being the last out of is
        // dropped here, after the lock, since dropping it runs code
        // the vault does not know.
        match entered {
            Ok(ticket) => Ok((entry, ticket)),
            Err(leftover) => {
                drop(leftover);
                Err(Error::NotFound)
            }
        }
    }

    /// Find `name` and run `attempt` on its entry, and return the entry
    /// with the result.
    ///
    /// `attempt` is given a place that may hold a ticket: this reader,
    /// already announced. It uses that one in preference to announcing
    /// itself again, and whatever it leaves there is handed back.
    ///
    /// The entry this thread remembers for the name is tried first,
    /// with no lock and no ticket. If it turns out to be gone, `attempt`
    /// is run once more on what the map holds, see
    /// [`admit`](Self::admit).
    fn resolve<R>(
        &self,
        name: &str,
        mut attempt: impl FnMut(&Arc<Entry>, &mut Option<Ticket>) -> Result<R, Error>,
    ) -> Result<(R, Arc<Entry>), Error> {
        if let Some(entry) = cache::take(self.id(), spread(name), name) {
            if entry.gate.is_open() {
                let tried = self
                    .check_deadline(&entry)
                    .and_then(|()| attempt(&entry, &mut None));
                match tried {
                    Ok(value) => return Ok((value, entry)),
                    // Closed or used up since it was remembered. The
                    // map knows what the name holds now.
                    Err(Error::NotFound) => {}
                    Err(error) => {
                        self.remember(entry);
                        return Err(error);
                    }
                }
            }
        }
        let (entry, ticket) = self.admit(name)?;
        let mut pin = Some(ticket);
        let tried = self
            .check_deadline(&entry)
            .and_then(|()| attempt(&entry, &mut pin));
        if let Some(ticket) = pin {
            entry.gate.leave(&self.readers, ticket);
        }
        match tried {
            Ok(value) => Ok((value, entry)),
            Err(error) => {
                self.remember(entry);
                Err(error)
            }
        }
    }

    /// As [`resolve`](Self::resolve), for callers that do not keep the
    /// entry.
    fn by_name<R>(
        &self,
        name: &str,
        attempt: impl FnMut(&Arc<Entry>, &mut Option<Ticket>) -> Result<R, Error>,
    ) -> Result<R, Error> {
        let (value, entry) = self.resolve(name, attempt)?;
        self.remember(entry);
        Ok(value)
    }

    /// Take `entry` out of its map, unless the name already holds a
    /// newer entry.
    fn unlink(&self, entry: &Arc<Entry>) {
        let mut map = self
            .shard(&entry.name)
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        if map
            .get(&*entry.name)
            .is_some_and(|held| Arc::ptr_eq(held, entry))
        {
            let _ = map.remove(&*entry.name);
        }
    }

    /// Close an entry and take it out of its map.
    fn retire(&self, entry: &Arc<Entry>) -> bool {
        let closed = entry.gate.close(&self.readers);
        self.unlink(entry);
        closed
    }

    fn is_expired(&self, entry: &Entry) -> bool {
        entry
            .deadline
            .is_some_and(|deadline| self.clock.now() >= deadline)
    }

    /// Fail with `Expired` if the entry's time is up, retiring it.
    fn check_deadline(&self, entry: &Arc<Entry>) -> Result<(), Error> {
        if !self.is_expired(entry) {
            return Ok(());
        }
        if self.retire(entry) {
            self.emit(EventKind::Expired, &entry.name);
        }
        Err(Error::Expired)
    }

    /// Run `f` on the stored value, as the reader `pin` announced if
    /// there is one, or as a new one.
    fn peek<R>(
        &self,
        entry: &Entry,
        pin: &mut Option<Ticket>,
        f: impl FnOnce(&Stored) -> R,
    ) -> Result<R, Error> {
        let ticket = match pin.take() {
            Some(ticket) => ticket,
            None => entry
                .gate
                .enter(&self.readers, hint())
                .ok_or(Error::NotFound)?,
        };
        Ok(entry.gate.read_with(&self.readers, ticket, f))
    }

    /// Run `f` on the stored value. A one-time entry is used up by this.
    fn use_stored<R>(
        &self,
        entry: &Arc<Entry>,
        pin: &mut Option<Ticket>,
        f: impl FnOnce(&Stored) -> R,
    ) -> Result<R, Error> {
        if entry.once && entry.used.swap(true, Ordering::SeqCst) {
            return Err(Error::NotFound);
        }
        let result = self.peek(entry, pin, f);
        if entry.once {
            let _ = self.retire(entry);
        }
        result
    }

    /// Whether the entry may be fetched as a `T`.
    fn check_fetch<T: ?Sized + 'static>(entry: &Entry) -> Result<(), Error> {
        if entry.private {
            return Err(Error::Private);
        }
        if entry.kind != TypeId::of::<T>() {
            return Err(Error::WrongType);
        }
        Ok(())
    }

    /// Read the entry as a `T`. `f` is left in place if the entry turns
    /// out to be gone, so the caller can try another entry with it.
    fn read<T, R, F>(
        &self,
        entry: &Arc<Entry>,
        pin: &mut Option<Ticket>,
        f: &mut Option<F>,
    ) -> Result<R, Error>
    where
        T: ?Sized + Wipe + 'static,
        F: FnOnce(&T) -> R,
    {
        Self::check_fetch::<T>(entry)?;
        let value = self.use_stored(entry, pin, |stored| {
            // The common case first: a secret kept as it came.
            if let Some(secret) = stored.downcast_ref::<Secret<T>>() {
                let f = f.take().ok_or(Error::WrongType)?;
                return Ok(f(secret.expose_secret()));
            }
            keep::read_kept(stored, f)
        })??;
        self.emit(EventKind::Read, &entry.name);
        Ok(value)
    }

    /// Run `f` on the bytes of a text or bytes entry.
    fn peek_bytes<R>(
        &self,
        entry: &Entry,
        pin: &mut Option<Ticket>,
        f: impl FnOnce(&[u8]) -> R,
    ) -> Result<R, Error> {
        // The common case first: a secret kept as it came.
        if let Some(view) = entry.view {
            return self.peek(entry, pin, |stored| f(view(stored)));
        }
        let which = entry.bytes.ok_or(Error::NotBytes)?;
        self.peek(entry, pin, |stored| keep::with_bytes(which, stored, f))?
    }

    /// Keep the entry's secret readable for a guard.
    #[inline]
    fn hold<T: ?Sized + Wipe + 'static>(
        &self,
        entry: &Arc<Entry>,
        pin: &mut Option<Ticket>,
    ) -> Result<Hold, Error> {
        Self::check_fetch::<T>(entry)?;
        if entry.keep != Keep::Plain {
            return self.hold_kept::<T>(entry, pin);
        }
        let hold = if entry.once {
            Hold::Owned(self.take_stored(entry, pin)?)
        } else {
            let ticket = match pin.take() {
                Some(ticket) => ticket,
                None => entry
                    .gate
                    .enter(&self.readers, hint())
                    .ok_or(Error::NotFound)?,
            };
            Hold::Ticket(Some(ticket))
        };
        self.emit(EventKind::Read, &entry.name);
        Ok(hold)
    }

    /// As [`hold`](Self::hold), for an entry that is sealed or
    /// encrypted.
    #[cold]
    fn hold_kept<T: ?Sized + Wipe + 'static>(
        &self,
        entry: &Arc<Entry>,
        pin: &mut Option<Ticket>,
    ) -> Result<Hold, Error> {
        let hold = if entry.once {
            // The guard owns the secret from here on, as a plain one.
            Hold::Owned((entry.unpack)(self.take_stored(entry, pin)?)?)
        } else if entry.keep == Keep::Encrypted {
            // Nothing in the vault can be lent, so the guard gets a
            // decrypted copy of its own, wiped when it is dropped.
            let copy = self.peek(entry, pin, |stored| {
                stored
                    .downcast_ref::<Coded>()
                    .ok_or(Error::WrongType)
                    .and_then(Coded::open)
            })??;
            Hold::Owned(copy)
        } else {
            let ticket = match pin.take() {
                Some(ticket) => ticket,
                None => entry
                    .gate
                    .enter(&self.readers, hint())
                    .ok_or(Error::NotFound)?,
            };
            // SAFETY: the ticket was just taken and is held until the
            // end of this block or handed to the guard.
            let stored = unsafe { entry.gate.value() };
            let opened = stored
                .downcast_ref::<Sealed<T>>()
                .is_some_and(Sealed::enter);
            if !opened {
                entry.gate.leave(&self.readers, ticket);
                return Err(Error::SealFailed);
            }
            // A guard with a ticket for a sealed entry is counted in as
            // a reader of the sealed secret until it is dropped.
            Hold::Ticket(Some(ticket))
        };
        self.emit(EventKind::Read, &entry.name);
        Ok(hold)
    }

    /// Move the stored value out of the vault.
    fn take_stored(&self, entry: &Arc<Entry>, pin: &mut Option<Ticket>) -> Result<Stored, Error> {
        if entry.once && entry.used.swap(true, Ordering::SeqCst) {
            return Err(Error::NotFound);
        }
        let (taken, open) = match pin.take() {
            // Already inside as a reader: close the entry behind it and
            // leave with the value, unless someone else is inside too.
            Some(ticket) => {
                let _ = entry.gate.close(&self.readers);
                (entry.gate.leave_taking(&self.readers, ticket), true)
            }
            None => {
                let open = entry.gate.is_open();
                (entry.gate.take(&self.readers), open)
            }
        };
        self.unlink(entry);
        match taken {
            Some(stored) => Ok(stored),
            None if open => Err(Error::InUse),
            None => Err(Error::NotFound),
        }
    }
}

impl Drop for Shared {
    fn drop(&mut self) {
        // Threads that read by name may still remember entries. Close
        // them all, so every secret is wiped now and not when those
        // threads move on.
        for shard in self.shards.iter_mut() {
            let map = shard.get_mut().unwrap_or_else(PoisonError::into_inner);
            for (_, entry) in map.drain() {
                let _ = entry.gate.close(&self.readers);
            }
        }
    }
}

/// A set of named secrets that many threads can use at once.
///
/// A vault keeps secrets by name so the rest of a program can ask for
/// "the database password" without holding it. Each entry is a
/// [`Secret`], with all that brings, plus a lifetime:
///
/// | Lifetime | Made with | Ends |
/// |---|---|---|
/// | Process | [`insert`](Self::insert) | when removed, or with the vault |
/// | One-time | [`entry().once()`](EntryBuilder::once) | at its first use |
/// | Timed | [`entry().expires_in()`](EntryBuilder::expires_in) | when the time is up |
/// | Scoped | [`scoped`](Self::scoped) | when the returned [`Scope`] is dropped |
/// | Saved | [`entry().saved()`](EntryBuilder::saved) | as above; also written to the [`Store`] |
///
/// An entry can also be [private](EntryBuilder::private): it can be
/// matched against and used to derive keys, and never fetched. And the
/// few entries that warrant it can be kept
/// [sealed](EntryBuilder::sealed) or
/// [encrypted](EntryBuilder::encrypted) between reads.
///
/// ```
/// use vault_lib::Vault;
///
/// let vault = Vault::new();
/// vault.insert("db.password", "hunter2")?;
///
/// // Use it in place.
/// let length = vault.with("db.password", |password: &str| password.len())?;
/// assert_eq!(length, 7);
///
/// // Check a presented value without fetching the stored one.
/// assert!(vault.matches("db.password", "hunter2")?);
/// # Ok::<(), vault_lib::Error>(())
/// ```
///
/// # Threads
///
/// `Vault` is `Send` and `Sync`, and [`clone`](Clone::clone) gives
/// another handle to the same vault. Reading does not take a lock on the
/// secret. The first time a thread reads a name it finds the entry in
/// one of sixteen maps, under a shared lock; it then remembers the entry
/// (up to sixteen names per thread), and later reads of that name take
/// no lock and write to no memory another reader writes to. A
/// [`Handle`] skips the name altogether.
///
/// # When a secret goes away
///
/// Removing an entry, or its time running out, closes it to new readers
/// at once. The secret is wiped as soon as the last reader already
/// inside has finished, which for [`with`](Self::with) is when its
/// closure returns and for a [`Guard`] when the guard is dropped. Nothing
/// waits, so it is safe to remove an entry from inside a read of it.
#[derive(Clone)]
pub struct Vault {
    shared: Arc<Shared>,
}

impl fmt::Debug for Vault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Vault")
            .field("entries", &self.len())
            .finish_non_exhaustive()
    }
}

impl Default for Vault {
    fn default() -> Self {
        Self::new()
    }
}

impl Vault {
    /// An empty vault with the default clock, no observer and no store.
    ///
    /// ```
    /// let vault = vault_lib::Vault::new();
    /// assert!(vault.is_empty());
    /// ```
    #[must_use]
    pub fn new() -> Self {
        Self::builder().build()
    }

    /// Start a vault with a clock, an observer, a store or strict mode.
    ///
    /// ```
    /// use vault_lib::{Event, Vault};
    ///
    /// let vault = Vault::builder()
    ///     .observer(|event: &Event<'_>| println!("{:?} {}", event.kind, event.name))
    ///     .build();
    /// # let _ = vault;
    /// ```
    pub fn builder() -> VaultBuilder {
        VaultBuilder {
            clock: None,
            observer: None,
            store: None,
            kdf: None,
            cipher: None,
            strict: false,
        }
    }

    /// Add a secret that lives until it is removed.
    ///
    /// Text and bytes go in as they are; anything else goes in as a
    /// [`Secret`]. [`IntoEntry`] lists what is accepted. A `String` or
    /// `Vec<u8>` you pass has its buffer wiped.
    ///
    /// # Errors
    ///
    /// [`Error::AlreadyExists`] if the name is taken. In a
    /// [strict](VaultBuilder::strict) vault, [`Error::LockRefused`] or
    /// [`Error::LockUnsupported`] if the secret's memory is not locked.
    ///
    /// ```
    /// use vault_lib::Vault;
    ///
    /// let vault = Vault::new();
    /// vault.insert("api.token", "s3cr3t")?;
    /// vault.insert("signing.key", vec![7u8; 32])?;
    /// assert_eq!(vault.len(), 2);
    /// # Ok::<(), vault_lib::Error>(())
    /// ```
    pub fn insert(&self, name: &str, secret: impl IntoEntry) -> Result<(), Error> {
        self.entry(name).insert(secret)
    }

    /// Start an entry with options: one-time, timed, private, saved, or
    /// replacing what is there.
    ///
    /// ```
    /// use std::time::Duration;
    /// use vault_lib::Vault;
    ///
    /// let vault = Vault::new();
    /// vault
    ///     .entry("session.token")
    ///     .expires_in(Duration::from_secs(900))
    ///     .private()
    ///     .insert("7f3a9c")?;
    /// assert!(vault.matches("session.token", "7f3a9c")?);
    /// # Ok::<(), vault_lib::Error>(())
    /// ```
    pub fn entry<'a>(&'a self, name: &'a str) -> EntryBuilder<'a> {
        EntryBuilder {
            vault: self,
            name,
            private: false,
            once: false,
            saved: false,
            replace: false,
            ttl: None,
            keep: Keep::Plain,
        }
    }

    /// Add a secret that is removed when the returned [`Scope`] is
    /// dropped.
    ///
    /// # Errors
    ///
    /// As for [`insert`](Self::insert).
    ///
    /// ```
    /// use vault_lib::Vault;
    ///
    /// let vault = Vault::new();
    /// {
    ///     let _scope = vault.scoped("request.token", "abc")?;
    ///     assert!(vault.contains("request.token"));
    /// }
    /// assert!(!vault.contains("request.token"));
    /// # Ok::<(), vault_lib::Error>(())
    /// ```
    pub fn scoped(&self, name: &str, secret: impl IntoEntry) -> Result<Scope, Error> {
        self.entry(name).scoped(secret)
    }

    /// Use a secret in place.
    ///
    /// The type is the secret's value type: `str` for a
    /// [`SecretString`](crate::SecretString), `[u8]` for
    /// [`SecretBytes`], and so on. A one-time entry is used up.
    ///
    /// # Errors
    ///
    /// [`Error::NotFound`], [`Error::Expired`], [`Error::Private`], or
    /// [`Error::WrongType`] if the entry holds another type.
    ///
    /// ```
    /// use vault_lib::Vault;
    ///
    /// let vault = Vault::new();
    /// vault.insert("db.password", "hunter2")?;
    /// let first = vault.with("db.password", |p: &str| p.as_bytes()[0])?;
    /// assert_eq!(first, b'h');
    /// # Ok::<(), vault_lib::Error>(())
    /// ```
    pub fn with<T, R>(&self, name: &str, f: impl FnOnce(&T) -> R) -> Result<R, Error>
    where
        T: ?Sized + Wipe + 'static,
    {
        let shared = &*self.shared;
        let mut f = Some(f);
        shared.by_name(name, |entry, pin| shared.read(entry, pin, &mut f))
    }

    /// Borrow a secret for as long as the returned [`Guard`] lives.
    ///
    /// If the entry is removed meanwhile, the guard stays valid and the
    /// secret is wiped when the guard is dropped. A one-time entry is
    /// moved into the guard.
    ///
    /// # Errors
    ///
    /// As for [`with`](Self::with).
    ///
    /// ```
    /// use vault_lib::{ExposeSecret, Vault};
    ///
    /// let vault = Vault::new();
    /// vault.insert("db.password", "hunter2")?;
    /// let password = vault.get::<str>("db.password")?;
    /// assert_eq!(password.expose_secret(), "hunter2");
    /// # Ok::<(), vault_lib::Error>(())
    /// ```
    pub fn get<T>(&self, name: &str) -> Result<Guard<'_, T>, Error>
    where
        T: ?Sized + Wipe + 'static,
    {
        let shared = &*self.shared;
        let (hold, entry) = shared.resolve(name, |entry, pin| shared.hold::<T>(entry, pin))?;
        Ok(Guard {
            shared,
            entry: Held::Found(Some(entry)),
            hold,
            kind: PhantomData,
        })
    }

    /// Remove a secret and return it.
    ///
    /// # Errors
    ///
    /// As for [`with`](Self::with), and [`Error::InUse`] if another
    /// thread is reading the entry at that moment: the entry is removed
    /// all the same, and wiped when that reader finishes.
    ///
    /// ```
    /// use vault_lib::{ExposeSecret, Vault};
    ///
    /// let vault = Vault::new();
    /// vault.entry("reset.code").once().insert("481516")?;
    /// let code = vault.take::<str>("reset.code")?;
    /// assert_eq!(code.expose_secret(), "481516");
    /// assert!(!vault.contains("reset.code"));
    /// # Ok::<(), vault_lib::Error>(())
    /// ```
    pub fn take<T>(&self, name: &str) -> Result<Secret<T>, Error>
    where
        T: ?Sized + Wipe + 'static,
    {
        let shared = &*self.shared;
        let stored = shared.by_name(name, |entry, pin| {
            Shared::check_fetch::<T>(entry)?;
            shared.take_stored(entry, pin)
        })?;
        let secret = keep::into_secret::<T>(stored)?;
        shared.emit(EventKind::Read, name);
        Ok(secret)
    }

    /// Resolve a name once, to read the secret many times without
    /// looking it up again.
    ///
    /// # Errors
    ///
    /// As for [`with`](Self::with).
    ///
    /// ```
    /// use vault_lib::Vault;
    ///
    /// let vault = Vault::new();
    /// vault.insert("signing.key", vec![7u8; 32])?;
    /// let key = vault.handle::<[u8]>("signing.key")?;
    /// for _ in 0..3 {
    ///     let sum: u32 = key.with(|k| k.iter().map(|&b| u32::from(b)).sum())?;
    ///     assert_eq!(sum, 7 * 32);
    /// }
    /// # Ok::<(), vault_lib::Error>(())
    /// ```
    pub fn handle<T>(&self, name: &str) -> Result<Handle<T>, Error>
    where
        T: ?Sized + Wipe + 'static,
    {
        let ((), entry) = self
            .shared
            .resolve(name, |entry, _| Shared::check_fetch::<T>(entry))?;
        Ok(Handle {
            shared: Arc::clone(&self.shared),
            entry,
            kind: PhantomData,
        })
    }

    /// Compare a presented value with a stored one, without a
    /// data-dependent exit and without fetching the stored one.
    ///
    /// Works on entries holding text or bytes, private ones included. A
    /// match uses up a one-time entry; a failed attempt does not, and of
    /// two matches that arrive together only one is told `true`.
    ///
    /// This is for tokens and keys. Passwords belong in a password hash,
    /// checked by the hashing function.
    ///
    /// # Errors
    ///
    /// [`Error::NotFound`], [`Error::Expired`], or [`Error::NotBytes`]
    /// if the entry is not text or bytes.
    ///
    /// ```
    /// use vault_lib::Vault;
    ///
    /// let vault = Vault::new();
    /// vault.entry("api.token").private().insert("s3cr3t")?;
    /// assert!(vault.matches("api.token", "s3cr3t")?);
    /// assert!(!vault.matches("api.token", "guess")?);
    /// # Ok::<(), vault_lib::Error>(())
    /// ```
    pub fn matches(&self, name: &str, candidate: impl AsRef<[u8]>) -> Result<bool, Error> {
        let shared = &*self.shared;
        let candidate = candidate.as_ref();
        shared.by_name(name, |entry, pin| {
            let equal = shared.peek_bytes(entry, pin, |held| constant_time_eq(held, candidate))?;
            if !equal {
                shared.emit(EventKind::MatchFailed, name);
                return Ok(false);
            }
            if entry.once {
                // Only the first to claim a one-time entry has matched it.
                if entry.used.swap(true, Ordering::SeqCst) {
                    return Err(Error::NotFound);
                }
                let _ = shared.retire(entry);
            }
            Ok(true)
        })
    }

    /// Derive a key of `len` bytes from another entry and store it
    /// under `name`.
    ///
    /// `from` is the name of the entry to derive from, or a list of
    /// names. `label` says what the key is for. Shorthand for
    /// [`entry(name).derive(...)`](EntryBuilder::derive), which also
    /// takes the entry options and has the detail.
    ///
    /// # Errors
    ///
    /// As for [`EntryBuilder::derive`].
    ///
    /// ```
    /// use vault_lib::{Kdf, KdfError, Vault};
    ///
    /// // Stands in for HKDF so the example needs no other crate.
    /// struct NotARealKdf;
    /// impl Kdf for NotARealKdf {
    ///     fn derive(&self, secret: &[u8], label: &[u8], out: &mut [u8]) -> Result<(), KdfError> {
    ///         for (i, byte) in out.iter_mut().enumerate() {
    ///             *byte = secret[i % secret.len()] ^ label[i % label.len()];
    ///         }
    ///         Ok(())
    ///     }
    /// }
    ///
    /// let vault = Vault::builder().kdf(NotARealKdf).build();
    /// vault.entry("master.key").private().insert(vec![9u8; 32])?;
    /// vault.derive("cookie.key", "master.key", "cookie signing v1", 32)?;
    /// vault.derive("csrf.key", "master.key", "csrf tokens v1", 32)?;
    /// assert_eq!(vault.with("cookie.key", |key: &[u8]| key.len())?, 32);
    /// # Ok::<(), vault_lib::Error>(())
    /// ```
    pub fn derive(
        &self,
        name: &str,
        from: impl Sources,
        label: impl AsRef<[u8]>,
        len: usize,
    ) -> Result<(), Error> {
        self.entry(name).derive(from, label, len)
    }

    /// Remove an entry. `true` if it was there.
    ///
    /// The secret is wiped at once, or when the last reader already
    /// inside finishes. A saved entry stays in the store; see
    /// [`erase`](Self::erase).
    ///
    /// ```
    /// use vault_lib::Vault;
    ///
    /// let vault = Vault::new();
    /// vault.insert("api.token", "s3cr3t")?;
    /// assert!(vault.remove("api.token"));
    /// assert!(!vault.remove("api.token"));
    /// # Ok::<(), vault_lib::Error>(())
    /// ```
    pub fn remove(&self, name: &str) -> bool {
        let shared = &self.shared;
        let entry = shared
            .shard(name)
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(name);
        entry.is_some_and(|entry| entry.gate.close(&shared.readers))
    }

    /// Remove an entry from the vault and from the store.
    ///
    /// # Errors
    ///
    /// [`Error::NoStore`] if the vault has no store, [`Error::Store`] if
    /// the store failed. The entry is removed from the vault either way.
    pub fn erase(&self, name: &str) -> Result<(), Error> {
        let _ = self.remove(name);
        let store = self.shared.store.as_ref().ok_or(Error::NoStore)?;
        store.delete(name).map_err(|_| Error::Store)
    }

    /// Bring a saved secret back from the store, as [`SecretBytes`].
    ///
    /// It replaces any entry of that name. To bring it back with
    /// options, sealed or with a time limit say, use
    /// [`EntryBuilder::load`].
    ///
    /// # Errors
    ///
    /// [`Error::NoStore`], [`Error::Store`], or [`Error::NotFound`] if
    /// the store has nothing under that name.
    pub fn load(&self, name: &str) -> Result<(), Error> {
        self.entry(name).replace().load()
    }

    /// Whether a usable entry of that name exists.
    ///
    /// ```
    /// let vault = vault_lib::Vault::new();
    /// assert!(!vault.contains("nothing"));
    /// ```
    #[must_use]
    pub fn contains(&self, name: &str) -> bool {
        self.shared.by_name(name, |_, _| Ok(())).is_ok()
    }

    /// How many entries the vault holds. Entries whose time is up count
    /// until they are next touched or [purged](Self::purge_expired).
    #[must_use]
    pub fn len(&self) -> usize {
        self.shared
            .shards
            .iter()
            .map(|shard| shard.read().unwrap_or_else(PoisonError::into_inner).len())
            .sum()
    }

    /// Whether the vault holds no entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Remove every entry whose time is up, and return how many.
    ///
    /// An expired entry can never be read, but its secret stays in
    /// memory until something touches it. Call this now and then if
    /// expired secrets should not linger.
    ///
    /// ```
    /// let vault = vault_lib::Vault::new();
    /// assert_eq!(vault.purge_expired(), 0);
    /// ```
    pub fn purge_expired(&self) -> usize {
        let shared = &self.shared;
        let mut purged = 0;
        for shard in shared.shards.iter() {
            let expired: Vec<Arc<Entry>> = {
                let mut map = shard.write().unwrap_or_else(PoisonError::into_inner);
                let names: Vec<Arc<str>> = map
                    .values()
                    .filter(|entry| shared.is_expired(entry))
                    .map(|entry| Arc::clone(&entry.name))
                    .collect();
                names
                    .iter()
                    .filter_map(|name| map.remove(&**name))
                    .collect()
            };
            for entry in expired {
                if entry.gate.close(&shared.readers) {
                    shared.emit(EventKind::Expired, &entry.name);
                    purged += 1;
                }
            }
        }
        purged
    }

    /// Remove every entry.
    pub fn clear(&self) {
        let shared = &self.shared;
        for shard in shared.shards.iter() {
            let entries: Vec<Arc<Entry>> = {
                let mut map = shard.write().unwrap_or_else(PoisonError::into_inner);
                map.drain().map(|(_, entry)| entry).collect()
            };
            for entry in entries {
                let _ = entry.gate.close(&shared.readers);
            }
        }
    }
}

/// Settings for a new [`Vault`]. Made by [`Vault::builder`].
#[must_use]
pub struct VaultBuilder {
    clock: Option<Box<dyn Clock>>,
    observer: Option<Box<dyn Observer>>,
    store: Option<Box<dyn Store>>,
    kdf: Option<Box<dyn Kdf>>,
    cipher: Option<SharedCipher>,
    strict: bool,
}

/// The key derivation function of a vault that was not given one.
#[cfg(feature = "crypt-io")]
fn default_kdf() -> Option<Box<dyn Kdf>> {
    Some(Box::new(HkdfSha256))
}

/// The key derivation function of a vault that was not given one.
#[cfg(not(feature = "crypt-io"))]
fn default_kdf() -> Option<Box<dyn Kdf>> {
    None
}

impl fmt::Debug for VaultBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultBuilder")
            .field("strict", &self.strict)
            .finish_non_exhaustive()
    }
}

impl VaultBuilder {
    /// The clock timed entries are measured on. The default is the
    /// system's monotonic clock.
    ///
    /// ```
    /// use std::sync::atomic::{AtomicU64, Ordering};
    /// use std::sync::Arc;
    /// use std::time::Duration;
    /// use vault_lib::{Clock, Vault};
    ///
    /// // A clock a test can move.
    /// #[derive(Clone, Default)]
    /// struct Hand(Arc<AtomicU64>);
    /// impl Clock for Hand {
    ///     fn now(&self) -> Duration {
    ///         Duration::from_secs(self.0.load(Ordering::SeqCst))
    ///     }
    /// }
    ///
    /// let hand = Hand::default();
    /// let vault = Vault::builder().clock(hand.clone()).build();
    /// vault.entry("code").expires_in(Duration::from_secs(60)).insert("481516")?;
    /// assert!(vault.contains("code"));
    /// hand.0.store(61, Ordering::SeqCst);
    /// assert!(!vault.contains("code"));
    /// # Ok::<(), vault_lib::Error>(())
    /// ```
    pub fn clock(mut self, clock: impl Clock + 'static) -> Self {
        self.clock = Some(Box::new(clock));
        self
    }

    /// Who is told about reads, expiries, failed matches and refused
    /// locks. See [`Observer`].
    ///
    /// ```
    /// use std::sync::atomic::{AtomicUsize, Ordering};
    /// use std::sync::Arc;
    /// use vault_lib::{Event, EventKind, Vault};
    ///
    /// let failed = Arc::new(AtomicUsize::new(0));
    /// let count = Arc::clone(&failed);
    /// let vault = Vault::builder()
    ///     .observer(move |event: &Event<'_>| {
    ///         if event.kind == EventKind::MatchFailed {
    ///             count.fetch_add(1, Ordering::Relaxed);
    ///         }
    ///     })
    ///     .build();
    /// vault.insert("api.token", "s3cr3t")?;
    /// assert!(!vault.matches("api.token", "guess")?);
    /// assert_eq!(failed.load(Ordering::Relaxed), 1);
    /// # Ok::<(), vault_lib::Error>(())
    /// ```
    pub fn observer(mut self, observer: impl Observer + 'static) -> Self {
        self.observer = Some(Box::new(observer));
        self
    }

    /// Where [saved](EntryBuilder::saved) entries are written. See
    /// [`Store`].
    ///
    /// ```
    /// use std::collections::HashMap;
    /// use std::sync::Mutex;
    /// use vault_lib::{SecretBytes, Store, StoreError, Vault};
    ///
    /// // Stands in for a keychain or an encrypted file.
    /// #[derive(Default)]
    /// struct Memory(Mutex<HashMap<String, Vec<u8>>>);
    /// impl Store for Memory {
    ///     fn save(&self, name: &str, secret: &[u8]) -> Result<(), StoreError> {
    ///         self.0.lock().map_err(|_| StoreError)?.insert(name.into(), secret.to_vec());
    ///         Ok(())
    ///     }
    ///     fn load(&self, name: &str) -> Result<Option<SecretBytes>, StoreError> {
    ///         let map = self.0.lock().map_err(|_| StoreError)?;
    ///         Ok(map.get(name).map(|bytes| SecretBytes::from(bytes.as_slice())))
    ///     }
    ///     fn delete(&self, name: &str) -> Result<(), StoreError> {
    ///         self.0.lock().map_err(|_| StoreError)?.remove(name);
    ///         Ok(())
    ///     }
    /// }
    ///
    /// let vault = Vault::builder().store(Memory::default()).build();
    /// vault.entry("api.key").saved().insert(vec![7u8; 32])?;
    /// vault.remove("api.key");
    /// vault.load("api.key")?;
    /// assert!(vault.contains("api.key"));
    /// # Ok::<(), vault_lib::Error>(())
    /// ```
    pub fn store(mut self, store: impl Store + 'static) -> Self {
        self.store = Some(Box::new(store));
        self
    }

    /// The key derivation function [`derive`](Vault::derive) uses. See
    /// [`Kdf`].
    ///
    /// With the `crypt-io` feature a vault uses HKDF-SHA256 unless it
    /// is given another. Without that feature a vault has none until
    /// this is called, and `derive` returns [`Error::NoKdf`].
    ///
    /// ```
    /// use vault_lib::{Error, Kdf, KdfError, Vault};
    ///
    /// // Stands in for HKDF so the example needs no other crate.
    /// struct NotARealKdf;
    /// impl Kdf for NotARealKdf {
    ///     fn derive(&self, secret: &[u8], label: &[u8], out: &mut [u8]) -> Result<(), KdfError> {
    ///         for (i, byte) in out.iter_mut().enumerate() {
    ///             *byte = secret[i % secret.len()] ^ label[i % label.len()];
    ///         }
    ///         Ok(())
    ///     }
    /// }
    ///
    /// let vault = Vault::builder().kdf(NotARealKdf).build();
    /// vault.entry("master.key").private().insert(vec![9u8; 32])?;
    /// vault.derive("cookie.key", "master.key", "cookie signing v1", 32)?;
    /// assert!(vault.contains("cookie.key"));
    /// # Ok::<(), Error>(())
    /// ```
    pub fn kdf(mut self, kdf: impl Kdf + 'static) -> Self {
        self.kdf = Some(Box::new(kdf));
        self
    }

    /// The cipher [encrypted](EntryBuilder::encrypted) entries are kept
    /// under. See [`Cipher`], which shows one built on
    /// ChaCha20-Poly1305.
    ///
    /// The vault has no cipher of its own, and without this an
    /// encrypted entry is refused with [`Error::NoCipher`].
    ///
    /// ```
    /// use vault_lib::{Cipher, CipherError, Vault};
    ///
    /// // Stands in for an AEAD so the example needs no other crate.
    /// struct NotARealCipher;
    /// impl Cipher for NotARealCipher {
    ///     fn overhead(&self) -> usize {
    ///         0
    ///     }
    ///     fn seal(&self, plain: &[u8], sealed: &mut [u8]) -> Result<(), CipherError> {
    ///         for (out, byte) in sealed.iter_mut().zip(plain) {
    ///             *out = byte ^ 0x5a;
    ///         }
    ///         Ok(())
    ///     }
    ///     fn open(&self, sealed: &[u8], plain: &mut [u8]) -> Result<(), CipherError> {
    ///         self.seal(sealed, plain)
    ///     }
    /// }
    ///
    /// let vault = Vault::builder().cipher(NotARealCipher).build();
    /// vault.entry("card.number").encrypted().insert("4111 1111 1111 1111")?;
    /// assert_eq!(vault.with("card.number", |card: &str| card.len())?, 19);
    /// # Ok::<(), vault_lib::Error>(())
    /// ```
    pub fn cipher(mut self, cipher: impl Cipher + 'static) -> Self {
        self.cipher = Some(std::sync::Arc::new(cipher));
        self
    }

    /// Refuse any secret whose memory is not locked in RAM.
    ///
    /// ```
    /// use vault_lib::{Protection, Vault};
    ///
    /// let vault = Vault::builder().strict(true).build();
    /// match vault.insert("api.token", "s3cr3t") {
    ///     Ok(()) => assert!(Protection::supported().locked),
    ///     Err(refused) => println!("not stored: {refused}"),
    /// }
    /// ```
    pub fn strict(mut self, strict: bool) -> Self {
        self.strict = strict;
        self
    }

    /// Make the vault.
    ///
    /// ```
    /// let vault = vault_lib::Vault::builder().strict(false).build();
    /// assert!(vault.is_empty());
    /// ```
    #[must_use]
    pub fn build(self) -> Vault {
        let shards = (0..SHARDS).map(|_| RwLock::new(Map::new())).collect();
        Vault {
            shared: Arc::new(Shared {
                shards,
                readers: Readers::new(SLOTS),
                clock: self.clock.unwrap_or_else(|| Box::<Monotonic>::default()),
                observer: self.observer,
                store: self.store,
                kdf: self.kdf.or_else(default_kdf),
                cipher: self.cipher,
                strict: self.strict,
            }),
        }
    }
}

/// Options for one entry. Made by [`Vault::entry`], finished with
/// [`insert`](Self::insert), [`scoped`](Self::scoped),
/// [`derive`](Self::derive) or [`load`](Self::load).
#[must_use = "an entry is stored by `insert`, `scoped`, `derive` or `load`"]
#[derive(Debug)]
pub struct EntryBuilder<'a> {
    vault: &'a Vault,
    name: &'a str,
    private: bool,
    once: bool,
    saved: bool,
    replace: bool,
    ttl: Option<Duration>,
    keep: Keep,
}

/// A secret on its way into the vault, in the form it will be kept in.
struct Parcel {
    stored: Stored,
    kind: TypeId,
    bytes: Option<Bytes>,
    unpack: Unpack,
    /// What the system did for the memory the secret is read from.
    protection: Protection,
}

impl EntryBuilder<'_> {
    /// The entry can be used once: the first read, take or successful
    /// match removes it.
    ///
    /// ```
    /// use vault_lib::{Error, Vault};
    ///
    /// let vault = Vault::new();
    /// vault.entry("reset.code").once().insert("481516")?;
    /// assert!(vault.matches("reset.code", "481516")?);
    /// assert_eq!(vault.matches("reset.code", "481516"), Err(Error::NotFound));
    /// # Ok::<(), vault_lib::Error>(())
    /// ```
    pub fn once(mut self) -> Self {
        self.once = true;
        self
    }

    /// The entry stops being usable after `ttl`, measured on the
    /// vault's monotonic clock.
    ///
    /// ```
    /// use std::time::Duration;
    /// use vault_lib::Vault;
    ///
    /// let vault = Vault::new();
    /// vault.entry("session.token").expires_in(Duration::from_secs(900)).insert("7f3a9c")?;
    /// assert!(vault.contains("session.token"));
    /// # Ok::<(), vault_lib::Error>(())
    /// ```
    pub fn expires_in(mut self, ttl: Duration) -> Self {
        self.ttl = Some(ttl);
        self
    }

    /// The entry can never be fetched. It can be matched against with
    /// [`Vault::matches`] and used as a source in
    /// [`derive`](Self::derive), and nothing else.
    ///
    /// ```
    /// use vault_lib::{Error, Vault};
    ///
    /// let vault = Vault::new();
    /// vault.entry("master").private().insert("root key")?;
    /// let fetched = vault.with("master", |s: &str| s.len());
    /// assert_eq!(fetched, Err(Error::Private));
    /// # Ok::<(), vault_lib::Error>(())
    /// ```
    pub fn private(mut self) -> Self {
        self.private = true;
        self
    }

    /// Also write the secret to the vault's [`Store`], so
    /// [`Vault::load`] can bring it back later. Text and bytes only.
    ///
    /// If the store fails, the entry is not added. With
    /// [`replace`](Self::replace), a failed save leaves the old entry
    /// as it was.
    ///
    /// ```
    /// use vault_lib::{Error, Vault};
    ///
    /// // A vault with no store cannot save.
    /// let vault = Vault::new();
    /// let saved = vault.entry("api.key").saved().insert(vec![7u8; 32]);
    /// assert_eq!(saved, Err(Error::NoStore));
    /// ```
    ///
    /// [`VaultBuilder::store`] shows a vault with a store.
    pub fn saved(mut self) -> Self {
        self.saved = true;
        self
    }

    /// Keep the entry's secret sealed: alone in pages of its own that
    /// have no access at all between reads, as a [`Sealed`] secret is.
    ///
    /// A stray pointer or an over-read that lands on a sealed entry
    /// stops the process and gets nothing. Each read costs two system
    /// calls and the entry takes at least a page, so this is for the few
    /// entries that matter most: a master key, a signing key. Reading,
    /// matching and deriving work as for any entry. What is sealed is
    /// the value's own bytes; [`Sealed`] has the detail and the limits.
    ///
    /// # Errors
    ///
    /// Storing the entry fails with [`Error::SealUnsupported`] where
    /// the platform cannot take access away from memory, and with
    /// [`Error::SealFailed`] if the operating system refuses. On
    /// Windows a sealed page is not locked in RAM, so a
    /// [strict](VaultBuilder::strict) vault refuses a sealed entry
    /// there.
    ///
    /// ```
    /// use vault_lib::{Error, Vault};
    ///
    /// let vault = Vault::new();
    /// match vault.entry("root.key").sealed().insert(vec![0x42u8; 32]) {
    ///     Ok(()) => {
    ///         let first = vault.with("root.key", |key: &[u8]| key[0])?;
    ///         assert_eq!(first, 0x42);
    ///     }
    ///     // A platform that cannot seal says so and stores nothing.
    ///     Err(Error::SealUnsupported) => assert!(!vault.contains("root.key")),
    ///     Err(other) => return Err(other),
    /// }
    /// # Ok::<(), Error>(())
    /// ```
    pub fn sealed(mut self) -> Self {
        self.keep = Keep::Sealed;
        self
    }

    /// Keep the entry's secret encrypted under the vault's
    /// [cipher](VaultBuilder::cipher), and decrypt it only for the
    /// length of a read, as an [`Encrypted`](crate::Encrypted) secret
    /// is. Text and bytes only.
    ///
    /// Between reads the memory holds ciphertext, so a dump or a scan
    /// of the process finds nothing to use without the cipher's key.
    /// Each read is one pass of the cipher. A [`Guard`] from
    /// [`Vault::get`] holds a decrypted copy of its own, wiped when it
    /// is dropped.
    ///
    /// An entry is sealed or encrypted, not both: the option asked for
    /// last is the one used.
    ///
    /// # Errors
    ///
    /// Storing the entry fails with [`Error::NoCipher`] if the vault
    /// was not given a cipher, [`Error::NotBytes`] if the secret is not
    /// text or bytes, and [`Error::Cipher`] if the cipher fails.
    ///
    /// ```
    /// use vault_lib::{Error, Vault};
    ///
    /// // A vault with no cipher cannot encrypt.
    /// let vault = Vault::new();
    /// let stored = vault.entry("card.number").encrypted().insert("4111 1111 1111 1111");
    /// assert_eq!(stored, Err(Error::NoCipher));
    /// ```
    ///
    /// [`VaultBuilder::cipher`] shows a vault with a cipher.
    pub fn encrypted(mut self) -> Self {
        self.keep = Keep::Encrypted;
        self
    }

    /// Replace an entry of the same name instead of failing. Readers of
    /// the old value finish with the old value.
    ///
    /// ```
    /// use vault_lib::Vault;
    ///
    /// let vault = Vault::new();
    /// vault.insert("api.token", "old")?;
    /// vault.entry("api.token").replace().insert("new")?;
    /// assert!(vault.matches("api.token", "new")?);
    /// # Ok::<(), vault_lib::Error>(())
    /// ```
    pub fn replace(mut self) -> Self {
        self.replace = true;
        self
    }

    /// Store the secret.
    ///
    /// # Errors
    ///
    /// [`Error::AlreadyExists`] if the name is taken and
    /// [`replace`](Self::replace) was not asked for. In a strict vault,
    /// [`Error::LockRefused`] or [`Error::LockUnsupported`] if the
    /// secret is not locked. For a [saved](Self::saved) entry,
    /// [`Error::NoStore`], [`Error::NotBytes`] or [`Error::Store`].
    ///
    /// ```
    /// use vault_lib::{Secret, Vault};
    ///
    /// let vault = Vault::new();
    /// // Text and bytes as they are.
    /// vault.entry("reset.code").once().insert("481516")?;
    /// // Any other type as a `Secret`.
    /// vault.entry("pin").private().insert(Secret::from(4821u32))?;
    /// assert_eq!(vault.len(), 2);
    /// # Ok::<(), vault_lib::Error>(())
    /// ```
    pub fn insert(self, secret: impl IntoEntry) -> Result<(), Error> {
        let parcel = self.pack(secret)?;
        self.put(parcel).map(|_| ())
    }

    /// Store the secret and remove it when the returned [`Scope`] is
    /// dropped.
    ///
    /// # Errors
    ///
    /// As for [`insert`](Self::insert).
    ///
    /// ```
    /// use vault_lib::Vault;
    ///
    /// let vault = Vault::new();
    /// let scope = vault.entry("request.token").private().scoped("abc")?;
    /// assert!(vault.matches("request.token", "abc")?);
    /// drop(scope);
    /// assert!(!vault.contains("request.token"));
    /// # Ok::<(), vault_lib::Error>(())
    /// ```
    pub fn scoped(self, secret: impl IntoEntry) -> Result<Scope, Error> {
        let shared = Arc::clone(&self.vault.shared);
        let parcel = self.pack(secret)?;
        let entry = self.put(parcel)?;
        Ok(Scope { shared, entry })
    }

    /// Derive `len` bytes of key from other entries and store them as
    /// this entry.
    ///
    /// The sources must hold text or bytes and may be private, which is
    /// the usual arrangement: a private master key that nothing can
    /// fetch, and named keys derived from it. `label` says what the key
    /// is for; a different label gives an unrelated key. With several
    /// sources each one is prefixed with its length, so the same bytes
    /// split differently give a different key.
    ///
    /// `from` is one entry name, or a list of them:
    /// `derive("master.key", ...)` or `derive(["site.key", "user.key"], ...)`.
    ///
    /// The derivation itself is done by the vault's [`Kdf`], set with
    /// [`VaultBuilder::kdf`]. With the `crypt-io` feature that is
    /// HKDF-SHA256 unless you choose another.
    ///
    /// # Errors
    ///
    /// [`Error::NoKdf`] if the vault has no key derivation function,
    /// [`Error::NotFound`] if a source is missing (or `from` is empty),
    /// [`Error::NotBytes`] if one is not text or bytes, [`Error::Kdf`]
    /// if the function refuses, and the errors of
    /// [`insert`](Self::insert).
    ///
    /// ```
    /// use vault_lib::{Kdf, KdfError, Vault};
    ///
    /// // Stands in for HKDF so the example needs no other crate.
    /// struct NotARealKdf;
    /// impl Kdf for NotARealKdf {
    ///     fn derive(&self, secret: &[u8], label: &[u8], out: &mut [u8]) -> Result<(), KdfError> {
    ///         for (i, byte) in out.iter_mut().enumerate() {
    ///             *byte = secret[i % secret.len()] ^ label[i % label.len()];
    ///         }
    ///         Ok(())
    ///     }
    /// }
    ///
    /// let vault = Vault::builder().kdf(NotARealKdf).build();
    /// vault.entry("master").private().insert(vec![9u8; 32])?;
    /// // A derived key that is itself private and runs out in an hour.
    /// vault
    ///     .entry("cookie.key")
    ///     .private()
    ///     .expires_in(std::time::Duration::from_secs(3600))
    ///     .derive("master", "cookie signing v1", 32)?;
    /// assert!(vault.contains("cookie.key"));
    /// # Ok::<(), vault_lib::Error>(())
    /// ```
    pub fn derive(
        self,
        from: impl Sources,
        label: impl AsRef<[u8]>,
        len: usize,
    ) -> Result<(), Error> {
        let label = label.as_ref();
        from.names(|from| self.derive_from(from, label, len))
    }

    fn derive_from(self, from: &[&str], label: &[u8], len: usize) -> Result<(), Error> {
        let shared = &self.vault.shared;
        let kdf = shared.kdf.as_deref().ok_or(Error::NoKdf)?;
        let mut key = SecretBytes::zeroed(len);
        let out = key.expose_secret_mut();
        let mut sources = Vec::with_capacity(from.len());
        match from {
            [] => return Err(Error::NotFound),
            // One source is read where it lies.
            [name] => {
                let (derived, entry) = shared.resolve(name, |entry, pin| {
                    shared.peek_bytes(entry, pin, |source| kdf.derive(source, label, &mut *out))
                })?;
                derived.map_err(|_| Error::Kdf)?;
                sources.push(entry);
            }
            // Several are joined first, each behind its length, so that
            // no two sets of sources give the same input. The copies
            // and the joined input are secrets themselves.
            many => {
                let mut parts = Vec::with_capacity(many.len());
                let mut total = 0usize;
                for name in many {
                    let (part, entry) = shared.resolve(name, |entry, pin| {
                        shared.peek_bytes(entry, pin, |source| SecretBytes::from(source))
                    })?;
                    total = total
                        .saturating_add(part.expose_secret().len())
                        .saturating_add(8);
                    parts.push(part);
                    sources.push(entry);
                }
                let mut joined = SecretBytes::zeroed(total);
                let mut rest = joined.expose_secret_mut();
                for part in &parts {
                    let part = part.expose_secret();
                    let (length, after) = rest.split_at_mut(8);
                    let (body, after) = after.split_at_mut(part.len());
                    length.copy_from_slice(&(part.len() as u64).to_be_bytes());
                    body.copy_from_slice(part);
                    rest = after;
                }
                drop(parts);
                kdf.derive(joined.expose_secret(), label, out)
                    .map_err(|_| Error::Kdf)?;
            }
        }
        // A one-time source is used up by the derivation.
        for entry in &sources {
            if entry.once {
                if entry.used.swap(true, Ordering::SeqCst) {
                    return Err(Error::NotFound);
                }
                let _ = shared.retire(entry);
            }
        }
        let parcel = self.pack(key)?;
        self.put(parcel).map(|_| ())
    }

    /// Bring this entry's secret back from the vault's
    /// [store](VaultBuilder::store), as [`SecretBytes`], with the
    /// options chosen so far.
    ///
    /// The secret is in the store already, so [`saved`](Self::saved)
    /// changes nothing here.
    ///
    /// # Errors
    ///
    /// [`Error::NoStore`] if the vault has no store, [`Error::Store`]
    /// if the store failed, [`Error::NotFound`] if it has nothing under
    /// that name, and otherwise what [`insert`](Self::insert) returns.
    ///
    /// ```
    /// use vault_lib::{Error, SecretBytes, Store, StoreError, Vault};
    ///
    /// // Stands in for a keychain or a file: it has one secret.
    /// struct OneKey;
    /// impl Store for OneKey {
    ///     fn save(&self, _: &str, _: &[u8]) -> Result<(), StoreError> {
    ///         Ok(())
    ///     }
    ///     fn load(&self, name: &str) -> Result<Option<SecretBytes>, StoreError> {
    ///         Ok((name == "root.key").then(|| SecretBytes::from(vec![7u8; 32])))
    ///     }
    ///     fn delete(&self, _: &str) -> Result<(), StoreError> {
    ///         Ok(())
    ///     }
    /// }
    ///
    /// let vault = Vault::builder().store(OneKey).build();
    /// vault.entry("root.key").private().load()?;
    /// assert_eq!(vault.matches("root.key", [7u8; 32])?, true);
    /// assert_eq!(vault.entry("other.key").load(), Err(Error::NotFound));
    /// # Ok::<(), Error>(())
    /// ```
    pub fn load(mut self) -> Result<(), Error> {
        let store = self.vault.shared.store.as_ref().ok_or(Error::NoStore)?;
        let secret = store
            .load(self.name)
            .map_err(|_| Error::Store)?
            .ok_or(Error::NotFound)?;
        self.saved = false;
        let parcel = self.pack(secret)?;
        self.put(parcel).map(|_| ())
    }

    /// Put a secret in the form this entry asks for.
    fn pack<E: IntoEntry>(&self, secret: E) -> Result<Parcel, Error> {
        let kind = TypeId::of::<E::Value>();
        let bytes = bytes_of::<E::Value>();
        let unpack: Unpack = unpack_as::<E::Value>;
        match self.keep {
            Keep::Plain => {
                let secret = secret.into_secret();
                Ok(Parcel {
                    protection: secret.protection(),
                    stored: Box::new(secret),
                    kind,
                    bytes,
                    unpack,
                })
            }
            Keep::Sealed => {
                let sealed = secret.into_sealed()?;
                Ok(Parcel {
                    protection: sealed.protection(),
                    stored: Box::new(sealed),
                    kind,
                    bytes,
                    unpack,
                })
            }
            Keep::Encrypted => {
                // Into protected memory first, so that whatever is
                // refused below is wiped on the way out.
                let secret = secret.into_secret();
                let protection = secret.protection();
                let which = bytes.ok_or(Error::NotBytes)?;
                let cipher = self.vault.shared.cipher.clone().ok_or(Error::NoCipher)?;
                let plain = keep::into_bytes(which, Box::new(secret))?;
                Ok(Parcel {
                    // The memory each read decrypts into is of the same
                    // kind as the memory the secret came in.
                    protection,
                    stored: Box::new(Coded::new(plain, which, cipher)?),
                    kind,
                    bytes,
                    unpack,
                })
            }
        }
    }

    fn put(self, parcel: Parcel) -> Result<Arc<Entry>, Error> {
        let shared = &self.vault.shared;
        let name = self.name;
        let Parcel {
            stored,
            kind,
            bytes,
            unpack,
            protection,
        } = parcel;
        if !protection.locked {
            if shared.strict {
                shared.emit(EventKind::StrictRefused, name);
                return Err(if Protection::supported().locked {
                    Error::LockRefused
                } else {
                    Error::LockUnsupported
                });
            }
            // Where sealing a page is what unlocks it, a sealed entry
            // that is not locked is as asked for, not a failed lock.
            let by_design = self.keep == Keep::Sealed && !SEAL_KEEPS_LOCK;
            if Protection::supported().locked && !by_design {
                shared.emit(EventKind::LockFailed, name);
            }
        }
        let taken = |held: &Arc<Entry>| held.gate.is_open() && !shared.is_expired(held);
        if !self.replace && shared.lookup(name).is_some_and(|held| taken(&held)) {
            return Err(Error::AlreadyExists);
        }
        let saver = if self.saved {
            let store = shared.store.as_ref().ok_or(Error::NoStore)?;
            Some((store, bytes.ok_or(Error::NotBytes)?))
        } else {
            None
        };
        if let (Some((store, which)), true) = (&saver, self.replace) {
            // Replacing cannot fail on the name, so the store goes first
            // and a failed save leaves the old entry in place.
            keep::with_bytes(*which, &stored, |plain| store.save(name, plain))?
                .map_err(|_| Error::Store)?;
        }
        let deadline = self.ttl.map(|ttl| shared.clock.now().saturating_add(ttl));
        let entry = Arc::new(Entry {
            name: Arc::from(name),
            gate: Gate::new(stored),
            kind,
            bytes,
            keep: self.keep,
            view: match (self.keep, bytes) {
                (Keep::Plain, Some(Bytes::Text)) => Some(view_text as View),
                (Keep::Plain, Some(Bytes::Raw)) => Some(view_raw as View),
                _ => None,
            },
            unpack,
            private: self.private,
            once: self.once,
            used: AtomicBool::new(false),
            deadline,
        });
        let old = {
            let mut map = shared
                .shard(name)
                .write()
                .unwrap_or_else(PoisonError::into_inner);
            if !self.replace && map.get(name).is_some_and(taken) {
                return Err(Error::AlreadyExists);
            }
            map.insert(Arc::clone(&entry.name), Arc::clone(&entry))
        };
        if let Some(old) = old {
            let _ = old.gate.close(&shared.readers);
        }
        if let (Some((store, which)), false) = (&saver, self.replace) {
            // The name is ours now, so nothing else is written to the
            // store under it by a call that then loses the name.
            let saved = entry.gate.read(&shared.readers, hint(), |stored| {
                keep::with_bytes(*which, stored, |plain| store.save(name, plain))
            });
            match saved {
                Some(Ok(Ok(()))) | None => {}
                Some(Ok(Err(_))) => {
                    let _ = shared.retire(&entry);
                    return Err(Error::Store);
                }
                Some(Err(error)) => {
                    let _ = shared.retire(&entry);
                    return Err(error);
                }
            }
        }
        Ok(entry)
    }
}

mod private {
    /// Keeps [`IntoEntry`](super::IntoEntry) to this crate.
    pub trait Entrant {}

    /// Keeps [`Sources`](super::Sources) to this crate, and does its
    /// work.
    pub trait Names {
        /// Run `f` on the names.
        fn names<R>(&self, f: impl FnOnce(&[&str]) -> R) -> R;
    }
}

/// What a vault entry can be made from: what [`Vault::insert`],
/// [`Vault::scoped`] and their [`EntryBuilder`] forms accept.
///
/// | Pass | Read back as |
/// |---|---|
/// | `&str`, `String`, `Box<str>` | `str` |
/// | `Vec<u8>`, `Box<[u8]>`, `&[u8]`, `[u8; N]`, `&[u8; N]` | `[u8]` |
/// | [`SecretBuffer`] | `[u8]` |
/// | [`Secret<T>`] | `T` |
///
/// Text and bytes are the common case and need no wrapper. A `String`,
/// `Vec` or box you pass has its buffer wiped once the value has moved
/// in. A value passed by reference is copied, and so is an array, which
/// is `Copy`: the original is yours to deal with. For any other type,
/// or to keep a fixed-size array as an array, pass a [`Secret`].
///
/// The trait cannot be implemented outside the crate.
///
/// ```
/// use vault_lib::{Secret, Vault};
///
/// let vault = Vault::new();
/// vault.insert("db.password", "hunter2")?;
/// vault.insert("signing.key", [7u8; 32])?;
/// vault.insert("pin", Secret::from(4821u32))?;
///
/// assert_eq!(vault.with("db.password", |p: &str| p.len())?, 7);
/// assert_eq!(vault.with("signing.key", |k: &[u8]| k.len())?, 32);
/// assert_eq!(vault.with("pin", |pin: &u32| *pin)?, 4821);
/// # Ok::<(), vault_lib::Error>(())
/// ```
pub trait IntoEntry: private::Entrant {
    /// The type the entry is read back as.
    type Value: ?Sized + Wipe + Send + Sync + 'static;

    /// Move the value into protected memory.
    #[doc(hidden)]
    fn into_secret(self) -> Secret<Self::Value>;

    /// Move the value into sealed memory.
    #[doc(hidden)]
    fn into_sealed(self) -> Result<Sealed<Self::Value>, Error>;
}

impl<T: Wipe + Send + Sync + 'static> private::Entrant for Secret<T> {}
impl<T: Wipe + Send + Sync + 'static> IntoEntry for Secret<T> {
    type Value = T;

    fn into_secret(self) -> Secret<T> {
        self
    }

    fn into_sealed(self) -> Result<Sealed<T>, Error> {
        Sealed::from_secret(self)
    }
}

impl<T: Wipe + Send + Sync + 'static> private::Entrant for Secret<[T]> {}
impl<T: Wipe + Send + Sync + 'static> IntoEntry for Secret<[T]> {
    type Value = [T];

    fn into_secret(self) -> Secret<[T]> {
        self
    }

    fn into_sealed(self) -> Result<Sealed<[T]>, Error> {
        Sealed::from_secret_slice(self)
    }
}

impl private::Entrant for Secret<str> {}
impl IntoEntry for Secret<str> {
    type Value = str;

    fn into_secret(self) -> Secret<str> {
        self
    }

    fn into_sealed(self) -> Result<Sealed<str>, Error> {
        Sealed::from_secret_str(self)
    }
}

impl private::Entrant for SecretBuffer {}
impl IntoEntry for SecretBuffer {
    type Value = [u8];

    fn into_secret(self) -> SecretBytes {
        self.into_bytes()
    }

    fn into_sealed(self) -> Result<Sealed<[u8]>, Error> {
        Sealed::from_secret_slice(self.into_bytes())
    }
}

macro_rules! entry_from {
    ($($from:ty => $value:ty),* $(,)?) => {$(
        impl private::Entrant for $from {}
        impl IntoEntry for $from {
            type Value = $value;

            fn into_secret(self) -> Secret<$value> {
                Secret::from(self)
            }

            fn into_sealed(self) -> Result<Sealed<$value>, Error> {
                Sealed::new(self)
            }
        }
    )*};
}

entry_from! {
    &str => str,
    String => str,
    Box<str> => str,
    Vec<u8> => [u8],
    Box<[u8]> => [u8],
    &[u8] => [u8],
}

impl<const N: usize> private::Entrant for &[u8; N] {}
impl<const N: usize> IntoEntry for &[u8; N] {
    type Value = [u8];

    fn into_secret(self) -> SecretBytes {
        Secret::from(self.as_slice())
    }

    fn into_sealed(self) -> Result<Sealed<[u8]>, Error> {
        Sealed::new(self.as_slice())
    }
}

impl<const N: usize> private::Entrant for [u8; N] {}
impl<const N: usize> IntoEntry for [u8; N] {
    type Value = [u8];

    fn into_secret(mut self) -> SecretBytes {
        let secret = Secret::from(self.as_slice());
        // The array came by value, so this copy is ours to clear.
        wipe_bytes(&mut self);
        secret
    }

    fn into_sealed(mut self) -> Result<Sealed<[u8]>, Error> {
        let sealed = Sealed::new(self.as_slice());
        // The array came by value, so this copy is ours to clear.
        wipe_bytes(&mut self);
        sealed
    }
}

/// The entries a key is derived from: one name, or a list of names.
/// This is what [`Vault::derive`] and [`EntryBuilder::derive`] take as
/// `from`.
///
/// The trait cannot be implemented outside the crate.
///
/// ```
/// use vault_lib::{Kdf, KdfError, Vault};
///
/// // Stands in for HKDF so the example needs no other crate.
/// struct NotARealKdf;
/// impl Kdf for NotARealKdf {
///     fn derive(&self, secret: &[u8], label: &[u8], out: &mut [u8]) -> Result<(), KdfError> {
///         for (i, byte) in out.iter_mut().enumerate() {
///             *byte = secret[i % secret.len()] ^ label[i % label.len()];
///         }
///         Ok(())
///     }
/// }
///
/// let vault = Vault::builder().kdf(NotARealKdf).build();
/// vault.entry("site.key").private().insert(vec![1u8; 32])?;
/// vault.entry("user.key").private().insert(vec![2u8; 32])?;
///
/// // From one entry.
/// vault.derive("cookie.key", "site.key", "cookies v1", 32)?;
/// // From two, joined so that each keeps its own length.
/// vault.derive("session.key", ["site.key", "user.key"], "sessions v1", 32)?;
/// assert_eq!(vault.len(), 4);
/// # Ok::<(), vault_lib::Error>(())
/// ```
pub trait Sources: private::Names {}

impl Sources for &str {}
impl private::Names for &str {
    fn names<R>(&self, f: impl FnOnce(&[&str]) -> R) -> R {
        f(&[*self])
    }
}

impl Sources for &String {}
impl private::Names for &String {
    fn names<R>(&self, f: impl FnOnce(&[&str]) -> R) -> R {
        f(&[self.as_str()])
    }
}

impl Sources for &Vec<&str> {}
impl private::Names for &Vec<&str> {
    fn names<R>(&self, f: impl FnOnce(&[&str]) -> R) -> R {
        f(self.as_slice())
    }
}

impl Sources for &[&str] {}
impl private::Names for &[&str] {
    fn names<R>(&self, f: impl FnOnce(&[&str]) -> R) -> R {
        f(self)
    }
}

impl<const N: usize> Sources for &[&str; N] {}
impl<const N: usize> private::Names for &[&str; N] {
    fn names<R>(&self, f: impl FnOnce(&[&str]) -> R) -> R {
        f(self.as_slice())
    }
}

impl<const N: usize> Sources for [&str; N] {}
impl<const N: usize> private::Names for [&str; N] {
    fn names<R>(&self, f: impl FnOnce(&[&str]) -> R) -> R {
        f(self.as_slice())
    }
}

/// How a [`Guard`] keeps its secret alive.
enum Hold {
    /// Announced as a reader of an entry still in the vault. If the
    /// entry is sealed, also counted in as a reader of the sealed
    /// secret, which keeps its pages open.
    Ticket(Option<Ticket>),
    /// A plain secret of the guard's own: moved out of a one-time
    /// entry, or decrypted from an encrypted one.
    Owned(Stored),
}

/// Where a [`Guard`] has its entry from.
enum Held<'a> {
    /// Looked up by name. It goes back to the thread's memory of names
    /// when the guard is dropped, which is the only time this is `None`.
    Found(Option<Arc<Entry>>),
    /// Lent by a [`Handle`].
    Lent(&'a Arc<Entry>),
}

/// A secret borrowed from a [`Vault`]. Made by [`Vault::get`] and
/// [`Handle::get`].
///
/// Read it with [`expose_secret`](ExposeSecret::expose_secret). While a
/// guard lives its secret stays in memory, even if the entry is removed
/// or its time runs out, so hold one for as short a time as the work
/// allows. A guard borrows the vault or the handle it came from.
pub struct Guard<'a, T: ?Sized + Wipe + 'static> {
    shared: &'a Shared,
    entry: Held<'a>,
    hold: Hold,
    kind: PhantomData<fn() -> Box<T>>,
}

impl<T: ?Sized + Wipe + 'static> ExposeSecret<T> for Guard<'_, T> {
    fn expose_secret(&self) -> &T {
        let entry: &Entry = match &self.entry {
            Held::Found(Some(entry)) => entry,
            Held::Lent(entry) => entry,
            Held::Found(None) => broken_guard(),
        };
        let stored = match &self.hold {
            Hold::Owned(stored) => stored,
            Hold::Ticket(_) => {
                // SAFETY: the guard holds the ticket until it is
                // dropped, and the reference does not outlive the guard.
                let stored = unsafe { entry.gate.value() };
                if entry.keep == Keep::Sealed {
                    return unsealed::<T>(stored);
                }
                stored
            }
        };
        match stored.downcast_ref::<Secret<T>>() {
            Some(secret) => secret.expose_secret(),
            None => broken_guard(),
        }
    }
}

/// The value of a sealed entry, for a guard that is counted in as one
/// of its readers.
#[cold]
fn unsealed<T: ?Sized + Wipe + 'static>(stored: &Stored) -> &T {
    let sealed = stored.downcast_ref::<Sealed<T>>();
    // SAFETY: a guard with a ticket for a sealed entry was counted in
    // as a reader of the sealed secret when it was made and is counted
    // out when it is dropped, and the reference does not outlive it.
    match sealed.and_then(|sealed| unsafe { sealed.peek() }) {
        Some(value) => value,
        None => broken_guard(),
    }
}

/// Count a guard out as a reader of a sealed entry. Before the ticket
/// goes back, which is what keeps the sealed secret from being dropped
/// meanwhile.
#[cold]
fn reseal<T: ?Sized + Wipe + 'static>(entry: &Entry) {
    // SAFETY: the caller still holds its ticket.
    let stored = unsafe { entry.gate.value() };
    if let Some(sealed) = stored.downcast_ref::<Sealed<T>>() {
        // SAFETY: the guard was counted in when it was made, leaves
        // once, here, and hands out no reference that outlives it.
        unsafe { sealed.leave() };
    }
}

impl<T: ?Sized + Wipe + 'static> Drop for Guard<'_, T> {
    fn drop(&mut self) {
        let ticket = match &mut self.hold {
            Hold::Ticket(ticket) => ticket.take(),
            Hold::Owned(_) => None,
        };
        match &mut self.entry {
            Held::Found(found) => {
                if let Some(entry) = found.take() {
                    if let Some(ticket) = ticket {
                        if entry.keep == Keep::Sealed {
                            reseal::<T>(&entry);
                        }
                        entry.gate.leave(&self.shared.readers, ticket);
                    }
                    self.shared.remember(entry);
                }
            }
            Held::Lent(entry) => {
                if let Some(ticket) = ticket {
                    if entry.keep == Keep::Sealed {
                        reseal::<T>(entry);
                    }
                    entry.gate.leave(&self.shared.readers, ticket);
                }
            }
        }
    }
}

/// Always prints `[REDACTED]`.
impl<T: ?Sized + Wipe + 'static> fmt::Debug for Guard<'_, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// The type was checked when the guard was made, an entry's type never
/// changes, and a guard keeps its entry until it is dropped.
#[cold]
#[inline(never)]
fn broken_guard() -> ! {
    #[allow(clippy::panic)]
    {
        panic!("vault-lib: a vault guard lost its secret")
    }
}

/// A resolved name: reads one vault entry without looking it up again.
/// Made by [`Vault::handle`].
///
/// Reading through a handle touches no lock and no memory another
/// thread writes to, so many threads can read the same secret without
/// slowing each other down. Keep the handle and call
/// [`with`](Self::with) each time.
///
/// A handle follows one entry. Once that entry is removed, replaced or
/// out of time, the handle returns an error; get a new one for the new
/// entry.
pub struct Handle<T: ?Sized + Wipe + 'static> {
    shared: Arc<Shared>,
    entry: Arc<Entry>,
    kind: PhantomData<fn() -> Box<T>>,
}

impl<T: ?Sized + Wipe + 'static> Handle<T> {
    /// Use the secret in place.
    ///
    /// # Errors
    ///
    /// [`Error::NotFound`] once the entry has been removed or replaced,
    /// [`Error::Expired`] once its time is up.
    #[inline]
    pub fn with<R>(&self, f: impl FnOnce(&T) -> R) -> Result<R, Error> {
        self.shared.check_deadline(&self.entry)?;
        self.shared.read(&self.entry, &mut None, &mut Some(f))
    }

    /// Borrow the secret for as long as the returned [`Guard`] lives.
    ///
    /// # Errors
    ///
    /// As for [`with`](Self::with).
    pub fn get(&self) -> Result<Guard<'_, T>, Error> {
        let shared = &*self.shared;
        shared.check_deadline(&self.entry)?;
        let hold = shared.hold::<T>(&self.entry, &mut None)?;
        Ok(Guard {
            shared,
            entry: Held::Lent(&self.entry),
            hold,
            kind: PhantomData,
        })
    }

    /// Whether the entry can still be read.
    #[must_use]
    pub fn is_live(&self) -> bool {
        self.entry.gate.is_open() && !self.shared.is_expired(&self.entry)
    }
}

impl<T: ?Sized + Wipe + 'static> Clone for Handle<T> {
    fn clone(&self) -> Self {
        Self {
            shared: Arc::clone(&self.shared),
            entry: Arc::clone(&self.entry),
            kind: PhantomData,
        }
    }
}

impl<T: ?Sized + Wipe + 'static> fmt::Debug for Handle<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Handle")
            .field("name", &&*self.entry.name)
            .finish_non_exhaustive()
    }
}

/// Removes its entry from the vault when dropped. Made by
/// [`Vault::scoped`].
#[must_use = "the entry is removed as soon as the scope is dropped"]
pub struct Scope {
    shared: Arc<Shared>,
    entry: Arc<Entry>,
}

impl Scope {
    /// The entry's name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.entry.name
    }
}

impl Drop for Scope {
    fn drop(&mut self) {
        let _ = self.shared.retire(&self.entry);
    }
}

impl fmt::Debug for Scope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Scope").field("name", &self.name()).finish()
    }
}
