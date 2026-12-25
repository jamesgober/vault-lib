//! A secret that cannot be read between reads.

use core::fmt;

use crate::mem::seal::SealBox;
use crate::mem::{How, SecureBox};
use crate::secret::{IntoSecret, Secret};
use crate::wipe::Wipe;
use crate::{Error, Protection};

/// A sealed string. See [`Sealed`].
pub type SealedString = Sealed<str>;

/// Sealed bytes. See [`Sealed`].
pub type SealedBytes = Sealed<[u8]>;

/// A secret whose memory is unreadable except while it is being read.
///
/// A [`Secret`](crate::Secret) can be read by anything in the process
/// that has its address: a stray pointer, a buffer over-read, a bug in
/// another library. A `Sealed` secret lives alone in pages of its own,
/// and between reads those pages have no access at all, so touching
/// them stops the process instead of leaking the value. [`with`] opens
/// the pages for reading, runs your closure, and closes them again.
///
/// This costs two system calls per read and at least one page of memory
/// per secret. Use it for the few secrets that are read rarely and
/// matter most: a signing key, a master key.
///
/// ```
/// use vault_lib::{Error, Sealed};
///
/// match Sealed::new([0x42u8; 32]) {
///     Ok(key) => {
///         let first = key.with(|key| key[0])?;
///         assert_eq!(first, 0x42);
///         assert!(key.is_sealed());
///     }
///     // A platform that cannot take access away says so.
///     Err(Error::SealUnsupported) => {}
///     Err(other) => return Err(other),
/// }
/// # Ok::<(), Error>(())
/// ```
///
/// # What it covers
///
/// Sealing works on Linux, Android, Apple systems and Windows. Elsewhere
/// [`new`] returns [`Error::SealUnsupported`]; it never stores a value
/// it cannot seal. Everything a `Secret` gets applies as well: redacted
/// `Debug`, wiped on drop, left out of crash dumps, guard pages.
///
/// What is sealed is the value's own bytes. A value that owns other
/// memory, such as a struct with a `Vec` in it, keeps that memory
/// outside the sealed pages; store keys as arrays, text or bytes.
///
/// On Windows, taking access away from a page also unlocks it from RAM,
/// so a sealed secret there can be written to the page file while it is
/// sealed. [`protection`] reports `locked: false` for it.
///
/// The value is readable for as long as a read lasts, by every thread
/// in the process, and if several threads read at once the pages close
/// when the last one finishes. Sealing does not hide a secret from a
/// debugger or from the kernel.
///
/// [`with`]: Self::with
/// [`new`]: Self::new
/// [`protection`]: Self::protection
pub struct Sealed<T: ?Sized + Wipe> {
    inner: SealBox<T>,
}

impl<T: ?Sized + Wipe> Sealed<T> {
    /// Store a value and seal it.
    ///
    /// Accepts what [`Secret::from`](crate::Secret) accepts: a value, a
    /// `Box`, a `String` or `&str` for [`SealedString`], a `Vec` or
    /// slice for [`SealedBytes`].
    ///
    /// # Errors
    ///
    /// [`Error::SealUnsupported`] if this platform or build cannot take
    /// access away from memory, and [`Error::SealFailed`] if it can but
    /// the operating system refused this time. Either way the value is
    /// wiped and dropped.
    ///
    /// ```
    /// use vault_lib::{SealedBytes, SealedString};
    ///
    /// if let Ok(password) = SealedString::new("hunter2") {
    ///     assert_eq!(password.with(|p| p.len()), Ok(7));
    /// }
    /// if let Ok(key) = SealedBytes::new(vec![7u8; 32]) {
    ///     assert_eq!(key.with(|k| k.len()), Ok(32));
    /// }
    /// ```
    pub fn new<V: IntoSecret<T>>(value: V) -> Result<Self, Error> {
        Self::close(value.stash(How::ALONE)?)
    }

    /// Seal a value that has pages of its own.
    fn close(stored: SecureBox<T>) -> Result<Self, Error> {
        match SealBox::new(stored) {
            Some(inner) => Ok(Self { inner }),
            None if Protection::supported().guard_pages => Err(Error::SealFailed),
            None => Err(Error::SealUnsupported),
        }
    }

    /// Open the secret for good and return it as an ordinary
    /// [`Secret`]. Nothing is copied: the secret stays in the pages it
    /// has, which keep full access from here on. Where sealing a page
    /// undoes its lock, as on Windows, the lock is taken again.
    ///
    /// The way back is [`Sealed::try_from`].
    ///
    /// # Errors
    ///
    /// [`Error::SealFailed`] if the operating system would not open the
    /// pages. The secret is wiped and dropped in that case.
    ///
    /// ```
    /// use vault_lib::{ExposeSecret, Sealed};
    ///
    /// if let Ok(key) = Sealed::new([0x2Au8; 32]) {
    ///     let key = key.into_secret()?;
    ///     assert_eq!(key.expose_secret()[0], 0x2A);
    /// }
    /// # Ok::<(), vault_lib::Error>(())
    /// ```
    pub fn into_secret(self) -> Result<Secret<T>, Error> {
        self.inner
            .into_inner()
            .map(Secret::from_inner)
            .ok_or(Error::SealFailed)
    }

    /// Keep the secret open for reading until [`leave`](Self::leave).
    /// `false` if the system would not open the pages.
    pub(crate) fn enter(&self) -> bool {
        self.inner.enter()
    }

    /// End what [`enter`](Self::enter) began.
    ///
    /// # Safety
    ///
    /// Once for each `enter` that returned `true`, and no reference
    /// from [`peek`](Self::peek) may be used afterwards.
    pub(crate) unsafe fn leave(&self) {
        // SAFETY: the caller's contract is the same as the callee's.
        unsafe { self.inner.leave() }
    }

    /// The value, between [`enter`](Self::enter) and
    /// [`leave`](Self::leave).
    ///
    /// # Safety
    ///
    /// Only after an `enter` that returned `true`, and the reference
    /// must not be used after the matching `leave`.
    pub(crate) unsafe fn peek(&self) -> Option<&T> {
        // SAFETY: the caller's contract is the same as the callee's.
        unsafe { self.inner.peek() }
    }

    /// Open the secret for reading, run `f` on it, and seal it again.
    ///
    /// The secret is sealed again even if `f` panics. A read inside a
    /// read is fine, and so are reads from several threads at once: the
    /// pages close when the last one ends.
    ///
    /// # Errors
    ///
    /// [`Error::SealFailed`] if the operating system would not open the
    /// pages.
    ///
    /// ```
    /// use vault_lib::Sealed;
    ///
    /// if let Ok(key) = Sealed::new([1u8, 2, 3, 4]) {
    ///     let sum: u32 = key.with(|key| key.iter().map(|&b| u32::from(b)).sum())?;
    ///     assert_eq!(sum, 10);
    /// }
    /// # Ok::<(), vault_lib::Error>(())
    /// ```
    pub fn with<R>(&self, f: impl FnOnce(&T) -> R) -> Result<R, Error> {
        self.inner.with(f).ok_or(Error::SealFailed)
    }

    /// Open the secret for writing, run `f` on it, and seal it again.
    ///
    /// # Errors
    ///
    /// [`Error::SealFailed`] if the operating system would not open the
    /// pages.
    ///
    /// ```
    /// use vault_lib::Sealed;
    ///
    /// if let Ok(mut key) = Sealed::new([0u8; 32]) {
    ///     key.with_mut(|key| key.fill(0x11))?; // fill from your random source
    ///     assert_eq!(key.with(|key| key[31]), Ok(0x11));
    /// }
    /// # Ok::<(), vault_lib::Error>(())
    /// ```
    pub fn with_mut<R>(&mut self, f: impl FnOnce(&mut T) -> R) -> Result<R, Error> {
        self.inner.with_mut(f).ok_or(Error::SealFailed)
    }

    /// Whether the secret is sealed right now.
    ///
    /// It is, except while a read is going on, and in the case that the
    /// operating system refused to close the pages after one. That
    /// should not happen; this is how to find out if it did.
    #[must_use]
    pub fn is_sealed(&self) -> bool {
        self.inner.is_sealed()
    }

    /// What the operating system did for this secret, apart from
    /// sealing it.
    ///
    /// On Windows `locked` is `false`: a page with no access cannot stay
    /// locked in RAM there.
    #[must_use]
    pub fn protection(&self) -> Protection {
        self.inner.protection()
    }
}

impl<T: Wipe> Sealed<T> {
    /// Seal a secret that is already stored. Its value moves to pages
    /// of its own and nothing is left where it was.
    pub(crate) fn from_secret(secret: Secret<T>) -> Result<Self, Error> {
        Self::close(secret.into_inner().rehome(How::ALONE)?)
    }
}

impl<T: Wipe> Sealed<[T]> {
    /// As [`Sealed::from_secret`], for a slice.
    pub(crate) fn from_secret_slice(secret: Secret<[T]>) -> Result<Self, Error> {
        Self::close(secret.into_inner().rehome_slice(How::ALONE)?)
    }
}

impl Sealed<str> {
    /// As [`Sealed::from_secret`], for text.
    pub(crate) fn from_secret_str(secret: Secret<str>) -> Result<Self, Error> {
        Self::close(secret.into_inner().rehome_str(How::ALONE)?)
    }
}

/// Seal a secret that is already stored. Its value moves to pages of
/// its own and the memory it leaves is zeroed, so no second copy is
/// made on the way.
///
/// The errors are those of [`Sealed::new`], and the secret is wiped and
/// dropped if there is one.
///
/// ```
/// use vault_lib::{Error, Sealed, Secret};
///
/// let key = Secret::from([0x2Au8; 32]);
/// match Sealed::try_from(key) {
///     Ok(key) => assert_eq!(key.with(|key| key[0])?, 0x2A),
///     // Not every platform can take access away from memory.
///     Err(Error::SealUnsupported) => {}
///     Err(other) => return Err(other),
/// }
/// # Ok::<(), Error>(())
/// ```
impl<T: Wipe> TryFrom<Secret<T>> for Sealed<T> {
    type Error = Error;

    fn try_from(secret: Secret<T>) -> Result<Self, Error> {
        Self::from_secret(secret)
    }
}

/// As for a single value: the slice moves to pages of its own.
///
/// ```
/// use vault_lib::{Sealed, SecretBytes};
///
/// let key = SecretBytes::from(vec![7u8; 32]);
/// if let Ok(key) = Sealed::try_from(key) {
///     assert_eq!(key.with(|key| key.len()), Ok(32));
/// }
/// ```
impl<T: Wipe> TryFrom<Secret<[T]>> for Sealed<[T]> {
    type Error = Error;

    fn try_from(secret: Secret<[T]>) -> Result<Self, Error> {
        Self::from_secret_slice(secret)
    }
}

/// As for a single value: the text moves to pages of its own.
///
/// ```
/// use vault_lib::{Sealed, SecretString};
///
/// let password = SecretString::from("hunter2");
/// if let Ok(password) = Sealed::try_from(password) {
///     assert_eq!(password.with(|password| password.len()), Ok(7));
/// }
/// ```
impl TryFrom<Secret<str>> for Sealed<str> {
    type Error = Error;

    fn try_from(secret: Secret<str>) -> Result<Self, Error> {
        Self::from_secret_str(secret)
    }
}

/// Always prints `[REDACTED]`.
impl<T: ?Sized + Wipe> fmt::Debug for Sealed<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use crate::secret::{ExposeSecret, ExposeSecretMut, SecretBytes, SecretString};
    use alloc::vec;

    fn sealing() -> bool {
        Sealed::new([0u8; 4]).is_ok()
    }

    #[test]
    fn test_sealed_from_a_stored_secret_keeps_the_value() {
        if !sealing() {
            return;
        }
        let key = Sealed::from_secret(Secret::from([7u8; 32])).unwrap();
        assert_eq!(key.with(|key| *key), Ok([7u8; 32]));
        assert!(key.is_sealed());
        let text = Sealed::from_secret_str(SecretString::from("hunter2")).unwrap();
        assert_eq!(text.with(str::len), Ok(7));
        let bytes = Sealed::from_secret_slice(SecretBytes::from(vec![1u8, 2, 3])).unwrap();
        assert_eq!(bytes.with(<[u8]>::to_vec), Ok(vec![1, 2, 3]));
    }

    #[test]
    fn test_sealed_into_secret_opens_it_for_good() {
        if !sealing() {
            return;
        }
        let plain = Secret::from([7u8; 32]);
        let locked = plain.protection().locked;
        let sealed = Sealed::from_secret(plain).unwrap();
        let mut back = sealed.into_secret().unwrap();
        assert_eq!(back.expose_secret(), &[7u8; 32]);
        // Readable and writable again, with no read going on.
        back.expose_secret_mut()[0] = 9;
        assert_eq!(back.expose_secret()[0], 9);
        // A lock that sealing undid is taken again, so the report is
        // the one a secret in pages of its own gets.
        let alone = SecureBox::new([0u8; 32], How::ALONE).unwrap();
        assert_eq!(back.protection().locked, alone.protection().locked);
        let _ = locked;
    }

    #[test]
    fn test_sealed_enter_keeps_it_open_until_leave() {
        if !sealing() {
            return;
        }
        let key = Sealed::new([5u8; 16]).unwrap();
        assert!(key.enter());
        assert!(!key.is_sealed());
        // SAFETY: counted in above, and left below after the last use.
        let value = unsafe { key.peek() }.unwrap();
        assert_eq!(value, &[5u8; 16]);
        // A read inside finds the pages open and leaves them open.
        assert_eq!(key.with(|key| key[0]), Ok(5));
        assert!(!key.is_sealed());
        assert_eq!(value[15], 5);
        // SAFETY: the one `enter` above, and `value` is not used again.
        unsafe { key.leave() };
        assert!(key.is_sealed());
    }
}
