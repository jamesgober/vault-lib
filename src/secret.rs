//! The secret container and the traits that go with it.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::convert::Infallible;
use core::fmt;
use core::str::FromStr;

use crate::ct::constant_time_eq;
use crate::mem::{How, SecureBox};
use crate::wipe::Wipe;
use crate::{Error, Protection};

/// A value that is kept out of sight.
///
/// A `Secret<T>` owns one `T` at a fixed place in memory.
///
/// - It prints as `[REDACTED]` and has no `Display`, `PartialEq`,
///   `Hash` or `Deref`, so the value cannot end up in a log line or a
///   comparison by accident.
/// - Reading takes a call that is easy to search for:
///   [`expose_secret`](ExposeSecret::expose_secret), or [`with`](Self::with)
///   to use the value in place.
/// - On drop the value is wiped ([`Wipe`]), dropped, and its storage is
///   zeroed.
/// - Moving a `Secret` moves a pointer. The value itself never moves, so
///   no copy is left behind.
/// - With the `std` feature the storage is locked in RAM, left out of
///   crash dumps and kept out of forked children, where the operating
///   system allows it. [`protection`](Self::protection) reports what was
///   done, and [`strict`](Self::strict) refuses to store a value that
///   could not be locked.
///
/// # Making one
///
/// ```
/// use vault_lib::{ExposeSecret, Secret, SecretBytes, SecretString};
///
/// let password = SecretString::from("hunter2");
/// let key = Secret::from([0x2Au8; 32]);
/// let token = SecretBytes::from(vec![1, 2, 3, 4]);
///
/// assert_eq!(format!("{password:?}"), "[REDACTED]");
/// assert_eq!(password.expose_secret(), "hunter2");
/// assert_eq!(key.expose_secret()[0], 0x2A);
/// assert!(token.matches([1, 2, 3, 4]));
/// ```
///
/// `From` takes the value itself, a `Box` of it, a `String` or `&str`
/// for a [`SecretString`], and a `Vec`, boxed slice or slice for a
/// [`SecretSlice`]. A `String` or `Vec` you pass in has its buffer wiped
/// before it is freed.
///
/// # What is protected
///
/// The protections cover the bytes of `T` itself. For `str`, slices,
/// arrays and structs of plain fields that is everything. For a type
/// that points somewhere else, such as `Secret<String>` or a struct with
/// a `Vec` in it, the pointed-to data is wiped on drop through [`Wipe`]
/// but lives in ordinary heap memory. Prefer [`SecretString`] and
/// [`SecretSlice`] over `Secret<String>` and `Secret<Vec<T>>`.
///
/// See the crate documentation for what no library can protect against.
pub struct Secret<T: ?Sized + Wipe> {
    inner: SecureBox<T>,
}

/// The name `secrecy` uses for [`Secret`].
///
/// ```
/// use vault_lib::{ExposeSecret, SecretBox};
///
/// let key: SecretBox<[u8; 4]> = SecretBox::new(Box::new([1, 2, 3, 4]));
/// assert_eq!(key.expose_secret(), &[1, 2, 3, 4]);
/// ```
pub type SecretBox<T> = Secret<T>;

/// Secret text.
///
/// ```
/// use vault_lib::{ExposeSecret, SecretString};
///
/// let password = SecretString::from(String::from("hunter2"));
/// assert_eq!(password.expose_secret().len(), 7);
/// ```
pub type SecretString = Secret<str>;

/// A secret run of values.
///
/// ```
/// use vault_lib::{ExposeSecret, SecretSlice};
///
/// let words: SecretSlice<u32> = vec![1, 2, 3].into();
/// assert_eq!(words.expose_secret(), &[1, 2, 3]);
/// ```
pub type SecretSlice<T> = Secret<[T]>;

/// Secret bytes.
///
/// ```
/// use vault_lib::{ExposeSecretMut, SecretBytes};
///
/// // Fill a key in place, so it never exists anywhere else.
/// let mut key = SecretBytes::zeroed(32);
/// key.expose_secret_mut().fill(0x11);
/// assert!(key.matches([0x11; 32]));
/// ```
pub type SecretBytes = Secret<[u8]>;

/// Read access to a secret.
///
/// This is the one way to get at the value by reference, named so that a
/// search for `expose_secret` finds every place a secret is read.
///
/// ```
/// use vault_lib::{ExposeSecret, SecretString};
///
/// let password = SecretString::from("hunter2");
/// let length = password.expose_secret().len();
/// assert_eq!(length, 7);
/// ```
pub trait ExposeSecret<S: ?Sized> {
    /// Borrow the secret value.
    fn expose_secret(&self) -> &S;
}

/// Write access to a secret.
///
/// ```
/// use vault_lib::{ExposeSecret, ExposeSecretMut, Secret};
///
/// let mut counter = Secret::from(41u64);
/// *counter.expose_secret_mut() += 1;
/// assert_eq!(*counter.expose_secret(), 42);
/// ```
pub trait ExposeSecretMut<S: ?Sized> {
    /// Borrow the secret value mutably.
    fn expose_secret_mut(&mut self) -> &mut S;
}

/// Marks a type whose secrets may be cloned.
///
/// A [`Secret`] is `Clone` only when its value's type says so, because
/// every copy of a secret is one more place it can leak from. The crate
/// marks the integer types and arrays of them. [`SecretString`] and
/// slices of cloneable values are `Clone` as well.
///
/// ```
/// use vault_lib::{CloneableSecret, ExposeSecret, Secret, Wipe};
///
/// #[derive(Clone)]
/// struct ApiKey([u8; 16]);
///
/// impl Wipe for ApiKey {
///     fn wipe(&mut self) {
///         self.0.wipe();
///     }
/// }
/// impl CloneableSecret for ApiKey {}
///
/// let key = Secret::from(ApiKey([7; 16]));
/// let copy = key.clone();
/// assert_eq!(copy.expose_secret().0, [7; 16]);
/// ```
pub trait CloneableSecret: Clone + Wipe {}

macro_rules! cloneable {
    ($($ty:ty),* $(,)?) => {$( impl CloneableSecret for $ty {} )*};
}

cloneable!(u8, u16, u32, u64, u128, usize, i8, i16, i32, i64, i128, isize);

impl<T: CloneableSecret, const N: usize> CloneableSecret for [T; N] {}

mod sealed {
    use crate::mem::{How, SecureBox};
    use crate::wipe::Wipe;
    use crate::Error;

    /// Moves a value into protected storage.
    pub trait Stash<T: ?Sized + Wipe> {
        /// On failure the value is wiped and dropped.
        fn stash(self, how: How) -> Result<SecureBox<T>, Error>;
    }
}

/// A value a [`Secret<T>`] can be made from.
///
/// It is implemented for:
///
/// | From | Makes |
/// |---|---|
/// | `T`, `Box<T>` | `Secret<T>` |
/// | `String`, `&str`, `Box<str>` | [`SecretString`] |
/// | `Vec<T>`, `Box<[T]>`, `&[T]` (cloned) | [`SecretSlice<T>`] |
///
/// The trait cannot be implemented outside the crate. It is the bound on
/// [`Secret::strict`], which accepts the same values `Secret::from` does.
///
/// ```
/// use vault_lib::{IntoSecret, Secret, SecretString};
///
/// fn store_locked<V: IntoSecret<str>>(value: V) -> Option<SecretString> {
///     Secret::strict(value).ok()
/// }
///
/// let a = store_locked("from a str");
/// let b = store_locked(String::from("from a String"));
/// # let _ = (a, b);
/// ```
pub trait IntoSecret<T: ?Sized + Wipe>: sealed::Stash<T> {}

impl<T: ?Sized + Wipe, V: sealed::Stash<T>> IntoSecret<T> for V {}

impl<T: Wipe> sealed::Stash<T> for T {
    fn stash(self, how: How) -> Result<SecureBox<T>, Error> {
        SecureBox::new(self, how)
    }
}

impl<T: Wipe> sealed::Stash<T> for Box<T> {
    fn stash(self, how: How) -> Result<SecureBox<T>, Error> {
        SecureBox::from_box(self, how)
    }
}

impl sealed::Stash<str> for String {
    fn stash(self, how: How) -> Result<SecureBox<str>, Error> {
        SecureBox::from_string(self, how)
    }
}

impl sealed::Stash<str> for &str {
    fn stash(self, how: How) -> Result<SecureBox<str>, Error> {
        SecureBox::from_str(self, how)
    }
}

impl sealed::Stash<str> for Box<str> {
    fn stash(self, how: How) -> Result<SecureBox<str>, Error> {
        SecureBox::from_string(String::from(self), how)
    }
}

impl<T: Wipe> sealed::Stash<[T]> for Vec<T> {
    fn stash(self, how: How) -> Result<SecureBox<[T]>, Error> {
        SecureBox::from_vec(self, how)
    }
}

impl<T: Wipe> sealed::Stash<[T]> for Box<[T]> {
    fn stash(self, how: How) -> Result<SecureBox<[T]>, Error> {
        SecureBox::from_vec(Vec::from(self), how)
    }
}

impl<T: Wipe + Clone> sealed::Stash<[T]> for &[T] {
    fn stash(self, how: How) -> Result<SecureBox<[T]>, Error> {
        SecureBox::from_slice(self, how)
    }
}

impl<T: ?Sized + Wipe> Secret<T> {
    /// Store a value without insisting on a lock. This cannot be
    /// refused.
    fn store<V: IntoSecret<T>>(value: V) -> Self {
        match value.stash(How::PLAIN) {
            Ok(inner) => Self { inner },
            Err(_) => never_refused(),
        }
    }
}

/// Stores the value. This never fails: if the operating system will not
/// lock the memory, the secret is stored without the lock and
/// [`Secret::protection`] says so.
impl<T: Wipe> From<T> for Secret<T> {
    fn from(value: T) -> Self {
        Self::store(value)
    }
}

/// Moves the value out of the box and wipes the box's memory.
impl<T: Wipe> From<Box<T>> for Secret<T> {
    fn from(value: Box<T>) -> Self {
        Self::store(value)
    }
}

/// Moves the text in and wipes the string's buffer.
impl From<String> for Secret<str> {
    fn from(value: String) -> Self {
        Self::store(value)
    }
}

/// Copies the text in. The original is the caller's to deal with.
impl From<&str> for Secret<str> {
    fn from(value: &str) -> Self {
        Self::store(value)
    }
}

/// Moves the text in and wipes the box's memory.
impl From<Box<str>> for Secret<str> {
    fn from(value: Box<str>) -> Self {
        Self::store(value)
    }
}

/// Moves the elements in and wipes the vector's buffer, spare capacity
/// included.
impl<T: Wipe> From<Vec<T>> for Secret<[T]> {
    fn from(value: Vec<T>) -> Self {
        Self::store(value)
    }
}

/// Moves the elements in and wipes the box's memory.
impl<T: Wipe> From<Box<[T]>> for Secret<[T]> {
    fn from(value: Box<[T]>) -> Self {
        Self::store(value)
    }
}

/// Clones the elements in. The originals are the caller's to deal with.
impl<T: Wipe + Clone> From<&[T]> for Secret<[T]> {
    fn from(value: &[T]) -> Self {
        Self::store(value)
    }
}

/// Text is bytes: the same as [`into_bytes`](Secret::into_bytes), with
/// no copy made.
///
/// ```
/// use vault_lib::{ExposeSecret, SecretBytes, SecretString};
///
/// let raw = SecretBytes::from(SecretString::from("hunter2"));
/// assert_eq!(raw.expose_secret(), b"hunter2");
/// ```
impl From<Secret<str>> for Secret<[u8]> {
    fn from(value: Secret<str>) -> Self {
        value.into_bytes()
    }
}

/// A non-strict request has no failure path below it; allocation failure
/// aborts as it does for `Box`.
#[cold]
#[inline(never)]
fn never_refused() -> ! {
    #[allow(clippy::panic)]
    {
        panic!("vault-lib: a non-strict store was refused")
    }
}

impl<T: ?Sized + Wipe> Secret<T> {
    /// Store a boxed value, as `secrecy::SecretBox::new` does.
    ///
    /// The value is moved out of the box into the secret's own storage
    /// and the box's memory is wiped before it is freed. For a value that
    /// is not boxed, use [`Secret::from`].
    ///
    /// ```
    /// use vault_lib::{ExposeSecret, Secret, SecretString};
    ///
    /// let key = Secret::new(Box::new([9u8; 32]));
    /// let name: SecretString = Secret::new("ada".into());
    /// assert_eq!(key.expose_secret().len(), 32);
    /// assert_eq!(name.expose_secret(), "ada");
    /// ```
    #[must_use]
    pub fn new(boxed: Box<T>) -> Self
    where
        Box<T>: IntoSecret<T>,
    {
        Self::store(boxed)
    }

    /// Store a value only if its memory can be locked in RAM.
    ///
    /// # Errors
    ///
    /// [`Error::LockRefused`] if the operating system refused the lock,
    /// which usually means the limit on locked memory was reached.
    /// [`Error::LockUnsupported`] if this platform or build cannot lock
    /// memory at all. Either way the value is wiped and dropped, not
    /// stored.
    ///
    /// ```
    /// use vault_lib::{Error, Protection, SecretString};
    ///
    /// match SecretString::strict("hunter2") {
    ///     Ok(password) => assert!(password.protection().locked),
    ///     Err(Error::LockUnsupported) => assert!(!Protection::supported().locked),
    ///     Err(other) => println!("not stored: {other}"),
    /// }
    /// ```
    pub fn strict<V: IntoSecret<T>>(value: V) -> Result<Self, Error> {
        value.stash(How::STRICT).map(|inner| Self { inner })
    }

    /// Use the value in place.
    ///
    /// The closure gets a reference and whatever it returns is passed
    /// on. Nothing has to leave the secret unless the closure copies it
    /// out.
    ///
    /// ```
    /// use vault_lib::SecretString;
    ///
    /// let password = SecretString::from("hunter2");
    /// let long_enough = password.with(|p| p.len() >= 7);
    /// assert!(long_enough);
    /// ```
    #[inline]
    pub fn with<R>(&self, f: impl FnOnce(&T) -> R) -> R {
        f(self.inner.get())
    }

    /// Change the value in place.
    ///
    /// ```
    /// use vault_lib::{ExposeSecret, Secret};
    ///
    /// let mut key = Secret::from([0u8; 4]);
    /// key.with_mut(|k| k.copy_from_slice(&[1, 2, 3, 4]));
    /// assert_eq!(key.expose_secret(), &[1, 2, 3, 4]);
    /// ```
    #[inline]
    pub fn with_mut<R>(&mut self, f: impl FnOnce(&mut T) -> R) -> R {
        f(self.inner.get_mut())
    }

    /// What the operating system did for this secret's memory.
    ///
    /// The answer is looked up, not remembered, so it is right in a
    /// forked child too. Without the `std` feature, and on a platform
    /// the crate has no backend for, nothing is locked and this says so.
    ///
    /// ```
    /// use vault_lib::{Protection, Secret};
    ///
    /// let key = Secret::from([0u8; 32]);
    /// let got = key.protection();
    /// assert!(got.locked || !Protection::supported().locked || !got.is_complete());
    /// ```
    #[must_use]
    pub fn protection(&self) -> Protection {
        self.inner.protection()
    }

    /// The storage, for the containers built on it.
    #[cfg(feature = "std")]
    pub(crate) fn into_inner(self) -> SecureBox<T> {
        self.inner
    }

    /// A secret over storage that already holds its value.
    #[cfg(feature = "std")]
    pub(crate) fn from_inner(inner: SecureBox<T>) -> Self {
        Self { inner }
    }
}

impl<T: Wipe> Secret<T> {
    /// Build the value in place, starting from `T::default()`.
    ///
    /// The value is created inside the secret and the closure fills it
    /// in, so it never sits on the stack.
    ///
    /// ```
    /// use vault_lib::{ExposeSecret, Secret};
    ///
    /// let key = Secret::<[u8; 32]>::init_with_mut(|k| k.fill(0x5A));
    /// assert_eq!(key.expose_secret()[31], 0x5A);
    /// ```
    #[must_use]
    pub fn init_with_mut(ctr: impl FnOnce(&mut T)) -> Self
    where
        T: Default,
    {
        let mut secret = Self::from(T::default());
        ctr(secret.inner.get_mut());
        secret
    }

    /// Store the value a closure returns.
    ///
    /// ```
    /// use vault_lib::{ExposeSecret, Secret};
    ///
    /// let pin = Secret::init_with(|| 1234u32);
    /// assert_eq!(*pin.expose_secret(), 1234);
    /// ```
    #[must_use]
    pub fn init_with(ctr: impl FnOnce() -> T) -> Self {
        Self::from(ctr())
    }

    /// Store the value a fallible closure returns.
    ///
    /// # Errors
    ///
    /// Whatever the closure returns as an error.
    ///
    /// ```
    /// use vault_lib::{ExposeSecret, Secret};
    ///
    /// let port: Result<Secret<u16>, _> = Secret::try_init_with(|| "8080".parse::<u16>());
    /// assert_eq!(*port.unwrap().expose_secret(), 8080);
    /// ```
    pub fn try_init_with<E>(ctr: impl FnOnce() -> Result<T, E>) -> Result<Self, E> {
        ctr().map(Self::from)
    }
}

impl<T: ?Sized + Wipe + AsRef<[u8]>> Secret<T> {
    /// Compare with a candidate without a data-dependent exit.
    ///
    /// Use this to check a presented token, key or MAC tag against the
    /// one you hold. `Secret` has no `==` on purpose: an ordinary
    /// comparison stops at the first byte that differs, and the time it
    /// takes tells an attacker how much of a guess was right. See
    /// [`constant_time_eq`](crate::constant_time_eq) for what is and is not hidden.
    ///
    /// ```
    /// use vault_lib::SecretString;
    ///
    /// let token = SecretString::from("s3cr3t-token");
    /// assert!(token.matches("s3cr3t-token"));
    /// assert!(!token.matches("s3cr3t-tokeN"));
    /// ```
    #[must_use]
    pub fn matches(&self, candidate: impl AsRef<[u8]>) -> bool {
        constant_time_eq(self.inner.get().as_ref(), candidate.as_ref())
    }
}

impl Secret<[u8]> {
    /// `len` zero bytes, ready to be filled in place.
    ///
    /// ```
    /// use vault_lib::{ExposeSecret, ExposeSecretMut, SecretBytes};
    ///
    /// let mut key = SecretBytes::zeroed(32);
    /// // A real program would fill this from its random source.
    /// key.expose_secret_mut()[0] = 1;
    /// assert_eq!(key.expose_secret().len(), 32);
    /// ```
    #[must_use]
    pub fn zeroed(len: usize) -> Self {
        match SecureBox::<[u8]>::zeroed(len, How::PLAIN) {
            Ok(inner) => Self { inner },
            Err(_) => never_refused(),
        }
    }

    /// Turn the bytes into text without copying them.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidUtf8`] if the bytes are not valid UTF-8. The
    /// secret is wiped and dropped in that case.
    ///
    /// ```
    /// use vault_lib::{ExposeSecret, SecretBytes};
    ///
    /// let raw = SecretBytes::from(b"hunter2".to_vec());
    /// let text = raw.into_string().unwrap();
    /// assert_eq!(text.expose_secret(), "hunter2");
    /// ```
    pub fn into_string(self) -> Result<SecretString, Error> {
        if core::str::from_utf8(self.inner.get()).is_err() {
            return Err(Error::InvalidUtf8);
        }
        Ok(Secret {
            inner: self.inner.into_str_unchecked(),
        })
    }
}

impl Secret<str> {
    /// Turn the text into bytes without copying it.
    ///
    /// ```
    /// use vault_lib::{ExposeSecret, SecretString};
    ///
    /// let text = SecretString::from("hunter2");
    /// let raw = text.into_bytes();
    /// assert_eq!(raw.expose_secret(), b"hunter2");
    /// ```
    #[must_use]
    pub fn into_bytes(self) -> SecretBytes {
        Secret {
            inner: self.inner.into_bytes(),
        }
    }
}

impl<T: ?Sized + Wipe> ExposeSecret<T> for Secret<T> {
    #[inline]
    fn expose_secret(&self) -> &T {
        self.inner.get()
    }
}

impl<T: ?Sized + Wipe> ExposeSecretMut<T> for Secret<T> {
    #[inline]
    fn expose_secret_mut(&mut self) -> &mut T {
        self.inner.get_mut()
    }
}

/// Always prints `[REDACTED]`.
impl<T: ?Sized + Wipe> fmt::Debug for Secret<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// Wipes the value where it is. The secret stays usable and holds
/// whatever [`Wipe`] leaves behind: zeros for plain data, an empty
/// `String` or `Vec`.
impl<T: ?Sized + Wipe> Wipe for Secret<T> {
    fn wipe(&mut self) {
        self.inner.get_mut().wipe();
    }
}

impl<T: CloneableSecret> Clone for Secret<T> {
    fn clone(&self) -> Self {
        Self::from(self.inner.get().clone())
    }
}

impl Clone for Secret<str> {
    fn clone(&self) -> Self {
        Self::from(self.inner.get())
    }
}

impl<T: CloneableSecret> Clone for Secret<[T]> {
    fn clone(&self) -> Self {
        Self::from(self.inner.get())
    }
}

impl<T: Wipe + Default> Default for Secret<T> {
    fn default() -> Self {
        Self::from(T::default())
    }
}

impl Default for Secret<str> {
    fn default() -> Self {
        Self::from("")
    }
}

impl<T: Wipe> Default for Secret<[T]> {
    fn default() -> Self {
        Self::from(Vec::new())
    }
}

/// Parses any text into a [`SecretString`], which makes it usable as an
/// argument type in command-line parsers.
impl FromStr for Secret<str> {
    type Err = Infallible;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(Self::from(s))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mem::spy;
    use alloc::format;
    use alloc::string::ToString;
    use alloc::vec;

    #[test]
    fn test_secret_debug_is_redacted_for_every_shape() {
        assert_eq!(format!("{:?}", Secret::from(7u8)), "[REDACTED]");
        assert_eq!(format!("{:?}", SecretString::from("hunter2")), "[REDACTED]");
        assert_eq!(
            format!("{:#?}", SecretBytes::from(vec![1, 2, 3])),
            "[REDACTED]"
        );

        #[derive(Debug)]
        #[allow(dead_code)]
        struct Config {
            user: &'static str,
            password: SecretString,
        }
        let shown = format!(
            "{:?}",
            Config {
                user: "ada",
                password: "hunter2".into()
            }
        );
        assert!(!shown.contains("hunter2"));
        assert!(shown.contains("[REDACTED]"));
    }

    #[test]
    fn test_secret_from_each_source_holds_the_value() {
        assert_eq!(Secret::from([1u8, 2]).expose_secret(), &[1, 2]);
        assert_eq!(Secret::<u32>::from(Box::new(5u32)).expose_secret(), &5);
        assert_eq!(SecretString::from("a").expose_secret(), "a");
        assert_eq!(SecretString::from("b".to_string()).expose_secret(), "b");
        assert_eq!(
            SecretString::from(Box::<str>::from("c")).expose_secret(),
            "c"
        );
        assert_eq!(SecretBytes::from(vec![1, 2]).expose_secret(), &[1, 2]);
        assert_eq!(
            SecretBytes::from(vec![3].into_boxed_slice()).expose_secret(),
            &[3]
        );
        assert_eq!(SecretBytes::from(&[4u8, 5][..]).expose_secret(), &[4, 5]);
    }

    #[test]
    fn test_secret_new_takes_a_box_like_secrecy() {
        let key: SecretBox<[u8; 3]> = SecretBox::new(Box::new([1, 2, 3]));
        assert_eq!(key.expose_secret(), &[1, 2, 3]);
        let text: SecretString = SecretBox::new("abc".into());
        assert_eq!(text.expose_secret(), "abc");
        let slice: SecretSlice<u16> = SecretBox::new(vec![1u16, 2].into());
        assert_eq!(slice.expose_secret(), &[1, 2]);
    }

    #[test]
    fn test_secret_drop_zeroes_storage() {
        let secret = SecretString::from("correct horse battery staple");
        drop(secret);
        let released = spy::take().unwrap();
        assert_eq!(released.len(), 28);
        assert!(released.iter().all(|&b| b == 0));
    }

    #[test]
    fn test_secret_with_and_with_mut_use_the_value_in_place() {
        let mut secret = Secret::from([1u8, 2, 3]);
        assert_eq!(
            secret.with(|v| v.iter().map(|&b| u32::from(b)).sum::<u32>()),
            6
        );
        secret.with_mut(|v| v[0] = 9);
        assert_eq!(secret.expose_secret(), &[9, 2, 3]);
        *secret.expose_secret_mut() = [0, 0, 0];
        assert_eq!(secret.expose_secret(), &[0, 0, 0]);
    }

    #[test]
    fn test_secret_init_constructors() {
        let a = Secret::<[u8; 8]>::init_with_mut(|k| k[7] = 1);
        assert_eq!(a.expose_secret(), &[0, 0, 0, 0, 0, 0, 0, 1]);
        let b = Secret::init_with(|| 77u8);
        assert_eq!(*b.expose_secret(), 77);
        let ok: Result<Secret<u8>, ()> = Secret::try_init_with(|| Ok(1));
        assert_eq!(*ok.unwrap().expose_secret(), 1);
        let err: Result<Secret<u8>, &str> = Secret::try_init_with(|| Err("no"));
        assert_eq!(err.unwrap_err(), "no");
    }

    #[test]
    fn test_secret_matches_only_equal_bytes() {
        let token = SecretString::from("token-123");
        assert!(token.matches("token-123"));
        assert!(token.matches(b"token-123"));
        assert!(!token.matches("token-124"));
        assert!(!token.matches("token-12"));
        assert!(!token.matches(""));
        let key = Secret::from([5u8; 16]);
        assert!(key.matches([5u8; 16]));
        assert!(!key.matches([5u8; 15]));
    }

    #[test]
    fn test_secret_clone_is_a_separate_copy() {
        let a = Secret::from([1u8; 4]);
        let mut b = a.clone();
        b.expose_secret_mut()[0] = 2;
        assert_eq!(a.expose_secret(), &[1; 4]);
        assert_eq!(b.expose_secret(), &[2, 1, 1, 1]);

        let s = SecretString::from("abc");
        assert_eq!(s.clone().expose_secret(), "abc");
        let v = SecretBytes::from(vec![1, 2]);
        assert_eq!(v.clone().expose_secret(), &[1, 2]);
    }

    #[test]
    fn test_secret_default_is_empty_or_zero() {
        assert_eq!(*Secret::<u32>::default().expose_secret(), 0);
        assert_eq!(SecretString::default().expose_secret(), "");
        assert_eq!(SecretBytes::default().expose_secret().len(), 0);
    }

    #[test]
    fn test_secret_wipe_clears_in_place() {
        let mut key = Secret::from([9u8; 8]);
        key.wipe();
        assert_eq!(key.expose_secret(), &[0; 8]);
        let mut text = SecretString::from("abc");
        text.wipe();
        assert_eq!(text.expose_secret(), "\0\0\0");
    }

    #[test]
    fn test_secret_bytes_and_string_convert_both_ways() {
        let text = SecretBytes::from(b"abc".to_vec()).into_string().unwrap();
        assert_eq!(text.expose_secret(), "abc");
        assert_eq!(text.into_bytes().expose_secret(), b"abc");
        let bad = SecretBytes::from(vec![0xFF, 0xFE]).into_string();
        assert_eq!(bad.unwrap_err(), Error::InvalidUtf8);
    }

    #[test]
    fn test_secret_from_str_parses() {
        let parsed: SecretString = "abc".parse().unwrap();
        assert_eq!(parsed.expose_secret(), "abc");
    }

    #[test]
    fn test_secret_strict_is_locked_or_refused() {
        match Secret::strict([1u8; 32]) {
            Ok(secret) => {
                assert!(secret.protection().locked);
                assert_eq!(secret.expose_secret(), &[1; 32]);
            }
            Err(error) => {
                assert!(matches!(error, Error::LockRefused | Error::LockUnsupported));
            }
        }
    }

    #[test]
    fn test_secret_zero_sized_and_empty_values_work() {
        let unit = Secret::from(());
        assert_eq!(unit.expose_secret(), &());
        let empty = SecretString::from("");
        assert!(empty.matches(""));
        assert_eq!(Secret::strict(()).is_ok(), Protection::supported().locked);
        if let Ok(strict) = SecretString::strict("") {
            assert!(strict.protection().locked);
        }
    }

    #[test]
    fn test_secret_is_send_and_sync() {
        fn check<T: Send + Sync>() {}
        check::<Secret<[u8; 32]>>();
        check::<SecretString>();
        check::<SecretBytes>();
    }

    #[test]
    fn test_secret_is_pointer_sized_plus_a_tag() {
        use core::mem::size_of;
        assert!(size_of::<Secret<[u8; 4096]>>() <= 2 * size_of::<usize>());
        assert!(size_of::<SecretString>() <= 3 * size_of::<usize>());
    }
}
