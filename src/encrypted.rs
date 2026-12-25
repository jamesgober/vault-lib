//! A secret that is kept encrypted while nothing is reading it.

use alloc::boxed::Box;
use alloc::vec;
use core::fmt;
use std::sync::{Mutex, MutexGuard, TryLockError};

use crate::secret::{ExposeSecret, ExposeSecretMut, SecretBytes};
use crate::wipe::wipe_bytes;
use crate::Error;

/// An authenticated cipher, for [`Encrypted`].
///
/// `vault-lib` has no cryptography of its own, so the cipher is yours to
/// supply. Use an AEAD such as ChaCha20-Poly1305 or AES-256-GCM. The
/// cipher holds its own key, which should itself live in a
/// [`Secret`](crate::Secret).
///
/// [`seal`](Self::seal) is called once, when the secret is stored, and
/// [`open`](Self::open) once per read. `open` is given protected memory
/// to decrypt into; a cipher that decrypts somewhere else first and
/// copies the result in leaves a copy of the secret wherever that was.
///
/// With the `chacha20poly1305` (0.10) and `getrandom` (0.3) crates an
/// implementation is a few lines:
///
/// ```ignore
/// use chacha20poly1305::{aead::AeadInPlace, ChaCha20Poly1305, KeyInit};
/// use vault_lib::{Cipher, CipherError, ExposeSecret, Secret};
///
/// struct ChaCha(Secret<[u8; 32]>);
///
/// impl Cipher for ChaCha {
///     fn overhead(&self) -> usize {
///         12 + 16 // nonce and tag
///     }
///
///     fn seal(&self, plain: &[u8], sealed: &mut [u8]) -> Result<(), CipherError> {
///         let (body, rest) = sealed.split_at_mut(plain.len());
///         let (nonce, tag) = rest.split_at_mut(12);
///         getrandom::fill(nonce).map_err(|_| CipherError)?;
///         body.copy_from_slice(plain);
///         let cipher = ChaCha20Poly1305::new(self.0.expose_secret().into());
///         let made = cipher
///             .encrypt_in_place_detached((&*nonce).into(), b"", body)
///             .map_err(|_| CipherError)?;
///         tag.copy_from_slice(&made);
///         Ok(())
///     }
///
///     fn open(&self, sealed: &[u8], plain: &mut [u8]) -> Result<(), CipherError> {
///         let (body, rest) = sealed.split_at(plain.len());
///         let (nonce, tag) = rest.split_at(12);
///         plain.copy_from_slice(body);
///         let cipher = ChaCha20Poly1305::new(self.0.expose_secret().into());
///         cipher
///             .decrypt_in_place_detached(nonce.into(), b"", plain, tag.into())
///             .map_err(|_| CipherError)
///     }
/// }
/// ```
pub trait Cipher: Send + Sync {
    /// How many bytes longer the encrypted form is than the secret: the
    /// nonce and the tag.
    fn overhead(&self) -> usize;

    /// Encrypt `plain` into `sealed`, which is
    /// [`overhead`](Self::overhead) bytes longer.
    ///
    /// # Errors
    ///
    /// [`CipherError`] if the secret could not be encrypted.
    fn seal(&self, plain: &[u8], sealed: &mut [u8]) -> Result<(), CipherError>;

    /// Decrypt `sealed` into `plain`, which is
    /// [`overhead`](Self::overhead) bytes shorter, checking that it is
    /// what [`seal`](Self::seal) produced.
    ///
    /// # Errors
    ///
    /// [`CipherError`] if the check fails.
    fn open(&self, sealed: &[u8], plain: &mut [u8]) -> Result<(), CipherError>;
}

macro_rules! cipher_through {
    ($($pointer:ty),*) => {$(
        /// A cipher behind a pointer is a cipher, so one can be shared
        /// between several secrets.
        impl<C: Cipher + ?Sized> Cipher for $pointer {
            fn overhead(&self) -> usize {
                (**self).overhead()
            }

            fn seal(&self, plain: &[u8], sealed: &mut [u8]) -> Result<(), CipherError> {
                (**self).seal(plain, sealed)
            }

            fn open(&self, sealed: &[u8], plain: &mut [u8]) -> Result<(), CipherError> {
                (**self).open(sealed, plain)
            }
        }
    )*};
}

cipher_through!(&C, Box<C>, std::sync::Arc<C>);

/// A [`Cipher`] could not encrypt or decrypt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CipherError;

impl fmt::Display for CipherError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the cipher failed")
    }
}

impl std::error::Error for CipherError {}

/// Secret bytes that are kept encrypted, and decrypted only for a read.
///
/// The secret is encrypted once, when it is stored, and the original is
/// wiped. [`with`] decrypts it into protected memory, runs your closure
/// on that, and wipes it again. The encrypted form never changes, so a
/// read costs one pass of the cipher and no new nonce.
///
/// What this buys is narrow, and worth saying plainly. The cipher's key
/// is in the same process, so this does not stop anything that can read
/// all of the process's memory. It helps against a read of part of it:
/// a buffer over-read that reaches the secret but not the key, a page
/// that reaches the swap or page file, a partial dump.
///
/// ```
/// use vault_lib::{Cipher, CipherError, Encrypted};
///
/// // Stands in for a real cipher so the example needs no other crate.
/// // It is not one: see `Cipher` for a real implementation.
/// struct NotARealCipher;
///
/// impl Cipher for NotARealCipher {
///     fn overhead(&self) -> usize {
///         1
///     }
///     fn seal(&self, plain: &[u8], sealed: &mut [u8]) -> Result<(), CipherError> {
///         let (body, check) = sealed.split_at_mut(plain.len());
///         for (to, from) in body.iter_mut().zip(plain) {
///             *to = from ^ 0x5A;
///         }
///         check[0] = body.iter().fold(0, |sum, byte| sum ^ byte);
///         Ok(())
///     }
///     fn open(&self, sealed: &[u8], plain: &mut [u8]) -> Result<(), CipherError> {
///         let (body, check) = sealed.split_at(plain.len());
///         if check[0] != body.iter().fold(0, |sum, byte| sum ^ byte) {
///             return Err(CipherError);
///         }
///         for (to, from) in plain.iter_mut().zip(body) {
///             *to = from ^ 0x5A;
///         }
///         Ok(())
///     }
/// }
///
/// let key = Encrypted::new(vec![7u8; 32], NotARealCipher)?;
/// let sum: u32 = key.with(|key| key.iter().map(|&b| u32::from(b)).sum())?;
/// assert_eq!(sum, 7 * 32);
/// # Ok::<(), vault_lib::Error>(())
/// ```
///
/// [`with`]: Self::with
pub struct Encrypted<C: Cipher> {
    cipher: C,
    /// The encrypted secret. Not secret itself, so it is ordinary memory.
    sealed: Box<[u8]>,
    /// How many bytes the secret has.
    len: usize,
    /// Where one reader at a time decrypts to. All zeros between reads.
    scratch: Mutex<SecretBytes>,
}

/// Wipes the decrypted bytes when a read ends, however it ends.
struct Scrub<'a>(MutexGuard<'a, SecretBytes>);

impl Drop for Scrub<'_> {
    fn drop(&mut self) {
        wipe_bytes(self.0.expose_secret_mut());
    }
}

impl<C: Cipher> Encrypted<C> {
    /// Encrypt a secret under `cipher` and keep it that way.
    ///
    /// Takes [`SecretBytes`], a [`SecretString`](crate::SecretString),
    /// a `Vec<u8>` (its buffer is wiped) or a byte slice. Read text
    /// back with [`with_str`](Self::with_str).
    ///
    /// # Errors
    ///
    /// [`Error::Cipher`] if the cipher failed.
    pub fn new(secret: impl Into<SecretBytes>, cipher: C) -> Result<Self, Error> {
        let secret: SecretBytes = secret.into();
        let len = secret.expose_secret().len();
        let total = len.checked_add(cipher.overhead()).ok_or(Error::Cipher)?;
        let mut sealed = vec![0u8; total].into_boxed_slice();
        cipher
            .seal(secret.expose_secret(), &mut sealed)
            .map_err(|_| Error::Cipher)?;
        drop(secret);
        Ok(Self {
            cipher,
            sealed,
            len,
            scratch: Mutex::new(SecretBytes::zeroed(len)),
        })
    }

    /// Decrypt the secret, run `f` on it, and wipe the decrypted bytes.
    ///
    /// The bytes are wiped even if `f` panics. One reader at a time uses
    /// memory set aside for it; a read that arrives while another is
    /// going on, from another thread or from inside the first, gets
    /// protected memory of its own for as long as it lasts. Nobody
    /// waits.
    ///
    /// # Errors
    ///
    /// [`Error::Cipher`] if the encrypted bytes no longer pass the
    /// cipher's check, which means they were changed from outside.
    pub fn with<R>(&self, f: impl FnOnce(&[u8]) -> R) -> Result<R, Error> {
        let held = match self.scratch.try_lock() {
            Ok(guard) => Some(guard),
            // A read that panicked left the lock poisoned and its bytes
            // wiped. The memory is as good as ever.
            Err(TryLockError::Poisoned(poisoned)) => Some(poisoned.into_inner()),
            Err(TryLockError::WouldBlock) => None,
        };
        if let Some(guard) = held {
            let mut scrub = Scrub(guard);
            self.cipher
                .open(&self.sealed, scrub.0.expose_secret_mut())
                .map_err(|_| Error::Cipher)?;
            return Ok(f(scrub.0.expose_secret()));
        }
        // Wiped by its own drop.
        let mut own = SecretBytes::zeroed(self.len());
        self.cipher
            .open(&self.sealed, own.expose_secret_mut())
            .map_err(|_| Error::Cipher)?;
        Ok(f(own.expose_secret()))
    }

    /// As [`with`](Self::with), for a secret that is text.
    ///
    /// # Errors
    ///
    /// Those of [`with`](Self::with), and [`Error::InvalidUtf8`] if the
    /// bytes are not UTF-8.
    pub fn with_str<R>(&self, f: impl FnOnce(&str) -> R) -> Result<R, Error> {
        self.with(|bytes| {
            core::str::from_utf8(bytes)
                .map(f)
                .map_err(|_| Error::InvalidUtf8)
        })?
    }

    /// Decrypt the secret into protected memory of its own.
    pub(crate) fn to_secret(&self) -> Result<SecretBytes, Error> {
        let mut plain = SecretBytes::zeroed(self.len());
        self.cipher
            .open(&self.sealed, plain.expose_secret_mut())
            .map_err(|_| Error::Cipher)?;
        Ok(plain)
    }

    /// How many bytes the secret has.
    #[must_use]
    pub fn len(&self) -> usize {
        self.len
    }

    /// Whether the secret has no bytes.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Always prints `[REDACTED]`.
impl<C: Cipher> fmt::Debug for Encrypted<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}
