//! The forms an entry's secret is kept in, and reading through them.
//!
//! An entry holds its secret with the type erased: a [`Secret<T>`], a
//! [`Sealed<T>`] or a [`Coded`], in a box. A plain secret is the common
//! case and every reader tries it first. The other two are looked for
//! only when that fails, so an entry that is neither pays nothing for
//! them.

use core::any::{Any, TypeId};
use std::sync::Arc;

use crate::encrypted::{Cipher, Encrypted};
use crate::sealed::Sealed;
use crate::secret::{ExposeSecret, Secret, SecretBytes};
use crate::wipe::Wipe;
use crate::Error;

/// What an entry holds, with its type erased.
pub(super) type Stored = Box<dyn Any + Send + Sync>;

/// The cipher a vault encrypts entries with, shared by all of them.
pub(super) type SharedCipher = Arc<dyn Cipher>;

/// How an entry's secret is kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Keep {
    /// In protected memory, like any [`Secret`].
    Plain,
    /// In pages of its own that have no access between reads.
    Sealed,
    /// As ciphertext, decrypted for each read.
    Encrypted,
}

/// Which of the two byte-like types an entry holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Bytes {
    /// `str`.
    Text,
    /// `[u8]`.
    Raw,
}

/// Whether a secret of type `T` is text or bytes.
pub(super) fn bytes_of<T: ?Sized + 'static>() -> Option<Bytes> {
    let kind = TypeId::of::<T>();
    if kind == TypeId::of::<str>() {
        Some(Bytes::Text)
    } else if kind == TypeId::of::<[u8]>() {
        Some(Bytes::Raw)
    } else {
        None
    }
}

/// An encrypted entry: the ciphertext, and whether it is text.
pub(super) struct Coded {
    inner: Encrypted<SharedCipher>,
    text: bool,
}

impl Coded {
    /// Encrypt `secret`, which is wiped.
    pub(super) fn new(
        secret: SecretBytes,
        which: Bytes,
        cipher: SharedCipher,
    ) -> Result<Self, Error> {
        Ok(Self {
            inner: Encrypted::new(secret, cipher)?,
            text: which == Bytes::Text,
        })
    }

    /// Decrypt into a plain secret of the entry's own type.
    pub(super) fn open(&self) -> Result<Stored, Error> {
        let bytes = self.inner.to_secret()?;
        Ok(if self.text {
            Box::new(bytes.into_string()?)
        } else {
            Box::new(bytes)
        })
    }
}

/// Turn a text or bytes secret into bytes, without copying it.
pub(super) fn into_bytes(which: Bytes, stored: Stored) -> Result<SecretBytes, Error> {
    match which {
        Bytes::Text => stored
            .downcast::<Secret<str>>()
            .map(|text| text.into_bytes())
            .map_err(|_| Error::WrongType),
        Bytes::Raw => stored
            .downcast::<SecretBytes>()
            .map(|bytes| *bytes)
            .map_err(|_| Error::WrongType),
    }
}

/// Run `f` on the bytes of a text or bytes entry, whatever form it is
/// kept in.
pub(super) fn with_bytes<R>(
    which: Bytes,
    stored: &Stored,
    f: impl FnOnce(&[u8]) -> R,
) -> Result<R, Error> {
    match which {
        Bytes::Text => {
            if let Some(secret) = stored.downcast_ref::<Secret<str>>() {
                return Ok(f(secret.expose_secret().as_bytes()));
            }
            if let Some(sealed) = stored.downcast_ref::<Sealed<str>>() {
                return sealed.with(|text| f(text.as_bytes()));
            }
        }
        Bytes::Raw => {
            if let Some(secret) = stored.downcast_ref::<SecretBytes>() {
                return Ok(f(secret.expose_secret()));
            }
            if let Some(sealed) = stored.downcast_ref::<Sealed<[u8]>>() {
                return sealed.with(f);
            }
        }
    }
    match stored.downcast_ref::<Coded>() {
        Some(coded) => coded.inner.with(f),
        None => Err(Error::WrongType),
    }
}

/// Run `f` on a value that is not kept as a plain secret. `f` is left
/// in place if the value is not a `T` at all.
#[cold]
pub(super) fn read_kept<T, R, F>(stored: &Stored, f: &mut Option<F>) -> Result<R, Error>
where
    T: ?Sized + Wipe + 'static,
    F: FnOnce(&T) -> R,
{
    if let Some(sealed) = stored.downcast_ref::<Sealed<T>>() {
        let f = f.take().ok_or(Error::WrongType)?;
        return sealed.with(f);
    }
    let coded = stored.downcast_ref::<Coded>().ok_or(Error::WrongType)?;
    let plain = coded.open()?;
    let secret = plain.downcast_ref::<Secret<T>>().ok_or(Error::WrongType)?;
    let f = f.take().ok_or(Error::WrongType)?;
    Ok(f(secret.expose_secret()))
}

/// Move the value out as a plain secret, whatever form it was kept in.
pub(super) fn into_secret<T>(stored: Stored) -> Result<Secret<T>, Error>
where
    T: ?Sized + Wipe + 'static,
{
    let stored = match stored.downcast::<Secret<T>>() {
        Ok(secret) => return Ok(*secret),
        Err(other) => other,
    };
    let stored = match stored.downcast::<Sealed<T>>() {
        Ok(sealed) => return sealed.into_secret(),
        Err(other) => other,
    };
    let coded = stored.downcast::<Coded>().map_err(|_| Error::WrongType)?;
    coded
        .open()?
        .downcast::<Secret<T>>()
        .map(|secret| *secret)
        .map_err(|_| Error::WrongType)
}
