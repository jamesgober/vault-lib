//! The crate's error type.

use core::fmt;

/// What can go wrong.
///
/// No variant carries secret data, and none ever will: an error is safe
/// to log.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Error {
    /// A strict secret was asked for, and this platform or build has no
    /// way to lock memory. Build with the `std` feature on a supported
    /// system, or use the non-strict constructor and read
    /// [`Secret::protection`](crate::Secret::protection).
    LockUnsupported,
    /// A strict secret was asked for, and the operating system refused to
    /// lock the memory. The usual cause is the limit on locked memory:
    /// raise `RLIMIT_MEMLOCK` (`ulimit -l`) on Unix, or lock fewer
    /// secrets at once.
    LockRefused,
    /// The bytes are not valid UTF-8, so they cannot become a
    /// [`SecretString`](crate::SecretString).
    InvalidUtf8,
    /// The vault has no usable entry of that name: it was never added,
    /// has been removed or replaced, or was a one-time entry that has
    /// been used.
    NotFound,
    /// The vault already has an entry of that name. Remove it first, or
    /// ask for the entry to be replaced.
    AlreadyExists,
    /// The entry's time ran out.
    Expired,
    /// The entry is private: it can be matched against and derived
    /// from, never fetched.
    Private,
    /// The entry holds a secret of another type than the one asked for.
    WrongType,
    /// The operation needs text or bytes, and the entry holds something
    /// else. Store keys as [`SecretBytes`](crate::SecretBytes) to match
    /// against them, derive from them or save them.
    NotBytes,
    /// The secret could not be moved out of the vault because another
    /// thread was reading it. The entry has been removed all the same.
    InUse,
    /// The key derivation function failed.
    Kdf,
    /// The secret store failed.
    Store,
    /// The vault has no store to save to or load from.
    NoStore,
    /// The vault has no key derivation function to derive with.
    NoKdf,
    /// The vault has no cipher to keep an encrypted entry under.
    NoCipher,
    /// A sealed secret was asked for, and this platform or build cannot
    /// take access away from memory.
    SealUnsupported,
    /// The operating system refused to change the access of a sealed
    /// secret's memory.
    SealFailed,
    /// The cipher failed: it could not encrypt the secret, or the
    /// encrypted bytes no longer pass its check.
    Cipher,
}

impl Error {
    /// A short, stable code for this error, for logs and metrics.
    ///
    /// ```
    /// assert_eq!(vault_lib::Error::LockRefused.code(), "lock_refused");
    /// ```
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::LockUnsupported => "lock_unsupported",
            Self::LockRefused => "lock_refused",
            Self::InvalidUtf8 => "invalid_utf8",
            Self::NotFound => "not_found",
            Self::AlreadyExists => "already_exists",
            Self::Expired => "expired",
            Self::Private => "private",
            Self::WrongType => "wrong_type",
            Self::NotBytes => "not_bytes",
            Self::InUse => "in_use",
            Self::Kdf => "kdf",
            Self::Store => "store",
            Self::NoStore => "no_store",
            Self::NoKdf => "no_kdf",
            Self::NoCipher => "no_cipher",
            Self::SealUnsupported => "seal_unsupported",
            Self::SealFailed => "seal_failed",
            Self::Cipher => "cipher",
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::LockUnsupported => "memory locking is not available on this platform or build",
            Self::LockRefused => "the operating system refused to lock the memory",
            Self::InvalidUtf8 => "the secret bytes are not valid UTF-8",
            Self::NotFound => "the vault has no usable entry of that name",
            Self::AlreadyExists => "the vault already has an entry of that name",
            Self::Expired => "the entry's time ran out",
            Self::Private => "the entry is private and cannot be fetched",
            Self::WrongType => "the entry holds a secret of another type",
            Self::NotBytes => "the entry does not hold text or bytes",
            Self::InUse => "the secret was being read and could not be moved out",
            Self::Kdf => "the key derivation function failed",
            Self::Store => "the secret store failed",
            Self::NoStore => "the vault has no store",
            Self::NoKdf => "the vault has no key derivation function",
            Self::NoCipher => "the vault has no cipher",
            Self::SealUnsupported => "sealing memory is not available on this platform or build",
            Self::SealFailed => "the operating system refused to change the memory's access",
            Self::Cipher => "the cipher failed",
        })
    }
}

#[cfg(feature = "std")]
#[cfg_attr(docsrs, doc(cfg(feature = "std")))]
impl std::error::Error for Error {}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;

    #[test]
    fn test_error_codes_are_distinct_and_messages_non_empty() {
        let all = [
            Error::LockUnsupported,
            Error::LockRefused,
            Error::InvalidUtf8,
            Error::NotFound,
            Error::AlreadyExists,
            Error::Expired,
            Error::Private,
            Error::WrongType,
            Error::NotBytes,
            Error::InUse,
            Error::Kdf,
            Error::Store,
            Error::NoStore,
            Error::NoKdf,
            Error::NoCipher,
            Error::SealUnsupported,
            Error::SealFailed,
            Error::Cipher,
        ];
        for (i, a) in all.iter().enumerate() {
            assert!(!a.to_string().is_empty());
            for b in &all[i + 1..] {
                assert_ne!(a.code(), b.code());
            }
        }
    }
}
