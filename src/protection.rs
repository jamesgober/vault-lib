//! What the operating system did for a secret.

/// The protections the operating system applied to a secret's memory.
///
/// Read it from [`Secret::protection`](crate::Secret::protection). Each
/// field is `true` only if the operating system accepted the request;
/// nothing here is assumed. [`Protection::supported`] says what this
/// platform can do at all.
///
/// ```
/// use vault_lib::{Protection, SecretString};
///
/// let password = SecretString::from("hunter2");
/// let got = password.protection();
/// if !got.locked && Protection::supported().locked {
///     // The lock was refused, most often by the limit on locked memory.
/// }
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub struct Protection {
    /// The memory is locked in RAM, so it is not written to swap.
    pub locked: bool,
    /// The memory is left out of crash dumps the operating system writes.
    pub dump_excluded: bool,
    /// A child made by `fork` does not get a copy. It sees zeros instead.
    /// On systems without `fork` this is `true`: there is nothing to
    /// inherit.
    pub fork_excluded: bool,
    /// The memory sits between pages that cannot be read or written, so
    /// a buffer overrun from a neighbouring mapping faults before it
    /// reaches the secret.
    pub guard_pages: bool,
}

impl Protection {
    /// No protection: the secret is in ordinary heap memory. It is still
    /// redacted and wiped on drop.
    pub const NONE: Self = Self {
        locked: false,
        dump_excluded: false,
        fork_excluded: false,
        guard_pages: false,
    };

    /// What this platform and build can provide.
    ///
    /// A field that is `false` here is never `true` on a secret. A field
    /// that is `true` here can still be `false` on a given secret, when
    /// the operating system refused that one request.
    ///
    /// ```
    /// let can = vault_lib::Protection::supported();
    /// println!("page locking available: {}", can.locked);
    /// ```
    #[must_use]
    pub const fn supported() -> Self {
        #[cfg(feature = "std")]
        {
            crate::sys::SUPPORTED
        }
        #[cfg(not(feature = "std"))]
        {
            // Nothing is asked of the system, but where there is no `fork`
            // there is still no child to inherit a secret.
            Self {
                fork_excluded: cfg!(not(unix)),
                ..Self::NONE
            }
        }
    }

    /// `true` if every protection this platform supports was applied.
    ///
    /// On a platform that supports none, this is `true` for every secret:
    /// nothing that could have been done was left out. Check
    /// [`Protection::supported`] to tell the two cases apart.
    #[must_use]
    pub const fn is_complete(&self) -> bool {
        let can = Self::supported();
        (self.locked || !can.locked)
            && (self.dump_excluded || !can.dump_excluded)
            && (self.fork_excluded || !can.fork_excluded)
            && (self.guard_pages || !can.guard_pages)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_protection_none_is_default_and_all_false() {
        assert_eq!(Protection::NONE, Protection::default());
        // With nothing applied a secret is complete only where nothing
        // can be applied.
        assert_eq!(
            Protection::NONE.is_complete(),
            Protection::supported() == Protection::NONE
        );
    }

    #[test]
    fn test_protection_supported_is_complete() {
        assert!(Protection::supported().is_complete());
    }
}
