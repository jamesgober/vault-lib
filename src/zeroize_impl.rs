//! `zeroize` interop, behind the `zeroize` feature.

use core::fmt;

use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::secret::Secret;
use crate::wipe::Wipe;

/// Wipes the value where it is, the same as [`Wipe::wipe`].
impl<T: ?Sized + Wipe> Zeroize for Secret<T> {
    fn zeroize(&mut self) {
        self.wipe();
    }
}

impl<T: ?Sized + Wipe> ZeroizeOnDrop for Secret<T> {}

/// Holds a type that implements `zeroize::Zeroize` but not [`Wipe`].
///
/// Types from other crates often implement `Zeroize` only, and you
/// cannot implement [`Wipe`] for a type you do not own. Wrap it:
///
/// ```
/// use vault_lib::{ExposeSecret, Secret, Zeroized};
/// use zeroize::Zeroize;
///
/// // Stands in for a type from another crate.
/// struct Theirs {
///     key: [u8; 16],
/// }
///
/// impl Zeroize for Theirs {
///     fn zeroize(&mut self) {
///         self.key.zeroize();
///     }
/// }
///
/// let secret = Secret::from(Zeroized(Theirs { key: [3; 16] }));
/// assert_eq!(secret.expose_secret().0.key, [3; 16]);
/// ```
///
/// For a type of your own, implementing [`Wipe`] by calling `zeroize`
/// is one line and needs no wrapper.
#[derive(Clone, Copy, Default)]
pub struct Zeroized<T: Zeroize>(pub T);

impl<T: Zeroize> Wipe for Zeroized<T> {
    fn wipe(&mut self) {
        self.0.zeroize();
    }
}

/// Always prints `[REDACTED]`.
impl<T: Zeroize> fmt::Debug for Zeroized<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}
