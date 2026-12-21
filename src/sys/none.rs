//! Systems the crate has no backend for. Every request fails, so secrets
//! stay in ordinary heap memory and report that.

use super::{ForkHandler, Mapping};
use crate::Protection;

/// Nothing is available, except that a system without `fork` has nothing
/// for a child to inherit.
pub(crate) const SUPPORTED: Protection = Protection {
    locked: false,
    dump_excluded: false,
    fork_excluded: cfg!(not(unix)),
    guard_pages: false,
};

/// No fork handling here.
pub(crate) const REMAP_AFTER_FORK: bool = false;

/// A nominal page size; nothing is ever mapped.
pub(crate) fn page_size() -> usize {
    4096
}

/// Always fails.
pub(crate) fn map_guarded(_data_len: usize) -> Option<Mapping> {
    None
}

/// Never called: nothing is ever mapped.
///
/// # Safety
///
/// None; the signature matches the other backends.
pub(crate) unsafe fn unmap(_mapping: &Mapping) {}

/// Always fails.
///
/// # Safety
///
/// None; the signature matches the other backends.
pub(crate) unsafe fn lock(_ptr: *mut u8, _len: usize) -> bool {
    false
}

/// Always fails.
///
/// # Safety
///
/// None; the signature matches the other backends.
pub(crate) unsafe fn exclude_from_dumps(_ptr: *mut u8, _len: usize) -> bool {
    false
}

/// Does nothing.
///
/// # Safety
///
/// None; the signature matches the other backends.
pub(crate) unsafe fn include_in_dumps(_ptr: *mut u8, _len: usize) {}

/// Nothing is locked here, so there is nothing to keep.
pub(crate) const SEAL_KEEPS_LOCK: bool = false;

/// Always fails.
///
/// # Safety
///
/// None; the signature matches the other backends.
pub(crate) unsafe fn protect(_ptr: *mut u8, _len: usize, _access: super::Access) -> bool {
    false
}

/// Always fails.
///
/// # Safety
///
/// None; the signature matches the other backends.
pub(crate) unsafe fn exclude_from_fork(_ptr: *mut u8, _len: usize) -> bool {
    false
}

/// Does nothing.
///
/// # Safety
///
/// None; the signature matches the other backends.
pub(crate) unsafe fn remap_zeroed(_ptr: *mut u8, _len: usize) -> bool {
    false
}

/// Does nothing.
pub(crate) fn install_fork_handlers(
    _prepare: ForkHandler,
    _parent: ForkHandler,
    _child: ForkHandler,
) -> bool {
    false
}
