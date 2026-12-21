//! A stand-in for the operating system, used only under Miri.
//!
//! Miri cannot call `mmap` or `VirtualAlloc`. This backend takes its
//! "mappings" from the global allocator and accepts every request, so the
//! pool and the containers above it run under Miri with the same code
//! paths as on a real system. Nothing here is compiled into a normal
//! build.

use std::alloc::{alloc_zeroed, dealloc, Layout};

use super::{ForkHandler, Mapping};
use crate::Protection;

/// Everything is reported as available so that every code path runs.
pub(crate) const SUPPORTED: Protection = Protection {
    locked: true,
    dump_excluded: true,
    fork_excluded: true,
    guard_pages: true,
};

/// No fork handling here.
pub(crate) const REMAP_AFTER_FORK: bool = false;

/// A fixed page size.
pub(crate) fn page_size() -> usize {
    4096
}

/// Allocate `data_len` bytes plus a page on each side from the global
/// allocator. The outer pages are ordinary memory, not real guards.
pub(crate) fn map_guarded(data_len: usize) -> Option<Mapping> {
    let page = page_size();
    let total = data_len.checked_add(page * 2)?;
    let layout = Layout::from_size_align(total, page).ok()?;
    // SAFETY: `total` is at least two pages, so the layout is not empty.
    let base = unsafe { alloc_zeroed(layout) };
    if base.is_null() {
        return None;
    }
    // SAFETY: `page` is inside the allocation of `total` bytes.
    let data = unsafe { base.add(page) };
    Some(Mapping {
        base,
        total,
        data,
        data_len,
    })
}

/// Free a mapping from [`map_guarded`].
///
/// # Safety
///
/// `mapping` must come from [`map_guarded`] and must not be used again.
pub(crate) unsafe fn unmap(mapping: &Mapping) {
    // SAFETY: the same size and alignment were used to allocate it.
    unsafe {
        dealloc(
            mapping.base,
            Layout::from_size_align_unchecked(mapping.total, page_size()),
        );
    }
}

/// Pretends to lock.
///
/// # Safety
///
/// None; the signature matches the other backends.
pub(crate) unsafe fn lock(_ptr: *mut u8, _len: usize) -> bool {
    true
}

/// Pretends to exclude.
///
/// # Safety
///
/// None; the signature matches the other backends.
pub(crate) unsafe fn exclude_from_dumps(_ptr: *mut u8, _len: usize) -> bool {
    true
}

/// Does nothing.
///
/// # Safety
///
/// None; the signature matches the other backends.
pub(crate) unsafe fn include_in_dumps(_ptr: *mut u8, _len: usize) {}

/// The stand-in never takes a lock away.
pub(crate) const SEAL_KEEPS_LOCK: bool = true;

/// Pretends to change the access, so the code above it runs under Miri.
///
/// # Safety
///
/// None; the signature matches the other backends.
pub(crate) unsafe fn protect(_ptr: *mut u8, _len: usize, _access: super::Access) -> bool {
    true
}

/// Pretends to exclude.
///
/// # Safety
///
/// None; the signature matches the other backends.
pub(crate) unsafe fn exclude_from_fork(_ptr: *mut u8, _len: usize) -> bool {
    true
}

/// Does nothing.
///
/// # Safety
///
/// None; the signature matches the other backends.
pub(crate) unsafe fn remap_zeroed(_ptr: *mut u8, _len: usize) -> bool {
    true
}

/// Does nothing.
pub(crate) fn install_fork_handlers(
    _prepare: ForkHandler,
    _parent: ForkHandler,
    _child: ForkHandler,
) -> bool {
    true
}
