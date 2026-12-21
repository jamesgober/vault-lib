//! Linux, Android and Apple systems: `mmap`, `mlock`, `madvise`,
//! `minherit` and `pthread_atfork`.

use core::ffi::{c_int, c_void};
use core::ptr;
use core::sync::atomic::{AtomicUsize, Ordering};

use super::{ForkHandler, Mapping};
use crate::Protection;

/// `off_t`. 64 bits wide on every 64-bit target (the x32 ABI included),
/// on musl and on Apple systems; 32 bits on 32-bit glibc and bionic,
/// whose plain `mmap` this module calls.
#[cfg(any(
    target_pointer_width = "64",
    target_arch = "x86_64",
    target_env = "musl",
    target_vendor = "apple"
))]
type OffT = i64;
#[cfg(not(any(
    target_pointer_width = "64",
    target_arch = "x86_64",
    target_env = "musl",
    target_vendor = "apple"
)))]
type OffT = i32;

// sys/mman.h. The values below are the same on every target this module
// is compiled for, except `MAP_ANON`.
const PROT_NONE: c_int = 0;
const PROT_READ: c_int = 1;
const PROT_WRITE: c_int = 2;
const MAP_PRIVATE: c_int = 0x02;
#[cfg(target_vendor = "apple")]
const MAP_FIXED: c_int = 0x10;
#[cfg(not(target_vendor = "apple"))]
const MAP_ANON: c_int = 0x20;
#[cfg(target_vendor = "apple")]
const MAP_ANON: c_int = 0x1000;
/// `MAP_FAILED`: all bits set.
const MAP_FAILED: *mut c_void = usize::MAX as *mut c_void;

/// `MADV_DONTDUMP`, Linux 3.4.
#[cfg(not(target_vendor = "apple"))]
const MADV_DONTDUMP: c_int = 16;
/// `MADV_WIPEONFORK`, Linux 4.14.
#[cfg(not(target_vendor = "apple"))]
const MADV_WIPEONFORK: c_int = 18;
/// `VM_INHERIT_NONE` (mach/vm_inherit.h).
#[cfg(target_vendor = "apple")]
const VM_INHERIT_NONE: c_int = 2;

extern "C" {
    fn mmap(
        addr: *mut c_void,
        len: usize,
        prot: c_int,
        flags: c_int,
        fd: c_int,
        offset: OffT,
    ) -> *mut c_void;
    fn munmap(addr: *mut c_void, len: usize) -> c_int;
    fn mprotect(addr: *mut c_void, len: usize, prot: c_int) -> c_int;
    fn mlock(addr: *const c_void, len: usize) -> c_int;
    #[cfg(not(target_vendor = "apple"))]
    fn madvise(addr: *mut c_void, len: usize, advice: c_int) -> c_int;
    #[cfg(target_vendor = "apple")]
    fn minherit(addr: *mut c_void, len: usize, inherit: c_int) -> c_int;
    fn getpagesize() -> c_int;
    fn pthread_atfork(
        prepare: Option<ForkHandler>,
        parent: Option<ForkHandler>,
        child: Option<ForkHandler>,
    ) -> c_int;
}

/// What this backend can do.
pub(crate) const SUPPORTED: Protection = Protection {
    locked: true,
    // Apple systems have no way to leave a region out of a core dump.
    dump_excluded: cfg!(not(target_vendor = "apple")),
    fork_excluded: true,
    guard_pages: true,
};

/// Whether a forked child has to map fresh pages over each region.
///
/// Linux zeroes the pages in the child itself. Apple systems can only
/// leave them out of the child, which would make any later use or drop
/// of a secret there fault, so the child handler maps zero pages back in.
pub(crate) const REMAP_AFTER_FORK: bool = cfg!(target_vendor = "apple");

/// The page size, read once.
pub(crate) fn page_size() -> usize {
    static PAGE: AtomicUsize = AtomicUsize::new(0);
    let cached = PAGE.load(Ordering::Relaxed);
    if cached != 0 {
        return cached;
    }
    // SAFETY: `getpagesize` takes nothing and only reads a constant.
    let raw = unsafe { getpagesize() };
    let page = usize::try_from(raw)
        .ok()
        .filter(|p| p.is_power_of_two())
        .unwrap_or(4096);
    PAGE.store(page, Ordering::Relaxed);
    page
}

/// Map `data_len` bytes (a multiple of the page size) of zeroed, private
/// memory with an inaccessible page on each side.
pub(crate) fn map_guarded(data_len: usize) -> Option<Mapping> {
    let page = page_size();
    let total = data_len.checked_add(page.checked_mul(2)?)?;
    // SAFETY: an anonymous private mapping at an address the kernel
    // chooses touches no existing memory.
    let base = unsafe {
        mmap(
            ptr::null_mut(),
            total,
            PROT_NONE,
            MAP_PRIVATE | MAP_ANON,
            -1,
            0,
        )
    };
    if base == MAP_FAILED || base.is_null() {
        return None;
    }
    let base = base.cast::<u8>();
    // SAFETY: `page` is inside the mapping of `total` bytes just made.
    let data = unsafe { base.add(page) };
    // SAFETY: `[data, data + data_len)` lies inside the new mapping.
    if unsafe { mprotect(data.cast(), data_len, PROT_READ | PROT_WRITE) } != 0 {
        // SAFETY: `base` and `total` are exactly the mapping made above.
        let _ = unsafe { munmap(base.cast(), total) };
        return None;
    }
    Some(Mapping {
        base,
        total,
        data,
        data_len,
    })
}

/// Unmap a mapping from [`map_guarded`]. Locks on it go with it.
///
/// # Safety
///
/// `mapping` must come from [`map_guarded`], must not have been unmapped
/// already, and nothing may use its memory afterwards.
pub(crate) unsafe fn unmap(mapping: &Mapping) {
    // SAFETY: the caller passes a live mapping from `map_guarded`.
    let _ = unsafe { munmap(mapping.base.cast(), mapping.total) };
}

/// Lock the pages into RAM. `false` if the kernel refuses, which it does
/// when the limit on locked memory (`RLIMIT_MEMLOCK`) is reached.
///
/// # Safety
///
/// `[ptr, ptr + len)` must be mapped memory that stays mapped.
pub(crate) unsafe fn lock(ptr: *mut u8, len: usize) -> bool {
    // SAFETY: the range is mapped per the caller; `mlock` changes no data.
    unsafe { mlock(ptr.cast_const().cast(), len) == 0 }
}

/// Leave the pages out of core dumps. Always `false` on Apple systems.
///
/// # Safety
///
/// `[ptr, ptr + len)` must be whole mapped pages.
pub(crate) unsafe fn exclude_from_dumps(ptr: *mut u8, len: usize) -> bool {
    #[cfg(not(target_vendor = "apple"))]
    {
        // SAFETY: whole mapped pages per the caller; the call only sets a
        // flag on the mapping.
        unsafe { madvise(ptr.cast(), len, MADV_DONTDUMP) == 0 }
    }
    #[cfg(target_vendor = "apple")]
    {
        let _ = (ptr, len);
        false
    }
}

/// Nothing to undo: unmapping the pages drops the flag with them.
///
/// # Safety
///
/// None; the signature matches the other backends.
pub(crate) unsafe fn include_in_dumps(_ptr: *mut u8, _len: usize) {}

/// Whether a locked page stays locked while it has no access. `mprotect`
/// changes what a page may be used for and leaves the lock alone.
pub(crate) const SEAL_KEEPS_LOCK: bool = true;

/// Change what a range of pages may be used for.
///
/// # Safety
///
/// `[ptr, ptr + len)` must be whole pages of a mapping from
/// [`map_guarded`], and nothing may be using the pages in a way the new
/// access forbids.
pub(crate) unsafe fn protect(ptr: *mut u8, len: usize, access: super::Access) -> bool {
    let prot = match access {
        super::Access::None => PROT_NONE,
        super::Access::Read => PROT_READ,
        super::Access::ReadWrite => PROT_READ | PROT_WRITE,
    };
    // SAFETY: whole pages of our own mapping; the caller vouches that
    // nothing uses them against the new access.
    unsafe { mprotect(ptr.cast(), len, prot) == 0 }
}

/// Keep the contents out of a forked child.
///
/// Linux: `MADV_WIPEONFORK`, so the child sees zeros (kernel 4.14 and
/// newer; older kernels refuse and this returns `false`). Apple:
/// `minherit(VM_INHERIT_NONE)`, so the child does not get the pages; the
/// child handler then puts zero pages in their place, see
/// [`remap_zeroed`].
///
/// # Safety
///
/// `[ptr, ptr + len)` must be whole pages of a private anonymous mapping.
pub(crate) unsafe fn exclude_from_fork(ptr: *mut u8, len: usize) -> bool {
    #[cfg(not(target_vendor = "apple"))]
    {
        // SAFETY: whole pages of our own anonymous mapping; the call only
        // sets a flag on it.
        unsafe { madvise(ptr.cast(), len, MADV_WIPEONFORK) == 0 }
    }
    #[cfg(target_vendor = "apple")]
    {
        // SAFETY: whole pages of our own mapping; the call only sets its
        // inheritance.
        unsafe { minherit(ptr.cast(), len, VM_INHERIT_NONE) == 0 }
    }
}

/// In a forked child, put zeroed pages where the parent's were left out.
/// Only Apple systems need it; elsewhere it does nothing.
///
/// # Safety
///
/// Must run in the child, on a range that [`exclude_from_fork`] accepted
/// in the parent. Only async-signal-safe calls are made.
pub(crate) unsafe fn remap_zeroed(ptr: *mut u8, len: usize) -> bool {
    #[cfg(target_vendor = "apple")]
    {
        // SAFETY: the range was ours in the parent and is absent in the
        // child, so mapping at that fixed address replaces nothing.
        let got = unsafe {
            mmap(
                ptr.cast(),
                len,
                PROT_READ | PROT_WRITE,
                MAP_PRIVATE | MAP_ANON | MAP_FIXED,
                -1,
                0,
            )
        };
        if got != ptr.cast::<c_void>() {
            return false;
        }
        // SAFETY: the pages were just mapped by this function.
        let _ = unsafe { minherit(ptr.cast(), len, VM_INHERIT_NONE) };
        true
    }
    #[cfg(not(target_vendor = "apple"))]
    {
        let _ = (ptr, len);
        true
    }
}

/// Register handlers to run around `fork`. They cannot be removed.
pub(crate) fn install_fork_handlers(
    prepare: ForkHandler,
    parent: ForkHandler,
    child: ForkHandler,
) -> bool {
    // SAFETY: the three handlers are plain functions that live for the
    // whole program; `pthread_atfork` only stores the pointers.
    unsafe { pthread_atfork(Some(prepare), Some(parent), Some(child)) == 0 }
}
