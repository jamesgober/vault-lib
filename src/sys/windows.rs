//! Windows: `VirtualAlloc`, `VirtualLock` and exclusion from Windows
//! Error Reporting dumps.
//!
//! # Lock budget
//!
//! Windows lets a process lock only as many pages as fit in its minimum
//! working-set size, less a few the system keeps. The default minimum is
//! 200 KiB. When `VirtualLock` fails with `ERROR_WORKING_SET_QUOTA`, this
//! module raises the process's minimum and maximum working-set sizes with
//! `SetProcessWorkingSetSize` (by at least 1 MiB at a time, and by no
//! more than [`MAX_WORKING_SET_GROWTH`] in total) and tries once more. A
//! process may always do this to itself. If the call fails the module
//! stops trying, and locks are refused as before.

#![allow(non_snake_case, non_camel_case_types, clippy::upper_case_acronyms)]

use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Mutex, PoisonError};

use super::{ForkHandler, Mapping};
use crate::Protection;

type BOOL = i32;
type HANDLE = *mut c_void;
type HMODULE = *mut c_void;
/// `FARPROC`: an export's address, `None` when the export is missing.
type FARPROC = Option<unsafe extern "system" fn() -> isize>;

/// winerror.h
const ERROR_WORKING_SET_QUOTA: u32 = 1453;
// winnt.h
const MEM_COMMIT: u32 = 0x1000;
const MEM_RESERVE: u32 = 0x2000;
const MEM_RELEASE: u32 = 0x8000;
const PAGE_NOACCESS: u32 = 0x01;
const PAGE_READONLY: u32 = 0x02;
const PAGE_READWRITE: u32 = 0x04;

/// `SYSTEM_INFO` (sysinfoapi.h). The first member is a union of `dwOemId`
/// and two `WORD`s; only its size matters here.
#[repr(C)]
struct SYSTEM_INFO {
    dwOemId: u32,
    dwPageSize: u32,
    lpMinimumApplicationAddress: *mut c_void,
    lpMaximumApplicationAddress: *mut c_void,
    dwActiveProcessorMask: usize,
    dwNumberOfProcessors: u32,
    dwProcessorType: u32,
    dwAllocationGranularity: u32,
    wProcessorLevel: u16,
    wProcessorRevision: u16,
}

#[link(name = "kernel32")]
extern "system" {
    fn GetLastError() -> u32;
    fn GetCurrentProcess() -> HANDLE;
    fn GetProcessWorkingSetSize(process: HANDLE, minimum: *mut usize, maximum: *mut usize) -> BOOL;
    fn SetProcessWorkingSetSize(process: HANDLE, minimum: usize, maximum: usize) -> BOOL;
    fn GetModuleHandleW(name: *const u16) -> HMODULE;
    fn GetProcAddress(module: HMODULE, name: *const u8) -> FARPROC;
    fn VirtualAlloc(address: *const c_void, size: usize, kind: u32, protect: u32) -> *mut c_void;
    fn VirtualFree(address: *mut c_void, size: usize, kind: u32) -> BOOL;
    fn VirtualLock(address: *const c_void, size: usize) -> BOOL;
    fn VirtualProtect(address: *const c_void, size: usize, protect: u32, old: *mut u32) -> BOOL;
    fn GetSystemInfo(info: *mut SYSTEM_INFO);
}

/// What this backend can do. Windows has no `fork`, so there is nothing
/// for a child to inherit.
pub(crate) const SUPPORTED: Protection = Protection {
    locked: true,
    dump_excluded: true,
    fork_excluded: true,
    guard_pages: true,
};

/// Nothing to do after a fork that cannot happen.
pub(crate) const REMAP_AFTER_FORK: bool = false;

/// The most this module adds to the minimum working set, in total.
const MAX_WORKING_SET_GROWTH: usize = 256 << 20;
/// The smallest step by which the working set is raised.
const WORKING_SET_STEP: usize = 1 << 20;

/// Bytes added to the minimum working set so far.
static WORKING_SET_GROWN: AtomicUsize = AtomicUsize::new(0);
/// Set once raising the working set has failed.
static WORKING_SET_STUCK: AtomicBool = AtomicBool::new(false);

/// The page size, read once.
pub(crate) fn page_size() -> usize {
    static PAGE: AtomicUsize = AtomicUsize::new(0);
    let cached = PAGE.load(Ordering::Relaxed);
    if cached != 0 {
        return cached;
    }
    // SAFETY: `SYSTEM_INFO` is plain data; all-zero is a valid value.
    let mut info: SYSTEM_INFO = unsafe { core::mem::zeroed() };
    // SAFETY: `info` is a valid place for the call to write to.
    unsafe { GetSystemInfo(&mut info) };
    let page = usize::try_from(info.dwPageSize)
        .ok()
        .filter(|p| p.is_power_of_two())
        .unwrap_or(4096);
    PAGE.store(page, Ordering::Relaxed);
    page
}

/// Reserve `data_len` bytes (a multiple of the page size) plus a page on
/// each side, and commit only the middle. The outer pages stay reserved
/// and uncommitted, so touching them faults.
pub(crate) fn map_guarded(data_len: usize) -> Option<Mapping> {
    let page = page_size();
    let total = data_len.checked_add(page.checked_mul(2)?)?;
    // SAFETY: a null address lets the system choose where to reserve.
    let base = unsafe { VirtualAlloc(ptr::null(), total, MEM_RESERVE, PAGE_NOACCESS) };
    if base.is_null() {
        return None;
    }
    let base = base.cast::<u8>();
    // SAFETY: `page` is inside the reservation of `total` bytes.
    let data = unsafe { base.add(page) };
    // SAFETY: the range lies inside the reservation just made.
    let committed = unsafe { VirtualAlloc(data.cast(), data_len, MEM_COMMIT, PAGE_READWRITE) };
    if committed.is_null() {
        // SAFETY: `base` is the reservation made above; releasing takes
        // a size of zero.
        let _ = unsafe { VirtualFree(base.cast(), 0, MEM_RELEASE) };
        return None;
    }
    Some(Mapping {
        base,
        total,
        data,
        data_len,
    })
}

/// Release a mapping from [`map_guarded`]. Locks on it go with it.
///
/// # Safety
///
/// `mapping` must come from [`map_guarded`], must not have been released
/// already, and nothing may use its memory afterwards.
pub(crate) unsafe fn unmap(mapping: &Mapping) {
    // SAFETY: the caller passes a live reservation; releasing takes a
    // size of zero.
    let _ = unsafe { VirtualFree(mapping.base.cast(), 0, MEM_RELEASE) };
}

/// Raise the minimum and maximum working-set sizes to make room for
/// `len` more locked bytes. `true` if they were raised.
fn grow_working_set(len: usize) -> bool {
    static GROWING: Mutex<()> = Mutex::new(());
    if WORKING_SET_STUCK.load(Ordering::Acquire) {
        return false;
    }
    let _serial = GROWING.lock().unwrap_or_else(PoisonError::into_inner);
    let step = len.saturating_mul(2).max(WORKING_SET_STEP);
    let grown = WORKING_SET_GROWN.load(Ordering::Acquire);
    if grown.saturating_add(step) > MAX_WORKING_SET_GROWTH {
        WORKING_SET_STUCK.store(true, Ordering::Release);
        return false;
    }
    let mut min = 0usize;
    let mut max = 0usize;
    // SAFETY: `GetCurrentProcess` returns a pseudo handle that needs no
    // closing; `min` and `max` are valid places to write to.
    let ok = unsafe { GetProcessWorkingSetSize(GetCurrentProcess(), &mut min, &mut max) };
    if ok == 0 {
        WORKING_SET_STUCK.store(true, Ordering::Release);
        return false;
    }
    let new_min = min.saturating_add(step);
    let new_max = max.saturating_add(step).max(new_min);
    // SAFETY: as above; the sizes are plain values.
    let ok = unsafe { SetProcessWorkingSetSize(GetCurrentProcess(), new_min, new_max) };
    if ok == 0 {
        WORKING_SET_STUCK.store(true, Ordering::Release);
        return false;
    }
    let _ = WORKING_SET_GROWN.fetch_add(step, Ordering::AcqRel);
    true
}

/// Lock the pages into RAM, raising the working set once if that is what
/// stands in the way.
///
/// # Safety
///
/// `[ptr, ptr + len)` must be committed memory that stays committed.
pub(crate) unsafe fn lock(ptr: *mut u8, len: usize) -> bool {
    // SAFETY: the range is committed per the caller; the call changes no
    // data.
    if unsafe { VirtualLock(ptr.cast_const().cast(), len) } != 0 {
        return true;
    }
    // SAFETY: reads this thread's last-error value.
    let error = unsafe { GetLastError() };
    if error != ERROR_WORKING_SET_QUOTA || !grow_working_set(len) {
        return false;
    }
    // SAFETY: as for the first call.
    unsafe { VirtualLock(ptr.cast_const().cast(), len) != 0 }
}

/// `WerRegisterExcludedMemoryBlock` (Windows 10 1709 and later).
type WerRegister = unsafe extern "system" fn(*const c_void, u32) -> i32;
/// `WerUnregisterExcludedMemoryBlock`.
type WerUnregister = unsafe extern "system" fn(*const c_void) -> i32;

/// A cached export address: 0 = not looked up, 1 = missing.
static WER_REGISTER: AtomicUsize = AtomicUsize::new(0);
static WER_UNREGISTER: AtomicUsize = AtomicUsize::new(0);

/// Look up an export of kernel32.dll once and remember the answer.
fn kernel32_export(slot: &AtomicUsize, name: &[u8]) -> Option<usize> {
    match slot.load(Ordering::Acquire) {
        0 => {}
        1 => return None,
        addr => return Some(addr),
    }
    // "kernel32.dll" as a NUL-terminated UTF-16 string.
    let mut module_name = [0u16; 13];
    for (dst, &src) in module_name.iter_mut().zip(b"kernel32.dll") {
        *dst = u16::from(src);
    }
    // SAFETY: `module_name` is NUL terminated. kernel32 is loaded in
    // every Win32 process for its whole life, so the handle stays valid.
    let module = unsafe { GetModuleHandleW(module_name.as_ptr()) };
    let addr = if module.is_null() {
        None
    } else {
        // SAFETY: `name` is a NUL-terminated ASCII export name and
        // `module` is a valid module handle.
        unsafe { GetProcAddress(module, name.as_ptr()) }.map(|f| f as usize)
    };
    slot.store(addr.unwrap_or(1), Ordering::Release);
    addr
}

/// Leave the block out of crash dumps collected by Windows Error
/// Reporting. `false` if the system is too old to have the call or WER
/// has no room left in its table of excluded blocks.
///
/// Dumps written by other tools (a debugger, Task Manager, procdump) do
/// not look at this list.
///
/// # Safety
///
/// `[ptr, ptr + len)` must be committed memory of this process.
pub(crate) unsafe fn exclude_from_dumps(ptr: *mut u8, len: usize) -> bool {
    let Ok(size) = u32::try_from(len) else {
        return false;
    };
    let Some(addr) = kernel32_export(&WER_REGISTER, b"WerRegisterExcludedMemoryBlock\0") else {
        return false;
    };
    // SAFETY: `addr` came from `GetProcAddress` for this export, whose
    // documented type is `HRESULT (const void*, DWORD)`.
    let register = unsafe { core::mem::transmute::<usize, WerRegister>(addr) };
    // SAFETY: the range is committed memory of this process.
    unsafe { register(ptr.cast_const().cast(), size) >= 0 }
}

/// Undo [`exclude_from_dumps`]. Must be called before the memory is
/// released, or WER keeps a stale entry.
///
/// # Safety
///
/// `ptr` must be the start of a block [`exclude_from_dumps`] accepted.
pub(crate) unsafe fn include_in_dumps(ptr: *mut u8, _len: usize) {
    let Some(addr) = kernel32_export(&WER_UNREGISTER, b"WerUnregisterExcludedMemoryBlock\0") else {
        return;
    };
    // SAFETY: as in `exclude_from_dumps`; the documented type is
    // `HRESULT (const void*)`.
    let unregister = unsafe { core::mem::transmute::<usize, WerUnregister>(addr) };
    // SAFETY: the block was registered by `exclude_from_dumps`.
    let _ = unsafe { unregister(ptr.cast_const().cast()) };
}

/// Whether a locked page stays locked while it has no access. On
/// Windows it does not: `PAGE_NOACCESS` takes the page out of the
/// working set, which undoes `VirtualLock`, and a page with no access
/// cannot be locked again.
pub(crate) const SEAL_KEEPS_LOCK: bool = false;

/// Change what a range of pages may be used for.
///
/// # Safety
///
/// `[ptr, ptr + len)` must be whole committed pages of a mapping from
/// [`map_guarded`], and nothing may be using the pages in a way the new
/// access forbids.
pub(crate) unsafe fn protect(ptr: *mut u8, len: usize, access: super::Access) -> bool {
    let protect = match access {
        super::Access::None => PAGE_NOACCESS,
        super::Access::Read => PAGE_READONLY,
        super::Access::ReadWrite => PAGE_READWRITE,
    };
    let mut old = 0u32;
    // SAFETY: whole committed pages of our own mapping; `old` is a valid
    // place for the previous protection, which the call requires.
    unsafe { VirtualProtect(ptr.cast(), len, protect, &mut old) != 0 }
}

/// Windows has no `fork`: a child process never gets this memory.
///
/// # Safety
///
/// None; the signature matches the other backends.
pub(crate) unsafe fn exclude_from_fork(_ptr: *mut u8, _len: usize) -> bool {
    true
}

/// Never needed on Windows.
///
/// # Safety
///
/// None; the signature matches the other backends.
pub(crate) unsafe fn remap_zeroed(_ptr: *mut u8, _len: usize) -> bool {
    true
}

/// There is no `fork` to hook, which counts as done.
pub(crate) fn install_fork_handlers(
    _prepare: ForkHandler,
    _parent: ForkHandler,
    _child: ForkHandler,
) -> bool {
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_system_info_layout_matches_the_sdk() {
        let expected = if core::mem::size_of::<usize>() == 8 {
            48
        } else {
            36
        };
        assert_eq!(core::mem::size_of::<SYSTEM_INFO>(), expected);
    }

    #[test]
    fn test_page_size_is_a_power_of_two() {
        let page = page_size();
        assert!(page >= 4096);
        assert!(page.is_power_of_two());
    }
}
