//! The operating-system calls.
//!
//! Every foreign call the crate makes is in this module, one file per
//! system, each exposing the same small set of functions. A system the
//! crate has no backend for gets `none`, where every request fails and
//! [`SUPPORTED`] says so; nothing above this module needs to know which
//! backend it got.
//!
//! The functions and constants are declared here from the system headers
//! instead of taken from a bindings crate, so the crate has no required
//! dependency. A backend is only enabled on targets whose calling
//! convention and constants were checked: 64-bit and 32-bit x86 and ARM
//! and 64-bit RISC-V on Linux (glibc or musl) and Android, every Apple
//! target, and Windows.

/// A mapping with an inaccessible page before and after the usable part.
///
/// Not every backend reads every field: Windows releases a mapping by its
/// base alone, and the backend for unsupported platforms never makes one.
#[allow(dead_code)]
#[derive(Debug, Clone, Copy)]
pub(crate) struct Mapping {
    /// Start of the whole mapping (the first guard page).
    pub(crate) base: *mut u8,
    /// Length of the whole mapping, guards included.
    pub(crate) total: usize,
    /// Start of the readable and writable part.
    pub(crate) data: *mut u8,
    /// Length of the readable and writable part, a multiple of the page
    /// size.
    pub(crate) data_len: usize,
}

/// What a range of pages may be used for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Access {
    /// Neither read nor written: any touch stops the process.
    None,
    /// Read only.
    Read,
    /// Read and written.
    ReadWrite,
}

/// A handler for `pthread_atfork`.
pub(crate) type ForkHandler = unsafe extern "C" fn();

#[cfg(all(
    not(miri),
    any(
        target_vendor = "apple",
        all(
            any(
                target_os = "android",
                all(target_os = "linux", any(target_env = "gnu", target_env = "musl"))
            ),
            any(
                target_arch = "x86_64",
                target_arch = "aarch64",
                target_arch = "x86",
                target_arch = "arm",
                target_arch = "riscv64"
            )
        )
    )
))]
#[path = "unix.rs"]
mod imp;

#[cfg(all(not(miri), windows))]
#[path = "windows.rs"]
mod imp;

// Miri cannot make these foreign calls. It gets a stand-in built on the
// global allocator so the pool and everything above it still run under it.
#[cfg(miri)]
#[path = "fake.rs"]
mod imp;

#[cfg(not(any(
    miri,
    windows,
    target_vendor = "apple",
    all(
        any(
            target_os = "android",
            all(target_os = "linux", any(target_env = "gnu", target_env = "musl"))
        ),
        any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "x86",
            target_arch = "arm",
            target_arch = "riscv64"
        )
    )
)))]
#[path = "none.rs"]
mod imp;

pub(crate) use imp::{
    exclude_from_dumps, exclude_from_fork, include_in_dumps, install_fork_handlers, lock,
    map_guarded, page_size, protect, remap_zeroed, unmap, REMAP_AFTER_FORK, SEAL_KEEPS_LOCK,
    SUPPORTED,
};
