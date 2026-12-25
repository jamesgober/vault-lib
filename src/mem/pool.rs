//! The pool of protected memory that secrets live in.
//!
//! Locked memory is scarce: a process may lock only a few megabytes, and
//! on some systems far less. Giving every secret its own page would use
//! that up after a few hundred keys. The pool maps a chunk at a time,
//! locks it, leaves it out of dumps and forked children, and hands out
//! small blocks from it, so thousands of keys share a handful of pages.
//!
//! A chunk is `[guard page][data][guard page]`. The data of a shared
//! chunk is cut into 16-byte granules tracked by a bitmap that lives in
//! ordinary memory, so nothing but secrets is ever written to the
//! protected pages. A secret larger than a quarter of a chunk gets a
//! mapping of its own.
//!
//! There are two kinds of shared chunk. One is wiped in a forked child;
//! it holds only data for which all-zero bytes are a valid value. The
//! other is inherited as usual and holds everything else, because a
//! value with pointers in it would be broken, not hidden, by zeroing.
//!
//! One lock guards the whole pool. It is only taken to create or drop a
//! secret or to ask about its protection, never to read one.

use core::cell::UnsafeCell;
use core::ptr::NonNull;
use core::sync::atomic::{AtomicBool, Ordering};
use std::vec::Vec;

use super::How;
use crate::sys::{self, Access, Mapping};
use crate::{Error, Protection};

/// The unit blocks are measured in, and the smallest block.
const GRANULE: usize = 16;
/// Data bytes in a shared chunk, before rounding up to whole pages.
const SHARED_DATA: usize = 16 * 1024;

/// A block handed out by the pool.
pub(crate) struct Lease {
    /// Start of the block.
    pub(crate) ptr: NonNull<u8>,
    /// The chunk it came from, for [`free`] and [`protection`].
    pub(crate) chunk: u32,
}

struct Chunk {
    map: Mapping,
    /// One bit per granule, set while the granule is in use. Empty for a
    /// dedicated chunk.
    bits: Vec<u64>,
    /// Granules in the chunk.
    granules: usize,
    /// Granules in use.
    used: usize,
    /// No granule below this index is free.
    hint: usize,
    /// The chunk holds one large secret and is unmapped when it goes.
    dedicated: bool,
    /// The chunk is meant to be wiped in a forked child.
    wipe_on_fork: bool,
    /// The operating system locked the pages.
    locked: bool,
    /// The pages are left out of dumps.
    no_dump: bool,
    /// The pages are kept out of forked children.
    no_fork: bool,
}

struct Inner {
    /// Chunks by id. A freed id is reused.
    chunks: Vec<Option<Chunk>>,
    /// Ids free for reuse.
    vacant: Vec<u32>,
    /// Shared chunks that are not full.
    open: Vec<u32>,
    /// One empty shared chunk is kept so that making and dropping a
    /// single secret in a loop does not map and unmap each time.
    spare: Option<u32>,
    /// A lock was refused and no locked chunk has been released since.
    lock_exhausted: bool,
    /// The fork handlers were registered (or registering was tried).
    hooked: bool,
    /// The fork handlers are in place.
    fork_ready: bool,
}

/// A spin lock, so the fork handlers can hold it across `fork`. The
/// holder only does bitmap work and the odd system call.
struct SpinLock(AtomicBool);

impl SpinLock {
    fn lock(&self) {
        let mut round = 0u32;
        loop {
            // Look before trying to take it: a failed swap would pull the
            // cache line away from the holder and from every other waiter.
            if !self.0.load(Ordering::Relaxed)
                && self
                    .0
                    .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
                    .is_ok()
            {
                return;
            }
            if round < 10 {
                // Back off for longer each time: 1, 2, 4 ... 512 pauses.
                for _ in 0..(1u32 << round) {
                    core::hint::spin_loop();
                }
                round += 1;
            } else {
                std::thread::yield_now();
            }
        }
    }

    fn unlock(&self) {
        self.0.store(false, Ordering::Release);
    }
}

struct Pool {
    lock: SpinLock,
    inner: UnsafeCell<Inner>,
}

// SAFETY: `inner` is only reached through `with`, which holds `lock`, or
// from the fork handlers, which hold it across the fork.
unsafe impl Sync for Pool {}

static POOL: Pool = Pool {
    lock: SpinLock(AtomicBool::new(false)),
    inner: UnsafeCell::new(Inner {
        chunks: Vec::new(),
        vacant: Vec::new(),
        open: Vec::new(),
        spare: None,
        lock_exhausted: false,
        hooked: false,
        fork_ready: false,
    }),
};

/// Run `f` with the pool locked.
fn with<R>(f: impl FnOnce(&mut Inner) -> R) -> R {
    struct Unlock;
    impl Drop for Unlock {
        fn drop(&mut self) {
            POOL.lock.unlock();
        }
    }
    POOL.lock.lock();
    let _unlock = Unlock;
    // SAFETY: the lock is held until `_unlock` drops, so this is the only
    // reference to the pool's state.
    f(unsafe { &mut *POOL.inner.get() })
}

/// Runs in the forking thread before `fork`: take the pool lock so the
/// child never starts with it held by a thread that does not exist there.
unsafe extern "C" fn fork_prepare() {
    POOL.lock.lock();
}

/// Runs in the parent after `fork`.
unsafe extern "C" fn fork_parent() {
    POOL.lock.unlock();
}

/// Runs in the child after `fork`. Where the system left the pages out
/// of the child, zeroed ones are mapped in their place. Locks are not
/// inherited, so each chunk that had one asks for it again.
unsafe extern "C" fn fork_child() {
    // SAFETY: `fork_prepare` took the lock in the thread that forked,
    // which is the only thread in the child.
    let inner = unsafe { &mut *POOL.inner.get() };
    for chunk in inner.chunks.iter_mut().flatten() {
        if sys::REMAP_AFTER_FORK && chunk.no_fork {
            // SAFETY: this is the child, and the range was accepted by
            // `exclude_from_fork` in the parent. If the call fails the
            // range stays unmapped and any use of it faults, which is
            // the safe outcome for memory that must not be read here.
            let _ = unsafe { sys::remap_zeroed(chunk.map.data, chunk.map.data_len) };
        }
        if chunk.locked {
            // SAFETY: the range is the chunk's data. If the remap above
            // failed it is unmapped, and the kernel refuses the call.
            chunk.locked = unsafe { sys::lock(chunk.map.data, chunk.map.data_len) };
        }
    }
    inner.lock_exhausted = false;
    POOL.lock.unlock();
}

/// Bytes of data in a shared chunk on this system.
fn shared_len(page: usize) -> usize {
    SHARED_DATA.max(page).next_multiple_of(page)
}

/// The first used granule in `[start, start + len)`.
fn first_used(bits: &[u64], start: usize, len: usize) -> Option<usize> {
    (start..start + len).find(|&i| (bits[i / 64] >> (i % 64)) & 1 == 1)
}

/// Find `need` free granules in a row, starting at a multiple of `step`.
fn find_run(bits: &[u64], granules: usize, from: usize, need: usize, step: usize) -> Option<usize> {
    let mut start = from.next_multiple_of(step);
    while start + need <= granules {
        // Skip a whole word of used granules at once.
        if start % 64 == 0 && bits[start / 64] == u64::MAX {
            start = (start + 64).next_multiple_of(step);
            continue;
        }
        match first_used(bits, start, need) {
            None => return Some(start),
            Some(used) => start = (used + 1).next_multiple_of(step),
        }
    }
    None
}

fn set_bits(bits: &mut [u64], start: usize, len: usize, on: bool) {
    for i in start..start + len {
        if on {
            bits[i / 64] |= 1 << (i % 64);
        } else {
            bits[i / 64] &= !(1 << (i % 64));
        }
    }
}

impl Inner {
    /// Map a chunk and ask for every protection. `None` if the system
    /// will not map it.
    fn map_chunk(
        &mut self,
        data_len: usize,
        dedicated: bool,
        wipe_on_fork: bool,
        try_lock: bool,
    ) -> Option<Chunk> {
        let map = sys::map_guarded(data_len)?;
        if !self.hooked {
            self.hooked = true;
            self.fork_ready = sys::install_fork_handlers(fork_prepare, fork_parent, fork_child);
        }
        // SAFETY: `[data, data + data_len)` is the fresh mapping's data.
        let locked = try_lock && unsafe { sys::lock(map.data, map.data_len) };
        // SAFETY: as above; these are whole pages of our own mapping.
        let no_dump = unsafe { sys::exclude_from_dumps(map.data, map.data_len) };
        // Where the child has to map pages back in, do not leave them
        // out unless the handler that does so is in place.
        let can_fork = wipe_on_fork && (self.fork_ready || !sys::REMAP_AFTER_FORK);
        // SAFETY: as above.
        let no_fork = can_fork && unsafe { sys::exclude_from_fork(map.data, map.data_len) };
        let granules = if dedicated { 0 } else { data_len / GRANULE };
        Some(Chunk {
            map,
            bits: alloc::vec![0u64; granules.div_ceil(64)],
            granules,
            used: 0,
            hint: 0,
            dedicated,
            wipe_on_fork,
            locked,
            no_dump,
            no_fork,
        })
    }

    /// Give a chunk an id.
    fn adopt(&mut self, chunk: Chunk) -> u32 {
        if let Some(id) = self.vacant.pop() {
            self.chunks[id as usize] = Some(chunk);
            id
        } else {
            self.chunks.push(Some(chunk));
            u32::try_from(self.chunks.len() - 1).unwrap_or(u32::MAX)
        }
    }

    /// Unmap a chunk and forget it.
    fn release(&mut self, id: u32) {
        let Some(chunk) = self.chunks.get_mut(id as usize).and_then(Option::take) else {
            return;
        };
        if chunk.no_dump {
            // SAFETY: the range is the one `exclude_from_dumps` accepted,
            // and it is still mapped.
            unsafe { sys::include_in_dumps(chunk.map.data, chunk.map.data_len) };
        }
        // SAFETY: the mapping is live and nothing refers to it any more:
        // a shared chunk is only released empty, a dedicated one by its
        // single owner.
        unsafe { sys::unmap(&chunk.map) };
        if chunk.locked {
            self.lock_exhausted = false;
        }
        self.open.retain(|&open| open != id);
        if self.spare == Some(id) {
            self.spare = None;
        }
        self.vacant.push(id);
    }

    /// Take a block from an open chunk of the right kind.
    fn take(
        &mut self,
        need: usize,
        step: usize,
        wipe_on_fork: bool,
        want_locked: bool,
    ) -> Option<Lease> {
        for at in (0..self.open.len()).rev() {
            let id = self.open[at];
            let Some(chunk) = self.chunks[id as usize].as_mut() else {
                continue;
            };
            if chunk.wipe_on_fork != wipe_on_fork {
                continue;
            }
            if chunk.locked != want_locked {
                continue;
            }
            let Some(start) = find_run(&chunk.bits, chunk.granules, chunk.hint, need, step) else {
                continue;
            };
            set_bits(&mut chunk.bits, start, need, true);
            chunk.used += need;
            if start == chunk.hint {
                chunk.hint = start + need;
            }
            // SAFETY: `start + need` granules fit in the chunk's data.
            let ptr = unsafe { NonNull::new_unchecked(chunk.map.data.add(start * GRANULE)) };
            if chunk.used == chunk.granules {
                let _ = self.open.swap_remove(at);
            }
            if self.spare == Some(id) {
                self.spare = None;
            }
            return Some(Lease { ptr, chunk: id });
        }
        None
    }

    /// Map a new shared chunk, open it, and return its id.
    fn open_chunk(&mut self, wipe_on_fork: bool, try_lock: bool) -> Option<u32> {
        let chunk = self.map_chunk(shared_len(sys::page_size()), false, wipe_on_fork, try_lock)?;
        let id = self.adopt(chunk);
        self.open.push(id);
        Some(id)
    }

    fn is_locked(&self, id: u32) -> bool {
        self.chunks[id as usize].as_ref().is_some_and(|c| c.locked)
    }
}

/// The error a strict request fails with.
fn refusal() -> Error {
    if sys::SUPPORTED.locked {
        Error::LockRefused
    } else {
        Error::LockUnsupported
    }
}

/// Get a block of `size` bytes aligned to `align`.
///
/// `zeroable` says that all-zero bytes are a valid value of what will be
/// stored, which lets the block come from memory that is wiped in a
/// forked child.
///
/// `Ok(None)` means the pool cannot serve the request and the caller
/// should use the heap. With `strict`, the block is either locked or the
/// call fails; it never returns `Ok(None)`.
pub(crate) fn alloc(
    size: usize,
    align: usize,
    how: How,
    zeroable: bool,
) -> Result<Option<Lease>, Error> {
    debug_assert!(size > 0);
    let strict = how.strict;
    let page = sys::page_size();
    if align > page {
        return if strict { Err(refusal()) } else { Ok(None) };
    }
    with(|inner| {
        // A large secret gets a mapping of its own, and so does one that
        // asks for it.
        if how.alone || size > shared_len(page) / 4 {
            let Some(data_len) = size.checked_next_multiple_of(page) else {
                return if strict { Err(refusal()) } else { Ok(None) };
            };
            let Some(chunk) = inner.map_chunk(data_len, true, zeroable, true) else {
                return if strict { Err(refusal()) } else { Ok(None) };
            };
            if strict && !chunk.locked {
                let id = inner.adopt(chunk);
                inner.release(id);
                return Err(refusal());
            }
            // SAFETY: a mapping's data pointer is never null.
            let ptr = unsafe { NonNull::new_unchecked(chunk.map.data) };
            let id = inner.adopt(chunk);
            return Ok(Some(Lease { ptr, chunk: id }));
        }

        let need = size.div_ceil(GRANULE);
        let step = align.max(GRANULE) / GRANULE;

        if let Some(lease) = inner.take(need, step, zeroable, true) {
            return Ok(Some(lease));
        }
        // No room in a locked chunk. Map one, unless a lock was refused
        // and nothing has been released since; a strict request always
        // tries.
        let mut fresh = None;
        if strict || !inner.lock_exhausted {
            fresh = inner.open_chunk(zeroable, true);
            if let Some(id) = fresh {
                if inner.is_locked(id) {
                    return Ok(inner.take(need, step, zeroable, true));
                }
                inner.lock_exhausted = true;
            }
        }
        if strict {
            if let Some(id) = fresh {
                inner.release(id);
            }
            return Err(refusal());
        }
        // Unlocked memory still gets the other protections. Use an
        // unlocked chunk that is already there before keeping a new one.
        if let Some(id) = fresh {
            let _ = inner.open.pop();
            if let Some(lease) = inner.take(need, step, zeroable, false) {
                inner.release(id);
                return Ok(Some(lease));
            }
            inner.open.push(id);
            return Ok(inner.take(need, step, zeroable, false));
        }
        if let Some(lease) = inner.take(need, step, zeroable, false) {
            return Ok(Some(lease));
        }
        if inner.open_chunk(zeroable, false).is_none() {
            return Ok(None);
        }
        Ok(inner.take(need, step, zeroable, false))
    })
}

/// Return a block to the pool.
///
/// # Safety
///
/// `ptr` and `size` must be exactly what [`alloc`] returned and was
/// asked for, `chunk` the lease's chunk, the caller must have zeroed the
/// block's `size` bytes, and the block must not be used again.
pub(crate) unsafe fn free(chunk: u32, ptr: *mut u8, size: usize) {
    with(|inner| {
        let Some(found) = inner
            .chunks
            .get_mut(chunk as usize)
            .and_then(Option::as_mut)
        else {
            return;
        };
        if found.dedicated {
            inner.release(chunk);
            return;
        }
        let need = size.div_ceil(GRANULE);
        let start = (ptr as usize - found.map.data as usize) / GRANULE;
        // Free granules are always zero: nothing but the block's `size`
        // bytes was ever written, and the caller has zeroed those.
        // SAFETY: the block is `size` readable bytes of the chunk.
        debug_assert!(unsafe { core::slice::from_raw_parts(ptr, size) }
            .iter()
            .all(|&b| b == 0));
        set_bits(&mut found.bits, start, need, false);
        let was_full = found.used == found.granules;
        found.used -= need;
        found.hint = found.hint.min(start);
        let empty = found.used == 0;
        let locked = found.locked;
        if was_full {
            inner.open.push(chunk);
        }
        if !empty {
            return;
        }
        match inner.spare {
            None => inner.spare = Some(chunk),
            Some(spare) if spare == chunk => {}
            // Keep one empty chunk, and prefer a locked one.
            Some(spare) => {
                if locked && !inner.is_locked(spare) {
                    inner.release(spare);
                    inner.spare = Some(chunk);
                } else {
                    inner.release(chunk);
                }
            }
        }
    });
}

/// Change the access of the pages a block has to itself.
///
/// `false` if the block shares its chunk with others or the system
/// refuses.
///
/// # Safety
///
/// `chunk` must be the chunk of a live block the caller owns, and
/// nothing may be using the block in a way the new access forbids.
pub(crate) unsafe fn protect(chunk: u32, access: Access) -> bool {
    let map = with(|inner| match inner.chunks.get(chunk as usize) {
        Some(Some(chunk)) if chunk.dedicated => Some(chunk.map),
        _ => None,
    });
    // The system call is made outside the pool's lock. The chunk cannot
    // go away meanwhile: only the block's owner releases it.
    match map {
        // SAFETY: the range is the data of a live mapping that holds
        // this one block; the caller vouches for how it is used.
        Some(map) => unsafe { sys::protect(map.data, map.data_len, access) },
        None => false,
    }
}

/// Give the pages a block has to itself full access again, and lock
/// them again if taking access away undid the lock.
///
/// `false` if the block shares its chunk or the system would not open
/// the pages. A lock that cannot be had back is reported by
/// [`protection`] from then on.
///
/// # Safety
///
/// `chunk` must be the chunk of a live block the caller owns.
pub(crate) unsafe fn reopen(chunk: u32) -> bool {
    // SAFETY: the caller owns the block, and full access forbids
    // nothing.
    if !unsafe { protect(chunk, Access::ReadWrite) } {
        return false;
    }
    if !sys::SEAL_KEEPS_LOCK {
        with(|inner| {
            if let Some(Some(found)) = inner.chunks.get_mut(chunk as usize) {
                if found.locked {
                    // SAFETY: the range is the data of a live mapping,
                    // committed and readable again.
                    found.locked = unsafe { sys::lock(found.map.data, found.map.data_len) };
                }
            }
        });
    }
    true
}

/// What the operating system did for the chunk a block lives in.
pub(crate) fn protection(chunk: u32) -> Protection {
    with(|inner| {
        let Some(found) = inner.chunks.get(chunk as usize).and_then(Option::as_ref) else {
            return Protection::NONE;
        };
        Protection {
            locked: found.locked,
            dump_excluded: found.no_dump,
            fork_excluded: found.no_fork || !cfg!(unix),
            guard_pages: sys::SUPPORTED.guard_pages,
        }
    })
}

/// Chunks currently mapped. For tests.
#[cfg(test)]
pub(crate) fn chunk_count() -> usize {
    with(|inner| inner.chunks.iter().flatten().count())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_find_run_empty_bitmap_returns_aligned_start() {
        let bits = [0u64; 4];
        assert_eq!(find_run(&bits, 256, 0, 3, 1), Some(0));
        assert_eq!(find_run(&bits, 256, 5, 3, 4), Some(8));
        assert_eq!(find_run(&bits, 256, 0, 256, 1), Some(0));
        assert_eq!(find_run(&bits, 256, 0, 257, 1), None);
    }

    #[test]
    fn test_find_run_skips_used_granules_and_full_words() {
        let mut bits = [0u64; 4];
        set_bits(&mut bits, 0, 64, true);
        set_bits(&mut bits, 66, 1, true);
        assert_eq!(find_run(&bits, 256, 0, 2, 1), Some(64));
        assert_eq!(find_run(&bits, 256, 0, 3, 1), Some(67));
        assert_eq!(find_run(&bits, 256, 0, 2, 8), Some(64));
        assert_eq!(find_run(&bits, 256, 0, 3, 8), Some(72));
        set_bits(&mut bits, 64, 192, true);
        assert_eq!(find_run(&bits, 256, 0, 1, 1), None);
    }

    #[test]
    fn test_find_run_last_granules_fit_exactly() {
        let mut bits = [0u64; 1];
        set_bits(&mut bits, 0, 60, true);
        assert_eq!(find_run(&bits, 64, 0, 4, 1), Some(60));
        assert_eq!(find_run(&bits, 64, 0, 5, 1), None);
        assert_eq!(find_run(&bits, 64, 0, 4, 4), Some(60));
        assert_eq!(find_run(&bits, 64, 0, 2, 8), None);
    }

    #[test]
    fn test_set_bits_round_trip_across_word_boundary() {
        let mut bits = [0u64; 2];
        set_bits(&mut bits, 60, 10, true);
        assert_eq!(first_used(&bits, 0, 128), Some(60));
        assert_eq!(first_used(&bits, 70, 58), None);
        set_bits(&mut bits, 60, 10, false);
        assert_eq!(bits, [0, 0]);
    }

    #[test]
    fn test_shared_len_is_whole_pages() {
        assert_eq!(shared_len(4096), 16384);
        assert_eq!(shared_len(16384), 16384);
        assert_eq!(shared_len(65536), 65536);
    }
}
