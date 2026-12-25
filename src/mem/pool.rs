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
//! One lock guards the whole pool. It is taken to create or drop a
//! secret or to ask about its protection, never to read one.
//!
//! Most small secrets do not get as far as the lock. Each thread keeps
//! the last few small blocks it gave back, already zeroed, and hands
//! them out again to itself. Without that, threads that make and drop
//! secrets at the same time pass the pool's bookkeeping from one
//! processor's cache to the next on every call, which costs far more
//! than the bookkeeping does.

use core::cell::{Cell, UnsafeCell};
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

/// Blocks a thread keeps for itself.
const KEEP: usize = 4;
/// The largest block a thread keeps, in granules: 64 bytes.
const KEEP_GRANULES: usize = 4;

/// Set in a tag when the block's chunk is shared and locked, which is
/// the only kind of block a thread keeps. A kept block can then serve
/// any request, a strict one included.
const KEEPABLE: u32 = 1 << 31;
/// Set in a tag when the block's chunk is wiped in a forked child.
const WIPED: u32 = 1 << 30;
/// The rest of a tag: the chunk's id plus one.
const ID: u32 = WIPED - 1;

/// A block handed out by the pool.
pub(crate) struct Lease {
    /// Start of the block.
    pub(crate) ptr: NonNull<u8>,
    /// What [`free`], [`protect`], [`reopen`] and [`protection`] are
    /// given to find the block's chunk. Never zero.
    pub(crate) tag: u32,
}

/// The chunk a tag names.
fn chunk_of(tag: u32) -> u32 {
    (tag & ID).wrapping_sub(1)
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
    // What this thread kept was tagged as locked, which may no longer
    // be so. The blocks other threads kept stay marked as used: those
    // threads do not exist here to give them back.
    kept::empty(|block| inner.give_back(block));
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
        // A tag has room for this many chunks, which is more address
        // space than there is.
        if self.vacant.is_empty() && self.chunks.len() >= (ID - 1) as usize {
            return None;
        }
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

    /// The tag for a block of chunk `id`.
    fn tag(&self, id: u32) -> u32 {
        let mut tag = id + 1;
        if let Some(Some(chunk)) = self.chunks.get(id as usize) {
            if !chunk.dedicated && chunk.locked {
                tag |= KEEPABLE;
            }
            if chunk.wipe_on_fork {
                tag |= WIPED;
            }
        }
        tag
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
            return Some(Lease {
                ptr,
                tag: self.tag(id),
            });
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
    if !how.alone && size <= KEEP_GRANULES * GRANULE {
        if let Some(lease) = kept::take(size.div_ceil(GRANULE), align, zeroable) {
            return Ok(Some(lease));
        }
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
            return Ok(Some(Lease {
                ptr,
                tag: inner.tag(id),
            }));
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
/// asked for, `tag` the lease's tag, the caller must have zeroed the
/// block's `size` bytes, and the block must not be used again.
pub(crate) unsafe fn free(tag: u32, ptr: *mut u8, size: usize) {
    let Some(ptr) = NonNull::new(ptr) else {
        return;
    };
    let need = size.div_ceil(GRANULE);
    let block = Kept { ptr, tag, need };
    let back = if tag & KEEPABLE != 0 && need <= KEEP_GRANULES {
        // The thread keeps this block. If it had no room, the block it
        // has kept longest goes back in its place.
        kept::put(block)
    } else {
        Some(block)
    };
    if let Some(block) = back {
        with(|inner| inner.give_back(&block));
    }
}

impl Inner {
    /// Mark a block free again. The block is zero, and nothing uses it.
    fn give_back(&mut self, block: &Kept) {
        let chunk = chunk_of(block.tag);
        let Some(found) = self.chunks.get_mut(chunk as usize).and_then(Option::as_mut) else {
            return;
        };
        if found.dedicated {
            self.release(chunk);
            return;
        }
        let need = block.need;
        let start = (block.ptr.as_ptr() as usize - found.map.data as usize) / GRANULE;
        // Free granules are always zero: nothing but the block's bytes
        // was ever written, and the caller has zeroed those.
        #[cfg(debug_assertions)]
        {
            // SAFETY: the block is `need` granules of the chunk's data.
            let bytes = unsafe { core::slice::from_raw_parts(block.ptr.as_ptr(), need * GRANULE) };
            debug_assert!(bytes.iter().all(|&b| b == 0));
        }
        set_bits(&mut found.bits, start, need, false);
        let was_full = found.used == found.granules;
        found.used -= need;
        found.hint = found.hint.min(start);
        let empty = found.used == 0;
        let locked = found.locked;
        if was_full {
            self.open.push(chunk);
        }
        if !empty {
            return;
        }
        match self.spare {
            None => self.spare = Some(chunk),
            Some(spare) if spare == chunk => {}
            // Keep one empty chunk, and prefer a locked one.
            Some(spare) => {
                if locked && !self.is_locked(spare) {
                    self.release(spare);
                    self.spare = Some(chunk);
                } else {
                    self.release(chunk);
                }
            }
        }
    }
}

/// A block that is not in use: one a thread is keeping, or one on its
/// way back to the pool.
#[derive(Clone, Copy)]
struct Kept {
    ptr: NonNull<u8>,
    tag: u32,
    /// Granules in the block.
    need: usize,
}

/// The blocks each thread keeps for itself.
///
/// A kept block is still marked as used in its chunk, so nothing else
/// is given it, and it is zero, as every free block is. It goes back to
/// the pool when the thread makes room for a newer one or ends.
mod kept {
    use super::{with, Cell, Kept, Lease, GRANULE, KEEP, WIPED};

    struct Shelf {
        blocks: [Cell<Option<Kept>>; KEEP],
        /// Where the next block goes once every place is taken: the
        /// one that has been kept longest.
        next: Cell<usize>,
    }

    impl Drop for Shelf {
        fn drop(&mut self) {
            if self.blocks.iter().any(|slot| slot.get().is_some()) {
                with(|inner| {
                    for slot in &self.blocks {
                        if let Some(block) = slot.take() {
                            inner.give_back(&block);
                        }
                    }
                });
            }
        }
    }

    std::thread_local! {
        static SHELF: Shelf = const {
            Shelf {
                blocks: [
                    Cell::new(None),
                    Cell::new(None),
                    Cell::new(None),
                    Cell::new(None),
                ],
                next: Cell::new(0),
            }
        };
    }

    /// A kept block of exactly `need` granules, of the kind asked for.
    pub(super) fn take(need: usize, align: usize, zeroable: bool) -> Option<Lease> {
        SHELF
            .try_with(|shelf| {
                for slot in &shelf.blocks {
                    let Some(block) = slot.get() else { continue };
                    if block.need == need
                        && (block.tag & WIPED != 0) == zeroable
                        && (block.ptr.as_ptr() as usize) % align.max(GRANULE) == 0
                    {
                        slot.set(None);
                        return Some(Lease {
                            ptr: block.ptr,
                            tag: block.tag,
                        });
                    }
                }
                None
            })
            .ok()
            .flatten()
    }

    /// Keep `block`. Returns the block that has to go back to the pool:
    /// the one this displaced, or `block` itself if the thread is ending
    /// and keeps nothing any more.
    pub(super) fn put(block: Kept) -> Option<Kept> {
        SHELF
            .try_with(|shelf| {
                for slot in &shelf.blocks {
                    if slot.get().is_none() {
                        slot.set(Some(block));
                        return None;
                    }
                }
                let oldest = shelf.next.get();
                shelf.next.set((oldest + 1) % KEEP);
                shelf.blocks[oldest].replace(Some(block))
            })
            .unwrap_or(Some(block))
    }

    /// Hand every block this thread keeps to `f` and keep none.
    pub(super) fn empty(mut f: impl FnMut(&Kept)) {
        let _ = SHELF.try_with(|shelf| {
            for slot in &shelf.blocks {
                if let Some(block) = slot.take() {
                    f(&block);
                }
            }
        });
    }
}

/// Change the access of the pages a block has to itself.
///
/// `false` if the block shares its chunk with others or the system
/// refuses.
///
/// # Safety
///
/// `tag` must be the tag of a live block the caller owns, and nothing
/// may be using the block in a way the new access forbids.
pub(crate) unsafe fn protect(tag: u32, access: Access) -> bool {
    let map = with(|inner| match inner.chunks.get(chunk_of(tag) as usize) {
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
/// `tag` must be the tag of a live block the caller owns.
pub(crate) unsafe fn reopen(tag: u32) -> bool {
    // SAFETY: the caller owns the block, and full access forbids
    // nothing.
    if !unsafe { protect(tag, Access::ReadWrite) } {
        return false;
    }
    if !sys::SEAL_KEEPS_LOCK {
        with(|inner| {
            if let Some(Some(found)) = inner.chunks.get_mut(chunk_of(tag) as usize) {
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
pub(crate) fn protection(tag: u32) -> Protection {
    with(|inner| {
        let Some(found) = inner
            .chunks
            .get(chunk_of(tag) as usize)
            .and_then(Option::as_ref)
        else {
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

    /// A block of `size` bytes for plain data, as a secret would get.
    fn block(size: usize) -> Lease {
        alloc(size, 1, How::PLAIN, true).unwrap().unwrap()
    }

    /// Give a block back the way a secret does: zero, then free.
    fn give(lease: &Lease, size: usize) {
        // SAFETY: the block is `size` writable bytes that this test
        // owns and does not use again.
        unsafe {
            core::ptr::write_bytes(lease.ptr.as_ptr(), 0, size);
            free(lease.tag, lease.ptr.as_ptr(), size);
        }
    }

    #[test]
    fn test_a_tag_names_its_chunk_and_is_never_zero() {
        for id in [0u32, 1, 77, ID - 2] {
            for flags in [0, KEEPABLE, WIPED, KEEPABLE | WIPED] {
                let tag = (id + 1) | flags;
                assert_ne!(tag, 0);
                assert_eq!(chunk_of(tag), id);
            }
        }
    }

    #[test]
    fn test_a_thread_gets_back_the_block_it_just_gave() {
        std::thread::spawn(|| {
            let first = block(32);
            let at = first.ptr;
            if first.tag & KEEPABLE == 0 {
                // No locked memory to be had here, so nothing is kept.
                give(&first, 32);
                return;
            }
            // SAFETY: the block is 32 writable bytes.
            unsafe { core::ptr::write_bytes(at.as_ptr(), 0xAB, 32) };
            give(&first, 32);
            // The same size comes back from the thread's own shelf.
            let again = block(32);
            assert_eq!(again.ptr, at);
            assert_eq!(again.tag, first.tag);
            // SAFETY: the block is 32 readable bytes.
            let bytes = unsafe { core::slice::from_raw_parts(again.ptr.as_ptr(), 32) };
            assert!(bytes.iter().all(|&b| b == 0));
            // A different size, or the other kind of chunk, does not.
            give(&again, 32);
            let other = block(64);
            assert_ne!(other.ptr, at);
            let unlike = alloc(32, 1, How::PLAIN, false).unwrap().unwrap();
            assert_ne!(unlike.ptr, at);
            assert_eq!(unlike.tag & WIPED, 0);
            give(&other, 64);
            give(&unlike, 32);
        })
        .join()
        .unwrap();
    }

    #[test]
    fn test_a_thread_keeps_a_few_small_blocks_and_no_large_ones() {
        std::thread::spawn(|| {
            let probe = block(16);
            let keeps = probe.tag & KEEPABLE != 0;
            give(&probe, 16);
            if !keeps {
                return;
            }
            // More blocks than there is room for: the ones kept longest
            // go back to the pool, and the last few stay.
            let blocks: Vec<Lease> = (0..KEEP + 3).map(|_| block(48)).collect();
            let places: Vec<_> = blocks.iter().map(|lease| lease.ptr).collect();
            for lease in &blocks {
                give(lease, 48);
            }
            let mut kept = 0;
            kept::empty(|block| {
                kept += 1;
                assert!(places.contains(&block.ptr) || block.need == 1);
                with(|inner| inner.give_back(block));
            });
            assert_eq!(kept, KEEP);
            // A block past the limit is never kept.
            let large = block(KEEP_GRANULES * GRANULE + 1);
            give(&large, KEEP_GRANULES * GRANULE + 1);
            let mut kept = 0;
            kept::empty(|_| kept += 1);
            assert_eq!(kept, 0);
        })
        .join()
        .unwrap();
    }

    #[test]
    fn test_a_kept_block_serves_a_request_with_an_alignment() {
        std::thread::spawn(|| {
            let first = alloc(64, 64, How::PLAIN, true).unwrap().unwrap();
            assert_eq!(first.ptr.as_ptr() as usize % 64, 0);
            give(&first, 64);
            // Whatever comes next for a 64-byte alignment is aligned,
            // kept block or not.
            for _ in 0..8 {
                let next = alloc(64, 64, How::PLAIN, true).unwrap().unwrap();
                assert_eq!(next.ptr.as_ptr() as usize % 64, 0);
                let odd = block(64);
                give(&next, 64);
                give(&odd, 64);
            }
        })
        .join()
        .unwrap();
    }

    #[test]
    fn test_threads_that_end_give_their_blocks_back() {
        // Each thread leaves with blocks on its shelf. If they stayed
        // marked as used, a few thousand threads would fill chunk after
        // chunk: 4000 threads keeping 4 blocks of 64 bytes is 1 MiB.
        // The interpreter is slow, so it gets a fraction of the threads:
        // enough to run the path, too few to tell by the count.
        let (rounds, at_once) = if cfg!(miri) { (2, 8) } else { (40, 100) };
        let before = chunk_count();
        for _ in 0..rounds {
            let threads: Vec<_> = (0..at_once)
                .map(|_| {
                    std::thread::spawn(|| {
                        let blocks: Vec<Lease> = (0..KEEP).map(|_| block(64)).collect();
                        for lease in &blocks {
                            give(lease, 64);
                        }
                    })
                })
                .collect();
            for thread in threads {
                thread.join().unwrap();
            }
        }
        assert!(
            chunk_count() <= before + 8,
            "{} chunks before, {} after",
            before,
            chunk_count()
        );
    }

    #[test]
    fn test_shared_len_is_whole_pages() {
        assert_eq!(shared_len(4096), 16384);
        assert_eq!(shared_len(16384), 16384);
        assert_eq!(shared_len(65536), 65536);
    }
}
