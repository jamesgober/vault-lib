//! Each thread's memory of the entries it read by name last.
//!
//! Looking a name up in the vault's maps takes a shared lock and a
//! reference count, and both are written to by every thread that reads
//! the same secret. A thread that finds the entry here instead touches
//! nothing another thread writes to.
//!
//! An entry is moved out of its slot while it is in use and put back
//! afterwards, so no count changes and no reference into the slot
//! outlives a call. A remembered entry is trusted only while its gate
//! is open: removing or replacing an entry closes the gate, and a vault
//! closes every gate when it is dropped.

use std::cell::Cell;
use std::sync::Arc;

use super::Entry;

/// Names remembered per thread.
const SLOTS: usize = 16;

struct Remembered {
    /// Which vault the entry is in.
    vault: usize,
    entry: Arc<Entry>,
}

type Slot = Cell<Option<Remembered>>;

// Only used to fill the array below; each thread gets its own copy.
#[allow(clippy::declare_interior_mutable_const)]
const EMPTY: Slot = Cell::new(None);

std::thread_local! {
    static SLOTS_OF_THREAD: [Slot; SLOTS] = const { [EMPTY; SLOTS] };
}

fn index(spread: u64) -> usize {
    // The low bits pick the vault's map; use others here.
    (spread >> 32) as usize % SLOTS
}

/// Take the entry this thread remembers for `name` in `vault`, if any.
pub(super) fn take(vault: usize, spread: u64, name: &str) -> Option<Arc<Entry>> {
    SLOTS_OF_THREAD
        .try_with(|slots| {
            let slot = &slots[index(spread)];
            let remembered = slot.take()?;
            if remembered.vault == vault && *remembered.entry.name == *name {
                Some(remembered.entry)
            } else {
                slot.set(Some(remembered));
                None
            }
        })
        .ok()
        .flatten()
}

/// Remember `entry` for its name in `vault`.
pub(super) fn put(vault: usize, spread: u64, entry: Arc<Entry>) {
    // If the thread is shutting down there is nowhere to keep it.
    let _ = SLOTS_OF_THREAD.try_with(|slots| {
        drop(slots[index(spread)].replace(Some(Remembered { vault, entry })));
    });
}
