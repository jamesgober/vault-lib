//! The rule that lets many threads read a vault entry while another
//! removes it, without a lock on the read path.
//!
//! A [`Gate`] holds one value. Readers announce themselves in a slot of a
//! shared [`Readers`] table, check that the gate is still open, read, and
//! clear the slot. Removing the value closes the gate first and then
//! takes the value out only once no announced reader is left; if one is
//! still inside, that reader takes it out on its way out. Nobody waits
//! for anybody.
//!
//! Why this is sound: a reader writes its slot and then loads the state;
//! a remover stores the state and then loads the slots. Every one of
//! these operations is sequentially consistent, so they fall into one
//! order, and in that order either the reader's slot write comes before
//! the remover's look at that slot (the remover sees the reader and
//! leaves the value alone) or it comes after (the reader's later load
//! sees the gate closed and never touches the value).
//!
//! A thread's slot is on a cache line of its own, so readers on
//! different threads write to different lines and do not slow each
//! other down.
//!
//! This file has no dependencies of its own: the atomics and the cell
//! come from the parent's `sync` module, so the same code is built
//! against a model checker's versions of them in the `loom` crate.

use super::sync::{AtomicU8, AtomicUsize, Cell, Ordering};

/// The value is there and may be read.
const OPEN: u8 = 0;
/// Closed to new readers. The value is still there, waiting for the last
/// reader to leave.
const CLOSED: u8 = 1;
/// The value has been taken out.
const EMPTY: u8 = 2;

/// How many slots a reader tries before it falls back to the gate's own
/// counter.
const PROBES: usize = 4;

/// One reader's announcement: zero when free, otherwise the address of
/// the gate being read.
#[repr(align(64))]
struct Slot(AtomicUsize);

/// The table readers announce themselves in. One per vault.
pub(crate) struct Readers {
    slots: Box<[Slot]>,
}

impl Readers {
    /// A table with `count` slots (at least one).
    pub(crate) fn new(count: usize) -> Self {
        let slots = (0..count.max(1))
            .map(|_| Slot(AtomicUsize::new(0)))
            .collect();
        Self { slots }
    }

    /// Claim a free slot near `hint` for the gate at `gate`.
    fn claim(&self, gate: usize, hint: usize) -> Option<Seat> {
        let count = self.slots.len();
        for probe in 0..PROBES.min(count) {
            let index = hint.wrapping_add(probe) % count;
            if self.slots[index]
                .0
                .compare_exchange(0, gate, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
            {
                return Seat::new(index);
            }
        }
        None
    }

    /// Whether any slot announces a reader of the gate at `gate`.
    fn any(&self, gate: usize) -> bool {
        self.slots
            .iter()
            .any(|slot| slot.0.load(Ordering::SeqCst) == gate)
    }
}

/// Proof that a reader announced itself at one gate.
///
/// It is one word, and a read hands it around by value, so anything
/// added here is paid for on every read.
#[derive(Debug)]
pub(crate) struct Ticket {
    /// The slot the reader holds, or `None` if it is counted in the
    /// gate's own counter.
    slot: Option<Seat>,
}

/// The index of a slot, kept one higher so that zero is free to mean
/// "no slot" and "no ticket".
#[derive(Clone, Copy, Debug)]
struct Seat(core::num::NonZeroUsize);

impl Seat {
    fn new(index: usize) -> Option<Self> {
        core::num::NonZeroUsize::new(index.wrapping_add(1)).map(Self)
    }

    fn index(self) -> usize {
        self.0.get() - 1
    }
}

/// One value that can be read by many and removed by one.
pub(crate) struct Gate<V> {
    state: AtomicU8,
    /// Readers that found no free slot.
    crowd: AtomicUsize,
    value: Cell<Option<V>>,
}

// SAFETY: the value is reached only under the rule described at the top
// of this file: shared references while the gate is open and the reader
// is announced, and one exclusive access by whoever moves the state to
// `EMPTY`. That makes a `Gate` as shareable as an `RwLock<Option<V>>`.
unsafe impl<V: Send + Sync> Sync for Gate<V> {}
// SAFETY: a gate owns its value.
unsafe impl<V: Send> Send for Gate<V> {}

impl<V> Gate<V> {
    /// An open gate holding `value`.
    pub(crate) fn new(value: V) -> Self {
        Self {
            state: AtomicU8::new(OPEN),
            crowd: AtomicUsize::new(0),
            value: Cell::new(Some(value)),
        }
    }

    fn address(&self) -> usize {
        self as *const Self as usize
    }

    /// Whether the gate is still open. A `true` answer can be out of
    /// date by the time it is used; [`enter`](Self::enter) is the check
    /// that counts.
    pub(crate) fn is_open(&self) -> bool {
        self.state.load(Ordering::SeqCst) == OPEN
    }

    /// Announce a reader. `None` if the gate is closed.
    ///
    /// A ticket must be handed back with [`leave`](Self::leave), with
    /// the same `readers`.
    ///
    /// This is the read path, so it is written out here and not in
    /// terms of [`try_enter`](Self::try_enter): carrying a value that
    /// is almost never there back through the return costs a third of
    /// a read.
    pub(crate) fn enter(&self, readers: &Readers, hint: usize) -> Option<Ticket> {
        let gate = self.address();
        let slot = readers.claim(gate, hint);
        if slot.is_none() {
            let _ = self.crowd.fetch_add(1, Ordering::SeqCst);
        }
        let ticket = Ticket { slot };
        if self.state.load(Ordering::SeqCst) == OPEN {
            Some(ticket)
        } else {
            self.leave(readers, ticket);
            None
        }
    }

    /// As [`enter`](Self::enter), but drops nothing: if the gate is
    /// closed and this caller turns out to be the one that takes the
    /// value out, the value is returned for the caller to drop when it
    /// suits, for instance once a lock has been let go.
    pub(crate) fn try_enter(&self, readers: &Readers, hint: usize) -> Result<Ticket, Option<V>> {
        let gate = self.address();
        let slot = readers.claim(gate, hint);
        if slot.is_none() {
            let _ = self.crowd.fetch_add(1, Ordering::SeqCst);
        }
        let ticket = Ticket { slot };
        if self.state.load(Ordering::SeqCst) == OPEN {
            Ok(ticket)
        } else {
            Err(self.leave_taking(readers, ticket))
        }
    }

    /// The value, for a reader that holds a ticket.
    ///
    /// # Safety
    ///
    /// The caller must hold a ticket from [`enter`](Self::enter) on this
    /// gate that has not been handed back, and must not use the
    /// reference after handing it back.
    pub(crate) unsafe fn value(&self) -> &V {
        // SAFETY: the ticket was issued while the gate was open, and the
        // value is not taken out while an announced reader remains, so
        // the cell holds `Some` and nothing writes to it.
        unsafe {
            self.value.with(|value| match &*value {
                Some(value) => &*(value as *const V),
                None => unreachable_empty(),
            })
        }
    }

    /// Hand a ticket back. If the gate was closed meanwhile and this was
    /// the last reader, the value is dropped here.
    pub(crate) fn leave(&self, readers: &Readers, ticket: Ticket) {
        self.own(readers, &ticket);
        match ticket.slot {
            Some(seat) => readers.slots[seat.index()].0.store(0, Ordering::SeqCst),
            None => {
                let _ = self.crowd.fetch_sub(1, Ordering::SeqCst);
            }
        }
        if self.state.load(Ordering::SeqCst) == CLOSED {
            drop(self.finish(readers));
        }
    }

    /// Hand a ticket back. If the gate was closed meanwhile and this was
    /// the last reader, the value comes back to the caller.
    pub(crate) fn leave_taking(&self, readers: &Readers, ticket: Ticket) -> Option<V> {
        self.own(readers, &ticket);
        match ticket.slot {
            Some(seat) => readers.slots[seat.index()].0.store(0, Ordering::SeqCst),
            None => {
                let _ = self.crowd.fetch_sub(1, Ordering::SeqCst);
            }
        }
        if self.state.load(Ordering::SeqCst) == CLOSED {
            self.finish(readers)
        } else {
            None
        }
    }

    /// Read the value. `None` if the gate is closed.
    pub(crate) fn read<R>(
        &self,
        readers: &Readers,
        hint: usize,
        f: impl FnOnce(&V) -> R,
    ) -> Option<R> {
        let ticket = self.enter(readers, hint)?;
        Some(self.read_with(readers, ticket, f))
    }

    /// Read the value as the reader `ticket` announced, and hand the
    /// ticket back. The ticket must be one from this gate and `readers`.
    pub(crate) fn read_with<R>(
        &self,
        readers: &Readers,
        ticket: Ticket,
        f: impl FnOnce(&V) -> R,
    ) -> R {
        /// Hands the ticket back even if `f` panics.
        struct Inside<'a, V> {
            gate: &'a Gate<V>,
            readers: &'a Readers,
            ticket: Option<Ticket>,
        }
        impl<V> Drop for Inside<'_, V> {
            fn drop(&mut self) {
                if let Some(ticket) = self.ticket.take() {
                    self.gate.leave(self.readers, ticket);
                }
            }
        }

        self.own(readers, &ticket);
        let inside = Inside {
            gate: self,
            readers,
            ticket: Some(ticket),
        };
        let result = self.value.with(|value| {
            // SAFETY: `inside` holds the ticket until after `f` returns.
            // The ticket was issued while the gate was open, and the
            // value is not taken out while an announced reader remains.
            match unsafe { &*value } {
                Some(value) => f(value),
                None => unreachable_empty(),
            }
        });
        drop(inside);
        result
    }

    /// Close the gate. The value is dropped now if no reader is inside,
    /// otherwise by the last reader to leave. `false` if the gate was
    /// already closed.
    pub(crate) fn close(&self, readers: &Readers) -> bool {
        let won = self
            .state
            .compare_exchange(OPEN, CLOSED, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok();
        if won {
            drop(self.finish(readers));
        }
        won
    }

    /// Close the gate and move the value out.
    ///
    /// `None` if the gate was already closed, or if a reader is inside:
    /// the gate is closed all the same, and that reader drops the value
    /// when it leaves.
    pub(crate) fn take(&self, readers: &Readers) -> Option<V> {
        self.state
            .compare_exchange(OPEN, CLOSED, Ordering::SeqCst, Ordering::SeqCst)
            .ok()?;
        self.finish(readers)
    }

    /// Stop if `ticket` was issued by another gate. Reading or leaving
    /// on the strength of it would break the rule this file keeps.
    ///
    /// A reader's slot holds the address of the gate it announced itself
    /// at until it leaves, so the slot says whose ticket this is. A
    /// reader counted in a gate's own counter, which happens only when
    /// the slots near it are all taken, carries nothing to check.
    fn own(&self, readers: &Readers, ticket: &Ticket) {
        if let Some(seat) = ticket.slot {
            if readers.slots[seat.index()].0.load(Ordering::SeqCst) != self.address() {
                foreign_ticket();
            }
        }
    }

    /// Take the value out of a closed gate if no reader is inside.
    fn finish(&self, readers: &Readers) -> Option<V> {
        if self.crowd.load(Ordering::SeqCst) != 0 || readers.any(self.address()) {
            return None;
        }
        self.state
            .compare_exchange(CLOSED, EMPTY, Ordering::SeqCst, Ordering::SeqCst)
            .ok()?;
        // SAFETY: the gate was closed before the look at the readers
        // above found none, so no reader holds a reference and none can
        // get one; and only one caller wins the exchange to `EMPTY`.
        unsafe { self.value.with_mut(|value| (*value).take()) }
    }
}

/// A ticket holder found the cell empty, which the rule above rules out.
/// Stop the process rather than hand out a reference to nothing.
#[cold]
#[inline(never)]
fn unreachable_empty() -> ! {
    #[allow(clippy::panic)]
    {
        panic!("vault-lib: a vault entry was emptied while it was being read")
    }
}

/// A ticket was presented at a gate that did not issue it.
#[cold]
#[inline(never)]
fn foreign_ticket() -> ! {
    #[allow(clippy::panic)]
    {
        panic!("vault-lib: a vault ticket was used at the wrong entry")
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize as Count;
    use std::sync::Arc;

    /// Counts its drops.
    struct Tracked(Arc<Count>);

    impl Drop for Tracked {
        fn drop(&mut self) {
            let _ = self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn tracked() -> (Gate<Tracked>, Arc<Count>) {
        let drops = Arc::new(Count::new(0));
        (Gate::new(Tracked(Arc::clone(&drops))), drops)
    }

    #[test]
    fn test_read_then_close_drops_the_value_once() {
        let readers = Readers::new(4);
        let (gate, drops) = tracked();
        assert!(gate.is_open());
        assert_eq!(gate.read(&readers, 0, |_| 5), Some(5));
        assert!(gate.close(&readers));
        assert_eq!(drops.load(Ordering::SeqCst), 1);
        assert!(!gate.is_open());
        assert!(!gate.close(&readers));
        assert_eq!(gate.read(&readers, 0, |_| 5), None);
        assert!(gate.take(&readers).is_none());
        drop(gate);
        assert_eq!(drops.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn test_take_moves_the_value_out() {
        let readers = Readers::new(4);
        let (gate, drops) = tracked();
        let value = gate.take(&readers);
        assert!(value.is_some());
        assert_eq!(drops.load(Ordering::SeqCst), 0);
        drop(value);
        assert_eq!(drops.load(Ordering::SeqCst), 1);
        assert!(gate.take(&readers).is_none());
    }

    #[test]
    fn test_close_waits_for_the_last_ticket() {
        let readers = Readers::new(4);
        let (gate, drops) = tracked();
        let first = gate.enter(&readers, 0);
        let second = gate.enter(&readers, 0);
        assert!(first.is_some() && second.is_some());
        assert!(gate.close(&readers));
        assert!(gate.enter(&readers, 0).is_none());
        assert_eq!(drops.load(Ordering::SeqCst), 0);
        if let Some(ticket) = first {
            gate.leave(&readers, ticket);
        }
        assert_eq!(drops.load(Ordering::SeqCst), 0);
        if let Some(ticket) = second {
            gate.leave(&readers, ticket);
        }
        assert_eq!(drops.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn test_take_with_a_reader_inside_leaves_the_value_to_the_reader() {
        let readers = Readers::new(4);
        let (gate, drops) = tracked();
        let ticket = gate.enter(&readers, 0);
        assert!(gate.take(&readers).is_none());
        assert!(!gate.is_open());
        assert_eq!(drops.load(Ordering::SeqCst), 0);
        if let Some(ticket) = ticket {
            gate.leave(&readers, ticket);
        }
        assert_eq!(drops.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn test_readers_beyond_the_slots_are_still_counted() {
        let readers = Readers::new(1);
        let (gate, drops) = tracked();
        let tickets: Vec<Ticket> = (0..5)
            .filter_map(|hint| gate.enter(&readers, hint))
            .collect();
        assert_eq!(tickets.len(), 5);
        assert_eq!(
            tickets
                .iter()
                .filter(|ticket| ticket.slot.is_some())
                .count(),
            1
        );
        assert!(gate.close(&readers));
        for ticket in tickets {
            assert_eq!(drops.load(Ordering::SeqCst), 0);
            gate.leave(&readers, ticket);
        }
        assert_eq!(drops.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn test_one_table_serves_many_gates() {
        let readers = Readers::new(2);
        let (first, first_drops) = tracked();
        let (second, second_drops) = tracked();
        let ticket = first.enter(&readers, 0);
        // A reader of one gate does not hold up another gate.
        assert!(second.close(&readers));
        assert_eq!(second_drops.load(Ordering::SeqCst), 1);
        assert!(first.close(&readers));
        assert_eq!(first_drops.load(Ordering::SeqCst), 0);
        if let Some(ticket) = ticket {
            first.leave(&readers, ticket);
        }
        assert_eq!(first_drops.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn test_a_panicking_reader_hands_its_ticket_back() {
        let readers = Readers::new(2);
        let (gate, drops) = tracked();
        let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = gate.read(&readers, 0, |_| panic!("on purpose"));
        }));
        assert!(caught.is_err());
        assert!(gate.close(&readers));
        assert_eq!(drops.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn test_dropping_an_open_gate_drops_the_value() {
        let (gate, drops) = tracked();
        drop(gate);
        assert_eq!(drops.load(Ordering::SeqCst), 1);
    }
}
