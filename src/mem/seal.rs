//! Storage whose pages have no access between reads.
//!
//! [`SealBox`] wraps a [`SecureBox`] that has pages to itself and keeps
//! those pages inaccessible except while a read or a write is going on.
//! It is the only code that changes page access, and the type above it
//! is safe code.
//!
//! The rule it keeps: the pages are readable whenever the reader count
//! is above zero, and the count only changes, and the access with it,
//! under one lock. A reader raises the count before it touches the
//! value and lowers it after, so no reader ever finds the pages closed.

use std::sync::{Mutex, PoisonError};

use super::SecureBox;
use crate::sys::{Access, SEAL_KEEPS_LOCK};
use crate::wipe::Wipe;
use crate::Protection;

/// What the lock guards.
struct State {
    /// Reads going on right now.
    readers: usize,
    /// The system refused to close the pages after the last use.
    left_open: bool,
}

/// A value in pages of its own that are closed between uses.
pub(crate) struct SealBox<T: ?Sized + Wipe> {
    /// `None` only once `drop` has taken it.
    inner: Option<SecureBox<T>>,
    state: Mutex<State>,
}

impl<T: ?Sized + Wipe> SealBox<T> {
    /// Close the pages of `inner`, which must have been stored with
    /// [`How::ALONE`](super::How).
    ///
    /// `None` if the pages cannot be closed: the value is in ordinary
    /// memory, shares its pages, or the system refused. The value is
    /// then wiped and dropped.
    pub(crate) fn new(inner: SecureBox<T>) -> Option<Self> {
        // SAFETY: nothing reaches the value between this call and the
        // next change of access: `inner` moves into the `SealBox`, whose
        // methods open the pages before every use. If the call fails
        // the pages are as they were, and dropping `inner` is fine.
        if !unsafe { inner.set_access(Access::None) } {
            return None;
        }
        Some(Self {
            inner: Some(inner),
            state: Mutex::new(State {
                readers: 0,
                left_open: false,
            }),
        })
    }

    /// Count a reader in, opening the pages for reading if it is the
    /// first. `false` if the system would not open them; no reader is
    /// counted then.
    ///
    /// A reader that got `true` must call [`leave`](Self::leave) once.
    pub(crate) fn enter(&self) -> bool {
        let Some(inner) = self.inner.as_ref() else {
            return false;
        };
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        // SAFETY: opening the pages for reading forbids nothing a
        // reader does, and writers need `&mut self`.
        if state.readers == 0 && !unsafe { inner.set_access(Access::Read) } {
            return false;
        }
        state.readers += 1;
        true
    }

    /// Count a reader out, and close the pages behind the last one.
    ///
    /// # Safety
    ///
    /// The caller must have been counted in by an [`enter`](Self::enter)
    /// that returned `true`, must not have left already, and must not
    /// use a reference from [`peek`](Self::peek) afterwards.
    pub(crate) unsafe fn leave(&self) {
        let Some(inner) = self.inner.as_ref() else {
            return;
        };
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.readers -= 1;
        if state.readers == 0 {
            // SAFETY: the count is zero and the lock is held, so no
            // read is going on and none can start until the pages have
            // been opened again.
            state.left_open = !unsafe { inner.set_access(Access::None) };
        }
    }

    /// The value, for a reader that is counted in.
    ///
    /// # Safety
    ///
    /// The caller must be between an [`enter`](Self::enter) that
    /// returned `true` and its [`leave`](Self::leave), and the reference
    /// must not be used after that `leave`.
    pub(crate) unsafe fn peek(&self) -> Option<&T> {
        self.inner.as_ref().map(SecureBox::get)
    }

    /// Open the pages for reading, run `f` on the value, and close them
    /// again once no read is going on. `None` if the system would not
    /// open them.
    pub(crate) fn with<R>(&self, f: impl FnOnce(&T) -> R) -> Option<R> {
        /// Counts the reader out, however the read ends.
        struct Leave<'a, T: ?Sized + Wipe>(&'a SealBox<T>);
        impl<T: ?Sized + Wipe> Drop for Leave<'_, T> {
            fn drop(&mut self) {
                // SAFETY: made only after `enter` returned `true`, and
                // the value is not used once this has run.
                unsafe { self.0.leave() };
            }
        }

        if !self.enter() {
            return None;
        }
        let leave = Leave(self);
        // SAFETY: this reader is counted in until `leave` is dropped,
        // which is after `f` returns.
        let value = unsafe { leave.0.peek() }?;
        Some(f(value))
    }

    /// Open the pages for good and give the storage back as it was
    /// before it was sealed. `None` if the system would not open them;
    /// the value is then dropped as a sealed one is.
    pub(crate) fn into_inner(mut self) -> Option<SecureBox<T>> {
        let inner = self.inner.take()?;
        if inner.reopen() {
            return Some(inner);
        }
        // Put it back for `drop`, which knows what to do with pages
        // that will not open.
        self.inner = Some(inner);
        None
    }

    /// Open the pages for writing, run `f` on the value, and close them
    /// again. `None` if the system would not open them.
    pub(crate) fn with_mut<R>(&mut self, f: impl FnOnce(&mut T) -> R) -> Option<R> {
        /// Closes the pages when the write ends, however it ends.
        struct Close<'a, T: ?Sized + Wipe> {
            state: &'a mut State,
            inner: &'a mut SecureBox<T>,
        }
        impl<T: ?Sized + Wipe> Drop for Close<'_, T> {
            fn drop(&mut self) {
                // SAFETY: the exclusive borrow that let the write happen
                // ends with this guard, so nothing is using the value.
                self.state.left_open = !unsafe { self.inner.set_access(Access::None) };
            }
        }

        let inner = self.inner.as_mut()?;
        // SAFETY: full access forbids nothing.
        if !unsafe { inner.set_access(Access::ReadWrite) } {
            return None;
        }
        let state = self.state.get_mut().unwrap_or_else(PoisonError::into_inner);
        let close = Close { state, inner };
        Some(f(close.inner.get_mut()))
    }

    /// Whether the pages are closed right now.
    pub(crate) fn is_sealed(&self) -> bool {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.readers == 0 && !state.left_open
    }

    /// What the system did for the pages, allowing for what closing
    /// them undoes.
    pub(crate) fn protection(&self) -> Protection {
        let mut protection = self
            .inner
            .as_ref()
            .map_or(Protection::NONE, SecureBox::protection);
        protection.locked &= SEAL_KEEPS_LOCK;
        protection
    }
}

impl<T: ?Sized + Wipe> Drop for SealBox<T> {
    fn drop(&mut self) {
        let Some(inner) = self.inner.take() else {
            return;
        };
        // SAFETY: full access forbids nothing.
        if unsafe { inner.set_access(Access::ReadWrite) } {
            // Wiped, zeroed and unmapped by the storage itself.
            drop(inner);
        } else {
            // The pages cannot be written, so they cannot be wiped.
            // Leave them mapped and closed; they are never used again.
            core::mem::forget(inner);
        }
    }
}
