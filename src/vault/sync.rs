//! The atomics and the cell the gate is built on.
//!
//! The `loom` crate in this repository builds `gate.rs` against a model
//! checker's versions of the same names.

pub(crate) use core::sync::atomic::{AtomicU8, AtomicUsize, Ordering};

/// A cell whose contents are reached through raw pointers.
pub(crate) struct Cell<T>(core::cell::UnsafeCell<T>);

impl<T> Cell<T> {
    pub(crate) fn new(value: T) -> Self {
        Self(core::cell::UnsafeCell::new(value))
    }

    /// Run `f` with a pointer for reading.
    pub(crate) fn with<R>(&self, f: impl FnOnce(*const T) -> R) -> R {
        f(self.0.get())
    }

    /// Run `f` with a pointer for writing.
    pub(crate) fn with_mut<R>(&self, f: impl FnOnce(*mut T) -> R) -> R {
        f(self.0.get())
    }
}
