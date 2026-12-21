//! The vault's read path, checked under every interleaving loom can
//! reach.
//!
//! `gate.rs` is the file the crate ships; only the atomics and the cell
//! under it are swapped for loom's.

#![allow(dead_code, unreachable_pub)]

mod sync {
    //! Loom's atomics treat `SeqCst` as no stronger than acquire and
    //! release: they do not model the single order all `SeqCst`
    //! operations fall into, which is the property the gate rests on,
    //! so used directly they report races that cannot happen. Every
    //! atomic operation the gate makes is `SeqCst`, so the atomics here
    //! run each operation inside one shared lock. That gives exactly
    //! one order of all operations, the same promise the real ones
    //! make, and leaves loom free to interleave the threads between
    //! operations in every way.

    pub(crate) use loom::sync::atomic::Ordering;

    loom::lazy_static! {
        static ref ORDER: loom::sync::Mutex<()> = loom::sync::Mutex::new(());
    }

    fn in_order<R>(f: impl FnOnce() -> R) -> R {
        let _held = ORDER.lock().unwrap();
        f()
    }

    macro_rules! atomic {
        ($name:ident, $value:ty) => {
            pub(crate) struct $name(loom::sync::atomic::$name);

            impl $name {
                pub(crate) fn new(value: $value) -> Self {
                    Self(loom::sync::atomic::$name::new(value))
                }

                pub(crate) fn load(&self, order: Ordering) -> $value {
                    assert_eq!(order, Ordering::SeqCst);
                    in_order(|| self.0.load(order))
                }

                pub(crate) fn store(&self, value: $value, order: Ordering) {
                    assert_eq!(order, Ordering::SeqCst);
                    in_order(|| self.0.store(value, order));
                }

                pub(crate) fn compare_exchange(
                    &self,
                    current: $value,
                    new: $value,
                    success: Ordering,
                    failure: Ordering,
                ) -> Result<$value, $value> {
                    assert_eq!((success, failure), (Ordering::SeqCst, Ordering::SeqCst));
                    in_order(|| self.0.compare_exchange(current, new, success, failure))
                }

                pub(crate) fn fetch_add(&self, value: $value, order: Ordering) -> $value {
                    assert_eq!(order, Ordering::SeqCst);
                    in_order(|| self.0.fetch_add(value, order))
                }

                pub(crate) fn fetch_sub(&self, value: $value, order: Ordering) -> $value {
                    assert_eq!(order, Ordering::SeqCst);
                    in_order(|| self.0.fetch_sub(value, order))
                }
            }
        };
    }

    atomic!(AtomicU8, u8);
    atomic!(AtomicUsize, usize);

    pub(crate) struct Cell<T>(loom::cell::UnsafeCell<T>);

    impl<T> Cell<T> {
        pub(crate) fn new(value: T) -> Self {
            Self(loom::cell::UnsafeCell::new(value))
        }

        pub(crate) fn with<R>(&self, f: impl FnOnce(*const T) -> R) -> R {
            self.0.with(f)
        }

        pub(crate) fn with_mut<R>(&self, f: impl FnOnce(*mut T) -> R) -> R {
            self.0.with_mut(f)
        }
    }
}

#[path = "../../src/vault/gate.rs"]
mod gate;

#[cfg(test)]
mod model {
    use super::gate::{Gate, Readers};
    use loom::sync::atomic::{AtomicUsize, Ordering};
    use loom::sync::Arc;
    use loom::thread;

    /// Counts its drops, and holds a number a reader can check.
    struct Tracked {
        drops: Arc<AtomicUsize>,
        number: usize,
    }

    impl Drop for Tracked {
        fn drop(&mut self) {
            let _ = self.drops.fetch_add(1, Ordering::SeqCst);
        }
    }

    struct World {
        gate: Gate<Tracked>,
        readers: Readers,
        drops: Arc<AtomicUsize>,
    }

    fn world(slots: usize) -> Arc<World> {
        let drops = Arc::new(AtomicUsize::new(0));
        Arc::new(World {
            gate: Gate::new(Tracked {
                drops: Arc::clone(&drops),
                number: 7,
            }),
            readers: Readers::new(slots),
            drops,
        })
    }

    fn check(f: impl Fn() + Sync + Send + 'static) {
        let mut builder = loom::model::Builder::new();
        builder.preemption_bound = Some(4);
        builder.check(f);
    }

    /// A reader's view: the value while the gate is open, nothing after.
    fn read(world: &World, hint: usize) -> bool {
        world
            .gate
            .read(&world.readers, hint, |value| assert_eq!(value.number, 7))
            .is_some()
    }

    #[test]
    fn reader_and_close() {
        check(|| {
            let world = world(2);
            let reader = {
                let world = Arc::clone(&world);
                thread::spawn(move || read(&world, 0))
            };
            assert!(world.gate.close(&world.readers));
            let _ = reader.join().unwrap();
            // Closed, and nobody inside: the value is gone, once.
            assert_eq!(world.drops.load(Ordering::SeqCst), 1);
            assert!(!read(&world, 0));
        });
    }

    #[test]
    fn two_readers_and_close() {
        check(|| {
            let world = world(2);
            let spawn = |hint: usize| {
                let world = Arc::clone(&world);
                thread::spawn(move || read(&world, hint))
            };
            let first = spawn(0);
            let second = spawn(1);
            assert!(world.gate.close(&world.readers));
            let _ = first.join().unwrap();
            let _ = second.join().unwrap();
            assert_eq!(world.drops.load(Ordering::SeqCst), 1);
        });
    }

    #[test]
    fn two_readers_share_one_slot_and_close() {
        check(|| {
            // One slot: the second reader inside is counted on the gate.
            let world = world(1);
            let spawn = || {
                let world = Arc::clone(&world);
                thread::spawn(move || read(&world, 0))
            };
            let first = spawn();
            let second = spawn();
            assert!(world.gate.close(&world.readers));
            let _ = first.join().unwrap();
            let _ = second.join().unwrap();
            assert_eq!(world.drops.load(Ordering::SeqCst), 1);
        });
    }

    #[test]
    fn reader_and_take() {
        check(|| {
            let world = world(2);
            let reader = {
                let world = Arc::clone(&world);
                thread::spawn(move || read(&world, 0))
            };
            let taken = world.gate.take(&world.readers);
            let _ = reader.join().unwrap();
            match taken {
                // Moved out: still whole, not yet dropped.
                Some(value) => {
                    assert_eq!(value.number, 7);
                    assert_eq!(world.drops.load(Ordering::SeqCst), 0);
                }
                // A reader was inside: it dropped the value on its way out.
                None => assert_eq!(world.drops.load(Ordering::SeqCst), 1),
            }
            assert!(!world.gate.is_open());
        });
    }

    #[test]
    fn held_ticket_and_close() {
        check(|| {
            let world = world(2);
            let holder = {
                let world = Arc::clone(&world);
                thread::spawn(move || {
                    if let Some(ticket) = world.gate.enter(&world.readers, 0) {
                        // SAFETY: the ticket is held until `leave` below.
                        let number = unsafe { world.gate.value() }.number;
                        assert_eq!(number, 7);
                        thread::yield_now();
                        // SAFETY: as above.
                        let again = unsafe { world.gate.value() }.number;
                        assert_eq!(again, 7);
                        world.gate.leave(&world.readers, ticket);
                    }
                })
            };
            assert!(world.gate.close(&world.readers));
            holder.join().unwrap();
            assert_eq!(world.drops.load(Ordering::SeqCst), 1);
        });
    }

    #[test]
    fn two_closers_and_a_reader() {
        check(|| {
            let world = world(2);
            let closer = {
                let world = Arc::clone(&world);
                thread::spawn(move || world.gate.close(&world.readers))
            };
            let reader = {
                let world = Arc::clone(&world);
                thread::spawn(move || read(&world, 1))
            };
            let here = world.gate.close(&world.readers);
            let there = closer.join().unwrap();
            let _ = reader.join().unwrap();
            // Exactly one of the two closed it.
            assert!(here != there);
            assert_eq!(world.drops.load(Ordering::SeqCst), 1);
        });
    }

    /// What `Vault::take` does once it has been admitted as a reader:
    /// close the gate behind itself and leave with the value.
    fn take_from_inside(world: &World, hint: usize) -> Option<usize> {
        let ticket = world.gate.enter(&world.readers, hint)?;
        let _ = world.gate.close(&world.readers);
        world
            .gate
            .leave_taking(&world.readers, ticket)
            .map(|value| value.number)
    }

    #[test]
    fn two_takers_from_inside() {
        check(|| {
            let world = world(2);
            let other = {
                let world = Arc::clone(&world);
                thread::spawn(move || take_from_inside(&world, 0))
            };
            let here = take_from_inside(&world, 1);
            let there = other.join().unwrap();
            // The value went to at most one of them, whole, and was
            // dropped exactly once by the time both are done.
            assert!(here.is_none() || there.is_none());
            for taken in [here, there].into_iter().flatten() {
                assert_eq!(taken, 7);
            }
            assert_eq!(world.drops.load(Ordering::SeqCst), 1);
            assert!(!world.gate.is_open());
        });
    }

    #[test]
    fn taker_from_inside_and_a_reader() {
        check(|| {
            let world = world(2);
            let reader = {
                let world = Arc::clone(&world);
                thread::spawn(move || read(&world, 0))
            };
            let taken = take_from_inside(&world, 1);
            let _ = reader.join().unwrap();
            // Admitted before anything closed the gate, so the take
            // itself cannot find it closed.
            if let Some(number) = taken {
                assert_eq!(number, 7);
            }
            assert_eq!(world.drops.load(Ordering::SeqCst), 1);
        });
    }

    #[test]
    fn late_entry_is_handed_the_leftover() {
        check(|| {
            let world = world(2);
            let closer = {
                let world = Arc::clone(&world);
                thread::spawn(move || world.gate.close(&world.readers))
            };
            match world.gate.try_enter(&world.readers, 0) {
                Ok(ticket) => {
                    let number = world
                        .gate
                        .read_with(&world.readers, ticket, |value| value.number);
                    assert_eq!(number, 7);
                    assert!(closer.join().unwrap());
                }
                // Too late. If this caller was the last one out, the
                // value is its to drop, and has not been dropped yet.
                Err(leftover) => {
                    assert!(closer.join().unwrap());
                    if let Some(value) = &leftover {
                        assert_eq!(value.number, 7);
                        assert_eq!(world.drops.load(Ordering::SeqCst), 0);
                    }
                    drop(leftover);
                }
            }
            assert_eq!(world.drops.load(Ordering::SeqCst), 1);
        });
    }

    #[test]
    fn readers_of_two_gates_share_the_table() {
        check(|| {
            let world = world(1);
            let other_drops = Arc::new(AtomicUsize::new(0));
            let other = Arc::new(Gate::new(Tracked {
                drops: Arc::clone(&other_drops),
                number: 9,
            }));
            let reader = {
                let world = Arc::clone(&world);
                let other = Arc::clone(&other);
                thread::spawn(move || {
                    let _ = other.read(&world.readers, 0, |value| assert_eq!(value.number, 9));
                })
            };
            let _ = read(&world, 0);
            assert!(world.gate.close(&world.readers));
            assert_eq!(world.drops.load(Ordering::SeqCst), 1);
            reader.join().unwrap();
            assert!(other.close(&world.readers));
            assert_eq!(other_drops.load(Ordering::SeqCst), 1);
        });
    }
}
