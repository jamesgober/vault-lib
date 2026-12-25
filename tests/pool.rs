//! Many secrets at once: nothing overlaps, nothing is lost, and running
//! out of lockable memory only costs the lock.

#![cfg(feature = "std")]
#![allow(clippy::unwrap_used)]

use std::sync::{Arc, Barrier};
use std::thread;

use vault_lib::{Error, ExposeSecret, Protection, Secret, SecretBytes, SecretString, Wipe};

/// The interpreter is slow, so it gets a fraction of the work.
fn scaled(count: usize) -> usize {
    if cfg!(miri) {
        (count / 100).max(20)
    } else {
        count
    }
}

/// A small deterministic generator, so the tests need no dependency.
struct Lcg(u64);

impl Lcg {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        self.0 >> 33
    }

    fn below(&mut self, bound: usize) -> usize {
        (self.next() % bound as u64) as usize
    }
}

fn pattern(seed: usize, len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| (seed.wrapping_mul(31).wrapping_add(i * 7) % 251) as u8 + 1)
        .collect()
}

#[test]
fn test_pool_ten_thousand_keys_keep_their_values() {
    let keys: Vec<Secret<[u8; 32]>> = (0..scaled(10_000) as u32)
        .map(|i| Secret::from([(i % 251) as u8 + 1; 32]))
        .collect();
    for (i, key) in keys.iter().enumerate() {
        assert_eq!(key.expose_secret(), &[(i % 251) as u8 + 1; 32], "key {i}");
    }
    // Whatever the lock limit allowed, the report is consistent with what
    // the platform can do.
    let can = Protection::supported();
    for key in &keys {
        let got = key.protection();
        assert!(can.locked || !got.locked);
        assert!(can.dump_excluded || !got.dump_excluded);
        assert!(can.guard_pages || !got.guard_pages);
    }
}

#[test]
fn test_pool_mixed_sizes_interleaved_never_overlap() {
    let mut rng = Lcg(0x5EED);
    let mut live: Vec<(usize, SecretBytes)> = Vec::new();
    for round in 0..scaled(20_000) {
        if live.len() > 300 || (!live.is_empty() && rng.below(3) == 0) {
            let at = rng.below(live.len());
            let (seed, secret) = live.swap_remove(at);
            assert_eq!(
                secret.expose_secret(),
                pattern(seed, secret.expose_secret().len())
            );
        } else {
            // Mostly small, now and then big enough for its own mapping.
            let len = match rng.below(40) {
                0 => 5_000 + rng.below(20_000),
                1 => 0,
                _ => 1 + rng.below(700),
            };
            live.push((round, SecretBytes::from(pattern(round, len))));
        }
    }
    for (seed, secret) in &live {
        assert_eq!(
            secret.expose_secret(),
            pattern(*seed, secret.expose_secret().len())
        );
    }
}

#[repr(align(64))]
#[derive(Clone, Copy)]
struct Wide([u8; 64]);

impl Wipe for Wide {
    fn wipe(&mut self) {
        self.0.wipe();
    }
}

#[test]
fn test_pool_alignment_is_kept_among_odd_sized_neighbours() {
    let mut keep = Vec::new();
    for i in 0..200usize {
        let odd = SecretBytes::from(pattern(i, 1 + i % 23));
        let wide = Secret::from(Wide([i as u8; 64]));
        let word = Secret::from(u64::MAX - i as u64);
        assert_eq!(wide.expose_secret() as *const Wide as usize % 64, 0);
        assert_eq!(word.expose_secret() as *const u64 as usize % 8, 0);
        keep.push((odd, wide, word));
    }
    for (i, (odd, wide, word)) in keep.iter().enumerate() {
        assert_eq!(odd.expose_secret(), pattern(i, 1 + i % 23));
        assert_eq!(wide.expose_secret().0, [i as u8; 64]);
        assert_eq!(*word.expose_secret(), u64::MAX - i as u64);
    }
}

#[test]
fn test_pool_large_secret_holds_every_byte() {
    let len = scaled(3 * 1024 * 1024) + 17;
    let big = SecretBytes::from(pattern(9, len));
    assert_eq!(big.expose_secret().len(), len);
    assert_eq!(big.expose_secret(), pattern(9, len));
    let text = SecretString::from("x".repeat(scaled(100_000)));
    assert!(text.expose_secret().bytes().all(|b| b == b'x'));
}

#[test]
fn test_pool_strict_is_locked_or_says_why() {
    match Secret::strict([7u8; 32]) {
        Ok(key) => {
            assert!(key.protection().locked);
            assert_eq!(key.expose_secret(), &[7u8; 32]);
        }
        Err(Error::LockRefused) => assert!(Protection::supported().locked),
        Err(Error::LockUnsupported) => assert!(!Protection::supported().locked),
        Err(other) => panic!("unexpected error: {other}"),
    }
    // A strict request far beyond any lock limit is refused, not stored
    // unlocked, and the next ordinary secret still works.
    if let Ok(huge) = SecretBytes::strict(vec![1u8; scaled(64 * 1024 * 1024)]) {
        assert!(huge.protection().locked);
    }
    let after = SecretString::from("still fine");
    assert_eq!(after.expose_secret(), "still fine");
}

#[test]
fn test_pool_many_threads_create_read_and_drop() {
    let threads = 8;
    let barrier = Arc::new(Barrier::new(threads));
    let handles: Vec<_> = (0..threads)
        .map(|t| {
            let barrier = Arc::clone(&barrier);
            thread::spawn(move || {
                barrier.wait();
                let mut rng = Lcg(t as u64 + 1);
                let mut live: Vec<(usize, SecretBytes)> = Vec::new();
                for round in 0..scaled(5_000) {
                    let seed = t * 1_000_000 + round;
                    if live.len() > 64 || (!live.is_empty() && rng.below(2) == 0) {
                        let at = rng.below(live.len());
                        let (seed, secret) = live.swap_remove(at);
                        assert_eq!(
                            secret.expose_secret(),
                            pattern(seed, secret.expose_secret().len())
                        );
                    } else {
                        live.push((seed, SecretBytes::from(pattern(seed, 1 + rng.below(300)))));
                    }
                }
                live.len()
            })
        })
        .collect();
    for handle in handles {
        let _ = handle.join().unwrap();
    }
}

#[test]
fn test_pool_secret_moves_between_threads_and_is_shared() {
    let secret = Arc::new(SecretString::from("shared between threads"));
    let readers: Vec<_> = (0..4)
        .map(|_| {
            let secret = Arc::clone(&secret);
            thread::spawn(move || secret.with(|s| s.len()))
        })
        .collect();
    for reader in readers {
        assert_eq!(reader.join().unwrap(), 22);
    }
    let moved = thread::spawn(move || secret.expose_secret().to_owned())
        .join()
        .unwrap();
    assert_eq!(moved, "shared between threads");
}

#[test]
fn test_pool_reuse_after_drop_starts_from_zero() {
    // A dropped secret's bytes are gone before its memory is handed out
    // again, so a fresh zeroed secret of the same size is all zero.
    for _ in 0..scaled(1_000) {
        drop(Secret::from([0xFFu8; 48]));
        let fresh = SecretBytes::zeroed(48);
        assert!(fresh.expose_secret().iter().all(|&b| b == 0));
    }
}

#[test]
fn test_pool_secrets_made_on_one_thread_are_dropped_on_another() {
    // A block dropped by a thread that did not make it is kept by that
    // thread and handed to its next secret. Nothing may overlap on the
    // way, whichever thread a block ends up with.
    let rounds = scaled(2_000);
    let (send, receive) = std::sync::mpsc::channel::<(usize, Secret<[u8; 32]>)>();
    let maker = thread::spawn(move || {
        for round in 0..rounds {
            let secret = Secret::from([(round % 251) as u8 + 1; 32]);
            send.send((round, secret)).unwrap();
        }
    });
    let mut own: Vec<(u8, SecretBytes)> = Vec::new();
    for (round, secret) in receive {
        assert_eq!(secret.expose_secret(), &[(round % 251) as u8 + 1; 32]);
        drop(secret);
        // This thread's next secret may land where that one was.
        let mark = (round % 199) as u8 + 1;
        own.push((mark, SecretBytes::from(vec![mark; 32])));
        if own.len() > 8 {
            let (mark, oldest) = own.remove(0);
            assert_eq!(oldest.expose_secret(), &[mark; 32]);
        }
    }
    maker.join().unwrap();
    for (mark, secret) in own {
        assert_eq!(secret.expose_secret(), &[mark; 32]);
    }
}

#[test]
fn test_pool_a_secret_in_a_thread_local_is_dropped_when_its_thread_ends() {
    use std::cell::RefCell;

    thread_local! {
        static HELD: RefCell<Vec<Secret<[u8; 32]>>> = const { RefCell::new(Vec::new()) };
    }

    // The thread-local's destructor drops secrets while the thread is
    // being taken down, before or after the thread's own store of
    // blocks has gone, depending on which was used first.
    for pool_first in [true, false] {
        let threads: Vec<_> = (0..scaled(200))
            .map(|index| {
                thread::spawn(move || {
                    if pool_first {
                        drop(Secret::from([1u8; 32]));
                    }
                    HELD.with(|held| {
                        let mut held = held.borrow_mut();
                        for _ in 0..6 {
                            held.push(Secret::from([index as u8; 32]));
                        }
                    });
                    if !pool_first {
                        drop(Secret::from([1u8; 32]));
                    }
                    HELD.with(|held| held.borrow().len())
                })
            })
            .collect();
        for handle in threads {
            assert_eq!(handle.join().unwrap(), 6);
        }
    }
    // The pool is still whole.
    let after = Secret::from([9u8; 32]);
    assert_eq!(after.expose_secret(), &[9u8; 32]);
}

#[test]
fn test_pool_threads_that_come_and_go_leave_nothing_behind() {
    // Every thread ends with small blocks it was keeping. They have to
    // go back to the pool, or locked memory runs out a thread at a time.
    let could_lock = SecretBytes::strict(vec![1u8; 32]).is_ok();
    let at_once = if cfg!(miri) { 8 } else { 50 };
    for _ in 0..(scaled(4_000) / 50).max(2) {
        let threads: Vec<_> = (0..at_once)
            .map(|index| {
                thread::spawn(move || {
                    let secrets: Vec<Secret<[u8; 64]>> =
                        (0..4).map(|_| Secret::from([index as u8; 64])).collect();
                    secrets
                        .iter()
                        .all(|secret| secret.expose_secret() == &[index as u8; 64])
                })
            })
            .collect();
        for handle in threads {
            assert!(handle.join().unwrap());
        }
    }
    if could_lock {
        let strict = SecretBytes::strict(vec![1u8; 32]).unwrap();
        assert!(strict.protection().locked);
        // And a run of ordinary secrets is still locked too.
        let keys: Vec<Secret<[u8; 64]>> = (0..64).map(|i| Secret::from([i as u8; 64])).collect();
        assert!(keys.iter().all(|key| key.protection().locked));
    }
}
