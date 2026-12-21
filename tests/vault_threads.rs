//! The vault under many threads: readers never see a wiped or
//! half-replaced secret, and every secret is wiped exactly once.
//!
//! Reads by name go through each thread's memory of names, so these
//! tests cover that too.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;

use vault_lib::{Error, ExposeSecret, Secret, SecretBytes, SecretString, Vault, Wipe};

/// Less work under Miri, which runs these tests many times slower.
fn scaled(count: usize) -> usize {
    if cfg!(miri) {
        (count / 200).max(3)
    } else {
        count
    }
}

/// A value that knows whether it has been wiped, and counts wipes.
struct Canary {
    alive: AtomicBool,
    wipes: Arc<AtomicUsize>,
    fill: [u8; 24],
}

impl Canary {
    fn new(wipes: &Arc<AtomicUsize>, fill: u8) -> Secret<Self> {
        Secret::from(Self {
            alive: AtomicBool::new(true),
            wipes: Arc::clone(wipes),
            fill: [fill; 24],
        })
    }

    fn check(&self) -> u8 {
        assert!(self.alive.load(Ordering::SeqCst), "read a wiped secret");
        let first = self.fill[0];
        assert!(
            self.fill.iter().all(|&byte| byte == first),
            "read a torn secret"
        );
        first
    }
}

impl Wipe for Canary {
    fn wipe(&mut self) {
        self.alive.store(false, Ordering::SeqCst);
        self.fill = [0; 24];
        let _ = self.wipes.fetch_add(1, Ordering::SeqCst);
    }
}

#[test]
fn test_readers_by_name_while_the_entry_is_replaced() {
    let vault = Vault::new();
    let wipes = Arc::new(AtomicUsize::new(0));
    vault.insert("k", Canary::new(&wipes, 1)).unwrap();
    let rounds = scaled(20_000);
    let stop = Arc::new(AtomicBool::new(false));
    // More readers than processors, so that readers lose the processor
    // between finding the entry and reading it.
    let count = if cfg!(miri) {
        6
    } else {
        thread::available_parallelism()
            .map_or(8, |n| 2 * n.get())
            .clamp(6, 48)
    };
    let reading = Arc::new(AtomicUsize::new(0));

    let readers: Vec<_> = (0..count)
        .map(|_| {
            let vault = vault.clone();
            let stop = Arc::clone(&stop);
            let reading = Arc::clone(&reading);
            thread::spawn(move || {
                let mut reads = 0usize;
                while !stop.load(Ordering::Relaxed) {
                    // A replaced entry is never seen as missing.
                    assert_ne!(vault.with("k", Canary::check).unwrap(), 0);
                    assert_eq!(vault.matches("k", [1u8]), Err(Error::NotBytes));
                    let guard = vault.get::<Canary>("k").unwrap();
                    assert_ne!(guard.expose_secret().check(), 0);
                    drop(guard);
                    assert!(vault.contains("k"));
                    if reads == 0 {
                        let _ = reading.fetch_add(1, Ordering::SeqCst);
                    }
                    reads += 1;
                }
                reads
            })
        })
        .collect();

    // Replacing starts once every reader is under way, however long the
    // machine takes to get them going.
    while reading.load(Ordering::SeqCst) < count {
        thread::yield_now();
    }
    for round in 0..rounds {
        let fill = (round % 250) as u8 + 1;
        vault
            .entry("k")
            .replace()
            .insert(Canary::new(&wipes, fill))
            .unwrap();
    }
    stop.store(true, Ordering::Relaxed);
    for reader in readers {
        assert!(reader.join().unwrap() > 0);
    }
    assert_eq!(wipes.load(Ordering::SeqCst), rounds);
    drop(vault);
    assert_eq!(wipes.load(Ordering::SeqCst), rounds + 1);
}

#[test]
fn test_handles_and_guards_while_entries_come_and_go() {
    let vault = Vault::new();
    let wipes = Arc::new(AtomicUsize::new(0));
    let made = Arc::new(AtomicUsize::new(0));
    let rounds = scaled(10_000);
    let stop = Arc::new(AtomicBool::new(false));

    let readers: Vec<_> = (0..6)
        .map(|index| {
            let vault = vault.clone();
            let stop = Arc::clone(&stop);
            thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    let Ok(handle) = vault.handle::<Canary>("k") else {
                        thread::yield_now();
                        continue;
                    };
                    for _ in 0..50 {
                        if index % 2 == 0 {
                            if handle.with(Canary::check).is_err() {
                                break;
                            }
                        } else {
                            let Ok(guard) = handle.get() else { break };
                            let first = guard.expose_secret().check();
                            thread::yield_now();
                            assert_eq!(guard.expose_secret().check(), first);
                        }
                    }
                }
            })
        })
        .collect();

    for round in 0..rounds {
        let fill = (round % 250) as u8 + 1;
        if vault.insert("k", Canary::new(&wipes, fill)).is_ok() {
            let _ = made.fetch_add(1, Ordering::SeqCst);
        }
        if round % 3 == 0 {
            let _ = vault.remove("k");
        } else if round % 3 == 1 {
            // `InUse` still removes the entry.
            let _ = vault.take::<Canary>("k");
        } else {
            vault.clear();
        }
    }
    stop.store(true, Ordering::Relaxed);
    for reader in readers {
        reader.join().unwrap();
    }
    drop(vault);
    // Every secret made was wiped: the ones refused as duplicates when
    // they were dropped, the stored ones when they left the vault.
    assert_eq!(made.load(Ordering::SeqCst), rounds);
    assert_eq!(wipes.load(Ordering::SeqCst), rounds);
}

#[test]
fn test_one_time_entry_goes_to_exactly_one_thread() {
    let rounds = scaled(2_000);
    let threads = 8;
    for round in 0..rounds {
        let vault = Vault::new();
        vault
            .entry("once")
            .once()
            .insert(SecretString::from("code"))
            .unwrap();
        let barrier = Arc::new(Barrier::new(threads));
        let winners: usize = (0..threads)
            .map(|index| {
                let vault = vault.clone();
                let barrier = Arc::clone(&barrier);
                thread::spawn(move || {
                    let _ = barrier.wait();
                    let won = match (index + round) % 3 {
                        0 => vault.with("once", |code: &str| code == "code") == Ok(true),
                        1 => vault.matches("once", "code") == Ok(true),
                        _ => vault.get::<str>("once").is_ok(),
                    };
                    usize::from(won)
                })
            })
            .collect::<Vec<_>>()
            .into_iter()
            .map(|thread| thread.join().unwrap())
            .sum();
        // A take that meets a reader mid-match reports `InUse` and
        // nobody wins; the entry is gone either way.
        assert!(winners <= 1, "round {round}: {winners} winners");
        assert!(!vault.contains("once"));
    }
}

#[test]
fn test_one_time_reads_alone_always_have_one_winner() {
    let rounds = scaled(2_000);
    let threads = 8;
    for round in 0..rounds {
        let vault = Vault::new();
        vault
            .entry("once")
            .once()
            .insert(SecretString::from("code"))
            .unwrap();
        let barrier = Arc::new(Barrier::new(threads));
        let winners: usize = (0..threads)
            .map(|_| {
                let vault = vault.clone();
                let barrier = Arc::clone(&barrier);
                thread::spawn(move || {
                    let _ = barrier.wait();
                    usize::from(vault.with("once", |code: &str| code == "code") == Ok(true))
                })
            })
            .collect::<Vec<_>>()
            .into_iter()
            .map(|thread| thread.join().unwrap())
            .sum();
        assert_eq!(winners, 1, "round {round}");
    }
}

#[test]
fn test_many_names_from_many_threads() {
    let vault = Vault::new();
    let threads = 8;
    let per_thread = scaled(2_000);
    let workers: Vec<_> = (0..threads)
        .map(|thread_index| {
            let vault = vault.clone();
            thread::spawn(move || {
                for index in 0..per_thread {
                    let name = format!("t{thread_index}.k{index}");
                    let fill = (index % 251) as u8;
                    vault
                        .insert(&name, SecretBytes::from(vec![fill; 16]))
                        .unwrap();
                    assert_eq!(vault.matches(&name, [fill; 16]), Ok(true));
                    if index % 2 == 0 {
                        assert!(vault.remove(&name));
                    }
                }
            })
        })
        .collect();
    for worker in workers {
        worker.join().unwrap();
    }
    assert_eq!(vault.len(), threads * (per_thread / 2));
}

#[test]
fn test_more_reader_threads_than_slots() {
    // More threads than the vault has reader slots, so some share a
    // slot and some fall back to the entry's own count.
    let vault = Vault::new();
    let wipes = Arc::new(AtomicUsize::new(0));
    vault.insert("k", Canary::new(&wipes, 7)).unwrap();
    let threads = if cfg!(miri) { 6 } else { 96 };
    let reads = scaled(2_000);
    let barrier = Arc::new(Barrier::new(threads));
    let workers: Vec<_> = (0..threads)
        .map(|_| {
            let handle = vault.handle::<Canary>("k").unwrap();
            let barrier = Arc::clone(&barrier);
            thread::spawn(move || {
                let _ = barrier.wait();
                for _ in 0..reads {
                    let guard = handle.get().unwrap();
                    assert_eq!(handle.with(Canary::check), Ok(7));
                    assert_eq!(guard.expose_secret().check(), 7);
                }
            })
        })
        .collect();
    for worker in workers {
        worker.join().unwrap();
    }
    assert!(vault.remove("k"));
    assert_eq!(wipes.load(Ordering::SeqCst), 1);
}

#[test]
fn test_dropping_the_vault_wipes_what_other_threads_remember() {
    let vault = Vault::new();
    let wipes = Arc::new(AtomicUsize::new(0));
    vault.insert("k", Canary::new(&wipes, 3)).unwrap();
    let ready = Arc::new(Barrier::new(2));
    let done = Arc::new(Barrier::new(2));
    let reader = {
        let vault = vault.clone();
        let ready = Arc::clone(&ready);
        let done = Arc::clone(&done);
        thread::spawn(move || {
            // Read by name, so this thread remembers the entry, then
            // let go of the vault and stay alive.
            assert_eq!(vault.with("k", Canary::check), Ok(3));
            drop(vault);
            let _ = ready.wait();
            let _ = done.wait();
        })
    };
    let _ = ready.wait();
    assert_eq!(vault.with("k", Canary::check), Ok(3));
    assert_eq!(wipes.load(Ordering::SeqCst), 0);
    drop(vault);
    assert_eq!(wipes.load(Ordering::SeqCst), 1);
    let _ = done.wait();
    reader.join().unwrap();
    assert_eq!(wipes.load(Ordering::SeqCst), 1);
}
