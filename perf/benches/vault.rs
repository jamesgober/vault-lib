//! What the vault costs: reading a named secret, alone and from eight
//! threads at once, next to the maps one would write without it.
//!
//! ```text
//! cargo bench --manifest-path perf/Cargo.toml --bench vault
//! ```
//!
//! Every case holds a few kilobytes at most, and the cases run one after
//! another.

use std::collections::HashMap;
use std::hint::black_box;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Barrier, Mutex, RwLock};
use std::thread;
use std::time::{Duration, Instant};

use criterion::{criterion_group, criterion_main, Criterion};
use vault_lib::{Event, ExposeSecret as _, SecretBytes, Vault};

const KEY: [u8; 32] = [0x5A; 32];
const NAME: &str = "signing.key";

fn fold(bytes: &[u8]) -> u8 {
    bytes.iter().fold(0u8, |acc, b| acc ^ b)
}

/// A vault with the key under `NAME` and a hundred other entries.
fn vault() -> Vault {
    let vault = Vault::new();
    fill(&vault);
    vault
}

fn fill(vault: &Vault) {
    vault
        .insert(NAME, SecretBytes::from(KEY.to_vec()))
        .expect("insert");
    for index in 0..100 {
        vault
            .insert(&format!("other.{index}"), SecretBytes::from(KEY.to_vec()))
            .expect("insert");
    }
}

type PlainMap = HashMap<String, Box<[u8; 32]>>;

fn plain_map() -> PlainMap {
    let mut map = PlainMap::new();
    let _ = map.insert(NAME.to_owned(), Box::new(KEY));
    for index in 0..100 {
        let _ = map.insert(format!("other.{index}"), Box::new(KEY));
    }
    map
}

fn read(c: &mut Criterion) {
    let mut group = c.benchmark_group("vault_read_32_bytes");
    let locked = RwLock::new(plain_map());
    let mutexed = Mutex::new(plain_map());
    let vault = vault();
    let handle = vault.handle::<[u8]>(NAME).expect("handle");

    group.bench_function("rwlock_hashmap_by_name", |b| {
        b.iter(|| fold(&locked.read().expect("lock")[black_box(NAME)][..]))
    });
    group.bench_function("mutex_hashmap_by_name", |b| {
        b.iter(|| fold(&mutexed.lock().expect("lock")[black_box(NAME)][..]))
    });
    group.bench_function("vault_with_by_name", |b| {
        b.iter(|| vault.with(black_box(NAME), |key: &[u8]| fold(key)))
    });
    group.bench_function("vault_get_by_name", |b| {
        b.iter(|| {
            vault
                .get::<[u8]>(black_box(NAME))
                .map(|key| fold(key.expose_secret()))
        })
    });
    group.bench_function("vault_handle_with", |b| {
        b.iter(|| handle.with(|key| fold(key)))
    });
    group.bench_function("vault_handle_get", |b| {
        b.iter(|| handle.get().map(|key| fold(key.expose_secret())))
    });
    group.bench_function("vault_matches", |b| {
        b.iter(|| vault.matches(NAME, black_box(KEY)))
    });

    let reads = Arc::new(AtomicU64::new(0));
    let counter = Arc::clone(&reads);
    let watched = Vault::builder()
        .observer(move |_: &Event<'_>| {
            let _ = counter.fetch_add(1, Ordering::Relaxed);
        })
        .build();
    fill(&watched);
    let watched_handle = watched.handle::<[u8]>(NAME).expect("handle");
    group.bench_function("vault_handle_with_and_an_observer", |b| {
        b.iter(|| watched_handle.with(|key| fold(key)))
    });
    group.finish();
}

fn write(c: &mut Criterion) {
    let mut group = c.benchmark_group("vault_write_32_bytes");
    let vault = vault();
    group.bench_function("insert_then_remove", |b| {
        b.iter(|| {
            vault
                .insert("scratch", SecretBytes::from(black_box(KEY).to_vec()))
                .expect("insert");
            vault.remove("scratch")
        })
    });
    group.bench_function("replace", |b| {
        b.iter(|| {
            vault
                .entry(NAME)
                .replace()
                .insert(SecretBytes::from(black_box(KEY).to_vec()))
        })
    });
    group.bench_function("one_time_insert_then_take", |b| {
        b.iter(|| {
            vault
                .entry("once")
                .once()
                .insert(SecretBytes::from(black_box(KEY).to_vec()))
                .expect("insert");
            vault
                .take::<[u8]>("once")
                .map(|key| fold(key.expose_secret()))
        })
    });
    group.finish();
}

/// Run `work` on `threads` threads at once, `iters` times each, and
/// return the wall time for all of them.
fn on_threads(threads: usize, iters: u64, work: impl Fn() + Send + Sync + 'static) -> Duration {
    let work = Arc::new(work);
    let barrier = Arc::new(Barrier::new(threads + 1));
    let handles: Vec<_> = (0..threads)
        .map(|_| {
            let work = Arc::clone(&work);
            let barrier = Arc::clone(&barrier);
            thread::spawn(move || {
                barrier.wait();
                for _ in 0..iters {
                    work();
                }
            })
        })
        .collect();
    barrier.wait();
    let start = Instant::now();
    for handle in handles {
        let _ = handle.join();
    }
    start.elapsed()
}

fn threads(c: &mut Criterion) {
    // Time per read as seen by one thread while seven others read the
    // same secret.
    let mut group = c.benchmark_group("vault_eight_threads_read_one_secret");
    group.sample_size(20);

    let locked = Arc::new(RwLock::new(plain_map()));
    group.bench_function("rwlock_hashmap_by_name", |b| {
        b.iter_custom(|iters| {
            let locked = Arc::clone(&locked);
            on_threads(8, iters, move || {
                let _ = black_box(fold(&locked.read().expect("lock")[black_box(NAME)][..]));
            })
        })
    });
    let mutexed = Arc::new(Mutex::new(plain_map()));
    group.bench_function("mutex_hashmap_by_name", |b| {
        b.iter_custom(|iters| {
            let mutexed = Arc::clone(&mutexed);
            on_threads(8, iters, move || {
                let _ = black_box(fold(&mutexed.lock().expect("lock")[black_box(NAME)][..]));
            })
        })
    });
    let vault = vault();
    group.bench_function("vault_with_by_name", |b| {
        b.iter_custom(|iters| {
            let vault = vault.clone();
            on_threads(8, iters, move || {
                let _ = black_box(vault.with(black_box(NAME), |key: &[u8]| fold(key)));
            })
        })
    });
    let handle = vault.handle::<[u8]>(NAME).expect("handle");
    group.bench_function("vault_handle_with", |b| {
        b.iter_custom(|iters| {
            let handle = handle.clone();
            on_threads(8, iters, move || {
                let _ = black_box(handle.with(|key| fold(key)));
            })
        })
    });
    group.bench_function("vault_handle_get", |b| {
        b.iter_custom(|iters| {
            let handle = handle.clone();
            on_threads(8, iters, move || {
                let _ = black_box(handle.get().map(|key| fold(key.expose_secret())));
            })
        })
    });
    group.finish();

    // The same eight readers while a ninth thread keeps replacing the
    // secret they read.
    let mut group = c.benchmark_group("vault_eight_readers_one_writer");
    group.sample_size(20);
    group.bench_function("vault_with_by_name", |b| {
        b.iter_custom(|iters| {
            let vault = vault.clone();
            let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let writer = {
                let vault = vault.clone();
                let stop = Arc::clone(&stop);
                thread::spawn(move || {
                    while !stop.load(Ordering::Relaxed) {
                        let _ = vault
                            .entry(NAME)
                            .replace()
                            .insert(SecretBytes::from(KEY.to_vec()));
                    }
                })
            };
            let elapsed = on_threads(8, iters, move || {
                let _ = black_box(vault.with(black_box(NAME), |key: &[u8]| fold(key)));
            });
            stop.store(true, Ordering::Relaxed);
            let _ = writer.join();
            elapsed
        })
    });
    group.finish();
}

criterion_group!(benches, read, write, threads);
criterion_main!(benches);
