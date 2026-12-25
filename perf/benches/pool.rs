//! Making and dropping a secret from several threads at once, with and
//! without other work between one secret and the next.
//!
//! Making a secret takes the pool's lock once and dropping it takes it
//! again. This measures what that costs a thread while others do the
//! same, next to a boxed value, which goes through the system allocator.
//!
//! ```text
//! cargo bench --manifest-path perf/Cargo.toml --bench pool
//! ```
//!
//! Every case holds a few kilobytes at most, and the cases run one after
//! another.

use std::hint::black_box;
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, Instant};

use criterion::{criterion_group, criterion_main, Criterion};

const KEY: [u8; 32] = [0x5A; 32];

/// Stand-in for what a program does between one secret and the next.
fn work(rounds: u32) -> u64 {
    let mut state = black_box(0x9E37_79B9_7F4A_7C15u64);
    for _ in 0..rounds {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
    }
    black_box(state)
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

fn pool(c: &mut Criterion) {
    // Time per round as seen by one thread while the others do the same.
    for threads in [1usize, 2, 4, 8] {
        let mut group = c.benchmark_group(format!("create_drop_32_bytes_{threads}_threads"));
        group.sample_size(20);
        for (label, rounds) in [("no_work", 0u32), ("short_work", 100), ("long_work", 1000)] {
            group.bench_function(format!("{label}/work_only"), |b| {
                b.iter_custom(|iters| {
                    on_threads(threads, iters, move || {
                        let _ = work(rounds);
                    })
                })
            });
            group.bench_function(format!("{label}/plain_box"), |b| {
                b.iter_custom(|iters| {
                    on_threads(threads, iters, move || {
                        let _ = work(rounds);
                        drop(black_box(Box::new(black_box(KEY))));
                    })
                })
            });
            group.bench_function(format!("{label}/vault_lib_secret"), |b| {
                b.iter_custom(|iters| {
                    on_threads(threads, iters, move || {
                        let _ = work(rounds);
                        drop(black_box(vault_lib::Secret::from(black_box(KEY))));
                    })
                })
            });
        }
        group.finish();
    }
}

fn sizes(c: &mut Criterion) {
    // A thread keeps blocks of 64 bytes or less for itself. Larger ones
    // go through the pool's lock each way.
    for threads in [1usize, 8] {
        let mut group = c.benchmark_group(format!("create_drop_by_size_{threads}_threads"));
        group.sample_size(20);
        for size in [16usize, 64, 128, 1024] {
            group.bench_function(format!("vault_lib_{size}_bytes"), |b| {
                b.iter_custom(|iters| {
                    on_threads(threads, iters, move || {
                        drop(black_box(vault_lib::SecretBytes::zeroed(black_box(size))));
                    })
                })
            });
        }
        group.finish();
    }
}

criterion_group!(benches, pool, sizes);
criterion_main!(benches);
