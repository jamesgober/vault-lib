//! What a secret costs: reading one, and making and dropping one, next
//! to a plain boxed value and to `secrecy`.
//!
//! ```text
//! cargo bench --manifest-path perf/Cargo.toml
//! ```
//!
//! Every case holds a few kilobytes at most, and the cases run one after
//! another.

use std::hint::black_box;
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, Instant};

use criterion::{criterion_group, criterion_main, Criterion};
use secrecy::ExposeSecret as _;
use vault_lib::ExposeSecret as _;

const KEY: [u8; 32] = [0x5A; 32];

fn fold(bytes: &[u8]) -> u8 {
    bytes.iter().fold(0u8, |acc, b| acc ^ b)
}

fn read(c: &mut Criterion) {
    let mut group = c.benchmark_group("read_32_bytes");
    let plain: Box<[u8; 32]> = Box::new(KEY);
    let theirs: secrecy::SecretBox<[u8; 32]> = secrecy::SecretBox::new(Box::new(KEY));
    let ours = vault_lib::Secret::from(KEY);

    group.bench_function("plain_box", |b| {
        b.iter(|| fold(black_box(&plain).as_slice()))
    });
    group.bench_function("secrecy_expose_secret", |b| {
        b.iter(|| fold(black_box(&theirs).expose_secret()))
    });
    group.bench_function("vault_lib_expose_secret", |b| {
        b.iter(|| fold(black_box(&ours).expose_secret()))
    });
    group.bench_function("vault_lib_with", |b| {
        b.iter(|| black_box(&ours).with(|k| fold(k)))
    });
    group.finish();
}

fn create_drop(c: &mut Criterion) {
    let mut group = c.benchmark_group("create_drop_32_bytes");
    group.bench_function("plain_box", |b| {
        b.iter(|| drop(black_box(Box::new(black_box(KEY)))))
    });
    group.bench_function("secrecy", |b| {
        b.iter(|| drop(black_box(secrecy::SecretBox::new(Box::new(black_box(KEY))))))
    });
    group.bench_function("vault-lib", |b| {
        b.iter(|| drop(black_box(vault_lib::Secret::from(black_box(KEY)))))
    });
    group.bench_function("vault_lib_strict", |b| {
        b.iter(|| drop(black_box(vault_lib::Secret::strict(black_box(KEY)))))
    });
    group.finish();

    let mut group = c.benchmark_group("create_drop_string_16_bytes");
    group.bench_function("plain_string", |b| {
        b.iter(|| drop(black_box(String::from(black_box("correct horse bt")))))
    });
    group.bench_function("secrecy", |b| {
        b.iter(|| {
            drop(black_box(secrecy::SecretString::from(black_box(
                "correct horse bt",
            ))))
        })
    });
    group.bench_function("vault-lib", |b| {
        b.iter(|| {
            drop(black_box(vault_lib::SecretString::from(black_box(
                "correct horse bt",
            ))))
        })
    });
    group.finish();

    // Large enough for a mapping of its own: the price of two system
    // calls each way.
    let mut group = c.benchmark_group("create_drop_64_kib");
    group.bench_function("plain_vec", |b| {
        b.iter(|| drop(black_box(vec![0x5Au8; 65_536])))
    });
    group.bench_function("vault-lib", |b| {
        b.iter(|| {
            drop(black_box(vault_lib::SecretBytes::from(vec![
                0x5Au8;
                65_536
            ])))
        })
    });
    group.finish();
}

fn hold_many(c: &mut Criterion) {
    // A thousand keys alive at once, then one more made and dropped: the
    // cost of finding room in a pool that is in use.
    let mut group = c.benchmark_group("create_drop_32_bytes_with_1000_alive");
    let alive: Vec<_> = (0..1_000)
        .map(|i| vault_lib::Secret::from([i as u8; 32]))
        .collect();
    group.bench_function("vault-lib", |b| {
        b.iter(|| drop(black_box(vault_lib::Secret::from(black_box(KEY)))))
    });
    group.finish();
    drop(alive);
}

fn compare(c: &mut Criterion) {
    let mut group = c.benchmark_group("compare_32_bytes");
    let ours = vault_lib::Secret::from(KEY);
    let same = KEY;
    let mut differs_first = KEY;
    differs_first[0] ^= 1;
    group.bench_function("plain_eq_equal", |b| {
        b.iter(|| black_box(ours.expose_secret()) == black_box(&same))
    });
    group.bench_function("vault_lib_matches_equal", |b| {
        b.iter(|| ours.matches(black_box(same)))
    });
    group.bench_function("vault_lib_matches_first_byte_differs", |b| {
        b.iter(|| ours.matches(black_box(differs_first)))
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
    // Time per operation as seen by one thread while seven others do the
    // same thing.
    let mut group = c.benchmark_group("eight_threads");
    group.sample_size(20);
    let shared = Arc::new(vault_lib::Secret::from(KEY));
    group.bench_function("vault_lib_read_shared_secret", |b| {
        b.iter_custom(|iters| {
            let shared = Arc::clone(&shared);
            on_threads(8, iters, move || {
                let _ = black_box(fold(shared.expose_secret()));
            })
        })
    });
    group.bench_function("plain_box_create_drop", |b| {
        b.iter_custom(|iters| on_threads(8, iters, || drop(black_box(Box::new(black_box(KEY))))))
    });
    group.bench_function("vault_lib_create_drop", |b| {
        b.iter_custom(|iters| {
            on_threads(8, iters, || {
                drop(black_box(vault_lib::Secret::from(black_box(KEY))))
            })
        })
    });
    group.finish();
}

criterion_group!(benches, read, create_drop, hold_many, compare, threads);
criterion_main!(benches);
