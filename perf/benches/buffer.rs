//! What a growing secret costs next to a `Vec<u8>`, which grows the same
//! way and leaves its old blocks as they were.
//!
//! ```text
//! cargo bench --manifest-path perf/Cargo.toml --bench buffer
//! ```
//!
//! Every case holds a few kilobytes at most, and the cases run one after
//! another.

use std::hint::black_box;

use criterion::{criterion_group, criterion_main, Criterion};
use vault_lib::{ExposeSecret as _, SecretBuffer, SecretBytes};

const CHUNK: [u8; 32] = [0x5A; 32];

fn grow(c: &mut Criterion) {
    let mut group = c.benchmark_group("grow_to_4096_bytes");
    group.bench_function("vec_one_byte_at_a_time", |b| {
        b.iter(|| {
            let mut bytes = Vec::new();
            for index in 0..4096u32 {
                bytes.push(black_box(index as u8));
            }
            bytes.len()
        })
    });
    group.bench_function("secret_buffer_one_byte_at_a_time", |b| {
        b.iter(|| {
            let mut bytes = SecretBuffer::new();
            for index in 0..4096u32 {
                bytes.push(black_box(index as u8));
            }
            bytes.len()
        })
    });
    group.bench_function("vec_32_bytes_at_a_time", |b| {
        b.iter(|| {
            let mut bytes = Vec::new();
            for _ in 0..128 {
                bytes.extend_from_slice(black_box(&CHUNK));
            }
            bytes.len()
        })
    });
    group.bench_function("secret_buffer_32_bytes_at_a_time", |b| {
        b.iter(|| {
            let mut bytes = SecretBuffer::new();
            for _ in 0..128 {
                bytes.extend_from_slice(black_box(&CHUNK));
            }
            bytes.len()
        })
    });
    group.bench_function("secret_buffer_with_capacity_32_bytes_at_a_time", |b| {
        b.iter(|| {
            let mut bytes = SecretBuffer::with_capacity(4096);
            for _ in 0..128 {
                bytes.extend_from_slice(black_box(&CHUNK));
            }
            bytes.len()
        })
    });
    group.finish();
}

fn small(c: &mut Criterion) {
    let mut group = c.benchmark_group("a_32_byte_secret");
    group.bench_function("secret_bytes_from_slice", |b| {
        b.iter(|| {
            SecretBytes::from(black_box(&CHUNK[..]))
                .expose_secret()
                .len()
        })
    });
    group.bench_function("secret_buffer_filled_then_into_bytes", |b| {
        b.iter(|| {
            let mut buffer = SecretBuffer::new();
            buffer.extend_from_slice(black_box(&CHUNK));
            buffer.into_bytes().expose_secret().len()
        })
    });
    group.bench_function("secret_buffer_typed_as_32_characters", |b| {
        b.iter(|| {
            let mut buffer = SecretBuffer::new();
            for _ in 0..32 {
                buffer.push_char(black_box('x'));
            }
            buffer.into_bytes().expose_secret().len()
        })
    });
    group.finish();
}

criterion_group!(benches, grow, small);
criterion_main!(benches);
