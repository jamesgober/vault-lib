//! What the two opt-in protections cost per read: a sealed secret, whose
//! pages are opened and closed around every read, and an encrypted one,
//! which is decrypted for every read.
//!
//! ```text
//! cargo bench --manifest-path perf/Cargo.toml --bench guarded
//! ```
//!
//! The cipher is ChaCha20-Poly1305 from the `chacha20poly1305` crate,
//! wired up the way the documentation of `Cipher` shows.

use std::hint::black_box;
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, Instant};

use chacha20poly1305::aead::AeadInPlace;
use chacha20poly1305::{ChaCha20Poly1305, KeyInit};
use criterion::{criterion_group, criterion_main, Criterion};
use vault_lib::{Cipher, CipherError, Encrypted, ExposeSecret, Sealed, Secret, SecretBytes};

const KEY: [u8; 32] = [0x5A; 32];

fn fold(bytes: &[u8]) -> u8 {
    bytes.iter().fold(0u8, |acc, b| acc ^ b)
}

struct ChaCha(Secret<[u8; 32]>);

impl Cipher for ChaCha {
    fn overhead(&self) -> usize {
        12 + 16 // nonce and tag
    }

    fn seal(&self, plain: &[u8], sealed: &mut [u8]) -> Result<(), CipherError> {
        let (body, rest) = sealed.split_at_mut(plain.len());
        let (nonce, tag) = rest.split_at_mut(12);
        getrandom::fill(nonce).map_err(|_| CipherError)?;
        body.copy_from_slice(plain);
        let cipher = ChaCha20Poly1305::new(self.0.expose_secret().into());
        let made = cipher
            .encrypt_in_place_detached((&*nonce).into(), b"", body)
            .map_err(|_| CipherError)?;
        tag.copy_from_slice(&made);
        Ok(())
    }

    fn open(&self, sealed: &[u8], plain: &mut [u8]) -> Result<(), CipherError> {
        let (body, rest) = sealed.split_at(plain.len());
        let (nonce, tag) = rest.split_at(12);
        plain.copy_from_slice(body);
        let cipher = ChaCha20Poly1305::new(self.0.expose_secret().into());
        cipher
            .decrypt_in_place_detached(nonce.into(), b"", plain, tag.into())
            .map_err(|_| CipherError)
    }
}

fn cipher() -> ChaCha {
    ChaCha(Secret::from([0x33u8; 32]))
}

fn read(c: &mut Criterion) {
    let mut group = c.benchmark_group("guarded_read_32_bytes");
    let plain = Secret::from(KEY);
    group.bench_function("secret_with", |b| {
        b.iter(|| black_box(&plain).with(|k| fold(k)))
    });
    if let Ok(sealed) = Sealed::new(KEY) {
        group.bench_function("sealed_with", |b| {
            b.iter(|| black_box(&sealed).with(|k| fold(k)))
        });
        group.bench_function("sealed_with_inside_a_read", |b| {
            sealed
                .with(|_| b.iter(|| black_box(&sealed).with(|k| fold(k))))
                .ok();
        });
    }
    let encrypted = Encrypted::new(SecretBytes::from(KEY.to_vec()), cipher()).unwrap();
    group.bench_function("encrypted_with", |b| {
        b.iter(|| black_box(&encrypted).with(fold))
    });
    group.finish();

    let mut group = c.benchmark_group("guarded_read_4_kib");
    let big = vec![0x5Au8; 4096];
    let encrypted = Encrypted::new(SecretBytes::from(big.clone()), cipher()).unwrap();
    group.bench_function("encrypted_with", |b| {
        b.iter(|| black_box(&encrypted).with(fold))
    });
    if let Ok(sealed) = Sealed::<[u8]>::new(big) {
        group.bench_function("sealed_with", |b| b.iter(|| black_box(&sealed).with(fold)));
    }
    group.finish();
}

fn create_drop(c: &mut Criterion) {
    let mut group = c.benchmark_group("guarded_create_drop_32_bytes");
    group.bench_function("secret", |b| {
        b.iter(|| drop(black_box(Secret::from(black_box(KEY)))))
    });
    group.bench_function("sealed", |b| {
        b.iter(|| drop(black_box(Sealed::new(black_box(KEY)))))
    });
    let shared = Arc::new(cipher());
    group.bench_function("encrypted", |b| {
        b.iter(|| {
            let secret = SecretBytes::from(black_box(KEY).to_vec());
            drop(black_box(Encrypted::new(
                secret,
                Shared(Arc::clone(&shared)),
            )))
        })
    });
    group.finish();
}

/// Lets many `Encrypted` values use one keyed cipher.
struct Shared(Arc<ChaCha>);

impl Cipher for Shared {
    fn overhead(&self) -> usize {
        self.0.overhead()
    }
    fn seal(&self, plain: &[u8], sealed: &mut [u8]) -> Result<(), CipherError> {
        self.0.seal(plain, sealed)
    }
    fn open(&self, sealed: &[u8], plain: &mut [u8]) -> Result<(), CipherError> {
        self.0.open(sealed, plain)
    }
}

fn on_threads(threads: usize, iters: u64, work: impl Fn() + Send + Sync + 'static) -> Duration {
    let work = Arc::new(work);
    let start = Arc::new(Barrier::new(threads + 1));
    let handles: Vec<_> = (0..threads)
        .map(|_| {
            let work = Arc::clone(&work);
            let start = Arc::clone(&start);
            thread::spawn(move || {
                start.wait();
                for _ in 0..iters {
                    work();
                }
            })
        })
        .collect();
    start.wait();
    let begun = Instant::now();
    for handle in handles {
        handle.join().unwrap();
    }
    begun.elapsed()
}

fn threads(c: &mut Criterion) {
    let mut group = c.benchmark_group("guarded_eight_threads_read_one_secret");
    group.sample_size(20);
    if let Ok(sealed) = Sealed::new(KEY) {
        let sealed = Arc::new(sealed);
        group.bench_function("sealed_with", |b| {
            b.iter_custom(|iters| {
                let sealed = Arc::clone(&sealed);
                on_threads(8, iters, move || {
                    black_box(sealed.with(|k| fold(k)).ok());
                })
            })
        });
    }
    let encrypted = Arc::new(Encrypted::new(SecretBytes::from(KEY.to_vec()), cipher()).unwrap());
    group.bench_function("encrypted_with", |b| {
        b.iter_custom(|iters| {
            let encrypted = Arc::clone(&encrypted);
            on_threads(8, iters, move || {
                black_box(encrypted.with(fold).ok());
            })
        })
    });
    group.finish();
}

criterion_group!(benches, read, create_drop, threads);
criterion_main!(benches);
