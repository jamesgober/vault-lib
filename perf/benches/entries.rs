//! What it costs to keep a vault entry sealed or encrypted: the same
//! reads as in the vault benchmark, on entries kept each way.
//!
//! ```text
//! cargo bench --manifest-path perf/Cargo.toml --bench entries
//! ```
//!
//! The cipher is ChaCha20-Poly1305 from the `chacha20poly1305` crate.
//! Every case holds a few kilobytes at most, and the cases run one after
//! another.

use std::hint::black_box;

use chacha20poly1305::aead::AeadInPlace;
use chacha20poly1305::{ChaCha20Poly1305, KeyInit};
use criterion::{criterion_group, criterion_main, Criterion};
use vault_lib::{Cipher, CipherError, ExposeSecret as _, Secret, Vault};

const KEY: [u8; 32] = [0x5A; 32];

fn fold(bytes: &[u8]) -> u8 {
    bytes.iter().fold(0u8, |acc, b| acc ^ b)
}

/// ChaCha20-Poly1305, wired up the way the documentation of `Cipher`
/// shows.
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

fn kept(c: &mut Criterion) {
    let mut group = c.benchmark_group("vault_kept_entries_32_bytes");
    let vault = Vault::builder()
        .cipher(ChaCha(Secret::from([0x33u8; 32])))
        .build();
    // A hundred other entries, as in the vault benchmark.
    for index in 0..100 {
        vault
            .insert(&format!("other.{index}"), KEY.to_vec())
            .expect("insert");
    }
    vault.insert("plain.key", KEY).expect("insert");
    group.bench_function("plain_with_by_name", |b| {
        b.iter(|| vault.with(black_box("plain.key"), |key: &[u8]| fold(key)))
    });

    if vault.entry("sealed.key").sealed().insert(KEY).is_ok() {
        let handle = vault.handle::<[u8]>("sealed.key").expect("handle");
        group.bench_function("sealed_with_by_name", |b| {
            b.iter(|| vault.with(black_box("sealed.key"), |key: &[u8]| fold(key)))
        });
        group.bench_function("sealed_handle_with", |b| {
            b.iter(|| handle.with(|key| fold(key)))
        });
        group.bench_function("sealed_get_by_name", |b| {
            b.iter(|| {
                vault
                    .get::<[u8]>(black_box("sealed.key"))
                    .map(|key| fold(key.expose_secret()))
            })
        });
        group.bench_function("sealed_matches", |b| {
            b.iter(|| vault.matches("sealed.key", black_box(KEY)))
        });
        group.bench_function("sealed_insert_then_remove", |b| {
            b.iter(|| {
                let stored = vault.entry("sealed.new").sealed().insert(black_box(KEY));
                let _ = vault.remove("sealed.new");
                stored
            })
        });
    }

    vault
        .entry("encrypted.key")
        .encrypted()
        .insert(KEY)
        .expect("insert");
    let handle = vault.handle::<[u8]>("encrypted.key").expect("handle");
    group.bench_function("encrypted_with_by_name", |b| {
        b.iter(|| vault.with(black_box("encrypted.key"), |key: &[u8]| fold(key)))
    });
    group.bench_function("encrypted_handle_with", |b| {
        b.iter(|| handle.with(|key| fold(key)))
    });
    group.bench_function("encrypted_get_by_name", |b| {
        b.iter(|| {
            vault
                .get::<[u8]>(black_box("encrypted.key"))
                .map(|key| fold(key.expose_secret()))
        })
    });
    group.bench_function("encrypted_matches", |b| {
        b.iter(|| vault.matches("encrypted.key", black_box(KEY)))
    });
    group.bench_function("encrypted_insert_then_remove", |b| {
        b.iter(|| {
            let stored = vault
                .entry("encrypted.new")
                .encrypted()
                .insert(black_box(KEY));
            let _ = vault.remove("encrypted.new");
            stored
        })
    });
    group.finish();
}

criterion_group!(benches, kept);
criterion_main!(benches);
