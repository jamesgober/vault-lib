//! Secrets that are kept encrypted between reads.

#![cfg(feature = "std")]
#![allow(clippy::unwrap_used)]

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;

use vault_lib::{Cipher, CipherError, Encrypted, Error, SecretBytes, SecretString};

/// What the test can see and steer of a cipher it has given away.
#[derive(Default)]
struct Dials {
    seals: AtomicUsize,
    opens: AtomicUsize,
    refuse_seal: AtomicBool,
    refuse_open: AtomicBool,
}

/// A stand-in with the shape of a real cipher: a keyed stream, a nonce
/// that changes with every seal, and a check value. It protects
/// nothing; the tests are about what `Encrypted` does around it.
#[derive(Default, Clone)]
struct Toy(Arc<Dials>);

impl Toy {
    fn stream(nonce: u8, at: usize) -> u8 {
        (at as u8).wrapping_mul(31).wrapping_add(nonce) ^ 0xC3
    }

    fn check(nonce: u8, body: &[u8]) -> u8 {
        body.iter()
            .fold(nonce, |sum, byte| sum.rotate_left(1) ^ byte)
    }
}

impl Cipher for Toy {
    fn overhead(&self) -> usize {
        2
    }

    fn seal(&self, plain: &[u8], sealed: &mut [u8]) -> Result<(), CipherError> {
        if self.0.refuse_seal.load(Ordering::SeqCst) {
            return Err(CipherError);
        }
        assert_eq!(sealed.len(), plain.len() + 2);
        let nonce = self.0.seals.fetch_add(1, Ordering::SeqCst) as u8 + 1;
        let (body, extra) = sealed.split_at_mut(plain.len());
        for (at, (to, from)) in body.iter_mut().zip(plain).enumerate() {
            *to = from ^ Self::stream(nonce, at);
        }
        extra[0] = nonce;
        extra[1] = Self::check(nonce, body);
        Ok(())
    }

    fn open(&self, sealed: &[u8], plain: &mut [u8]) -> Result<(), CipherError> {
        let _ = self.0.opens.fetch_add(1, Ordering::SeqCst);
        assert_eq!(sealed.len(), plain.len() + 2);
        // Whoever read last must have left nothing behind.
        assert!(
            plain.iter().all(|&byte| byte == 0),
            "the last read was not wiped"
        );
        let (body, extra) = sealed.split_at(plain.len());
        if self.0.refuse_open.load(Ordering::SeqCst) || extra[1] != Self::check(extra[0], body) {
            return Err(CipherError);
        }
        for (at, (to, from)) in plain.iter_mut().zip(body).enumerate() {
            *to = from ^ Self::stream(extra[0], at);
        }
        Ok(())
    }
}

fn key(len: usize) -> Vec<u8> {
    (0..len).map(|at| (at % 251) as u8 + 1).collect()
}

fn encrypted(len: usize) -> (Encrypted<Toy>, Arc<Dials>) {
    let toy = Toy::default();
    let dials = Arc::clone(&toy.0);
    (
        Encrypted::new(SecretBytes::from(key(len)), toy).unwrap(),
        dials,
    )
}

#[test]
fn test_encrypted_reads_back_what_was_stored() {
    for len in [0, 1, 16, 32, 33, 1_000, 70_000] {
        let (secret, _) = encrypted(len);
        assert_eq!(secret.len(), len);
        assert_eq!(secret.is_empty(), len == 0);
        assert_eq!(secret.with(|bytes| bytes.to_vec()).unwrap(), key(len));
        // And again: a read leaves the stored form as it was.
        assert_eq!(secret.with(|bytes| bytes.to_vec()).unwrap(), key(len));
    }
}

#[test]
fn test_encrypted_seals_once_and_opens_once_per_read() {
    let (secret, dials) = encrypted(32);
    for _ in 0..5 {
        secret.with(|_| ()).unwrap();
    }
    assert_eq!(dials.seals.load(Ordering::SeqCst), 1);
    assert_eq!(dials.opens.load(Ordering::SeqCst), 5);
}

#[test]
fn test_encrypted_text() {
    let password = SecretString::from("correct horse");
    let secret = Encrypted::new(password.into_bytes(), Toy::default()).unwrap();
    assert_eq!(
        secret.with_str(|text| text.to_owned()).unwrap(),
        "correct horse"
    );

    let not_text = Encrypted::new(SecretBytes::from(vec![0xFFu8, 0xFE]), Toy::default()).unwrap();
    assert_eq!(
        not_text.with_str(|text| text.len()),
        Err(Error::InvalidUtf8)
    );
    assert_eq!(not_text.with(|bytes| bytes.len()), Ok(2));
}

#[test]
fn test_encrypted_reports_a_cipher_that_fails() {
    let toy = Toy::default();
    toy.0.refuse_seal.store(true, Ordering::SeqCst);
    let refused = Encrypted::new(SecretBytes::from(key(8)), toy);
    assert_eq!(refused.err(), Some(Error::Cipher));

    let (secret, dials) = encrypted(8);
    dials.refuse_open.store(true, Ordering::SeqCst);
    assert_eq!(secret.with(|bytes| bytes.len()), Err(Error::Cipher));
    // The failure is not sticky, and nothing was left behind by it.
    dials.refuse_open.store(false, Ordering::SeqCst);
    assert_eq!(secret.with(|bytes| bytes.to_vec()).unwrap(), key(8));
}

#[test]
fn test_encrypted_refuses_a_size_that_overflows() {
    struct Huge;
    impl Cipher for Huge {
        fn overhead(&self) -> usize {
            usize::MAX
        }
        fn seal(&self, _: &[u8], _: &mut [u8]) -> Result<(), CipherError> {
            Ok(())
        }
        fn open(&self, _: &[u8], _: &mut [u8]) -> Result<(), CipherError> {
            Ok(())
        }
    }
    let refused = Encrypted::new(SecretBytes::from(vec![1u8]), Huge);
    assert_eq!(refused.err(), Some(Error::Cipher));
}

#[test]
fn test_encrypted_read_inside_a_read() {
    let (secret, dials) = encrypted(16);
    let total = secret
        .with(|outer| {
            let inner = secret.with(|inner| inner.to_vec()).unwrap();
            assert_eq!(inner, outer);
            inner.len() + outer.len()
        })
        .unwrap();
    assert_eq!(total, 32);
    assert_eq!(dials.opens.load(Ordering::SeqCst), 2);
    assert_eq!(secret.with(|bytes| bytes.to_vec()).unwrap(), key(16));
}

#[test]
fn test_encrypted_is_wiped_and_usable_after_a_panic() {
    let (secret, _) = encrypted(24);
    let read = catch_unwind(AssertUnwindSafe(|| secret.with(|_| panic!("in a read"))));
    assert!(read.is_err());
    // The cipher checks that the memory it is given is all zeros.
    assert_eq!(secret.with(|bytes| bytes.to_vec()).unwrap(), key(24));
}

#[test]
fn test_encrypted_many_threads_read_at_once() {
    let (secret, dials) = encrypted(48);
    let secret = Arc::new(secret);
    let threads = 8;
    let rounds = if cfg!(miri) { 20 } else { 2_000 };
    let start = Arc::new(Barrier::new(threads));
    let workers: Vec<_> = (0..threads)
        .map(|_| {
            let secret = Arc::clone(&secret);
            let start = Arc::clone(&start);
            thread::spawn(move || {
                start.wait();
                for _ in 0..rounds {
                    assert!(secret.with(|bytes| bytes == key(48).as_slice()).unwrap());
                }
            })
        })
        .collect();
    for worker in workers {
        worker.join().unwrap();
    }
    assert_eq!(dials.opens.load(Ordering::SeqCst), threads * rounds);
    assert_eq!(dials.seals.load(Ordering::SeqCst), 1);
}

#[test]
fn test_encrypted_debug_is_redacted() {
    let (secret, _) = encrypted(8);
    assert_eq!(format!("{secret:?}"), "[REDACTED]");
    assert_eq!(CipherError.to_string(), "the cipher failed");
}
