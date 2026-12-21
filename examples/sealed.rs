//! Two stronger protections for the secrets that matter most: one that
//! is unreadable between reads, and one that is kept encrypted.
//!
//! ```text
//! cargo run --example sealed
//! ```

#![allow(clippy::print_stdout)]

use vault_lib::{Cipher, CipherError, Encrypted, Error, Sealed, SecretString};

/// Stands in for a real cipher so the example needs no other crate. It
/// protects nothing. The documentation of `Cipher` shows the real thing
/// with ChaCha20-Poly1305.
struct NotARealCipher;

impl Cipher for NotARealCipher {
    fn overhead(&self) -> usize {
        1
    }

    fn seal(&self, plain: &[u8], sealed: &mut [u8]) -> Result<(), CipherError> {
        let (body, check) = sealed.split_at_mut(plain.len());
        for (to, from) in body.iter_mut().zip(plain) {
            *to = from ^ 0x5A;
        }
        check[0] = body.iter().fold(0, |sum, byte| sum ^ byte);
        Ok(())
    }

    fn open(&self, sealed: &[u8], plain: &mut [u8]) -> Result<(), CipherError> {
        let (body, check) = sealed.split_at(plain.len());
        if check[0] != body.iter().fold(0, |sum, byte| sum ^ byte) {
            return Err(CipherError);
        }
        for (to, from) in plain.iter_mut().zip(body) {
            *to = from ^ 0x5A;
        }
        Ok(())
    }
}

fn main() -> Result<(), Error> {
    // A signing key that nothing can read between uses. If a stray
    // pointer or an over-read lands on it, the process stops.
    match Sealed::new([0x2Au8; 32]) {
        Ok(mut key) => {
            println!("sealed:          {key:?}, sealed = {}", key.is_sealed());
            let sum: u32 = key.with(|key| key.iter().map(|&byte| u32::from(byte)).sum())?;
            println!("used in place:   byte sum {sum}");
            key.with_mut(|key| key[0] = 0x2B)?;
            println!("changed, and sealed again = {}", key.is_sealed());
            println!("protection:      {:?}", key.protection());
        }
        Err(Error::SealUnsupported) => {
            println!("this platform cannot seal memory; use a Secret here");
        }
        Err(other) => return Err(other),
    }

    // A password kept as ciphertext, and decrypted only while it is read.
    let password = SecretString::from("correct horse battery staple");
    let stored = Encrypted::new(password.into_bytes(), NotARealCipher)?;
    println!("encrypted:       {stored:?}, {} bytes", stored.len());
    let words = stored.with_str(|text| text.split(' ').count())?;
    println!("read in place:   {words} words");
    Ok(())
}
