//! HKDF for derived entries, from the `crypt-io` crate.

use super::seams::{Kdf, KdfError};

/// HKDF with SHA-256 (RFC 5869), for [derived](crate::EntryBuilder::derive)
/// entries. Needs the `crypt-io` feature.
///
/// The source entries are the input keying material and the label is
/// the info. No salt is used, which RFC 5869 allows when the input is
/// already a strong key; do not derive from a password or other
/// low-entropy secret. The longest key is 8,160 bytes.
///
/// ```
/// use vault_lib::{ExposeSecret, HkdfSha256, SecretBytes, Vault};
///
/// let vault = Vault::new();
/// vault.entry("master").private().insert(SecretBytes::from(vec![0x42u8; 32]))?;
///
/// vault.derive("cookie.key", &["master"], b"cookie signing v1", 32, &HkdfSha256)?;
/// vault.derive("csrf.key", &["master"], b"csrf tokens v1", 32, &HkdfSha256)?;
///
/// let cookie = vault.take::<[u8]>("cookie.key")?;
/// let csrf = vault.take::<[u8]>("csrf.key")?;
/// assert!(!cookie.ct_eq(csrf.expose_secret()));
/// # Ok::<(), vault_lib::Error>(())
/// ```
#[derive(Debug, Clone, Copy, Default)]
pub struct HkdfSha256;

impl Kdf for HkdfSha256 {
    fn derive(&self, secret: &[u8], label: &[u8], out: &mut [u8]) -> Result<(), KdfError> {
        crypt_io::kdf::hkdf_sha256_into(secret, None, label, out).map_err(|_| KdfError)
    }
}

/// HKDF with SHA-512 (RFC 5869), for [derived](crate::EntryBuilder::derive)
/// entries. Needs the `crypt-io` feature.
///
/// As [`HkdfSha256`], with the wider hash. The longest key is 16,320
/// bytes.
///
/// ```
/// use vault_lib::{HkdfSha512, SecretBytes, Vault};
///
/// let vault = Vault::new();
/// vault.entry("master").private().insert(SecretBytes::from(vec![0x42u8; 64]))?;
/// vault.derive("disk.key", &["master"], b"disk encryption v1", 64, &HkdfSha512)?;
/// assert_eq!(vault.with("disk.key", |key: &[u8]| key.len())?, 64);
/// # Ok::<(), vault_lib::Error>(())
/// ```
#[derive(Debug, Clone, Copy, Default)]
pub struct HkdfSha512;

impl Kdf for HkdfSha512 {
    fn derive(&self, secret: &[u8], label: &[u8], out: &mut [u8]) -> Result<(), KdfError> {
        crypt_io::kdf::hkdf_sha512_into(secret, None, label, out).map_err(|_| KdfError)
    }
}
