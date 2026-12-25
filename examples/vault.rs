//! A vault of named secrets: lifetimes, a private master key, matching
//! and the event hook.
//!
//! ```text
//! cargo run --example vault
//! ```

#![allow(clippy::print_stdout)]

use std::time::Duration;

use vault_lib::{Error, Event, ExposeSecret, Kdf, KdfError, Vault};

/// Stands in for a real key derivation function so the example needs no
/// other crate. Use HKDF (the `crypt-io` feature has it) or BLAKE3's
/// `derive_key` in real code.
struct NotARealKdf;

impl Kdf for NotARealKdf {
    fn derive(&self, secret: &[u8], label: &[u8], out: &mut [u8]) -> Result<(), KdfError> {
        if secret.is_empty() || label.is_empty() {
            return Err(KdfError);
        }
        for (index, byte) in out.iter_mut().enumerate() {
            *byte = secret[index % secret.len()] ^ label[index % label.len()];
        }
        Ok(())
    }
}

fn main() -> Result<(), Error> {
    // Print what happens. An event has a name and a kind, never a value.
    let vault = Vault::builder()
        .observer(|event: &Event<'_>| println!("  event: {:?} {}", event.kind, event.name))
        .kdf(NotARealKdf)
        .build();

    // Lives until removed.
    vault.insert("db.password", "hunter2")?;

    // Used once, and only within ten minutes.
    vault
        .entry("reset.code")
        .once()
        .expires_in(Duration::from_secs(600))
        .insert("481516")?;

    // Never fetched: matched against and derived from only.
    vault
        .entry("master.key")
        .private()
        .insert(vec![0x42u8; 32])?;

    println!("read in place:");
    let length = vault.with("db.password", |password: &str| password.len())?;
    println!("  the password has {length} characters");

    println!("borrow:");
    let password = vault.get::<str>("db.password")?;
    println!(
        "  guard prints as {password:?}, holds {} bytes",
        password.expose_secret().len()
    );
    drop(password);

    println!("match a one-time code:");
    println!("  wrong code: {}", vault.matches("reset.code", "000000")?);
    println!("  right code: {}", vault.matches("reset.code", "481516")?);
    println!("  again: {:?}", vault.matches("reset.code", "481516"));

    println!("a private entry:");
    println!(
        "  fetch: {:?}",
        vault.with("master.key", |key: &[u8]| key.len())
    );

    println!("derive keys from it:");
    vault.derive("cookie.key", "master.key", "cookie signing v1", 32)?;
    vault.derive("csrf.key", "master.key", "csrf tokens v1", 32)?;
    let differ = vault.with("cookie.key", |cookie: &[u8]| {
        vault.with("csrf.key", |csrf: &[u8]| cookie != csrf)
    })??;
    println!("  two labels, two keys: {differ}");

    println!("a sealed entry:");
    // Alone in pages with no access, except while it is being read.
    match vault.entry("root.key").sealed().insert(vec![0x17u8; 32]) {
        Ok(()) => {
            let first = vault.with("root.key", |key: &[u8]| key[0])?;
            println!("  read like any other: first byte {first:#04x}");
        }
        Err(Error::SealUnsupported) => println!("  this platform cannot seal memory"),
        Err(other) => return Err(other),
    }

    println!("a scoped entry:");
    {
        let _scope = vault.scoped("request.token", "abc")?;
        println!("  inside the scope: {}", vault.contains("request.token"));
    }
    println!("  after the scope: {}", vault.contains("request.token"));

    println!("{vault:?}");
    Ok(())
}
