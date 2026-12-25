//! The basics: store a secret, read it on purpose, see what the operating
//! system did for it.
//!
//! ```text
//! cargo run --example basic
//! ```

#![allow(clippy::print_stdout)]

use vault_lib::{ExposeSecret, Protection, Secret, SecretBytes, SecretString};

fn main() {
    // Text and bytes each have a type. The `String` or `Vec` you pass in is
    // wiped once its contents have been moved into the secret.
    let password = SecretString::from(String::from("hunter2"));
    let token = SecretBytes::from(vec![0xDE, 0xAD, 0xBE, 0xEF]);
    let key = Secret::from([0x2Au8; 32]);

    // Printing one shows nothing.
    println!("password = {password:?}");

    // Reading is a call you can search for.
    println!("password length = {}", password.expose_secret().len());

    // Or use the value where it is.
    let sum: u32 = key.with(|k| k.iter().map(|&b| u32::from(b)).sum());
    println!("key checksum = {sum}");

    // Compare a presented token without leaking how much of it matched.
    println!(
        "token matches = {}",
        token.matches([0xDE, 0xAD, 0xBE, 0xEF])
    );

    // What the operating system did, and what it can do here.
    println!("this secret: {:?}", key.protection());
    println!("this system: {:?}", Protection::supported());

    // Refuse to hold a secret that could not be locked in RAM.
    match SecretString::strict("only if it can be locked") {
        Ok(secret) => println!(
            "strict secret stored, locked = {}",
            secret.protection().locked
        ),
        Err(error) => println!("strict secret refused: {error}"),
    }
}
