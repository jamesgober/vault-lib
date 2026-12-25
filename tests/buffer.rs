//! A secret that grows, used from outside the crate: on its own, and
//! handed to the other containers.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fmt::Write as _;

use vault_lib::{
    Error, ExposeSecret, ExposeSecretMut, Protection, Sealed, SecretBuffer, SecretBytes, Vault,
};

#[test]
fn test_a_password_typed_one_key_at_a_time() {
    let mut password = SecretBuffer::new();
    for key in "hunter22".chars() {
        password.push_char(key);
    }
    // A backspace.
    assert!(password.pop_char());
    assert_eq!(password.len(), 7);
    let password = password.into_string().unwrap();
    assert_eq!(password.expose_secret(), "hunter2");
}

#[test]
fn test_a_key_read_from_a_reader() {
    let source: Vec<u8> = (0..10_000u32).map(|i| (i % 253) as u8).collect();
    let mut key = SecretBuffer::new();
    assert_eq!(key.read_from(&source[..]).unwrap(), 10_000);
    assert_eq!(key.read_from(&source[..10]).unwrap(), 10);
    assert_eq!(key.len(), 10_010);
    let key = key.into_bytes();
    assert_eq!(&key.expose_secret()[..10_000], &source[..]);
    assert_eq!(&key.expose_secret()[10_000..], &source[..10]);
}

#[test]
fn test_a_token_put_together_from_parts() {
    let (user, password) = ("ada", "hunter2");
    let mut header = SecretBuffer::with_capacity(8);
    write!(header, "{user}:").unwrap();
    header.push_str(password);
    header.push(b'!');
    header.extend_from_slice(b"??");
    header.truncate(header.len() - 2);
    assert_eq!(header.pop(), Some(b'!'));
    assert_eq!(header.expose_secret(), b"ada:hunter2");
    assert!(header.matches("ada:hunter2"));
    header.expose_secret_mut()[0] = b'A';
    assert_eq!(header.with(|bytes| bytes[0]), b'A');
    header.clear();
    assert!(header.is_empty());
    assert!(header.capacity() >= 11);
}

#[test]
fn test_bytes_taken_straight_from_a_source() {
    let mut key = SecretBuffer::new();
    let mut calls = 0u8;
    while key.len() < 100 {
        calls += 1;
        let got = key.extend_with(16, |room| {
            assert_eq!(room.len(), 16);
            assert!(room.iter().all(|&byte| byte == 0), "room was not zero");
            // Writes all of it and claims some of it.
            room.fill(calls);
            11
        });
        assert_eq!(got, 11);
    }
    assert_eq!(key.len(), 110);
    assert!(key.expose_secret()[..11].iter().all(|&byte| byte == 1));
    assert!(key.expose_secret()[99..].iter().all(|&byte| byte == 10));
}

#[test]
fn test_a_buffer_goes_into_a_vault_as_bytes() {
    let vault = Vault::new();
    let mut token = SecretBuffer::with_capacity(64);
    token.push_str("abc123");
    vault.insert("api.token", token).unwrap();
    assert_eq!(vault.with("api.token", <[u8]>::len), Ok(6));
    assert_eq!(vault.matches("api.token", "abc123"), Ok(true));

    let mut scoped = SecretBuffer::new();
    scoped.push_str("xyz");
    {
        let _scope = vault.scoped("request.token", scoped).unwrap();
        assert_eq!(vault.matches("request.token", "xyz"), Ok(true));
    }
    assert!(!vault.contains("request.token"));

    let mut sealed = SecretBuffer::new();
    sealed.extend_from_slice(&[7u8; 40]);
    match vault.entry("root.key").sealed().insert(sealed) {
        Ok(()) => assert_eq!(
            vault.with("root.key", |key: &[u8]| key.to_vec()),
            Ok(vec![7u8; 40])
        ),
        Err(Error::SealUnsupported) => {}
        Err(other) => panic!("{other}"),
    }
}

#[test]
fn test_a_buffer_becomes_any_other_container() {
    let mut buffer = SecretBuffer::with_capacity(100);
    buffer.extend_from_slice(&[9u8; 20]);
    let bytes = SecretBytes::from(buffer);
    assert_eq!(bytes.expose_secret(), &[9u8; 20]);
    // Sealed, and opened again, without a copy being left anywhere.
    match Sealed::try_from(bytes) {
        Ok(sealed) => {
            assert!(sealed.is_sealed());
            assert_eq!(sealed.with(<[u8]>::len), Ok(20));
            let back = sealed.into_secret().unwrap();
            assert_eq!(back.expose_secret(), &[9u8; 20]);
        }
        Err(Error::SealUnsupported) => {}
        Err(other) => panic!("{other}"),
    }
}

#[test]
fn test_an_empty_buffer_is_a_valid_secret() {
    let buffer = SecretBuffer::default();
    assert_eq!(buffer.protection(), Protection::supported());
    assert_eq!(format!("{buffer:?}"), "[REDACTED]");
    assert_eq!(buffer.into_string().unwrap().expose_secret(), "");
    let vault = Vault::new();
    vault.insert("nothing", SecretBuffer::new()).unwrap();
    assert_eq!(vault.with("nothing", <[u8]>::len), Ok(0));
}

#[test]
fn test_a_buffer_crosses_threads() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<SecretBuffer>();
    let mut buffer = SecretBuffer::new();
    buffer.push_str("hunter2");
    let moved = std::thread::spawn(move || {
        buffer.push(b'!');
        buffer
    })
    .join()
    .unwrap();
    assert_eq!(moved.expose_secret(), b"hunter2!");
}
