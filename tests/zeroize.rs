//! The `zeroize` feature.

use vault_lib::{ExposeSecret, Secret, SecretString, Zeroized};
use zeroize::{Zeroize, ZeroizeOnDrop};

#[test]
fn test_zeroize_secret_clears_in_place() {
    let mut key = Secret::from([9u8; 16]);
    key.zeroize();
    assert_eq!(key.expose_secret(), &[0u8; 16]);

    let mut text = SecretString::from("abc");
    text.zeroize();
    assert!(text.expose_secret().bytes().all(|b| b == 0));
}

#[test]
fn test_zeroize_secret_is_zeroize_on_drop() {
    fn check<T: ZeroizeOnDrop>() {}
    check::<Secret<[u8; 32]>>();
    check::<SecretString>();
}

struct Theirs {
    key: [u8; 8],
}

impl Zeroize for Theirs {
    fn zeroize(&mut self) {
        self.key.zeroize();
    }
}

#[test]
fn test_zeroized_wrapper_holds_a_zeroize_only_type() {
    let mut secret = Secret::from(Zeroized(Theirs { key: [5; 8] }));
    assert_eq!(secret.expose_secret().0.key, [5; 8]);
    secret.zeroize();
    assert_eq!(secret.expose_secret().0.key, [0; 8]);
    assert_eq!(
        format!("{:?}", Zeroized(Theirs { key: [1; 8] })),
        "[REDACTED]"
    );
}
