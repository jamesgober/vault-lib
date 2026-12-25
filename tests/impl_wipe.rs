//! `impl_wipe!` used the way a program would use it: from outside the
//! crate, on structs of its own.

#![allow(clippy::unwrap_used)]

use vault_lib::{impl_wipe, ExposeSecret, ExposeSecretMut, Secret, Wipe};

struct Keys {
    encrypt: [u8; 32],
    sign: [u8; 32],
    counter: u64,
}
impl_wipe!(Keys {
    encrypt,
    sign,
    counter
});

struct Login {
    user: String,
    password: String,
}
impl_wipe!(Login { user, password });

struct SessionKey([u8; 16]);
impl_wipe!(SessionKey(0));

struct Pair(u32, [u8; 4]);
impl_wipe!(Pair(0, 1,));

/// A struct made of structs.
struct Bundle {
    keys: Keys,
    session: SessionKey,
    live: bool,
}
impl_wipe!(Bundle {
    keys,
    session,
    live
});

/// Plain data next to something that owns memory.
struct Mixed {
    key: [u8; 8],
    note: String,
}
impl_wipe!(Mixed { key, note });

/// A struct with a destructor of its own.
struct Counted {
    value: u32,
}
impl_wipe!(Counted { value });

static DROPS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

impl Drop for Counted {
    fn drop(&mut self) {
        DROPS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
}

fn keys() -> Keys {
    Keys {
        encrypt: [1; 32],
        sign: [2; 32],
        counter: 3,
    }
}

#[test]
fn test_impl_wipe_wipes_every_named_field() {
    let mut keys = keys();
    keys.wipe();
    assert_eq!(keys.encrypt, [0; 32]);
    assert_eq!(keys.sign, [0; 32]);
    assert_eq!(keys.counter, 0);

    let mut login = Login {
        user: "ada".into(),
        password: "hunter2".into(),
    };
    login.wipe();
    assert!(login.user.is_empty());
    assert!(login.password.is_empty());
}

#[test]
fn test_impl_wipe_wipes_tuple_structs() {
    let mut key = SessionKey([7; 16]);
    key.wipe();
    assert_eq!(key.0, [0; 16]);

    let mut pair = Pair(9, [9; 4]);
    pair.wipe();
    assert_eq!((pair.0, pair.1), (0, [0; 4]));
}

#[test]
fn test_impl_wipe_reaches_into_nested_structs() {
    let mut bundle = Bundle {
        keys: keys(),
        session: SessionKey([7; 16]),
        live: true,
    };
    bundle.wipe();
    assert_eq!(bundle.keys.encrypt, [0; 32]);
    assert_eq!(bundle.keys.counter, 0);
    assert_eq!(bundle.session.0, [0; 16]);
    assert!(!bundle.live);

    let mut mixed = Mixed {
        key: [5; 8],
        note: "kept for audit".into(),
    };
    mixed.wipe();
    assert_eq!(mixed.key, [0; 8]);
    assert!(mixed.note.is_empty());
}

#[test]
fn test_a_struct_goes_into_a_secret_and_comes_back() {
    let mut secret = Secret::from(keys());
    assert_eq!(secret.expose_secret().sign, [2; 32]);
    secret.expose_secret_mut().counter += 1;
    assert_eq!(secret.with(|keys| keys.counter), 4);
    let bundle = Secret::from(Bundle {
        keys: keys(),
        session: SessionKey([7; 16]),
        live: true,
    });
    assert!(bundle.expose_secret().live);
    assert_eq!(bundle.expose_secret().session.0, [7; 16]);
}

#[test]
fn test_a_struct_of_plain_data_is_kept_like_a_bare_key() {
    let bare = Secret::from([0u8; 32]);
    let keys = Secret::from(keys());
    let key = Secret::from(SessionKey([7; 16]));
    let pair = Secret::from(Pair(9, [9; 4]));
    let bundle = Secret::from(Bundle {
        keys: self::keys(),
        session: SessionKey([7; 16]),
        live: true,
    });
    for got in [
        keys.protection(),
        key.protection(),
        pair.protection(),
        bundle.protection(),
    ] {
        assert_eq!(got.fork_excluded, bare.protection().fork_excluded);
    }
}

#[cfg(all(feature = "std", unix, not(miri)))]
#[test]
fn test_a_struct_that_owns_memory_is_still_inherited() {
    let login = Secret::from(Login {
        user: "ada".into(),
        password: "hunter2".into(),
    });
    assert!(!login.protection().fork_excluded);
    let mixed = Secret::from(Mixed {
        key: [5; 8],
        note: "kept for audit".into(),
    });
    assert!(!mixed.protection().fork_excluded);
}

#[test]
fn test_a_struct_with_a_destructor_is_dropped_once() {
    let before = DROPS.load(std::sync::atomic::Ordering::SeqCst);
    let mut counted = Counted { value: 5 };
    counted.wipe();
    assert_eq!(counted.value, 0);
    drop(counted);
    drop(Secret::from(Counted { value: 6 }));
    assert_eq!(DROPS.load(std::sync::atomic::Ordering::SeqCst), before + 2);
}

#[cfg(feature = "std")]
#[test]
fn test_a_struct_is_a_vault_entry_like_any_other() {
    let vault = vault_lib::Vault::new();
    vault.insert("keys", Secret::from(keys())).unwrap();
    assert_eq!(vault.with("keys", |keys: &Keys| keys.counter), Ok(3));
    match vault
        .entry("sealed.keys")
        .sealed()
        .insert(Secret::from(keys()))
    {
        Ok(()) => assert_eq!(vault.with("sealed.keys", |keys: &Keys| keys.sign[0]), Ok(2)),
        Err(vault_lib::Error::SealUnsupported) => {}
        Err(other) => panic!("{other}"),
    }
}
