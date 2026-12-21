//! The `serde` feature.

#![allow(clippy::unwrap_used)]

use serde::{Deserialize, Serialize};
use vault_lib::{ExposeSecret, Secret, SecretSlice, SecretString, SerializableSecret, Wipe};

#[derive(Deserialize, Debug)]
struct Config {
    user: String,
    password: SecretString,
    pin: Secret<u32>,
    words: SecretSlice<u16>,
}

#[test]
fn test_serde_deserialize_struct_fields() {
    let config: Config =
        serde_json::from_str(r#"{"user":"ada","password":"hunter2","pin":1234,"words":[1,2,3]}"#)
            .unwrap();
    assert_eq!(config.user, "ada");
    assert_eq!(config.password.expose_secret(), "hunter2");
    assert_eq!(*config.pin.expose_secret(), 1234);
    assert_eq!(config.words.expose_secret(), &[1, 2, 3]);
    let shown = format!("{config:?}");
    assert!(!shown.contains("hunter2"));
    assert!(!shown.contains("1234"));
}

#[test]
fn test_serde_deserialize_string_with_escapes_and_unicode() {
    let secret: SecretString = serde_json::from_str(r#""p\u00e4ss\n\"word\"""#).unwrap();
    assert_eq!(secret.expose_secret(), "p\u{e4}ss\n\"word\"");
    let empty: SecretString = serde_json::from_str(r#""""#).unwrap();
    assert_eq!(empty.expose_secret(), "");
}

#[test]
fn test_serde_wrong_type_error_does_not_quote_the_value() {
    let number_for_string = serde_json::from_str::<SecretString>("31337421").unwrap_err();
    assert!(
        !number_for_string.to_string().contains("31337421"),
        "{number_for_string}"
    );

    let string_for_number = serde_json::from_str::<Secret<u32>>(r#""hunter2""#).unwrap_err();
    assert!(
        !string_for_number.to_string().contains("hunter2"),
        "{string_for_number}"
    );

    let string_for_slice = serde_json::from_str::<SecretSlice<u8>>(r#""hunter2""#).unwrap_err();
    assert!(
        !string_for_slice.to_string().contains("hunter2"),
        "{string_for_slice}"
    );

    let bool_for_string = serde_json::from_str::<SecretString>("true").unwrap_err();
    assert!(bool_for_string
        .to_string()
        .contains("invalid value for a secret"));
}

#[derive(Serialize)]
struct Shareable([u8; 3]);

impl Wipe for Shareable {
    fn wipe(&mut self) {
        self.0.wipe();
    }
}
impl SerializableSecret for Shareable {}

#[test]
fn test_serde_serialize_needs_the_marker_and_writes_the_value() {
    let secret = Secret::from(Shareable([7, 8, 9]));
    assert_eq!(serde_json::to_string(&secret).unwrap(), "[7,8,9]");
}

#[test]
fn test_serde_round_trip_through_value() {
    let value = serde_json::json!({ "k": "v" });
    #[derive(Deserialize)]
    struct One {
        k: SecretString,
    }
    let one: One = serde_json::from_value(value).unwrap();
    assert_eq!(one.k.expose_secret(), "v");
}
