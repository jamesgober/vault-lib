//! `serde` support, behind the `serde` feature.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use serde::de::{self, DeserializeOwned, Deserializer, Visitor};
use serde::ser::{Serialize, Serializer};
use serde::Deserialize;

use crate::secret::{ExposeSecret, Secret};
use crate::wipe::Wipe;

/// What a failed read of a secret reports. A format's own message for a
/// wrong type quotes the value it found, which would put the secret in
/// the error, so the crate replaces it.
const REDACTED_ERROR: &str = "invalid value for a secret";

/// Marks a type whose secrets may be serialized.
///
/// Writing a secret out is how most of them leak, so a [`Secret`] is
/// only `Serialize` when its value's type opts in with this trait.
/// Reading one in (`Deserialize`) needs no opt-in.
///
/// ```
/// use vault_lib::{Secret, SerializableSecret, Wipe};
/// use serde::Serialize;
///
/// #[derive(Serialize)]
/// struct SessionKey([u8; 4]);
///
/// impl Wipe for SessionKey {
///     fn wipe(&mut self) {
///         self.0.wipe();
///     }
/// }
/// impl SerializableSecret for SessionKey {}
///
/// let key = Secret::from(SessionKey([1, 2, 3, 4]));
/// assert_eq!(serde_json::to_string(&key).unwrap(), "[1,2,3,4]");
/// ```
pub trait SerializableSecret: Serialize {}

/// Reads the value with its own `Deserialize`.
///
/// If that fails, the error says only that the value was not valid, and
/// the format adds where: the original message could quote the secret.
/// The value is built in ordinary memory before it is moved into the
/// secret, so the format's buffers and any temporaries it made are
/// outside the crate's care.
impl<'de, T> Deserialize<'de> for Secret<T>
where
    T: Wipe + DeserializeOwned,
{
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        T::deserialize(deserializer)
            .map(Secret::from)
            .map_err(|_| de::Error::custom(REDACTED_ERROR))
    }
}

/// Reads a sequence of values, each with its own `Deserialize`.
impl<'de, T> Deserialize<'de> for Secret<[T]>
where
    T: Wipe + DeserializeOwned,
{
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Vec::<T>::deserialize(deserializer)
            .map(Secret::from)
            .map_err(|_| de::Error::custom(REDACTED_ERROR))
    }
}

/// Reads a string straight into the secret. A borrowed string is copied
/// once, into protected memory; an owned one has its buffer wiped.
impl<'de> Deserialize<'de> for Secret<str> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Text;

        impl Visitor<'_> for Text {
            type Value = Secret<str>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a string")
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(Secret::from(v))
            }

            fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> {
                Ok(Secret::from(v))
            }

            fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                match core::str::from_utf8(v) {
                    Ok(text) => Ok(Secret::from(text)),
                    Err(_) => Err(E::custom(REDACTED_ERROR)),
                }
            }

            // The default for each of these builds an error that quotes
            // the value. Formats that route a wrong type through the
            // visitor land here.
            fn visit_bool<E: de::Error>(self, _: bool) -> Result<Self::Value, E> {
                Err(E::custom(REDACTED_ERROR))
            }

            fn visit_i64<E: de::Error>(self, _: i64) -> Result<Self::Value, E> {
                Err(E::custom(REDACTED_ERROR))
            }

            fn visit_i128<E: de::Error>(self, _: i128) -> Result<Self::Value, E> {
                Err(E::custom(REDACTED_ERROR))
            }

            fn visit_u64<E: de::Error>(self, _: u64) -> Result<Self::Value, E> {
                Err(E::custom(REDACTED_ERROR))
            }

            fn visit_u128<E: de::Error>(self, _: u128) -> Result<Self::Value, E> {
                Err(E::custom(REDACTED_ERROR))
            }

            fn visit_f64<E: de::Error>(self, _: f64) -> Result<Self::Value, E> {
                Err(E::custom(REDACTED_ERROR))
            }

            fn visit_char<E: de::Error>(self, v: char) -> Result<Self::Value, E> {
                let mut buf = [0u8; 4];
                let secret = Secret::from(&*v.encode_utf8(&mut buf));
                buf.wipe();
                Ok(secret)
            }
        }

        // Some formats build the wrong-type error themselves, quoting the
        // value without asking the visitor, so every error is replaced.
        deserializer
            .deserialize_string(Text)
            .map_err(|_| de::Error::custom(REDACTED_ERROR))
    }
}

/// Writes the value with its own `Serialize`. Only for types that opt in
/// with [`SerializableSecret`].
impl<T> Serialize for Secret<T>
where
    T: ?Sized + Wipe + SerializableSecret,
{
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.expose_secret().serialize(serializer)
    }
}
