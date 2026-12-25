<h1 align="center">
    <img width="99" alt="Rust logo" src="https://raw.githubusercontent.com/jamesgober/rust-collection/72baabd71f00e14aa9184efcb16fa3deddda3a0a/assets/rust-logo.svg">
    <br><b>vault-lib</b><br>
    <sub><sup>API REFERENCE</sup></sub>
</h1>
<div align="center">
    <sup>
        <a href="../README.md" title="Project Home"><b>HOME</b></a>
        <span>&nbsp;│&nbsp;</span>
        <a href="./README.md" title="Documentation"><b>DOCS</b></a>
        <span>&nbsp;│&nbsp;</span>
        <span>API</span>
    </sup>
</div>
<br>

## Table of contents

- [Features](#features)
- [Which type to use](#which-type-to-use)
- [`Secret<T>`](#secrett)
  - [Making a secret](#making-a-secret)
  - [`Secret::new`](#secretnew)
  - [`Secret::strict`](#secretstrict)
  - [`init_with_mut`, `init_with`, `try_init_with`](#init_with_mut-init_with-try_init_with)
  - [`SecretBytes::zeroed`](#secretbyteszeroed)
  - [Reading: `expose_secret`, `with`](#reading-expose_secret-with)
  - [Changing: `expose_secret_mut`, `with_mut`](#changing-expose_secret_mut-with_mut)
  - [`matches`](#matches)
  - [`protection`](#protection)
  - [`into_string` and `into_bytes`](#into_string-and-into_bytes)
  - [Traits a secret has, and does not have](#traits-a-secret-has-and-does-not-have)
- [Type aliases](#type-aliases)
- [`Protection`](#protection-1)
- [`Sealed<T>`](#sealedt)
  - [`Sealed::new`](#sealednew)
  - [`with` and `with_mut`](#with-and-with_mut)
  - [`is_sealed` and `protection`](#is_sealed-and-protection)
  - [`try_from` and `into_secret`](#try_from-and-into_secret)
- [`Encrypted<C>`](#encryptedc)
  - [`Cipher` and `CipherError`](#cipher-and-ciphererror)
  - [`Encrypted::new`](#encryptednew)
  - [`with` and `with_str`](#with-and-with_str)
  - [`len` and `is_empty`](#len-and-is_empty)
- [`SecretBuffer`](#secretbuffer)
  - [Making a buffer](#making-a-buffer)
  - [Adding to a buffer](#adding-to-a-buffer)
  - [Removing from a buffer](#removing-from-a-buffer)
  - [Reading a buffer](#reading-a-buffer)
  - [Finishing a buffer](#finishing-a-buffer)
- [`Vault`](#vault)
  - [Making a vault](#making-a-vault)
  - [Adding entries](#adding-entries)
  - [Lifetimes](#lifetimes)
  - [Sealed and encrypted entries](#sealed-and-encrypted-entries)
  - [Reading](#reading)
  - [Private entries](#private-entries)
  - [`matches`](#matches-1)
  - [`derive`](#derive)
  - [Removing](#removing)
  - [`contains`, `len`, `is_empty`](#contains-len-is_empty)
  - [Saved entries: `load` and `erase`](#saved-entries-load-and-erase)
  - [`Handle`](#handle)
  - [`Guard`](#guard)
  - [`Scope`](#scope)
  - [Threads](#threads)
  - [`Clock`](#clock)
  - [`Kdf`, `HkdfSha256` and `HkdfSha512`](#kdf-hkdfsha256-and-hkdfsha512)
  - [`Store`](#store)
  - [`Observer`, `Event` and `EventKind`](#observer-event-and-eventkind)
- [`Error`](#error)
- [Traits](#traits)
  - [`ExposeSecret` and `ExposeSecretMut`](#exposesecret-and-exposesecretmut)
  - [`Wipe`](#wipe)
  - [`impl_wipe!`](#impl_wipe)
  - [`CloneableSecret`](#cloneablesecret)
  - [`IntoSecret`](#intosecret)
  - [`IntoEntry`](#intoentry)
  - [`Sources`](#sources)
  - [`SerializableSecret`](#serializablesecret)
- [Free functions](#free-functions)
  - [`constant_time_eq`](#constant_time_eq)
  - [`wipe_bytes`](#wipe_bytes)
- [`serde` feature](#serde-feature)
- [`zeroize` feature](#zeroize-feature)
  - [`Zeroized<T>`](#zeroizedt)
- [`VERSION`](#version)

## Features

| Feature | Default | What it adds |
|---|---|---|
| `std` | yes | Protected storage (page locking, dump and fork exclusion, guard pages), [`Sealed`](#sealedt), [`Encrypted`](#encryptedc), the [`Vault`](#vault), and `std::error::Error` for `Error`. Without it the crate is `no_std` and needs `alloc`. |
| `serde` | no | `Deserialize` for secrets; `Serialize` for types that implement `SerializableSecret`. |
| `zeroize` | no | `Zeroize` and `ZeroizeOnDrop` for `Secret`; `Zeroized<T>`. |
| `crypt-io` | no | `HkdfSha256` and `HkdfSha512` for the vault's derived keys, from the `crypt-io` crate. Turns `std` on and needs Rust 1.85. |

The `crypt-io` crate's minimum is Rust 1.85. One of its dependencies, `sha2`, raised its own
minimum to 1.88 in 0.11.1, so on 1.85 to 1.87 pin it: `cargo update -p sha2 --precise 0.11.0`.

## Which type to use

| You have | Use |
|---|---|
| A password, token or other text | `SecretString` |
| Raw bytes of a length known at run time | `SecretBytes` |
| A fixed-size key | `Secret<[u8; N]>` |
| Several values of one type | `SecretSlice<T>` |
| A secret that arrives a piece at a time | [`SecretBuffer`](#secretbuffer), then `into_string` or `into_bytes` |
| A struct of your own | `Secret<YourType>` with a `Wipe` implementation |
| A key that is read rarely and must not be readable in between | [`Sealed<[u8; N]>`](#sealedt) |
| Bytes that should be ciphertext except while in use | [`Encrypted<C>`](#encryptedc) |

Prefer `SecretString` to `Secret<String>` and `SecretSlice<T>` to `Secret<Vec<T>>`: the first of
each pair keeps the contents in protected memory, the second only the pointer to them.

## `Secret<T>`

```rust
pub struct Secret<T: ?Sized + Wipe> { /* private */ }
```

Owns one `T` at a fixed place in memory. With `std`, that place is locked in RAM, left out of
crash dumps and hidden from forked children where the operating system allows. On drop the value
is wiped with `Wipe::wipe`, dropped, and its storage zeroed.

`Secret<T>` is `Send` when `T` is `Send` and `Sync` when `T` is `Sync`. It is the size of a pointer
(two for `str` and slices) plus four bytes.

### Making a secret

`Secret::from` and `.into()` accept:

| From | Makes | Notes |
|---|---|---|
| `T` | `Secret<T>` | The value is moved in. |
| `Box<T>` | `Secret<T>` | Moved in; the box's memory is wiped and freed. |
| `String` | `SecretString` | Moved in; the string's buffer is wiped. |
| `&str` | `SecretString` | Copied in. |
| `Box<str>` | `SecretString` | Moved in; the box's memory is wiped. |
| `Vec<T>` | `SecretSlice<T>` | Elements moved in; the buffer and its spare capacity are wiped. |
| `Box<[T]>` | `SecretSlice<T>` | As for `Vec<T>`. |
| `&[T]` where `T: Clone` | `SecretSlice<T>` | Elements cloned in. |
| `SecretString` | `SecretBytes` | The same memory, read as bytes. No copy. |

```rust
use vault_lib::{Secret, SecretBytes, SecretString};

let password = SecretString::from("hunter2");
let key = Secret::from([0x2Au8; 32]);
let token: SecretBytes = vec![1, 2, 3, 4].into();
```

None of these can fail. If the system will not lock the memory the secret is stored without the
lock, and `protection()` says so.

Name the target type when the source is a `String`, `Vec` or `Box`: `Secret::from(a_string)` on
its own could mean `Secret<String>` or `SecretString`, and the compiler asks which.

`SecretString` also implements `FromStr`, so it works as an argument type in command-line parsers,
and every sized `Secret<T: Default>`, `SecretString` and `SecretSlice<T>` implements `Default`.

### `Secret::new`

```rust
pub fn new(boxed: Box<T>) -> Secret<T>
```

Takes a boxed value, as `secrecy::SecretBox::new` does. Works for `Box<T>`, `Box<str>` and
`Box<[T]>`. The value is moved into the secret's own storage and the box's memory is wiped.

```rust
use vault_lib::{Secret, SecretString};

let key = Secret::new(Box::new([9u8; 32]));
let name: SecretString = Secret::new("ada".into());
```

### `Secret::strict`

```rust
pub fn strict<V: IntoSecret<T>>(value: V) -> Result<Secret<T>, Error>
```

Stores the value only if its memory was locked in RAM. Accepts everything `Secret::from` does.

Returns `Error::LockRefused` if the system refused the lock (usually the limit on locked memory)
and `Error::LockUnsupported` if the platform or build cannot lock at all. In both cases the value
is wiped and dropped.

```rust
use vault_lib::{Error, SecretString};

match SecretString::strict("hunter2") {
    Ok(password) => assert!(password.protection().locked),
    Err(Error::LockRefused) => { /* raise the limit, or decide to go on without */ }
    Err(other) => println!("not stored: {other}"),
}
```

### `init_with_mut`, `init_with`, `try_init_with`

```rust
pub fn init_with_mut(ctr: impl FnOnce(&mut T)) -> Secret<T> where T: Default
pub fn init_with(ctr: impl FnOnce() -> T) -> Secret<T>
pub fn try_init_with<E>(ctr: impl FnOnce() -> Result<T, E>) -> Result<Secret<T>, E>
```

`init_with_mut` creates `T::default()` inside the secret and lets the closure fill it in, so the
value never exists anywhere else. Use it for keys.

```rust
use vault_lib::Secret;

let key = Secret::<[u8; 32]>::init_with_mut(|k| k.fill(0x5A));
```

`init_with` and `try_init_with` store what the closure returns. Unlike in `secrecy`, they need no
`Clone` bound.

### `SecretBytes::zeroed`

```rust
pub fn zeroed(len: usize) -> SecretBytes
```

`len` zero bytes, to be filled in place through `expose_secret_mut` or `with_mut`.

```rust
use vault_lib::{ExposeSecretMut, SecretBytes};

let mut key = SecretBytes::zeroed(32);
key.expose_secret_mut().copy_from_slice(&[7; 32]);
```

### Reading: `expose_secret`, `with`

```rust
fn expose_secret(&self) -> &T                           // ExposeSecret
pub fn with<R>(&self, f: impl FnOnce(&T) -> R) -> R
```

`expose_secret` borrows the value. The name is the same everywhere so that a search for it finds
every read. `with` passes the value to a closure and returns what the closure returns, which keeps
the borrow short.

```rust
use vault_lib::{ExposeSecret, SecretString};

let password = SecretString::from("hunter2");
let length = password.expose_secret().len();
let long_enough = password.with(|p| p.len() >= 7);
```

### Changing: `expose_secret_mut`, `with_mut`

```rust
fn expose_secret_mut(&mut self) -> &mut T               // ExposeSecretMut
pub fn with_mut<R>(&mut self, f: impl FnOnce(&mut T) -> R) -> R
```

A `SecretString` or slice cannot change length: its storage is a fixed size, which is what keeps a
growing buffer from leaving copies behind.

### `matches`

```rust
pub fn matches(&self, candidate: impl AsRef<[u8]>) -> bool   // T: AsRef<[u8]>
```

Compares the secret's bytes with a candidate without stopping at the first difference. Available
for `SecretString`, `SecretBytes`, byte arrays and any `T: AsRef<[u8]>`.

```rust
use vault_lib::SecretString;

let token = SecretString::from("s3cr3t-token");
assert!(token.matches("s3cr3t-token"));
assert!(!token.matches("s3cr3t-tokeN"));
```

For passwords, store a hash made by a password-hashing function and let that function check it.

### `protection`

```rust
pub fn protection(&self) -> Protection
```

What the operating system did for this secret. See [`Protection`](#protection-1).

### `into_string` and `into_bytes`

```rust
pub fn into_string(self) -> Result<SecretString, Error>    // SecretBytes
pub fn into_bytes(self) -> SecretBytes                     // SecretString
```

Change between text and bytes without copying. `into_string` returns `Error::InvalidUtf8`, and
drops the secret, if the bytes are not valid UTF-8.

### Traits a secret has, and does not have

| Trait | |
|---|---|
| `Debug` | Always prints `[REDACTED]`. |
| `Clone` | Only for `Secret<T: CloneableSecret>`, `SecretString` and `SecretSlice<T: CloneableSecret>`. |
| `Default` | For `T: Default`, `SecretString`, `SecretSlice<T>`. |
| `From` | See [Making a secret](#making-a-secret). |
| `FromStr` | `SecretString` only; never fails. |
| `Wipe` | Wipes the value in place and leaves the secret usable. |
| `Display`, `PartialEq`, `Eq`, `Hash`, `Ord`, `Deref` | Not implemented, on purpose. |

## Type aliases

```rust
pub type SecretBox<T>   = Secret<T>;      // the name secrecy uses
pub type SecretString   = Secret<str>;
pub type SecretSlice<T> = Secret<[T]>;
pub type SecretBytes    = Secret<[u8]>;
pub type SealedString   = Sealed<str>;    // with `std`
pub type SealedBytes    = Sealed<[u8]>;   // with `std`
```

## `Protection`

```rust
#[non_exhaustive]
pub struct Protection {
    pub locked: bool,
    pub dump_excluded: bool,
    pub fork_excluded: bool,
    pub guard_pages: bool,
}
```

| Field | Meaning when `true` |
|---|---|
| `locked` | The memory is locked in RAM and is not written to swap. |
| `dump_excluded` | The memory is left out of crash dumps the operating system writes. |
| `fork_excluded` | A forked child sees zeros, not the value. Always `true` where there is no `fork`. |
| `guard_pages` | The memory sits between pages that cannot be read or written. |

| Item | |
|---|---|
| `Protection::NONE` | All `false`: a value on the ordinary heap. |
| `Protection::supported()` | What this platform and build can provide. `const`. |
| `is_complete(&self)` | `true` if everything the platform supports was applied. |

```rust
use vault_lib::{Protection, Secret};

let key = Secret::from([0u8; 32]);
let got = key.protection();
if Protection::supported().locked && !got.locked {
    // The lock was refused: most likely the limit on locked memory.
}
```

[PLATFORM-NOTES.md](./PLATFORM-NOTES.md) says what each field covers on each system.

## `Sealed<T>`

```rust
pub struct Sealed<T: ?Sized + Wipe> { /* private */ }
```

Needs `std`. A secret in pages of its own that have no access at all between reads. A stray
pointer, an over-read from a neighbouring buffer or a bug in another library that touches those
pages stops the process; it does not get the value. `with` opens the pages for reading, runs your
closure and closes them again.

It costs two system calls per read and at least one page of memory per secret, so it is for the
few secrets that are read rarely and matter most. Everything a `Secret` gets applies as well:
redacted `Debug`, wiped on drop, left out of crash dumps, guard pages.

`Sealed<T>` is `Send` when `T` is `Send` and `Sync` when `T` is `Sync`. It has no `expose_secret`:
a reference that outlived the read would point at closed pages.

What is sealed is the value's own bytes. A struct with a `Vec` in it keeps the `Vec`'s contents
outside the sealed pages, so store keys as arrays, text or bytes.

### `Sealed::new`

```rust
pub fn new<V: IntoSecret<T>>(value: V) -> Result<Sealed<T>, Error>
```

Stores a value and seals it. It accepts what `Secret::from` accepts: a value, a `Box`, a `String`
or `&str` for `SealedString`, a `Vec` or slice for `SealedBytes`.

Errors: `SealUnsupported` on a platform or build that cannot take access away from memory, and
`SealFailed` if it can but the operating system refused. Either way the value is wiped and
dropped; a `Sealed` never holds a value it could not seal.

```rust
use vault_lib::{Error, Sealed, SealedString};

match Sealed::new([0x42u8; 32]) {
    Ok(key) => assert_eq!(key.with(|key| key[0]), Ok(0x42)),
    Err(Error::SealUnsupported) => { /* fall back to a `Secret`, or refuse to start */ }
    Err(other) => panic!("{other}"),
}

if let Ok(password) = SealedString::new("hunter2") {
    assert_eq!(password.with(|p| p.len()), Ok(7));
}
```

### `with` and `with_mut`

```rust
pub fn with<R>(&self, f: impl FnOnce(&T) -> R) -> Result<R, Error>
pub fn with_mut<R>(&mut self, f: impl FnOnce(&mut T) -> R) -> Result<R, Error>
```

`with` opens the pages for reading, runs `f` and closes them; `with_mut` does the same for
writing. The pages are closed again even if `f` panics.

Reads may nest and may come from several threads at once. The pages stay open while any read is
going on and close when the last one ends. During that time the value is readable by every
thread in the process, not only the ones inside `with`.

Errors: `SealFailed` if the operating system would not open the pages.

```rust
use vault_lib::Sealed;

if let Ok(mut key) = Sealed::new([0u8; 32]) {
    // Fill it from your random source.
    assert!(key.with_mut(|key| key.fill(0x11)).is_ok());
    assert_eq!(key.with(|key| key[0]), Ok(0x11));
}
```

### `is_sealed` and `protection`

```rust
pub fn is_sealed(&self) -> bool
pub fn protection(&self) -> Protection
```

`is_sealed` is `true` except while a read is going on, and in the case that the operating system
refused to close the pages after one, which should not happen.

`protection` reports what the system did for the memory apart from sealing it. On Windows `locked`
is `false`: taking access away from a page there also unlocks it from RAM, so a sealed secret can
reach the page file while it is sealed. [PLATFORM-NOTES.md](./PLATFORM-NOTES.md#sealed-secrets)
has the detail for each system.

### `try_from` and `into_secret`

```rust
impl<T: Wipe> TryFrom<Secret<T>> for Sealed<T> { type Error = Error; /* ... */ }
impl<T: Wipe> TryFrom<Secret<[T]>> for Sealed<[T]> { type Error = Error; /* ... */ }
impl TryFrom<Secret<str>> for Sealed<str> { type Error = Error; /* ... */ }

pub fn into_secret(self) -> Result<Secret<T>, Error>
```

`Sealed::try_from(secret)` seals a secret that is already stored. Its value moves to pages of its
own and the memory it leaves is zeroed, so the secret is not copied to the stack on the way. The
errors are those of `Sealed::new`.

`into_secret` goes the other way: it opens the pages for good and returns an ordinary `Secret`
over the same memory. Nothing is copied. Where sealing a page undoes its lock, as on Windows, the
lock is taken again. It returns `Error::SealFailed`, and wipes the secret, if the system would not
open the pages.

```rust
use vault_lib::{ExposeSecret, Sealed, Secret};

let key = Secret::from([0x2Au8; 32]);
let sealed = Sealed::try_from(key)?;
assert_eq!(sealed.with(|key| key[0])?, 0x2A);

let key = sealed.into_secret()?;
assert_eq!(key.expose_secret()[0], 0x2A);
```

## `Encrypted<C>`

```rust
pub struct Encrypted<C: Cipher> { /* private */ }
```

Needs `std`. Secret bytes that are encrypted when they are stored and decrypted only for the
length of a read. The encrypted form is fixed, so a read is one pass of the cipher and needs no
new nonce. The decrypted bytes are in protected memory and are wiped when the read ends.

The cipher's key is in the same process, so this does nothing against something that can read all
of the process's memory. It helps against a read of part of it: an over-read that reaches the
secret but not the key, a page that reaches swap, a partial dump.

`vault-lib` has no cipher of its own. You supply one through `Cipher`.

### `Cipher` and `CipherError`

```rust
pub trait Cipher: Send + Sync {
    fn overhead(&self) -> usize;
    fn seal(&self, plain: &[u8], sealed: &mut [u8]) -> Result<(), CipherError>;
    fn open(&self, sealed: &[u8], plain: &mut [u8]) -> Result<(), CipherError>;
}

pub struct CipherError;
```

| Method | Contract |
|---|---|
| `overhead` | How many bytes longer the encrypted form is than the secret: nonce plus tag. Must not change. |
| `seal` | Encrypt `plain` into `sealed`, which is `overhead()` bytes longer. Called once, when the secret is stored. |
| `open` | Decrypt `sealed` into `plain`, which is `overhead()` bytes shorter, and fail if it is not what `seal` produced. Called once per read. `plain` is protected memory and all zeros on entry. |

`Cipher` is also implemented for `&C`, `Box<C>` and `Arc<C>`, so one cipher can be shared by
several `Encrypted` secrets, and a vault takes one for its
[encrypted entries](#sealed-and-encrypted-entries).

Use an authenticated cipher: ChaCha20-Poly1305, AES-256-GCM. Keep its key in a `Secret`. Decrypt
straight into `plain`; a cipher that decrypts into a buffer of its own and copies the result
across leaves a copy of the secret in that buffer.

With the `chacha20poly1305` (0.10) and `getrandom` (0.3) crates:

```rust
use chacha20poly1305::{aead::AeadInPlace, ChaCha20Poly1305, KeyInit};
use vault_lib::{Cipher, CipherError, ExposeSecret, Secret};

struct ChaCha(Secret<[u8; 32]>);

impl Cipher for ChaCha {
    fn overhead(&self) -> usize {
        12 + 16 // nonce and tag
    }

    fn seal(&self, plain: &[u8], sealed: &mut [u8]) -> Result<(), CipherError> {
        let (body, rest) = sealed.split_at_mut(plain.len());
        let (nonce, tag) = rest.split_at_mut(12);
        getrandom::fill(nonce).map_err(|_| CipherError)?;
        body.copy_from_slice(plain);
        let cipher = ChaCha20Poly1305::new(self.0.expose_secret().into());
        let made = cipher
            .encrypt_in_place_detached((&*nonce).into(), b"", body)
            .map_err(|_| CipherError)?;
        tag.copy_from_slice(&made);
        Ok(())
    }

    fn open(&self, sealed: &[u8], plain: &mut [u8]) -> Result<(), CipherError> {
        let (body, rest) = sealed.split_at(plain.len());
        let (nonce, tag) = rest.split_at(12);
        plain.copy_from_slice(body);
        let cipher = ChaCha20Poly1305::new(self.0.expose_secret().into());
        cipher
            .decrypt_in_place_detached(nonce.into(), b"", plain, tag.into())
            .map_err(|_| CipherError)
    }
}
```

### `Encrypted::new`

```rust
pub fn new(secret: impl Into<SecretBytes>, cipher: C) -> Result<Encrypted<C>, Error>
```

Encrypts `secret` under `cipher` and wipes the original. It takes `SecretBytes`, a
`SecretString`, a `Vec<u8>` (its buffer is wiped) or a byte slice. Read text back with `with_str`.

Errors: `Cipher` if `seal` failed.

### `with` and `with_str`

```rust
pub fn with<R>(&self, f: impl FnOnce(&[u8]) -> R) -> Result<R, Error>
pub fn with_str<R>(&self, f: impl FnOnce(&str) -> R) -> Result<R, Error>
```

Decrypts the secret, runs `f` on it and wipes the decrypted bytes, also if `f` panics.

One reader at a time decrypts into memory kept for the purpose. A read that arrives while another
is going on, from another thread or from inside the first, gets protected memory of its own for
as long as it lasts, so nobody waits.

Errors: `Cipher` if the encrypted bytes no longer pass the cipher's check, which means they were
changed from outside. `with_str` also returns `InvalidUtf8` if the bytes are not UTF-8.

```rust
use vault_lib::{Encrypted, SecretString};

// `ChaCha` is the cipher from the section above.
let password = SecretString::from("hunter2");
let stored = Encrypted::new(password, ChaCha(key))?;
assert_eq!(stored.with_str(|text| text.len())?, 7);
```

### `len` and `is_empty`

```rust
pub fn len(&self) -> usize
pub fn is_empty(&self) -> bool
```

The length of the secret, without decrypting it.

## `SecretBuffer`

```rust
pub struct SecretBuffer { /* private */ }
```

Secret bytes that can grow, for a secret whose length is not known when it starts to arrive: a
password typed one key at a time, a key file read from disk, a token put together from parts.

A `Vec<u8>` or a `String` that outgrows its buffer copies the bytes to a bigger one and frees the
old one as it is, with the secret still in it. A `SecretBuffer` grows by moving to a bigger block
of protected memory and zeroing the block it left, so the secret is only ever in one place.
Bytes that are removed are zeroed too, and the room past the end is always zero.

It is a place to put a secret together. When the secret is complete, turn it into a
`SecretBytes` or a `SecretString`, or hand it to a vault.

```rust
use vault_lib::{ExposeSecret, SecretBuffer};

let mut password = SecretBuffer::new();
for key in ['h', 'u', 'n', 't', 'e', 'r', '2'] {
    password.push_char(key);
}
password.pop_char(); // a backspace
password.push_char('3');

let password = password.into_string()?;
assert_eq!(password.expose_secret(), "hunter3");
```

Like a `Secret`, a buffer prints as `[REDACTED]`, has no `==`, `Display`, `Clone` or `Deref`, and
is wiped when it is dropped. It works without `std`.

### Making a buffer

```rust
impl SecretBuffer {
    pub fn new() -> SecretBuffer;
    pub fn with_capacity(capacity: usize) -> SecretBuffer;
}
```

`new` takes no memory until something is added. `with_capacity` makes room for that many bytes
at once, so the buffer does not move while they are added; use it when you know roughly how long
the secret will be. `SecretBuffer` is `Default`.

### Adding to a buffer

```rust
impl SecretBuffer {
    pub fn push(&mut self, byte: u8);
    pub fn extend_from_slice(&mut self, bytes: &[u8]);
    pub fn push_str(&mut self, text: &str);
    pub fn push_char(&mut self, character: char);
    pub fn extend_with(&mut self, room: usize, fill: impl FnOnce(&mut [u8]) -> usize) -> usize;
    pub fn read_from(&mut self, reader: impl std::io::Read) -> std::io::Result<usize>; // std
    pub fn reserve(&mut self, additional: usize);
}

impl core::fmt::Write for SecretBuffer { /* ... */ }
```

| Call | Adds |
|---|---|
| `push` | One byte. |
| `extend_from_slice` | A run of bytes. |
| `push_str` | Text, as its UTF-8 bytes. |
| `push_char` | One character, encoded straight into the buffer. |
| `extend_with(room, fill)` | Whatever `fill` writes into the `room` zero bytes it is given. `fill` returns how many it wrote; the rest are zeroed again. |
| `read_from(reader)` | Everything the reader has left. Returns how many bytes that was. |
| `write!(buffer, ...)` | Formatted text, without it being built in an ordinary `String` first. |

`extend_with` is the one to use with a source that writes into a slice: a socket, a file, a
random number generator. The bytes go straight into protected memory and never sit in a buffer
of your own.

```rust
use vault_lib::SecretBuffer;

let mut key = SecretBuffer::with_capacity(32);
key.extend_with(32, |room| {
    room.fill(0x11); // fill from your random source
    room.len()
});
assert_eq!(key.len(), 32);
```

`read_from` does the same for anything that implements `std::io::Read`, to the end of the
reader. An interrupted read is tried again; any other error is returned, and what was read
before it stays in the buffer. A reader with a buffer of its own, a `BufReader` say, keeps a copy
of what passes through it, so read a secret from the file or the socket itself.

```rust
use std::fs::File;
use vault_lib::SecretBuffer;

let mut key = SecretBuffer::new();
key.read_from(File::open("signing.key")?)?;
let key = key.into_bytes();
```

The buffer doubles its room when it runs out, so adding a byte at a time moves the secret a
handful of times, not once per byte. `reserve` makes room ahead of time. A buffer cannot be
longer than `isize::MAX` bytes; asking for more panics, as it does for a `Vec`.

A buffer has `core::fmt::Write` and not `std::io::Write`: with both in scope `write!` could not
tell which one was meant. `extend_from_slice` is the call for bytes.

A buffer can only look after its own memory. A `&str` passed to `push_str` is still where it
was, and the arguments of a `write!` are too.

### Removing from a buffer

```rust
impl SecretBuffer {
    pub fn pop(&mut self) -> Option<u8>;
    pub fn pop_char(&mut self) -> bool;
    pub fn truncate(&mut self, len: usize);
    pub fn clear(&mut self);
}
```

Every byte that is removed is zeroed where it was. `pop` returns the last byte. `pop_char`
removes the last character of a buffer that holds text, which is what a backspace does to a
password being typed; it returns `false` and removes nothing if the buffer is empty or does not
end in a whole UTF-8 character. `truncate` keeps the first `len` bytes. `clear` removes
everything and keeps the room.

### Reading a buffer

```rust
impl SecretBuffer {
    pub fn len(&self) -> usize;
    pub fn is_empty(&self) -> bool;
    pub fn capacity(&self) -> usize;
    pub fn with<R>(&self, f: impl FnOnce(&[u8]) -> R) -> R;
    pub fn matches(&self, candidate: impl AsRef<[u8]>) -> bool;
    pub fn protection(&self) -> Protection;
}

impl ExposeSecret<[u8]> for SecretBuffer { /* ... */ }
impl ExposeSecretMut<[u8]> for SecretBuffer { /* ... */ }
```

`expose_secret()` and `with` give the bytes added so far, without the spare room.
`matches` compares them with a candidate in time that does not depend on where they differ.
`protection` reports what the system did for the block the buffer is in now; it can change when
the buffer moves, so read it when the secret is complete if you depend on it.

### Finishing a buffer

```rust
impl SecretBuffer {
    pub fn into_bytes(self) -> SecretBytes;
    pub fn into_string(self) -> Result<SecretString, Error>;
}

impl From<SecretBuffer> for SecretBytes { /* ... */ }
```

`into_bytes` gives a `SecretBytes` exactly as long as what was added. A buffer that is full is
handed over as it is; one with room to spare moves to a block of the right size, and the block
it leaves is zeroed. `into_string` does the same and checks the bytes are UTF-8.

A buffer goes into a vault as it is, and is read back as `[u8]`:

```rust
use vault_lib::{SecretBuffer, Vault};

let mut token = SecretBuffer::new();
token.push_str("abc123");

let vault = Vault::new();
vault.insert("api.token", token)?;
assert!(vault.matches("api.token", "abc123")?);
```

It is accepted wherever a `SecretBytes` is made from something: `Encrypted::new(buffer, cipher)`
takes one too.

Errors: `InvalidUtf8` from `into_string` if the bytes are not text. The secret is wiped and
dropped in that case.

## `Vault`

```rust
pub struct Vault { /* ... */ }
```

A set of named secrets that many threads can use at once. Needs the `std` feature. `Vault` is
`Clone`, `Send` and `Sync`; a clone is another handle to the same entries, and the secrets are
wiped when the last handle is dropped.

An entry is a [`Secret<T>`](#secrett) unless you ask for more, so it is redacted, wiped and
stored in protected memory like any other. The vault adds a name, a lifetime and rules about who
may read it. The few entries that warrant it can be kept
[sealed or encrypted](#sealed-and-encrypted-entries) instead.

The examples in this section use `?`; each one runs inside a function that returns
`Result<(), vault_lib::Error>`.

```rust
use vault_lib::Vault;

let vault = Vault::new();
vault.insert("db.password", "hunter2")?;

let length = vault.with("db.password", |password: &str| password.len())?;
assert_eq!(length, 7);
assert!(vault.matches("db.password", "hunter2")?);
```

### Making a vault

```rust
impl Vault {
    pub fn new() -> Vault;
    pub fn builder() -> VaultBuilder;
}

impl VaultBuilder {
    pub fn clock(self, clock: impl Clock + 'static) -> Self;
    pub fn observer(self, observer: impl Observer + 'static) -> Self;
    pub fn store(self, store: impl Store + 'static) -> Self;
    pub fn kdf(self, kdf: impl Kdf + 'static) -> Self;
    pub fn cipher(self, cipher: impl Cipher + 'static) -> Self;
    pub fn strict(self, strict: bool) -> Self;
    pub fn build(self) -> Vault;
}
```

`Vault::new()` is a vault with the system's monotonic clock, no observer, no store, no cipher and
strict mode off. It derives keys with HKDF-SHA256 when the `crypt-io` feature is on, and has no key derivation
function otherwise. The builder changes any of those:

| Setting | What it does |
|---|---|
| `clock` | The [`Clock`](#clock) timed entries are measured on. |
| `observer` | The [`Observer`](#observer-event-and-eventkind) told about reads, expiries, failed matches and refused locks. |
| `store` | The [`Store`](#store) that saved entries are written to. |
| `kdf` | The [`Kdf`](#kdf-hkdfsha256-and-hkdfsha512) that [`derive`](#derive) uses. |
| `cipher` | The [`Cipher`](#cipher-and-ciphererror) that [encrypted entries](#sealed-and-encrypted-entries) are kept under. |
| `strict(true)` | Refuse any secret whose memory is not locked in RAM. |

```rust
use vault_lib::{Event, Vault};

let vault = Vault::builder()
    .strict(true)
    .observer(|event: &Event<'_>| eprintln!("{:?} {}", event.kind, event.name))
    .build();
```

### Adding entries

```rust
impl Vault {
    pub fn insert(&self, name: &str, secret: impl IntoEntry) -> Result<(), Error>;
    pub fn scoped(&self, name: &str, secret: impl IntoEntry) -> Result<Scope, Error>;
    pub fn entry<'a>(&'a self, name: &'a str) -> EntryBuilder<'a>;
}

impl EntryBuilder<'_> {
    pub fn once(self) -> Self;
    pub fn expires_in(self, ttl: Duration) -> Self;
    pub fn private(self) -> Self;
    pub fn saved(self) -> Self;
    pub fn replace(self) -> Self;
    pub fn sealed(self) -> Self;
    pub fn encrypted(self) -> Self;

    pub fn insert(self, secret: impl IntoEntry) -> Result<(), Error>;
    pub fn scoped(self, secret: impl IntoEntry) -> Result<Scope, Error>;
    pub fn derive(self, from: impl Sources, label: impl AsRef<[u8]>, len: usize)
        -> Result<(), Error>;
    pub fn load(self) -> Result<(), Error>;
}
```

Text and bytes go in as they are, and anything else goes in as a `Secret`:

| Pass | Read back as |
|---|---|
| `&str`, `String`, `Box<str>` | `str` |
| `Vec<u8>`, `Box<[u8]>`, `&[u8]`, `[u8; N]`, `&[u8; N]` | `[u8]` |
| `SecretBuffer` | `[u8]` |
| `Secret<T>`, for any `T` that is `Send + Sync + 'static` | `T` |

A `String`, `Vec` or box you pass has its buffer wiped once the value is in the vault. A value
passed by reference is copied, and so is an array, which is `Copy`: the original is yours to deal
with. To keep a fixed-size key as an array, pass `Secret::from([0u8; 32])` and read it as
`[u8; 32]`.

A name is any text, and names are not secret: they appear in events and in `Debug` output.

`insert` adds a secret that lives until it is removed. `entry(name)` starts an entry with options
and is finished with `insert`, `scoped`, `derive` or `load`. The options combine.

| Option | Effect |
|---|---|
| `once()` | The first read, take or successful match removes the entry. |
| `expires_in(ttl)` | The entry is refused once `ttl` has passed on the vault's clock. |
| `private()` | The entry can never be fetched; see [Private entries](#private-entries). |
| `saved()` | The secret's bytes are also written to the vault's `Store`. Text and bytes only. |
| `replace()` | Take the place of an entry of the same name instead of failing. |
| `sealed()` | Keep the secret in pages that have no access between reads; see [Sealed and encrypted entries](#sealed-and-encrypted-entries). |
| `encrypted()` | Keep the secret as ciphertext under the vault's cipher. Text and bytes only. |

```rust
use std::time::Duration;
use vault_lib::Vault;

let vault = Vault::new();
vault
    .entry("session.token")
    .expires_in(Duration::from_secs(900))
    .private()
    .insert("7f3a9c")?;
assert!(vault.matches("session.token", "7f3a9c")?);
```

Errors: `AlreadyExists` if the name is taken and `replace()` was not asked for. In a strict
vault, `LockRefused` or `LockUnsupported` if the secret's memory is not locked. With `saved()`,
`NoStore` if the vault has none, `NotBytes` if the secret is not text or bytes, and `Store` if the
store failed, in which case the entry is not added (and with `replace()`, the old entry stays).
`sealed()` and `encrypted()` have errors of their own, listed
[below](#sealed-and-encrypted-entries).

Replacing an entry is how a secret is rotated. A reader that is inside the old value finishes
with the old value; every read that starts afterwards gets the new one, and no reader finds the
name missing in between.

### Lifetimes

| Lifetime | Made with | Ends |
|---|---|---|
| Process | `insert` | when removed, or with the vault |
| One-time | `entry(name).once()` | at its first read, take or successful match |
| Timed | `entry(name).expires_in(ttl)` | when the time is up |
| Scoped | `scoped(name, secret)` | when the returned `Scope` is dropped |
| Saved | `entry(name).saved()` | as above; also written to the `Store` |

A one-time entry goes to exactly one caller. If several threads read it at once, one gets the
value and the rest get `NotFound`. A failed `matches` does not use it up.

A timed entry is refused from the moment its time is up. Its secret is wiped the next time
anything touches the entry, or when [`purge_expired`](#removing) is called; the vault runs no
background thread. Time is read from a monotonic clock, never the wall clock, so changing the
system time does not extend or shorten a lifetime.

`scoped` returns a [`Scope`](#scope). Dropping it removes the entry, unless the name has been
given a new entry in the meantime, which is left alone.

```rust
use vault_lib::Vault;

let vault = Vault::new();
{
    let _scope = vault.scoped("request.token", "abc")?;
    assert!(vault.contains("request.token"));
}
assert!(!vault.contains("request.token"));
```

### Sealed and encrypted entries

```rust
impl EntryBuilder<'_> {
    pub fn sealed(self) -> Self;
    pub fn encrypted(self) -> Self;
}

impl VaultBuilder {
    pub fn cipher(self, cipher: impl Cipher + 'static) -> Self;
}
```

An entry is kept in one of three ways. Reading, matching, deriving, lifetimes, private entries,
saving and events are the same for all three; what changes is what the memory holds between
reads and what a read costs.

| | Plain (the default) | `sealed()` | `encrypted()` |
|---|---|---|---|
| Between reads | a [`Secret`](#secrett) in protected memory | pages with no access at all, as [`Sealed`](#sealedt) | ciphertext, as [`Encrypted`](#encryptedc) |
| A read costs | tens of nanoseconds | two system calls | one pass of the cipher |
| Holds | any type | any type | text and bytes |
| Needs | nothing | Linux, Android, an Apple system or Windows | `VaultBuilder::cipher` |
| A [`Guard`](#guard) | borrows the entry | keeps the pages open while it lives | owns a decrypted copy, wiped when it is dropped |

They are for the few entries that matter most: a master key, a signing key. Keep the rest plain.
An entry is sealed or encrypted, not both: the option asked for last is the one used.

```rust
use vault_lib::{Error, Vault};

let vault = Vault::new();
match vault.entry("root.key").sealed().private().insert(vec![0x42u8; 32]) {
    // Sealed, and only ever matched against or derived from.
    Ok(()) => assert!(vault.matches("root.key", [0x42u8; 32])?),
    // A platform that cannot seal says so and stores nothing.
    Err(Error::SealUnsupported) => assert!(!vault.contains("root.key")),
    Err(other) => return Err(other),
}
```

An encrypted entry needs a cipher, which the vault is given once. The crate has none of its own;
[`Cipher`](#cipher-and-ciphererror) shows ChaCha20-Poly1305 in twenty lines.

```rust
use vault_lib::Vault;

// `ChaCha` is the cipher from the `Cipher` section, holding a key of its own.
let vault = Vault::builder().cipher(ChaCha(key)).build();
vault.entry("card.number").encrypted().insert("4111 1111 1111 1111")?;

let last_four = vault.with("card.number", |card: &str| card[15..].to_owned())?;
assert_eq!(last_four, "1111");
```

A secret that is already a `Secret` moves into its new form without a copy being left behind: the
bytes are moved to pages of their own or encrypted, and the memory they came from is wiped.
[`take`](#removing) gives back an ordinary `Secret`, opened or decrypted for good. A derived key
can be kept either way too: `vault.entry("cookie.key").sealed().derive("master.key", "cookie signing v1", 32)`.

Errors, when the entry is stored:

| Option | Error | When |
|---|---|---|
| `sealed()` | `SealUnsupported` | The platform or build cannot take access away from memory. |
| `sealed()` | `SealFailed` | It can, and the operating system refused this time. |
| `sealed()` | `LockRefused` | A strict vault on Windows, where a sealed page is not locked in RAM. |
| `encrypted()` | `NoCipher` | The vault was not given a cipher. |
| `encrypted()` | `NotBytes` | The secret is not text or bytes. |
| `encrypted()` | `Cipher` | The cipher failed. |

A read of an encrypted entry returns `Cipher` if the cipher fails then, and a read of a sealed
one `SealFailed` if the system will not open the pages. A one-time entry is used up by a read
that fails this way, as it is by one that succeeds.

The limits are those of [`Sealed`](#sealedt) and [`Encrypted`](#encryptedc). A sealed entry is
open to every thread while any reader or guard is inside. An encrypted entry's key is in the same
process, and the store of a saved entry is handed the secret's own bytes, not the ciphertext.

### Reading

```rust
impl Vault {
    pub fn with<T, R>(&self, name: &str, f: impl FnOnce(&T) -> R) -> Result<R, Error>;
    pub fn get<T>(&self, name: &str) -> Result<Guard<'_, T>, Error>;
    pub fn take<T>(&self, name: &str) -> Result<Secret<T>, Error>;
    pub fn handle<T>(&self, name: &str) -> Result<Handle<T>, Error>;
}
```

`T` is the secret's value type: `str` for a `SecretString`, `[u8]` for `SecretBytes`, the type
itself for anything else.

| Call | What you get |
|---|---|
| `with` | The value inside a closure. The shortest exposure; prefer it. |
| `get` | A [`Guard`](#guard) that keeps the value readable until it is dropped. |
| `take` | The `Secret<T>` itself, moved out. The entry is removed. |
| `handle` | A [`Handle`](#handle) for reading the same entry many times. |

```rust
use vault_lib::{ExposeSecret, Vault};

let vault = Vault::new();
vault.insert("db.password", "hunter2")?;
vault.insert("signing.key", vec![7u8; 32])?;

let first = vault.with("db.password", |p: &str| p.as_bytes()[0])?;
assert_eq!(first, b'h');

let key = vault.get::<[u8]>("signing.key")?;
assert_eq!(key.expose_secret().len(), 32);
drop(key);

let password = vault.take::<str>("db.password")?;
assert_eq!(password.expose_secret(), "hunter2");
assert!(!vault.contains("db.password"));
```

Errors: `NotFound` if there is no usable entry of that name, `Expired` the first time an entry
is found out of time (after that it is `NotFound`), `Private` for a private entry, and
`WrongType` if the entry holds another type. A refused call does not use up a one-time entry.
`take` also returns `InUse` if another thread is reading the entry at that moment: the entry is
removed all the same, and wiped when that reader finishes.

It is safe to call the vault from inside a `with` closure, including to remove the entry being
read.

### Private entries

An entry made with `private()` can be used in two ways only: as the stored side of
[`matches`](#matches-1), and as a source for [`derive`](#derive). `with`, `get`, `take` and `handle`
all return `Private`. There is no way to turn the flag off; to change a private entry, replace it.

This is a rule of the API. It stops the master key from being fetched because fetching was the
easy thing to write. It is not a barrier in memory against code that goes around the API.

### `matches`

```rust
impl Vault {
    pub fn matches(&self, name: &str, candidate: impl AsRef<[u8]>) -> Result<bool, Error>;
}
```

Compares a presented value with a stored one, without a data-dependent exit and without handing
the stored one out. Works on entries that hold text or bytes, private ones included. The length
of the stored value is not hidden.

```rust
use vault_lib::Vault;

let vault = Vault::new();
vault.entry("api.token").private().insert("s3cr3t")?;
assert!(vault.matches("api.token", "s3cr3t")?);
assert!(!vault.matches("api.token", "guess")?);
```

A successful match uses up a one-time entry; a failed one does not, and of several matches that
arrive together only one is told `true`. A failed match is reported to the observer as
`MatchFailed`.

Errors: `NotFound`, `Expired`, and `NotBytes` if the entry is not text or bytes.

`matches` is for tokens and keys: values with enough randomness that comparing them is the whole
check. Passwords are a different job. Store a password hash and let the hashing function do the
comparison; I do that in [`auth-gate`](https://crates.io/crates/auth-gate).

### `derive`

```rust
impl Vault {
    pub fn derive(&self, name: &str, from: impl Sources, label: impl AsRef<[u8]>, len: usize)
        -> Result<(), Error>;
}
```

Derives `len` bytes of key from one or more entries and stores them under `name` as
`SecretBytes`. `Vault::derive` is shorthand for `entry(name).derive(...)`, which also takes the
entry options, so a derived key can itself be private, timed or one-time.

- `from` is the name of the entry to derive from, or a list of names: `"master"` or
  `["site.key", "user.key"]`.
- The sources must hold text or bytes. They may be private, which is the usual arrangement.
- `label` says what the key is for. A different label gives an unrelated key.
- With several sources, each is prefixed with its length as eight big-endian bytes before they
  are joined, so the same bytes split differently give a different key. The joined input is held
  in a `SecretBytes` and wiped.
- The output is written straight into protected memory.
- A one-time source is used up by the derivation.

The derivation itself is done by the vault's [`Kdf`](#kdf-hkdfsha256-and-hkdfsha512): HKDF-SHA256
with the `crypt-io` feature, or the one given to `Vault::builder().kdf(...)`.

```rust
// With the `crypt-io` feature.
use vault_lib::Vault;

let vault = Vault::new();
vault.entry("master").private().insert(vec![0x42u8; 32])?;

vault.derive("cookie.key", "master", "cookie signing v1", 32)?;
vault.entry("csrf.key").private().derive("master", "csrf tokens v1", 32)?;

assert_eq!(vault.with("cookie.key", |key: &[u8]| key.len())?, 32);
```

Errors: `NoKdf` if the vault has no key derivation function, `NotFound` if a source is missing or
`from` is empty, `NotBytes` if a source is not text or bytes, `Kdf` if the function refuses
(asking HKDF-SHA256 for more than 8,160 bytes, for example), and the errors of `insert`.

### Removing

```rust
impl Vault {
    pub fn remove(&self, name: &str) -> bool;
    pub fn clear(&self);
    pub fn purge_expired(&self) -> usize;
}
```

`remove` removes one entry and says whether it was there. `clear` removes them all.
`purge_expired` removes every entry whose time is up and returns how many; call it now and then
if expired secrets should not stay in memory until something touches them.

Removal never waits. The entry is closed to new readers at once. If nobody is reading it, the
secret is wiped before the call returns; otherwise it is wiped when the last reader inside
finishes, which for `with` is when its closure returns and for a `Guard` when the guard is
dropped.

### `contains`, `len`, `is_empty`

```rust
impl Vault {
    pub fn contains(&self, name: &str) -> bool;
    pub fn len(&self) -> usize;
    pub fn is_empty(&self) -> bool;
}
```

`contains` is true if a usable entry of that name exists; it does not use up a one-time entry.
`len` counts entries, including ones whose time is up and that nothing has touched since.

### Saved entries: `load` and `erase`

```rust
impl Vault {
    pub fn load(&self, name: &str) -> Result<(), Error>;
    pub fn erase(&self, name: &str) -> Result<(), Error>;
}
```

An entry made with `saved()` is in the vault like any other, and its bytes are also handed to
the vault's [`Store`](#store). `remove` takes it out of memory and leaves the store alone.
`load` brings a secret back from the store as `SecretBytes`, replacing any entry of that name.
`erase` removes it from both.

To bring a secret back with options, finish an entry with `load` in place of `insert`:

```rust
use std::time::Duration;

vault
    .entry("root.key")
    .private()
    .sealed()
    .expires_in(Duration::from_secs(3600))
    .load()?;
```

That form follows the entry's options, so it fails with `AlreadyExists` if the name is taken and
`replace()` was not asked for. `saved()` changes nothing there: the secret is in the store
already.

Errors: `NoStore` if the vault has no store, `Store` if the store failed, and from `load`,
`NotFound` if the store has nothing under that name.

### `Handle`

```rust
pub struct Handle<T: ?Sized> { /* ... */ }

impl<T> Handle<T> {
    pub fn with<R>(&self, f: impl FnOnce(&T) -> R) -> Result<R, Error>;
    pub fn get(&self) -> Result<Guard<'_, T>, Error>;
    pub fn is_live(&self) -> bool;
}
```

A resolved name. `Vault::handle` checks the name, the type and that the entry is not private
once; after that each read goes straight to the entry. It is the fastest way to read, and worth
it for a secret read on every request. `Handle` is `Clone`, `Send` and `Sync`.

A handle follows one entry, not one name. Once that entry is removed, replaced or out of time,
the handle returns `NotFound` (or `Expired` the first time); ask the vault for a new handle.

```rust
use vault_lib::Vault;

let vault = Vault::new();
vault.insert("signing.key", vec![7u8; 32])?;

let key = vault.handle::<[u8]>("signing.key")?;
for _ in 0..3 {
    let sum: u32 = key.with(|k| k.iter().map(|&b| u32::from(b)).sum())?;
    assert_eq!(sum, 7 * 32);
}
```

### `Guard`

```rust
pub struct Guard<'a, T: ?Sized> { /* ... */ }

impl<T> ExposeSecret<T> for Guard<'_, T> { /* ... */ }
```

A secret borrowed from the vault, from `Vault::get` or `Handle::get`. Read it with
`expose_secret()`. `Debug` prints `[REDACTED]`. A guard borrows the vault or handle it came from.

While a guard lives its secret stays in memory, even if the entry is removed or runs out of time
meanwhile, so keep one only for as long as the work needs. A guard on a one-time entry owns the
secret: the entry is gone from the vault as soon as the guard exists.

A guard on a [sealed entry](#sealed-and-encrypted-entries) keeps its pages open, to every thread,
until the guard is dropped, and a guard on an encrypted entry holds a decrypted copy of its own.
For those entries `with` keeps the exposure shortest.

### `Scope`

```rust
pub struct Scope { /* ... */ }

impl Scope {
    pub fn name(&self) -> &str;
}
```

Returned by `scoped`. Dropping it removes its entry from the vault.

### Threads

Reading does not lock the secret. A reader announces itself in a slot that belongs to its
thread, checks that the entry is still open, reads, and clears the slot; removing an entry closes
it and wipes the secret once no announced reader is left. Nobody waits for anybody.

The first time a thread reads a name it finds the entry in one of sixteen maps, under a shared
lock. It then remembers the entry (up to sixteen names per thread), and later reads of that name
take no lock and write to no memory another reader writes to. A `Handle` skips the name
altogether. Adding, removing and replacing take the exclusive lock of one of the sixteen maps.

The read path is checked with the `loom` model checker and under Miri; see
[SECURITY.md](./SECURITY.md#unsafe-code). The measurements are in
[PERFORMANCE.md](./PERFORMANCE.md#the-vault).

### `Clock`

```rust
pub trait Clock: Send + Sync {
    fn now(&self) -> Duration;
}
```

The clock timed entries are measured on: the time since some fixed point, which must never go
backwards. The default is `std::time::Instant`, read only when a vault has timed entries. Supply
your own to test expiry without waiting, or on a platform with no monotonic clock, such as
`wasm32-unknown-unknown`.

```rust
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use vault_lib::{Clock, Error, Vault};

#[derive(Clone, Default)]
struct TestClock(Arc<AtomicU64>);

impl Clock for TestClock {
    fn now(&self) -> Duration {
        Duration::from_secs(self.0.load(Ordering::SeqCst))
    }
}

let clock = TestClock::default();
let vault = Vault::builder().clock(clock.clone()).build();
vault.entry("otp").expires_in(Duration::from_secs(30)).insert("123456")?;

clock.0.store(31, Ordering::SeqCst);
assert_eq!(vault.with("otp", |s: &str| s.len()), Err(Error::Expired));
```

### `Kdf`, `HkdfSha256` and `HkdfSha512`

```rust
pub trait Kdf: Send + Sync {
    fn derive(&self, secret: &[u8], label: &[u8], out: &mut [u8]) -> Result<(), KdfError>;
}

pub struct KdfError;

// With the `crypt-io` feature:
pub struct HkdfSha256;
pub struct HkdfSha512;
```

The key derivation function behind [`derive`](#derive). `vault-lib` has no cryptography of its
own, so the function is supplied from outside and given to the vault once, with
`Vault::builder().kdf(...)`. It must fill all of `out` and give the same output for the same
inputs.

With the `crypt-io` feature, `HkdfSha256` and `HkdfSha512` are HKDF (RFC 5869) from the
[`crypt-io`](https://crates.io/crates/crypt-io) crate, with the source entries as the input
keying material, the label as the info and no salt. They give up to 8,160 and 16,320 bytes. HKDF
with no salt is right when the input is already a strong key; do not derive from a password. A
vault uses `HkdfSha256` unless it is given another: `Vault::builder().kdf(HkdfSha512).build()`.

Without the feature, implement `Kdf` over the function you already use: HKDF with `secret` as
the input keying material and `label` as the info, or BLAKE3's `derive_key` with `label` as the
context. Do not use a bare hash, and do not write your own.

```rust
use vault_lib::{Kdf, KdfError};

struct MyHkdf;

impl Kdf for MyHkdf {
    fn derive(&self, secret: &[u8], label: &[u8], out: &mut [u8]) -> Result<(), KdfError> {
        // hkdf::Hkdf::<Sha256>::new(None, secret).expand(label, out).map_err(|_| KdfError)
        Err(KdfError)
    }
}

let vault = vault_lib::Vault::builder().kdf(MyHkdf).build();
```

### `Store`

```rust
pub trait Store: Send + Sync {
    fn save(&self, name: &str, secret: &[u8]) -> Result<(), StoreError>;
    fn load(&self, name: &str) -> Result<Option<SecretBytes>, StoreError>;
    fn delete(&self, name: &str) -> Result<(), StoreError>;
}

pub struct StoreError;
```

Where saved entries are kept between runs. This is only the seam: the store receives the
secret's bytes and is responsible for what happens to them. Implement it over the operating
system's keychain, a hardware module, or a file you encrypt yourself. `StoreError` carries no
detail on purpose; what a store knows about a failure may be sensitive, and the store is the
place to log it.

```rust
use std::collections::HashMap;
use std::sync::Mutex;
use vault_lib::{ExposeSecret, SecretBytes, Store, StoreError, Vault};

// An in-memory store, to show the shape. A real one would encrypt.
#[derive(Default)]
struct MemoryStore(Mutex<HashMap<String, SecretBytes>>);

impl Store for MemoryStore {
    fn save(&self, name: &str, secret: &[u8]) -> Result<(), StoreError> {
        let mut map = self.0.lock().map_err(|_| StoreError)?;
        map.insert(name.to_owned(), SecretBytes::from(secret));
        Ok(())
    }
    fn load(&self, name: &str) -> Result<Option<SecretBytes>, StoreError> {
        let map = self.0.lock().map_err(|_| StoreError)?;
        Ok(map.get(name).map(|s| SecretBytes::from(s.expose_secret())))
    }
    fn delete(&self, name: &str) -> Result<(), StoreError> {
        let mut map = self.0.lock().map_err(|_| StoreError)?;
        map.remove(name);
        Ok(())
    }
}

let vault = Vault::builder().store(MemoryStore::default()).build();
vault.entry("api.token").saved().insert("s3cr3t")?;

vault.remove("api.token");          // gone from memory, still in the store
vault.load("api.token")?;
assert!(vault.matches("api.token", "s3cr3t")?);
```

### `Observer`, `Event` and `EventKind`

```rust
pub trait Observer: Send + Sync {
    fn on_event(&self, event: &Event<'_>);
}

#[non_exhaustive]
pub struct Event<'a> {
    pub kind: EventKind,
    pub name: &'a str,
}

#[non_exhaustive]
pub enum EventKind {
    Read,
    Expired,
    MatchFailed,
    LockFailed,
    StrictRefused,
}
```

The event hook. An event has the entry's name and what happened, and never any part of a secret.
Any closure `Fn(&Event<'_>) + Send + Sync` is an observer.

| Kind | When |
|---|---|
| `Read` | A secret was read, borrowed or taken. |
| `Expired` | A timed entry ran out of time and was removed. |
| `MatchFailed` | A presented value did not match the stored one. |
| `LockFailed` | A secret was stored, but the system would not lock its memory. |
| `StrictRefused` | A strict vault refused a secret because its memory is not locked. |

A vault with no observer pays nothing for the hook. With one, `on_event` runs on the thread that
caused the event, inside that vault call, so keep it short: bump a counter, push to a queue.

```rust
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use vault_lib::{Event, EventKind, Vault};

let failures = Arc::new(AtomicUsize::new(0));
let seen = Arc::clone(&failures);
let vault = Vault::builder()
    .observer(move |event: &Event<'_>| {
        if event.kind == EventKind::MatchFailed {
            seen.fetch_add(1, Ordering::Relaxed);
        }
    })
    .build();

vault.insert("api.token", "s3cr3t")?;
assert!(!vault.matches("api.token", "guess")?);
assert_eq!(failures.load(Ordering::Relaxed), 1);
```

## `Error`

```rust
#[non_exhaustive]
pub enum Error {
    LockUnsupported,
    LockRefused,
    InvalidUtf8,
    NotFound,
    AlreadyExists,
    Expired,
    Private,
    WrongType,
    NotBytes,
    InUse,
    Kdf,
    Store,
    NoStore,
    NoKdf,
    NoCipher,
    SealUnsupported,
    SealFailed,
    Cipher,
}
```

| Variant | From | `code()` |
|---|---|---|
| `LockUnsupported` | `Secret::strict`, or a strict vault, on a platform or build that cannot lock memory | `lock_unsupported` |
| `LockRefused` | `Secret::strict`, or a strict vault, when the system refused the lock | `lock_refused` |
| `InvalidUtf8` | `SecretBytes::into_string` | `invalid_utf8` |
| `NotFound` | The vault has no usable entry of that name: never added, removed, replaced, or a one-time entry already used | `not_found` |
| `AlreadyExists` | Adding an entry under a name that is taken, without `replace()` | `already_exists` |
| `Expired` | The first use of a timed entry after its time ran out | `expired` |
| `Private` | Fetching a private entry | `private` |
| `WrongType` | Fetching an entry as another type than it holds | `wrong_type` |
| `NotBytes` | `matches`, `derive`, `saved()` or `encrypted()` on an entry that is not text or bytes | `not_bytes` |
| `InUse` | `Vault::take` while another thread was reading the entry | `in_use` |
| `Kdf` | The key derivation function failed | `kdf` |
| `Store` | The secret store failed | `store` |
| `NoStore` | `saved()`, `load` or `erase` on a vault with no store | `no_store` |
| `NoKdf` | `derive` on a vault with no key derivation function | `no_kdf` |
| `NoCipher` | An `encrypted()` entry in a vault with no cipher | `no_cipher` |
| `SealUnsupported` | `Sealed::new`, or a `sealed()` entry, on a platform or build that cannot take access away from memory | `seal_unsupported` |
| `SealFailed` | The operating system refused to change the access of a sealed secret's pages | `seal_failed` |
| `Cipher` | The cipher of an `Encrypted` or of an encrypted entry failed, or the encrypted bytes no longer pass its check | `cipher` |

`Error` is `Copy`, implements `Display`, and with `std` implements `std::error::Error`. `code()`
returns a short stable name for logs and metrics. No error carries any part of a secret.

## Traits

### `ExposeSecret` and `ExposeSecretMut`

```rust
pub trait ExposeSecret<S: ?Sized> { fn expose_secret(&self) -> &S; }
pub trait ExposeSecretMut<S: ?Sized> { fn expose_secret_mut(&mut self) -> &mut S; }
```

Implemented by `Secret<T>`. Bring them into scope to call the methods.

### `Wipe`

```rust
pub trait Wipe {
    fn wipe(&mut self);
}
```

A value that can overwrite its own contents. `Secret` calls it before dropping the value, which is
how memory the value owns elsewhere gets cleared. After `wipe` the value must still be valid to
use and to drop.

Implemented for the integer and float types, `bool`, `char`, `()`, arrays, slices, `str`, `String`,
`Vec<T>`, `Box<T>`, `Option<T>`, tuples of up to four, and `Secret<T>` itself.

For a struct of your own, [`impl_wipe!`](#impl_wipe) writes it from the list of fields. Write it
by hand for an enum, a type with parameters, or a type that has to do more than wipe each field:

```rust
use vault_lib::Wipe;

enum Credential {
    Token(String),
    Key([u8; 32]),
}

impl Wipe for Credential {
    fn wipe(&mut self) {
        match self {
            Credential::Token(token) => token.wipe(),
            Credential::Key(key) => key.wipe(),
        }
    }
}
```

The secret's own storage is zeroed after `wipe` whatever `wipe` did, so a struct of plain fields is
cleared even if its `wipe` forgets one.

### `impl_wipe!`

```rust
impl_wipe!(Name { field, field, ... });   // a struct with named fields
impl_wipe!(Name(0, 1, ...));              // a tuple struct
```

Implements `Wipe` for a struct of your own by wiping every field.

```rust
use vault_lib::{impl_wipe, Secret};

struct Login {
    user: String,
    password: String,
}

impl_wipe!(Login { user, password });

let login = Secret::from(Login { user: "ada".into(), password: "hunter2".into() });
```

Every field has to be named. Leave one out and the build stops, so a field added to the struct
later cannot be forgotten. Each field's type has to implement `Wipe`.

The macro also tells the crate whether the struct is plain data, which decides whether a secret
of that type is hidden from forked children. It is when every field is: numbers, `bool`, `char`,
arrays and tuples of them, and other structs that got their `Wipe` from the macro.

```rust
use vault_lib::{impl_wipe, Secret};

struct Keys {
    encrypt: [u8; 32],
    sign: [u8; 32],
}

impl_wipe!(Keys { encrypt, sign });

let keys = Secret::from(Keys { encrypt: [1; 32], sign: [2; 32] });
// `true` on Linux, Android and Apple systems: a forked child reads zeros in both keys.
let hidden = keys.protection().fork_excluded;
```

| Struct | Wiped on drop | Hidden from forked children |
|---|---|---|
| Every field plain data, `Wipe` from `impl_wipe!` | yes | yes, where the system can |
| A field that owns memory (`String`, `Vec`, `Box`), `Wipe` from `impl_wipe!` | yes | no |
| Any struct with `Wipe` written by hand | yes | no |

A struct with a `String` in it is inherited whole because zeroing it would leave the child with
a pointer to nothing. A `Wipe` written by hand is inherited whole because the crate cannot see
the fields.

In the child a hidden struct has zero in every field, which is also what it holds after `wipe`.
If the type's own code cannot cope with that, write its `Wipe` by hand.

The macro is for structs without type parameters.

### `CloneableSecret`

```rust
pub trait CloneableSecret: Clone + Wipe {}
```

Marks a type whose secrets may be cloned. Implemented for the integer types and arrays of them.
Implement it for your own type to make `Secret<YourType>` `Clone`.

### `IntoSecret`

```rust
pub trait IntoSecret<T: ?Sized + Wipe>: /* sealed */ {}
```

The values a `Secret<T>` can be made from: the bound on `Secret::strict`. It cannot be implemented
outside the crate. Use it to write a function that accepts whatever `Secret::from` accepts.

### `IntoEntry`

```rust
pub trait IntoEntry: /* sealed */ {
    type Value: ?Sized + Wipe + Send + Sync + 'static;
}
```

What a vault entry can be made from: the bound on `Vault::insert`, `Vault::scoped` and their
`EntryBuilder` forms. `Value` is the type the entry is read back as. The table under
[Adding entries](#adding-entries) lists what implements it. It cannot be implemented outside the
crate.

For secrets it is implemented three times: for `Secret<T>` of a sized `T`, for `Secret<[T]>` and
for `Secret<str>`. A generic function that passes a secret on to the vault should ask for
`impl IntoEntry`, not for `Secret<T>` with `T: ?Sized`.

### `Sources`

```rust
pub trait Sources: /* sealed */ {}
```

The entries a key is derived from: the bound on `from` in [`derive`](#derive). Implemented for
`&str` and `&String` (one name) and for `[&str; N]`, `&[&str; N]`, `&[&str]` and `&Vec<&str>`
(several). It cannot be implemented outside the crate.

### `SerializableSecret`

```rust
pub trait SerializableSecret: Serialize {}    // feature "serde"
```

Marks a type whose secrets may be serialized. Nothing implements it by default.

## Free functions

### `constant_time_eq`

```rust
pub fn constant_time_eq(secret: &[u8], candidate: &[u8]) -> bool
```

Compares two byte strings without a data-dependent exit. Every byte of `candidate` is looked at
whatever the result. Different lengths give `false`. The time depends on the candidate's length;
treat the length of a secret as something an attacker can learn.

### `wipe_bytes`

```rust
pub fn wipe_bytes(bytes: &mut [u8])
```

Overwrites a byte slice with zeros using volatile writes, which the compiler has to keep. For
buffers of your own that held secret bytes.

## `serde` feature

`Secret<T>` implements `Deserialize` when `T: Wipe + DeserializeOwned`, as do `SecretString` and
`SecretSlice<T>`. An error from reading a secret says `invalid value for a secret` and nothing
more, because the usual message quotes the value it could not read.

```rust
use vault_lib::SecretString;
use serde::Deserialize;

#[derive(Deserialize)]
struct Config {
    user: String,
    password: SecretString,
}
```

`Secret<T>` implements `Serialize` only when `T: SerializableSecret`. Deriving `Serialize` on a
struct with a `SecretString` field therefore does not compile, which is the point: writing a secret
out has to be a decision.

The format's own buffers are outside the crate's reach. A secret read from JSON was in the input
text before it was in the `Secret`.

## `zeroize` feature

`Secret<T>` implements `zeroize::Zeroize` (it calls `Wipe::wipe`) and `ZeroizeOnDrop`.

### `Zeroized<T>`

```rust
pub struct Zeroized<T: Zeroize>(pub T);
```

Holds a type that implements `Zeroize` but not `Wipe`, such as a key type from another crate, so
it can go in a `Secret`. Its `Debug` prints `[REDACTED]`.

```rust
use vault_lib::{ExposeSecret, Secret, Zeroized};

let secret = Secret::from(Zeroized(their_key));
let key = &secret.expose_secret().0;
```

For a type of your own, implementing `Wipe` by calling `zeroize` is one line and needs no wrapper.

## `VERSION`

```rust
pub const VERSION: &str;
```

The crate version, from `Cargo.toml`.
