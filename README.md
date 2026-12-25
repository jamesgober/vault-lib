<h1 align="center">
    <img width="99" alt="Rust logo" src="https://raw.githubusercontent.com/jamesgober/rust-collection/72baabd71f00e14aa9184efcb16fa3deddda3a0a/assets/rust-logo.svg">
    <br>
    <b>vault-lib</b>
    <br>
    <sub>
        <sup>IN-MEMORY SECRETS FOR RUST</sup>
    </sub>
</h1>

<p align="center">
    <a href="https://crates.io/crates/vault-lib"><img src="https://img.shields.io/crates/v/vault-lib.svg" alt="Crates.io"></a>
    <a href="https://crates.io/crates/vault-lib" alt="Download"><img alt="Crates.io Downloads" src="https://img.shields.io/crates/d/vault-lib?color=%230099ff"></a>
    <a href="https://docs.rs/vault-lib"><img src="https://docs.rs/vault-lib/badge.svg" alt="Documentation"></a>
    <a href="https://github.com/jamesgober/vault-lib/actions"><img alt="GitHub CI" src="https://github.com/jamesgober/vault-lib/actions/workflows/ci.yml/badge.svg"></a>
    <a href="https://github.com/rust-lang/rfcs/blob/master/text/2495-min-rust-version.md"><img alt="MSRV" src="https://img.shields.io/badge/MSRV-1.75%2B-blue"></a>
    <a href="#license"><img src="https://img.shields.io/badge/license-Apache--2.0%20OR%20MIT-blue.svg" alt="License"></a>
</p>

<p align="center">
    <b>An in-memory secrets container and vault for Rust programs</b>
    <br>
    <i>A library inside your process, not a client for any server</i>
</p>

<br>

<p>
    <strong>vault-lib</strong> holds passwords, keys and tokens in your program's own memory without leaking them by accident. It talks to no server and stores nothing outside the process. A <code>Secret</code> prints as <code>[REDACTED]</code>, cannot be compared with <code>==</code> or serialized by accident, is read through one call you can search for, and is wiped when it is dropped.
</p>

<p>
    With the default <code>std</code> feature the value also lives in memory that is locked in RAM, left out of crash dumps and hidden from forked children, between guard pages, wherever the operating system allows it. Each secret can tell you which of those it actually got, and a strict constructor refuses to store a value that could not be locked.
</p>

<p>
    A <code>Vault</code> keeps secrets by name for the whole program: entries that are used once, expire, live for a scope or are saved through a storage trait, private entries that can be matched against and derived from but never fetched, and reads that do not slow down as threads are added.
</p>

<p>
    The names follow <a href="https://crates.io/crates/secrecy"><code>secrecy</code></a>, so most code moves over by changing the import. It builds on Rust 1.75 and newer, on Linux, macOS, Windows, iOS, Android and WebAssembly, and without <code>std</code>.
</p>

```rust
use vault_lib::{ExposeSecret, Secret, SecretString};

let password = SecretString::from("hunter2");
let key = Secret::from([0x2Au8; 32]);

// Nothing leaks through formatting.
assert_eq!(format!("{password:?}"), "[REDACTED]");

// Reading is a call you can search for.
assert_eq!(password.expose_secret().len(), 7);

// Or use the value in place.
let first = key.with(|k| k[0]);

// Compare a presented token without a data-dependent exit.
assert!(password.matches("hunter2"));

// Ask what the operating system did for this secret.
println!("{:?}", key.protection());
```

## What a secret gets

| | Without `std` | With `std` (default) |
|---|---|---|
| `Debug` prints `[REDACTED]`; no `Display`, `==` or `Hash` | yes | yes |
| No `Serialize` unless the type opts in | yes | yes |
| Wiped on drop, storage zeroed with volatile writes | yes | yes |
| Stored once and never moved; a buffer that grows zeroes the block it leaves | yes | yes |
| Source `String` or `Vec` wiped when moved in | yes | yes |
| Comparison without a data-dependent exit | yes | yes |
| Locked in RAM, not written to swap | no | where the system allows |
| Left out of crash dumps | no | Linux, Android, Windows |
| Plain data hidden from forked children | no | Linux, Android, Apple systems |
| Guard pages around the storage | no | Linux, Android, Apple systems, Windows |

The operating-system protections are requests, and a request can be refused, most often because
of the limit on locked memory. `vault-lib` does not assume:

```rust
use vault_lib::{Error, Protection, SecretString};

// What can this platform do at all?
let can = Protection::supported();

// What did this secret get?
let token = SecretString::from("s3cr3t");
let got = token.protection();
if can.locked && !got.locked {
    // Stored, but not locked. Log it, raise the limit, or carry on.
}

// Or refuse to hold a secret that is not locked.
match SecretString::strict("s3cr3t") {
    Ok(locked) => assert!(locked.protection().locked),
    Err(Error::LockRefused) => { /* the system said no */ }
    Err(other) => { /* this platform cannot lock memory */ let _ = other; }
}
```

## Sealed and encrypted secrets

Two stronger containers are there for the few secrets that warrant them. Both cost something on
every read, so neither is the default.

```rust
use vault_lib::{Error, Sealed};

fn main() -> Result<(), Error> {
    // Unreadable between reads: the pages have no access until `with` opens them.
    match Sealed::new([0x2Au8; 32]) {
        Ok(key) => {
            let first = key.with(|k| k[0])?;
            assert_eq!(first, 0x2A);
            assert!(key.is_sealed());
        }
        // Not every platform can take access away from memory.
        Err(Error::SealUnsupported) => {}
        Err(other) => return Err(other),
    }
    Ok(())
}
```

| | `Secret` | `Sealed` | `Encrypted` |
|---|---|---|---|
| Between reads | readable by anything that has the address | no access: a stray read stops the process | ciphertext |
| A read costs | a pointer dereference | two system calls, about 2.4 µs | one pass of your cipher, about 1.1 µs for 32 bytes |
| Memory | 16 bytes and up, in shared pages | a page of its own and two guard pages | the secret twice, plus nonce and tag |
| Needs | nothing | Linux, Android, an Apple system or Windows | a cipher you supply |

`Encrypted` keeps a secret as ciphertext and decrypts it, into protected memory, only for the
length of a read. The crate has no cipher of its own: you give it one through the `Cipher` trait,
and the [API reference](./docs/API.md#cipher-and-ciphererror) shows ChaCha20-Poly1305 in twenty
lines. Its key lives in the same process, so this guards against a read of part of your memory,
not all of it.

## A secret that grows

A password typed one key at a time, or a key read from a file, has no length until all of it has
arrived. A `Vec` or a `String` that outgrows its buffer copies the bytes to a bigger one and frees
the old one with the secret still in it. A `SecretBuffer` moves to a bigger block of protected
memory and zeroes the block it left:

```rust
use vault_lib::{Error, ExposeSecret, SecretBuffer};

fn main() -> Result<(), Error> {
    let mut password = SecretBuffer::new();
    for key in "hunter22".chars() {
        password.push_char(key);
    }
    // A backspace. The byte it removes is zeroed where it was.
    password.pop_char();

    let password = password.into_string()?;
    assert_eq!(password.expose_secret(), "hunter2");
    Ok(())
}
```

It also takes bytes straight from a reader with `read_from`, from anything that fills a slice
with `extend_with`, and from `write!`. When the secret is complete it becomes a `SecretString` or
a `SecretBytes`, or goes into a vault as it is. The
[API reference](./docs/API.md#secretbuffer) has the rest.

## The vault

A `Vault` keeps secrets by name, so the rest of a program asks for "the database password" and
does not carry it around. An entry is a `Secret`, with everything above, plus a lifetime, and the
few that warrant it can be kept sealed or encrypted.

```rust
use std::time::Duration;
use vault_lib::{ExposeSecret, Vault};

fn main() -> Result<(), vault_lib::Error> {
    let vault = Vault::new();

    // Lives until it is removed.
    vault.insert("db.password", "hunter2")?;

    // Gone after its first use, or after ten minutes, whichever comes first.
    vault
        .entry("reset.code")
        .once()
        .expires_in(Duration::from_secs(600))
        .insert("481516")?;

    // Never fetched: it can only be matched against and derived from.
    vault.entry("master.key").private().insert(vec![0x42u8; 32])?;

    // Use a secret in place...
    let length = vault.with("db.password", |password: &str| password.len())?;
    assert_eq!(length, 7);

    // ...or borrow it for a while.
    let password = vault.get::<str>("db.password")?;
    assert_eq!(password.expose_secret(), "hunter2");
    drop(password);

    // Check a presented code without reading the stored one. A match uses it up.
    assert!(vault.matches("reset.code", "481516")?);
    assert!(vault.matches("reset.code", "481516").is_err());

    // A private entry cannot be read back.
    assert!(vault.with("master.key", |key: &[u8]| key.len()).is_err());
    Ok(())
}
```

| Lifetime | How | Ends |
|---|---|---|
| Process | `insert` | when it is removed, or with the vault |
| One-time | `entry(name).once()` | at its first read, take or successful match |
| Timed | `entry(name).expires_in(duration)` | when the time is up, on a monotonic clock |
| Scoped | `scoped(name, secret)` | when the value it returns is dropped |
| Saved | `entry(name).saved()` | as above; the bytes also go to the `Store` you supply |

**Derived keys.** Keep one master key private and derive a named key for each purpose. The
derivation goes through a small trait, `Kdf`, so the crate ships no cryptography of its own. With
the `crypt-io` feature a vault derives with HKDF-SHA256 (HKDF-SHA512 is there too); without it,
give the vault your own function with `Vault::builder().kdf(...)`.

```rust,ignore
use vault_lib::Vault;

let vault = Vault::new();
vault.entry("master.key").private().insert(master)?;
vault.derive("cookie.key", "master.key", "cookie signing v1", 32)?;
vault.derive("csrf.key", "master.key", "csrf tokens v1", 32)?;
```

**Sealed and encrypted entries.** One word on an entry keeps it the way `Sealed` or `Encrypted`
would, and nothing else about using it changes: it is read, matched and derived from like any
other. Sealing needs nothing from you. Encrypting needs a cipher, given to the vault once with
`Vault::builder().cipher(...)`.

```rust
use vault_lib::{Error, Vault};

fn main() -> Result<(), Error> {
    let vault = Vault::new();
    // No access to its pages except while it is being read.
    match vault.entry("root.key").sealed().private().insert(vec![0x42u8; 32]) {
        Ok(()) => assert!(vault.matches("root.key", [0x42u8; 32])?),
        // Not every platform can take access away from memory.
        Err(Error::SealUnsupported) => {}
        Err(other) => return Err(other),
    }
    Ok(())
}
```

```rust,ignore
let vault = Vault::builder().cipher(my_cipher).build();
// Ciphertext in memory except for the length of a read.
vault.entry("card.number").encrypted().insert("4111 1111 1111 1111")?;
```

**Threads.** A vault is `Send + Sync` and cloning it gives another handle to the same entries.
Reading takes no lock on the secret and, once a thread has read a name, writes to no memory that
another reader writes to, so reads do not slow down as threads are added. Removing or replacing an
entry never waits for readers: the entry is closed at once, and the secret is wiped as soon as the
last reader already inside has finished.

**Events and storage.** An optional observer is told about reads, expiries, failed matches and
refused locks, by entry name; it never receives any part of a secret. `Store` is the seam for
keeping a secret between runs: three methods you implement over a keychain, a hardware module or a
file you encrypt. The crate has no file format of its own.

## Limits

I would rather you know what this does not do.

- **Nothing here stops something that is allowed to read your memory.** Root, a debugger, the
  kernel, a hypervisor and code running inside your own process can all read a secret while it
  exists. No library changes that.
- **A secret is exposed while you use it.** Reading a key puts it in registers and on the stack,
  and whatever you pass it to may copy it. `expose_secret().to_owned()` puts it back in ordinary
  memory.
- **The crate cannot clean up before the value arrived.** A password that came off a socket was in
  the network buffers first. A key built on the stack and passed to `Secret::from` leaves that
  stack slot behind. Build keys in place with `Secret::init_with_mut` or `SecretBytes::zeroed`.
- **A growing buffer looks after its own memory, not yours.** The `&str` you pass to `push_str`
  is still where it was, and so are the arguments of a `write!`. A reader with a buffer of its
  own, a `BufReader` say, keeps a copy of what passes through it.
- **Locking keeps a secret out of swap, not out of a hibernation image.**
- **Dump exclusion covers the dumps the operating system writes.** A dump taken by a debugger or
  another tool does not consult it. Apple systems have no such call at all.
- **Fork exclusion covers plain data:** text, bytes, numbers and arrays of them, and a struct of
  yours made only of those when `impl_wipe!` writes its `Wipe`. A struct that owns other memory
  is inherited as usual, because zeroing it would break the child, and so is one whose `Wipe`
  you wrote by hand, because the crate cannot see its fields.
- **The protections cover the value itself.** `Secret<String>` protects the pointer, not the text.
  Use `SecretString` and `SecretSlice`.
- **The comparison is written in Rust.** It has no data-dependent exit and the compiler is kept
  from adding one, which is common practice and not a proof.
- **A sealed secret is open while it is read,** to every thread in the process, and stays open
  until the last of several readers is done. A guard borrowed from a sealed vault entry counts as
  a reader for as long as it lives. On Windows a sealed secret is not locked in RAM, because a
  page with no access cannot be; see the
  [platform notes](./docs/PLATFORM-NOTES.md#sealed-secrets).
- **An encrypted secret's key is in the same process.** It is ciphertext to something that reads
  part of your memory and plaintext to something that reads all of it. The cipher is yours to
  choose, and the result is as good as that choice.
- **A private vault entry is a rule of the API, not a wall in memory.** It stops the master key
  from being fetched because fetching was easy to write. Code in your process that goes around
  the API is not stopped by it.
- **The vault does not check passwords.** `matches` compares tokens and keys. A password should
  be stored as a password hash and checked by the hashing function; I do that in
  [`auth-gate`](https://crates.io/crates/auth-gate).
- **An expired entry is refused at once and wiped when it is next touched,** or when you call
  `purge_expired`. The vault runs no background thread.
- **A saved entry is as safe as the store you give it.** The crate has no file format and does
  not encrypt at rest: your `Store` receives the bytes.
- **A derived key is as good as the function you derive it with.** Use HKDF or BLAKE3's key
  derivation, from a master key with real randomness in it.
- **Entry names are not secret.** They appear in events and in `Debug` output.

What each protection means on each system is in [docs/PLATFORM-NOTES.md](./docs/PLATFORM-NOTES.md),
and the threat model is in [docs/SECURITY.md](./docs/SECURITY.md).

## Coming from secrecy

`vault-lib` uses the names of `secrecy` 0.10: `SecretBox`, `SecretString`, `SecretSlice`,
`ExposeSecret`, `ExposeSecretMut`, `CloneableSecret`, `SerializableSecret`, with `new`,
`init_with_mut`, `init_with` and `try_init_with`. For most code the change is the dependency and
the import:

```diff
- use secrecy::{ExposeSecret, SecretBox, SecretString};
+ use vault_lib::{ExposeSecret, SecretBox, SecretString};
```

What `vault-lib` adds on top: storage that is locked, left out of dumps and hidden from forked
children; a report of what was applied; a strict constructor; `Secret::from` for unboxed values;
`with` and `with_mut`; `matches`; and `Deserialize` errors that do not quote the value.

What is different:

| | `secrecy` 0.10 | `vault-lib` |
|---|---|---|
| Bound on the value's type | `zeroize::Zeroize` | `vault_lib::Wipe` |
| Required dependencies | `zeroize` | none |
| `Debug` output | `SecretBox<type>([REDACTED])` | `[REDACTED]` |
| `init_with`, `try_init_with` | need `T: Clone` | no `Clone` needed |
| `SecretBox::from(boxed)` with no type named | infers the type | needs the type named |
| Minimum Rust | 1.60 | 1.75 |

A type of your own needs a `Wipe` implementation where it had a `Zeroize` one. It is the same
shape:

```rust
use vault_lib::Wipe;

struct ApiKey([u8; 32]);

impl Wipe for ApiKey {
    fn wipe(&mut self) {
        self.0.wipe();
    }
}
```

For a type from another crate that only implements `Zeroize`, turn on the `zeroize` feature and
wrap it: `Secret::from(Zeroized(their_key))`.

## Features

- **Redaction by default** - `Debug` prints `[REDACTED]` and there is no `Display`, so a secret
  inside a struct you log stays out of the log.
- **One way to read** - `expose_secret()`, or `with(|value| ...)` to use the value in place.
- **Wiped on drop** - the value is wiped, dropped, and its storage zeroed with writes the compiler
  cannot remove. A `String` or `Vec` you hand over has its buffer wiped too.
- **Your own types in one line** - `impl_wipe!(Keys { encrypt, sign })` gives a struct its
  `Wipe`, and the build stops if a field is left out. A struct of plain data is hidden from
  forked children like a bare key.
- **No stray copies** - the value is stored once and never moves. Moving a `Secret` moves a
  pointer.
- **A secret that grows** - `SecretBuffer` takes a secret a piece at a time: typed, read from a
  file, or put together from parts. When it moves to a bigger block it zeroes the one it left.
- **Protected storage** - locked in RAM, left out of crash dumps, hidden from forked children,
  between guard pages. Thousands of small secrets share a few locked pages.
- **Honest reporting** - `protection()` says what the system did, `Protection::supported()` what
  it can do, and `strict()` refuses a value that could not be locked.
- **Timing-safe comparison** - `matches` for tokens, keys and MAC tags. No `==`.
- **Sealed secrets** - `Sealed` keeps a secret in pages that have no access between reads, so a
  stray pointer stops the process and gets nothing.
- **Encrypted secrets** - `Encrypted` keeps a secret as ciphertext under a cipher you supply and
  decrypts it only for the length of a read.
- **Careful serde** - `Deserialize` behind the `serde` feature with errors that never quote the
  value; `Serialize` only for types that opt in.
- **A vault of named secrets** - one-time, timed, scoped and saved entries; private entries;
  timing-safe `matches`; rotation with `replace`.
- **Sealed and encrypted entries** - one option keeps a vault entry in pages with no access, or
  as ciphertext, between reads.
- **Derived keys** - named keys derived from private entries and a label through the `Kdf` trait,
  with HKDF from `crypt-io` behind a feature.
- **Reads that scale** - no lock on the secret and no shared writes between readers; removal
  never waits for readers and wipes as soon as the last one is out.
- **An event hook** - reads, expiries, failed matches and refused locks, by entry name, never
  with secret bytes.
- **No required dependencies** - `serde`, `zeroize` and `crypt-io` are optional. Without `std`
  the crate is `no_std` with `alloc`.

## Why Choose vault-lib?

### It tells you what it did

Page locking fails quietly on real systems: a container with a small lock limit, a phone, a
platform with no such call. A secret here reports what it actually got, and you can make failure
to lock an error.

### It is cheap enough to use everywhere

Reading a secret costs the same as reading a plain value. Making and dropping one costs about what
a `Box` does, because secrets share locked pages and do not get one each. The numbers are in
[docs/PERFORMANCE.md](./docs/PERFORMANCE.md).

### It does not oversell

The [Limits](#limits) section is part of the documentation, not a footnote.

## Installation

Add to your `Cargo.toml`:

```toml
[dependencies]
vault-lib = "0.6"

# With optional features:
vault-lib = { version = "0.6", features = [
    "serde",      # Deserialize for secrets; Serialize for types that opt in
    "zeroize",    # Zeroize for Secret, and Zeroized<T> for Zeroize-only types
    "crypt-io",   # HKDF for the vault's derived keys (needs Rust 1.85)
] }

# Without std: no vault and no operating-system protection, still redacted and wiped
vault-lib = { version = "0.6", default-features = false }
```

## Quick Start

```rust
use vault_lib::{ExposeSecret, ExposeSecretMut, Secret, SecretBytes, SecretString, Wipe};

fn main() {
    // Text. The String's own buffer is wiped once the text has moved in.
    let password = SecretString::from(String::from("hunter2"));

    // A key built in place, so it never exists anywhere else.
    let mut key = SecretBytes::zeroed(32);
    key.expose_secret_mut().fill(0x11); // fill from your random source

    // A fixed-size key.
    let fixed = Secret::<[u8; 32]>::init_with_mut(|k| k.fill(0x22));

    // A struct of your own.
    struct Login {
        user: String,
        password: SecretString,
    }
    impl Wipe for Login {
        fn wipe(&mut self) {
            self.user.wipe();
            self.password.wipe();
        }
    }
    let login = Secret::from(Login { user: "ada".into(), password: "pw".into() });

    // Reading.
    assert_eq!(password.expose_secret(), "hunter2");
    let sum: u32 = fixed.with(|k| k.iter().map(|&b| u32::from(b)).sum());
    assert_eq!(sum, 32 * 0x22);
    assert_eq!(login.expose_secret().user, "ada");

    // Checking a presented token.
    assert!(key.matches([0x11; 32]));

    // Everything is wiped when it goes out of scope.
}
```

## Status

The single secret, the sealed and encrypted secrets, the growing buffer and the vault are all
here and tested. 0.2 made the vault shorter to use, 0.3 lets a vault entry be kept sealed or
encrypted, 0.4 adds `SecretBuffer`, 0.5 makes small secrets cheap to make and drop from many
threads at once, and 0.6 adds `impl_wipe!` for structs of your own. What it needs before 1.0 is
time in real use. 0.x releases may change the API; every change is listed in the
[changelog](./CHANGELOG.md) with how to move over.

## Performance

On the machine these were measured on (Windows 11, x86-64, busy with other work at the time),
reading a 32-byte key costs the same as reading it through a `Box`: about 1 ns. Making and
dropping one takes 14 ns, against 31 ns for a `Box` and 34 ns for `secrecy`, and 23 ns when
eight threads do it at once. That holds for secrets of 64 bytes or less; a larger one takes a
lock, and 128 bytes costs 54 ns alone and about 1 µs under eight threads that do nothing else.
A secret larger than a quarter of a chunk (4 KiB on most systems) gets a mapping of its own,
which costs system calls.

A `SecretBuffer` filled with 32 bytes and finished costs 24 ns. Growing one to 4 KiB a byte at
a time takes 13.5 µs where a `Vec` takes 4.1 µs: the difference is the zeroing of each block it
leaves.

The two opt-in containers are slower by design: a read of a `Sealed` secret takes about 2.4 µs
and of an `Encrypted` one about 1.1 µs for 32 bytes with ChaCha20-Poly1305.

Reading a key from the vault takes 29 ns by name and 15 ns through a handle on one thread, next
to 21 ns for a `RwLock<HashMap>`. With eight threads reading the same key it takes 52 ns by name
and 19 ns through a handle, where a `RwLock<HashMap>` takes 245 ns and a `Mutex<HashMap>` 700 ns.
A sealed vault entry reads in about 2 µs and an encrypted one in about 1 µs, the same as the
containers on their own.
A quiet machine gives lower figures in the same order. The full tables and the method are in
[docs/PERFORMANCE.md](./docs/PERFORMANCE.md).

## Documentation & Resources

- [API reference](./docs/API.md): every public item with examples, the vault included
- [Platform notes](./docs/PLATFORM-NOTES.md): what each protection means on each system
- [Security](./docs/SECURITY.md): the threat model, the limits, how the unsafe code is checked
- [Performance](./docs/PERFORMANCE.md): measurements and method
- [Changelog](./CHANGELOG.md) and [release notes](./docs/release/)
- [docs.rs/vault-lib](https://docs.rs/vault-lib)

## Version Compatibility

- **MSRV**: Rust 1.75. The `crypt-io` feature needs 1.85.
- **Edition**: 2021.
- **Platforms**: Linux, macOS and Windows are tested. iOS, Android, WebAssembly, FreeBSD and bare
  metal are built in CI; where there is no backend, secrets are redacted and wiped and report that
  nothing more was applied.
- **API stability**: 0.x releases may change the API.
- **Features**: `std` (default), `serde`, `zeroize`, `crypt-io`.

### Development Setup

```bash
git clone https://github.com/jamesgober/vault-lib.git
cd vault-lib
cargo test --all-features
cargo clippy --all-targets --all-features -- -D warnings
cargo bench --manifest-path perf/Cargo.toml
cargo test --manifest-path loom/Cargo.toml --release
```

To build on 1.75, copy `ci/msrv.lock` to `Cargo.lock` first: newer releases of some
dev-dependencies need a newer compiler.

## Contributing

Bug reports and pull requests are welcome. A protection that is reported as applied when it was
not is a bug of the highest priority. Before sending a change, run `cargo fmt --all`,
`cargo clippy --all-targets --all-features -- -D warnings` and `cargo test --all-features`.

<div id="license">
    <h2>License</h2>
    <p><b>vault-lib</b> is dual-licensed under either of:</p>
    <ul>
        <li><b>Apache License, Version 2.0</b>: see <a href="./LICENSE-APACHE" title="Apache-2.0 License">LICENSE-APACHE</a> or <a href="http://www.apache.org/licenses/LICENSE-2.0" title="Apache-2.0 License" target="_blank">apache.org/licenses/LICENSE-2.0</a></li>
        <li><b>MIT License</b>: see <a href="./LICENSE-MIT" title="MIT License">LICENSE-MIT</a> or <a href="https://opensource.org/licenses/MIT" title="MIT License" target="_blank">opensource.org/licenses/MIT</a></li>
    </ul>
    <p>at your option. The type and trait names follow <code>secrecy</code>, by the iqlusion developers.</p>
    <h3>Contribution</h3>
    <p>Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in <b>vault-lib</b> by you, as defined in the Apache-2.0 license, shall be dual-licensed as above, without any additional terms or conditions.</p>
    <p>Unless required by applicable law or agreed to in writing, software distributed under the Licenses is distributed on an <b>"AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND</b>, either express or implied.</p>
</div>

<div align="center">
  <h2></h2>
  <sup>COPYRIGHT <small>&copy;</small> 2026 <strong>JAMES GOBER.</strong></sup>
</div>
