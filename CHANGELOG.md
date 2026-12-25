<h1 align="center">
    <img width="90px" height="auto" src="https://raw.githubusercontent.com/jamesgober/jamesgober/main/media/icons/hexagon-3.svg" alt="Triple Hexagon">
    <br><b>CHANGELOG</b>
</h1>
<p>
  All notable changes to <code>vault-lib</code> are documented in this file. The format is based on <a href="https://keepachangelog.com/en/1.1.0/">Keep a Changelog</a>,
  and this project adheres to <a href="https://semver.org/spec/v2.0.0.html">Semantic Versioning</a>.
</p>

---

## [Unreleased]

## [0.6.0] - 2026-12-25

A struct of your own gets its `Wipe` in one line, and is hidden from forked children when it is
plain data.

### Added

- `impl_wipe!`: implement `Wipe` for a struct by naming its fields,
  `impl_wipe!(Keys { encrypt, sign })`, or `impl_wipe!(SessionKey(0))` for a tuple struct. Every
  field has to be named, so the build stops if one is left out or added later and forgotten.
- A secret whose type got its `Wipe` from `impl_wipe!`, and whose fields are all plain data, is
  hidden from forked children the way a bare key is. Until now only the crate's own types were.
  `protection().fork_excluded` reports it.

### Notes

- Code written for 0.5 compiles unchanged. A `Wipe` written by hand keeps working and is
  inherited by a forked child as before, because the crate cannot see its fields.
- In a forked child a hidden struct has zero in every field, which is also what it holds after
  `wipe`. A type whose own code cannot cope with that should keep a hand-written `Wipe`.
- The macro is for structs without type parameters. Enums and generic types implement `Wipe` by
  hand.

## [0.5.0] - 2026-12-25

Small secrets are cheap to make and drop from many threads at once. Nothing in the API changed.

### Changed

- Each thread keeps the last few small blocks its dropped secrets were in, zeroed, and uses them
  for its next secrets without going to the pool's lock. Up to four blocks of 64 bytes or less.
  - One thread making and dropping a 32-byte key: 28 ns before, 13.5 ns now.
  - Eight threads doing it at once: 644 ns before, 23 ns now.
  - Eight threads with about a microsecond of other work between secrets: 1.8 µs spent on the
    secret before, under 20 ns now.
- What was slow before was not the wait for the lock. Each call pulled the pool's bookkeeping
  from the cache of the processor that used it last.

### Notes

- Code written for 0.4 compiles unchanged.
- A kept block is zero and holds no secret. It is locked memory that no other thread can use
  until the thread makes room or ends: at most 256 bytes a thread.
- Secrets larger than 64 bytes still go through the pool's lock, and still pay for it when many
  threads make them at once: about 1 µs for 128 bytes with eight threads that do nothing else.
- Eight threads making and dropping 16-byte secrets with nothing between still take 229 ns each.
  That looks like neighbouring blocks sharing a cache line, not the lock.
- In a forked child the blocks that other threads were keeping stay set aside. Those threads do
  not exist there to give them back.
- `perf/benches/pool.rs` measures all of this, and the tables in `docs/PERFORMANCE.md` were all
  taken again on this version.

## [0.4.0] - 2026-12-25

A secret that grows. `SecretBuffer` takes a secret a piece at a time and leaves no copy behind
when it has to move to a bigger block.

### Added

- `SecretBuffer`: secret bytes that can grow, for a password typed one key at a time, a key
  file read from disk, or a token put together from parts. It grows by moving to a bigger block
  of protected memory and zeroing the block it left. Bytes that are removed are zeroed, and the
  room past the end is always zero. Works without `std`.
  - Making: `new`, `with_capacity`, `reserve`.
  - Adding: `push`, `extend_from_slice`, `push_str`, `push_char`, `extend_with` for a source
    that fills a slice, `read_from` for a `std::io::Read`, and `core::fmt::Write`, so `write!`
    formats straight into protected memory.
  - Removing: `pop`, `pop_char`, `truncate`, `clear`.
  - Reading: `len`, `is_empty`, `capacity`, `expose_secret`, `expose_secret_mut`, `with`,
    `matches`, `protection`.
  - Finishing: `into_bytes`, `into_string`, `SecretBytes::from(buffer)`.
- A `SecretBuffer` goes into a vault as it is, sealed and encrypted entries included, and is
  read back as `[u8]`. `Encrypted::new` takes one too.
- `Sealed::try_from(secret)`: seal a `Secret` that is already stored. The value moves to pages
  of its own and the memory it leaves is zeroed. For `Secret<T>`, `Secret<[T]>` and
  `Secret<str>`.
- `Sealed::into_secret`: open a sealed secret for good and get an ordinary `Secret` over the
  same memory.

### Changed

- An empty secret no longer pays for a fill or a copy of nothing. `SecretBytes::zeroed(0)` took
  about 100 ns on Windows and takes 5 ns now, and a secret made from an empty `Vec`, `String`
  or box skips the same step.

### Notes

- Code written for 0.3 compiles unchanged.
- `SecretBuffer` has `core::fmt::Write` and not `std::io::Write`. With both in scope `write!`
  cannot tell which is meant, and `fmt::Write` is the one that works without `std`. Use
  `extend_from_slice` for bytes.
- A buffer doubles its room when it runs out, so it can hold up to twice what is in it, all of
  it locked memory. `into_bytes` and `into_string` give back the spare.

## [0.3.0] - 2026-12-25

A vault entry can be kept sealed or encrypted. One option on the entry does it, and reading,
matching, deriving, lifetimes, private entries, saving and events work as they do for any entry.

### Added

- `EntryBuilder::sealed`: keep the entry's secret alone in pages that have no access between
  reads, as `Sealed` does. Any type.
- `EntryBuilder::encrypted`: keep the entry's secret as ciphertext and decrypt it only for the
  length of a read, as `Encrypted` does. Text and bytes.
- `VaultBuilder::cipher`: the cipher encrypted entries are kept under. The crate still has no
  cipher of its own.
- `Error::NoCipher` (`no_cipher`): an encrypted entry in a vault that has no cipher.
- `EntryBuilder::load`: bring a saved secret back from the store with the entry's options, so
  it can come back sealed, encrypted, private or with a time limit. `Vault::load` is the same
  as `vault.entry(name).replace().load()`.
- `Cipher` is implemented for `&C`, `Box<C>` and `Arc<C>`, so one cipher can serve several
  `Encrypted` secrets.

### Changed

- `IntoEntry` is implemented for `Secret<T>` of a sized `T`, for `Secret<[T]>` and for
  `Secret<str>`, in place of one implementation for every `Secret<T>`. The same secrets are
  accepted. Only a generic function that passed on a `Secret<T>` with `T: ?Sized` needs a
  change: bound it on `impl IntoEntry`.
- `Error::NotBytes` is also returned for an encrypted entry that is not text or bytes, and
  `Error::SealUnsupported`, `Error::SealFailed` and `Error::Cipher` can now come from the vault.

### Notes

- A secret that is already stored moves into a sealed entry without a copy staying behind: its
  bytes go to pages of their own and the memory they left is zeroed.
- A guard on a sealed entry keeps its pages open for as long as it lives. A guard on an
  encrypted entry holds a decrypted copy of its own, wiped when it is dropped. `with` keeps the
  exposure shortest for both.
- A strict vault refuses a sealed entry on Windows, where a sealed page is not locked in RAM.
- The store of a saved entry is handed the secret's own bytes whichever way the entry is kept.
- The read path of a plain entry is unchanged; the vault benchmark was run again to check.

## [0.2.0] - 2026-12-25

The vault is shorter to use. Text and bytes go in as they are, the key derivation function is
set once, and comparing has one name everywhere. Nothing about how secrets are stored or
protected has changed.

### Added

- `IntoEntry`: what `Vault::insert`, `Vault::scoped` and their `EntryBuilder` forms accept. Text
  (`&str`, `String`, `Box<str>`) and bytes (`Vec<u8>`, `Box<[u8]>`, `&[u8]`, `[u8; N]`,
  `&[u8; N]`) go in directly; any other type goes in as a `Secret<T>`, as before.
- `VaultBuilder::kdf`: the key derivation function a vault derives with. With the `crypt-io`
  feature a vault uses HKDF-SHA256 unless it is given another.
- `Sources`: the `from` argument of `derive` is one entry name or a list of names.
- `Error::NoKdf` (`no_kdf`): `derive` on a vault that has no key derivation function.
- `SecretBytes::from(SecretString)`, the same as `into_bytes`.
- A runnable example on every builder option that lacked one.

### Changed

- `Vault::derive(name, from, label, len)` and `EntryBuilder::derive(from, label, len)` no longer
  take the key derivation function; the vault has it. `from` is a name or a list of names, and
  `label` is text or bytes.
- `Secret::ct_eq` is now `Secret::matches`, the same word the vault uses. The free function
  `ct_eq` is now `constant_time_eq`.
- `Encrypted::new` takes `SecretBytes`, a `SecretString`, a `Vec<u8>` or a byte slice.
- `Kdf` now requires `Send + Sync`, because the vault keeps it.

### Migrating from 0.1

| 0.1 | 0.2 |
|---|---|
| `vault.insert("k", SecretString::from("v"))` | `vault.insert("k", "v")` (the old form still works) |
| `vault.insert("k", SecretBytes::from(bytes))` | `vault.insert("k", bytes)` (the old form still works) |
| `vault.derive("k", &["m"], b"label", 32, &HkdfSha256)` | `vault.derive("k", "m", "label", 32)` |
| `vault.derive("k", &["a", "b"], b"label", 32, &kdf)` | `Vault::builder().kdf(kdf).build()`, then `vault.derive("k", ["a", "b"], "label", 32)` |
| `secret.ct_eq(candidate)` | `secret.matches(candidate)` |
| `vault_lib::ct_eq(a, b)` | `vault_lib::constant_time_eq(a, b)` |
| `Encrypted::new(text.into_bytes(), cipher)` | `Encrypted::new(text, cipher)` (the old form still works) |

A vault with no `crypt-io` feature and no `kdf(...)` returns `Error::NoKdf` from `derive`. A
type that implements `Kdf` must now be `Send + Sync`.

### Notes

- The benchmarks were run again for this release, one at a time; the numbers are in
  `docs/PERFORMANCE.md`.

## [0.1.0] - 2026-12-20

The first release: a type that holds one secret properly, two stronger containers for the
secrets that warrant them, and a vault of named secrets for many threads.

### Added

#### The single secret

- `Secret<T>`: a container that prints as `[REDACTED]`, has no `Display`, `PartialEq`, `Hash` or
  `Deref`, wipes its value on drop and zeroes the storage. The value is stored once and never
  moves, so moving a `Secret` leaves no copy behind.
- `SecretString`, `SecretSlice<T>`, `SecretBytes` and `SecretBox<T>` as names for the common
  shapes. A `String` or `Vec` passed in has its buffer wiped, spare capacity included.
- `ExposeSecret` and `ExposeSecretMut` to read and change the value, and `Secret::with` and
  `with_mut` to use it in place.
- With the `std` feature (default), protected storage: secrets are placed in memory that is locked
  in RAM, left out of crash dumps and hidden from forked children, between guard pages, on Linux,
  Android, Apple systems and Windows. Thousands of small secrets share a few locked pages.
- `Secret::protection` and `Protection` report what the operating system did for a secret, and
  `Protection::supported` what the platform can do. Nothing is assumed: a refused request shows
  as `false`.
- `Secret::strict` stores a value only if its memory could be locked, and returns
  `Error::LockRefused` or `Error::LockUnsupported` otherwise.
- `Secret::ct_eq` and the free function `ct_eq` compare bytes without a data-dependent exit.
- `Secret::init_with_mut`, `init_with`, `try_init_with` and `SecretBytes::zeroed` to build a value
  in place; `into_string` and `into_bytes` to change between text and bytes without a copy.
- `Wipe`, the trait a value implements to overwrite itself, with implementations for the integer
  and float types, `bool`, `char`, arrays, slices, `str`, `String`, `Vec`, `Box`, `Option` and
  small tuples. `wipe_bytes` clears a byte slice with volatile writes.
- `CloneableSecret` to opt a type in to `Clone`.
- `serde` feature: `Deserialize` for secrets, with errors that never quote the value, and
  `Serialize` only for types that implement `SerializableSecret`.
- `zeroize` feature: `Zeroize` and `ZeroizeOnDrop` for `Secret`, and `Zeroized<T>` to hold a type
  that implements `Zeroize` but not `Wipe`.
- Without `std` the crate is `no_std` with `alloc`: secrets are redacted and wiped, nothing is
  asked of the operating system, and `Protection` says so.

#### Sealed and encrypted secrets

- `Sealed<T>`, with the aliases `SealedString` and `SealedBytes`: a secret in pages of its own
  that have no access at all between reads. `with` and `with_mut` open the pages, run a closure
  and close them again, also if the closure panics. Touching the memory at any other time stops
  the process. Works on Linux, Android, Apple systems and Windows; elsewhere `Sealed::new`
  returns `Error::SealUnsupported` and stores nothing. Needs `std`.
- `Encrypted<C>` and the `Cipher` trait: secret bytes that are encrypted once when they are
  stored and decrypted, into protected memory, only for the length of a read. The cipher is
  yours to supply; the documentation shows ChaCha20-Poly1305. Needs `std`.
- `CipherError`, and `Error::SealUnsupported`, `Error::SealFailed` and `Error::Cipher`.

#### The vault

- `Vault`: a set of named secrets, `Send + Sync` and cheap to clone. `insert`, `with`, `get`,
  `take`, `handle`, `remove`, `clear`, `contains`, `len`, `is_empty`. Needs `std`.
- Entry lifetimes through `Vault::entry`: `once()` for an entry that is used up by its first
  read, take or successful match; `expires_in()` for one that runs out on a monotonic clock;
  `Vault::scoped` for one that is removed when the returned `Scope` is dropped; `saved()` for one
  that is also written to a `Store`; `replace()` to rotate a secret in place.
- Private entries (`private()`): never fetched, only matched against and derived from.
- `Vault::matches`: compares a presented token or key with a stored one, with no data-dependent
  exit and without handing the stored value out.
- `Vault::derive` and the `Kdf` trait: a named key derived from one or more entries and a label,
  written straight into protected memory.
- `crypt-io` feature: `HkdfSha256` and `HkdfSha512`, HKDF from the `crypt-io` crate, for derived
  keys.
- `Handle`: a resolved name, for reading one secret many times at full speed. `Guard`: a secret
  borrowed from the vault.
- `Store`: the seam for keeping a secret between runs, with `Vault::load` and `Vault::erase`. The
  crate has no file format and does not encrypt at rest.
- `Observer`, `Event`, `EventKind`: an optional hook told about reads, expiries, failed matches,
  failed locks and strict-mode refusals, by entry name. It never receives any part of a secret.
- `Clock`: the monotonic clock timed entries are measured on, replaceable for tests and for
  platforms without one.
- `VaultBuilder::strict`: a vault that refuses any secret whose memory is not locked.
- `Error` variants `NotFound`, `AlreadyExists`, `Expired`, `Private`, `WrongType`, `NotBytes`,
  `InUse`, `Kdf`, `Store`, `NoStore`.

### Notes

- **Edition 2021, Rust 1.75 or newer.** 1.75 is the compiler Ubuntu 24.04 LTS ships, and nothing
  in the crate needs a newer one. The crate has no required dependencies, so the floor is its own.
- The names follow `secrecy` 0.10 so that most code moves over by changing the import. The
  README lists the differences.
- A sealed and an encrypted secret both cost something on every read, which is why neither is
  the default: two system calls for a sealed secret, one pass of the cipher for an encrypted one.
  The measurements are in `docs/PERFORMANCE.md`.
- On Windows a sealed secret is not locked in RAM while it is sealed, because a page with no
  access cannot be. `Sealed::protection` reports it, and `docs/PLATFORM-NOTES.md` explains it.
- Reading a vault entry takes no lock on the secret. Removing or replacing an entry never waits
  for readers: the entry is closed at once and the secret is wiped when the last reader inside
  has finished. The rule that makes this safe is checked with the `loom` model checker and under
  Miri.
- The `crypt-io` feature needs Rust 1.85, which is that crate's minimum. `sha2`, which it depends
  on, raised its own minimum to 1.88 in 0.11.1, so on 1.85 to 1.87 pin `sha2` to 0.11.0.
- The vault compares tokens and keys. It does not check passwords: store a password hash and
  let the hashing function compare.

[Unreleased]: https://github.com/jamesgober/vault-lib/compare/v0.6.0...HEAD
[0.6.0]: https://github.com/jamesgober/vault-lib/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/jamesgober/vault-lib/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/jamesgober/vault-lib/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/jamesgober/vault-lib/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/jamesgober/vault-lib/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/jamesgober/vault-lib/releases/tag/v0.1.0
