# Security

`vault-lib` holds secrets in memory. This page says what it protects against, what it cannot, how
the claims are checked, and how to report a problem.

## Reporting

Report a vulnerability privately through GitHub's security advisories for `jamesgober/vault-lib`
("Report a vulnerability" on the repository's Security tab). Please include the version, the
platform, the features in use, and a way to reproduce it.

## What the crate is for

Most secrets leak by accident: a struct with a password in it gets logged, a key sits in freed
memory until something else reuses the page, a crash dump with a token in it is attached to a bug
report, a worker process inherits credentials it never needed. `vault-lib` closes those paths.

| Leak | What the crate does |
|---|---|
| Logged or printed | `Debug` prints `[REDACTED]`. There is no `Display`. |
| Serialized by accident | No `Serialize` unless the type opts in with `SerializableSecret`. |
| Quoted in an error | `Deserialize` errors never include the value. |
| Compared with `==` | There is no `PartialEq`. `matches` has no data-dependent exit. |
| Left in freed memory | The value is wiped and its storage zeroed on drop, with writes the compiler cannot remove. |
| Left behind by a move | The value is stored once and never moves. Moving a `Secret` moves a pointer. |
| Left behind when a buffer grows | A `SecretBuffer` moves to a bigger block and zeroes the one it left. A `Vec` or `String` frees it as it is. |
| Left in a `String` or `Vec` you passed in | The source buffer is wiped, spare capacity included, before it is freed. |
| Written to swap | The storage is locked in RAM where the system allows. |
| Written to a crash dump | The storage is left out of dumps on Linux, Android and Windows. |
| Inherited by a forked child | Plain data is hidden from children on Linux, Android and Apple systems. A struct of plain data counts when `impl_wipe!` writes its `Wipe`. |
| Reached by a buffer overrun | Each mapping sits between pages that cannot be read or written. |
| Read through a stray pointer | A `Sealed` secret's pages have no access between reads. Touching them stops the process. A vault entry can be kept the same way. |
| Read out of a partial copy of memory | An `Encrypted` secret is ciphertext except for the length of a read. A vault entry can be kept the same way. |
| Passed around a program | A `Vault` holds it by name; code asks for it where it is used. |
| Kept after it is needed | Vault entries can be one-time, timed or scoped, and are wiped when they end. |
| A master key read back out | A private vault entry can be matched against and derived from, never fetched. |
| A token compared with `==` | `Vault::matches` compares without a data-dependent exit and without handing the stored value out. |
| Sent to a log by the audit trail | Vault events carry the entry's name and what happened, never the value. |

Each operating-system protection is a request that can be refused. `Secret::protection` reports
what was actually done, and `Secret::strict` refuses to store a value that could not be locked.
[PLATFORM-NOTES.md](./PLATFORM-NOTES.md) has the detail for each system.

## What no library can do

- **Hide memory from something allowed to read it.** Root, a debugger attached to the process,
  another process with the right privilege, the kernel, a hypervisor and code running inside your
  own process can all read a secret while it exists.
- **Protect a secret while it is in use.** To use a key the program has to read it, and at that
  moment it is in registers, on the stack and in whatever the code you pass it to does with it.
- **Follow copies.** `expose_secret().to_owned()`, formatting the value yourself, or handing it to
  a function that keeps it puts the secret back in ordinary memory.
- **Clean up before the value arrived.** A password read from a socket has already been in the
  network stack's and the parser's buffers. A value built on the stack and then passed to
  `Secret::from` leaves the bytes of that stack slot for the compiler to reuse. Build keys in place
  with `init_with_mut` or `SecretBytes::zeroed` when that matters.
- **Keep a secret out of a hibernation image.** Suspend-to-disk writes all of RAM, locked or not.
- **Stop hardware attacks.** Cold-boot, DMA and speculative-execution attacks are outside what
  user-space code can address.

The crate narrows the ways a secret leaks by accident. It does not make a compromised machine safe.

## Timing

`matches` looks at every byte of the candidate whatever the result, so the time it takes does not
say where two values first differ. It does not hide the length of the candidate, and it does not
promise to hide the length of the secret. It is meant for tokens, keys and MAC tags.

It is not for passwords. A password should be stored as the output of a password-hashing function
and checked by that function.

The comparison is written in Rust, not assembly. The compiler is kept from rewriting it with
`black_box` and by not inlining it, which is the common practice and not a formal guarantee.

## The vault

What the vault adds is about lifetime and access, not about memory: its entries are ordinary
secrets in the same protected storage.

- **A private entry is a rule of the API.** It cannot be fetched through the vault. It is not
  hidden from code that reads the process's memory some other way.
- **A secret is wiped when its entry ends and the last reader has left.** Removing, replacing or
  expiring an entry closes it to new readers at once. A reader already inside keeps a valid value
  until it finishes, and the wipe happens then. A `Guard` is such a reader for as long as it
  lives.
- **Expiry is checked when an entry is used.** A timed entry is refused from the moment its time
  is up, and its secret is wiped when the entry is next touched or `purge_expired` is called.
  There is no background thread. Time comes from a monotonic clock, so setting the system clock
  does not stretch a lifetime.
- **`matches` is for tokens and keys.** Its time does not depend on where the values differ. It
  does depend on the length of the presented value, and it is not a password check: a password
  should be stored as a password hash and checked by the hashing function.
- **Derived keys come from the function you supply.** The crate ships no key derivation of its
  own. With the `crypt-io` feature it calls HKDF from that crate. Derive from a key with real
  randomness in it, never from a password.
- **A saved entry leaves the crate's care.** The `Store` receives the secret's bytes. Encrypting
  them at rest is the store's job.
- **Names are not secret.** They are kept in ordinary memory and appear in events and `Debug`
  output.
- **Each thread remembers the entries it read by name last** (up to sixteen), to avoid a lock on
  the next read. What it remembers is the entry, not a copy of the secret, and it stops trusting
  an entry the moment the entry is closed. Dropping the vault closes every entry.

## Unsafe code

The crate needs `unsafe` to place values in memory it manages and to call the operating system.
It is kept in four places: the storage type (`src/mem`, which includes opening and closing a
sealed secret's pages in `src/mem/seal.rs`), the wiping primitives (`src/wipe.rs`), the system
backends (`src/sys`) and the rule that lets vault readers run without a lock
(`src/vault/gate.rs`, with one use of it in the vault's `Guard`). The container types above them
are safe code. Every `unsafe` block has a comment giving the reason it is sound, and the build
denies blocks without one.

How it is checked:

- The unit and integration tests run under Miri, which checks for undefined behaviour, including
  with several threads. Miri cannot make system calls, so there the pool runs on a stand-in built
  on the global allocator; everything above the system calls is the real code.
- The tests run on Linux (x86-64, AArch64, 32-bit x86, musl), macOS and Windows (64 and 32-bit).
- The fork tests check in a real child process that plain data reads as zeros, a struct of plain
  data included, that other values are intact, and that the child can go on making and dropping
  secrets.
- Tests that fill and release the pool from many threads check that no two secrets overlap and
  that released memory is zero before it is reused.
- A thread keeps a few small blocks for its next secrets. They are zeroed like every block that
  is given back, and tests that start and end thousands of threads check that each thread
  returns what it kept, and that a secret dropped while its thread is ending is still wiped.
- The tests for the growing buffer look at each block at the moment it is given back, and check
  that it is zero.
- The test for sealed secrets starts a child process that reads a sealed secret's memory outside
  a read, and checks that the operating system stopped the child. A second child reads inside a
  read and must finish normally, so a failure of the first is the seal and not the test.
- The vault's read path is checked with the `loom` model checker (`loom/` in the repository),
  which runs the same source file the crate ships through every interleaving of readers and a
  remover it can reach: a reader never sees a value that has been taken away, and the value is
  dropped exactly once. The models are themselves checked against deliberately broken versions
  of the rule, which they catch.
- The vault tests run random sequences of calls against a plain model of the lifetime rules, and
  run readers against writers on many threads with values that report being read after a wipe.

## Dependencies

With default features the crate has no dependencies. `serde`, `zeroize` and `crypt-io` are each
behind a feature of the same name.
