# Performance

What a secret costs next to a plain value and next to `secrecy` 0.10.3, what a vault read costs
next to the maps one would write without it, and how it was measured.

## Results

Measured on 2026-12-20 for version 0.1.0, on an x86-64 desktop running Windows 11, with Rust
1.100.0 and the release profile in `perf/Cargo.toml` (`opt-level = 3`, fat LTO, one codegen unit).
Each figure is criterion's median. Other machines and systems will give other numbers; the
comparison between rows is the useful part.

### Reading

Folding the 32 bytes of a key into one byte.

| | Time |
|---|---|
| `Box<[u8; 32]>` | 0.59 ns |
| `secrecy::SecretBox<[u8; 32]>`, `expose_secret()` | 0.58 ns |
| `vault_lib::Secret<[u8; 32]>`, `expose_secret()` | 0.58 ns |
| `vault_lib::Secret<[u8; 32]>`, `with(...)` | 0.58 ns |
| The same `vault-lib` secret read from 8 threads at once | 0.88 ns |

Reading a secret is a pointer dereference, the same as reading through a `Box`. No lock is taken
and nothing is counted.

### Making and dropping

| | Plain | `secrecy` | `vault-lib` |
|---|---|---|---|
| 32-byte key | 20.3 ns (`Box`) | 21.6 ns | 18.1 ns |
| 32-byte key, `Secret::strict` | | | 18.2 ns |
| 32-byte key with 1,000 other secrets alive | | | 17.7 ns |
| 16-byte string | 23.0 ns (`String`) | 23.0 ns | 17.4 ns |
| 64 KiB of bytes | 2.4 µs (`Vec`) | | 29.2 µs |

A small secret takes a block from a chunk that is already mapped and locked, so there is no system
call on this path, and dropping it is a wipe and a bitmap update.

A secret larger than a quarter of a chunk (4 KiB on most systems) gets a mapping of its own. That
is four or five system calls each way plus the page faults for fresh memory, which is where the
29 µs goes. If you make large secrets at a high rate, keep them alive and reuse them.

### Making and dropping from 8 threads at once

Eight threads each make and drop a 32-byte value in a loop with nothing else to do. The figure is
the time per operation one thread sees.

| | Time |
|---|---|
| `Box<[u8; 32]>` | 25 ns |
| `vault_lib::Secret<[u8; 32]>` | 496 ns |

The pool has one lock, taken once to make a secret and once to drop it, so under this load the
threads take turns. Real programs do other work between secrets and see far less of this. A
per-thread cache would remove it and is on the list for before 1.0. Reading is not affected: it
takes no lock.

### Comparing

| | Time |
|---|---|
| `==` on two equal 32-byte arrays | 0.64 ns |
| `ct_eq`, equal | 3.42 ns |
| `ct_eq`, first byte differs | 3.42 ns |

`ct_eq` costs about five times a plain comparison at this size and takes the same time whether the
values match or differ in the first byte.

### Sealed and encrypted secrets

Both are opt-in because both cost something on every read. The same fold over a key, read through
`with`. The cipher is ChaCha20-Poly1305 from the `chacha20poly1305` crate, wired up as the
documentation of `Cipher` shows.

| Read | 32 bytes | 4 KiB |
|---|---|---|
| `Secret` | 0.61 ns | |
| `Sealed` | 1.56 µs | 1.65 µs |
| `Sealed`, inside another read of the same secret | 21 ns | |
| `Encrypted` | 0.90 µs | 3.76 µs |

A sealed read is two system calls, one to open the pages and one to close them, and does not
depend on the size of the secret. A read inside another read finds the pages open and pays only
for the count. An encrypted read is one pass of the cipher over the secret plus a wipe of the
decrypted copy, so it grows with the secret and is as fast as the cipher you give it.

| Make and drop, 32 bytes | Time |
|---|---|
| `Secret` | 19 ns |
| `Sealed` | 6.6 µs |
| `Encrypted` | 0.95 µs |

A sealed secret maps, locks, closes, reopens and unmaps pages of its own. An encrypted one draws
a nonce, runs the cipher once and takes two blocks from the pool.

| 8 threads reading the same secret, time per read | Time |
|---|---|
| `Sealed` | 1.50 µs |
| `Encrypted` | 2.66 µs |

Sealed readers share the open pages: they stay open while any read is going on, and only the
first reader in and the last one out make a system call. Encrypted readers each need somewhere to
decrypt to. One uses memory kept for the purpose and the others take a block from the pool for
the length of the read, and the pool's lock is what the extra time is.

### The vault

Reading a 32-byte key by name from a vault of about a hundred entries. The two maps are what one
would write without the crate: a `HashMap<String, Box<[u8; 32]>>` behind a `RwLock` or a `Mutex`.

One thread:

| Case | Time |
|---|---|
| `RwLock<HashMap>` by name | 14.7 ns |
| `Mutex<HashMap>` by name | 15.1 ns |
| `vault.with(name, ...)` | 19.9 ns |
| `vault.get(name)`, read, drop the guard | 27.1 ns |
| `vault.matches(name, candidate)` | 21.5 ns |
| `handle.with(...)` | 14.0 ns |
| `handle.get()`, read, drop the guard | 19.9 ns |
| `handle.with(...)` with an observer counting reads | 17.9 ns |

Eight threads reading the same key at once, time per read as one thread sees it:

| Case | Time |
|---|---|
| `RwLock<HashMap>` by name | 220 ns |
| `Mutex<HashMap>` by name | 1,253 ns |
| `vault.with(name, ...)` | 24.2 ns |
| `handle.with(...)` | 12.5 ns |
| `handle.get()`, read, drop the guard | 19.5 ns |
| `vault.with(name, ...)` while a ninth thread replaces the key in a loop | 94 ns |

Alone, a vault read costs a few nanoseconds more than a map behind a lock, because it announces
the reader and checks the entry on the way in and out. With eight threads the maps slow down by
15 and 83 times, because every reader writes to the lock, and the vault barely moves, because a
reader writes only to a slot of its own. That is the case the design is for. The last row is the
worst case for readers: every replacement sends them back to the map, under its shared lock.

Writing, one thread:

| Case | Time |
|---|---|
| `insert` then `remove` | 231 ns |
| `entry(name).replace().insert(...)` | 211 ns |
| One-time `insert` then `take` | 296 ns |

A write makes a secret, an entry and a map slot, and wipes the old value. It takes the exclusive
lock of one of sixteen maps, so writers to different names mostly do not meet.

The threaded figures move by tens of percent from run to run on a machine that is doing other
work; the ratios between rows hold.

## Costs that are not time

- **Address space and locked memory.** The first secret maps a chunk of 16 KiB plus two guard
  pages and locks the 16 KiB. Text, bytes and numbers go in one kind of chunk and values that own
  other memory in another, so a program using both has two. One empty chunk is kept after the last
  secret is dropped.
- **Size.** A `Secret<T>` is a pointer and a 4-byte tag: 16 bytes on a 64-bit target, 24 for
  `SecretString` and slices.
- **Rounding.** Blocks are multiples of 16 bytes.
- **A sealed secret.** At least one page of its own plus two guard pages of address space, and a
  mapping of its own against the system's limit on mappings. A handful of keys, not thousands.
- **An encrypted secret.** The ciphertext with its nonce and tag in ordinary memory, and a block
  of protected memory the size of the secret to decrypt into.
- **A vault.** An empty vault is sixteen empty maps and a 4 KiB table of reader slots. An entry is
  its secret plus about a hundred bytes and its name.
- **What threads remember.** Each thread that reads by name keeps a reference to the last entries
  it read, up to sixteen. That holds the small entry record, not the secret, which is wiped when
  the entry ends whatever any thread remembers.

## Method

The benchmarks are in [`perf/`](../perf/), a separate crate so that the main crate's
dev-dependencies stay small. It builds `vault-lib` from this checkout and `secrecy` 0.10.3 into one
binary, and uses `chacha20poly1305` 0.10 as the cipher for the encrypted secret.

```bash
cargo bench --manifest-path perf/Cargo.toml                 # everything
cargo bench --manifest-path perf/Cargo.toml --bench perf    # the single secret
cargo bench --manifest-path perf/Cargo.toml --bench vault   # the vault
cargo bench --manifest-path perf/Cargo.toml --bench guarded # sealed and encrypted secrets
```

The cases run one after another and none holds more than a few hundred kilobytes. Values and
results pass through `black_box` so the compiler cannot fold the work away. The 8-thread cases
start all threads on a barrier and time the whole run.
