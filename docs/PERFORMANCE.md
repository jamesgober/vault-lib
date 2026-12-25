# Performance

What a secret costs next to a plain value and next to `secrecy` 0.10.3, what a vault read costs
next to the maps one would write without it, and how it was measured.

## Results

Measured on 2026-12-25 on an x86-64 desktop running Windows 11, with Rust 1.100.0 and the release
profile in `perf/Cargo.toml` (`opt-level = 3`, fat LTO, one codegen unit). The single secret and
the sealed and encrypted secrets were measured on version 0.2.0 and their code has not changed
since; the vault was measured again on version 0.3.0 and the growing buffer on version 0.4.0.
Each figure is criterion's median. Other
machines and systems will give other numbers; the comparison between rows is the useful part.

The machine was busy with other work during this run, with most of its processors in use, so
every figure is higher than it would be on a quiet machine, the plain rows included. The same
benchmarks on 2026-12-20 for version 0.1.0, with the machine quieter, gave lower figures on
almost every row, most by about a third, in the same order. Read each row against the plain row
beside it.

### Reading

Folding the 32 bytes of a key into one byte.

| | Time |
|---|---|
| `Box<[u8; 32]>` | 1.45 ns |
| `secrecy::SecretBox<[u8; 32]>`, `expose_secret()` | 1.19 ns |
| `vault_lib::Secret<[u8; 32]>`, `expose_secret()` | 1.46 ns |
| `vault_lib::Secret<[u8; 32]>`, `with(...)` | 1.52 ns |
| The same `vault-lib` secret read from 8 threads at once | 1.54 ns |

Reading a secret is a pointer dereference, the same as reading through a `Box`. No lock is taken
and nothing is counted. The differences in this table are smaller than this run can resolve.

### Making and dropping

| | Plain | `secrecy` | `vault-lib` |
|---|---|---|---|
| 32-byte key | 37.4 ns (`Box`) | 41.8 ns | 28.1 ns |
| 32-byte key, `Secret::strict` | | | 30.9 ns |
| 32-byte key with 1,000 other secrets alive | | | 39.2 ns |
| 16-byte string | 50.8 ns (`String`) | 39.3 ns | 29.5 ns |
| 64 KiB of bytes | 4.0 µs (`Vec`) | | 62.4 µs |

A small secret takes a block from a chunk that is already mapped and locked, so there is no system
call on this path, and dropping it is a wipe and a bitmap update.

A secret larger than a quarter of a chunk (4 KiB on most systems) gets a mapping of its own. That
is four or five system calls each way plus the page faults for fresh memory, which is where the
62 µs goes. If you make large secrets at a high rate, keep them alive and reuse them.

### Making and dropping from 8 threads at once

Eight threads each make and drop a 32-byte value in a loop with nothing else to do. The figure is
the time per operation one thread sees.

| | Time |
|---|---|
| `Box<[u8; 32]>` | 60 ns |
| `vault_lib::Secret<[u8; 32]>` | 461 ns |

The pool has one lock, taken once to make a secret and once to drop it, so under this load the
threads take turns. Real programs do other work between secrets and see far less of this. A
per-thread cache would remove it and is on the list for before 1.0. Reading is not affected: it
takes no lock.

### Comparing

| | Time |
|---|---|
| `==` on two equal 32-byte arrays | 1.14 ns |
| `matches`, equal | 5.23 ns |
| `matches`, first byte differs | 4.81 ns |

`matches` costs about five times a plain comparison at this size. It does the same work whether
the values match or differ in the first byte; the two figures differ by less than this run can
resolve.

### Sealed and encrypted secrets

Both are opt-in because both cost something on every read. The same fold over a key, read through
`with`. The cipher is ChaCha20-Poly1305 from the `chacha20poly1305` crate, wired up as the
documentation of `Cipher` shows.

| Read | 32 bytes | 4 KiB |
|---|---|---|
| `Secret` | 1.24 ns | |
| `Sealed` | 2.58 µs | 2.27 µs |
| `Sealed`, inside another read of the same secret | 25 ns | |
| `Encrypted` | 1.06 µs | 4.20 µs |

A sealed read is two system calls, one to open the pages and one to close them, and does not
depend on the size of the secret. A read inside another read finds the pages open and pays only
for the count. An encrypted read is one pass of the cipher over the secret plus a wipe of the
decrypted copy, so it grows with the secret and is as fast as the cipher you give it.

| Make and drop, 32 bytes | Time |
|---|---|
| `Secret` | 27 ns |
| `Sealed` | 9.2 µs |
| `Encrypted` | 1.09 µs |

A sealed secret maps, locks, closes, reopens and unmaps pages of its own. An encrypted one draws
a nonce, runs the cipher once and takes two blocks from the pool.

| 8 threads reading the same secret, time per read | Time |
|---|---|
| `Sealed` | 1.54 µs |
| `Encrypted` | 1.91 µs |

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
| `RwLock<HashMap>` by name | 21.3 ns |
| `Mutex<HashMap>` by name | 21.7 ns |
| `vault.with(name, ...)` | 27.5 ns |
| `vault.get(name)`, read, drop the guard | 35.3 ns |
| `vault.matches(name, candidate)` | 29.5 ns |
| `handle.with(...)` | 15.2 ns |
| `handle.get()`, read, drop the guard | 23.0 ns |
| `handle.with(...)` with an observer counting reads | 23.6 ns |

These are calls the compiler inlined into the timing loop. In a binary where it did not inline
`vault.get`, that row came out about 10 ns higher.

Eight threads reading the same key at once, time per read as one thread sees it:

| Case | Time |
|---|---|
| `RwLock<HashMap>` by name | 411 ns |
| `Mutex<HashMap>` by name | 1.08 µs |
| `vault.with(name, ...)` | 38.1 ns |
| `handle.with(...)` | 16.9 ns |
| `handle.get()`, read, drop the guard | 24.0 ns |
| `vault.with(name, ...)` while a ninth thread replaces the key in a loop | 127 ns |

Alone, a vault read by name costs a few nanoseconds more than a map behind a lock, because it
announces the reader and checks the entry on the way in and out, and a read through a handle
costs less, because it skips the lookup. With eight threads the maps slow down by 19 and 50
times, because every reader writes to the lock, and the vault barely moves, because a reader
writes only to a slot of its own. That is the case the design is for. The last row is the
worst case for readers: every replacement sends them back to the map, under its shared lock.

Writing, one thread:

| Case | Time |
|---|---|
| `insert` then `remove` | 356 ns |
| `entry(name).replace().insert(...)` | 346 ns |
| One-time `insert` then `take` | 492 ns |

A write makes a secret, an entry and a map slot, and wipes the old value. It takes the exclusive
lock of one of sixteen maps, so writers to different names mostly do not meet.

The threaded figures move by tens of percent from run to run on a machine that is doing other
work; the ratios between rows hold.

### Sealed and encrypted entries

The same 32-byte key in the same vault, kept each of the three ways. The plain column repeats the
tables above; the cipher is ChaCha20-Poly1305.

| Case | Plain | `sealed()` | `encrypted()` |
|---|---|---|---|
| `vault.with(name, ...)` | 27.5 ns | 2.30 µs | 935 ns |
| `handle.with(...)` | 15.2 ns | 1.94 µs | 956 ns |
| `vault.get(name)`, read, drop the guard | 35.3 ns | 1.91 µs | 988 ns |
| `vault.matches(name, candidate)` | 29.5 ns | 1.90 µs | 910 ns |
| `insert` then `remove` | 356 ns | 9.13 µs | 1.20 µs |

A read of a sealed entry is the two system calls that open and close its pages, and a read of an
encrypted one is one pass of the cipher; next to those the vault's own share is too small to
see. These are the costs of `Sealed` and `Encrypted` on their own, listed further up. Plain
entries cost what they did before the vault could keep entries any other way: the read cases
were run against the 0.2.0 build, turn and turn about, and came out the same.

### A secret that grows

A `SecretBuffer` next to a `Vec<u8>`, which grows the same way and leaves its old blocks as they
were.

| Case | `Vec<u8>` | `SecretBuffer` |
|---|---|---|
| Grow to 4096 bytes, one byte at a time | 3.31 µs | 11.1 µs |
| Grow to 4096 bytes, 32 bytes at a time | 705 ns | 2.64 µs |
| The same with `with_capacity(4096)` first | | 1.24 µs |

| A 32-byte secret | |
|---|---|
| `SecretBytes::from(slice)` | 22.4 ns |
| `SecretBuffer::new`, add 32 bytes, `into_bytes` | 33.6 ns |
| `SecretBuffer::new`, add 32 characters one at a time, `into_bytes` | 149 ns |

On the way to 4096 bytes the buffer takes eight blocks, each twice the last, and every block it
leaves is zeroed with volatile writes before it is given back. That zeroing and the protected
blocks are the difference from a `Vec`. A byte added to a buffer that has room costs under 3 ns.
A block larger than 4 KiB is a mapping of its own, which costs system calls, so make room first
with `with_capacity` for a secret that large.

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
  The same goes for a sealed vault entry.
- **An encrypted secret.** The ciphertext with its nonce and tag in ordinary memory, and a block
  of protected memory the size of the secret to decrypt into. An encrypted vault entry is the
  same, and a guard on one holds a decrypted copy for as long as it lives.
- **A growing buffer.** Its room doubles when it runs out, so a buffer can hold up to twice what
  is in it, and for the length of a move the old block and the new one both exist. All of it is
  locked memory. `into_bytes` and `into_string` give back the spare.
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
cargo bench --manifest-path perf/Cargo.toml --bench entries # sealed and encrypted vault entries
cargo bench --manifest-path perf/Cargo.toml --bench buffer  # the growing buffer
```

Each of the five binaries is run on its own, with nothing else being built. The cases run one
after another and none holds more than a few hundred kilobytes; the largest binary peaked at
11 MiB. Values and
results pass through `black_box` so the compiler cannot fold the work away. The 8-thread cases
start all threads on a barrier and time the whole run.
