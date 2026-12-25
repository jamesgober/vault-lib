# Performance

What a secret costs next to a plain value and next to `secrecy` 0.10.3, what a vault read costs
next to the maps one would write without it, and how it was measured.

## Results

Measured on 2026-12-25 on an x86-64 desktop running Windows 11, with Rust 1.100.0 and the release
profile in `perf/Cargo.toml` (`opt-level = 3`, fat LTO, one codegen unit), on version 0.5.0. Each
figure is criterion's median. Other machines and systems will give other numbers; the comparison
between rows is the useful part.

The machine was busy with other work during this run, so the figures move from run to run, the
ones that are system calls most of all. Read each row against the plain row beside it.

### Reading

Folding the 32 bytes of a key into one byte.

| | Time |
|---|---|
| `Box<[u8; 32]>` | 1.04 ns |
| `secrecy::SecretBox<[u8; 32]>`, `expose_secret()` | 1.05 ns |
| `vault_lib::Secret<[u8; 32]>`, `expose_secret()` | 1.03 ns |
| `vault_lib::Secret<[u8; 32]>`, `with(...)` | 1.04 ns |
| The same `vault-lib` secret read from 8 threads at once | 1.04 ns |

Reading a secret is a pointer dereference, the same as reading through a `Box`. No lock is taken
and nothing is counted. The differences in this table are smaller than this run can resolve.

### Making and dropping

| | Plain | `secrecy` | `vault-lib` |
|---|---|---|---|
| 32-byte key | 30.8 ns (`Box`) | 34.2 ns | 13.5 ns |
| 32-byte key, `Secret::strict` | | | 12.9 ns |
| 32-byte key with 1,000 other secrets alive | | | 13.3 ns |
| 16-byte string | 36.6 ns (`String`) | 36.1 ns | 11.9 ns |
| 64 KiB of bytes | 0.48 µs (`Vec`) | | 66.7 µs |

A thread keeps the last few small blocks its dropped secrets were in, zeroed, and uses them for
its next ones. So making a key takes a block the thread already has and dropping it is a wipe:
no lock and no system call. Before 0.5 the same key took 28 ns, through the pool's lock.

A block larger than 64 bytes comes from a chunk that is already mapped and locked, under the
pool's lock: 54 ns for 128 bytes and 193 ns for 1 KiB, which includes zeroing the block as it
is made and again as it is dropped.

A secret larger than a quarter of a chunk (4 KiB on most systems) gets a mapping of its own. That
is four or five system calls each way plus the page faults for fresh memory, which is where the
67 µs goes. If you make large secrets at a high rate, keep them alive and reuse them.

### Making and dropping from 8 threads at once

Eight threads each make and drop a 32-byte value in a loop, with and without other work between
one and the next. The figure is the time for one round as one thread sees it, the other work
included.

| Between one secret and the next | `Box<[u8; 32]>` | `vault-lib` 0.4 | `vault-lib` 0.5 |
|---|---|---|---|
| Nothing | 33.9 ns | 644 ns | 22.8 ns |
| About 0.12 µs of other work | 150 ns | 1.80 µs | 127 ns |
| About 1.2 µs of other work | 1.24 µs | 2.98 µs | 1.22 µs |

Before 0.5 every secret went through the pool's one lock. What cost the time was not the wait
for it: each call pulled the pool's bookkeeping from the cache of the processor that used it
last, and that got worse, not better, when the threads did other work in between. Now a thread
takes a small block from its own store and nothing is shared.

The store holds blocks of 64 bytes or less. Larger secrets still go through the lock, and under
this load they still pay for it:

| Size, nothing between | 1 thread | 8 threads |
|---|---|---|
| 16 bytes | 11.2 ns | 229 ns |
| 64 bytes | 15.4 ns | 16.3 ns |
| 128 bytes | 54.1 ns | 968 ns |
| 1 KiB | 193 ns | 3.03 µs |

The 16-byte row is a different effect, and I have not traced it to the end. The likely cause is
that blocks that small sit four to a cache line, so eight threads writing to neighbouring blocks
in a tight loop keep taking the line from each other; a 64-byte block has a line to itself. Reading is not affected by any of this:
it takes no lock and writes nothing.

### Comparing

| | Time |
|---|---|
| `==` on two equal 32-byte arrays | 0.84 ns |
| `matches`, equal | 4.32 ns |
| `matches`, first byte differs | 4.02 ns |

`matches` costs about five times a plain comparison at this size. It does the same work whether
the values match or differ in the first byte; the two figures differ by less than this run can
resolve.

### Sealed and encrypted secrets

Both are opt-in because both cost something on every read. The same fold over a key, read through
`with`. The cipher is ChaCha20-Poly1305 from the `chacha20poly1305` crate, wired up as the
documentation of `Cipher` shows.

| Read | 32 bytes | 4 KiB |
|---|---|---|
| `Secret` | 1.08 ns | |
| `Sealed` | 2.38 µs | 2.01 µs |
| `Sealed`, inside another read of the same secret | 29 ns | |
| `Encrypted` | 1.15 µs | 4.16 µs |

A sealed read is two system calls, one to open the pages and one to close them, and does not
depend on the size of the secret. A read inside another read finds the pages open and pays only
for the count. An encrypted read is one pass of the cipher over the secret plus a wipe of the
decrypted copy, so it grows with the secret and is as fast as the cipher you give it.

| Make and drop, 32 bytes | Time |
|---|---|
| `Secret` | 14.5 ns |
| `Sealed` | 11.8 µs |
| `Encrypted` | 1.06 µs |

A sealed secret maps, locks, closes, reopens and unmaps pages of its own. An encrypted one draws
a nonce, runs the cipher once and takes two blocks from the pool.

| 8 threads reading the same secret, time per read | Time |
|---|---|
| `Sealed` | 1.74 µs |
| `Encrypted` | 1.37 µs |

Sealed readers share the open pages: they stay open while any read is going on, and only the
first reader in and the last one out make a system call. Encrypted readers each need somewhere to
decrypt to. One uses memory kept for the purpose and the others take a block for the length of
the read, which for a secret of 64 bytes or less is a block the thread already has.

### The vault

Reading a 32-byte key by name from a vault of about a hundred entries. The two maps are what one
would write without the crate: a `HashMap<String, Box<[u8; 32]>>` behind a `RwLock` or a `Mutex`.

One thread:

| Case | Time |
|---|---|
| `RwLock<HashMap>` by name | 21.4 ns |
| `Mutex<HashMap>` by name | 20.8 ns |
| `vault.with(name, ...)` | 28.6 ns |
| `vault.get(name)`, read, drop the guard | 34.2 ns |
| `vault.matches(name, candidate)` | 27.2 ns |
| `handle.with(...)` | 14.7 ns |
| `handle.get()`, read, drop the guard | 21.7 ns |
| `handle.with(...)` with an observer counting reads | 20.1 ns |

These are calls the compiler inlined into the timing loop. In a binary where it did not inline
`vault.get`, that row came out about 10 ns higher.

Eight threads reading the same key at once, time per read as one thread sees it:

| Case | Time |
|---|---|
| `RwLock<HashMap>` by name | 245 ns |
| `Mutex<HashMap>` by name | 700 ns |
| `vault.with(name, ...)` | 52.2 ns |
| `handle.with(...)` | 18.8 ns |
| `handle.get()`, read, drop the guard | 28.2 ns |
| `vault.with(name, ...)` while a ninth thread replaces the key in a loop | 124 ns |

Alone, a vault read by name costs a few nanoseconds more than a map behind a lock, because it
announces the reader and checks the entry on the way in and out, and a read through a handle
costs less, because it skips the lookup. With eight threads the maps slow down by 11 and 34
times, because every reader writes to the lock. The vault's read by name goes from 29 to 52 ns
and a handle's from 15 to 19 ns, because a reader writes only to a slot of its own. That is the
case the design is for. The last row is the worst case for readers: every replacement sends them
back to the map, under its shared lock.

Writing, one thread:

| Case | Time |
|---|---|
| `insert` then `remove` | 303 ns |
| `entry(name).replace().insert(...)` | 294 ns |
| One-time `insert` then `take` | 471 ns |

A write makes a secret, an entry and a map slot, and wipes the old value. It takes the exclusive
lock of one of sixteen maps, so writers to different names mostly do not meet.

The threaded figures move by tens of percent from run to run on a machine that is doing other
work; the ratios between rows hold.

### Sealed and encrypted entries

The same 32-byte key in the same vault, kept each of the three ways. The plain column repeats the
tables above; the cipher is ChaCha20-Poly1305.

| Case | Plain | `sealed()` | `encrypted()` |
|---|---|---|---|
| `vault.with(name, ...)` | 28.6 ns | 2.45 µs | 1.19 µs |
| `handle.with(...)` | 14.7 ns | 2.12 µs | 1.11 µs |
| `vault.get(name)`, read, drop the guard | 34.2 ns | 2.30 µs | 1.14 µs |
| `vault.matches(name, candidate)` | 27.2 ns | 2.17 µs | 1.05 µs |
| `insert` then `remove` | 303 ns | 14 to 22 µs | 1.49 µs |

A read of a sealed entry is the two system calls that open and close its pages, and a read of an
encrypted one is one pass of the cipher; next to those the vault's own share is too small to
see. These are the costs of `Sealed` and `Encrypted` on their own, listed further up. Storing a
sealed entry is a dozen system calls, and on this machine it moved between 9 and 23 µs from one
run to the next, on this version and the one before it alike.

### A secret that grows

A `SecretBuffer` next to a `Vec<u8>`, which grows the same way and leaves its old blocks as they
were.

| Case | `Vec<u8>` | `SecretBuffer` |
|---|---|---|
| Grow to 4096 bytes, one byte at a time | 4.07 µs | 13.5 µs |
| Grow to 4096 bytes, 32 bytes at a time | 828 ns | 2.96 µs |
| The same with `with_capacity(4096)` first | | 1.59 µs |

| A 32-byte secret | |
|---|---|
| `SecretBytes::from(slice)` | 11.6 ns |
| `SecretBuffer::new`, add 32 bytes, `into_bytes` | 24.2 ns |
| `SecretBuffer::new`, add 32 characters one at a time, `into_bytes` | 163 ns |

On the way to 4096 bytes the buffer takes eight blocks, each twice the last, and every block it
leaves is zeroed with volatile writes before it is given back. That zeroing and the protected
blocks are the difference from a `Vec`. A byte added to a buffer that has room costs about 3 ns.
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
- **What a thread keeps.** Up to four blocks of 64 bytes or less that its dropped secrets were
  in, for its next ones: at most 256 bytes a thread. They are zero and hold no secret, but they
  are locked memory that no other thread can use until the thread makes room or ends.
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
cargo bench --manifest-path perf/Cargo.toml --bench pool    # making and dropping from several threads
```

Each of the six binaries is run on its own, with nothing else being built. The cases run one
after another and none holds more than a few hundred kilobytes; the largest binary peaked at
11 MiB. Values and
results pass through `black_box` so the compiler cannot fold the work away. The 8-thread cases
start all threads on a barrier and time the whole run.
