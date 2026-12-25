# Platform notes

What `vault-lib` asks of each operating system, what it gets, and what that does and does not cover.
Everything here applies with the `std` feature. Without it nothing is asked of the system.

## Summary

| Platform | Locked in RAM | Left out of crash dumps | Plain data hidden from forked children | Guard pages |
|---|---|---|---|---|
| Linux (glibc, musl) | `mlock` | `MADV_DONTDUMP` | `MADV_WIPEONFORK` (kernel 4.14+) | yes |
| Android | `mlock` | `MADV_DONTDUMP` | `MADV_WIPEONFORK` | yes |
| macOS, iOS, tvOS, watchOS, visionOS | `mlock` | not available | `minherit(VM_INHERIT_NONE)` | yes |
| Windows | `VirtualLock` | Windows Error Reporting exclusion (Windows 10 1709+) | no `fork` | yes |
| Anything else | no | no | no | no |

On Linux and Android the backend is built for x86-64, AArch64, x86, 32-bit Arm and 64-bit RISC-V.
"Anything else" includes the BSDs, WebAssembly, other architectures and every `no_std` build. There
a secret lives on the ordinary heap, is still redacted and wiped, and `Secret::protection` reports
that nothing was applied. `Secret::strict` returns `Error::LockUnsupported`.

`Protection::supported()` gives the row for the platform the program was built for. A `true` there
means the platform has the call. Whether it worked for a given secret is in `Secret::protection`.

## How secrets are stored

Locked memory is scarce, so a secret does not get a page to itself. The crate maps a chunk of
16 KiB (or one page, where pages are larger), with a page on each side that cannot be read or
written, asks for every protection on it, and hands out blocks of 16 bytes and up from it. A few
thousand keys fit in a handful of pages. A secret larger than a quarter of a chunk gets a mapping of
its own, with its own guard pages. When the last secret in a chunk is dropped the chunk is unmapped,
except that one empty chunk is kept so a loop that makes and drops one secret does not map and
unmap each time.

The bookkeeping lives in ordinary memory. Only secrets are written to the protected pages.

## Locking

A locked page is not written to swap. It is still written to a hibernation image: suspend-to-disk
saves all of RAM, and no call opts a page out of that. Use full-disk encryption if that matters.

**Linux and Android.** `mlock` is limited by `RLIMIT_MEMLOCK` (`ulimit -l`). The default is 8 MiB
on current kernels and was 64 KiB before 5.16; containers often set their own. A process with
`CAP_IPC_LOCK` has no limit. When the limit is reached, new secrets are stored without the lock in
memory that still has the other protections, and their `protection().locked` is `false`.

**Apple.** `mlock` works the same way. The default limit is unlimited on macOS.

**Windows.** `VirtualLock` can lock only as many pages as fit in the process's minimum working set,
which defaults to 200 KiB. When a lock fails for that reason the crate raises the process's minimum
and maximum working-set sizes with `SetProcessWorkingSetSize`, by at least 1 MiB at a time and by
no more than 256 MiB in total, and tries once more. This changes a process-wide setting. If your
program manages its own working set, know that `vault-lib` may raise it.

## Crash dumps

**Linux and Android.** `MADV_DONTDUMP` keeps the pages out of core dumps the kernel writes, which
includes the ones `systemd-coredump` and similar handlers receive.

**Windows.** The pages are registered with `WerRegisterExcludedMemoryBlock`, so error reports
collected by Windows Error Reporting leave them out. The call exists from Windows 10 version 1709;
on older systems `dump_excluded` is `false`. Dumps taken another way (a debugger, Task Manager,
`procdump`, `MiniDumpWriteDump` in your own code) do not consult that list.

**Apple.** There is no call to leave a region out of a core dump, so `dump_excluded` is always
`false`. Core dumps are off by default on macOS and unavailable to apps on iOS.

A tool that reads a process's memory directly is not bound by any of these.

## Fork

A child made by `fork` normally gets a copy of everything, secrets included. For plain data the
crate asks the system to leave the secret out:

- **Linux and Android:** `MADV_WIPEONFORK`. The child sees zero-filled pages.
- **Apple:** `minherit(VM_INHERIT_NONE)`. The child does not get the pages at all, so a handler
  registered with `pthread_atfork` maps zero-filled pages in their place. If that handler could
  not be registered, the pages are inherited as usual and `fork_excluded` is `false`.

Either way a handle that exists in the child reads as zeros and can be dropped normally.

"Plain data" means text, bytes, numbers, `bool`, `char`, and arrays, slices and tuples of them:
types for which all-zero bytes are a valid value. A struct of your own counts when every field is
plain data and its `Wipe` comes from `impl_wipe!`, which is how the crate gets to see the fields.

A secret of any other type is inherited whole and reports `fork_excluded: false`: anything
holding a `String`, `Vec` or `Box`, and any struct whose `Wipe` was written by hand. Zeroing a
value that owns memory would leave the child with null pointers it would then try to free.

Locks are not inherited across `fork`. In the child the crate asks for them again from its
`pthread_atfork` handler.

Each thread keeps a few small empty blocks for its next secrets. The forking thread gives its own
back in the child. The ones other threads were keeping stay set aside there, because those
threads do not exist in the child to return them: at most 256 bytes for each thread the parent
had.

`vfork`, `posix_spawn` and `fork` followed at once by `exec` do not keep a copy of the parent's
memory around in any case. `std::process::Command` is one of these.

Windows has no `fork`, so `fork_excluded` is `true` there for every secret.

## Guard pages

Each mapping has a page before and after it that cannot be read or written (on Windows, reserved
and never committed). A linear overrun that starts in a neighbouring mapping faults before it
reaches a secret, and an overrun that starts inside a secret's chunk faults when it leaves it.
Secrets inside one chunk are next to each other with no guard between them.

## Sealed secrets

A `Sealed` secret has a mapping to itself, and between reads its pages have no access at all.

| Platform | Sealed with | Locked in RAM while sealed |
|---|---|---|
| Linux, Android | `mprotect(PROT_NONE)` | yes |
| macOS, iOS, tvOS, watchOS, visionOS | `mprotect(PROT_NONE)` | see below |
| Windows | `VirtualProtect(PAGE_NOACCESS)` | no |
| Anything else | not available: `Sealed::new` returns `Error::SealUnsupported` | |

On Linux a lock belongs to the mapping, and changing what the pages may be used for leaves it in
place. For Apple systems I have found no statement either way, so read `locked` in
`Sealed::protection` there as "was locked when it was stored".

On Windows, `PAGE_NOACCESS` takes a page out of the working set, which undoes `VirtualLock`, and
a page with no access cannot be locked again. A sealed secret can therefore be written to the
page file while it is sealed, and `Sealed::protection` reports `locked: false`. If keeping a key
out of the page file matters more to you than keeping it unreadable between reads, use a `Secret`
on Windows.

Touching sealed memory outside a read ends the process: a `SIGSEGV` or `SIGBUS` on Unix, an
access violation on Windows. `vault-lib` installs no handler for either.

Each sealed secret takes at least one page plus its two guard pages of address space, and counts
as a mapping of its own against the system's limits. That is fine for a handful of keys and a
poor fit for thousands; small secrets in bulk belong in `Secret`, which shares pages.

In a forked child a sealed secret of plain data reads as zeros, like any other secret, and the
child can open, close and drop it.

A vault entry made with `sealed()` is a sealed secret and all of the above holds for it. Two
things follow for the vault. A strict vault refuses a sealed entry on Windows, with
`Error::LockRefused`, because the entry would not be locked in RAM; elsewhere it keeps one. And
the vault does not report a failed lock for a sealed entry on Windows, since nothing failed.
Taking a sealed entry out of the vault opens its pages for good and, on Windows, locks them
again.

## What a secret's type has to do with it

The protections cover the bytes of the value itself. A `Secret<[u8; 32]>` or a `SecretString` is
covered completely. A `Secret<String>`, or a struct with a `Vec` in it, has its pointer and length
in protected memory and its contents on the ordinary heap: wiped on drop through `Wipe`, but not
locked or left out of dumps. Use `SecretString` and `SecretSlice` for text and sequences.

## The vault

The vault needs the `std` feature and works wherever `std` does. Its entries are ordinary secrets,
so everything above applies to them unchanged, and a strict vault refuses a secret on exactly the
platforms where `Secret::strict` would.

Timed entries read a monotonic clock: `std::time::Instant`, which is `CLOCK_MONOTONIC` on Linux
and Android, `mach_absolute_time` or its equivalent on Apple systems, and the performance counter
on Windows. On Linux that clock does not advance while the machine is suspended, so a suspended
machine's entries last that much longer. `wasm32-unknown-unknown` has no clock at all, and
`Instant::now` panics there: give the vault a `Clock` of your own before using timed entries on
that target. A vault with no timed entries never reads the clock.

## WebAssembly, iOS, Android

- **WebAssembly** (`wasm32-unknown-unknown`, WASI): builds and works. No operating-system
  protection exists to ask for; secrets are redacted and wiped.
- **iOS and the other Apple mobile systems:** the same backend as macOS.
- **Android:** the same backend as Linux. Apps often have a small `RLIMIT_MEMLOCK`, so expect
  later secrets to be unlocked once a few chunks are in use.
