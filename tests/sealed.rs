//! Sealed secrets: readable inside a read, and nowhere else.

#![cfg(feature = "std")]
#![allow(clippy::unwrap_used)]

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{Arc, Barrier};
use std::thread;

use vault_lib::{Error, IntoSecret, Protection, Sealed, SealedBytes, SealedString, Wipe};

/// Whether this platform can seal at all.
fn can_seal() -> bool {
    Protection::supported().guard_pages
}

/// Seal a value, or `None` on a platform that cannot, after checking
/// that it said so in the right words.
fn seal<T: ?Sized + Wipe, V: IntoSecret<T>>(value: V) -> Option<Sealed<T>> {
    match Sealed::new(value) {
        Ok(sealed) => {
            assert!(can_seal());
            Some(sealed)
        }
        Err(error) => {
            assert_eq!(error, Error::SealUnsupported);
            assert!(!can_seal());
            None
        }
    }
}

#[test]
fn test_sealed_values_read_back() {
    let Some(key) = seal([0x42u8; 32]) else {
        return;
    };
    assert_eq!(key.with(|key| *key), Ok([0x42u8; 32]));

    let password: SealedString = seal("correct horse").unwrap();
    assert_eq!(
        password.with(|text| text.to_owned()).unwrap(),
        "correct horse"
    );

    let bytes: SealedBytes = seal(vec![1u8, 2, 3]).unwrap();
    assert_eq!(bytes.with(|bytes| bytes.to_vec()).unwrap(), [1, 2, 3]);

    let boxed: Sealed<u64> = seal(Box::new(7u64)).unwrap();
    assert_eq!(boxed.with(|value| *value), Ok(7));

    let words: Sealed<[u32]> = seal(&[5u32, 6, 7][..]).unwrap();
    assert_eq!(words.with(|words| words.iter().sum::<u32>()), Ok(18));
}

#[test]
fn test_sealed_is_sealed_except_during_a_read() {
    let Some(key) = seal([9u8; 16]) else { return };
    assert!(key.is_sealed());
    key.with(|_| assert!(!key.is_sealed())).unwrap();
    assert!(key.is_sealed());
}

#[test]
fn test_sealed_write_then_read() {
    let Some(mut key) = seal([0u8; 32]) else {
        return;
    };
    key.with_mut(|key| key.fill(0x11)).unwrap();
    assert!(key.is_sealed());
    assert_eq!(key.with(|key| *key), Ok([0x11u8; 32]));

    let mut text: SealedString = seal("abc").unwrap();
    text.with_mut(|text| text.make_ascii_uppercase()).unwrap();
    assert_eq!(text.with(|text| text.to_owned()).unwrap(), "ABC");
}

#[test]
fn test_sealed_read_inside_a_read() {
    let Some(key) = seal([3u8; 8]) else { return };
    let total = key
        .with(|outer| {
            let inner = key.with(|inner| u32::from(inner[0])).unwrap();
            // Still open: the outer read has not ended.
            assert!(!key.is_sealed());
            inner + u32::from(outer[7])
        })
        .unwrap();
    assert_eq!(total, 6);
    assert!(key.is_sealed());
}

#[test]
fn test_sealed_is_sealed_again_after_a_panic() {
    let Some(mut key) = seal([5u8; 8]) else {
        return;
    };
    let read = catch_unwind(AssertUnwindSafe(|| key.with(|_| panic!("in a read"))));
    assert!(read.is_err());
    assert!(key.is_sealed());
    assert_eq!(key.with(|key| key[0]), Ok(5));

    let write = catch_unwind(AssertUnwindSafe(|| key.with_mut(|_| panic!("in a write"))));
    assert!(write.is_err());
    assert!(key.is_sealed());
    assert_eq!(key.with(|key| key[0]), Ok(5));
}

#[test]
fn test_sealed_many_threads_read_at_once() {
    let Some(key) = seal([0xA5u8; 64]) else {
        return;
    };
    let key = Arc::new(key);
    let threads = 8;
    let rounds = if cfg!(miri) { 20 } else { 2_000 };
    let start = Arc::new(Barrier::new(threads));
    let workers: Vec<_> = (0..threads)
        .map(|_| {
            let key = Arc::clone(&key);
            let start = Arc::clone(&start);
            thread::spawn(move || {
                start.wait();
                for _ in 0..rounds {
                    let ok = key
                        .with(|key| key.iter().all(|&byte| byte == 0xA5))
                        .unwrap();
                    assert!(ok);
                }
            })
        })
        .collect();
    for worker in workers {
        worker.join().unwrap();
    }
    assert!(key.is_sealed());
}

#[test]
fn test_sealed_values_do_not_share_pages() {
    let Some(first) = seal([1u8; 16]) else { return };
    let second = seal([2u8; 16]).unwrap();
    // Reading one leaves the other closed, and each keeps its own value.
    first
        .with(|one| {
            assert!(second.is_sealed());
            assert_eq!(one[0], 1);
        })
        .unwrap();
    drop(first);
    assert_eq!(second.with(|two| two[0]), Ok(2));
}

#[test]
fn test_sealed_empty_values() {
    let Some(empty) = seal::<[u8], _>(Vec::new()) else {
        return;
    };
    assert_eq!(empty.with(|bytes| bytes.len()), Ok(0));
    let unit: Sealed<()> = seal(()).unwrap();
    assert_eq!(unit.with(|()| 1), Ok(1));
}

#[test]
fn test_sealed_large_value() {
    let big = vec![0x77u8; 300_000];
    let Some(sealed) = seal::<[u8], _>(big) else {
        return;
    };
    assert_eq!(
        sealed.with(|bytes| (bytes.len(), bytes[299_999])),
        Ok((300_000, 0x77))
    );
}

#[test]
fn test_sealed_debug_is_redacted() {
    let Some(key) = seal("hunter2") else { return };
    let key: SealedString = key;
    assert_eq!(format!("{key:?}"), "[REDACTED]");
}

#[test]
fn test_sealed_protection_report() {
    let Some(key) = seal([1u8; 32]) else { return };
    let protection = key.protection();
    assert!(protection.guard_pages);
    if cfg!(all(windows, not(miri))) {
        // A page with no access cannot stay locked in RAM on Windows.
        assert!(!protection.locked);
    }
}

#[test]
fn test_sealed_wipes_the_owner_of_other_memory() {
    use std::sync::atomic::{AtomicBool, Ordering};

    static WIPED: AtomicBool = AtomicBool::new(false);

    struct Token(Vec<u8>);
    impl Wipe for Token {
        fn wipe(&mut self) {
            self.0.wipe();
            WIPED.store(true, Ordering::SeqCst);
        }
    }

    let Some(token) = seal(Token(vec![1, 2, 3])) else {
        return;
    };
    assert_eq!(token.with(|token| token.0.len()), Ok(3));
    drop(token);
    assert!(WIPED.load(Ordering::SeqCst));
}

/// The claim the type exists for: outside a read, touching the memory
/// stops the process. The test runs itself again as a child that does
/// exactly that, and checks how the child ended.
#[cfg(all(not(miri), any(unix, windows)))]
mod touch {
    use std::process::Command;

    use super::*;

    const ROLE: &str = "VAULT_LIB_SEALED_TOUCH";

    #[cfg(windows)]
    extern "system" {
        fn SetErrorMode(mode: u32) -> u32;
    }

    /// The address of a sealed value, found during a read.
    fn address_of(key: &Sealed<[u8; 32]>) -> usize {
        key.with(|key| key.as_ptr() as usize).unwrap()
    }

    fn child(role: &str) {
        let key = Sealed::new([0x5Au8; 32]).unwrap();
        let address = address_of(&key);
        match role {
            // The control: reading inside a read works, so a failure of
            // the other child is the seal and not the harness.
            "inside" => {
                let seen = key
                    .with(|key| {
                        assert_eq!(key.as_ptr() as usize, address);
                        // SAFETY: the value is live and readable for
                        // the length of this read.
                        unsafe { std::ptr::read_volatile(address as *const u8) }
                    })
                    .unwrap();
                assert_eq!(seen, 0x5A);
            }
            "outside" => {
                // No crash dialog: the crash is the expected result.
                // SAFETY: the call only sets this process's error mode.
                #[cfg(windows)]
                unsafe {
                    let _ = SetErrorMode(0x0001 | 0x0002);
                }
                // SAFETY: none is claimed. The pages are mapped and have
                // no access, so the read must fault; if the seal were
                // broken it would read a live byte of `key`.
                let seen = unsafe { std::ptr::read_volatile(address as *const u8) };
                // Only reached if the seal did not hold. The child then
                // ends normally, which is what the parent looks for.
                let _ = std::hint::black_box(seen);
            }
            other => panic!("unknown role {other}"),
        }
        drop(key);
    }

    fn run(role: &str) -> std::process::ExitStatus {
        Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "touch::test_sealed_memory_stops_the_process_when_touched",
            ])
            .args(["--test-threads", "1"])
            .env(ROLE, role)
            .status()
            .unwrap()
    }

    #[test]
    fn test_sealed_memory_stops_the_process_when_touched() {
        if !can_seal() {
            return;
        }
        if let Ok(role) = std::env::var(ROLE) {
            child(&role);
            return;
        }
        assert!(run("inside").success());

        let status = run("outside");
        assert!(!status.success(), "the child read sealed memory and lived");
        #[cfg(unix)]
        {
            use std::os::unix::process::ExitStatusExt;
            // SIGSEGV on Linux, SIGBUS on Apple systems.
            assert!(
                status.signal().is_some(),
                "expected a signal, got {status:?}"
            );
        }
        #[cfg(windows)]
        // STATUS_ACCESS_VIOLATION.
        assert_eq!(status.code(), Some(0xC000_0005_u32 as i32));
    }
}
