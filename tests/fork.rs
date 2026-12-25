//! What a forked child sees.
//!
//! Each case forks, checks its claims in the child, and reports through
//! the child's exit code. The cases run one after another from a single
//! test so that only one thread besides the idle main thread exists when
//! the process forks.

#![cfg(all(
    feature = "std",
    any(target_os = "linux", target_os = "macos"),
    target_pointer_width = "64",
    not(miri)
))]
#![allow(clippy::unwrap_used)]

use vault_lib::{
    impl_wipe, ExposeSecret, Protection, Sealed, Secret, SecretBytes, SecretString, Wipe,
};

extern "C" {
    fn fork() -> i32;
    fn waitpid(pid: i32, status: *mut i32, options: i32) -> i32;
    fn _exit(code: i32) -> !;
    fn setrlimit(resource: i32, limit: *const [u64; 2]) -> i32;
}

#[cfg(target_os = "linux")]
const RLIMIT_MEMLOCK: i32 = 8;
#[cfg(target_os = "macos")]
const RLIMIT_MEMLOCK: i32 = 6;

/// Fork, run `child` there, and return its exit code to the parent.
fn in_child(child: impl FnOnce() -> bool) -> i32 {
    // SAFETY: `fork` takes no arguments. The child only runs `child` and
    // then leaves through `_exit`, without unwinding into the harness.
    let pid = unsafe { fork() };
    assert!(pid >= 0, "fork failed");
    if pid == 0 {
        let ok = std::panic::catch_unwind(std::panic::AssertUnwindSafe(child)).unwrap_or(false);
        // SAFETY: `_exit` ends the child at once, which is the point.
        unsafe { _exit(if ok { 0 } else { 1 }) }
    }
    let mut status = 0i32;
    // SAFETY: `pid` is our child and `status` is a valid place to write.
    let waited = unsafe { waitpid(pid, &mut status, 0) };
    assert_eq!(waited, pid);
    assert_eq!(
        status & 0x7f,
        0,
        "child was killed by signal {}",
        status & 0x7f
    );
    (status >> 8) & 0xff
}

struct Login {
    user: String,
    password: String,
}

impl Wipe for Login {
    fn wipe(&mut self) {
        self.user.wipe();
        self.password.wipe();
    }
}

/// A struct of plain data, with its `Wipe` from the macro.
struct Keys {
    encrypt: [u8; 32],
    sign: [u8; 32],
    counter: u64,
}
impl_wipe!(Keys {
    encrypt,
    sign,
    counter
});

/// The same shape with its `Wipe` written by hand.
struct ByHand {
    key: [u8; 32],
}

impl Wipe for ByHand {
    fn wipe(&mut self) {
        self.key.wipe();
    }
}

fn a_struct_of_plain_data_is_zero_in_the_child() {
    let keys = Secret::from(Keys {
        encrypt: [0xA1; 32],
        sign: [0xB2; 32],
        counter: 77,
    });
    let bare = Secret::from([0xABu8; 32]);
    let hidden = keys.protection().fork_excluded;
    assert_eq!(hidden, bare.protection().fork_excluded);
    // Without the macro the crate cannot know, and the value is
    // inherited.
    let by_hand = Secret::from(ByHand { key: [0xC3; 32] });
    assert!(!by_hand.protection().fork_excluded);

    let code = in_child(|| {
        let seen = keys.expose_secret();
        let zero = seen.encrypt == [0; 32] && seen.sign == [0; 32] && seen.counter == 0;
        let whole = seen.encrypt == [0xA1; 32] && seen.sign == [0xB2; 32] && seen.counter == 77;
        let inherited = by_hand.expose_secret().key == [0xC3; 32];
        // Dropping the zeroed struct in the child is fine.
        drop((keys, by_hand));
        inherited && if hidden { zero } else { whole }
    });
    assert_eq!(code, 0);
}

fn plain_data_is_zero_in_the_child() {
    let key = Secret::from([0xABu8; 32]);
    let token = SecretBytes::from(vec![0xCDu8; 100]);
    let text = SecretString::from("hunter2");
    let big = SecretBytes::from(vec![0xEEu8; 200_000]);
    let hidden = key.protection().fork_excluded;
    let big_hidden = big.protection().fork_excluded;

    let code = in_child(|| {
        if hidden {
            // The child has the handles but not the bytes.
            if key.expose_secret() != &[0u8; 32]
                || token.expose_secret().iter().any(|&b| b != 0)
                || text.expose_secret().bytes().any(|b| b != 0)
            {
                return false;
            }
        } else if key.expose_secret() != &[0xABu8; 32] {
            return false;
        }
        if big_hidden && big.expose_secret().iter().any(|&b| b != 0) {
            return false;
        }
        // The lengths are still right, and dropping them is fine.
        if token.expose_secret().len() != 100 || text.expose_secret().len() != 7 {
            return false;
        }
        // The child can make secrets of its own next to the hidden ones.
        let own = SecretString::from("made in the child");
        let ok = own.expose_secret() == "made in the child";
        drop((own, key, token, text, big));
        ok
    });
    assert_eq!(code, 0);

    // The parent still has everything.
    let _ = hidden;
    let fresh = Secret::from([0xABu8; 32]);
    assert_eq!(fresh.expose_secret(), &[0xABu8; 32]);
}

fn parent_keeps_its_values_after_fork() {
    let key = Secret::from([0x11u8; 64]);
    let text = SecretString::from("parent copy");
    let code = in_child(|| true);
    assert_eq!(code, 0);
    assert_eq!(key.expose_secret(), &[0x11u8; 64]);
    assert_eq!(text.expose_secret(), "parent copy");
    assert_eq!(
        key.protection().fork_excluded,
        text.protection().fork_excluded
    );
}

fn values_with_pointers_are_inherited_whole() {
    // Zeroing a struct that owns heap data would leave the child with
    // null pointers, so these are inherited as usual, and say so.
    let login = Secret::from(Login {
        user: "ada".into(),
        password: "hunter2".into(),
    });
    assert!(!login.protection().fork_excluded);
    let code = in_child(|| {
        let ok = login.expose_secret().user == "ada" && login.expose_secret().password == "hunter2";
        drop(login);
        ok
    });
    assert_eq!(code, 0);
}

fn a_refused_lock_only_costs_the_lock() {
    let code = in_child(|| {
        // SAFETY: the array is a valid `rlimit` of two 64-bit values.
        if unsafe { setrlimit(RLIMIT_MEMLOCK, &[0, 0]) } != 0 {
            return true;
        }
        // Enough keys that fresh memory has to be mapped.
        let keys: Vec<Secret<[u8; 64]>> = (0..2_000).map(|i| Secret::from([i as u8; 64])).collect();
        let all_right = keys
            .iter()
            .enumerate()
            .all(|(i, k)| k.expose_secret() == &[i as u8; 64]);
        let strict = SecretBytes::strict(vec![1u8; 1 << 20]);
        match strict {
            // A privileged process ignores the limit.
            Ok(secret) => all_right && secret.protection().locked,
            Err(error) => {
                all_right
                    && error == vault_lib::Error::LockRefused
                    && keys.iter().any(|k| !k.protection().locked)
            }
        }
    });
    assert_eq!(code, 0);
}

fn the_child_can_fork_again() {
    let key = Secret::from([0x77u8; 16]);
    let code = in_child(|| {
        let inner = in_child(|| {
            let own = Secret::from([1u8; 16]);
            own.expose_secret() == &[1u8; 16]
        });
        drop(key);
        inner == 0
    });
    assert_eq!(code, 0);
}

fn a_sealed_secret_is_zero_in_the_child() {
    let key = Sealed::new([0xABu8; 32]).unwrap();
    let mut scratch = Sealed::new([0x44u8; 16]).unwrap();
    let hidden = key.protection().fork_excluded;
    let code = in_child(|| {
        let expected = if hidden { [0u8; 32] } else { [0xABu8; 32] };
        // The child can open it, finds no key in it, and can close it.
        let read = key.with(|key| *key) == Ok(expected) && key.is_sealed();
        // And it can still write to, and drop, a sealed secret.
        let wrote = scratch.with_mut(|bytes| bytes.fill(1)).is_ok()
            && scratch.with(|bytes| bytes[15]) == Ok(1);
        drop(scratch);
        read && wrote
    });
    assert_eq!(code, 0);
    // The parent's copy is untouched and still sealed.
    assert_eq!(key.with(|key| *key), Ok([0xABu8; 32]));
    assert!(key.is_sealed());
}

#[test]
fn test_fork_behaviour() {
    assert!(Protection::supported().fork_excluded);
    plain_data_is_zero_in_the_child();
    a_struct_of_plain_data_is_zero_in_the_child();
    parent_keeps_its_values_after_fork();
    values_with_pointers_are_inherited_whole();
    a_refused_lock_only_costs_the_lock();
    the_child_can_fork_again();
    a_sealed_secret_is_zero_in_the_child();
}
