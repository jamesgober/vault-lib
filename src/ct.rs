//! Comparing secret bytes without a data-dependent exit.

use core::hint::black_box;

/// Compare a secret with a candidate in time that does not depend on
/// their contents.
///
/// Every byte of `candidate` is looked at whatever the result, so the
/// time taken says nothing about where the two first differ. It does
/// depend on the candidate's length, which the caller already knows.
/// When the lengths differ the answer is `false`, and whether that also
/// hides the secret's length is not promised: treat the length of a
/// secret as something an attacker can learn.
///
/// This is for tokens, keys and MAC tags. It is not for passwords: store
/// those as a hash made by a password-hashing function and let that
/// function do the check.
///
/// ```
/// let token = b"8f14e45fceea167a5a36dedd4bea2543";
/// assert!(vault_lib::ct_eq(token, b"8f14e45fceea167a5a36dedd4bea2543"));
/// assert!(!vault_lib::ct_eq(token, b"8f14e45fceea167a5a36dedd4bea2544"));
/// assert!(!vault_lib::ct_eq(token, b"short"));
/// ```
#[must_use]
#[inline(never)]
pub fn ct_eq(secret: &[u8], candidate: &[u8]) -> bool {
    // With unequal lengths the candidate is compared with itself, so the
    // same amount of work is done either way.
    let same_len = secret.len() == candidate.len();
    let left = if same_len { secret } else { candidate };

    let mut diff = 0u8;
    for (a, b) in left.iter().zip(candidate) {
        diff |= a ^ b;
    }
    // `black_box` keeps the compiler from turning the fold above into a
    // loop that stops at the first difference.
    (black_box(diff) == 0) & black_box(same_len)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ct_eq_equal_inputs_true() {
        assert!(ct_eq(b"", b""));
        assert!(ct_eq(b"a", b"a"));
        assert!(ct_eq(&[0xFF; 257], &[0xFF; 257]));
    }

    #[test]
    fn test_ct_eq_any_single_bit_flip_false() {
        let base = [0x5Au8; 48];
        for byte in 0..base.len() {
            for bit in 0..8 {
                let mut other = base;
                other[byte] ^= 1 << bit;
                assert!(!ct_eq(&base, &other), "byte {byte} bit {bit}");
            }
        }
    }

    #[test]
    fn test_ct_eq_different_lengths_false() {
        assert!(!ct_eq(b"abc", b"abcd"));
        assert!(!ct_eq(b"abcd", b"abc"));
        assert!(!ct_eq(b"", b"a"));
        assert!(!ct_eq(b"a", b""));
        // A prefix that matches must not count.
        assert!(!ct_eq(b"abcdef", b"abc"));
    }
}
