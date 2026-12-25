//! Overwriting memory in a way the compiler cannot remove.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::marker::PhantomData;
use core::mem::{size_of, size_of_val};
use core::sync::atomic::{compiler_fence, Ordering};

/// Whether all-zero bytes are a valid value of a type that is safe to
/// drop. Only the crate's own implementations for plain data, and
/// [`impl_wipe!`](crate::impl_wipe), which works it out from a struct's
/// fields, can claim it: getting it wrong would hand a forked child a
/// null `Box` or `Vec`.
#[doc(hidden)]
#[allow(missing_debug_implementations)]
#[derive(Clone, Copy)]
pub struct ZeroValid(pub(crate) bool);

impl ZeroValid {
    /// What the type of one field says. The field is named by a
    /// function that borrows it, which is never called.
    #[doc(hidden)]
    #[must_use]
    pub const fn __field<S, T: ?Sized + Wipe>(_field: fn(&S) -> &T) -> Self {
        T::ZERO_VALID
    }

    /// A struct is plain data if every one of its fields is.
    #[doc(hidden)]
    #[must_use]
    pub const fn __all(fields: &[Self]) -> Self {
        let mut index = 0;
        while index < fields.len() {
            if !fields[index].0 {
                return Self(false);
            }
            index += 1;
        }
        Self(true)
    }
}

/// Implement [`Wipe`] for a struct of your own by wiping every field.
///
/// ```
/// use vault_lib::{impl_wipe, ExposeSecret, Secret};
///
/// struct Keys {
///     encrypt: [u8; 32],
///     sign: [u8; 32],
/// }
///
/// impl_wipe!(Keys { encrypt, sign });
///
/// let keys = Secret::from(Keys { encrypt: [1; 32], sign: [2; 32] });
/// assert_eq!(keys.expose_secret().sign[0], 2);
/// ```
///
/// Every field has to be named, so a field added to the struct later
/// cannot be left out of the wipe: the build stops until it is listed.
///
/// ```compile_fail
/// struct Keys {
///     encrypt: [u8; 32],
///     sign: [u8; 32],
/// }
///
/// // `sign` is missing.
/// vault_lib::impl_wipe!(Keys { encrypt });
/// ```
///
/// A tuple struct lists its fields by number:
///
/// ```
/// use vault_lib::impl_wipe;
///
/// struct SessionKey([u8; 32]);
///
/// impl_wipe!(SessionKey(0));
/// ```
///
/// # Forked children
///
/// A secret whose type is plain data, with no pointer to memory
/// elsewhere, is hidden from forked children: the child reads zeros.
/// The crate knows that about text, bytes, numbers and arrays of them.
/// With this macro it knows it about a struct of yours too, when every
/// field is plain data, because it sees the type of every field. A
/// struct with a `String` or a `Vec` in it gets its `Wipe` and is
/// inherited as usual.
///
/// ```
/// use vault_lib::{impl_wipe, Secret};
///
/// struct Keys {
///     encrypt: [u8; 32],
///     sign: [u8; 32],
/// }
/// impl_wipe!(Keys { encrypt, sign });
///
/// struct Login {
///     user: String,
///     password: String,
/// }
/// impl_wipe!(Login { user, password });
///
/// let keys = Secret::from(Keys { encrypt: [1; 32], sign: [2; 32] });
/// let login = Secret::from(Login { user: "ada".into(), password: "hunter2".into() });
///
/// // `Keys` gets what a bare key gets.
/// let bare = Secret::from([0u8; 32]);
/// assert_eq!(keys.protection().fork_excluded, bare.protection().fork_excluded);
/// # #[cfg(all(unix, not(miri)))]
/// assert!(!login.protection().fork_excluded);
/// # let _ = login;
/// ```
///
/// In the child such a struct has zero in every field, which is also
/// what it holds after `wipe`. A type whose own code cannot cope with
/// that should not be given this macro: write its [`Wipe`] by hand and
/// it is inherited whole.
///
/// The macro is for structs without type parameters. For anything else
/// implement [`Wipe`] by hand.
#[macro_export]
macro_rules! impl_wipe {
    ($name:ident { $($field:tt),+ $(,)? }) => {
        $crate::impl_wipe!(@fields $name $($field)+);
    };
    ($name:ident ( $($field:tt),+ $(,)? )) => {
        $crate::impl_wipe!(@fields $name $($field)+);
    };
    (@fields $name:ident $($field:tt)+) => {
        impl $crate::Wipe for $name {
            const ZERO_VALID: $crate::__private::ZeroValid =
                $crate::__private::ZeroValid::__all(&[
                    $($crate::__private::ZeroValid::__field::<$name, _>(|value| &value.$field)),+
                ]);

            fn wipe(&mut self) {
                // Never called. It builds the struct from the listed
                // fields, so the compiler names a field that is missing
                // or listed twice, now or when one is added later.
                #[allow(unreachable_code, clippy::diverging_sub_expression)]
                let _ = || -> $name {
                    $name { $($field: ::core::unreachable!()),+ }
                };
                $($crate::Wipe::wipe(&mut self.$field);)+
            }
        }
    };
}

/// A value that can overwrite its own contents.
///
/// [`Secret`](crate::Secret) calls `wipe` before it drops the value, which
/// is how data the value owns elsewhere (the buffer of a `String` or a
/// `Vec`) gets cleared. The secret's own storage is zeroed afterwards
/// whatever `wipe` did, so a type made only of plain fields is covered
/// even if its `wipe` misses one.
///
/// The crate implements `Wipe` for the integer and float types, `bool`,
/// `char`, arrays, slices, `str`, `String`, `Vec`, `Box`, `Option` and
/// small tuples. For a struct of your own,
/// [`impl_wipe!`](crate::impl_wipe) writes it from the list of fields:
///
/// ```
/// use vault_lib::{impl_wipe, Secret};
///
/// struct Login {
///     user: String,
///     password: String,
/// }
///
/// impl_wipe!(Login { user, password });
///
/// let login = Secret::from(Login { user: "ada".into(), password: "hunter2".into() });
/// # let _ = login;
/// ```
///
/// Or write it by hand, for an enum, a type with parameters, or a type
/// that needs to do more than wipe each field:
///
/// ```
/// use vault_lib::Wipe;
///
/// enum Credential {
///     Token(String),
///     Key([u8; 32]),
/// }
///
/// impl Wipe for Credential {
///     fn wipe(&mut self) {
///         match self {
///             Credential::Token(token) => token.wipe(),
///             Credential::Key(key) => key.wipe(),
///         }
///     }
/// }
/// ```
///
/// After `wipe` the value must still be valid to use and to drop.
pub trait Wipe {
    /// Overwrite the contents.
    fn wipe(&mut self);

    /// Whether a value made of all-zero bytes is a valid value of this
    /// type that is safe to drop. Secrets of such types can live in memory
    /// the operating system zeroes in a forked child. The crate's own
    /// implementations for plain data set it, and `impl_wipe!` works it
    /// out for a struct from its fields.
    #[doc(hidden)]
    const ZERO_VALID: ZeroValid = ZeroValid(false);

    /// Wipe a run of values. The plain types override this to clear the
    /// whole run at once.
    #[doc(hidden)]
    #[inline]
    fn wipe_slice(slice: &mut [Self])
    where
        Self: Sized,
    {
        for item in slice {
            item.wipe();
        }
    }
}

/// Overwrite `len` bytes at `ptr` with zeros.
///
/// Every write is volatile, so the compiler has to emit it even when
/// nothing reads the memory again. The middle of the range is written a
/// machine word at a time.
///
/// # Safety
///
/// `ptr` must be valid for writes of `len` bytes, and nothing may read
/// those bytes as a type for which zero is not a valid value.
pub(crate) unsafe fn zero_raw(ptr: *mut u8, len: usize) {
    const WORD: usize = size_of::<usize>();
    let mut at = ptr;
    let mut left = len;
    // `align_offset` may answer `usize::MAX`; the `min` then sends every
    // byte through the first loop.
    let head = at.align_offset(WORD).min(left);
    for _ in 0..head {
        // SAFETY: `at` is inside the range the caller vouched for.
        unsafe {
            at.write_volatile(0);
            at = at.add(1);
        }
    }
    left -= head;
    while left >= WORD {
        // SAFETY: `at` is word aligned here and `left` bytes remain.
        unsafe {
            at.cast::<usize>().write_volatile(0);
            at = at.add(WORD);
        }
        left -= WORD;
    }
    for _ in 0..left {
        // SAFETY: `at` is inside the range the caller vouched for.
        unsafe {
            at.write_volatile(0);
            at = at.add(1);
        }
    }
    compiler_fence(Ordering::SeqCst);
}

/// Overwrite a byte slice with zeros using volatile writes.
///
/// This is what the crate uses on its own storage. It is public for code
/// that has secret bytes in a buffer it does not want to hand over.
///
/// ```
/// let mut scratch = *b"temporary key material";
/// vault_lib::wipe_bytes(&mut scratch);
/// assert!(scratch.iter().all(|&b| b == 0));
/// ```
#[inline]
pub fn wipe_bytes(bytes: &mut [u8]) {
    // SAFETY: the slice is valid for writes and zero is a valid `u8`.
    unsafe { zero_raw(bytes.as_mut_ptr(), bytes.len()) }
}

macro_rules! wipe_plain {
    ($($ty:ty),* $(,)?) => {$(
        impl Wipe for $ty {
            const ZERO_VALID: ZeroValid = ZeroValid(true);

            #[inline]
            fn wipe(&mut self) {
                // SAFETY: `self` is valid for writes and all-zero is a
                // valid value of this type.
                unsafe { zero_raw((self as *mut $ty).cast::<u8>(), size_of::<$ty>()) }
            }

            #[inline]
            fn wipe_slice(slice: &mut [Self]) {
                // SAFETY: the slice is valid for writes and all-zero is a
                // valid value of every element.
                unsafe { zero_raw(slice.as_mut_ptr().cast::<u8>(), size_of_val(slice)) }
            }
        }
    )*};
}

wipe_plain!(u8, u16, u32, u64, u128, usize, i8, i16, i32, i64, i128, isize, f32, f64, bool, char);

impl Wipe for () {
    const ZERO_VALID: ZeroValid = ZeroValid(true);

    #[inline]
    fn wipe(&mut self) {}
}

impl<T: ?Sized> Wipe for PhantomData<T> {
    const ZERO_VALID: ZeroValid = ZeroValid(true);

    #[inline]
    fn wipe(&mut self) {}
}

impl<T: Wipe, const N: usize> Wipe for [T; N] {
    const ZERO_VALID: ZeroValid = T::ZERO_VALID;

    #[inline]
    fn wipe(&mut self) {
        T::wipe_slice(self);
    }
}

impl<T: Wipe> Wipe for [T] {
    const ZERO_VALID: ZeroValid = T::ZERO_VALID;

    #[inline]
    fn wipe(&mut self) {
        T::wipe_slice(self);
    }
}

impl Wipe for str {
    const ZERO_VALID: ZeroValid = ZeroValid(true);

    #[inline]
    fn wipe(&mut self) {
        // SAFETY: a run of zero bytes is valid UTF-8.
        unsafe { self.as_bytes_mut() }.wipe();
    }
}

/// Wipes the elements, empties the vector, then clears the spare capacity.
impl<T: Wipe> Wipe for Vec<T> {
    fn wipe(&mut self) {
        T::wipe_slice(self.as_mut_slice());
        self.clear();
        let bytes = self.capacity().saturating_mul(size_of::<T>());
        // SAFETY: the vector owns `capacity` elements' worth of memory and
        // holds no live element after `clear`.
        unsafe { zero_raw(self.as_mut_ptr().cast::<u8>(), bytes) }
    }
}

/// Clears the whole buffer, spare capacity included, and leaves the
/// string empty.
impl Wipe for String {
    #[inline]
    fn wipe(&mut self) {
        // SAFETY: the vector is left empty, which is valid UTF-8.
        unsafe { self.as_mut_vec() }.wipe();
    }
}

impl<T: Wipe + ?Sized> Wipe for Box<T> {
    #[inline]
    fn wipe(&mut self) {
        (**self).wipe();
    }
}

/// Wipes the value if there is one and leaves `None`.
impl<T: Wipe> Wipe for Option<T> {
    fn wipe(&mut self) {
        if let Some(value) = self {
            value.wipe();
        }
        drop(self.take());
        // SAFETY: `self` holds `None`, which owns nothing, so its bytes
        // can be overwritten and a fresh `None` written without a drop.
        unsafe {
            zero_raw((self as *mut Self).cast::<u8>(), size_of::<Self>());
            (self as *mut Self).write(None);
        }
    }
}

macro_rules! wipe_tuple {
    ($($name:ident),+) => {
        impl<$($name: Wipe),+> Wipe for ($($name,)+) {
            const ZERO_VALID: ZeroValid = ZeroValid($($name::ZERO_VALID.0)&&+);

            #[allow(non_snake_case)]
            fn wipe(&mut self) {
                let ($($name,)+) = self;
                $($name.wipe();)+
            }
        }
    };
}

wipe_tuple!(A);
wipe_tuple!(A, B);
wipe_tuple!(A, B, C);
wipe_tuple!(A, B, C, D);

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn test_zero_raw_every_offset_and_length_zeroes_only_the_range() {
        for start in 0..17 {
            for len in 0..40 {
                let mut buf = [0xAAu8; 64];
                // SAFETY: `start + len` is at most 56, inside the buffer.
                unsafe { zero_raw(buf.as_mut_ptr().add(start), len) };
                for (i, &b) in buf.iter().enumerate() {
                    let inside = i >= start && i < start + len;
                    assert_eq!(b == 0, inside, "start {start} len {len} byte {i}");
                }
            }
        }
    }

    #[test]
    fn test_wipe_integers_and_floats_become_zero() {
        let mut a = 0xDEAD_BEEFu32;
        a.wipe();
        assert_eq!(a, 0);
        let mut b = -7i128;
        b.wipe();
        assert_eq!(b, 0);
        let mut c = 3.5f64;
        c.wipe();
        assert_eq!(c.to_bits(), 0);
        let mut d = true;
        d.wipe();
        assert!(!d);
        let mut e = 'x';
        e.wipe();
        assert_eq!(e, '\0');
    }

    #[test]
    fn test_wipe_array_and_slice_become_zero() {
        let mut a = [9u16; 33];
        a.wipe();
        assert!(a.iter().all(|&x| x == 0));
        let mut v = vec![7u64; 5];
        v[1..4].wipe();
        assert_eq!(v, [7, 0, 0, 0, 7]);
    }

    #[test]
    fn test_wipe_str_keeps_length_and_is_all_nul() {
        let mut s = String::from("correct horse");
        s.as_mut_str().wipe();
        assert_eq!(s.len(), 13);
        assert!(s.bytes().all(|b| b == 0));
    }

    #[test]
    fn test_wipe_string_clears_spare_capacity_and_empties() {
        let mut s = String::with_capacity(64);
        s.push_str("battery staple");
        let cap = s.capacity();
        s.wipe();
        assert!(s.is_empty());
        assert_eq!(s.capacity(), cap);
        // SAFETY: nothing is pushed through the vector, so it stays valid
        // UTF-8.
        let ptr = unsafe { s.as_mut_vec() }.as_ptr();
        // SAFETY: the string owns `cap` bytes at `ptr`, and `wipe` wrote
        // every one of them.
        let all = unsafe { core::slice::from_raw_parts(ptr, cap) };
        assert!(all.iter().all(|&b| b == 0));
    }

    #[test]
    fn test_wipe_vec_of_strings_wipes_each_element() {
        let mut v = vec![String::from("a"), String::from("b")];
        v.wipe();
        assert!(v.is_empty());
    }

    #[test]
    fn test_wipe_option_leaves_none() {
        let mut o = Some([5u8; 16]);
        o.wipe();
        assert!(o.is_none());
        let mut s = Some(String::from("x"));
        s.wipe();
        assert!(s.is_none());
        let mut n: Option<u8> = None;
        n.wipe();
        assert!(n.is_none());
    }

    #[test]
    fn test_wipe_tuple_and_box_reach_every_part() {
        let mut t = (1u8, [2u8; 4], String::from("z"));
        t.wipe();
        assert_eq!(t.0, 0);
        assert_eq!(t.1, [0; 4]);
        assert!(t.2.is_empty());
        let mut b = Box::new([1u32; 8]);
        b.wipe();
        assert_eq!(*b, [0; 8]);
    }

    #[test]
    fn test_wipe_bytes_empty_slice_is_fine() {
        let mut empty: [u8; 0] = [];
        wipe_bytes(&mut empty);
    }
}
