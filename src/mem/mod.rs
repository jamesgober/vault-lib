//! Owned storage for one secret value.
//!
//! [`SecureBox`] is the only place a secret's bytes live. It takes its
//! memory from the protected pool when there is one and from the global
//! allocator otherwise, moves the value in, and on drop wipes the value,
//! runs its destructor, zeroes the storage and gives the memory back.
//! The containers above it are safe code.

#[cfg(feature = "std")]
pub(crate) mod pool;
#[cfg(feature = "std")]
pub(crate) mod seal;

use alloc::alloc::{alloc as heap_alloc, dealloc as heap_dealloc, handle_alloc_error, Layout};
#[cfg(not(feature = "std"))]
use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::marker::PhantomData;
use core::mem::{align_of, align_of_val, size_of, size_of_val, MaybeUninit};
use core::ptr::{self, NonNull};

use crate::wipe::{zero_raw, Wipe};
use crate::{Error, Protection};

/// Where a block came from: 0 for the global allocator (or no memory at
/// all, for a zero-sized value), otherwise the pool chunk's id plus one.
type Origin = u32;

/// What a value on the heap gets from the system: nothing, except that a
/// system without `fork` has no child to inherit it.
pub(crate) const HEAP: Protection = Protection {
    locked: false,
    dump_excluded: false,
    fork_excluded: !cfg!(unix),
    guard_pages: false,
};

/// How a value is to be stored.
///
/// The type is `pub` for the same reason [`SecureBox`] is.
#[allow(unreachable_pub)]
#[derive(Debug, Clone, Copy)]
pub struct How {
    /// The memory is locked, or the store fails.
    pub(crate) strict: bool,
    /// The value gets pages of its own, so their access can be changed
    /// without touching another secret. Only the pool can do that, and
    /// it needs `std`.
    #[cfg_attr(not(feature = "std"), allow(dead_code))]
    pub(crate) alone: bool,
}

impl How {
    /// Take every protection on offer and carry on without the rest.
    pub(crate) const PLAIN: Self = Self {
        strict: false,
        alone: false,
    };
    /// Locked memory or nothing.
    pub(crate) const STRICT: Self = Self {
        strict: true,
        alone: false,
    };
    /// Pages of its own.
    #[cfg(feature = "std")]
    pub(crate) const ALONE: Self = Self {
        strict: false,
        alone: true,
    };
}

/// Get `size` bytes aligned to `align`.
///
/// With `how.strict` the memory is locked or the call fails. A
/// zero-sized request needs no memory.
fn acquire(
    size: usize,
    align: usize,
    how: How,
    zeroable: bool,
) -> Result<(NonNull<u8>, Origin), Error> {
    let strict = how.strict;
    if size == 0 {
        // Nothing to lock, but a strict request still fails where nothing
        // could be, so that success always means "locked".
        if strict && !Protection::supported().locked {
            return Err(Error::LockUnsupported);
        }
        // A well-aligned dangling pointer, as `NonNull::dangling` gives.
        // SAFETY: an alignment is never zero, so neither is the address.
        let dangling = unsafe { NonNull::new_unchecked(ptr::null_mut::<u8>().wrapping_add(align)) };
        return Ok((dangling, 0));
    }
    #[cfg(feature = "std")]
    {
        if let Some(lease) = pool::alloc(size, align, how, zeroable)? {
            return Ok((lease.ptr, lease.chunk + 1));
        }
    }
    #[cfg(not(feature = "std"))]
    {
        let _ = zeroable;
        if strict {
            return Err(Error::LockUnsupported);
        }
    }
    // SAFETY: `size` is not zero, and `size` and `align` come from a
    // value or a `Vec` that exists, so they form a valid layout.
    let layout = unsafe { Layout::from_size_align_unchecked(size, align) };
    // SAFETY: the layout has a non-zero size.
    let raw = unsafe { heap_alloc(layout) };
    match NonNull::new(raw) {
        Some(ptr) => Ok((ptr, 0)),
        None => handle_alloc_error(layout),
    }
}

/// Copy `size` bytes from one block to another.
///
/// A copy of nothing is skipped and not handed to the copy routine. An
/// empty value lives at a placeholder address in a page that is not
/// mapped, and a copy routine that so much as looks at that address
/// pays for a failed lookup every time: about 70 ns measured on Windows,
/// three times what storing a 32-byte secret costs.
///
/// # Safety
///
/// As for [`ptr::copy_nonoverlapping`] over `size` bytes.
#[inline(always)]
unsafe fn move_bytes(from: *const u8, to: *mut u8, size: usize) {
    if size != 0 {
        // SAFETY: the caller vouches for both blocks.
        unsafe { ptr::copy_nonoverlapping(from, to, size) };
    }
}

/// Give back memory from [`acquire`]. The caller has already zeroed it.
///
/// # Safety
///
/// `ptr`, `size`, `align` and `origin` must be what [`acquire`] returned
/// and was called with, and the memory must not be used again.
unsafe fn release(ptr: *mut u8, size: usize, align: usize, origin: Origin) {
    #[cfg(test)]
    spy::record(ptr, size);
    if size == 0 {
        return;
    }
    if origin == 0 {
        // SAFETY: the block came from the global allocator with this
        // size and alignment.
        unsafe { heap_dealloc(ptr, Layout::from_size_align_unchecked(size, align)) };
    } else {
        #[cfg(feature = "std")]
        // SAFETY: a non-zero origin is a pool chunk id plus one, and the
        // block is the one the pool handed out for it.
        unsafe {
            pool::free(origin - 1, ptr, size);
        }
    }
}

/// Move the `size` bytes of a stored value into a new block acquired as
/// `how` asks, then zero the old block and give it back.
///
/// On failure nothing has been touched and the value is where it was.
///
/// # Safety
///
/// `old`, `size`, `align` and `origin` must describe a block from
/// [`acquire`] that holds a live value of that size and alignment. On
/// success the value lives at the returned pointer, and the old block
/// must not be used or released again.
#[cfg(feature = "std")]
unsafe fn relocate(
    old: *mut u8,
    size: usize,
    align: usize,
    origin: Origin,
    how: How,
    zeroable: bool,
) -> Result<(NonNull<u8>, Origin), Error> {
    let (raw, new_origin) = acquire(size, align, how, zeroable)?;
    // SAFETY: the old block holds `size` bytes and the new one has room
    // for them; they are different blocks. Once the bytes are copied the
    // old block holds no live value, so it is zeroed and returned.
    unsafe {
        move_bytes(old, raw.as_ptr(), size);
        zero_raw(old, size);
        release(old, size, align, origin);
    }
    Ok((raw, new_origin))
}

/// An owned value in protected memory. Wiped and zeroed on drop.
///
/// The type is `pub` only because it appears in the sealed trait behind
/// `IntoSecret`; the module is private, so it cannot be named outside
/// the crate.
#[allow(unreachable_pub, missing_debug_implementations)]
pub struct SecureBox<T: ?Sized + Wipe> {
    ptr: NonNull<T>,
    origin: Origin,
    _owns: PhantomData<T>,
}

// SAFETY: a `SecureBox` owns its value like a `Box` does; the pool it
// may point into is safe to use from any thread.
unsafe impl<T: ?Sized + Wipe + Send> Send for SecureBox<T> {}
// SAFETY: shared access only hands out `&T`.
unsafe impl<T: ?Sized + Wipe + Sync> Sync for SecureBox<T> {}

impl<T: Wipe> SecureBox<T> {
    /// Move `value` into protected memory.
    ///
    /// The argument's own bytes are zeroed once the value has been
    /// copied out of them. On failure the value is wiped and dropped.
    pub(crate) fn new(value: T, how: How) -> Result<Self, Error> {
        let mut slot = MaybeUninit::new(value);
        let size = size_of::<T>();
        match acquire(size, align_of::<T>(), how, T::ZERO_VALID.0) {
            Ok((raw, origin)) => {
                // SAFETY: `slot` holds a `T`, `raw` has room for one, and
                // the two do not overlap. After the copy `slot` is only
                // bytes, which are then zeroed.
                unsafe {
                    ptr::copy_nonoverlapping(slot.as_ptr().cast::<u8>(), raw.as_ptr(), size);
                    zero_raw(slot.as_mut_ptr().cast::<u8>(), size);
                }
                Ok(Self {
                    ptr: raw.cast::<T>(),
                    origin,
                    _owns: PhantomData,
                })
            }
            Err(error) => {
                // SAFETY: `slot` still holds the value. It is wiped,
                // dropped exactly once, and its bytes zeroed.
                unsafe {
                    let value = slot.assume_init_mut();
                    value.wipe();
                    ptr::drop_in_place(value);
                    zero_raw(slot.as_mut_ptr().cast::<u8>(), size);
                }
                Err(error)
            }
        }
    }
}

#[cfg(feature = "std")]
impl<T: Wipe> SecureBox<T> {
    /// Move the value into memory acquired as `how` asks, leaving
    /// nothing behind. On failure the value is wiped and dropped.
    pub(crate) fn rehome(self, how: How) -> Result<Self, Error> {
        let old = self.ptr.as_ptr().cast::<u8>();
        // SAFETY: the block is this box's own and holds its `T`. If the
        // call fails `self` is dropped as usual by the `?`.
        let (raw, origin) = unsafe {
            relocate(
                old,
                size_of::<T>(),
                align_of::<T>(),
                self.origin,
                how,
                T::ZERO_VALID.0,
            )
        }?;
        // The old block is gone, so the old box must not run its drop.
        core::mem::forget(self);
        Ok(Self {
            ptr: raw.cast::<T>(),
            origin,
            _owns: PhantomData,
        })
    }
}

#[cfg(feature = "std")]
impl<T: Wipe> SecureBox<[T]> {
    /// As [`SecureBox::rehome`], for a slice.
    pub(crate) fn rehome_slice(self, how: How) -> Result<Self, Error> {
        let len = self.get().len();
        let size = size_of_val(self.get());
        let old = self.ptr.as_ptr().cast::<u8>();
        // SAFETY: the block is this box's own and holds its `len`
        // elements. If the call fails `self` is dropped as usual.
        let (raw, origin) = unsafe {
            relocate(
                old,
                size,
                align_of::<T>(),
                self.origin,
                how,
                T::ZERO_VALID.0,
            )
        }?;
        // The old block is gone, so the old box must not run its drop.
        core::mem::forget(self);
        let ptr = ptr::slice_from_raw_parts_mut(raw.as_ptr().cast::<T>(), len);
        // SAFETY: `raw` is not null, so neither is the slice.
        let ptr = unsafe { NonNull::new_unchecked(ptr) };
        Ok(Self {
            ptr,
            origin,
            _owns: PhantomData,
        })
    }
}

#[cfg(feature = "std")]
impl SecureBox<str> {
    /// As [`SecureBox::rehome`], for text.
    pub(crate) fn rehome_str(self, how: How) -> Result<Self, Error> {
        self.into_bytes()
            .rehome_slice(how)
            .map(SecureBox::into_str_unchecked)
    }
}

impl<T: Wipe> SecureBox<T> {
    /// Move the value out of a box into protected memory, then zero the
    /// box's memory and free it.
    pub(crate) fn from_box(source: Box<T>, how: How) -> Result<Self, Error> {
        let size = size_of::<T>();
        let old = Box::into_raw(source);
        let got = acquire(size, align_of::<T>(), how, T::ZERO_VALID.0);
        // SAFETY: `old` points to the boxed value. On success it is moved
        // out bit for bit; on failure it is wiped and dropped in place.
        // Either way the box's memory then holds no live value, so it is
        // zeroed and freed as uninitialised memory.
        unsafe {
            let result = match got {
                Ok((raw, origin)) => {
                    move_bytes(old.cast::<u8>(), raw.as_ptr(), size);
                    Ok(Self {
                        ptr: raw.cast::<T>(),
                        origin,
                        _owns: PhantomData,
                    })
                }
                Err(error) => {
                    (*old).wipe();
                    ptr::drop_in_place(old);
                    Err(error)
                }
            };
            zero_raw(old.cast::<u8>(), size);
            drop(Box::from_raw(old.cast::<MaybeUninit<T>>()));
            result
        }
    }
}

impl<T: Wipe> SecureBox<[T]> {
    /// Move the elements of `source` into protected memory and wipe the
    /// vector's buffer, spare capacity included.
    pub(crate) fn from_vec(mut source: Vec<T>, how: How) -> Result<Self, Error> {
        let len = source.len();
        let size = size_of_val(source.as_slice());
        match acquire(size, align_of::<T>(), how, T::ZERO_VALID.0) {
            Ok((raw, origin)) => {
                // SAFETY: the elements are moved out bit for bit, the
                // vector is told it holds none, and its whole buffer is
                // then zeroed before it frees it.
                unsafe {
                    move_bytes(source.as_ptr().cast::<u8>(), raw.as_ptr(), size);
                    source.set_len(0);
                    zero_raw(
                        source.as_mut_ptr().cast::<u8>(),
                        source.capacity().saturating_mul(size_of::<T>()),
                    );
                }
                drop(source);
                let ptr = ptr::slice_from_raw_parts_mut(raw.as_ptr().cast::<T>(), len);
                // SAFETY: `raw` is not null, so neither is the slice.
                let ptr = unsafe { NonNull::new_unchecked(ptr) };
                Ok(Self {
                    ptr,
                    origin,
                    _owns: PhantomData,
                })
            }
            Err(error) => {
                source.wipe();
                Err(error)
            }
        }
    }

    /// Clone the elements of `source` into protected memory.
    pub(crate) fn from_slice(source: &[T], how: How) -> Result<Self, Error>
    where
        T: Clone,
    {
        /// Drops the elements written so far if a `clone` panics, and
        /// gives the memory back.
        struct Partial<T> {
            raw: NonNull<u8>,
            done: usize,
            size: usize,
            origin: Origin,
            _elem: PhantomData<T>,
        }
        impl<T> Drop for Partial<T> {
            fn drop(&mut self) {
                // SAFETY: the first `done` elements were written and are
                // dropped once; the block is then zeroed and returned.
                unsafe {
                    let first = self.raw.as_ptr().cast::<T>();
                    ptr::drop_in_place(ptr::slice_from_raw_parts_mut(first, self.done));
                    zero_raw(self.raw.as_ptr(), self.size);
                    release(self.raw.as_ptr(), self.size, align_of::<T>(), self.origin);
                }
            }
        }

        let size = size_of_val(source);
        let (raw, origin) = acquire(size, align_of::<T>(), how, T::ZERO_VALID.0)?;
        let mut partial = Partial::<T> {
            raw,
            done: 0,
            size,
            origin,
            _elem: PhantomData,
        };
        for (index, item) in source.iter().enumerate() {
            // SAFETY: the block has room for `source.len()` elements and
            // slot `index` has not been written yet.
            unsafe { raw.as_ptr().cast::<T>().add(index).write(item.clone()) };
            partial.done = index + 1;
        }
        core::mem::forget(partial);
        let ptr = ptr::slice_from_raw_parts_mut(raw.as_ptr().cast::<T>(), source.len());
        // SAFETY: `raw` is not null, so neither is the slice.
        let ptr = unsafe { NonNull::new_unchecked(ptr) };
        Ok(Self {
            ptr,
            origin,
            _owns: PhantomData,
        })
    }
}

impl SecureBox<[u8]> {
    /// `len` zero bytes in protected memory.
    pub(crate) fn zeroed(len: usize, how: How) -> Result<Self, Error> {
        let (raw, origin) = acquire(len, 1, how, true)?;
        // Nothing to fill for an empty block; see `move_bytes` for why
        // that is not left to the fill routine.
        if len != 0 {
            // SAFETY: the block has `len` bytes. Pool memory is already
            // zero, heap memory is not.
            unsafe { ptr::write_bytes(raw.as_ptr(), 0, len) };
        }
        let ptr = ptr::slice_from_raw_parts_mut(raw.as_ptr(), len);
        // SAFETY: `raw` is not null, so neither is the slice.
        let ptr = unsafe { NonNull::new_unchecked(ptr) };
        Ok(Self {
            ptr,
            origin,
            _owns: PhantomData,
        })
    }

    /// Reinterpret as a string. The caller has checked the bytes are
    /// valid UTF-8.
    pub(crate) fn into_str_unchecked(self) -> SecureBox<str> {
        let this = core::mem::ManuallyDrop::new(self);
        let ptr = this.ptr.as_ptr() as *mut str;
        // SAFETY: same address, length and origin; `str` and `[u8]` have
        // the same layout.
        let ptr = unsafe { NonNull::new_unchecked(ptr) };
        SecureBox {
            ptr,
            origin: this.origin,
            _owns: PhantomData,
        }
    }
}

impl SecureBox<str> {
    /// Move the text of `source` into protected memory and wipe the
    /// string's buffer.
    pub(crate) fn from_string(source: String, how: How) -> Result<Self, Error> {
        SecureBox::<[u8]>::from_vec(source.into_bytes(), how).map(SecureBox::into_str_unchecked)
    }

    /// Reinterpret as bytes.
    pub(crate) fn into_bytes(self) -> SecureBox<[u8]> {
        let this = core::mem::ManuallyDrop::new(self);
        let ptr = this.ptr.as_ptr() as *mut [u8];
        // SAFETY: same address, length and origin; `str` and `[u8]` have
        // the same layout.
        let ptr = unsafe { NonNull::new_unchecked(ptr) };
        SecureBox {
            ptr,
            origin: this.origin,
            _owns: PhantomData,
        }
    }

    /// Copy `source` into protected memory.
    pub(crate) fn from_str(source: &str, how: How) -> Result<Self, Error> {
        SecureBox::<[u8]>::from_slice(source.as_bytes(), how).map(SecureBox::into_str_unchecked)
    }
}

impl<T: ?Sized + Wipe> SecureBox<T> {
    /// The value.
    #[inline]
    pub(crate) fn get(&self) -> &T {
        // SAFETY: `ptr` points to a live, initialised `T` this box owns.
        unsafe { self.ptr.as_ref() }
    }

    /// The value, mutably.
    #[inline]
    pub(crate) fn get_mut(&mut self) -> &mut T {
        // SAFETY: as for `get`, and `&mut self` makes the access unique.
        unsafe { self.ptr.as_mut() }
    }

    /// What the operating system did for this value's memory.
    pub(crate) fn protection(&self) -> Protection {
        if size_of_val(self.get()) == 0 {
            // No bytes exist, so nothing the platform offers was left out.
            return Protection::supported();
        }
        if self.origin == 0 {
            return HEAP;
        }
        #[cfg(feature = "std")]
        {
            pool::protection(self.origin - 1)
        }
        #[cfg(not(feature = "std"))]
        {
            HEAP
        }
    }
}

#[cfg(feature = "std")]
impl<T: ?Sized + Wipe> SecureBox<T> {
    /// Change the access of the pages the value lives in.
    ///
    /// Works for a value stored with [`How::ALONE`], which has its pages
    /// to itself; `false` for any other and where the system refuses. A
    /// value with no bytes has no pages, and that counts as done.
    ///
    /// # Safety
    ///
    /// Until access is given back, the value must not be reached in a
    /// way the new access forbids: not at all under
    /// [`Access::None`](crate::sys::Access), and not written under
    /// `Read`. That includes dropping the box.
    pub(crate) unsafe fn set_access(&self, access: crate::sys::Access) -> bool {
        // SAFETY: a `SecureBox` always points at a live value; taking
        // its size reads the pointer's own length, not the value.
        if unsafe { size_of_val::<T>(self.ptr.as_ref()) } == 0 {
            return true;
        }
        if self.origin == 0 {
            return false;
        }
        // SAFETY: the origin names the chunk this box's block came from
        // and still owns; the caller vouches for how the value is used.
        unsafe { pool::protect(self.origin - 1, access) }
    }

    /// Give the value's pages full access again, to stay that way, and
    /// lock them again where taking access away undid the lock.
    ///
    /// For a value stored with [`How::ALONE`]; `false` for any other
    /// and where the system refuses to open the pages.
    pub(crate) fn reopen(&self) -> bool {
        // SAFETY: a `SecureBox` always points at a live value; taking
        // its size reads the pointer's own length, not the value.
        if unsafe { size_of_val::<T>(self.ptr.as_ref()) } == 0 {
            return true;
        }
        if self.origin == 0 {
            return false;
        }
        // SAFETY: the origin names the chunk this box's block came from
        // and still owns, and full access forbids nothing.
        unsafe { pool::reopen(self.origin - 1) }
    }
}

impl<T: ?Sized + Wipe> Drop for SecureBox<T> {
    fn drop(&mut self) {
        /// Zeroes and returns the memory even if `wipe` or the value's
        /// destructor panics.
        struct Finish {
            raw: *mut u8,
            size: usize,
            align: usize,
            origin: Origin,
        }
        impl Drop for Finish {
            fn drop(&mut self) {
                // SAFETY: the value is gone, so the block is plain
                // bytes owned by this box, returned exactly once.
                unsafe {
                    zero_raw(self.raw, self.size);
                    release(self.raw, self.size, self.align, self.origin);
                }
            }
        }

        let value = self.ptr.as_ptr();
        // SAFETY: `value` points to the live `T` this box owns. It is
        // wiped, then dropped once; `finish` deals with the bytes.
        unsafe {
            let _finish = Finish {
                raw: value.cast::<u8>(),
                size: size_of_val(&*value),
                align: align_of_val(&*value),
                origin: self.origin,
            };
            (*value).wipe();
            ptr::drop_in_place(value);
        }
    }
}

/// Lets tests see a block's bytes at the moment it is given back.
#[cfg(test)]
pub(crate) mod spy {
    use alloc::vec::Vec;
    use core::cell::RefCell;

    std::thread_local! {
        static LAST: RefCell<Option<Vec<u8>>> = const { RefCell::new(None) };
    }

    pub(super) fn record(ptr: *mut u8, size: usize) {
        // SAFETY: `release` is called with a block that is still owned
        // and readable.
        let bytes = unsafe { core::slice::from_raw_parts(ptr, size) }.to_vec();
        LAST.with(|last| *last.borrow_mut() = Some(bytes));
    }

    /// The bytes of the block this thread released last.
    pub(crate) fn take() -> Option<Vec<u8>> {
        LAST.with(|last| last.borrow_mut().take())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;
    use alloc::vec;

    #[test]
    fn test_secure_box_new_holds_the_value() {
        let boxed = SecureBox::new([7u8; 32], How::PLAIN).unwrap();
        assert_eq!(boxed.get(), &[7u8; 32]);
    }

    #[test]
    fn test_secure_box_drop_zeroes_the_block() {
        let boxed = SecureBox::new([0xABu8; 48], How::PLAIN).unwrap();
        drop(boxed);
        let released = spy::take().unwrap();
        assert_eq!(released.len(), 48);
        assert!(released.iter().all(|&b| b == 0));
    }

    #[test]
    fn test_secure_box_from_vec_moves_elements_and_keeps_order() {
        let boxed = SecureBox::from_vec(vec![1u32, 2, 3, 4], How::PLAIN).unwrap();
        assert_eq!(boxed.get(), &[1, 2, 3, 4]);
        drop(boxed);
        assert!(spy::take().unwrap().iter().all(|&b| b == 0));
    }

    #[test]
    fn test_secure_box_from_vec_runs_element_destructors_once() {
        let boxed =
            SecureBox::from_vec(vec!["a".to_string(), "b".to_string()], How::PLAIN).unwrap();
        assert_eq!(boxed.get().len(), 2);
        assert_eq!(boxed.get()[1], "b");
    }

    #[test]
    fn test_secure_box_from_slice_clones() {
        let source = ["x".to_string(), "y".to_string()];
        let boxed = SecureBox::from_slice(&source, How::PLAIN).unwrap();
        assert_eq!(boxed.get(), &source);
    }

    #[test]
    fn test_secure_box_str_round_trip() {
        let boxed = SecureBox::from_string("pässword".to_string(), How::PLAIN).unwrap();
        assert_eq!(boxed.get(), "pässword");
        let copied = SecureBox::from_str("abc", How::PLAIN).unwrap();
        assert_eq!(copied.get(), "abc");
    }

    #[test]
    fn test_secure_box_zero_sized_values_need_no_memory() {
        let unit = SecureBox::new((), How::PLAIN).unwrap();
        assert_eq!(unit.get(), &());
        let empty = SecureBox::from_vec(Vec::<u64>::new(), How::PLAIN).unwrap();
        assert_eq!(empty.get().len(), 0);
        // Strict succeeds for an empty value only where locking exists.
        let strict = SecureBox::<[u8]>::zeroed(0, How::STRICT);
        assert_eq!(strict.is_ok(), Protection::supported().locked);
        assert_eq!(unit.protection(), Protection::supported());
    }

    #[test]
    fn test_secure_box_zeroed_is_all_zero() {
        let boxed = SecureBox::<[u8]>::zeroed(100, How::PLAIN).unwrap();
        assert!(boxed.get().iter().all(|&b| b == 0));
    }

    #[test]
    fn test_secure_box_get_mut_writes_through() {
        let mut boxed = SecureBox::new(5u64, How::PLAIN).unwrap();
        *boxed.get_mut() = 9;
        assert_eq!(*boxed.get(), 9);
    }

    #[test]
    fn test_secure_box_high_alignment_is_respected() {
        #[repr(align(64))]
        struct Aligned([u8; 64]);
        impl Wipe for Aligned {
            fn wipe(&mut self) {
                self.0.wipe();
            }
        }
        let boxed = SecureBox::new(Aligned([1; 64]), How::PLAIN).unwrap();
        assert_eq!(boxed.get() as *const Aligned as usize % 64, 0);
    }

    #[cfg(feature = "std")]
    #[test]
    fn test_secure_box_large_value_gets_its_own_mapping() {
        let big = SecureBox::<[u8]>::zeroed(100_000, How::PLAIN).unwrap();
        if crate::Protection::supported().guard_pages {
            assert!(pool::chunk_count() > 0);
            assert!(big.protection().guard_pages);
        }
        assert_eq!(big.get().len(), 100_000);
    }

    #[cfg(feature = "std")]
    #[test]
    fn test_secure_box_rehome_moves_the_value_and_zeroes_where_it_was() {
        let boxed = SecureBox::new([0xABu8; 48], How::PLAIN).unwrap();
        let before = boxed.get().as_ptr();
        let _ = spy::take();
        let moved = boxed.rehome(How::ALONE).unwrap();
        // The block the value left was given back, all zero.
        let released = spy::take().unwrap();
        assert_eq!(released.len(), 48);
        assert!(released.iter().all(|&b| b == 0));
        assert_eq!(moved.get(), &[0xABu8; 48]);
        if crate::Protection::supported().guard_pages {
            assert_ne!(moved.get().as_ptr(), before);
        }
        drop(moved);
        assert!(spy::take().unwrap().iter().all(|&b| b == 0));
    }

    #[cfg(feature = "std")]
    #[test]
    fn test_secure_box_rehome_keeps_slices_and_text_whole() {
        let numbers = SecureBox::from_vec(vec![1u32, 2, 3, 4, 5], How::PLAIN).unwrap();
        let numbers = numbers.rehome_slice(How::ALONE).unwrap();
        assert_eq!(numbers.get(), &[1, 2, 3, 4, 5]);
        let text = SecureBox::from_str("pässword", How::PLAIN).unwrap();
        let text = text.rehome_str(How::ALONE).unwrap();
        assert_eq!(text.get(), "pässword");
        let back = text.rehome_str(How::PLAIN).unwrap();
        assert_eq!(back.get(), "pässword");
        let empty = SecureBox::<[u8]>::zeroed(0, How::PLAIN).unwrap();
        assert_eq!(empty.rehome_slice(How::ALONE).unwrap().get().len(), 0);
    }

    #[cfg(feature = "std")]
    #[test]
    fn test_secure_box_rehome_runs_no_destructor() {
        use core::sync::atomic::{AtomicUsize, Ordering};
        static DROPS: AtomicUsize = AtomicUsize::new(0);
        struct Counted(u64);
        impl Wipe for Counted {
            fn wipe(&mut self) {
                self.0 = 0;
            }
        }
        impl Drop for Counted {
            fn drop(&mut self) {
                let _ = DROPS.fetch_add(1, Ordering::SeqCst);
            }
        }
        let boxed = SecureBox::new(Counted(7), How::PLAIN).unwrap();
        let moved = boxed.rehome(How::ALONE).unwrap();
        assert_eq!(DROPS.load(Ordering::SeqCst), 0);
        assert_eq!(moved.get().0, 7);
        drop(moved);
        assert_eq!(DROPS.load(Ordering::SeqCst), 1);
    }

    #[cfg(feature = "std")]
    #[test]
    fn test_secure_box_reopen_needs_pages_of_its_own() {
        let shared = SecureBox::new([1u8; 16], How::PLAIN).unwrap();
        assert!(!shared.reopen());
        let alone = SecureBox::new([1u8; 16], How::ALONE).unwrap();
        assert_eq!(alone.reopen(), crate::Protection::supported().guard_pages);
        assert_eq!(alone.get(), &[1u8; 16]);
        let nothing = SecureBox::new((), How::ALONE).unwrap();
        assert!(nothing.reopen());
    }
}
