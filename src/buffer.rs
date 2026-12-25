//! Secret bytes that can grow.

use core::fmt;

use crate::ct::constant_time_eq;
use crate::secret::{ExposeSecret, ExposeSecretMut, SecretBytes, SecretString};
use crate::wipe::wipe_bytes;
use crate::{Error, Protection};

/// The smallest block a buffer asks for once it holds anything.
const FIRST: usize = 32;

/// Secret bytes that can grow, for a secret whose length is not known
/// when it starts to arrive: a password typed one key at a time, a key
/// file read from disk, a token put together from parts.
///
/// A `Vec<u8>` or a `String` that outgrows its buffer copies the bytes
/// to a bigger one and frees the old one as it is, with the secret
/// still in it. A `SecretBuffer` grows by moving to a bigger block of
/// protected memory and zeroing the block it left, so the secret is
/// only ever in one place. Bytes that are removed are zeroed as well.
///
/// When the secret is complete, [`into_bytes`](Self::into_bytes) or
/// [`into_string`](Self::into_string) turns the buffer into an ordinary
/// [`SecretBytes`] or [`SecretString`].
///
/// ```
/// use vault_lib::{ExposeSecret, SecretBuffer};
///
/// let mut password = SecretBuffer::new();
/// for key in ['h', 'u', 'n', 't', 'e', 'r', '2'] {
///     password.push_char(key);
/// }
/// assert_eq!(password.len(), 7);
///
/// let password = password.into_string()?;
/// assert_eq!(password.expose_secret(), "hunter2");
/// # Ok::<(), vault_lib::Error>(())
/// ```
///
/// Like a [`Secret`](crate::Secret), a buffer prints as `[REDACTED]`,
/// cannot be compared with `==`, and is wiped when it is dropped. What
/// it cannot do is clean up after whatever handed it the bytes: a `&str`
/// passed to [`push_str`](Self::push_str) is still where it was.
pub struct SecretBuffer {
    /// As many bytes as the buffer has room for. Those past `len` are
    /// zero.
    store: SecretBytes,
    len: usize,
}

/// A buffer cannot be longer than `isize::MAX` bytes, the same limit a
/// `Vec` has.
#[cold]
#[inline(never)]
fn too_long() -> ! {
    panic!("a SecretBuffer cannot hold that many bytes")
}

impl SecretBuffer {
    /// An empty buffer. It takes no memory until something is added.
    ///
    /// ```
    /// use vault_lib::SecretBuffer;
    ///
    /// let buffer = SecretBuffer::new();
    /// assert!(buffer.is_empty());
    /// assert_eq!(buffer.capacity(), 0);
    /// ```
    #[must_use]
    pub fn new() -> Self {
        Self::with_capacity(0)
    }

    /// An empty buffer with room for `capacity` bytes, so that it does
    /// not have to move while that many are added.
    ///
    /// ```
    /// use vault_lib::SecretBuffer;
    ///
    /// let mut key = SecretBuffer::with_capacity(32);
    /// key.extend_from_slice(&[7u8; 32]);
    /// assert_eq!(key.capacity(), 32);
    /// ```
    #[must_use]
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            store: SecretBytes::zeroed(capacity),
            len: 0,
        }
    }

    /// How many bytes the buffer holds.
    #[must_use]
    pub fn len(&self) -> usize {
        self.len
    }

    /// Whether the buffer holds no bytes.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// How many bytes the buffer can hold before it has to move.
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.store.expose_secret().len()
    }

    /// Make room for `additional` more bytes. If the buffer has to move
    /// for that, the block it leaves is zeroed.
    ///
    /// # Panics
    ///
    /// If the buffer would be longer than `isize::MAX` bytes.
    ///
    /// ```
    /// use vault_lib::SecretBuffer;
    ///
    /// let mut buffer = SecretBuffer::new();
    /// buffer.reserve(100);
    /// assert!(buffer.capacity() >= 100);
    /// ```
    pub fn reserve(&mut self, additional: usize) {
        let needed = match self.len.checked_add(additional) {
            Some(needed) if needed <= isize::MAX as usize => needed,
            _ => too_long(),
        };
        let capacity = self.capacity();
        if needed <= capacity {
            return;
        }
        // Twice the size each time, so that adding a byte at a time
        // moves the secret a handful of times and not once per byte.
        let doubled = capacity.saturating_mul(2).min(isize::MAX as usize);
        let mut bigger = SecretBytes::zeroed(needed.max(doubled).max(FIRST));
        // An empty buffer has nothing to bring along, and a copy of
        // nothing from where an empty buffer lives is not free.
        if self.len != 0 {
            bigger.expose_secret_mut()[..self.len]
                .copy_from_slice(&self.store.expose_secret()[..self.len]);
        }
        // The old block is wiped and zeroed as it is dropped here.
        self.store = bigger;
    }

    /// Add one byte.
    ///
    /// ```
    /// use vault_lib::{ExposeSecret, SecretBuffer};
    ///
    /// let mut buffer = SecretBuffer::new();
    /// buffer.push(0x2A);
    /// assert_eq!(buffer.expose_secret(), &[0x2A]);
    /// ```
    pub fn push(&mut self, byte: u8) {
        self.reserve(1);
        self.store.expose_secret_mut()[self.len] = byte;
        self.len += 1;
    }

    /// Add a run of bytes.
    ///
    /// ```
    /// use vault_lib::{ExposeSecret, SecretBuffer};
    ///
    /// let mut token = SecretBuffer::new();
    /// token.extend_from_slice(b"abc");
    /// token.extend_from_slice(b"123");
    /// assert_eq!(token.expose_secret(), b"abc123");
    /// ```
    pub fn extend_from_slice(&mut self, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        self.reserve(bytes.len());
        let end = self.len + bytes.len();
        self.store.expose_secret_mut()[self.len..end].copy_from_slice(bytes);
        self.len = end;
    }

    /// Add text, as its UTF-8 bytes.
    ///
    /// ```
    /// use vault_lib::{ExposeSecret, SecretBuffer};
    ///
    /// let mut login = SecretBuffer::new();
    /// login.push_str("ada");
    /// login.push(b':');
    /// login.push_str("hunter2");
    /// assert_eq!(login.expose_secret(), b"ada:hunter2");
    /// ```
    pub fn push_str(&mut self, text: &str) {
        self.extend_from_slice(text.as_bytes());
    }

    /// Add one character, as its UTF-8 bytes. The character is encoded
    /// straight into the buffer, not into a scratch array on the stack.
    ///
    /// ```
    /// use vault_lib::SecretBuffer;
    ///
    /// let mut password = SecretBuffer::new();
    /// password.push_char('p');
    /// password.push_char('ä');
    /// assert_eq!(password.len(), 3);
    /// ```
    pub fn push_char(&mut self, character: char) {
        let _ = self.extend_with(character.len_utf8(), |room| {
            character.encode_utf8(room).len()
        });
    }

    /// Let `fill` write up to `room` more bytes straight into the
    /// buffer, and keep as many as it says it wrote.
    ///
    /// This is how to take bytes from a source that writes into a slice,
    /// such as a socket, a file or a random number generator, without
    /// their passing through a buffer of your own on the way. `fill` is
    /// given `room` zero bytes and returns how many of them, from the
    /// front, are now part of the secret. The rest are zeroed again.
    /// Returns what `fill` returned.
    ///
    /// # Panics
    ///
    /// If `fill` returns more than `room`, or the buffer would be longer
    /// than `isize::MAX` bytes.
    ///
    /// ```
    /// use vault_lib::{ExposeSecret, SecretBuffer};
    ///
    /// // Stands in for `socket.read(room)`.
    /// fn read(room: &mut [u8]) -> usize {
    ///     room[..5].copy_from_slice(b"s3cr3");
    ///     5
    /// }
    ///
    /// let mut secret = SecretBuffer::new();
    /// let got = secret.extend_with(64, read);
    /// assert_eq!(got, 5);
    /// assert_eq!(secret.expose_secret(), b"s3cr3");
    /// ```
    pub fn extend_with(&mut self, room: usize, fill: impl FnOnce(&mut [u8]) -> usize) -> usize {
        /// Zeroes what `fill` wrote and did not claim, which is all of
        /// it if `fill` panics.
        struct Tidy<'a> {
            spare: &'a mut [u8],
            kept: usize,
        }
        impl Drop for Tidy<'_> {
            fn drop(&mut self) {
                wipe_bytes(&mut self.spare[self.kept..]);
            }
        }

        self.reserve(room);
        let end = self.len + room;
        let mut tidy = Tidy {
            spare: &mut self.store.expose_secret_mut()[self.len..end],
            kept: 0,
        };
        let written = fill(tidy.spare);
        assert!(written <= room, "`fill` wrote more than it was given");
        tidy.kept = written;
        drop(tidy);
        self.len += written;
        written
    }

    /// Remove the last byte and return it. The place it was in is
    /// zeroed.
    ///
    /// ```
    /// use vault_lib::SecretBuffer;
    ///
    /// let mut buffer = SecretBuffer::new();
    /// buffer.extend_from_slice(b"ab");
    /// assert_eq!(buffer.pop(), Some(b'b'));
    /// assert_eq!(buffer.len(), 1);
    /// ```
    pub fn pop(&mut self) -> Option<u8> {
        let last = self.len.checked_sub(1)?;
        let byte = self.store.expose_secret()[last];
        self.truncate(last);
        Some(byte)
    }

    /// Remove the last character, for a buffer that holds text: what a
    /// backspace does to a password being typed. Returns `false`, and
    /// removes nothing, if the buffer is empty or does not end in a
    /// whole UTF-8 character.
    ///
    /// ```
    /// use vault_lib::{ExposeSecret, SecretBuffer};
    ///
    /// let mut password = SecretBuffer::new();
    /// password.push_str("hunter2ä");
    /// assert!(password.pop_char());
    /// assert_eq!(password.expose_secret(), b"hunter2");
    /// ```
    pub fn pop_char(&mut self) -> bool {
        let bytes = &self.store.expose_secret()[..self.len];
        // A character is at most four bytes, and starts at the last
        // byte that is not a continuation byte.
        let start = bytes
            .iter()
            .rposition(|byte| byte & 0b1100_0000 != 0b1000_0000);
        match start {
            Some(start) if core::str::from_utf8(&bytes[start..]).is_ok() => {
                self.truncate(start);
                true
            }
            _ => false,
        }
    }

    /// Keep the first `len` bytes and zero the rest. Nothing happens if
    /// the buffer is already that short.
    ///
    /// ```
    /// use vault_lib::{ExposeSecret, SecretBuffer};
    ///
    /// let mut buffer = SecretBuffer::new();
    /// buffer.extend_from_slice(b"abc123");
    /// buffer.truncate(3);
    /// assert_eq!(buffer.expose_secret(), b"abc");
    /// ```
    pub fn truncate(&mut self, len: usize) {
        if len < self.len {
            wipe_bytes(&mut self.store.expose_secret_mut()[len..self.len]);
            self.len = len;
        }
    }

    /// Remove and zero every byte. The buffer keeps its room.
    ///
    /// ```
    /// use vault_lib::SecretBuffer;
    ///
    /// let mut buffer = SecretBuffer::new();
    /// buffer.push_str("hunter2");
    /// buffer.clear();
    /// assert!(buffer.is_empty());
    /// ```
    pub fn clear(&mut self) {
        self.truncate(0);
    }

    /// Run `f` on the bytes.
    ///
    /// ```
    /// use vault_lib::SecretBuffer;
    ///
    /// let mut buffer = SecretBuffer::new();
    /// buffer.push_str("hunter2");
    /// assert_eq!(buffer.with(|bytes| bytes.len()), 7);
    /// ```
    pub fn with<R>(&self, f: impl FnOnce(&[u8]) -> R) -> R {
        f(self.expose_secret())
    }

    /// Compare with `candidate` without leaking where they differ
    /// through timing, as [`Secret::matches`](crate::Secret::matches)
    /// does.
    ///
    /// ```
    /// use vault_lib::SecretBuffer;
    ///
    /// let mut token = SecretBuffer::new();
    /// token.push_str("abc123");
    /// assert!(token.matches("abc123"));
    /// assert!(!token.matches("abc124"));
    /// ```
    #[must_use]
    pub fn matches(&self, candidate: impl AsRef<[u8]>) -> bool {
        constant_time_eq(self.expose_secret(), candidate.as_ref())
    }

    /// What the operating system did for the memory the buffer is in
    /// right now. A buffer that has not been given anything yet has no
    /// memory, and reports what a secret can get on this platform.
    #[must_use]
    pub fn protection(&self) -> Protection {
        self.store.protection()
    }

    /// Finish: the bytes as an ordinary [`SecretBytes`], exactly as long
    /// as what was added.
    ///
    /// A buffer that is full is handed over as it is. One with room to
    /// spare moves to a block of the right size first, and the block it
    /// leaves is zeroed.
    ///
    /// ```
    /// use vault_lib::{ExposeSecret, SecretBuffer};
    ///
    /// let mut key = SecretBuffer::new();
    /// key.extend_from_slice(&[7u8; 20]);
    /// let key = key.into_bytes();
    /// assert_eq!(key.expose_secret().len(), 20);
    /// ```
    #[must_use]
    pub fn into_bytes(self) -> SecretBytes {
        if self.len == self.capacity() {
            return self.store;
        }
        let mut exact = SecretBytes::zeroed(self.len);
        if self.len != 0 {
            exact
                .expose_secret_mut()
                .copy_from_slice(&self.store.expose_secret()[..self.len]);
        }
        exact
    }

    /// Finish: the bytes as a [`SecretString`].
    ///
    /// # Errors
    ///
    /// [`Error::InvalidUtf8`] if the bytes are not valid UTF-8. The
    /// secret is wiped and dropped in that case.
    ///
    /// ```
    /// use vault_lib::{ExposeSecret, SecretBuffer};
    ///
    /// let mut password = SecretBuffer::new();
    /// password.push_str("hunter2");
    /// let password = password.into_string()?;
    /// assert_eq!(password.expose_secret(), "hunter2");
    /// # Ok::<(), vault_lib::Error>(())
    /// ```
    pub fn into_string(self) -> Result<SecretString, Error> {
        self.into_bytes().into_string()
    }

    /// Read everything `reader` has left into the buffer, and return how
    /// many bytes that was.
    ///
    /// The bytes go from the reader straight into protected memory. A
    /// reader that has a buffer of its own, a `BufReader` say, keeps a
    /// copy there: read a secret from the file or the socket itself.
    ///
    /// # Errors
    ///
    /// Whatever the reader returns, other than an interruption, which is
    /// tried again. What was read before the error stays in the buffer.
    ///
    /// ```
    /// use vault_lib::{ExposeSecret, SecretBuffer};
    ///
    /// // A file or a socket in real code.
    /// let mut source: &[u8] = b"key material from somewhere";
    ///
    /// let mut key = SecretBuffer::new();
    /// let read = key.read_from(&mut source)?;
    /// assert_eq!(read, 27);
    /// assert_eq!(key.expose_secret(), b"key material from somewhere");
    /// # Ok::<(), std::io::Error>(())
    /// ```
    #[cfg(feature = "std")]
    pub fn read_from(&mut self, mut reader: impl std::io::Read) -> std::io::Result<usize> {
        let before = self.len;
        loop {
            // Whatever room is left, and never less than a first block.
            let room = (self.capacity() - self.len).max(FIRST);
            let mut failed = None;
            let got = self.extend_with(room, |spare| match reader.read(spare) {
                Ok(got) => got.min(spare.len()),
                Err(error) => {
                    failed = Some(error);
                    0
                }
            });
            match failed {
                Some(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                Some(error) => return Err(error),
                None if got == 0 => return Ok(self.len - before),
                None => {}
            }
        }
    }
}

impl Default for SecretBuffer {
    fn default() -> Self {
        Self::new()
    }
}

impl ExposeSecret<[u8]> for SecretBuffer {
    fn expose_secret(&self) -> &[u8] {
        &self.store.expose_secret()[..self.len]
    }
}

impl ExposeSecretMut<[u8]> for SecretBuffer {
    fn expose_secret_mut(&mut self) -> &mut [u8] {
        &mut self.store.expose_secret_mut()[..self.len]
    }
}

/// Always prints `[REDACTED]`.
impl fmt::Debug for SecretBuffer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// `write!` into a buffer puts formatted text straight into protected
/// memory, where `format!` would build it in an ordinary `String`
/// first.
///
/// ```
/// use std::fmt::Write;
/// use vault_lib::{ExposeSecret, SecretBuffer};
///
/// let (user, password) = ("ada", "hunter2");
/// let mut header = SecretBuffer::new();
/// write!(header, "{user}:{password}").unwrap();
/// assert_eq!(header.expose_secret(), b"ada:hunter2");
/// ```
impl fmt::Write for SecretBuffer {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        self.push_str(text);
        Ok(())
    }

    fn write_char(&mut self, character: char) -> fmt::Result {
        self.push_char(character);
        Ok(())
    }
}

impl From<SecretBuffer> for SecretBytes {
    fn from(buffer: SecretBuffer) -> Self {
        buffer.into_bytes()
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use alloc::vec::Vec;

    #[test]
    fn test_buffer_starts_empty_and_takes_no_memory() {
        let buffer = SecretBuffer::new();
        assert!(buffer.is_empty());
        assert_eq!(buffer.len(), 0);
        assert_eq!(buffer.capacity(), 0);
        assert_eq!(buffer.expose_secret(), &[0u8; 0]);
        assert_eq!(buffer.into_bytes().expose_secret().len(), 0);
    }

    #[test]
    fn test_buffer_keeps_every_byte_through_growth() {
        let mut buffer = SecretBuffer::new();
        let mut expected = Vec::new();
        let mut moves = 0;
        let mut capacity = buffer.capacity();
        for index in 0..5_000u32 {
            let byte = (index % 251) as u8;
            buffer.push(byte);
            expected.push(byte);
            if buffer.capacity() != capacity {
                capacity = buffer.capacity();
                moves += 1;
            }
        }
        assert_eq!(buffer.expose_secret(), &expected[..]);
        // Doubling: a handful of moves, not thousands.
        assert!(moves <= 10, "{moves} moves");
        assert!(buffer.capacity() >= 5_000);
    }

    #[test]
    fn test_buffer_growth_zeroes_the_block_it_leaves() {
        let mut buffer = SecretBuffer::with_capacity(48);
        buffer.extend_from_slice(&[0xAB; 48]);
        let _ = crate::mem::spy::take();
        // One more byte than there is room for: the buffer moves.
        buffer.push(0xAB);
        let left = crate::mem::spy::take().unwrap();
        assert_eq!(left.len(), 48);
        assert!(
            left.iter().all(|&b| b == 0),
            "the old block kept the secret"
        );
        assert_eq!(buffer.expose_secret(), &[0xAB; 49]);
        // Finishing with room to spare moves once more, and zeroes again.
        let bytes = buffer.into_bytes();
        let left = crate::mem::spy::take().unwrap();
        assert!(left.len() >= 96);
        assert!(left.iter().all(|&b| b == 0));
        assert_eq!(bytes.expose_secret(), &[0xAB; 49]);
        drop(bytes);
        assert!(crate::mem::spy::take().unwrap().iter().all(|&b| b == 0));
    }

    #[test]
    fn test_buffer_spare_room_is_always_zero() {
        let mut buffer = SecretBuffer::with_capacity(64);
        buffer.extend_from_slice(&[0xAB; 40]);
        buffer.truncate(10);
        assert!(buffer.store.expose_secret()[10..].iter().all(|&b| b == 0));
        assert_eq!(buffer.pop(), Some(0xAB));
        assert!(buffer.store.expose_secret()[9..].iter().all(|&b| b == 0));
        let wrote = buffer.extend_with(20, |room| {
            assert!(room.iter().all(|&b| b == 0));
            room.fill(0xCD);
            5
        });
        assert_eq!(wrote, 5);
        assert_eq!(buffer.len(), 14);
        assert!(buffer.store.expose_secret()[14..].iter().all(|&b| b == 0));
        buffer.clear();
        assert!(buffer.store.expose_secret().iter().all(|&b| b == 0));
        assert_eq!(buffer.capacity(), 64);
    }

    #[test]
    fn test_buffer_reserve_is_exact_enough_and_idempotent() {
        let mut buffer = SecretBuffer::new();
        buffer.reserve(0);
        assert_eq!(buffer.capacity(), 0);
        buffer.reserve(1);
        assert_eq!(buffer.capacity(), FIRST);
        buffer.reserve(FIRST);
        assert_eq!(buffer.capacity(), FIRST);
        buffer.extend_from_slice(&[1; FIRST]);
        buffer.reserve(1000);
        assert!(buffer.capacity() >= FIRST + 1000);
        assert_eq!(buffer.expose_secret(), &[1; FIRST]);
    }

    #[test]
    fn test_buffer_into_bytes_is_exact() {
        let mut full = SecretBuffer::with_capacity(8);
        full.extend_from_slice(&[9; 8]);
        assert_eq!(full.into_bytes().expose_secret(), &[9; 8]);
        let mut spare = SecretBuffer::with_capacity(100);
        spare.extend_from_slice(&[9; 8]);
        let bytes = SecretBytes::from(spare);
        assert_eq!(bytes.expose_secret(), &[9; 8]);
    }

    #[test]
    fn test_buffer_text() {
        let mut buffer = SecretBuffer::new();
        buffer.push_str("pä");
        buffer.push_char('ß');
        buffer.push_char('€');
        buffer.push_char('𝄞');
        assert_eq!(buffer.expose_secret(), "päß€𝄞".as_bytes());
        assert!(buffer.pop_char());
        assert!(buffer.pop_char());
        assert_eq!(buffer.expose_secret(), "päß".as_bytes());
        let text = buffer.into_string().unwrap();
        assert_eq!(text.expose_secret(), "päß");
    }

    #[test]
    fn test_buffer_pop_char_leaves_what_is_not_text() {
        let mut buffer = SecretBuffer::new();
        assert!(!buffer.pop_char());
        // A continuation byte with nothing before it.
        buffer.push(0x80);
        assert!(!buffer.pop_char());
        assert_eq!(buffer.len(), 1);
        // The start of a two-byte character with its second byte missing.
        buffer.clear();
        buffer.push(b'a');
        buffer.push(0xC3);
        assert!(!buffer.pop_char());
        assert_eq!(buffer.len(), 2);
        assert_eq!(buffer.pop(), Some(0xC3));
        assert!(buffer.pop_char());
        assert!(buffer.is_empty());
        assert_eq!(buffer.pop(), None);
    }

    #[test]
    fn test_buffer_into_string_refuses_bytes_that_are_not_text() {
        let mut buffer = SecretBuffer::new();
        buffer.extend_from_slice(&[0xFF, 0xFE]);
        assert_eq!(buffer.into_string().err(), Some(Error::InvalidUtf8));
    }

    #[test]
    fn test_buffer_matches_and_with() {
        let mut buffer = SecretBuffer::with_capacity(64);
        buffer.push_str("abc123");
        assert!(buffer.matches("abc123"));
        assert!(buffer.matches(b"abc123"));
        assert!(!buffer.matches("abc12"));
        assert!(!buffer.matches("abc1234"));
        // The zero bytes of spare room are not part of the secret.
        assert!(!buffer.matches(b"abc123\0"));
        assert_eq!(buffer.with(<[u8]>::len), 6);
        buffer.expose_secret_mut()[0] = b'x';
        assert!(buffer.matches("xbc123"));
    }

    #[test]
    fn test_buffer_debug_is_redacted() {
        let mut buffer = SecretBuffer::new();
        buffer.push_str("hunter2");
        assert_eq!(alloc::format!("{buffer:?}"), "[REDACTED]");
    }

    #[test]
    fn test_buffer_fmt_write() {
        use core::fmt::Write as _;
        let mut buffer = SecretBuffer::new();
        let (user, number, mark) = ("ada", 42, 'ä');
        write!(buffer, "{user}:{number}:{mark}").unwrap();
        assert_eq!(buffer.expose_secret(), "ada:42:ä".as_bytes());
    }

    #[cfg(feature = "std")]
    #[test]
    fn test_buffer_keeps_nothing_of_a_fill_that_panics() {
        let mut buffer = SecretBuffer::with_capacity(64);
        buffer.push_str("abc");
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = buffer.extend_with(32, |room| {
                room.fill(0xEE);
                panic!("on purpose")
            });
        }));
        assert!(result.is_err());
        assert_eq!(buffer.expose_secret(), b"abc");
        assert!(buffer.store.expose_secret()[3..].iter().all(|&b| b == 0));
    }

    #[test]
    #[should_panic(expected = "wrote more than it was given")]
    fn test_buffer_extend_with_checks_what_fill_claims() {
        let mut buffer = SecretBuffer::new();
        let _ = buffer.extend_with(4, |_| 5);
    }

    #[test]
    #[should_panic(expected = "cannot hold that many bytes")]
    fn test_buffer_refuses_a_length_that_overflows() {
        let mut buffer = SecretBuffer::new();
        buffer.push(1);
        buffer.reserve(usize::MAX);
    }

    #[cfg(feature = "std")]
    #[test]
    fn test_buffer_reads_a_reader_to_its_end() {
        use std::io::Read;

        /// Hands out a few bytes at a time and is interrupted now and
        /// then, as a socket would be.
        struct Trickle {
            left: Vec<u8>,
            calls: usize,
        }
        impl Read for Trickle {
            fn read(&mut self, room: &mut [u8]) -> std::io::Result<usize> {
                self.calls += 1;
                if self.calls % 3 == 0 {
                    return Err(std::io::ErrorKind::Interrupted.into());
                }
                let take = room.len().min(7).min(self.left.len());
                room[..take].copy_from_slice(&self.left[..take]);
                let _ = self.left.drain(..take);
                Ok(take)
            }
        }

        let source: Vec<u8> = (0..1_000u32).map(|i| (i % 251) as u8).collect();
        let mut buffer = SecretBuffer::new();
        buffer.push(0xEE);
        let read = buffer
            .read_from(Trickle {
                left: source.clone(),
                calls: 0,
            })
            .unwrap();
        assert_eq!(read, 1_000);
        assert_eq!(buffer.expose_secret()[0], 0xEE);
        assert_eq!(&buffer.expose_secret()[1..], &source[..]);
        // The room past the end is still zero.
        let len = buffer.len();
        assert!(buffer.store.expose_secret()[len..].iter().all(|&b| b == 0));
    }

    #[cfg(feature = "std")]
    #[test]
    fn test_buffer_keeps_what_was_read_before_an_error() {
        use std::io::Read;

        struct Breaks(usize);
        impl Read for Breaks {
            fn read(&mut self, room: &mut [u8]) -> std::io::Result<usize> {
                self.0 += 1;
                if self.0 > 2 {
                    return Err(std::io::ErrorKind::ConnectionReset.into());
                }
                room[..4].copy_from_slice(b"abcd");
                Ok(4)
            }
        }

        let mut buffer = SecretBuffer::new();
        let error = buffer.read_from(Breaks(0)).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::ConnectionReset);
        assert_eq!(buffer.expose_secret(), b"abcdabcd");
    }
}
