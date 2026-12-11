//! Per-core buffer pools. Two size classes: 16 KiB (heads, small bodies) and 64 KiB (bulk
//! relays, file reads). A buffer is taken when IO starts and returned when the connection goes
//! idle, so memory follows active requests, not open connections.
//!
//! A large buffer can also be lent filled: all of its bytes initialised, for code that writes
//! through a `&mut [u8]`, such as an AEAD sealing out of place. A filled buffer goes back
//! filled, so it is zeroed once, when it first leaves the pool filled, not on every loan.

use bytes::BytesMut;
use std::cell::RefCell;

pub(crate) const SMALL: usize = 16 * 1024;
pub(crate) const LARGE: usize = 64 * 1024;

/// Free buffers kept per class: a burst of 1000 connections must not pin 16 MiB afterwards.
const KEEP_SMALL: usize = 256;
const KEEP_LARGE: usize = 64;

#[derive(Default)]
pub(crate) struct BufPool {
    small: RefCell<Vec<BytesMut>>,
    large: RefCell<Large>,
}

/// The free large buffers, in two states that share [`KEEP_LARGE`].
#[derive(Default)]
struct Large {
    cleared: Vec<BytesMut>,
    /// Buffers whose `LARGE` bytes are all initialised (`len() == LARGE`). A cleared loan
    /// never takes one: clearing loses the record that its bytes are initialised, so a buffer
    /// passed back and forth between the two kinds of loan would be zeroed on every round.
    filled: Vec<BytesMut>,
}

impl Large {
    fn len(&self) -> usize {
        self.cleared.len() + self.filled.len()
    }
}

impl BufPool {
    pub fn take(&self) -> BytesMut {
        self.small
            .borrow_mut()
            .pop()
            .unwrap_or_else(|| BytesMut::with_capacity(SMALL))
    }
    pub fn take_large(&self) -> BytesMut {
        self.large
            .borrow_mut()
            .cleared
            .pop()
            .unwrap_or_else(|| BytesMut::with_capacity(LARGE))
    }
    /// A large buffer of `LARGE` initialised bytes, whose contents are unspecified. Taken from
    /// the filled ones first; a cleared one is zeroed. Give it back with
    /// [`BufPool::put_filled`] to keep it initialised.
    pub fn take_filled(&self) -> BytesMut {
        let mut large = self.large.borrow_mut();
        if let Some(buf) = large.filled.pop() {
            return buf;
        }
        let mut buf = large
            .cleared
            .pop()
            .unwrap_or_else(|| BytesMut::with_capacity(LARGE));
        buf.resize(LARGE, 0);
        buf
    }
    /// Keeps a buffer from [`BufPool::take_filled`] filled, unless the large buffers are at
    /// their cap. One whose length changed goes to [`BufPool::put`].
    pub fn put_filled(&self, buf: BytesMut) {
        if buf.len() != LARGE {
            return self.put(buf);
        }
        let mut large = self.large.borrow_mut();
        if large.len() < KEEP_LARGE {
            large.filled.push(buf);
        }
    }
    /// Keeps the buffer if it is uniquely owned and of a pool size (cleared); drops it
    /// otherwise. Caps each free list so a burst does not pin memory.
    pub fn put(&self, mut buf: BytesMut) {
        buf.clear();
        // `try_reclaim(n)` returns at once when `n` bytes are spare past the cursor. Otherwise
        // it calls into `bytes`, which moves the cursor back to the start of a uniquely owned
        // allocation of at least `n` bytes and fails for a shared one. A request leaves its
        // buffer's cursor past the bytes it consumed, so the small class is asked first: one
        // call for a small buffer, and the large class is asked only of a buffer with more
        // spare than a small one can have unless it grew.
        if !buf.try_reclaim(SMALL) {
            return;
        }
        if buf.capacity() > SMALL {
            let _ = buf.try_reclaim(LARGE);
        }
        match buf.capacity() {
            c if c < LARGE => {
                let mut small = self.small.borrow_mut();
                if small.len() < KEEP_SMALL {
                    small.push(buf);
                }
            }
            c if c <= 2 * LARGE => {
                let mut large = self.large.borrow_mut();
                // At the cap, a cleared buffer displaces a filled one: a filled loan can zero
                // a cleared buffer, but a cleared loan does not take a filled one.
                if large.len() < KEEP_LARGE || large.filled.pop().is_some() {
                    large.cleared.push(buf);
                }
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn buffers_are_recycled_by_class() {
        let pool = BufPool::default();
        let mut small = pool.take();
        assert!(small.capacity() >= SMALL);
        small.extend_from_slice(b"GET / HTTP/1.1\r\n\r\n");
        let ptr = small.as_ptr();
        pool.put(small);
        let again = pool.take();
        assert_eq!(again.as_ptr(), ptr, "the small buffer comes back");
        assert!(again.is_empty());

        let large = pool.take_large();
        assert!(large.capacity() >= LARGE);
        let ptr = large.as_ptr();
        pool.put(large);
        assert_eq!(
            pool.take_large().as_ptr(),
            ptr,
            "the large buffer comes back"
        );
    }

    #[test]
    fn advanced_buffer_comes_back_whole() {
        let pool = BufPool::default();
        let mut buf = pool.take();
        buf.extend_from_slice(&[b'x'; 1000]);
        bytes::Buf::advance(&mut buf, 1000);
        pool.put(buf);
        let buf = pool.take();
        assert!(
            buf.capacity() >= SMALL,
            "an advanced buffer is reclaimed to full size"
        );
    }

    #[test]
    fn advanced_large_buffer_comes_back_large() {
        let pool = BufPool::default();
        for consumed in [1000, LARGE - 1000] {
            let mut buf = pool.take_large();
            buf.extend_from_slice(&vec![b'x'; consumed]);
            let front = buf.split_to(consumed).freeze();
            drop(front);
            pool.put(buf);
            assert!(pool.small.borrow().is_empty(), "consumed {consumed}");
            assert!(
                pool.take_large().capacity() >= LARGE,
                "consumed {consumed}: a large buffer is reclaimed to full size"
            );
        }
    }

    #[test]
    fn shared_and_odd_sized_buffers_are_dropped() {
        let pool = BufPool::default();
        let mut buf = pool.take();
        buf.extend_from_slice(b"abc");
        let frozen = buf.split().freeze();
        pool.put(buf);
        drop(frozen);
        pool.put(BytesMut::with_capacity(100));
        pool.put(BytesMut::with_capacity(10 * LARGE));
        assert!(pool.small.borrow().is_empty());
        assert_eq!(pool.large.borrow().len(), 0);
    }

    #[test]
    fn filled_buffers_stay_filled_and_share_the_large_cap() {
        let pool = BufPool::default();
        let mut buf = pool.take_filled();
        assert_eq!(buf.len(), LARGE);
        buf[0] = 7;
        let ptr = buf.as_ptr();
        pool.put_filled(buf);
        let cleared = pool.take_large();
        assert_ne!(
            cleared.as_ptr(),
            ptr,
            "a cleared loan leaves the filled buffer alone"
        );
        let again = pool.take_filled();
        assert_eq!(again.as_ptr(), ptr, "the filled buffer comes back");
        assert_eq!(again[0], 7, "without being zeroed again");
        pool.put(cleared);
        pool.put_filled(again);

        let filled: Vec<_> = (0..KEEP_LARGE + 10).map(|_| pool.take_filled()).collect();
        for b in filled {
            pool.put_filled(b);
        }
        assert_eq!(pool.large.borrow().filled.len(), KEEP_LARGE);
        assert!(
            pool.large.borrow().cleared.is_empty(),
            "the cleared one was zeroed"
        );
        let bufs: Vec<_> = (0..10).map(|_| pool.take_large()).collect();
        for b in bufs {
            pool.put(b);
        }
        assert_eq!(
            pool.large.borrow().cleared.len(),
            10,
            "cleared buffers displace filled ones at the cap"
        );
        assert_eq!(pool.large.borrow().filled.len(), KEEP_LARGE - 10);
    }

    #[test]
    fn free_lists_are_capped() {
        let pool = BufPool::default();
        let bufs: Vec<_> = (0..KEEP_SMALL + 10).map(|_| pool.take()).collect();
        for b in bufs {
            pool.put(b);
        }
        assert_eq!(pool.small.borrow().len(), KEEP_SMALL);
    }
}
