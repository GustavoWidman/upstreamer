//! Per-core buffer pools. Two size classes: 16 KiB (heads, small bodies) and 64 KiB (bulk
//! relays, file reads). A buffer is taken when IO starts and returned when the connection goes
//! idle, so memory follows active requests, not open connections.
//!
//! A large buffer can also be lent filled: all of its bytes initialised, for code that writes
//! through a `&mut [u8]`, such as an AEAD sealing out of place. A filled buffer goes back
//! filled, so it is zeroed once, when it first leaves the pool filled, not on every loan.
//!
//! A [`Lender`] reads into large buffers of a pool of its thread and lends their bytes out as
//! `Bytes` that own the buffer, for a writer that keeps what it is given after the write. It
//! has a third size, 256 KiB, for bodies that fill the large one.

use crate::spare::Spare;
use bytes::{Bytes, BytesMut};
use smallvec::SmallVec;
use std::cell::RefCell;
use std::ops::Range;

pub(crate) const SMALL: usize = 16 * 1024;
pub(crate) const LARGE: usize = 64 * 1024;
const LONG: usize = 4 * LARGE;

/// Free buffers kept per class: a burst of 1000 connections must not pin 16 MiB afterwards.
/// What a burst leaves below the cap goes at the next ticks ([`BufPool::trim`]).
const KEEP_SMALL: usize = 256;
const KEEP_LARGE: usize = 64;
const KEEP_LONG: usize = KEEP_LARGE / 4;

pub(crate) struct BufPool {
    small: RefCell<Spare<BytesMut>>,
    large: RefCell<Large>,
    long: RefCell<Spare<BytesMut>>,
}

/// Small buffers a trim leaves: a proxied request holds two at once, the client's reads and
/// the origin's, a few requests in flight take a few pairs, and the first ones after a quiet
/// spell must not allocate them.
const FLOOR_SMALL: usize = 4;

impl Default for BufPool {
    fn default() -> Self {
        BufPool {
            small: RefCell::new(Spare::keeping(FLOOR_SMALL)),
            large: RefCell::default(),
            // Few bodies are long, and a core at rest keeps no buffer for one.
            long: RefCell::new(Spare::keeping(0)),
        }
    }
}

/// The free large buffers, in two states that share [`KEEP_LARGE`].
#[derive(Default)]
struct Large {
    cleared: Spare<BytesMut>,
    /// Buffers whose `LARGE` bytes are all initialised (`len() == LARGE`). A cleared loan
    /// never takes one: clearing loses the record that its bytes are initialised, so a buffer
    /// passed back and forth between the two kinds of loan would be zeroed on every round.
    filled: Spare<BytesMut>,
}

impl Large {
    fn len(&self) -> usize {
        self.cleared.len() + self.filled.len()
    }
}

impl BufPool {
    /// Frees the buffers no loan took since the last trim. Returns how many.
    pub fn trim(&self) -> usize {
        let mut large = self.large.borrow_mut();
        self.small.borrow_mut().trim_with(drop)
            + large.cleared.trim_with(drop)
            + large.filled.trim_with(drop)
            + self.long.borrow_mut().trim_with(drop)
    }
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
    fn take_long(&self) -> BytesMut {
        self.long
            .borrow_mut()
            .pop()
            .unwrap_or_else(|| BytesMut::with_capacity(LONG))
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
    /// Keeps a buffer from [`BufPool::take_filled`] filled. One whose length changed goes
    /// to [`BufPool::put`].
    pub fn put_filled(&self, buf: BytesMut) {
        if buf.len() != LARGE {
            return self.put(buf);
        }
        let mut large = self.large.borrow_mut();
        // A burst of TLS handshakes can fill the pool with cleared buffers. Keep one
        // ready to seal or each small response can fault in another 64 KiB of pages.
        if large.len() == KEEP_LARGE && large.filled.is_empty() {
            large.cleared.pop();
        }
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
                // A cleared loan cannot use a filled buffer. Displace all but the last.
                if large.len() == KEEP_LARGE && large.filled.len() > 1 {
                    large.filled.pop();
                }
                if large.len() < KEEP_LARGE {
                    large.cleared.push(buf);
                }
            }
            LONG => {
                let mut long = self.long.borrow_mut();
                if long.len() < KEEP_LONG {
                    long.push(buf);
                }
            }
            _ => {}
        }
    }
}

thread_local! {
    /// The large buffers [`Lender`]s read into. Apart from a core's own pool: a lent buffer
    /// comes back when the last `Bytes` of it drops, inside whoever kept it, and only a
    /// thread's own state can be reached from there.
    static LENDING: BufPool = BufPool::default();
}

#[cfg(test)]
thread_local! {
    /// Buffers this thread has lent and not had back.
    static LENT_OUT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Buffers the calling thread has lent and not had back: one dropped on another thread never
/// comes back.
#[cfg(test)]
pub(crate) fn lent_out() -> usize {
    LENT_OUT.get()
}

/// A large buffer to read into, whose bytes are lent out with the buffer itself: for a writer
/// that keeps what it is given after the write, as quinn keeps stream data until the peer
/// acknowledges it. A slice of a buffer that later reads go into would keep that buffer from
/// its pool for as long; a lent buffer is the loan's alone, and goes back to this thread's
/// pool when the last `Bytes` of it drops, while reading goes on in another.
pub(crate) struct Lender {
    buf: BytesMut,
    /// Pieces lent and not yet taken, last first.
    lent: SmallVec<[Bytes; 4]>,
}

impl Lender {
    /// A lender with a buffer from this thread's pool, holding `start`.
    pub fn new(start: &[u8]) -> Lender {
        let mut buf = take_lending(BufPool::take_large, LARGE);
        buf.extend_from_slice(start);
        Lender {
            buf,
            lent: SmallVec::new(),
        }
    }

    /// The buffer to read into and take bytes from.
    pub fn buf(&mut self) -> &mut BytesMut {
        &mut self.buf
    }

    /// Lends the `data` ranges of the buffer's bytes, each as `Bytes` that own the buffer, to
    /// be taken in order with [`Lender::next_lent`]. The bytes from `rest` on move to another
    /// buffer from the pool, which takes the reads from here on.
    ///
    /// Reads that fill a large buffer go on in one four times as long, which takes as many
    /// fewer of them and as many fewer loans. Once one does not, they are back in a large one:
    /// a loan holds its whole buffer however little of it was read.
    pub fn lend(&mut self, data: &[Range<usize>], rest: usize) {
        let mut next = if self.buf.len() >= LARGE {
            take_lending(BufPool::take_long, LONG)
        } else {
            take_lending(BufPool::take_large, LARGE)
        };
        next.extend_from_slice(&self.buf[rest..]);
        let buf = std::mem::replace(&mut self.buf, next);
        let home = LENDING.try_with(home).unwrap_or(0);
        #[cfg(test)]
        LENT_OUT.set(LENT_OUT.get() + 1);
        let whole = Bytes::from_owner(Lent { buf, home });
        self.lent
            .extend(data.iter().rev().map(|range| whole.slice(range.clone())));
    }

    /// The next piece lent and not yet taken.
    pub fn next_lent(&mut self) -> Option<Bytes> {
        self.lent.pop()
    }
}

impl Drop for Lender {
    fn drop(&mut self) {
        give_back(std::mem::take(&mut self.buf), None);
    }
}

/// The buffer behind lent `Bytes`, and the address of the pool it came from.
struct Lent {
    buf: BytesMut,
    home: usize,
}

impl AsRef<[u8]> for Lent {
    fn as_ref(&self) -> &[u8] {
        &self.buf
    }
}

impl Drop for Lent {
    /// Back to the pool the buffer came from, when the drop is on its thread and the pool is
    /// still there; otherwise the buffer is freed, so no thread's pool fills with buffers it
    /// never takes.
    fn drop(&mut self) {
        #[cfg(test)]
        if LENDING.try_with(home).is_ok_and(|addr| addr == self.home) {
            let _ = LENT_OUT.try_with(|out| out.set(out.get() - 1));
        }
        give_back(std::mem::take(&mut self.buf), Some(self.home));
    }
}

fn home(pool: &BufPool) -> usize {
    std::ptr::from_ref(pool).addr()
}

/// Frees the buffers of this thread's lending pool that no loan took since the last trim.
pub(crate) fn trim_lending() -> usize {
    LENDING.try_with(BufPool::trim).unwrap_or(0)
}

/// A buffer of `size` bytes, which `take` gets out of this thread's lending pool.
fn take_lending(take: fn(&BufPool) -> BytesMut, size: usize) -> BytesMut {
    LENDING
        .try_with(take)
        .unwrap_or_else(|_| BytesMut::with_capacity(size))
}

/// Puts `buf` in this thread's lending pool, if that is `home` (any, for `None`).
fn give_back(mut buf: BytesMut, home_pool: Option<usize>) {
    let _ = LENDING.try_with(move |pool| {
        if home_pool.is_none_or(|addr| addr == home(pool)) {
            // Moves the cursor of a buffer whose front was consumed back to its start, so
            // `put` sorts it by its whole allocation.
            buf.clear();
            let _ = buf.try_reclaim(LONG) || buf.try_reclaim(LARGE);
            pool.put(buf);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The large buffers in this thread's lending pool.
    fn lending_pool() -> usize {
        LENDING.with(|pool| pool.large.borrow().len())
    }

    #[test]
    fn a_lent_buffer_comes_back_to_its_pool_when_its_last_bytes_drop() {
        let mut lender = Lender::new(b"head");
        lender.buf().extend_from_slice(&[b'x'; 20_000]);
        lender.buf().extend_from_slice(b"rest");
        let lent_ptr = lender.buf().as_ptr();
        let before = lending_pool();
        lender.lend(&[4..10_004, 10_004..20_004], 20_004);
        let first = lender.next_lent().unwrap();
        let lent = lender.next_lent().unwrap();
        assert_eq!(lender.next_lent(), None);
        assert_eq!((first.len(), lent.len()), (10_000, 10_000));
        assert!(first.iter().all(|&b| b == b'x'));
        drop(first);
        assert!(lent.iter().all(|&b| b == b'x'));
        assert_eq!(
            &lender.buf()[..],
            b"rest",
            "what follows moves to the next buffer"
        );
        assert_ne!(lender.buf().as_ptr(), lent_ptr);
        assert_eq!(lent_out(), 1);
        let piece = lent.slice(100..200);
        drop(lent);
        assert_eq!(
            lending_pool(),
            before,
            "a slice of the loan still holds the buffer"
        );
        drop(piece);
        assert_eq!(lent_out(), 0);
        assert_eq!(lending_pool(), before + 1);
        let again = LENDING.with(BufPool::take_large);
        assert_eq!(again.as_ptr(), lent_ptr, "the lent buffer comes back");
        assert!(
            again.is_empty() && again.capacity() >= LARGE,
            "whole and cleared"
        );
        drop(lender);
        assert_eq!(
            lending_pool(),
            before + 1,
            "the lender gives its buffer back"
        );
    }

    /// A body that fills the buffers is read into long ones, which come back to the pool, and
    /// one that does not is read into large ones.
    #[test]
    fn reads_that_fill_a_buffer_get_a_longer_one() {
        let mut lender = Lender::new(b"");
        let mut read = |len: usize| {
            let capacity = lender.buf().capacity();
            assert!(len <= capacity);
            lender.buf().extend_from_slice(&vec![b'x'; len]);
            lender.lend(std::slice::from_ref(&(0..len)), len);
            assert_eq!(lender.next_lent().unwrap().len(), len);
            capacity
        };
        assert_eq!(read(LARGE - 1), LARGE);
        assert_eq!(read(LARGE), LARGE);
        assert_eq!(read(LARGE), LONG);
        assert_eq!(read(LONG), LONG);
        assert_eq!(read(100), LONG);
        assert_eq!(read(100), LARGE);
        drop(lender);
        let long = || LENDING.with(|pool| pool.long.borrow().len());
        assert_eq!(long(), 2, "one to read into while the other is lent");
        for _ in 0..3 {
            trim_lending();
        }
        assert_eq!(long(), 0);
    }

    #[test]
    fn a_lent_buffer_dropped_off_its_thread_is_freed() {
        let mut lender = Lender::new(&[b'x'; 30_000]);
        lender.lend(std::slice::from_ref(&(0..30_000)), 30_000);
        let lent = lender.next_lent().unwrap();
        drop(lender);
        let pool = lending_pool();
        let elsewhere = std::thread::spawn(move || {
            drop(lent);
            lending_pool()
        });
        assert_eq!(
            elsewhere.join().unwrap(),
            0,
            "no other thread's pool takes it"
        );
        assert_eq!(
            lending_pool(),
            pool,
            "nor does its own, from another thread"
        );
        assert_eq!(lent_out(), 1, "it never comes back");

        // Lent by a thread that is gone, and dropped while that thread's pool is torn down.
        let lent = std::thread::spawn(|| {
            thread_local! {
                static KEPT: RefCell<Option<Bytes>> = const { RefCell::new(None) };
            }
            let mut lender = Lender::new(&[b'y'; 30_000]);
            lender.lend(std::slice::from_ref(&(0..1000)), 30_000);
            KEPT.with_borrow_mut(|k| *k = lender.next_lent());
            let mut lender = Lender::new(&[b'y'; 30_000]);
            lender.lend(std::slice::from_ref(&(0..30_000)), 30_000);
            lender.next_lent().unwrap()
        })
        .join()
        .unwrap();
        assert_eq!(lent.len(), 30_000);
        drop(lent);
        assert_eq!(lending_pool(), pool);
    }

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
    fn a_burst_of_handshakes_leaves_a_buffer_ready_to_seal() {
        let pool = BufPool::default();
        let mut out = pool.take_filled();
        out[0] = 7;
        let mut handshakes: Vec<_> = (0..=KEEP_LARGE).map(|_| pool.take_large()).collect();
        let last = handshakes.pop().unwrap();
        for buf in handshakes {
            pool.put(buf);
        }
        pool.put_filled(out);
        pool.put(last);

        assert_eq!(pool.large.borrow().len(), KEEP_LARGE);
        assert_eq!(pool.take_filled()[0], 7, "no need to zero another buffer");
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
