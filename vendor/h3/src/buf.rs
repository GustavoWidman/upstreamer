use std::collections::VecDeque;
use std::io::IoSlice;

use bytes::{Buf, BufMut, Bytes, BytesMut};

#[derive(Debug)]
pub(crate) struct BufList<T> {
    /// Bytes [`BufList::gather`] copied out of the chunks they arrived in, ahead of `bufs`.
    gathered: BytesMut,
    bufs: VecDeque<T>,
}

impl<T: Buf> BufList<T> {
    pub(crate) fn new() -> BufList<T> {
        BufList {
            gathered: BytesMut::new(),
            bufs: VecDeque::new(),
        }
    }

    /// Copies the buffered chunks into one buffer of the list's own and drops them.
    ///
    /// A chunk from the transport is a view into the packet it arrived in, so holding it holds
    /// the whole packet. A peer that sends a frame a byte at a time in packets of their own
    /// would otherwise have each byte cost a packet and a queue slot until the frame is
    /// complete. The buffer doubles as it grows, so each byte is copied a bounded number of
    /// times, and stops doubling at `limit`, the most a frame may take.
    pub(crate) fn gather(&mut self, limit: usize) {
        if self.bufs.is_empty() {
            return;
        }
        let len = self.remaining();
        if len > self.gathered.capacity() {
            let doubled = self.gathered.capacity().saturating_mul(2).min(limit);
            let mut grown = BytesMut::with_capacity(len.max(doubled));
            grown.extend_from_slice(&self.gathered);
            self.gathered = grown;
        }
        for buf in self.bufs.drain(..) {
            self.gathered.put(buf);
        }
    }

    /// The `index`th run of contiguous bytes: the gathered ones, then each chunk.
    fn segment(&self, index: usize) -> &[u8] {
        match index {
            0 => &self.gathered,
            i => self.bufs[i - 1].chunk(),
        }
    }

    #[inline]
    #[allow(dead_code)]
    pub(crate) fn push(&mut self, buf: T) {
        debug_assert!(buf.has_remaining());
        self.bufs.push_back(buf);
    }

    pub fn cursor(&self) -> Cursor<T> {
        Cursor {
            buf: self,
            pos_total: 0,
            index: usize::from(self.gathered.is_empty()),
            pos_front: 0,
        }
    }
}

impl BufList<Bytes> {
    pub fn take_first_chunk(&mut self) -> Option<Bytes> {
        if !self.gathered.is_empty() {
            return Some(std::mem::take(&mut self.gathered).freeze());
        }
        self.bufs.pop_front()
    }

    pub fn take_chunk(&mut self, max_len: usize) -> Option<Bytes> {
        if !self.gathered.is_empty() {
            let chunk = self.gathered.split_to(max_len.min(self.gathered.len()));
            if self.gathered.is_empty() {
                self.gathered = BytesMut::new();
            }
            return Some(chunk.freeze());
        }
        let chunk = self
            .bufs
            .front_mut()
            .map(|chunk| chunk.split_to(usize::min(max_len, chunk.remaining())));

        if let Some(front) = self.bufs.front() {
            if front.remaining() == 0 {
                let _ = self.bufs.pop_front();
            }
        }
        chunk
    }

    pub fn push_bytes<T>(&mut self, buf: &mut T)
    where
        T: Buf,
    {
        debug_assert!(buf.has_remaining());
        self.bufs.push_back(buf.copy_to_bytes(buf.remaining()))
    }
}

#[cfg(test)]
impl<T: Buf> From<T> for BufList<T> {
    fn from(b: T) -> Self {
        let mut buf = Self::new();
        buf.push(b);
        buf
    }
}

impl<T: Buf> Buf for BufList<T> {
    #[inline]
    fn remaining(&self) -> usize {
        self.gathered.len() + self.bufs.iter().map(|buf| buf.remaining()).sum::<usize>()
    }

    #[inline]
    fn chunk(&self) -> &[u8] {
        if !self.gathered.is_empty() {
            return &self.gathered;
        }
        self.bufs.front().map(Buf::chunk).unwrap_or_default()
    }

    #[inline]
    fn advance(&mut self, mut cnt: usize) {
        if !self.gathered.is_empty() {
            let gathered = cnt.min(self.gathered.len());
            self.gathered.advance(gathered);
            cnt -= gathered;
            // Its allocation goes with the frame it held.
            if self.gathered.is_empty() {
                self.gathered = BytesMut::new();
            }
        }
        while cnt > 0 {
            {
                let front = &mut self.bufs[0];
                let rem = front.remaining();
                if rem > cnt {
                    front.advance(cnt);
                    return;
                } else {
                    front.advance(rem);
                    cnt -= rem;
                }
            }
            self.bufs.pop_front();
        }
    }

    #[inline]
    fn chunks_vectored<'t>(&'t self, dst: &mut [IoSlice<'t>]) -> usize {
        if dst.is_empty() {
            return 0;
        }
        let mut vecs = 0;
        if !self.gathered.is_empty() {
            dst[0] = IoSlice::new(&self.gathered);
            vecs = 1;
            if vecs == dst.len() {
                return vecs;
            }
        }
        for buf in &self.bufs {
            vecs += buf.chunks_vectored(&mut dst[vecs..]);
            if vecs == dst.len() {
                break;
            }
        }
        vecs
    }
}

pub struct Cursor<'a, B> {
    buf: &'a BufList<B>,
    pos_total: usize, // position amongst all bytes
    pos_front: usize, // position in the current front buffer
    index: usize,     // current front segment, see `BufList::segment`
}

impl<'a, B: Buf> Cursor<'a, B> {
    pub fn position(&self) -> usize {
        self.pos_total
    }
}

impl<'a, B: Buf> Buf for Cursor<'a, B> {
    #[inline]
    fn remaining(&self) -> usize {
        self.buf.remaining() - self.pos_total
    }

    #[inline]
    fn chunk(&self) -> &[u8] {
        &self.buf.segment(self.index)[self.pos_front..]
    }

    #[inline]
    fn advance(&mut self, mut cnt: usize) {
        assert!(cnt <= self.buf.remaining() - self.pos_total);
        while cnt > 0 {
            {
                let rem = self.buf.segment(self.index).len() - self.pos_front;
                if rem > cnt {
                    self.pos_total += cnt;
                    self.pos_front += cnt;
                    return;
                } else {
                    self.pos_total += rem;
                    self.pos_front = 0;
                    cnt -= rem;
                }
            }
            self.index += 1;
        }
    }

    #[inline]
    fn chunks_vectored<'t>(&'t self, dst: &mut [IoSlice<'t>]) -> usize {
        self.buf.chunks_vectored(dst)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;

    #[test]
    fn cursor_advance() {
        let buf = BufList::from(Bytes::from_static(&[1u8, 2, 3, 4]));
        let mut cur = buf.cursor();
        cur.advance(2);
        assert_eq!(cur.remaining(), 2);
        cur.advance(2);
        assert_eq!(cur.remaining(), 0);
    }
}
