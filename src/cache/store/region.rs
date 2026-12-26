//! The memory of a store: one mapping as long as the budget, and the free ranges of it.

use std::collections::BTreeMap;
use std::io;
use std::ops::Range;
use std::ptr::NonNull;

/// Every range of a region starts and ends on a multiple of this: at least a page everywhere
/// (arm64 Linux has pages of up to 64 KiB), so ranges are populated and released apart.
pub(super) const GRAIN: usize = 64 * 1024;

/// An anonymous private mapping. Its pages are claimed by [`Region::populate`] and given back
/// by [`Region::release`]; address space alone costs nothing.
///
/// A region knows nothing about who uses which bytes. Its callers hand every range to one
/// writer at a time, and to readers only once it is written.
pub(super) struct Region {
    base: NonNull<u8>,
    len: usize,
}

// SAFETY: a region is an address and a length. Every access to the bytes goes through the unsafe
// methods below, whose contracts rule out a write that overlaps another access.
unsafe impl Send for Region {}
// SAFETY: as above.
unsafe impl Sync for Region {}

impl Region {
    pub fn map(len: usize) -> io::Result<Region> {
        // SAFETY: a new anonymous mapping at an address the kernel picks touches no memory that
        // exists.
        let base = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_NORESERVE,
                -1,
                0,
            )
        };
        if base == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        let base = NonNull::new(base.cast()).ok_or_else(|| io::Error::other("mapped at 0"))?;
        Ok(Region { base, len })
    }

    pub fn len(&self) -> usize {
        self.len
    }

    /// The address of `at`, with `len` bytes after it inside the mapping.
    fn at(&self, at: usize, len: usize) -> *mut u8 {
        assert!(at <= self.len && len <= self.len - at);
        // SAFETY: `at` is within the mapping, or one past its end when `len` is 0.
        unsafe { self.base.as_ptr().add(at) }
    }

    /// Copies `bytes` to `at`.
    ///
    /// # Safety
    /// Until this returns, no other thread reads or writes the range, and no slice of it exists.
    pub unsafe fn write(&self, at: usize, bytes: &[u8]) {
        let to = self.at(at, bytes.len());
        // SAFETY: `at` checked the bounds. `bytes` cannot overlap the range: the caller says no
        // slice of the range exists.
        unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), to, bytes.len()) }
    }

    /// The bytes of `at..at + len`.
    ///
    /// # Safety
    /// The range has been written, those writes happen before this call, and nothing writes or
    /// releases it while the slice lives.
    pub unsafe fn slice(&self, at: usize, len: usize) -> &[u8] {
        let from = self.at(at, len);
        // SAFETY: `at` checked the bounds, and the caller vouches for the contents.
        unsafe { std::slice::from_raw_parts(from, len) }
    }

    /// Faults in every page of `range`, so that writing to it later faults nothing.
    ///
    /// # Safety
    /// As for [`Region::write`].
    pub unsafe fn populate(&self, range: &Range<usize>) {
        let base = self.at(range.start, range.len());
        // The smallest page there is: a larger one is written more than once.
        for page in (0..range.len()).step_by(4096) {
            // SAFETY: within the range, which the caller has for itself.
            unsafe { base.add(page).write_volatile(0) }
        }
    }

    /// Gives the pages of `range` back to the system. Its contents are lost.
    ///
    /// # Safety
    /// As for [`Region::write`].
    pub unsafe fn release(&self, range: &Range<usize>) {
        let base = self.at(range.start, range.len());
        // SAFETY: whole pages (`GRAIN`) of this mapping, which the caller has for itself. A
        // failure leaves the pages where they are.
        unsafe { libc::madvise(base.cast(), range.len(), libc::MADV_DONTNEED) };
    }
}

impl Drop for Region {
    /// On a thread of its own: the last to let go may be a core that finished sending a body, and
    /// taking down a populated mapping takes milliseconds. If the thread cannot start, the
    /// mapping stays.
    fn drop(&mut self) {
        struct Unmap(NonNull<u8>, usize);
        // SAFETY: an address and a length, used by the thread that receives them alone.
        unsafe impl Send for Unmap {}
        impl Unmap {
            fn run(self) {
                // SAFETY: the whole mapping, whose `Region` is gone: nothing refers to it.
                unsafe { libc::munmap(self.0.as_ptr().cast(), self.1) };
            }
        }
        let unmap = Unmap(self.base, self.len);
        let _ = std::thread::Builder::new()
            .name("cache-unmap".into())
            .spawn(move || unmap.run());
    }
}

/// Disjoint ranges, neighbours joined.
#[derive(Default)]
pub(super) struct Ranges {
    /// Start to length.
    free: BTreeMap<usize, usize>,
    total: usize,
    /// Where the last range taken ended. The search for the next one starts here, so ranges go
    /// round the region in the order they are given back and neighbours come free together.
    cursor: usize,
}

impl Ranges {
    pub fn total(&self) -> usize {
        self.total
    }

    /// The length of the longest range.
    pub fn longest(&self) -> usize {
        self.free.values().copied().max().unwrap_or(0)
    }

    pub fn give(&mut self, range: Range<usize>) {
        if range.is_empty() {
            return;
        }
        self.total += range.len();
        let Range { mut start, mut end } = range;
        if let Some((&before, &len)) = self.free.range(..start).next_back()
            && before + len == start
        {
            start = before;
        }
        if let Some(len) = self.free.remove(&end) {
            end += len;
        }
        self.free.insert(start, end - start);
    }

    /// Takes `most` bytes, or the longest range if none has as many and it has `least`.
    pub fn take(&mut self, least: usize, most: usize) -> Option<Range<usize>> {
        let whole = self
            .free
            .range(self.cursor..)
            .chain(self.free.range(..self.cursor))
            .find(|&(_, &len)| len >= most);
        let (&start, &len) = whole.or_else(|| {
            let longest = self.free.iter().max_by_key(|&(_, &len)| len);
            longest.filter(|&(_, &len)| len >= least)
        })?;
        let end = start + len.min(most);
        self.free.remove(&start);
        if end < start + len {
            self.free.insert(end, start + len - end);
        }
        self.total -= end - start;
        self.cursor = end;
        Some(start..end)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranges_join_their_neighbours_and_go_round() {
        let mut ranges = Ranges::default();
        ranges.give(0..100);
        assert_eq!(ranges.take(40, 40), Some(0..40));
        assert_eq!(ranges.take(40, 40), Some(40..80));
        ranges.give(0..40);
        assert_eq!(ranges.take(10, 10), Some(80..90), "goes on where it was");
        ranges.give(80..90);
        ranges.give(40..80);
        assert_eq!(ranges.longest(), 100);
        assert_eq!(ranges.total(), 100);
        assert_eq!(ranges.take(1, 200), Some(0..100), "the longest will do");
        assert_eq!(ranges.take(1, 1), None);
    }

    #[test]
    fn too_short_a_range_is_not_taken() {
        let mut ranges = Ranges::default();
        ranges.give(0..10);
        ranges.give(20..50);
        assert_eq!(ranges.take(31, 40), None);
        assert_eq!(ranges.take(30, 40), Some(20..50));
        assert_eq!(ranges.total(), 10);
    }

    #[test]
    fn a_region_holds_what_is_written_until_released() {
        let region = Region::map(4 * GRAIN).unwrap();
        // SAFETY: one thread, and no slice outlives the next write or release.
        unsafe {
            region.populate(&(GRAIN..2 * GRAIN));
            region.write(GRAIN + 5, b"hello");
            assert_eq!(region.slice(GRAIN + 5, 5), b"hello");
            assert_eq!(region.slice(4 * GRAIN, 0), b"");
            region.release(&(GRAIN..2 * GRAIN));
            region.write(GRAIN, b"again");
            assert_eq!(region.slice(GRAIN, 5), b"again");
        }
    }

    #[test]
    #[should_panic]
    fn a_write_past_the_end_is_refused() {
        let region = Region::map(GRAIN).unwrap();
        // SAFETY: panics before it writes.
        unsafe { region.write(GRAIN - 2, b"abc") }
    }
}
