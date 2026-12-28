//! Segments: what objects are written into one after the other. One is a range of the region or
//! a file. Here are also the ones in memory that are in use, and the pool their memory comes from
//! and goes back to.
//!
//! A core takes room with [`Segments::reserve`], which never waits: the memory it hands out was
//! made ready before by the store's thread, which [`Pool::chore`] tells what to do next.

use super::file::SegmentFile;
use super::region::{GRAIN, Ranges, Region};
use bytes::{Bytes, BytesMut};
use std::collections::VecDeque;
use std::io;
use std::ops::Range;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock};
use std::time::Duration;

/// The region and what is free of it.
pub(super) struct Pool {
    region: Region,
    /// The length of an ordinary segment.
    segment: usize,
    room: Mutex<Room>,
    /// Signalled when `room` may give the store's thread something to do.
    changed: Condvar,
}

struct Room {
    /// Free, and its pages are there.
    ready: Ranges,
    /// Never used, or released: takes address space alone.
    blank: Ranges,
    /// What each fill of a large object will need.
    asked: Vec<usize>,
    /// Set by a clear until the next fill: free memory goes back to the system.
    cleared: bool,
    /// It stays so: no fill comes any more.
    leaving: bool,
    stopped: bool,
}

/// The largest object of a budget.
pub(super) fn largest(budget: usize) -> usize {
    (budget / 8).min(u32::MAX as usize - GRAIN)
}

/// What the store's thread does next.
pub(super) enum Chore {
    /// Make room by evicting: every part of the region is in use.
    Evict,
    /// Done, or done until the next call.
    Again,
    Stop,
}

impl Pool {
    fn room(&self) -> MutexGuard<'_, Room> {
        self.room.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The most that may be free, or retired and still held, at the cost of what is cached.
    fn spare(&self) -> usize {
        self.region.len() / 4
    }

    /// Whether less is ready than the next segment and the fills in flight need.
    fn short(&self, room: &Room) -> bool {
        if room.cleared || room.stopped {
            return false;
        }
        let total = room.ready.total();
        let sum = room.asked.iter().sum::<usize>();
        let longest = room.asked.iter().copied().max().unwrap_or(0);
        total < (self.segment + sum).min(self.spare())
            || total < self.spare() && room.ready.longest() < longest.max(self.segment)
    }

    fn take(&self, least: usize, most: usize) -> Option<Range<usize>> {
        let mut room = self.room();
        if room.stopped || room.cleared {
            return None;
        }
        let range = room.ready.take(least, most);
        let short = self.short(&room);
        drop(room);
        if short {
            self.changed.notify_one();
        }
        range
    }

    fn give(&self, range: Range<usize>) {
        self.room().ready.give(range);
        self.changed.notify_one();
    }

    /// Waits until there is something to do, and does what needs no knowledge of the objects:
    /// populating memory and releasing it. After a stop, whatever is free is released first.
    pub fn chore(&self) -> Chore {
        let mut room = self.room();
        loop {
            if (room.cleared || room.stopped)
                && let Some(range) = room.ready.take(GRAIN, usize::MAX)
            {
                drop(room);
                // SAFETY: free, and taken out of the free ranges by this thread.
                unsafe { self.region.release(&range) };
                self.room().blank.give(range);
                return Chore::Again;
            }
            if room.stopped {
                return Chore::Stop;
            }
            if self.short(&room) {
                let Some(range) = room.blank.take(GRAIN, self.segment) else {
                    return Chore::Evict;
                };
                drop(room);
                // SAFETY: as above.
                unsafe { self.region.populate(&range) };
                self.give(range);
                return Chore::Again;
            }
            room = self.changed.wait(room).unwrap_or_else(|e| e.into_inner());
        }
    }

    /// Waits a moment for retired memory to come back, while there is too little.
    pub fn pause(&self) {
        let room = self.room();
        if self.short(&room) {
            let _ = self.changed.wait_timeout(room, Duration::from_millis(50));
        }
    }

    /// A fill has started: memory is wanted, also after a clear.
    pub fn open(&self) {
        let mut room = self.room();
        if !room.leaving && std::mem::take(&mut room.cleared) {
            drop(room);
            self.changed.notify_one();
        }
    }

    /// A fill that asked for `before` bytes ahead of its publishing asks for `now` instead.
    pub fn ask(&self, before: usize, now: usize) {
        let mut room = self.room();
        if let Some(at) = room.asked.iter().position(|&a| before > 0 && a == before) {
            room.asked.swap_remove(at);
        }
        if now > 0 {
            room.asked.push(now);
        }
        let short = self.short(&room);
        drop(room);
        if short {
            self.changed.notify_one();
        }
    }

    /// After a clear: memory goes back to the system as it comes free, from here on.
    pub fn leave(&self) {
        let mut room = self.room();
        (room.cleared, room.leaving) = (true, true);
        drop(room);
        self.wake();
    }

    pub fn stop(&self) {
        self.room().stopped = true;
        self.wake();
    }

    pub fn wake(&self) {
        self.changed.notify_one();
    }

    /// The largest object there is room for: an eighth of the region, so that the store can have
    /// that much ready in one piece within what it may keep free.
    pub fn largest(&self) -> usize {
        largest(self.region.len())
    }

    /// Bytes of memory held: everything that is not blank.
    pub fn held(&self) -> usize {
        self.region.len() - self.room().blank.total()
    }

    /// Whether the store's thread has memory to make ready.
    pub fn is_short(&self) -> bool {
        self.short(&self.room())
    }

    #[cfg(test)]
    pub fn free(&self) -> usize {
        self.room().ready.total()
    }
}

/// Bytes with objects in them. Slots, bodies and unfinished drafts hold it through an `Arc`; when
/// the last lets go, a range goes back to the pool and a file is closed.
pub(super) struct Segment {
    /// No other segment of the store has or had it, in this process or in the one that a store on
    /// disk was left by.
    pub id: u64,
    place: Place,
    len: usize,
    /// The URI hash of the only object, in a segment made for one.
    pub sole: OnceLock<u64>,
    /// Bodies over [`super::SMALL_BODY`] being read.
    pub readers: AtomicU32,
    /// Set before the index is searched for what to evict, and read under a shard's lock before
    /// a slot is added: no slot that refers to this segment appears behind the search.
    retired: AtomicBool,
    /// Its file cannot be read or written: no object in it answers a request any more.
    failed: AtomicBool,
}

enum Place {
    /// From here on in the region.
    Memory(Arc<Pool>, usize),
    File(SegmentFile),
}

impl Segment {
    fn new(place: Place, len: usize, sole: Option<u64>) -> Arc<Segment> {
        static MADE: AtomicU64 = AtomicU64::new(0);
        let id = match &place {
            Place::Memory(..) => MADE.fetch_add(1, Relaxed),
            Place::File(file) => file.id,
        };
        Arc::new(Segment {
            id,
            place,
            len,
            sole: sole.map_or_else(OnceLock::new, OnceLock::from),
            readers: AtomicU32::new(0),
            retired: AtomicBool::new(false),
            failed: AtomicBool::new(false),
        })
    }

    pub fn of_file(file: SegmentFile, sole: Option<u64>) -> Arc<Segment> {
        let len = file.len();
        Segment::new(Place::File(file), len, sole)
    }

    pub fn len(&self) -> usize {
        self.len
    }

    /// The file, of a segment on disk.
    pub fn file(&self) -> Option<&SegmentFile> {
        match &self.place {
            Place::Memory(..) => None,
            Place::File(file) => Some(file),
        }
    }

    pub fn retire(&self) {
        self.retired.store(true, Relaxed);
    }

    /// Ask under the lock of the shard that the answer is for: that lock orders this against
    /// the search.
    pub fn is_retired(&self) -> bool {
        self.retired.load(Relaxed)
    }

    /// Notes that the file cannot be read or written, for the store's threads to retire it.
    pub fn fail(&self, error: &io::Error) {
        if let Some(file) = self.file()
            && !self.failed.swap(true, Relaxed)
        {
            file.report(error);
        }
    }

    pub fn has_failed(&self) -> bool {
        self.failed.load(Relaxed)
    }
}

impl Drop for Segment {
    fn drop(&mut self) {
        if let Place::Memory(pool, start) = &self.place {
            pool.give(*start..*start + self.len);
        }
    }
}

/// Room for one object in memory, with one writer. Dropped before it is finished, it leaves a hole
/// that is reused with its segment.
pub(super) struct Draft {
    segment: Arc<Segment>,
    /// From the start of the segment.
    start: usize,
    written: usize,
    len: usize,
}

impl Draft {
    /// Panics when the bytes do not fit in what was reserved.
    pub fn write(&mut self, bytes: &[u8]) {
        assert!(bytes.len() <= self.len - self.written);
        let Place::Memory(pool, start) = &self.segment.place else {
            unreachable!("a draft is in memory");
        };
        let at = start + self.start + self.written;
        // SAFETY: `Segments::reserve` gives each byte of a segment to one draft, and the segment
        // to one holder of its range, so no one else writes here. No slice of it exists: an
        // `Extent` of these bytes is made only from the finished draft, and the extents of the
        // range's previous segment are gone, since each held that segment.
        unsafe { pool.region.write(at, bytes) };
        self.written += bytes.len();
    }

    /// What was written, never to change again.
    pub fn finish(self) -> Extent {
        Extent {
            start: self.start as u32,
            len: self.written as u32,
            segment: self.segment,
        }
    }
}

/// Written bytes of a segment.
#[derive(Clone)]
pub(super) struct Extent {
    pub segment: Arc<Segment>,
    start: u32,
    len: u32,
}

impl Extent {
    /// `len` bytes from `start` on in the file of `segment`, which have been written.
    pub fn of_file(segment: Arc<Segment>, start: usize, len: usize) -> Extent {
        assert!(start <= segment.len && len <= segment.len - start);
        Extent {
            segment,
            start: start as u32,
            len: len as u32,
        }
    }

    pub fn len(&self) -> usize {
        self.len as usize
    }

    /// From the start of the segment.
    pub fn start(&self) -> usize {
        self.start as usize
    }

    /// The bytes of an extent in memory. Panics for one in a file.
    pub fn bytes(&self) -> &[u8] {
        let Place::Memory(pool, start) = &self.segment.place else {
            unreachable!("the bytes of a file are read");
        };
        // SAFETY: extents in memory come from finished drafts, whose bytes nobody writes again
        // while the segment is held, as `self.segment` does. Whoever got this extent from another
        // thread got it through a lock or a channel, after the writes.
        unsafe { pool.region.slice(start + self.start as usize, self.len()) }
    }

    /// Reads up to `most` bytes, from `from` on, of an extent in a file. An error is the end of
    /// the segment.
    pub fn read(&self, from: usize, most: usize) -> io::Result<Bytes> {
        let Some(file) = self.segment.file() else {
            return Ok(Bytes::copy_from_slice(&self.bytes()[from..][..most]));
        };
        let mut bytes = BytesMut::zeroed(most.min(self.len() - from));
        let read = file.read_exact(&mut bytes, self.start() + from);
        read.inspect_err(|e| self.segment.fail(e))?;
        Ok(bytes.freeze())
    }

    pub fn is_in(&self, segment: &Arc<Segment>) -> bool {
        Arc::ptr_eq(&self.segment, segment)
    }

    /// Panics when `at` is past the end.
    pub fn split_at(self, at: usize) -> (Extent, Extent) {
        assert!(at <= self.len());
        let rest = Extent {
            segment: self.segment.clone(),
            start: self.start + at as u32,
            len: self.len - at as u32,
        };
        let first = Extent {
            len: at as u32,
            ..self
        };
        (first, rest)
    }
}

/// The same bytes at the same place.
impl PartialEq for Extent {
    fn eq(&self, other: &Extent) -> bool {
        self.is_in(&other.segment) && (self.start, self.len) == (other.start, other.len)
    }
}

/// The segments in memory in use, oldest first.
pub(super) struct Segments {
    pub pool: Arc<Pool>,
    log: Mutex<Log>,
}

#[derive(Default)]
struct Log {
    /// The segment that objects are added to, and how much of it is taken.
    open: Option<(Arc<Segment>, usize)>,
    sealed: VecDeque<Arc<Segment>>,
}

impl Segments {
    /// `budget` and `segment` are rounded down to whole grains.
    pub fn new(budget: usize, segment: usize) -> io::Result<Segments> {
        let region = Region::map(budget / GRAIN * GRAIN)?;
        let mut blank = Ranges::default();
        blank.give(0..region.len());
        Ok(Segments {
            pool: Arc::new(Pool {
                region,
                segment: segment / GRAIN * GRAIN,
                room: Mutex::new(Room {
                    ready: Ranges::default(),
                    blank,
                    asked: Vec::new(),
                    cleared: false,
                    leaving: false,
                    stopped: false,
                }),
                changed: Condvar::new(),
            }),
            log: Mutex::default(),
        })
    }

    fn log(&self) -> MutexGuard<'_, Log> {
        self.log.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The longest object that shares a segment. The end of a segment that the next object does
    /// not fit in is lost, so this also bounds the loss.
    pub fn shared(&self) -> usize {
        self.pool.segment / 4
    }

    /// Room for `len` bytes of an object of `uri`, if memory for it is ready.
    pub fn reserve(&self, len: usize, uri: u64) -> Option<Draft> {
        let mut log = self.log();
        let segment = |range: Range<usize>, sole| {
            let place = Place::Memory(self.pool.clone(), range.start);
            Segment::new(place, range.len(), sole)
        };
        let draft = |segment: &Arc<Segment>, start| Draft {
            segment: segment.clone(),
            start,
            written: 0,
            len,
        };
        if len > self.shared() {
            let whole = len.next_multiple_of(GRAIN);
            let sole = segment(self.pool.take(whole, whole)?, Some(uri));
            log.sealed.push_back(sole.clone());
            return Some(draft(&sole, 0));
        }
        if let Some((open, used)) = &mut log.open
            && len <= open.len - *used
        {
            *used += len;
            return Some(draft(open, *used - len));
        }
        // A shorter segment will do where the free memory is in pieces.
        let next = segment(self.pool.take(len.max(GRAIN), self.pool.segment)?, None);
        let first = draft(&next, 0);
        if let Some((full, _)) = log.open.replace((next, len)) {
            log.sealed.push_back(full);
        }
        Some(first)
    }

    /// The oldest segment that no large body is being read from. None while so much retired
    /// memory is still held that retiring more would empty the cache and free nothing.
    pub fn oldest(&self) -> Option<Arc<Segment>> {
        let log = self.log();
        let open = log.open.iter().map(|(open, _)| open.len);
        let used = log.sealed.iter().map(|s| s.len).chain(open).sum::<usize>();
        let room = self.pool.room();
        let held = self.pool.region.len() - room.blank.total() - room.ready.total() - used;
        drop(room);
        if held >= self.pool.spare() {
            return None;
        }
        let mut sealed = log.sealed.iter();
        sealed.find(|s| s.readers.load(Relaxed) == 0).cloned()
    }

    pub fn count(&self) -> usize {
        self.log().sealed.len()
    }

    /// Makes `segment` the youngest, unless a clear has taken it.
    pub fn requeue(&self, segment: &Arc<Segment>) {
        let mut log = self.log();
        if let Some(at) = log.sealed.iter().position(|s| Arc::ptr_eq(s, segment)) {
            log.sealed.remove(at);
            log.sealed.push_back(segment.clone());
        }
    }

    /// Retires `segment` and lets go of it.
    pub fn retire(&self, segment: &Arc<Segment>) {
        segment.retire();
        self.log().sealed.retain(|s| !Arc::ptr_eq(s, segment));
    }

    /// Lets go of the segments that no slot or body refers to any more. False if there are none.
    pub fn reap(&self) -> bool {
        let mut dead = Vec::new();
        self.log().sealed.retain(|s| {
            // The log's own reference is the last: there is none to make another from.
            let live = Arc::strong_count(s) > 1;
            if !live {
                dead.push(s.clone());
            }
            live
        });
        !dead.is_empty()
    }

    /// Retires every segment, and has the memory given back as it comes free.
    pub fn retire_all(&self) -> Vec<Arc<Segment>> {
        let mut log = self.log();
        let open = log.open.take().map(|(open, _)| open);
        let all: Vec<_> = log.sealed.drain(..).chain(open).collect();
        for segment in &all {
            segment.retire();
        }
        self.pool.room().cleared = true;
        all
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEGMENT: usize = 4 * GRAIN;

    /// Segments of a region of `count` of them, all of it ready.
    fn ready(budget: usize) -> Segments {
        let segments = Segments::new(budget, SEGMENT).unwrap();
        let mut room = segments.pool.room();
        let all = room.blank.take(budget / GRAIN * GRAIN, usize::MAX).unwrap();
        room.ready.give(all);
        drop(room);
        segments
    }

    fn put(segments: &Segments, bytes: &[u8]) -> Option<Extent> {
        let mut draft = segments.reserve(bytes.len(), 7)?;
        draft.write(bytes);
        Some(draft.finish())
    }

    #[test]
    fn objects_share_a_segment_up_to_a_quarter_of_it() {
        let segments = ready(8 * SEGMENT);
        let a = put(&segments, &[1; SEGMENT / 4]).unwrap();
        let b = put(&segments, &[2; SEGMENT / 4]).unwrap();
        let alone = put(&segments, &[3; SEGMENT / 4 + 1]).unwrap();
        assert!(b.is_in(&a.segment));
        assert_eq!(a.segment.sole.get(), None);
        assert!(!alone.is_in(&a.segment));
        assert_eq!(alone.segment.sole.get(), Some(&7));
        assert_eq!(alone.segment.len(), 2 * GRAIN, "no more than it needs");
        assert_eq!(a.bytes(), [1; SEGMENT / 4]);
        assert_eq!(b.bytes(), [2; SEGMENT / 4]);
        assert_eq!(alone.bytes(), [3; SEGMENT / 4 + 1]);
    }

    #[test]
    fn an_object_longer_than_a_segment_is_in_one_piece() {
        let segments = ready(8 * SEGMENT);
        let bytes: Vec<u8> = (0..2 * SEGMENT + 3).map(|i| i as u8).collect();
        assert_eq!(put(&segments, &bytes).unwrap().bytes(), bytes);
    }

    #[test]
    fn a_range_comes_back_when_the_last_extent_of_it_drops() {
        let segments = ready(8 * SEGMENT);
        let extent = put(&segments, &[1; SEGMENT]).unwrap();
        let (left, right) = extent.split_at(10);
        assert_eq!(segments.pool.free(), 7 * SEGMENT);
        let segment = left.segment.clone();
        segments.retire(&segment);
        drop((segment, left));
        assert_eq!(segments.pool.free(), 7 * SEGMENT);
        assert_eq!(right.bytes(), [1; SEGMENT - 10]);
        drop(right);
        assert_eq!(segments.pool.free(), 8 * SEGMENT);
    }

    #[test]
    fn a_segment_nothing_refers_to_is_reaped_and_a_draft_is_a_reference() {
        let segments = ready(8 * SEGMENT);
        let draft = segments.reserve(SEGMENT, 7).unwrap();
        drop(put(&segments, &[1; SEGMENT]).unwrap());
        segments.reap();
        assert_eq!(segments.count(), 1);
        assert_eq!(segments.pool.free(), 7 * SEGMENT);
        drop(draft);
        segments.reap();
        assert_eq!(segments.pool.free(), 8 * SEGMENT);
    }

    #[test]
    fn a_budget_that_is_no_multiple_of_the_segment_is_used_to_its_last_grain() {
        let segments = ready(SEGMENT + GRAIN + 5);
        assert_eq!(segments.pool.region.len(), SEGMENT + GRAIN);
        let small = [1; GRAIN / 2];
        let kept: Vec<_> = std::iter::from_fn(|| put(&segments, &small)).collect();
        assert_eq!(kept.len(), 2 * (SEGMENT / GRAIN + 1));
        assert_eq!(segments.pool.free(), 0);
        assert!(kept.iter().all(|e| e.bytes() == small));
    }

    #[test]
    fn nothing_is_retired_while_a_quarter_is_retired_and_held() {
        let segments = ready(8 * SEGMENT);
        let extents: Vec<_> = (0..4)
            .map(|i| put(&segments, &[i; SEGMENT]).unwrap())
            .collect();
        segments.retire(&segments.oldest().unwrap());
        segments.retire(&segments.oldest().unwrap());
        assert!(segments.oldest().is_none(), "the extents hold both");
        drop(extents);
        assert!(segments.oldest().is_some());
    }

    #[test]
    fn a_segment_being_read_is_passed_over() {
        let segments = ready(8 * SEGMENT);
        let first = put(&segments, &[1; SEGMENT]).unwrap();
        let second = put(&segments, &[2; SEGMENT]).unwrap();
        first.segment.readers.store(1, Relaxed);
        assert!(second.is_in(&segments.oldest().unwrap()));
        first.segment.readers.store(0, Relaxed);
        assert!(first.is_in(&segments.oldest().unwrap()));
    }
}
