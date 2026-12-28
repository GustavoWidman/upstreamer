//! The index: which objects and which fills there are, by URI hash, in shards of a lock each.

use super::fill::State;
use super::segment::{Extent, Segment};
use rustc_hash::FxHashMap;
use smallvec::SmallVec;
use std::ops::Range;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;
use tokio::sync::watch;
use tokio::time::Instant;

/// The most variants kept of a URI, and the most fills of a key at a time. The variant least
/// recently used makes way.
pub(super) const MAX_VARIANTS: usize = 16;
/// The versions of objects that another process stored: earlier than any fill of this one.
pub(super) const ARRIVED: Range<u64> = 1..1 << 40;
/// A fill older than this takes no new followers.
const JOINABLE: Duration = Duration::from_secs(5);
/// How long a mark lasts.
const MARKED: Duration = Duration::from_secs(120);
/// Marks a shard keeps. The one that ends first makes way.
const MARKS: usize = 8;

pub(super) type Slots<M> = SmallVec<[Slot<M>; 1]>;

pub(super) struct Shard<M> {
    epoch: Epoch,
    index: Mutex<Index<M>>,
}

/// On a cache line of its own: every hit reads it, and the lock beside it is written.
#[repr(align(64))]
struct Epoch(AtomicU64);

/// An object as the index has it.
#[derive(Clone)]
pub(super) struct Slot<M> {
    /// The fill that stored it: a higher version of a shard comes from a later request.
    pub version: u64,
    /// The key, then the head.
    pub record: Extent,
    pub key_len: u32,
    pub used: Used,
    /// In the segment of the record, or in one on disk.
    pub body: Extent,
    pub meta: M,
}

/// Whether an object was looked up since it was stored or last moved, and where the URL starts in
/// its key.
///
/// The memory and the disk of a store are evicted each at its own pace, so each has a bit that it
/// alone clears: what one has just moved is not unused to the other. A bit is cleared only along
/// with a new epoch, so a core that saw both set need not set them again while the epoch lasts.
#[derive(Clone, Copy, Debug)]
pub(super) struct Used(u32);

impl Used {
    const MEMORY: u32 = 1 << 31;
    const DISK: u32 = 1 << 30;
    const BOTH: u32 = Used::MEMORY | Used::DISK;
    /// No key is as long.
    pub const MAX_KEY: usize = Used::DISK as usize - 1;

    /// Not looked up yet. The URL is what the key has from `url` on.
    pub fn new(url: usize) -> Used {
        assert!(url <= Used::MAX_KEY);
        Used(url as u32)
    }

    pub fn url(self) -> usize {
        (self.0 & !Used::BOTH) as usize
    }

    pub fn mark(&mut self) {
        self.0 |= Used::BOTH;
    }

    pub fn is_marked(self) -> bool {
        self.0 & Used::BOTH == Used::BOTH
    }

    fn bit(segment: &Segment) -> u32 {
        match segment.file() {
            None => Used::MEMORY,
            Some(_) => Used::DISK,
        }
    }

    /// Whether it was, for whoever evicts `segment`.
    pub fn since(self, segment: &Segment) -> bool {
        self.0 & Used::bit(segment) != 0
    }

    /// Starts anew for whoever evicts `segment`.
    pub fn clear(&mut self, segment: &Segment) {
        self.0 &= !Used::bit(segment);
    }
}

/// A fill in flight.
pub(super) struct Fill<M> {
    pub uri: u64,
    pub version: u64,
    pub key: Arc<[u8]>,
    /// Where the URL starts in the key.
    pub url: usize,
    /// What [`FillGuard::asked`](super::FillGuard::asked) was given.
    pub asked: Vec<u8>,
    started: Instant,
    state: watch::Receiver<State<M>>,
}

/// A key whose responses are not stored.
#[derive(Clone, Copy)]
struct Mark {
    key: u64,
    until: Option<Instant>,
}

/// What a shard's lock guards.
pub(super) struct Index<M> {
    /// The variants of a URI, the least recently used first.
    pub slots: FxHashMap<u64, Slots<M>>,
    pub fills: Vec<Fill<M>>,
    marks: [Mark; MARKS],
    versions: u64,
}

impl<M> Shard<M> {
    pub fn new() -> Shard<M> {
        Shard {
            epoch: Epoch(AtomicU64::new(0)),
            index: Mutex::new(Index {
                slots: FxHashMap::default(),
                fills: Vec::new(),
                marks: [Mark {
                    key: 0,
                    until: None,
                }; MARKS],
                versions: ARRIVED.end,
            }),
        }
    }

    pub fn lock(&self) -> MutexGuard<'_, Index<M>> {
        self.index.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Changes whenever the slots do. Read under the lock, it names what the lock showed.
    pub fn epoch(&self) -> u64 {
        self.epoch.0.load(Ordering::Acquire)
    }

    /// Under the lock, with every change of the slots.
    pub fn bump(&self) {
        self.epoch.0.fetch_add(1, Ordering::Release);
    }
}

impl<M> Slot<M> {
    pub fn key(&self) -> &[u8] {
        &self.record.bytes()[..self.key_len as usize]
    }

    pub fn head(&self) -> &[u8] {
        &self.record.bytes()[self.key_len as usize..]
    }

    pub fn touches(&self, segment: &Arc<Segment>) -> bool {
        self.record.is_in(segment) || self.body.is_in(segment)
    }

    /// Never for an object whose body cannot be read: a lookup misses it, and so it is absent to
    /// a request that asks for a role.
    pub fn answers(&self, key: &[u8], matches: &impl Fn(&[u8], &M) -> bool) -> bool {
        self.key() == key && !self.body.segment.has_failed() && matches(self.head(), &self.meta)
    }
}

/// What [`Index::join`] found.
pub(super) enum Joined<M> {
    /// A fill to follow.
    Follow(watch::Receiver<State<M>>),
    /// The caller's own fill, registered: its version and where it says how it goes.
    Lead(u64, watch::Sender<State<M>>),
    Alone,
}

impl<M> Index<M> {
    /// The latest of the objects that answer a request.
    pub fn latest(
        &self,
        uri: u64,
        key: &[u8],
        matches: &impl Fn(&[u8], &M) -> bool,
    ) -> Option<&Slot<M>> {
        let slots = self.slots.get(&uri)?.iter();
        slots
            .filter(|slot| slot.answers(key, matches))
            .max_by_key(|slot| slot.version)
    }

    /// Joins the latest fill whose response the request may share, or registers another. Without
    /// `shares`, only the latter.
    pub fn join(
        &mut self,
        uri: u64,
        key: &Arc<[u8]>,
        url: usize,
        shares: Option<&impl Fn(&[u8], &M) -> bool>,
        may_lead: bool,
    ) -> Joined<M> {
        let now = Instant::now();
        let of_key = self.fills.iter().filter(|f| f.uri == uri && f.key == *key);
        let joinable = of_key
            .clone()
            .filter(|f| now - f.started < JOINABLE || f.whole().is_some())
            .filter(|f| shares.is_some_and(|shares| f.may_answer(shares)))
            .max_by_key(|f| f.version);
        if let Some(fill) = joinable {
            // Another copy of what waits for the disk would only wait behind it.
            let late = fill.whole().is_some_and(|until| now >= until);
            return if late || self.marked(uri, key) {
                Joined::Alone
            } else {
                Joined::Follow(fill.state.clone())
            };
        }
        if !may_lead || of_key.count() >= MAX_VARIANTS {
            return Joined::Alone;
        }
        self.versions += 1;
        let (tx, state) = watch::channel(State::Waiting);
        self.fills.push(Fill {
            uri,
            version: self.versions,
            key: key.clone(),
            url,
            asked: Vec::new(),
            started: now,
            state,
        });
        Joined::Lead(self.versions, tx)
    }

    /// Removes a fill. False: it was not registered any more, so nothing of it may be stored.
    pub fn leave(&mut self, version: u64) -> bool {
        let at = self.fills.iter().position(|f| f.version == version);
        at.map(|at| self.fills.swap_remove(at)).is_some()
    }

    /// Removes a fill whose response is about to be stored, and every earlier one that might
    /// store an older response over it. False: nothing of it may be stored, as it was not
    /// registered any more or a later response is there.
    pub fn settle(
        &mut self,
        uri: u64,
        key: &[u8],
        version: u64,
        matches: &impl Fn(&[u8], &M) -> bool,
    ) -> bool {
        let later = |slot: &Slot<M>| slot.version > version;
        if !self.leave(version) || self.latest(uri, key, matches).is_some_and(later) {
            return false;
        }
        self.fills.retain(|f| {
            f.version > version || f.uri != uri || *f.key != *key || !f.may_answer(matches)
        });
        let hash = mark_of(uri, key);
        for mark in self.marks.iter_mut().filter(|m| m.key == hash) {
            mark.until = None;
        }
        true
    }

    /// Numbers the slots anew from 1, in the order they had, so that every fill to come is later
    /// than all of them.
    pub fn renumber(&mut self) {
        let slots = self.slots.values_mut().flatten();
        let mut versions: Vec<_> = slots.map(|slot| &mut slot.version).collect();
        versions.sort_unstable();
        self.versions = versions.len() as u64;
        for (version, new) in versions.into_iter().zip(1..) {
            *version = new;
        }
    }

    pub fn marked(&self, uri: u64, key: &[u8]) -> bool {
        let hash = mark_of(uri, key);
        let lasts = |until| Instant::now() < until;
        let mut marks = self.marks.iter();
        marks.any(|m| m.key == hash && m.until.is_some_and(lasts))
    }

    pub fn mark(&mut self, uri: u64, key: &[u8]) {
        let hash = mark_of(uri, key);
        let same = self.marks.iter().position(|m| m.key == hash);
        let first = (0..MARKS).min_by_key(|&i| self.marks[i].until);
        self.marks[same.or(first).unwrap_or(0)] = Mark {
            key: hash,
            until: Some(Instant::now() + MARKED),
        };
    }
}

impl<M> Fill<M> {
    /// Whether the response may answer a request: it does, or its head is not known yet.
    fn may_answer(&self, matches: &impl Fn(&[u8], &M) -> bool) -> bool {
        match &*self.state.borrow() {
            State::Waiting => true,
            State::Head(head) | State::Whole(head, _) => matches(&head.bytes, &head.meta),
            State::Ended(_) => false,
        }
    }

    /// Until when others wait for a response that is complete.
    fn whole(&self) -> Option<Instant> {
        match &*self.state.borrow() {
            State::Whole(_, until) => Some(*until),
            _ => None,
        }
    }
}

/// Two keys with one mark hash share their marks, which costs one of them its followers.
fn mark_of(uri: u64, key: &[u8]) -> u64 {
    use std::hash::Hasher;
    let mut hasher = rustc_hash::FxHasher::with_seed(uri as usize);
    hasher.write(key);
    hasher.finish()
}
