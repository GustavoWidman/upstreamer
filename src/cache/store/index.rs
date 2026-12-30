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

pub(super) const MAX_VARIANTS: usize = 16;
pub(super) const ARRIVED: Range<u64> = 1..1 << 40;
const JOINABLE: Duration = Duration::from_secs(5);
const MARKED: Duration = Duration::from_secs(120);
const MARKS: usize = 8;

pub(super) type Slots<M> = SmallVec<Slot<M>, 1>;

pub(super) struct Shard<M> {
    epoch: Epoch,
    index: Mutex<Index<M>>,
}

/// Has a cache line of its own, because every hit reads it while the lock beside it is written.
#[repr(align(64))]
struct Epoch(AtomicU64);

#[derive(Clone)]
pub(super) struct Slot<M> {
    pub version: u64,
    pub record: Extent,
    pub key_len: u32,
    pub used: Used,
    pub body: Extent,
    pub meta: M,
}

#[derive(Clone, Copy, Debug)]
pub(super) struct Used(u32);

impl Used {
    const MEMORY: u32 = 1 << 31;
    const DISK: u32 = 1 << 30;
    const BOTH: u32 = Used::MEMORY | Used::DISK;
    pub const MAX_KEY: usize = Used::DISK as usize - 1;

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

    pub fn since(self, segment: &Segment) -> bool {
        self.0 & Used::bit(segment) != 0
    }

    pub fn clear(&mut self, segment: &Segment) {
        self.0 &= !Used::bit(segment);
    }
}

pub(super) struct Fill<M> {
    pub uri: u64,
    pub version: u64,
    pub key: Arc<[u8]>,
    pub url: usize,
    pub asked: Vec<u8>,
    started: Instant,
    state: watch::Receiver<State<M>>,
}

#[derive(Clone, Copy)]
struct Mark {
    key: u64,
    until: Option<Instant>,
}

pub(super) struct Index<M> {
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

    pub fn epoch(&self) -> u64 {
        self.epoch.0.load(Ordering::Acquire)
    }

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

    pub fn answers(&self, key: &[u8], matches: &impl Fn(&[u8], &M) -> bool) -> bool {
        self.key() == key && !self.body.segment.has_failed() && matches(self.head(), &self.meta)
    }
}

pub(super) enum Joined<M> {
    Follow(watch::Receiver<State<M>>),
    Lead(u64, watch::Sender<State<M>>),
    Alone,
}

impl<M> Index<M> {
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

    pub fn leave(&mut self, version: u64) -> bool {
        let at = self.fills.iter().position(|f| f.version == version);
        at.map(|at| self.fills.swap_remove(at)).is_some()
    }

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
    fn may_answer(&self, matches: &impl Fn(&[u8], &M) -> bool) -> bool {
        match &*self.state.borrow() {
            State::Waiting => true,
            State::Head(head) | State::Whole(head, _) => matches(&head.bytes, &head.meta),
            State::Ended(_) => false,
        }
    }

    fn whole(&self) -> Option<Instant> {
        match &*self.state.borrow() {
            State::Whole(_, until) => Some(*until),
            _ => None,
        }
    }
}

fn mark_of(uri: u64, key: &[u8]) -> u64 {
    use std::hash::Hasher;
    let mut hasher = rustc_hash::FxHasher::with_seed(uri as usize);
    hasher.write(key);
    hasher.finish()
}
