//! The store of the response cache: responses in memory, up to a budget, shared by every core.
//!
//! A response is opaque here: a key, the bytes of a head, a fixed-size `M` beside it and a body.
//! What they mean, how long they are good for and which variant answers a request is the
//! caller's to say, through the `matches` functions it passes.
//!
//! # Structure
//!
//! - `region`: one mapping as long as the budget. Nothing else holds stored bytes, so the
//!   budget is kept at every moment, by construction.
//! - `segment`: the ranges of it that objects are written into, one after the other. An object
//!   over a quarter of a segment gets one of its own.
//! - `index`: 1024 shards, each a lock over the slots (where an object is) and the fills (whose
//!   response is on its way), and an epoch that changes with the slots.
//! - `local`: a core's own copy of the slots it uses. While the epoch is the same, a hit takes
//!   no lock, writes nothing that another core reads and allocates nothing.
//! - `fill`: one request to the origin for all who want its response.
//! - `evict`: the store's thread, which has memory ready before it is needed.
//!
//! # What everything rests on
//!
//! **Written once.** A byte of a segment has one writer, before anyone can see it, and is not
//! written again until every reference to the segment is gone. So readers need no lock, and a
//! response being sent stays whole through invalidation and eviction. A new head for an old
//! body is a new record beside it.
//!
//! **The shard's lock decides.** Whether an object is there is what its slot says under the
//! lock. A fill stores its response only if it is still registered at that moment; an
//! invalidation removes the slots and the fills in one step; eviction copies an object without
//! the lock and then moves the slot only if it still says what was copied.
//!
//! # Memory
//!
//! Beside the budget: the index, up to 220 bytes an object with an `M` of 32 bytes; copies of the
//! responses in flight, an eighth of the budget at most; and each core's pages.

mod evict;
mod file;
mod fill;
mod index;
mod local;
mod region;
mod segment;
#[cfg(test)]
mod tests;

pub(crate) use fill::{Ended, FillGuard, Role};
pub(crate) use local::{Local, Object, Reading, Stored};

use index::{Shard, Slot};
use segment::Segments;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use tokio::sync::watch;

const SHARDS: usize = 1024;
/// A body up to this size is written to the socket in one go, so its segment is not held for
/// long. A larger one counts as a reader of its segment.
const SMALL_BODY: usize = 64 * 1024;
const MIB: usize = 1024 * 1024;

/// Responses in memory, shared by every core. Cores look things up through a [`Local`].
pub(crate) struct Store<M> {
    shards: Box<[Shard<M>]>,
    segments: Segments,
    /// Bytes that the copies of fills in flight hold.
    copies: AtomicUsize,
    objects: AtomicU64,
    evictions: AtomicU64,
    no_room: AtomicU64,
    /// Changes when cores should look at their pages. True once the store has shut down.
    evicted: watch::Sender<bool>,
    /// Shutting down or shut down: no fill starts.
    closed: AtomicBool,
    thread: Mutex<Option<JoinHandle<()>>>,
}

/// A store's counters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Stats {
    /// Memory held for responses, free or not. Never more than the budget.
    pub bytes: usize,
    pub objects: u64,
    /// Objects removed to make room, since the start.
    pub evictions: u64,
    /// Responses not stored because no memory was ready for them, since the start.
    pub no_room: u64,
}

impl<M: Copy + Send + Sync + 'static> Store<M> {
    /// The smallest budget a store works with.
    pub const MIN_BUDGET: usize = 8 * MIB;

    /// A store that holds at most `budget` bytes of responses, and its thread.
    pub fn new(budget: usize) -> io::Result<Arc<Store<M>>> {
        if budget < Self::MIN_BUDGET {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "a cache of less than 8 MiB",
            ));
        }
        Self::with_segment(budget, (budget / 32).clamp(MIB, 256 * MIB))
    }

    /// `budget` is at least eight segments.
    fn with_segment(budget: usize, segment: usize) -> io::Result<Arc<Store<M>>> {
        let store = Arc::new(Store {
            shards: (0..SHARDS).map(|_| Shard::new()).collect(),
            segments: Segments::new(budget, segment)?,
            copies: AtomicUsize::new(0),
            objects: AtomicU64::new(0),
            evictions: AtomicU64::new(0),
            no_room: AtomicU64::new(0),
            evicted: watch::Sender::new(false),
            closed: AtomicBool::new(false),
            thread: Mutex::new(None),
        });
        let (weak, pool) = (Arc::downgrade(&store), store.segments.pool.clone());
        // The first segment, by the time the first response comes.
        pool.chore();
        let thread = std::thread::Builder::new()
            .name("cache".into())
            .spawn(move || evict::run(weak, pool))?;
        *store.thread() = Some(thread);
        Ok(store)
    }

    /// The largest object, key and head included, that can be stored: an eighth of the budget.
    /// The copies of all fills in flight share the same limit.
    pub fn largest(&self) -> usize {
        self.segments.pool.largest()
    }

    /// Removes every object and every fill of a URI. No lookup that starts after this returns
    /// finds one of them, and no fill that started before stores anything.
    pub fn invalidate(&self, uri: u64) {
        let shard = self.shard(uri);
        let mut index = shard.lock();
        index.fills.retain(|fill| fill.uri != uri);
        let slots = index.slots.remove(&uri);
        if slots.is_some() {
            shard.bump();
        }
        drop(index);
        self.forget(slots.into_iter().flatten());
    }

    /// Removes one object, unless it was replaced since it was looked up.
    pub fn remove(&self, object: &Object<M>) {
        let shard = self.shard(object.uri);
        let mut index = shard.lock();
        let mut gone = None;
        if let Some(slots) = index.slots.get_mut(&object.uri) {
            let same = |slot: &Slot<M>| slot.version == object.slot.version;
            gone = slots.iter().position(same).map(|at| slots.remove(at));
            if slots.is_empty() {
                index.slots.remove(&object.uri);
            }
        }
        if gone.is_some() {
            shard.bump();
        }
        drop(index);
        self.forget(gone);
    }

    /// Removes every object and every fill, and gives the memory back to the system as it comes
    /// free. The next fill takes some again.
    pub fn clear(&self) {
        // Retired first: a fill that ends meanwhile stores nothing in a shard already emptied.
        let segments = self.segments.retire_all();
        for shard in &self.shards {
            let mut index = shard.lock();
            index.fills.clear();
            let slots = std::mem::take(&mut index.slots);
            shard.bump();
            drop(index);
            self.forget(slots.into_values().flatten());
        }
        drop(segments);
        self.segments.pool.wake();
        self.evicted.send_modify(|_| {});
    }

    pub fn stats(&self) -> Stats {
        Stats {
            bytes: self.segments.pool.held(),
            objects: self.objects.load(Relaxed),
            evictions: self.evictions.load(Relaxed),
            no_room: self.no_room.load(Relaxed),
        }
    }

    /// Clears the store, stops its thread and waits for it. Nothing is stored from here on;
    /// bodies being sent stay whole. Call it from a thread that serves no one, also for a store
    /// that another replaces: it does the work that the last reference to drop would.
    pub fn shutdown(&self) {
        self.closed.store(true, Relaxed);
        self.clear();
        self.segments.pool.stop();
        self.evicted.send_replace(true);
        let thread = self.thread().take();
        if let Some(thread) = thread {
            let _ = thread.join();
        }
    }

    /// Drops slots taken out of the index, with no lock held: a segment may go with the last.
    fn forget(&self, slots: impl IntoIterator<Item = Slot<M>>) {
        let gone = slots.into_iter().map(drop).count();
        self.objects.fetch_sub(gone as u64, Relaxed);
    }
}

impl<M> Store<M> {
    fn shard(&self, uri: u64) -> &Shard<M> {
        // Spread by the high bits, as the map inside a shard uses the low ones.
        &self.shards[(uri.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 54) as usize]
    }

    fn thread(&self) -> std::sync::MutexGuard<'_, Option<JoinHandle<()>>> {
        self.thread.lock().unwrap_or_else(|e| e.into_inner())
    }
}

impl<M> Drop for Store<M> {
    /// Stops the thread without waiting for it.
    fn drop(&mut self) {
        self.segments.pool.stop();
    }
}

/// A number that no other call returns, in this process or another.
fn random() -> u64 {
    let mut bytes = [0; 8];
    aws_lc_rs::rand::fill(&mut bytes).expect("the system gives random bytes");
    u64::from_ne_bytes(bytes)
}
