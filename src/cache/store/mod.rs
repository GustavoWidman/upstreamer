//! The store of the response cache: responses up to a budget, shared by every core. They are in
//! memory, or their bodies are in files and only keys and heads are in memory.
//!
//! A response is opaque here: a key, the bytes of a head, a fixed-size `M` beside it and a body.
//! What they mean, how long they are good for and which variant answers a request is the
//! caller's to say, through the `matches` functions it passes.
//!
//! # Structure
//!
//! - `region`: one mapping as long as the budget. Nothing else holds stored bytes, so the
//!   budget is kept at every moment, by construction.
//! - `file`: the files of a store on disk, each written once.
//! - `segment`: the ranges of the region, or the files, that objects are written into, one after
//!   the other. An object over a quarter of a segment gets one of its own.
//! - `index`: 1024 shards, each a lock over the slots (where an object is) and the fills (whose
//!   response is on its way), and an epoch that changes with the slots.
//! - `local`: a core's own copy of the slots it uses. While the epoch is the same, a hit takes
//!   no lock, writes nothing that another core reads and allocates nothing.
//! - `fill`: one request to the origin for all who want its response.
//! - `evict`: the store's thread, which has memory ready before it is needed.
//! - `disk`: the other thread of a store on disk, which alone writes there.
//! - `handover`: a store in memory on its way to the process that takes over.
//!
//! # What everything rests on
//!
//! **Written once.** A byte of a segment has one writer, before anyone can see it, and is not
//! written again until every reference to the segment is gone. So readers need no lock, and a
//! response being sent stays whole through invalidation and eviction. A new head for an old
//! body is a new record beside it. A file is not even written again then: it is unlinked, and the
//! next segment is another file.
//!
//! **The shard's lock decides.** Whether an object is there is what its slot says under the
//! lock. A fill stores its response only if it is still registered at that moment; an
//! invalidation removes the slots and the fills in one step; eviction copies an object without
//! the lock and then moves the slot only if it still says what was copied.
//!
//! # Memory
//!
//! Beside the budget: the index, up to 220 bytes an object with an `M` of 32 bytes; copies of the
//! responses in flight, an eighth of the budget at most; and each core's pages, which for a store
//! on disk have up to 8 MiB of small bodies.

pub(super) mod disk;
mod evict;
mod file;
mod fill;
pub(super) mod handover;
mod index;
mod local;
mod region;
mod segment;
#[cfg(test)]
mod tests;

pub(crate) use fill::{Ended, FillGuard, Role};
pub(crate) use local::{Local, Object, Reading, Stored};

pub(crate) use disk::saved::Token;
use disk::{Disk, Job};
use handover::Outbound;
pub(crate) use handover::{Ear, Heir, Inbound};
use index::{ARRIVED, Shard, Slot};
use segment::Segments;
use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::io;
use std::path::PathBuf;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::JoinHandle;
use tokio::sync::watch;

const SHARDS: usize = 1024;
/// A body up to this size is written to the socket in one go, so its segment is not held for
/// long. A larger one counts as a reader of its segment.
const SMALL_BODY: usize = 64 * 1024;
const MIB: usize = 1024 * 1024;
const MIN_BUDGET: usize = 8 * MIB;

/// What the caller keeps beside the head of a response.
pub(crate) trait Meta: Copy + Send + Sync + 'static {
    /// The length of its form in the index file.
    const LEN: usize;
    /// Appends that form.
    fn write(&self, out: &mut Vec<u8>);
    /// Reads it back from `LEN` bytes.
    fn read(bytes: &[u8]) -> Option<Self>;
    /// What of a head tells the response from the others of its key: with the same bytes, two
    /// answer the same requests. None if `head` is none.
    fn variant(head: &[u8]) -> Option<&[u8]>;
    /// Whether a key means the same in every process. An object with one that does not is of no use
    /// to the next.
    fn travels(key: &[u8]) -> bool;
}

/// What a purge is asked about: a key, where the URL starts in it, and what else is known.
pub(crate) type Picks = dyn Fn(&[u8], usize, About<'_>) -> bool + Send + Sync;

pub(crate) enum About<'a> {
    /// The head of an object.
    Head(&'a [u8]),
    /// What [`FillGuard::asked`] was given.
    Asked(&'a [u8]),
}

/// Responses shared by every core. Cores look things up through a [`Local`].
pub(crate) struct Store<M: Meta> {
    shards: Box<[Shard<M>]>,
    /// The segments in memory: of whole responses, or of the keys and heads of a store on disk.
    segments: Segments,
    /// The bodies of a store on disk.
    disk: Option<Disk<M>>,
    /// The process before this one, which says what it changes and sends what it had.
    inbound: Option<Inbound<M>>,
    /// The process that takes over from this one, which a store in memory sends what it has.
    outbound: Mutex<Option<Arc<Outbound>>>,
    /// Whether there is one.
    telling: AtomicBool,
    /// Bytes that the copies of fills in flight hold.
    copies: AtomicUsize,
    objects: AtomicU64,
    evictions: AtomicU64,
    no_room: AtomicU64,
    /// Changes when cores should look at their pages. True once the store has shut down.
    evicted: watch::Sender<bool>,
    phase: AtomicU8,
    /// Hashes URLs with a key that no client knows: two URLs with one hash would push out each
    /// other's variants.
    seed: RandomState,
    thread: Mutex<Option<JoinHandle<()>>>,
}

/// What a store does. It goes from one to the next and never back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
enum Phase {
    /// Finds out what is on the disk. Lookups miss, no fill starts.
    Loading,
    Open,
    /// Shutting down or shut down: as while it loads.
    Closed,
    /// The same, and another process has what was stored: it is told what is invalidated.
    HandedOver,
}

/// Where a store keeps bodies on disk, and how much it may take.
pub(crate) struct OnDisk {
    pub dir: PathBuf,
    /// Bytes of bodies in files.
    pub size: usize,
    /// How many files it may have open.
    pub files: usize,
    /// Bytes of keys and heads in memory.
    pub memory: usize,
    /// The handover that started this process, for the first store of it.
    pub token: Option<Token>,
}

/// A store's counters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Stats {
    /// Memory held for responses, free or not, or the files of a store on disk. Never more than
    /// the budget.
    pub bytes: usize,
    pub objects: u64,
    /// Objects removed to make room, since the start.
    pub evictions: u64,
    /// Responses not stored because there was no room for them, since the start.
    pub no_room: u64,
    /// Of a store on disk.
    pub disk_errors: Option<u64>,
}

/// The length of the segments that a budget is divided into.
fn segment_of(budget: usize, least: usize) -> usize {
    (budget / 32).clamp(least, 256 * MIB)
}

impl<M: Meta> Store<M> {
    /// The smallest budget a store works with.
    pub const MIN_BUDGET: usize = MIN_BUDGET;

    /// A store that holds at most `budget` bytes of responses, and its thread.
    pub fn new(budget: usize, inbound: Option<Inbound<M>>) -> io::Result<Arc<Store<M>>> {
        check_budget(budget)?;
        Self::with_segment(budget, segment_of(budget, MIB), None, inbound)
    }

    /// Whether the process before this one still sends responses.
    pub fn is_arriving(&self) -> bool {
        self.inbound.as_ref().is_some_and(Inbound::is_arriving)
    }

    /// A store that has its bodies on disk, and its threads. It opens once the directory is its
    /// own, whoever has it before; until then nothing is found in it or stored.
    pub fn on_disk(at: OnDisk, inbound: Option<Inbound<M>>) -> io::Result<Arc<Store<M>>> {
        check_budget(at.size)?;
        check_budget(at.memory)?;
        Self::with_files(at, MIB, inbound)
    }

    /// The segments on disk are at least `least` bytes long, and `size` at least eight of them.
    fn with_files(
        at: OnDisk,
        least: usize,
        inbound: Option<Inbound<M>>,
    ) -> io::Result<Arc<Store<M>>> {
        let memory = at.memory;
        let (disk, ends) = Disk::new(at, least);
        let store = Self::with_segment(memory, segment_of(memory, MIB), Some(disk), inbound)?;
        if let Some(disk) = &store.disk {
            disk.start(&store, ends)?;
        }
        Ok(store)
    }

    /// `budget` is at least eight segments.
    fn with_segment(
        budget: usize,
        segment: usize,
        disk: Option<Disk<M>>,
        inbound: Option<Inbound<M>>,
    ) -> io::Result<Arc<Store<M>>> {
        let phase = match disk {
            None => Phase::Open,
            Some(_) => Phase::Loading,
        };
        let store = Arc::new(Store {
            shards: (0..SHARDS).map(|_| Shard::new()).collect(),
            segments: Segments::new(budget, segment)?,
            copies: AtomicUsize::new(0),
            objects: AtomicU64::new(0),
            evictions: AtomicU64::new(0),
            no_room: AtomicU64::new(0),
            evicted: watch::Sender::new(false),
            phase: AtomicU8::new(phase as u8),
            seed: RandomState::new(),
            disk,
            inbound,
            outbound: Mutex::new(None),
            telling: AtomicBool::new(false),
            thread: Mutex::new(None),
        });
        let (weak, pool) = (Arc::downgrade(&store), store.segments.pool.clone());
        // The first segment, by the time the first response comes.
        pool.chore();
        let thread = std::thread::Builder::new()
            .name("cache".into())
            .spawn(move || evict::run(weak, pool))?;
        *store.thread() = Some(thread);
        if let Some(inbound) = &store.inbound {
            inbound.ear.add(&store);
        }
        Ok(store)
    }

    /// The largest object, key and head included, that can be stored: an eighth of the budget.
    pub fn largest(&self) -> usize {
        match &self.disk {
            None => self.segments.pool.largest(),
            Some(disk) => segment::largest(disk.files.size()),
        }
    }

    /// What the copies of all fills in flight may take: of a store in memory, what the largest
    /// object may.
    fn most_copies(&self) -> usize {
        match &self.disk {
            None => self.largest(),
            Some(disk) => disk.most_copies(),
        }
    }

    /// The hash of a URL, which names what is stored for it. Another in each store.
    pub fn hash(&self, url: &[u8]) -> u64 {
        let mut hasher = self.seed.build_hasher();
        hasher.write(url);
        hasher.finish()
    }

    fn is(&self, phase: Phase) -> bool {
        self.phase.load(Ordering::Acquire) == phase as u8
    }

    /// Whether a response may be stored. Asked with the lock of its shard: a store in memory that
    /// hands over changes its phase first and then, with the lock, empties each shard. One on disk
    /// leaves what was queued before to the next process as well.
    fn stores(&self) -> bool {
        self.disk.is_some() || self.is(Phase::Open)
    }

    /// Goes from one phase to the next, unless it is past the first.
    fn enter(&self, from: Phase, to: Phase) {
        let _ =
            self.phase
                .compare_exchange(from as u8, to as u8, Ordering::AcqRel, Ordering::Acquire);
    }

    /// What is stored for the URL is invalid from here on, in the process that has taken over from
    /// this one too.
    pub fn changed(&self, url: &[u8]) {
        self.invalidate(self.hash(url));
        self.tell(url);
    }

    /// Tells the process that takes over, if there is one, that what it has of the URL is invalid.
    /// Comes after that is removed here: a store that hands over in between has not left it, and one
    /// that did before says so.
    pub fn tell(&self, url: &[u8]) {
        match &self.disk {
            Some(disk) if self.is(Phase::HandedOver) => disk.ask(Job::Tell(url.to_vec())),
            Some(_) => {}
            None => {
                if let Some(out) = self.teller() {
                    out.tell(url);
                }
            }
        }
    }

    /// [`Store::tell`] of every URL.
    fn tell_all(&self) {
        match &self.disk {
            Some(disk) if self.is(Phase::HandedOver) => disk.ask(Job::TellAll),
            Some(_) => {}
            None => {
                if let Some(out) = self.teller() {
                    out.tell_all();
                }
            }
        }
    }

    fn teller(&self) -> Option<Arc<Outbound>> {
        let telling = self.telling.load(Ordering::Acquire);
        telling.then(|| self.outbound().clone()).flatten()
    }

    fn outbound(&self) -> MutexGuard<'_, Option<Arc<Outbound>>> {
        self.outbound.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The origin has answered a request for the URI: what the process before this one still sends
    /// of it is older, and is not stored.
    fn outdates(&self, uri: u64) {
        if let Some(inbound) = &self.inbound {
            inbound.note(uri);
        }
    }

    /// For the next two minutes requests for the key do not wait for each other, as after
    /// [`FillGuard::refuse`].
    pub fn mark(&self, uri: u64, key: &[u8]) {
        self.shard(uri).lock().mark(uri, key);
    }

    /// Removes every object and every fill of a URI. No lookup that starts after this returns
    /// finds one of them, and no fill that started before stores anything.
    pub fn invalidate(&self, uri: u64) {
        // First: see `handover`.
        self.outdates(uri);
        if !self.note(uri) {
            self.remove_uri(uri);
        }
    }

    /// Removes the objects of a URI that the process before this one has sent.
    fn remove_arrived(&self, uri: u64) {
        let shard = self.shard(uri);
        let mut gone = Vec::new();
        let mut index = shard.lock();
        if let Some(slots) = index.slots.get_mut(&uri) {
            let arrived = |slot: &Slot<M>| ARRIVED.contains(&slot.version);
            while let Some(at) = slots.iter().position(arrived) {
                gone.push(slots.remove(at));
            }
            if slots.is_empty() {
                index.slots.remove(&uri);
            }
        }
        if !gone.is_empty() {
            shard.bump();
        }
        drop(index);
        self.forget(gone);
    }

    fn remove_uri(&self, uri: u64) {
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

    /// Removes every object and every fill that `picks` picks, with one shard locked at a time, and
    /// returns how many objects those were. No lookup that starts after this returns finds one of
    /// them, and no fill that started before stores anything.
    ///
    /// `None` while the store loads: it opens without them. It goes through all there is, so call it
    /// from a thread that serves no one.
    pub fn purge(&self, picks: Arc<Picks>) -> Option<usize> {
        // Noted first, as in `invalidate`.
        if let Some(inbound) = &self.inbound {
            inbound.note_purge(picks.clone());
        }
        let picks = self.note_purge(picks)?;
        Some(self.remove_picked(&*picks))
    }

    fn remove_picked(&self, picks: &Picks) -> usize {
        let mut count = 0;
        for shard in &self.shards {
            let mut gone = Vec::new();
            let mut index = shard.lock();
            index
                .fills
                .retain(|fill| !picks(&fill.key, fill.url, About::Asked(&fill.asked)));
            index.slots.retain(|_, slots| {
                let picked =
                    |slot: &Slot<M>| picks(slot.key(), slot.used.url(), About::Head(slot.head()));
                while let Some(at) = slots.iter().position(picked) {
                    gone.push(slots.remove(at));
                }
                !slots.is_empty()
            });
            if !gone.is_empty() {
                shard.bump();
            }
            drop(index);
            count += gone.len();
            self.forget(gone);
        }
        count
    }

    /// Removes one object, unless it was replaced since it was looked up. The process that has
    /// taken over from this one may have it too, and removes all of the URL.
    pub fn remove(&self, object: &Object<M>) {
        self.outdates(object.uri);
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
        self.tell(&object.slot.key()[object.slot.used.url()..]);
    }

    /// Has nothing stored of the fill of that [version](FillGuard::version), if it is still in
    /// flight. A response that waits for the disk is, and no lookup finds it.
    pub fn withdraw(&self, uri: u64, version: u64) {
        self.shard(uri).lock().leave(version);
    }

    /// Removes every object and every fill, and gives the memory back to the system as it comes
    /// free. The next fill takes some again.
    pub fn clear(&self) {
        if let Some(inbound) = &self.inbound {
            inbound.note_all();
        }
        // Retired first: a fill that ends meanwhile stores nothing in a shard already emptied.
        let segments = self.segments.retire_all();
        self.take_slots(|slots| self.forget(slots));
        drop(segments);
        self.segments.pool.wake();
        self.evicted.send_modify(|_| {});
    }

    /// Takes every object and every fill out of the index. `each` gets the objects of a shard.
    fn take_slots(&self, mut each: impl FnMut(&mut dyn Iterator<Item = Slot<M>>)) {
        for shard in &self.shards {
            let mut index = shard.lock();
            index.fills.clear();
            let slots = std::mem::take(&mut index.slots);
            shard.bump();
            drop(index);
            each(&mut slots.into_values().flatten());
        }
    }

    pub fn stats(&self) -> Stats {
        let files = self.disk.as_ref().map(|disk| &disk.files);
        Stats {
            bytes: files.map_or_else(|| self.segments.pool.held(), |files| files.held()),
            disk_errors: files.map(|files| files.errors()),
            objects: self.objects.load(Relaxed),
            evictions: self.evictions.load(Relaxed),
            no_room: self.no_room.load(Relaxed),
        }
    }

    /// Clears the store, stops its thread and waits for it. Nothing is stored from here on;
    /// bodies being sent stay whole. Call it from a thread that serves no one, also for a store
    /// that another replaces: it does the work that the last reference to drop would.
    ///
    /// A store on disk does the same in its own time, since a disk may keep it waiting, and
    /// deletes its files.
    pub fn shutdown(&self) {
        self.phase.store(Phase::Closed as u8, Ordering::Release);
        match &self.disk {
            None => self.empty(),
            Some(disk) => disk.ask(Job::Discard),
        }
    }

    /// Clears the store, and stops the thread that makes memory ready.
    fn empty(&self) {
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

impl<M: Meta> Store<M> {
    fn shard(&self, uri: u64) -> &Shard<M> {
        // Spread by the high bits, as the map inside a shard uses the low ones.
        &self.shards[(uri.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 54) as usize]
    }

    fn thread(&self) -> MutexGuard<'_, Option<JoinHandle<()>>> {
        self.thread.lock().unwrap_or_else(|e| e.into_inner())
    }
}

impl<M: Meta> Drop for Store<M> {
    /// Stops the threads without waiting for them.
    fn drop(&mut self) {
        self.segments.pool.stop();
        if let Some(disk) = &self.disk {
            disk.files.wake();
        }
    }
}

fn check_budget(budget: usize) -> io::Result<()> {
    if budget < MIN_BUDGET {
        let kind = io::ErrorKind::InvalidInput;
        return Err(io::Error::new(kind, "a cache of less than 8 MiB"));
    }
    Ok(())
}

/// A number that no other call returns, in this process or another.
fn random() -> u64 {
    let mut bytes = [0; 8];
    aws_lc_rs::rand::fill(&mut bytes).expect("the system gives random bytes");
    u64::from_ne_bytes(bytes)
}
