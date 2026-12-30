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
const SMALL_BODY: usize = 64 * 1024;
const MIB: usize = 1024 * 1024;
const MIN_BUDGET: usize = 8 * MIB;

pub(crate) trait Meta: Copy + Send + Sync + 'static {
    const LEN: usize;
    fn write(&self, out: &mut Vec<u8>);
    fn read(bytes: &[u8]) -> Option<Self>;
    fn variant(head: &[u8]) -> Option<&[u8]>;
    fn travels(key: &[u8]) -> bool;
}

pub(crate) type Picks = dyn Fn(&[u8], usize, About<'_>) -> bool + Send + Sync;

pub(crate) enum About<'a> {
    Head(&'a [u8]),
    Asked(&'a [u8]),
}

pub(crate) struct Store<M: Meta> {
    shards: Box<[Shard<M>]>,
    segments: Segments,
    disk: Option<Disk<M>>,
    inbound: Option<Inbound<M>>,
    outbound: Mutex<Option<Arc<Outbound>>>,
    telling: AtomicBool,
    copies: AtomicUsize,
    objects: AtomicU64,
    evictions: AtomicU64,
    no_room: AtomicU64,
    evicted: watch::Sender<bool>,
    phase: AtomicU8,
    seed: RandomState,
    thread: Mutex<Option<JoinHandle<()>>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
enum Phase {
    Loading,
    Open,
    Closed,
    HandedOver,
}

pub(crate) struct OnDisk {
    pub dir: PathBuf,
    pub size: usize,
    pub files: usize,
    pub memory: usize,
    pub token: Option<Token>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Stats {
    pub bytes: usize,
    pub objects: u64,
    pub evictions: u64,
    pub no_room: u64,
    pub disk_errors: Option<u64>,
}

fn segment_of(budget: usize, least: usize) -> usize {
    (budget / 32).clamp(least, 256 * MIB)
}

impl<M: Meta> Store<M> {
    pub const MIN_BUDGET: usize = MIN_BUDGET;

    pub fn new(budget: usize, inbound: Option<Inbound<M>>) -> io::Result<Arc<Store<M>>> {
        check_budget(budget)?;
        Self::with_segment(budget, segment_of(budget, MIB), None, inbound)
    }

    pub fn is_arriving(&self) -> bool {
        self.inbound.as_ref().is_some_and(Inbound::is_arriving)
    }

    pub fn on_disk(at: OnDisk, inbound: Option<Inbound<M>>) -> io::Result<Arc<Store<M>>> {
        check_budget(at.size)?;
        check_budget(at.memory)?;
        Self::with_files(at, MIB, inbound)
    }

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

    pub fn largest(&self) -> usize {
        match &self.disk {
            None => self.segments.pool.largest(),
            Some(disk) => segment::largest(disk.files.size()),
        }
    }

    fn most_copies(&self) -> usize {
        match &self.disk {
            None => self.largest(),
            Some(disk) => disk.most_copies(),
        }
    }

    /// The same for every way to write the host of the URL, so that a change finds them all.
    pub fn hash(&self, url: &[u8]) -> u64 {
        let mut hasher = self.seed.build_hasher();
        hasher.write(&super::purge::with_one_host(url));
        hasher.finish()
    }

    fn is(&self, phase: Phase) -> bool {
        self.phase.load(Ordering::Acquire) == phase as u8
    }

    fn stores(&self) -> bool {
        self.disk.is_some() || self.is(Phase::Open)
    }

    fn enter(&self, from: Phase, to: Phase) {
        let _ =
            self.phase
                .compare_exchange(from as u8, to as u8, Ordering::AcqRel, Ordering::Acquire);
    }

    pub fn changed(&self, url: &[u8]) {
        self.invalidate(self.hash(url));
        self.tell(url);
    }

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

    fn outdates(&self, uri: u64) {
        if let Some(inbound) = &self.inbound {
            inbound.note(uri);
        }
    }

    pub fn mark(&self, uri: u64, key: &[u8]) {
        self.shard(uri).lock().mark(uri, key);
    }

    pub fn invalidate(&self, uri: u64) {
        self.outdates(uri);
        if !self.note(uri) {
            self.remove_uri(uri);
        }
    }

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

    pub fn purge(&self, picks: Arc<Picks>) -> Option<usize> {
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

    pub fn withdraw(&self, uri: u64, version: u64) {
        self.shard(uri).lock().leave(version);
    }

    pub fn clear(&self) {
        if let Some(inbound) = &self.inbound {
            inbound.note_all();
        }
        let segments = self.segments.retire_all();
        self.take_slots(|slots| self.forget(slots));
        drop(segments);
        self.segments.pool.wake();
        self.evicted.send_modify(|_| {});
    }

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

    pub fn shutdown(&self) {
        self.phase.store(Phase::Closed as u8, Ordering::Release);
        match &self.disk {
            None => self.empty(),
            Some(disk) => disk.ask(Job::Discard),
        }
    }

    fn empty(&self) {
        self.clear();
        self.segments.pool.stop();
        self.evicted.send_replace(true);
        let thread = self.thread().take();
        if let Some(thread) = thread {
            let _ = thread.join();
        }
    }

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

fn random() -> u64 {
    let mut bytes = [0; 8];
    aws_lc_rs::rand::fill(&mut bytes).expect("the system gives random bytes");
    u64::from_ne_bytes(bytes)
}
