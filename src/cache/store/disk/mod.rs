//! Bodies on disk: what a core does about them, which is to queue jobs, and the thread that does
//! them.
//!
//! - `thread`: takes the jobs one after the other: writes bodies, publishes, syncs, closes files.
//! - `evict`: makes room, a file at a time.
//! - `open`: the directory: whose it is, and what is done at the start and the end.
//! - `saved`: the file that a store leaves there for the next one.
//! - `gone`: the file through which a process that has handed over tells what it invalidates.
//!
//! One thread does all of it, so that room is handed out in one place: no two writers share a
//! file, and nothing is evicted that is still being written. A core never waits for it.

mod evict;
mod gone;
mod open;
pub(in crate::cache) mod saved;
pub(super) mod thread;

use super::file::{Closing, Files, SegmentFile};
use super::handover::SENDING;
use super::segment::{Extent, Segment};
use super::{FillGuard, MIB, Meta, OnDisk, Phase, Picks, Store};
use crate::log::info;
use rustc_hash::FxHashSet;
use saved::Token;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use thread::{Thread, Writer};

/// The most that a body is held in memory for until it can be written: of unknown length, or too
/// short to be written while it arrives.
const MAX_HELD: usize = 16 * MIB;
/// The most that all fills hold in memory, with what is queued to be written.
const MAX_COPIES: usize = 64 * MIB;

/// How many URIs are noted. A store may load for long, if another process has the directory.
const MAX_NOTED: usize = 64 * 1024;
/// And how many purges, each with all it names.
const MAX_PURGES: usize = 64;

/// How long what is queued is still written once the process stops.
const FINISH: Duration = Duration::from_secs(1);
/// What a stop keeps for the index, of the time it has.
const WRITE_INDEX: Duration = Duration::from_millis(500);

/// What was invalidated while the objects of an earlier process are not there yet.
pub(super) struct Noted {
    /// None: every one, as they are too many.
    pub uris: Option<FxHashSet<u64>>,
    pub purges: Vec<Arc<Picks>>,
}

impl Default for Noted {
    fn default() -> Noted {
        Noted {
            uris: Some(FxHashSet::default()),
            purges: Vec::new(),
        }
    }
}

impl Noted {
    pub fn all(&mut self) {
        (self.uris, self.purges) = (None, Vec::new());
    }

    pub fn add(&mut self, uri: u64) {
        if let Some(uris) = &mut self.uris {
            uris.insert(uri);
            if uris.len() > MAX_NOTED {
                self.all();
            }
        }
    }

    pub fn purge(&mut self, picks: Arc<Picks>) {
        match self.purges.len() < MAX_PURGES {
            true if self.uris.is_some() => self.purges.push(picks),
            _ => self.all(),
        }
    }

    pub fn has(&self, uri: u64) -> bool {
        self.uris.as_ref().is_none_or(|uris| uris.contains(&uri))
    }
}

/// What a request compares a stored response with.
pub(super) type Matches<M> = Box<dyn Fn(&[u8], &M) -> bool + Send>;

#[cfg(test)]
type Work<M> = Box<dyn FnOnce(&mut Thread<M>, &Arc<Store<M>>) + Send>;

/// What the disk thread is asked for.
pub(super) enum Job<M: Meta> {
    Write(Chunk<M>),
    Publish(FillGuard<M>, Matches<M>),
    /// The last job: deletes everything.
    Discard,
    /// The last job: leaves everything to the next process, and syncs until then.
    Save(Instant),
    /// Leaves everything to the process that has taken over.
    HandOver(Token),
    /// A URL whose responses are invalid, for that process.
    Tell(Vec<u8>),
    /// The same of every URL.
    TellAll,
    /// The last job after a handover: this process ends.
    End,
    #[cfg(test)]
    Do(Work<M>),
}

/// A store's side of its disk thread.
pub(super) struct Disk<M: Meta> {
    pub files: Arc<Files>,
    jobs: Sender<Job<M>>,
    /// Bytes of the files that unfinished fills are written to, or will be. Each counts as no
    /// less than its share of [`Files::size`] by number.
    drafts: AtomicUsize,
    /// What was invalidated while the store was loading.
    pub noted: Mutex<Noted>,
    /// Told when the thread has done its last job, and closed by its end.
    ended: Mutex<Receiver<()>>,
    /// Set when the process stops: what is queued then is not written after this.
    hurry: OnceLock<Instant>,
}

/// What the thread is started with.
pub(super) struct Ends<M: Meta> {
    files: Arc<Files>,
    jobs: Receiver<Job<M>>,
    closing: Receiver<Closing>,
    ended: Sender<()>,
    /// Of the handover that started this process.
    token: Option<Token>,
}

impl<M: Meta> Disk<M> {
    /// `least` as in [`Files::new`].
    pub fn new(at: OnDisk, least: usize) -> (Disk<M>, Ends<M>) {
        let (jobs, jobs_in) = channel();
        let (close, closing) = channel();
        let (end, ended) = channel();
        let token = at.token;
        let files = Arc::new(Files::new(at, least, close));
        let disk = Disk {
            files: files.clone(),
            jobs,
            drafts: AtomicUsize::new(0),
            noted: Mutex::default(),
            ended: Mutex::new(ended),
            hurry: OnceLock::new(),
        };
        let ends = Ends {
            files,
            jobs: jobs_in,
            closing,
            ended: end,
            token,
        };
        (disk, ends)
    }

    /// Starts the thread, which opens the store.
    pub fn start(&self, store: &Arc<Store<M>>, ends: Ends<M>) -> io::Result<()> {
        let weak = Arc::downgrade(store);
        let thread = std::thread::Builder::new()
            .name("cache-disk".into())
            .spawn(move || Thread::new(weak, ends).run())?;
        let _ = self.files.thread.set(thread.thread().clone());
        Ok(())
    }

    /// Queues a job. After the thread's end it is dropped.
    pub fn ask(&self, job: Job<M>) {
        let _ = self.jobs.send(job);
        self.files.wake();
    }

    /// Asks for the last job and waits for it, at most for `patience`. A warning if that was `not`
    /// enough.
    fn end(&self, job: Job<M>, patience: Duration, not: &str) {
        self.ask(job);
        if !self.join(patience) {
            let dir = self.files.dir.display();
            crate::log::warning!("response cache in {dir}: {not} in time");
        }
    }

    /// Waits for the last job of the thread, or for its end. False when neither has come by then.
    pub fn join(&self, patience: Duration) -> bool {
        let ended = self.ended.lock().unwrap_or_else(|e| e.into_inner());
        ended.recv_timeout(patience) != Err(RecvTimeoutError::Timeout)
    }

    #[cfg(test)]
    pub fn noted(&self) -> usize {
        self.noted
            .lock()
            .unwrap()
            .uris
            .as_ref()
            .map_or(0, |uris| uris.len())
    }

    #[cfg(test)]
    pub fn drafts(&self) -> usize {
        self.drafts.load(Relaxed)
    }

    /// What all fills may hold in memory.
    pub fn most_copies(&self) -> usize {
        (self.files.size() / 8).min(MAX_COPIES)
    }

    /// What one fill may hold in memory.
    pub fn most_held(&self) -> usize {
        self.most_copies().min(MAX_HELD)
    }

    /// Whether a body of `len` bytes is written while it arrives, into a file of its own: one
    /// that is given up then leaves no hole in a segment that others share, whatever clients do.
    pub fn is_long(&self, len: usize) -> bool {
        len >= (self.files.size() / 256).clamp(MIB, MAX_HELD)
    }
}

/// A body on its way to a file of its own, for the fill and the disk thread.
pub(super) struct Stream<M: Meta> {
    store: Arc<Store<M>>,
    uri: u64,
    len: usize,
    /// What it counts as in [`Disk::drafts`].
    draft: usize,
    /// Used by the disk thread alone, from the first piece on.
    file: Mutex<Option<Writer>>,
    /// Set by the thread: there is no room for it, or it cannot be written.
    failed: AtomicBool,
    /// Set by the fill's end: nothing more need be written.
    given_up: AtomicBool,
}

impl<M: Meta> Stream<M> {
    /// None when the files of all unfinished fills have as much room as they may.
    fn start(store: &Arc<Store<M>>, disk: &Disk<M>, uri: u64, len: usize) -> Option<Arc<Self>> {
        let size = disk.files.size();
        let draft = len.max(size / disk.files.most.max(1));
        let more = |drafts: usize| drafts.checked_add(draft).filter(|&sum| sum <= size / 8);
        disk.drafts.try_update(Relaxed, Relaxed, more).ok()?;
        Some(Arc::new(Stream {
            store: store.clone(),
            uri,
            len,
            draft,
            file: Mutex::default(),
            failed: AtomicBool::new(false),
            given_up: AtomicBool::new(false),
        }))
    }

    pub fn has_failed(&self) -> bool {
        self.failed.load(Relaxed)
    }

    pub fn give_up(&self) {
        self.given_up.store(true, Relaxed);
    }
}

impl<M: Meta> Drop for Stream<M> {
    fn drop(&mut self) {
        if let Some(disk) = &self.store.disk {
            disk.drafts.fetch_sub(self.draft, Relaxed);
        }
    }
}

/// The next piece of a body to be written. Its bytes count as a fill's copy until they are.
pub(super) struct Chunk<M: Meta> {
    stream: Arc<Stream<M>>,
    bytes: Vec<u8>,
}

impl<M: Meta> Drop for Chunk<M> {
    fn drop(&mut self) {
        let copies = &self.stream.store.copies;
        copies.fetch_sub(self.bytes.capacity(), Relaxed);
    }
}

impl<M: Meta> FillGuard<M> {
    /// Has the body written while it arrives if it is `len` bytes long and that is much. False:
    /// there is no room for it.
    pub(super) fn stream(&mut self, len: Option<usize>) -> bool {
        let store = self.store.clone();
        if let Some(disk) = &store.disk
            && let Some(len) = len.filter(|&len| disk.is_long(len))
        {
            self.stream = Stream::start(&store, disk, self.uri, len);
            return self.stream.is_some();
        }
        true
    }

    /// Sends the chunks there are to be written, if this one is written while it arrives. False:
    /// it cannot be.
    pub(super) fn pass_on(&mut self) -> bool {
        let (Some(stream), Some(disk)) = (&self.stream, &self.store.disk) else {
            return true;
        };
        for bytes in self.chunks.drain(..) {
            self.charged -= bytes.capacity();
            let stream = stream.clone();
            disk.ask(Job::Write(Chunk { stream, bytes }));
        }
        !stream.has_failed()
    }
}

impl<M: Meta> Store<M> {
    /// Notes an invalidation for the time when the store opens. False if it is not loading, or not
    /// any more.
    pub(super) fn note(&self, uri: u64) -> bool {
        let Some(disk) = self.disk.as_ref().filter(|_| self.is(Phase::Loading)) else {
            return false;
        };
        let mut noted = disk.noted.lock().unwrap_or_else(|e| e.into_inner());
        // The store opens with this lock held.
        let loading = self.is(Phase::Loading);
        if loading {
            noted.add(uri);
        }
        loading
    }

    /// Notes a purge as [`Store::note`] does an invalidation. Gives it back if the store is not
    /// loading.
    pub(super) fn note_purge(&self, picks: Arc<Picks>) -> Option<Arc<Picks>> {
        let Some(disk) = self.disk.as_ref().filter(|_| self.is(Phase::Loading)) else {
            return Some(picks);
        };
        let mut noted = disk.noted.lock().unwrap_or_else(|e| e.into_inner());
        if !self.is(Phase::Loading) {
            return Some(picks);
        }
        noted.purge(picks);
        None
    }

    /// Has a store on disk leave what it holds to the next process, and waits for it, at most
    /// for `patience`. No core serves any more.
    ///
    /// It leaves nothing while the process before this one still runs with its cache in memory: what
    /// that one invalidates from here on, nobody would hear.
    pub fn stop(&self, patience: Duration) {
        let Some(disk) = &self.disk else { return };
        if self.hear_out(Instant::now()).is_none() {
            let dir = disk.files.dir.display();
            info!("response cache in {dir}: not kept, the process before this one still runs");
            self.shutdown();
            disk.join(patience);
            return;
        }
        let now = Instant::now();
        let _ = disk.hurry.set(now + FINISH);
        let save = Job::Save(now + patience.saturating_sub(WRITE_INDEX));
        disk.end(save, patience, "not saved");
    }

    /// Has a store on disk leave what it holds to the process with `token`, which has taken over,
    /// and tell it from then on what this one still invalidates. One in memory shuts down: see
    /// [`Store::send`]. Either way no lookup that starts after this finds anything, and no disk is
    /// waited for.
    pub fn hand_over(&self, token: Token) {
        match &self.disk {
            None => self.shutdown(),
            Some(disk) => {
                // Before the phase: what is told from then on comes after it in the queue.
                disk.ask(Job::HandOver(token));
                self.turn_away();
            }
        }
    }

    /// Waits until the process that has taken over has been told everything, at most for
    /// `patience`, or for longer while a store in memory may still be sent. No core serves any
    /// more.
    pub fn leave(&self, patience: Duration) {
        let Some(disk) = &self.disk else {
            if let Some(out) = self.teller() {
                self.finish_sending(&out, patience);
            }
            return;
        };
        // Without the end, the next process takes every URL for changed.
        if self.hear_out(Instant::now() + SENDING + patience) == Some(true) {
            disk.end(Job::End, patience, "not all handed over");
        }
    }

    /// Changes how much a store on disk may take there. It evicts what is too much.
    pub fn resize(&self, size: usize) {
        if let Some(disk) = &self.disk {
            disk.files.resize(size);
            disk.files.wake();
        }
    }
}
