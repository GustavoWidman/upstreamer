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

const MAX_HELD: usize = 16 * MIB;
const MAX_COPIES: usize = 64 * MIB;

const MAX_NOTED: usize = 64 * 1024;
const MAX_PURGES: usize = 64;

const FINISH: Duration = Duration::from_secs(1);
const WRITE_INDEX: Duration = Duration::from_millis(500);

pub(super) struct Noted {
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

pub(super) type Matches<M> = Box<dyn Fn(&[u8], &M) -> bool + Send>;

#[cfg(test)]
type Work<M> = Box<dyn FnOnce(&mut Thread<M>, &Arc<Store<M>>) + Send>;

pub(super) enum Job<M: Meta> {
    Write(Chunk<M>),
    Publish(FillGuard<M>, Matches<M>),
    Discard,
    Save(Instant),
    HandOver(Token),
    Tell(Vec<u8>),
    TellAll,
    End,
    #[cfg(test)]
    Do(Work<M>),
}

pub(super) struct Disk<M: Meta> {
    pub files: Arc<Files>,
    jobs: Sender<Job<M>>,
    drafts: AtomicUsize,
    pub noted: Mutex<Noted>,
    ended: Mutex<Receiver<()>>,
    hurry: OnceLock<Instant>,
}

pub(super) struct Ends<M: Meta> {
    files: Arc<Files>,
    jobs: Receiver<Job<M>>,
    closing: Receiver<Closing>,
    ended: Sender<()>,
    token: Option<Token>,
}

impl<M: Meta> Disk<M> {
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

    pub fn start(&self, store: &Arc<Store<M>>, ends: Ends<M>) -> io::Result<()> {
        let weak = Arc::downgrade(store);
        let thread = std::thread::Builder::new()
            .name("cache-disk".into())
            .spawn(move || Thread::new(weak, ends).run())?;
        let _ = self.files.thread.set(thread.thread().clone());
        Ok(())
    }

    pub fn ask(&self, job: Job<M>) {
        let _ = self.jobs.send(job);
        self.files.wake();
    }

    fn end(&self, job: Job<M>, patience: Duration, not: &str) {
        self.ask(job);
        if !self.join(patience) {
            let dir = self.files.dir.display();
            crate::log::warning!("response cache in {dir}: {not} in time");
        }
    }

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

    pub fn most_copies(&self) -> usize {
        (self.files.size() / 8).min(MAX_COPIES)
    }

    pub fn most_held(&self) -> usize {
        self.most_copies().min(MAX_HELD)
    }

    pub fn is_long(&self, len: usize) -> bool {
        len >= (self.files.size() / 256).clamp(MIB, MAX_HELD)
    }
}

pub(super) struct Stream<M: Meta> {
    store: Arc<Store<M>>,
    uri: u64,
    len: usize,
    draft: usize,
    file: Mutex<Option<Writer>>,
    failed: AtomicBool,
    given_up: AtomicBool,
}

impl<M: Meta> Stream<M> {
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
    pub(super) fn note(&self, uri: u64) -> bool {
        let Some(disk) = self.disk.as_ref().filter(|_| self.is(Phase::Loading)) else {
            return false;
        };
        let mut noted = disk.noted.lock().unwrap_or_else(|e| e.into_inner());
        let loading = self.is(Phase::Loading);
        if loading {
            noted.add(uri);
        }
        loading
    }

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

    pub fn hand_over(&self, token: Token) {
        match &self.disk {
            None => self.shutdown(),
            Some(disk) => {
                disk.ask(Job::HandOver(token));
                self.turn_away();
            }
        }
    }

    pub fn leave(&self, patience: Duration) {
        let Some(disk) = &self.disk else {
            if let Some(out) = self.teller() {
                self.finish_sending(&out, patience);
            }
            return;
        };
        if self.hear_out(Instant::now() + SENDING + patience) == Some(true) {
            disk.end(Job::End, patience, "not all handed over");
        }
    }

    pub fn resize(&self, size: usize) {
        if let Some(disk) = &self.disk {
            disk.files.resize(size);
            disk.files.wake();
        }
    }
}
