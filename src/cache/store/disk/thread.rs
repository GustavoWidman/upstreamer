//! The disk thread at work.

use super::gone::{Listener, Teller};
use super::*;
use crate::log::warning;
use std::collections::VecDeque;
use std::fs::File;
use std::sync::Weak;
use std::sync::mpsc::TryRecvError;

/// How much is written before the system is told to write it out.
const WRITE_BACK: usize = 8 * MIB;
/// How long what has been written stays without a sync. If it cannot be written out, the system
/// may drop it from memory and read zeros in its place; this is how long nobody might know.
const SYNC: Duration = Duration::from_secs(5);
/// How long a file system without room is left alone, and how often errors are logged.
const PAUSE: Duration = Duration::from_secs(60);
/// How often the processes that have handed over are listened to.
const LISTEN: Duration = Duration::from_millis(100);
/// How long a body waits for files that are evicted to be let go of.
const PATIENCE: Duration = Duration::from_millis(100);

pub(in crate::cache::store) struct Thread<M: Meta> {
    pub(super) store: Weak<Store<M>>,
    pub(super) files: Arc<Files>,
    pub(super) jobs: Receiver<Job<M>>,
    closing: Receiver<Closing>,
    /// Told of the last job. Closed when this drops.
    pub(super) ended: Sender<()>,
    /// The lock of the directory, while it is this store's.
    pub(super) lock: Option<File>,
    /// Of the handover that started this process.
    pub(super) token: Option<Token>,
    /// The processes that have handed over in this directory, each until it ends: the one before
    /// this, and one before that if it still drains.
    pub(super) listeners: Vec<Listener>,
    /// When they were last listened to.
    pub(super) listened: Instant,
    /// Where the process that has taken over from this one is told what is invalidated.
    pub(super) teller: Option<Teller>,
    /// The file that bodies are added to.
    pub(super) open: Option<Writer>,
    /// The files that nothing is added to, oldest first.
    pub sealed: VecDeque<Sealed>,
    pub moving: Option<evict::Moving>,
    /// Eviction waits until then for what it retired to be let go of.
    pub(super) resting: Option<Instant>,
    /// The file system had no room: until then the files take no more than they did.
    capped: Option<(Instant, usize)>,
    /// Nor after an eviction, or no file can be made: until then nothing is stored.
    barred: Option<Instant>,
    pub(super) logged: Option<Instant>,
}

/// A file that nothing is added to.
pub(in crate::cache::store) struct Sealed {
    pub segment: Arc<Segment>,
    /// All of it is on the disk.
    pub synced: bool,
}

/// A file being written, from its start to its end.
pub(in crate::cache::store) struct Writer {
    pub segment: Arc<Segment>,
    pub written: usize,
    /// The system has been told to write it out up to here.
    started: usize,
    synced: usize,
    /// When it was last in sync.
    since: Instant,
}

impl Writer {
    fn new(file: SegmentFile, sole: Option<u64>) -> Writer {
        Writer {
            segment: Segment::of_file(file, sole),
            written: 0,
            started: 0,
            synced: 0,
            since: Instant::now(),
        }
    }

    fn file(&self) -> &SegmentFile {
        self.segment.file().expect("a segment on disk")
    }

    fn has_room(&self, len: usize) -> bool {
        len <= self.segment.len() - self.written && !self.segment.has_failed()
    }

    /// Adds `bytes`, for which there is room.
    pub fn write(&mut self, bytes: &[u8]) -> io::Result<()> {
        if self.synced == self.written {
            self.since = Instant::now();
        }
        self.file().write_all(bytes, self.written)?;
        self.written += bytes.len();
        while self.written - self.started >= WRITE_BACK {
            let begun = self.file().write_back(self.started, WRITE_BACK);
            // Of a full disk too: this is about bytes that it had taken, and may not have any more.
            begun.inspect_err(|e| self.segment.fail(e))?;
            self.started += WRITE_BACK;
        }
        Ok(())
    }

    /// Writes everything out. An error is the end of the segment.
    pub fn sync(&mut self) {
        match self.file().sync() {
            Ok(()) => self.synced = self.written,
            Err(e) => self.segment.fail(&e),
        }
    }

    pub fn seal(self) -> Sealed {
        Sealed {
            synced: self.synced == self.written,
            segment: self.segment,
        }
    }
}

impl<M: Meta> Thread<M> {
    pub fn new(store: Weak<Store<M>>, ends: Ends<M>) -> Thread<M> {
        Thread {
            store,
            files: ends.files,
            jobs: ends.jobs,
            closing: ends.closing,
            ended: ends.ended,
            lock: None,
            token: ends.token,
            listeners: Vec::new(),
            listened: Instant::now(),
            teller: None,
            open: None,
            sealed: VecDeque::new(),
            moving: None,
            resting: None,
            capped: None,
            barred: None,
            logged: None,
        }
    }

    pub fn run(mut self) {
        match self.load() {
            true => while self.turn() {},
            false => {
                if let Some(store) = self.store.upgrade() {
                    store.empty();
                }
                // It has handed over, and has nothing to do but to tell what changes.
                while self.teller.is_some() && self.turn() {}
            }
        }
        self.linger();
    }

    /// Does the next job, and one thing beside it, so that neither the jobs nor what nobody asks
    /// for waits for long. False once the store has ended.
    fn turn(&mut self) -> bool {
        self.close_files();
        let job = match self.jobs.try_recv() {
            Ok(job) => Some(job),
            Err(TryRecvError::Empty) => None,
            Err(TryRecvError::Disconnected) => return false,
        };
        // The store may have gone before these.
        match job {
            Some(Job::Tell(url)) => {
                self.tell(Some(&url));
                return true;
            }
            Some(Job::TellAll) => {
                self.tell(None);
                return true;
            }
            Some(Job::End) => {
                self.end();
                let _ = self.ended.send(());
                return false;
            }
            _ => {}
        }
        let Some(store) = self.store.upgrade() else {
            return false;
        };
        let idle = job.is_none();
        match job {
            Some(Job::Discard) => {
                self.discard(&store);
                return false;
            }
            Some(Job::Save(until)) => {
                self.save(&store, None, until);
                let _ = self.ended.send(());
                return false;
            }
            Some(Job::HandOver(token)) => self.save(&store, Some(token), Instant::now()),
            Some(job) => self.work(&store, job),
            None => {}
        }
        let busy = self.chore(&store);
        drop(store);
        if idle && !busy {
            std::thread::park_timeout(self.nap());
        }
        true
    }

    /// Closes the files that readers still have, as they let go of them.
    fn linger(mut self) {
        (self.open, self.moving, self.teller) = (None, None, None);
        self.sealed.clear();
        self.lock = None;
        while self.files.held() > 0 {
            if let Ok(closing) = self.closing.recv_timeout(Duration::from_secs(1)) {
                self.files.close(closing);
            }
        }
    }

    fn work(&mut self, store: &Arc<Store<M>>, job: Job<M>) {
        let hurry = store.disk.as_ref().and_then(|disk| disk.hurry.get());
        if hurry.is_some_and(|until| Instant::now() >= *until) {
            return;
        }
        match job {
            // What was queued before a handover is part of it. After it the directory is another's.
            Job::Write(_) | Job::Publish(..) if store.is(Phase::Closed) || self.lock.is_none() => {}
            Job::Write(chunk) => self.stream(store, &chunk.stream, &chunk.bytes),
            Job::Publish(guard, matches) => self.publish(store, guard, &matches),
            #[cfg(test)]
            Job::Do(work) => work(self, store),
            // The ends of the store: `turn` knows them.
            _ => {}
        }
    }

    /// Does one thing that nobody has asked for. False when there is none.
    fn chore(&mut self, store: &Arc<Store<M>>) -> bool {
        self.log();
        if !store.is(Phase::Open) {
            return false;
        }
        if !self.listeners.is_empty() && self.listened.elapsed() >= LISTEN {
            self.listen(store);
            return true;
        }
        if self.files.some_failed() {
            self.drop_failed(store);
            return true;
        }
        if self.wants_room() && self.evict(store) {
            return true;
        }
        if let Some(open) = &mut self.open
            && open.synced < open.written
            && open.since.elapsed() >= SYNC
        {
            open.sync();
            return true;
        }
        let unsynced = |s: &&mut Sealed| !s.synced && !s.segment.has_failed();
        if let Some(sealed) = self.sealed.iter_mut().find(unsynced) {
            sealed.sync();
            return true;
        }
        false
    }

    /// How long there is surely nothing to do unless someone wakes the thread.
    fn nap(&self) -> Duration {
        let dirty = |open: &Writer| open.synced < open.written;
        if !self.listeners.is_empty() {
            LISTEN
        } else if self.resting.is_some() {
            Duration::from_millis(50)
        } else if self.open.as_ref().is_some_and(dirty) || self.files.trouble().is_some() {
            Duration::from_secs(1)
        } else {
            PAUSE
        }
    }

    pub(super) fn log(&mut self) {
        if self.logged.is_none_or(|last| last.elapsed() >= PAUSE)
            && let Some(trouble) = self.files.trouble().take()
        {
            let (dir, errors) = (self.files.dir.display(), self.files.errors());
            warning!("response cache in {dir}: {trouble} (errors so far: {errors})");
            self.logged = Some(Instant::now());
        }
    }

    pub(super) fn close_files(&mut self) {
        while let Ok(closing) = self.closing.try_recv() {
            self.files.close(closing);
            self.resting = None;
        }
    }

    #[cfg(test)]
    pub fn files(&self) -> &Files {
        &self.files
    }

    #[cfg(test)]
    pub fn is_dirty(&self) -> bool {
        let dirty = |open: &Writer| open.synced < open.written;
        self.open.as_ref().is_some_and(dirty) || self.sealed.iter().any(|s| !s.synced)
    }

    // ---- Writing ----

    /// Writes the next piece of a body that has a file of its own.
    fn stream(&mut self, store: &Arc<Store<M>>, stream: &Stream<M>, bytes: &[u8]) {
        if stream.has_failed() || stream.given_up.load(Relaxed) {
            return;
        }
        let mut file = stream.file.lock().unwrap_or_else(|e| e.into_inner());
        if file.is_none() {
            let new = self
                .make_room(store, stream.len)
                .then(|| self.create(stream.len));
            *file = new.flatten().map(|new| Writer::new(new, Some(stream.uri)));
        }
        let written = file.as_mut().is_some_and(|file| {
            let written = file.write(bytes);
            written
                .inspect_err(|e| self.blame(&file.segment, e))
                .is_ok()
        });
        if !written {
            *file = None;
            stream.failed.store(true, Relaxed);
            store.no_room.fetch_add(1, Relaxed);
        }
    }

    /// Writes a body, or what is left of it, and then stores the response.
    fn publish(&mut self, store: &Arc<Store<M>>, mut guard: FillGuard<M>, matches: &Matches<M>) {
        let len = guard.copied;
        let body = match guard.stream.take() {
            Some(stream) => {
                for chunk in &guard.chunks {
                    self.stream(store, &stream, chunk);
                }
                let mut file = stream.file.lock().unwrap_or_else(|e| e.into_inner());
                let Some(file) = file.take() else {
                    guard.go_alone();
                    return;
                };
                Some(self.finish(file))
            }
            None if len == 0 => None,
            None => {
                let chunks = guard.chunks.iter().map(|chunk| &**chunk);
                let Some(body) = self.write(store, guard.uri, len, chunks) else {
                    guard.no_room();
                    return;
                };
                Some(body)
            }
        };
        guard.place(body, matches);
    }

    /// Writes a body, into a file of its own if it is over a quarter of a segment.
    fn write<'a>(
        &mut self,
        store: &Arc<Store<M>>,
        uri: u64,
        len: usize,
        mut chunks: impl Iterator<Item = &'a [u8]>,
    ) -> Option<Extent> {
        if len > self.files.segment() / 4 {
            if !self.make_room(store, len) {
                return None;
            }
            let mut file = Writer::new(self.create(len)?, Some(uri));
            let written = chunks.try_for_each(|chunk| file.write(chunk));
            written.inspect_err(|e| self.blame(&file.segment, e)).ok()?;
            return Some(self.finish(file));
        }
        self.append(store, len, true, |open| {
            chunks.try_for_each(|chunk| open.write(chunk))
        })
    }

    /// Adds `len` bytes, which `write` writes, to the open file, or to a new one when that has no
    /// room for them. To make room for a new one, others are evicted if `evict` says so.
    pub(super) fn append(
        &mut self,
        store: &Arc<Store<M>>,
        len: usize,
        evict: bool,
        write: impl FnOnce(&mut Writer) -> io::Result<()>,
    ) -> Option<Extent> {
        let fits = |open: &Option<Writer>| open.as_ref().is_some_and(|open| open.has_room(len));
        let segment = self.files.segment();
        // Moving objects while room is made may have opened a new one.
        if !fits(&self.open) && evict && !self.make_room(store, segment) {
            return None;
        }
        if !fits(&self.open) {
            if !self.has_room(segment) {
                return None;
            }
            let next = Writer::new(self.create(segment)?, None);
            self.sealed
                .extend(self.open.replace(next).map(Writer::seal));
        }
        let open = self.open.as_mut()?;
        let start = open.written;
        if let Err(e) = write(open) {
            // Nothing is added after bytes that may or may not be there.
            let open = self.open.take()?;
            self.blame(&open.segment, &e);
            self.sealed.push_back(open.seal());
            return None;
        }
        Some(Extent::of_file(open.segment.clone(), start, len))
    }

    /// The body that a file of its own was made for.
    fn finish(&mut self, file: Writer) -> Extent {
        let body = Extent::of_file(file.segment.clone(), 0, file.written);
        self.sealed.push_back(file.seal());
        body
    }

    /// Something could not be added to `segment`. A file system without room says nothing about
    /// what is there already.
    pub fn blame(&mut self, segment: &Segment, error: &io::Error) {
        match super::super::file::is_full(error) {
            true => self.cap(self.files.held()),
            false => segment.fail(error),
        }
    }

    // ---- Room ----

    /// What the files may take.
    pub(super) fn limit(&self) -> usize {
        let cap = self.capped.filter(|(until, _)| Instant::now() < *until);
        let size = self.files.size();
        cap.map_or(size, |(_, cap)| cap.min(size))
    }

    /// Whether there is room for another file, of `len` bytes.
    pub(super) fn has_room(&self, len: usize) -> bool {
        self.files.held() + len <= self.limit() && self.files.open() < self.files.most
    }

    pub(super) fn is_barred(&self) -> bool {
        self.barred.is_some_and(|until| Instant::now() < until)
    }

    /// The file system is full: the files take no more than `held` bytes for a while. If that
    /// did not help either, someone else takes the room that eviction makes, and to go on would
    /// empty the cache for them.
    fn cap(&mut self, held: usize) {
        let until = Instant::now() + PAUSE;
        match self.capped.is_some_and(|(until, _)| Instant::now() < until) {
            true => self.barred = Some(until),
            false => self.capped = Some((until, held)),
        }
    }

    /// Evicts until there is room for a file of `len` bytes.
    pub fn make_room(&mut self, store: &Arc<Store<M>>, len: usize) -> bool {
        let patience = Instant::now() + PATIENCE;
        loop {
            self.close_files();
            if self.is_barred() {
                return false;
            }
            if self.has_room(len) {
                return true;
            }
            // Those that are evicted go on their own, once nobody reads them.
            let (bytes, files) = self.files.gone();
            let full = self.files.held() - bytes + len > self.limit()
                || self.files.open() - files >= self.files.most;
            if self.moving.is_some() || full {
                if !self.evict(store) {
                    return false;
                }
            } else if Instant::now() >= patience {
                return false;
            } else if let Ok(closing) = self.closing.recv_timeout(PATIENCE / 10) {
                self.files.close(closing);
            }
        }
    }

    fn create(&mut self, len: usize) -> Option<SegmentFile> {
        let held = self.files.held();
        match SegmentFile::create(&self.files, len) {
            Ok(file) => Some(file),
            Err(e) if super::super::file::is_full(&e) => {
                self.cap(held);
                None
            }
            Err(e) => {
                self.files.report("no new file", &e);
                self.barred = Some(Instant::now() + PAUSE);
                None
            }
        }
    }
}

impl Sealed {
    /// Writes everything out. An error is the end of the segment.
    pub fn sync(&mut self) {
        let file = self.segment.file().expect("a segment on disk");
        match file.sync() {
            Ok(()) => self.synced = true,
            Err(e) => self.segment.fail(&e),
        }
    }
}
