//! The directory of a store: opening it, and leaving it.

use super::super::file;
use super::super::index::{MAX_VARIANTS, Slot, Used};
use super::gone::{Listener, Teller};
use super::saved::{self, Entry, Saved};
use super::thread::{Sealed, Thread, Writer};
use super::*;
use crate::log::info;
use std::collections::{HashMap, HashSet};
use std::fs::{DirBuilder, File, OpenOptions, Permissions, TryLockError};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};

const INDEX: &str = "index";
/// An index that is being written.
const NEW_INDEX: &str = "index.new";
/// How often a directory that is another's is asked for.
const RETRY: Duration = Duration::from_millis(100);
/// How long a store waits before it says so, and before it tries again what failed.
const SILENCE: Duration = Duration::from_secs(5);
const REST: Duration = Duration::from_secs(60);

/// How long the loading waits for memory for one record.
const ROOM: Duration = Duration::from_secs(1);

impl<M: Meta> Thread<M> {
    /// Makes the directory this store's own, loads what the store before left there and opens
    /// this one. False when it has ended before.
    pub(super) fn load(&mut self) -> bool {
        // Past the size a file of this process may have, a write fails instead of ending it.
        // SAFETY: ignores a signal that nothing in this program handles.
        unsafe { libc::signal(libc::SIGXFSZ, libc::SIG_IGN) };
        if !self.take_directory() {
            return false;
        }
        let start = Instant::now();
        let Some(index) = self.insist("the index cannot be taken", Self::take_index) else {
            return false;
        };
        // Those that ran before this one may still change what it asks the origin for, whether it
        // has an index or not.
        let what = "the processes before cannot be heard";
        let Some(listeners) = self.insist(what, |t| Listener::all(&t.files.dir)) else {
            return false;
        };
        self.listeners = listeners;
        let Some(store) = self.store.upgrade() else {
            return false;
        };
        let loaded = index.and_then(|saved| self.restore(&store, saved));
        if loaded.is_err() {
            store.take_slots(|slots| store.forget(slots));
            self.sealed.clear();
        }
        self.listen(&store);
        let swept = self.insist("cannot be read", Self::sweep);
        if swept.is_none() {
            return false;
        }
        store.open();
        let (dir, stats) = (self.files.dir.display(), store.stats());
        match loaded {
            Ok(()) => info!(
                "response cache in {dir}: {} objects, {} MiB, loaded in {} ms",
                stats.objects,
                stats.bytes >> 20,
                start.elapsed().as_millis()
            ),
            Err(why) => info!("response cache in {dir}: empty, {why}"),
        }
        true
    }

    /// Tries something in the directory until it is done. None when the store has ended before.
    fn insist<T>(&mut self, what: &str, step: impl Fn(&Self) -> io::Result<T>) -> Option<T> {
        loop {
            match step(self) {
                Ok(done) => return Some(done),
                Err(e) => self.files.report(what, &e),
            }
            if !self.rest(REST) {
                return None;
            }
        }
    }

    /// Opens the index and deletes it, for good, before anything is done with what it says: it
    /// knows nothing of what is invalidated from here on. The inner error says why there is none
    /// to go by.
    fn take_index(&self) -> io::Result<io::Result<Saved<File>>> {
        let path = self.files.dir.join(INDEX);
        let file = match file::open_own(&path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Ok(Err(io::Error::other("there is no index")));
            }
            Err(e) => {
                let deleted = std::fs::remove_file(path).and_then(|()| self.sync_directory());
                // One that is not this user's is not loaded the next time either.
                if e.kind() != io::ErrorKind::PermissionDenied {
                    deleted?;
                }
                return Ok(Err(e));
            }
            Ok(file) => file,
        };
        std::fs::remove_file(path)?;
        self.sync_directory()?;
        Ok(Saved::open(file, self.token))
    }

    /// Opens the files that the index names, and stores its objects.
    fn restore(&mut self, store: &Store<M>, mut saved: Saved<File>) -> io::Result<()> {
        if let Some(token) = saved.token
            && !self.listeners.iter().any(|listener| listener.has(token))
        {
            return Err(io::Error::other("nothing says what has changed since"));
        }
        let mut segments = Vec::new();
        // The process before may have had more files than this one may.
        let old = saved.segments.len().saturating_sub(self.files.most);
        segments.resize(old, None);
        for &(id, len) in &saved.segments[old..] {
            // One that is not there or not whole costs the objects in it.
            let file = SegmentFile::open(&self.files, id, len);
            if let Err(e) = &file
                && e.kind() != io::ErrorKind::NotFound
            {
                self.files.report(&file::name_of(id), e);
            }
            let segment = file.ok().map(|file| Segment::of_file(file, None));
            self.sealed.extend(segment.clone().map(|segment| Sealed {
                segment,
                synced: saved.token.is_none(),
            }));
            segments.push(segment);
        }
        while let Some((entry, record)) = saved.next::<M>()? {
            let body = match entry.body {
                None => None,
                Some((segment, start, len)) => match &segments[segment] {
                    Some(segment) => Some(Extent::of_file(segment.clone(), start, len)),
                    None => continue,
                },
            };
            store.restore(&entry, &record, body);
        }
        for shard in &store.shards {
            shard.lock().renumber();
        }
        Ok(())
    }

    /// Removes what the processes that have handed over have invalidated since the last time.
    pub(super) fn listen(&mut self, store: &Store<M>) {
        self.listened = Instant::now();
        self.listeners.retain_mut(|listener| {
            let news = listener.hear();
            if news.all {
                store.take_slots(|slots| store.forget(slots));
            }
            for url in news.urls {
                store.remove_uri(store.hash(&url));
            }
            if news.last {
                let _ = std::fs::remove_file(listener.path());
            }
            !news.last
        });
    }

    /// Makes the file through which the process with `token` is told what changes.
    fn begin_to_tell(&mut self, token: Token) {
        let teller = Teller::new(&self.files.dir, token);
        let teller = teller.inspect_err(|e| {
            self.files
                .report("the new process cannot be told of changes", e);
        });
        self.teller = teller.ok();
    }

    /// Tells that a URL has changed, or without one that every URL has.
    pub(super) fn tell(&mut self, url: Option<&[u8]>) {
        let told = self.teller.as_mut().map(|teller| match url {
            Some(url) => teller.tell(url),
            None => teller.tell_all(),
        });
        if let Some(Err(e)) = told {
            self.files
                .report("the new process cannot be told of a change", &e);
        }
    }

    /// Everything has been told.
    pub(super) fn end(&mut self) {
        if let Some(Err(e)) = self.teller.take().map(Teller::end) {
            self.files
                .report("the new process cannot be told that this one ends", &e);
        }
    }

    /// Waits until no other process, nor a store before this one, has the directory.
    fn take_directory(&mut self) -> bool {
        let start = Instant::now();
        let mut told = false;
        loop {
            let pause = match self.try_directory() {
                Ok(Some(lock)) => {
                    self.lock = Some(lock);
                    return true;
                }
                Ok(None) => {
                    if !told && start.elapsed() >= SILENCE {
                        told = true;
                        let dir = self.files.dir.display();
                        info!("response cache in {dir}: waiting for the process that uses it");
                    }
                    RETRY
                }
                Err(e) => {
                    self.files.report("cannot be used", &e);
                    REST
                }
            };
            if !self.rest(pause) {
                return false;
            }
        }
    }

    fn try_directory(&self) -> io::Result<Option<File>> {
        let mut dir = DirBuilder::new();
        dir.recursive(true).mode(0o700).create(&self.files.dir)?;
        let path = self.files.dir.join("lock");
        let mut options = OpenOptions::new();
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        let made = options
            .clone()
            .write(true)
            .create(true)
            .mode(0o644)
            .open(&path);
        // One that another user made can still be locked, if it can be read.
        let lock = match made {
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                options.read(true).open(&path)?
            }
            made => {
                let lock = made?;
                // Whatever the umask is.
                let _ = lock.set_permissions(Permissions::from_mode(0o644));
                lock
            }
        };
        match lock.try_lock() {
            Ok(()) => Ok(Some(lock)),
            Err(TryLockError::WouldBlock) => Ok(None),
            Err(TryLockError::Error(e)) => Err(e),
        }
    }

    /// Waits. False when the store has ended.
    fn rest(&mut self, pause: Duration) -> bool {
        self.log();
        let until = Instant::now() + pause;
        loop {
            match self
                .jobs
                .recv_timeout(until.saturating_duration_since(Instant::now()))
            {
                Err(RecvTimeoutError::Timeout) => return true,
                Err(RecvTimeoutError::Disconnected) => return false,
                Ok(Job::HandOver(token)) => {
                    if let Some(store) = self.store.upgrade() {
                        store.enter(Phase::Loading, Phase::HandedOver);
                    }
                    self.begin_to_tell(token);
                    return false;
                }
                Ok(Job::Discard | Job::Save(_) | Job::End) => return false,
                Ok(job) => drop(job),
            }
        }
    }

    /// Deletes what other stores left here. What cannot be deleted stays, and is in nobody's way:
    /// a new file has a random name, and is not made if there is one of that name.
    fn sweep(&self) -> io::Result<()> {
        let ids = self
            .sealed
            .iter()
            .filter_map(|s| Some(s.segment.file()?.id));
        let ids: HashSet<u64> = ids.collect();
        for entry in std::fs::read_dir(&self.files.dir)? {
            let name = entry?.file_name();
            let left = match file::id_of(name.as_ref()) {
                Some(id) => !ids.contains(&id),
                None => name == NEW_INDEX,
            };
            if !left {
                continue;
            }
            match std::fs::remove_file(self.files.dir.join(name)) {
                // The store before this one closes its last files meanwhile.
                Err(e) if e.kind() != io::ErrorKind::NotFound => {
                    self.files
                        .report("a file that was left cannot be deleted", &e);
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// Makes what was created, renamed and deleted in the directory last.
    fn sync_directory(&self) -> io::Result<()> {
        File::open(&self.files.dir)?.sync_all()
    }

    /// Ends the store and leaves what it holds to the next one: to the process with `token`, or
    /// to whichever comes after a stop. For that one, files are synced until `until`: what may
    /// not be on the disk is not in the index.
    pub fn save(&mut self, store: &Arc<Store<M>>, token: Option<Token>, until: Instant) {
        let end = token.map_or(Phase::Closed, |_| Phase::HandedOver);
        store.enter(Phase::Open, end);
        // The next process hears this one with an index or without.
        if let Some(token) = token {
            self.begin_to_tell(token);
        }
        self.listen(store);
        if !self.listeners.is_empty() {
            self.listeners.clear();
            // What that process invalidates from here on, nobody would hear.
            let dir = self.files.dir.display();
            info!("response cache in {dir}: not kept, the process before this one still runs");
            self.discard(store);
            return;
        }
        if let Err(e) = self.leave_index(store, token, until) {
            self.files.report("the index cannot be written", &e);
            self.logged = None;
            self.log();
        }
        self.discard(store);
    }

    fn leave_index(
        &mut self,
        store: &Arc<Store<M>>,
        token: Option<Token>,
        until: Instant,
    ) -> io::Result<()> {
        if token.is_some() && self.teller.is_none() {
            return Err(io::Error::other(
                "nothing could say what changes from here on",
            ));
        }
        self.moving = None;
        self.sealed.extend(self.open.take().map(Writer::seal));
        for sealed in self.sealed.iter_mut().filter(|s| !s.synced) {
            if Instant::now() >= until {
                break;
            }
            sealed.sync();
        }
        // The other process runs in this boot of the system.
        let good = self.sealed.iter().filter(|s| s.synced || token.is_some());
        let good = good.filter(|s| !s.segment.has_failed());
        let segments: Vec<_> = good.map(|s| s.segment.clone()).collect();
        let mut slots = Vec::new();
        store.take_slots(|shard| slots.extend(shard));
        let written = self.write_index(token, &segments, &slots);
        store.forget(slots);
        written?;
        self.files.kept.store(true, Relaxed);
        Ok(())
    }

    fn write_index(
        &self,
        token: Option<Token>,
        segments: &[Arc<Segment>],
        slots: &[Slot<M>],
    ) -> io::Result<()> {
        let places = segments.iter().zip(0usize..);
        let places: HashMap<_, _> = places.map(|(s, place)| (Arc::as_ptr(s), place)).collect();
        let mut objects = Vec::new();
        for slot in slots {
            let body = match slot.body.len() {
                0 => None,
                len => match places.get(&Arc::as_ptr(&slot.body.segment)) {
                    Some(&place) => Some((place, slot.body.start(), len)),
                    None => continue,
                },
            };
            objects.push((body, slot));
        }
        // The oldest are the first to make way when there is less memory for them.
        objects.sort_unstable_by_key(|(body, _)| *body);
        let objects = objects.into_iter().map(|(body, slot)| {
            let entry = Entry {
                body,
                version: slot.version,
                url: slot.used.url(),
                key: slot.key_len as usize,
                meta: slot.meta,
            };
            (entry, slot.record.bytes())
        });
        let names = segments
            .iter()
            .filter_map(|s| Some((s.file()?.id, s.len())));
        let names: Vec<_> = names.collect();

        let new = self.files.dir.join(NEW_INDEX);
        // Whoever has put one there would have what is written to it.
        let _ = std::fs::remove_file(&new);
        let mut options = OpenOptions::new();
        options.write(true).create_new(true).mode(0o600);
        let file = options.open(&new)?;
        saved::write(&file, token, &names, objects)?;
        let at_stop = token.is_none();
        // The process with the token waits for it, in this boot of the system.
        if at_stop {
            self.files.sync(&file)?;
        }
        std::fs::rename(new, self.files.dir.join(INDEX))?;
        if at_stop {
            self.sync_directory()?;
        }
        Ok(())
    }

    /// Ends the store, and deletes its files unless another has them now.
    pub(super) fn discard(&mut self, store: &Arc<Store<M>>) {
        store.empty();
        self.moving = None;
        let open = self.open.take().map(|open| open.segment);
        let sealed = self.sealed.drain(..).map(|sealed| sealed.segment);
        for segment in sealed.chain(open) {
            if let Some(file) = segment.file()
                && !self.files.kept.load(Relaxed)
            {
                file.unlink();
            }
        }
        self.lock = None;
    }
}

impl<M: Meta> Store<M> {
    /// Stores an object of the index that is being loaded. Without memory for its record it is
    /// left out.
    fn restore(&self, entry: &Entry<M>, record: &[u8], body: Option<Extent>) {
        let uri = self.hash(&record[entry.url..entry.key]);
        let until = Instant::now() + ROOM;
        let whole = loop {
            if let Some(whole) = self.write(uri, record.len(), [record].into_iter()) {
                break whole;
            }
            if record.len() > self.segments.pool.largest() || Instant::now() >= until {
                return;
            }
            // The store's other thread evicts the oldest for it.
            std::thread::sleep(Duration::from_millis(1));
        };
        let (record, empty) = whole.split_at(record.len());
        if let Some(body) = &body
            && body.len() == body.segment.len()
        {
            let _ = body.segment.sole.set(uri);
        }
        let slot = Slot {
            version: entry.version,
            record,
            key_len: entry.key as u32,
            used: Used::new(entry.url),
            body: body.unwrap_or(empty),
            meta: entry.meta,
        };
        let mut index = self.shard(uri).lock();
        let slots = index.slots.entry(uri).or_default();
        if !slot.record.segment.is_retired() && slots.len() < MAX_VARIANTS {
            slots.push(slot);
            self.objects.fetch_add(1, Relaxed);
        }
    }

    /// Serves from here on, without what was invalidated while it could not.
    fn open(&self) {
        let Some(disk) = &self.disk else { return };
        let mut noted = loop {
            let mut noted = disk.noted.lock().unwrap_or_else(|e| e.into_inner());
            let purges = std::mem::take(&mut noted.purges);
            if purges.is_empty() {
                break noted;
            }
            // Each goes through all there is, and a core that notes something would wait for it.
            drop(noted);
            for picks in purges {
                self.remove_picked(&*picks);
            }
        };
        match noted.uris.take() {
            Some(uris) => uris.into_iter().for_each(|uri| self.remove_uri(uri)),
            None => self.take_slots(|slots| self.forget(slots)),
        }
        self.enter(Phase::Loading, Phase::Open);
    }
}
