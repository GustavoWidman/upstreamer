//! The directory of a store: opening it, and leaving it.

use super::super::file;
use super::thread::Thread;
use super::*;
use crate::log::info;
use std::fs::{DirBuilder, File, OpenOptions, TryLockError};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};

/// How often a directory that is another's is asked for.
const RETRY: Duration = Duration::from_millis(100);
/// How long a store waits before it says so, and before it tries again what failed.
const SILENCE: Duration = Duration::from_secs(5);
const REST: Duration = Duration::from_secs(60);

impl<M: Copy + Send + Sync + 'static> Thread<M> {
    /// Makes the directory this store's own and opens the store. False when the store has ended
    /// before.
    pub(super) fn load(&mut self) -> bool {
        // Past the size a file of this process may have, a write fails instead of ending it.
        // SAFETY: ignores a signal that nothing in this program handles.
        unsafe { libc::signal(libc::SIGXFSZ, libc::SIG_IGN) };
        if !self.take_directory() {
            return false;
        }
        loop {
            match self.sweep() {
                Ok(()) => break,
                Err(e) => self.files.report("cannot be emptied", &e),
            }
            if !self.rest(REST) {
                return false;
            }
        }
        let Some(store) = self.store.upgrade() else {
            return false;
        };
        store.open();
        true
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
        let mut options = OpenOptions::new();
        options.write(true).create(true).truncate(false).mode(0o600);
        let lock = options.open(self.files.dir.join("lock"))?;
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
                Err(RecvTimeoutError::Disconnected) | Ok(Job::Discard) => return false,
                Ok(job) => drop(job),
            }
        }
    }

    /// Deletes every segment that a store left here.
    fn sweep(&self) -> io::Result<()> {
        for entry in std::fs::read_dir(&self.files.dir)? {
            let name = entry?.file_name();
            if file::id_of(name.as_ref()).is_some() {
                match std::fs::remove_file(self.files.dir.join(name)) {
                    // The store before this one closes its last files meanwhile.
                    Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
                    _ => {}
                }
            }
        }
        Ok(())
    }

    /// Ends the store and deletes its files.
    pub(super) fn discard(&mut self, store: &Arc<Store<M>>) {
        store.empty();
        self.moving = None;
        let open = self.open.take().map(|open| open.segment);
        let sealed = self.sealed.drain(..).map(|sealed| sealed.segment);
        for segment in sealed.chain(open) {
            if let Some(file) = segment.file() {
                file.unlink();
            }
        }
        self.lock = None;
    }
}

impl<M: Copy + Send + Sync + 'static> Store<M> {
    /// Serves from here on, without what was invalidated while it could not.
    fn open(&self) {
        let Some(disk) = &self.disk else { return };
        let noted = disk.noted.lock().unwrap_or_else(|e| e.into_inner());
        for &uri in noted.iter() {
            self.remove_uri(uri);
        }
        self.enter(Phase::Loading, Phase::Open);
    }
}
