//! The files of a store on disk: one for each segment, written once and never used again.
//!
//! A segment that goes is unlinked, and whoever still reads it does so through the descriptor its
//! [`SegmentFile`] owns. So no reader ever finds other bytes where an object was, in this process
//! or in the next. The descriptor is closed by the store's disk thread, as closing a large file
//! that is unlinked takes milliseconds.

use std::fs::File;
use std::io;
use std::mem::ManuallyDrop;
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::thread::Thread;

/// What the segments of a store have in common.
pub(super) struct Files {
    pub dir: PathBuf,
    /// The most that the files may take.
    size: AtomicUsize,
    /// The most files that may be open. Beside the index, each segment's is.
    pub most: usize,
    /// The least length of a segment.
    least: usize,
    /// Bytes of the files that are open, unlinked or not.
    held: AtomicUsize,
    /// How many those are.
    open: AtomicUsize,
    /// Bytes and number of those that are not in the directory any more.
    gone: (AtomicUsize, AtomicUsize),
    errors: AtomicU64,
    /// The last error that has not been logged.
    trouble: Mutex<Option<String>>,
    /// Some segment failed since the disk thread last looked.
    failed: AtomicBool,
    /// The files stay in the directory when they are closed, for the next store.
    pub kept: AtomicBool,
    closing: Sender<Closing>,
    /// The disk thread, once it runs.
    pub thread: OnceLock<Thread>,
    /// What the system reports the next time that something is to be written out.
    #[cfg(test)]
    pub breaks: Mutex<Option<io::Error>>,
}

/// A file that nobody reads any more.
pub(super) struct Closing {
    pub id: u64,
    pub file: File,
    pub len: usize,
    /// It is still in the directory.
    pub linked: bool,
}

impl Files {
    /// Those of the store that is asked for with `at`.
    pub fn new(at: super::OnDisk, least: usize, closing: Sender<Closing>) -> Files {
        Files {
            dir: at.dir,
            size: AtomicUsize::new(at.size),
            most: at.files,
            least,
            held: AtomicUsize::new(0),
            open: AtomicUsize::new(0),
            gone: Default::default(),
            errors: AtomicU64::new(0),
            trouble: Mutex::default(),
            failed: AtomicBool::new(false),
            kept: AtomicBool::new(false),
            closing,
            thread: OnceLock::new(),
            #[cfg(test)]
            breaks: Mutex::default(),
        }
    }

    pub fn size(&self) -> usize {
        self.size.load(Relaxed)
    }

    pub fn resize(&self, size: usize) {
        self.size.store(size, Relaxed);
    }

    /// The length of an ordinary segment.
    pub fn segment(&self) -> usize {
        super::segment_of(self.size(), self.least)
    }

    pub fn held(&self) -> usize {
        self.held.load(Relaxed)
    }

    /// How many files are open, unlinked or not.
    pub fn open(&self) -> usize {
        self.open.load(Relaxed)
    }

    /// Bytes and number of the files that are evicted and still open.
    pub fn gone(&self) -> (usize, usize) {
        (self.gone.0.load(Relaxed), self.gone.1.load(Relaxed))
    }

    pub fn errors(&self) -> u64 {
        self.errors.load(Relaxed)
    }

    /// Waits until the disk has what was written to `file`.
    pub fn sync(&self, file: &File) -> io::Result<()> {
        #[cfg(test)]
        if let Some(error) = self.breaks.lock().unwrap().take() {
            return Err(error);
        }
        file.sync_data()
    }

    /// Counts an error of the disk, and keeps it for the log.
    pub fn report(&self, what: &str, error: &io::Error) {
        self.errors.fetch_add(1, Relaxed);
        *self.trouble() = Some(format!("{what}: {error}"));
    }

    pub fn trouble(&self) -> MutexGuard<'_, Option<String>> {
        self.trouble.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Whether a segment has failed since the last call.
    pub fn some_failed(&self) -> bool {
        self.failed.load(Relaxed) && self.failed.swap(false, Relaxed)
    }

    /// Has the disk thread look at what there is to do.
    pub fn wake(&self) {
        if let Some(thread) = self.thread.get() {
            thread.unpark();
        }
    }

    pub fn path_of(&self, id: u64) -> PathBuf {
        self.dir.join(name_of(id))
    }

    /// Closes a file that nobody reads any more. Only the disk thread calls it.
    pub fn close(&self, closing: Closing) {
        if closing.linked && !self.kept.load(Relaxed) {
            let _ = std::fs::remove_file(self.path_of(closing.id));
        }
        drop(closing.file);
        self.held.fetch_sub(closing.len, Relaxed);
        self.open.fetch_sub(1, Relaxed);
        if !closing.linked {
            self.gone.0.fetch_sub(closing.len, Relaxed);
            self.gone.1.fetch_sub(1, Relaxed);
        }
    }
}

pub(super) fn name_of(id: u64) -> String {
    format!("{id:016x}.seg")
}

/// The number in the name of a segment's file. None for any other file.
pub(super) fn id_of(name: &Path) -> Option<u64> {
    let digits = name.to_str()?.strip_suffix(".seg")?;
    let id = u64::from_str_radix(digits, 16).ok()?;
    (name == Path::new(&name_of(id))).then_some(id)
}

/// Opens a file that a store before this one left. An error of the kind `PermissionDenied` unless
/// it is this user's and nobody else can write to it: where others can write to the directory,
/// someone else may have put it there.
pub(super) fn open_own(path: &Path) -> io::Result<File> {
    let mut options = std::fs::OpenOptions::new();
    // A pipe would have this wait for someone who writes to it.
    options
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .and_then(|file| {
            let found = file.metadata()?;
            match found.is_file() && is_own(found.uid(), found.mode()) {
                true => Ok(file),
                false => Err(foreign()),
            }
        })
        .map_err(|e| match e.raw_os_error() {
            // A link, and what the systems say of a socket.
            Some(libc::ELOOP | libc::ENXIO | libc::EOPNOTSUPP) => foreign(),
            _ => e,
        })
}

fn foreign() -> io::Error {
    let why = "a file there is not this user's alone";
    io::Error::new(io::ErrorKind::PermissionDenied, why)
}

/// Whether a file of `uid` with `mode` can only have been written by this user.
fn is_own(uid: u32, mode: u32) -> bool {
    // SAFETY: a system call that takes nothing and cannot fail.
    uid == unsafe { libc::geteuid() } && mode & 0o022 == 0
}

/// The file of one segment.
pub(super) struct SegmentFile {
    pub id: u64,
    /// Taken by the drop alone.
    file: ManuallyDrop<File>,
    len: usize,
    linked: AtomicBool,
    files: Arc<Files>,
}

impl SegmentFile {
    /// A new file with room for `len` bytes, where the file system can reserve it.
    pub fn create(files: &Arc<Files>, len: usize) -> io::Result<SegmentFile> {
        let mut options = std::fs::OpenOptions::new();
        options.read(true).write(true).create_new(true).mode(0o600);
        let id = super::random();
        let file = options.open(files.path_of(id))?;
        let file = SegmentFile::of(files, id, file, len);
        reserve(&file.file, len)?;
        Ok(file)
    }

    /// The file `id` that a store before this one wrote. An error unless it is `len` bytes long.
    pub fn open(files: &Arc<Files>, id: u64, len: usize) -> io::Result<SegmentFile> {
        let file = open_own(&files.path_of(id))?;
        if file.metadata()?.len() != len as u64 {
            return Err(io::Error::other("another length than it had"));
        }
        Ok(SegmentFile::of(files, id, file, len))
    }

    fn of(files: &Arc<Files>, id: u64, file: File, len: usize) -> SegmentFile {
        files.held.fetch_add(len, Relaxed);
        files.open.fetch_add(1, Relaxed);
        SegmentFile {
            id,
            file: ManuallyDrop::new(file),
            len,
            linked: AtomicBool::new(true),
            files: files.clone(),
        }
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn fd(&self) -> BorrowedFd<'_> {
        self.file.as_fd()
    }

    pub fn read_exact(&self, bytes: &mut [u8], at: usize) -> io::Result<()> {
        self.file.read_exact_at(bytes, at as u64)
    }

    pub fn write_all(&self, bytes: &[u8], at: usize) -> io::Result<()> {
        self.file.write_all_at(bytes, at as u64)
    }

    pub fn sync(&self) -> io::Result<()> {
        self.files.sync(&self.file)
    }

    /// Starts writing `start..start + len` out, after waiting for the `len` bytes before it, so
    /// that a writer that is faster than the disk is slowed here, where it holds no lock of the
    /// file that a reader needs, and little is left to write when the file is synced. Does nothing
    /// where the system cannot.
    pub fn write_back(&self, start: usize, len: usize) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::AsRawFd;
            let range = |start: usize, flags| {
                let (start, len) = (start as libc::off64_t, len as libc::off64_t);
                // SAFETY: a system call on an open descriptor.
                let done =
                    unsafe { libc::sync_file_range(self.file.as_raw_fd(), start, len, flags) };
                let error = io::Error::last_os_error();
                match (done, error.raw_os_error()) {
                    // The rest say that the file system has no such call.
                    (-1, Some(libc::EIO | libc::ENOSPC | libc::EDQUOT)) => Err(error),
                    _ => Ok(()),
                }
            };
            const START: libc::c_uint = libc::SYNC_FILE_RANGE_WRITE;
            const DONE: libc::c_uint =
                libc::SYNC_FILE_RANGE_WAIT_BEFORE | START | libc::SYNC_FILE_RANGE_WAIT_AFTER;
            if let Some(before) = start.checked_sub(len) {
                range(before, DONE)?;
            }
            range(start, START)?;
        }
        #[cfg(not(target_os = "linux"))]
        let _ = (start, len);
        #[cfg(test)]
        if let Some(error) = self.files.breaks.lock().unwrap().take() {
            return Err(error);
        }
        Ok(())
    }

    /// Takes the file out of the directory. Those that read it go on.
    pub fn unlink(&self) {
        if self.linked.swap(false, Relaxed) {
            self.files.gone.0.fetch_add(self.len, Relaxed);
            self.files.gone.1.fetch_add(1, Relaxed);
            let _ = std::fs::remove_file(self.files.path_of(self.id));
        }
    }

    pub fn report(&self, error: &io::Error) {
        self.files.report(&name_of(self.id), error);
        self.files.failed.store(true, Relaxed);
        self.files.wake();
    }
}

impl Drop for SegmentFile {
    fn drop(&mut self) {
        // SAFETY: not used after.
        let file = unsafe { ManuallyDrop::take(&mut self.file) };
        let closing = Closing {
            id: self.id,
            file,
            len: self.len,
            linked: *self.linked.get_mut(),
        };
        // Without the thread, the process is about to end.
        let _ = self.files.closing.send(closing);
        self.files.wake();
    }
}

/// Gives `file` its length, with room for all of it where the file system can.
fn reserve(file: &File, len: usize) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        // SAFETY: a system call on an open descriptor.
        if unsafe { libc::fallocate(file.as_raw_fd(), 0, 0, len as libc::off_t) } == 0 {
            return Ok(());
        }
        let error = io::Error::last_os_error();
        if !matches!(
            error.raw_os_error(),
            Some(libc::EOPNOTSUPP | libc::ENOSYS | libc::EINVAL)
        ) {
            return Err(error);
        }
    }
    file.set_len(len as u64)
}

/// Whether the error is that the file system, or this user's part of it, is full.
pub(super) fn is_full(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::StorageFull | io::ErrorKind::QuotaExceeded
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_that_another_user_owns_or_may_write_to_is_not_ones_own() {
        // SAFETY: as above.
        let me = unsafe { libc::geteuid() };
        assert!(is_own(me, 0o100_600) && is_own(me, 0o100_644));
        assert!(!is_own(me + 1, 0o100_600));
        assert!(!is_own(me, 0o100_660) && !is_own(me, 0o100_602));
    }
}
