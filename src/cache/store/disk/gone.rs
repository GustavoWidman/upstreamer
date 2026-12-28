//! What a process that has handed over tells the next one while it drains: the URLs whose
//! responses its requests invalidate, which the index it left still has.
//!
//! ```text
//! magic: 16 bytes | (length: u32, the URL as a key has it) for each | the end: u32, all ones
//! ```
//!
//! The file is made and locked before the index is written, and stays locked until the process
//! ends. An empty one stands for every URL, from then on and until that end: it is what becomes of
//! the file when it would grow too long, or when the disk is full. So does one that nobody locks and
//! that has no end: its process could not tell everything.

use super::super::file::open_own;
use super::saved::Token;
use crate::log::warning;
use std::fs::{File, OpenOptions, TryLockError};
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

const MAGIC: &[u8; 16] = b"upstreamer gone\n";
const MOST: usize = 1024 * 1024;
const PREFIX: &str = "gone-";
/// Stands where the length of the next URL would.
const END: u32 = u32::MAX;

fn path_of(dir: &Path, token: Token) -> PathBuf {
    dir.join(format!("{PREFIX}{token}"))
}

/// The end of the process that has handed over.
pub(super) struct Teller {
    file: File,
    len: usize,
}

impl Teller {
    pub fn new(dir: &Path, token: Token) -> io::Result<Teller> {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true).mode(0o600);
        let mut file = options.open(path_of(dir, token))?;
        file.try_lock()?;
        file.write_all(MAGIC)?;
        Ok(Teller {
            file,
            len: MAGIC.len(),
        })
    }

    pub fn tell(&mut self, url: &[u8]) -> io::Result<()> {
        if self.len == 0 {
            return Ok(());
        }
        let entry = [&(url.len() as u32).to_le_bytes(), url].concat();
        self.len += entry.len();
        let written = match self.len <= MOST {
            true => self.file.write_all(&entry),
            false => Ok(()),
        };
        match written.is_err() || self.len > MOST {
            true => self.tell_all(),
            false => Ok(()),
        }
    }

    /// Stands for every URL from here on.
    pub fn tell_all(&mut self) -> io::Result<()> {
        self.len = 0;
        self.file.set_len(0)
    }

    /// Says that this was all.
    pub fn end(mut self) -> io::Result<()> {
        match self.len {
            0 => Ok(()),
            _ => self.file.write_all(&END.to_le_bytes()),
        }
    }
}

/// The end of the process that has taken over.
pub(super) struct Listener {
    file: File,
    path: PathBuf,
    /// Up to here it has been heard.
    heard: u64,
    /// Every URL may be invalidated at any time.
    all: bool,
    /// It has been heard to its end.
    ended: bool,
}

/// What there was to hear since the last time.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct News {
    pub urls: Vec<Vec<u8>>,
    /// Every URL.
    pub all: bool,
    /// The process has ended: no more will come.
    pub last: bool,
}

impl Listener {
    /// One for each process that has handed over in `dir` and may still run.
    pub fn all(dir: &Path) -> io::Result<Vec<Listener>> {
        let mut all = Vec::new();
        for entry in std::fs::read_dir(dir)? {
            let entry = entry?;
            if !entry
                .file_name()
                .as_encoded_bytes()
                .starts_with(PREFIX.as_bytes())
            {
                continue;
            }
            let path = entry.path();
            match open_own(&path) {
                // Another process that listens has heard its end.
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                // Another user's has nothing to say about what this one asked the origin for.
                Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                    warning!("{} is not listened to: {e}", path.display());
                }
                file => all.push(Listener {
                    file: file?,
                    path,
                    heard: 0,
                    all: false,
                    ended: false,
                }),
            }
        }
        Ok(all)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Whether it is the process that handed over with `token`.
    pub fn has(&self, token: Token) -> bool {
        self.path.file_name() == path_of(Path::new(""), token).file_name()
    }

    pub fn hear(&mut self) -> News {
        // Asked first: once the lock is free, whatever there is to read has been written.
        let last = match self.file.try_lock() {
            Ok(()) => true,
            Err(TryLockError::WouldBlock | TryLockError::Error(_)) => false,
        };
        let mut news = News {
            last,
            ..News::default()
        };
        match self.read() {
            Ok(urls) => {
                news.urls = urls;
                self.all |= last && !self.ended;
            }
            Err(_) => self.all = true,
        }
        news.all = self.all;
        news
    }

    /// What was written since, without the half of an entry that is being written or never will
    /// be. An error if some of it is gone.
    fn read(&mut self) -> io::Result<Vec<Vec<u8>>> {
        use std::os::unix::fs::FileExt;
        let len = self.file.metadata()?.len();
        let new = len.checked_sub(self.heard).filter(|_| len > 0);
        let new = new.filter(|&new| new <= 2 * MOST as u64);
        let new = new.ok_or(io::ErrorKind::UnexpectedEof)?;
        let mut bytes = vec![0; new as usize];
        self.file.read_exact_at(&mut bytes, self.heard)?;
        let (urls, read) = entries(&bytes, self.heard == 0)?;
        self.heard += read as u64;
        self.ended = bytes[read..] == END.to_le_bytes();
        Ok(urls.into_iter().map(<[u8]>::to_vec).collect())
    }
}

/// The URLs in `bytes` and how many bytes those are, up to the end or the first entry that is not
/// whole. An error if this is not what a [`Teller`] writes.
fn entries(bytes: &[u8], first: bool) -> io::Result<(Vec<&[u8]>, usize)> {
    let mut rest = match first {
        true => bytes.strip_prefix(MAGIC),
        false => Some(bytes),
    }
    .ok_or(io::ErrorKind::InvalidData)?;
    let mut urls = Vec::new();
    while let Some((len, after)) = rest.split_first_chunk() {
        let len = u32::from_le_bytes(*len);
        if len == END {
            break;
        }
        let len = len as usize;
        if len > MOST {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let Some((url, after)) = after.split_at_checked(len) else {
            break;
        };
        urls.push(url);
        rest = after;
    }
    Ok((urls, bytes.len() - rest.len()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    const TOKEN: Token = Token([7; 16]);

    fn pair() -> (tempfile::TempDir, Teller, Listener) {
        let dir = tempfile::tempdir().unwrap();
        let teller = Teller::new(dir.path(), TOKEN).unwrap();
        std::fs::write(dir.path().join("index"), b"").unwrap();
        let mut all = Listener::all(dir.path()).unwrap();
        let listener = all.pop().unwrap();
        assert!(all.is_empty() && listener.has(TOKEN) && !listener.has(Token([8; 16])));
        (dir, teller, listener)
    }

    fn news(urls: &[&str]) -> News {
        News {
            urls: urls.iter().map(|url| url.as_bytes().to_vec()).collect(),
            ..News::default()
        }
    }

    #[test]
    fn each_url_is_heard_once_and_the_end_of_the_process_too() {
        let (dir, mut teller, mut listener) = pair();
        assert_eq!(listener.hear(), news(&[]));
        teller.tell(b"/a").unwrap();
        teller.tell(b"").unwrap();
        assert_eq!(listener.hear(), news(&["/a", ""]));
        assert_eq!(listener.hear(), news(&[]));
        teller.tell(b"/b").unwrap();
        teller.end().unwrap();
        let last = News {
            last: true,
            ..news(&["/b"])
        };
        assert_eq!(listener.hear(), last);
        assert!(
            Teller::new(dir.path(), TOKEN).is_err(),
            "a token is for once"
        );
    }

    /// The change that no longer fits must not be the one that is forgotten.
    #[test]
    fn more_than_fits_is_everything_from_then_on() {
        let (_dir, mut teller, mut listener) = pair();
        let url = vec![b'x'; 100_000];
        for _ in 0..10 {
            teller.tell(&url).unwrap();
        }
        assert!(!listener.hear().all);
        teller.tell(&url).unwrap();
        for _ in 0..2 {
            assert!(listener.hear().all);
            teller.tell(b"/a").unwrap();
        }
        teller.end().unwrap();
        let news = listener.hear();
        assert!(news.all && news.last);
    }

    #[test]
    fn half_an_entry_waits_for_the_rest_or_stands_for_everything() {
        let (_dir, mut teller, mut listener) = pair();
        teller.file.write_all(&[2, 0, 0, 0, b'/']).unwrap();
        assert_eq!(listener.hear(), news(&[]));
        teller.file.write_all(b"a").unwrap();
        assert_eq!(listener.hear(), news(&["/a"]));
        teller.file.write_all(&[2, 0]).unwrap();
        drop(teller);
        assert!(listener.hear().all);
    }

    #[test]
    fn a_process_that_does_not_say_that_it_ends_has_not_told_everything() {
        for (ends, all) in [(true, false), (false, true)] {
            let (_dir, mut teller, mut listener) = pair();
            teller.tell(b"/a").unwrap();
            assert_eq!(listener.hear(), news(&["/a"]));
            match ends {
                true => teller.end().unwrap(),
                false => drop(teller),
            }
            assert_eq!(
                listener.hear(),
                News {
                    all,
                    last: true,
                    ..news(&[])
                }
            );
        }
    }

    proptest! {
        #[test]
        fn what_was_cut_or_changed_is_no_panic(
            urls in prop::collection::vec(prop::collection::vec(any::<u8>(), 0..20), 0..6),
            change in (any::<prop::sample::Index>(), any::<u8>()),
            cut in any::<prop::sample::Index>(),
        ) {
            let mut bytes = MAGIC.to_vec();
            for url in &urls {
                bytes.extend_from_slice(&(url.len() as u32).to_le_bytes());
                bytes.extend_from_slice(url);
            }
            let (read, len) = entries(&bytes, true).unwrap();
            prop_assert_eq!(read, urls.iter().map(|url| &**url).collect::<Vec<_>>());
            prop_assert_eq!(len, bytes.len());
            let cut = cut.index(bytes.len() + 1);
            if let Ok((read, _)) = entries(&bytes[..cut], true) {
                prop_assert!(urls.iter().zip(&read).all(|(a, b)| a == b));
            }
            let at = change.0.index(bytes.len());
            bytes[at] = change.1;
            let _ = entries(&bytes, true);
        }
    }
}
