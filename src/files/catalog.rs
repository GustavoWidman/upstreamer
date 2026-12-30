use super::negotiate::{content_type, entity_tag, http_date};
use crate::encode::Encoding;
use bytes::Bytes;
use rustc_hash::FxHashMap;
use std::cell::Cell;
use std::ffi::OsStr;
use std::fs::{File, Metadata};
use std::io::{self, Read};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::rc::Rc;
use std::time::{Duration, Instant};

pub(crate) const MAX_ENTRIES: usize = 16 * 1024;
pub(crate) const MAX_SMALL_BYTES: usize = 32 * 1024 * 1024;
pub(crate) const SMALL_FILE: u64 = 64 * 1024;
const MAX_ETAG: u64 = 256;
const MAX_MISSING_KEY: usize = 512;

#[derive(Clone, Debug)]
pub(crate) enum Node {
    Missing,
    Dir,
    File(Rc<FileEntry>),
}

#[derive(Debug)]
pub(crate) struct FileEntry {
    pub identity: Content,
    pub variants: [Option<Content>; 3],
    /// `None` when the mtime is <= 1, as for every store path, because the date would be false.
    pub last_modified: Option<[u8; 29]>,
    pub mtime: i64,
    pub content_type: &'static str,
    looked_for: LookedFor,
}

#[derive(Debug)]
pub(crate) struct Content {
    pub len: u64,
    pub data: Data,
    pub etag: Box<[u8]>,
}

#[derive(Debug)]
pub(crate) enum Data {
    Small(Bytes),
    Open(Rc<File>),
}

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Want<'a> {
    encodings: u8,
    etag_ext: Option<&'a [u8]>,
}

impl<'a> Want<'a> {
    pub fn new(encodings: &[Encoding], etag_ext: Option<&'a [u8]>) -> Want<'a> {
        Want {
            encodings: encodings.iter().fold(0, |m, &e| m | 1 << e as u8),
            etag_ext,
        }
    }
}

#[derive(Debug)]
struct LookedFor {
    encodings: u8,
    etag_ext: Option<Box<[u8]>>,
}

impl LookedFor {
    fn covers(&self, want: &Want<'_>) -> bool {
        want.encodings & !self.encodings == 0 && self.etag_ext.as_deref() == want.etag_ext
    }
}

#[derive(Debug)]
pub(crate) struct Limits {
    pub entries: usize,
    pub small_bytes: usize,
    pub small_file: u64,
    pub revalidate: Duration,
    pub store: Box<[u8]>,
}

impl Default for Limits {
    fn default() -> Limits {
        Limits {
            entries: MAX_ENTRIES,
            small_bytes: MAX_SMALL_BYTES,
            small_file: SMALL_FILE,
            revalidate: Duration::from_secs(1),
            store: Box::from(&b"/nix/store/"[..]),
        }
    }
}

#[derive(Debug)]
struct Slot {
    node: Node,
    checked: Option<Instant>,
    referenced: Cell<bool>,
}

impl Slot {
    fn small_bytes(&self) -> usize {
        match &self.node {
            Node::File(file) => file.small_bytes(),
            _ => 0,
        }
    }
}

impl FileEntry {
    fn small_bytes(&self) -> usize {
        std::iter::once(&self.identity)
            .chain(self.variants.iter().flatten())
            .map(|c| match c.data {
                Data::Small(ref b) => b.len(),
                Data::Open(_) => 0,
            })
            .sum()
    }
    pub fn content(&self, encoding: Option<Encoding>) -> Option<&Content> {
        match encoding {
            None => Some(&self.identity),
            Some(e) => self.variants[e as usize].as_ref(),
        }
    }
}

#[derive(Default)]
pub(crate) struct Catalog {
    map: FxHashMap<Box<[u8]>, Slot>,
    small_bytes: usize,
    key: Vec<u8>,
    limits: Limits,
}

impl Catalog {
    #[cfg(test)]
    pub fn with_limits(limits: Limits) -> Catalog {
        Catalog {
            limits,
            ..Catalog::default()
        }
    }

    pub fn probe(&mut self, root: &[u8], rel: &[u8]) -> bool {
        match self.node(root, &[rel], None) {
            Node::Dir => rel.ends_with(b"/"),
            Node::File(_) => !rel.ends_with(b"/"),
            Node::Missing => false,
        }
    }

    pub fn lookup(&mut self, root: &[u8], rel: &[&[u8]], want: &Want<'_>) -> Node {
        self.node(root, rel, Some(want))
    }

    pub fn retain_immutable(&mut self) {
        let mut freed = 0;
        self.map.retain(|_, slot| {
            let keep = slot.checked.is_none();
            if !keep {
                freed += slot.small_bytes();
            }
            keep
        });
        self.small_bytes -= freed;
    }

    fn node(&mut self, root: &[u8], rel: &[&[u8]], want: Option<&Want<'_>>) -> Node {
        if !self.set_key(root, rel) {
            return Node::Missing;
        }
        let immutable = self.key.starts_with(&self.limits.store);
        if let Some(slot) = self.map.get(self.key.as_slice()) {
            let fresh = slot
                .checked
                .is_none_or(|at| at.elapsed() < self.limits.revalidate);
            let complete = match (&slot.node, want) {
                (Node::File(file), Some(want)) => file.looked_for.covers(want),
                _ => true,
            };
            if fresh && complete {
                slot.referenced.set(true);
                return slot.node.clone();
            }
        }
        let want = match (self.map.get(self.key.as_slice()), want) {
            (
                Some(Slot {
                    node: Node::File(old),
                    ..
                }),
                Some(want),
            ) => Want {
                encodings: old.looked_for.encodings | want.encodings,
                etag_ext: want.etag_ext,
            },
            (_, want) => want.copied().unwrap_or_default(),
        };
        let node = load(&self.key, immutable, &want, self.limits.small_file);
        if matches!(node, Node::Missing) && self.key.len() > MAX_MISSING_KEY {
            if let Some(old) = self.map.remove(self.key.as_slice()) {
                self.small_bytes -= old.small_bytes();
            }
            return node;
        }
        let slot = Slot {
            node: node.clone(),
            checked: (!immutable).then(Instant::now),
            referenced: Cell::new(true),
        };
        self.insert(slot);
        node
    }

    fn set_key(&mut self, root: &[u8], rel: &[&[u8]]) -> bool {
        // Joined to an empty root, a request's path would be one of the whole filesystem.
        if root.is_empty() {
            return false;
        }
        self.key.clear();
        self.key.extend_from_slice(root);
        while self.key.len() > 1 && self.key.ends_with(b"/") {
            self.key.pop();
        }
        for part in rel {
            for segment in part.split(|&b| b == b'/').filter(|s| !s.is_empty()) {
                if segment == b".." {
                    return false;
                }
                if !self.key.ends_with(b"/") {
                    self.key.push(b'/');
                }
                self.key.extend_from_slice(segment);
            }
        }
        true
    }

    fn insert(&mut self, slot: Slot) {
        let added = slot.small_bytes();
        if let Some(old) = self.map.remove(self.key.as_slice()) {
            self.small_bytes -= old.small_bytes();
        }
        if self.map.len() >= self.limits.entries
            || self.small_bytes + added > self.limits.small_bytes
        {
            self.evict(added);
        }
        self.small_bytes += added;
        self.map.insert(Box::from(self.key.as_slice()), slot);
    }

    fn evict(&mut self, incoming: usize) {
        let max_entries = self.limits.entries - (self.limits.entries / 8).max(1);
        let max_bytes = self.limits.small_bytes.saturating_sub(incoming);
        let mut entries = self.map.len();
        let mut bytes = self.small_bytes;
        for second_chance in [true, false] {
            self.map.retain(|_, slot| {
                if entries <= max_entries && bytes <= max_bytes {
                    return true;
                }
                if second_chance && slot.referenced.replace(false) {
                    return true;
                }
                entries -= 1;
                bytes -= slot.small_bytes();
                false
            });
        }
        self.small_bytes = bytes;
    }
}

fn load(path: &[u8], immutable: bool, want: &Want<'_>, small_file: u64) -> Node {
    let mut scratch = Vec::with_capacity(path.len() + 16);
    let Some((identity, meta)) = open(path, immutable, want.etag_ext, small_file, &mut scratch)
    else {
        return match std::fs::metadata(OsStr::from_bytes(path)) {
            Ok(meta) if meta.is_dir() => Node::Dir,
            _ => Node::Missing,
        };
    };
    let variants = [Encoding::Br, Encoding::Zstd, Encoding::Gzip].map(|e| {
        if want.encodings & 1 << e as u8 == 0 {
            return None;
        }
        let mut sidecar = Vec::with_capacity(path.len() + e.sidecar().len());
        sidecar.extend_from_slice(path);
        sidecar.extend_from_slice(e.sidecar());
        open(&sidecar, immutable, want.etag_ext, small_file, &mut scratch)
            .map(|(content, _)| content)
    });
    let mtime = meta.mtime();
    Node::File(Rc::new(FileEntry {
        identity,
        variants,
        last_modified: (mtime > 1).then(|| http_date(mtime)),
        mtime,
        content_type: content_type(path),
        looked_for: LookedFor {
            encodings: want.encodings,
            etag_ext: want.etag_ext.map(Box::from),
        },
    }))
}

/// Opens `path` for reading. Without O_NONBLOCK, open(2) of a named pipe waits for a writer, and
/// the whole core with it. The flag means nothing to a regular file.
fn open_at_once(path: &[u8]) -> io::Result<File> {
    File::options()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(OsStr::from_bytes(path))
}

fn open(
    path: &[u8],
    immutable: bool,
    etag_ext: Option<&[u8]>,
    small_file: u64,
    scratch: &mut Vec<u8>,
) -> Option<(Content, Metadata)> {
    let mut file = open_at_once(path).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() {
        return None;
    }
    let (len, data) = if meta.len() <= small_file {
        let mut bytes = Vec::with_capacity(meta.len() as usize);
        file.read_to_end(&mut bytes).ok()?;
        (bytes.len() as u64, Data::Small(Bytes::from(bytes)))
    } else {
        (meta.len(), Data::Open(Rc::new(file)))
    };
    let etag = etag_ext
        .and_then(|ext| {
            scratch.clear();
            scratch.extend_from_slice(path);
            scratch.extend_from_slice(ext);
            etag_sidecar(scratch)
        })
        .unwrap_or_else(|| derived_etag(path, &meta, immutable));
    Some((Content { len, data, etag }, meta))
}

fn etag_sidecar(path: &[u8]) -> Option<Box<[u8]>> {
    let mut bytes = Vec::new();
    open_at_once(path)
        .ok()?
        .take(MAX_ETAG + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    let tag = bytes.trim_ascii();
    (bytes.len() as u64 <= MAX_ETAG && entity_tag(tag).is_some()).then(|| Box::from(tag))
}

fn derived_etag(path: &[u8], meta: &Metadata, immutable: bool) -> Box<[u8]> {
    let tag = if immutable {
        let hash = path.iter().fold(0xcbf2_9ce4_8422_2325_u64, |h, &b| {
            (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3)
        });
        format!("\"{hash:016x}-{:x}\"", meta.len())
    } else {
        format!(
            "\"{:x}.{:x}-{:x}\"",
            meta.mtime(),
            meta.mtime_nsec(),
            meta.len()
        )
    };
    tag.into_bytes().into_boxed_slice()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_files_and_directories() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("blog")).unwrap();
        std::fs::write(dir.path().join("blog/index.html"), "x").unwrap();
        let root = dir.path().as_os_str().as_encoded_bytes();
        let mut catalog = Catalog::default();
        assert!(catalog.probe(root, b"/blog/index.html"));
        assert!(catalog.probe(root, b"blog/index.html"));
        assert!(!catalog.probe(root, b"/blog"), "a directory is not a file");
        assert!(catalog.probe(root, b"/blog/"));
        assert!(!catalog.probe(root, b"/blog/index.html/"));
        assert!(!catalog.probe(root, b"/missing"));
        assert!(!catalog.probe(root, b"/blog/../blog/index.html"));
    }

    #[test]
    fn a_long_missing_path_is_not_kept() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().as_os_str().as_encoded_bytes();
        let mut catalog = Catalog::with_limits(Limits {
            revalidate: Duration::ZERO,
            ..Limits::default()
        });
        assert!(!catalog.probe(root, b"/missing"));
        assert_eq!(catalog.map.len(), 1, "a short missing path is kept");

        let long = [
            b"/".as_slice(),
            &[b'a'; 200],
            b"/",
            &[b'b'; 200],
            b"/",
            &[b'c'; 200],
        ]
        .concat();
        assert!(root.len() + long.len() > MAX_MISSING_KEY);
        assert!(!catalog.probe(root, &long));
        assert_eq!(catalog.map.len(), 1, "a long missing path is not");

        let file = dir.path().join(std::str::from_utf8(&long[1..]).unwrap());
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(&file, "x").unwrap();
        assert!(catalog.probe(root, &long));
        assert_eq!(catalog.map.len(), 2, "a long path that exists is kept");

        std::fs::remove_file(&file).unwrap();
        assert!(!catalog.probe(root, &long));
        assert_eq!(catalog.map.len(), 1, "and dropped once nothing is there");
        assert_eq!(catalog.small_bytes, 0);
    }
}
