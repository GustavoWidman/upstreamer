use super::index::Slot;
use super::segment::{Extent, Segment};
use super::{Meta, Phase, SMALL_BODY, Store};
use bytes::Bytes;
use rustc_hash::FxHashMap;
use smallvec::SmallVec;
use std::cell::{Cell, OnceCell, RefCell};
use std::io;
use std::os::fd::BorrowedFd;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;

const MAX_PAGES: usize = 4096;
const MAX_READ: usize = 8 * super::MIB;

pub(crate) struct Object<M> {
    pub(super) uri: u64,
    pub(super) slot: Slot<M>,
    body: Held,
    marked: Cell<bool>,
}

enum Held {
    Memory(Bytes),
    Disk(OnceCell<Bytes>),
}

pub(crate) enum Stored {
    Bytes(Bytes),
    File(Reading, u64),
}

impl<M> Object<M> {
    pub fn head(&self) -> &[u8] {
        self.slot.head()
    }

    pub fn meta(&self) -> &M {
        &self.slot.meta
    }

    pub fn version(&self) -> u64 {
        self.slot.version
    }

    fn read_len(&self) -> usize {
        match &self.body {
            Held::Memory(_) => 0,
            Held::Disk(read) => read.get().map_or(0, Bytes::len),
        }
    }

    pub fn body_len(&self) -> usize {
        self.slot.body.len()
    }

    pub fn body_name(&self) -> [u8; 16] {
        let body = &self.slot.body;
        let place = [body.start() as u32, body.len() as u32].map(u32::to_le_bytes);
        let mut name = [0; 16];
        name[..8].copy_from_slice(&body.segment.id.to_le_bytes());
        name[8..].copy_from_slice(place.as_flattened());
        name
    }

    pub fn body(&self) -> Stored {
        let body = match &self.body {
            Held::Memory(body) => body,
            Held::Disk(read) => match read.get() {
                Some(read) => read,
                None => {
                    let body = &self.slot.body;
                    return Stored::File(Reading::new(&body.segment), body.start() as u64);
                }
            },
        };
        if body.len() <= SMALL_BODY {
            return Stored::Bytes(body.clone());
        }
        Stored::Bytes(Bytes::from_owner(Large {
            body: body.clone(),
            _reading: Reading::new(&self.slot.body.segment),
        }))
    }
}

pub(crate) struct Reading(Arc<Segment>);

impl Reading {
    fn new(segment: &Arc<Segment>) -> Reading {
        segment.readers.fetch_add(1, Relaxed);
        Reading(segment.clone())
    }

    pub fn fd(&self) -> BorrowedFd<'_> {
        self.0.file().expect("a segment on disk").fd()
    }

    pub fn fail(&self, error: &io::Error) {
        self.0.fail(error);
    }
}

impl Drop for Reading {
    fn drop(&mut self) {
        self.0.readers.fetch_sub(1, Relaxed);
    }
}

struct Large {
    body: Bytes,
    _reading: Reading,
}

impl AsRef<[u8]> for Large {
    fn as_ref(&self) -> &[u8] {
        &self.body
    }
}

struct Mapped(Extent);

impl AsRef<[u8]> for Mapped {
    fn as_ref(&self) -> &[u8] {
        self.0.bytes()
    }
}

struct Page<M> {
    epoch: u64,
    objects: SmallVec<Rc<Object<M>>, 1>,
    hit: Cell<bool>,
}

pub(crate) struct Local<M: Meta> {
    store: Arc<Store<M>>,
    pages: RefCell<FxHashMap<u64, Page<M>>>,
    read: Cell<usize>,
}

impl<M: Meta> Local<M> {
    pub fn new(store: Arc<Store<M>>) -> Local<M> {
        Local {
            store,
            pages: RefCell::default(),
            read: Cell::new(0),
        }
    }

    #[cfg(test)]
    pub fn store(&self) -> &Arc<Store<M>> {
        &self.store
    }

    pub fn lookup(
        &self,
        uri: u64,
        key: &[u8],
        matches: impl Fn(&[u8], &M) -> bool,
    ) -> Option<Rc<Object<M>>> {
        let mut pages = self.pages.borrow_mut();
        if let Some(page) = pages.get(&uri)
            && page.epoch == self.store.shard(uri).epoch()
        {
            let answers = page.objects.iter();
            let found = answers
                .filter(|o| o.slot.answers(key, &matches))
                .max_by_key(|o| o.slot.version)?;
            if found.marked.get() {
                page.hit.set(true);
                return Some(found.clone());
            }
        }
        let found = self.load(&mut pages, uri, key, matches);
        if pages.len() > MAX_PAGES {
            make_room(&mut pages, |_| 1, MAX_PAGES);
        }
        found
    }

    pub fn read(&self, object: &Object<M>) -> bool {
        let Held::Disk(read) = &object.body else {
            return true;
        };
        let len = object.body_len();
        if len > SMALL_BODY || read.get().is_some() {
            return true;
        }
        let Ok(bytes) = object.slot.body.read(0, len) else {
            return false;
        };
        let _ = read.set(bytes);
        self.read.set(self.read.get() + len);
        if self.read.get() > MAX_READ {
            let held = |page: &Page<M>| page.objects.iter().map(|o| o.read_len()).sum();
            let left = make_room(&mut self.pages.borrow_mut(), held, MAX_READ);
            self.read.set(left);
        }
        true
    }

    fn load(
        &self,
        pages: &mut FxHashMap<u64, Page<M>>,
        uri: u64,
        key: &[u8],
        matches: impl Fn(&[u8], &M) -> bool,
    ) -> Option<Rc<Object<M>>> {
        let shard = self.store.shard(uri);
        let mut index = shard.lock();
        if !self.store.is(Phase::Open) {
            drop(index);
            pages.remove(&uri);
            return None;
        }
        let epoch = shard.epoch();
        let latest = index.latest(uri, key, &matches).map(|slot| slot.version);
        let mut copies: SmallVec<Slot<M>, 1> = SmallVec::new();
        if let Some(slots) = index.slots.get_mut(&uri) {
            if let Some(at) = slots.iter().position(|s| Some(s.version) == latest) {
                slots[at].used.mark();
                slots[at..].rotate_left(1);
            }
            copies.extend(slots.iter().cloned());
        }
        drop(index);

        if copies.is_empty() {
            pages.remove(&uri);
            return None;
        }
        let before = pages.remove(&uri);
        let before = before.map(|page| page.objects).unwrap_or_default();
        let objects = copies.into_iter().map(|slot| {
            let same = |o: &&Rc<Object<M>>| {
                (o.slot.version, &o.slot.record, &o.slot.body)
                    == (slot.version, &slot.record, &slot.body)
            };
            let marked = slot.used.is_marked();
            if let Some(object) = before.iter().find(same) {
                object.marked.set(marked);
                return object.clone();
            }
            Rc::new(Object {
                uri,
                body: match slot.body.segment.file() {
                    None => Held::Memory(Bytes::from_owner(Mapped(slot.body.clone()))),
                    Some(_) => Held::Disk(OnceCell::new()),
                },
                marked: Cell::new(marked),
                slot,
            })
        });
        let page = Page {
            epoch,
            objects: objects.collect(),
            hit: Cell::new(true),
        };
        let mut found = page.objects.iter();
        let found = found.find(|o| Some(o.slot.version) == latest).cloned();
        pages.insert(uri, page);
        found
    }

    pub fn sweep(&self) {
        self.pages
            .borrow_mut()
            .retain(|&uri, page| page.epoch == self.store.shard(uri).epoch());
    }

    pub async fn keep(&self) {
        let mut evicted = self.store.evicted.subscribe();
        while !*evicted.borrow_and_update() {
            self.sweep();
            if evicted.changed().await.is_err() {
                return;
            }
        }
        self.sweep();
    }

    #[cfg(test)]
    pub(super) fn read_bytes(&self) -> usize {
        let pages = self.pages.borrow();
        let objects = pages.values().flat_map(|page| &page.objects);
        objects.map(|object| object.read_len()).sum()
    }

    #[cfg(test)]
    pub(super) fn pages(&self) -> usize {
        self.pages.borrow().len()
    }
}

fn make_room<M>(
    pages: &mut FxHashMap<u64, Page<M>>,
    weight: impl Fn(&Page<M>) -> usize,
    most: usize,
) -> usize {
    let mut left: usize = pages.values().map(&weight).sum();
    for second_chance in [true, false] {
        pages.retain(|_, page| {
            let weight = weight(page);
            if left <= most - most / 8 || weight == 0 || second_chance && page.hit.replace(false) {
                return true;
            }
            left -= weight;
            false
        });
    }
    left
}
