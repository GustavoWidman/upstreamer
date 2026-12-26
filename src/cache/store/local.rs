//! A core's own view of the store. A hit costs it a map lookup and the read of an epoch.
//!
//! It keeps a page for each URI looked up lately: every variant the index had, and the epoch of
//! the shard at that time. While the shard's epoch is the same the page is exact, for what it
//! has and for what it has not. When it differs, the page is made again under the shard's lock.

use super::index::Slot;
use super::segment::Segment;
use super::{SMALL_BODY, Store};
use bytes::Bytes;
use rustc_hash::FxHashMap;
use smallvec::SmallVec;
use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;

/// Pages a core keeps. They hold references and no copies: some 300 bytes an object, and the
/// segments the objects are in, which is why [`Local::keep`] drops pages of evicted objects.
const MAX_PAGES: usize = 4096;

/// A stored response, as one core has it. It stays readable whatever happens to the store.
pub(crate) struct Object<M> {
    pub(super) uri: u64,
    pub(super) slot: Slot<M>,
    /// Counted by this core alone, however many responses share it.
    body: Bytes,
    /// Whether the index knows that the object is used, in the epoch of its page.
    marked: Cell<bool>,
}

impl<M> Object<M> {
    pub fn head(&self) -> &[u8] {
        self.slot.head()
    }

    pub fn meta(&self) -> &M {
        &self.slot.meta
    }

    pub fn body_len(&self) -> usize {
        self.body.len()
    }

    /// The body. One over [`SMALL_BODY`] keeps its segment from being evicted until the last
    /// clone or slice of what this returns drops; that costs an allocation and a counter that
    /// other cores share, so a response calls this once, and not at all if it sends no body.
    pub fn body(&self) -> Bytes {
        if self.body.len() <= SMALL_BODY {
            return self.body.clone();
        }
        let segment = self.slot.body.segment.clone();
        segment.readers.fetch_add(1, Relaxed);
        Bytes::from_owner(Reading {
            body: self.body.clone(),
            segment,
        })
    }
}

/// A large body on its way to a client.
struct Reading {
    body: Bytes,
    segment: Arc<Segment>,
}

impl AsRef<[u8]> for Reading {
    fn as_ref(&self) -> &[u8] {
        &self.body
    }
}

impl Drop for Reading {
    fn drop(&mut self) {
        self.segment.readers.fetch_sub(1, Relaxed);
    }
}

struct Page<M> {
    epoch: u64,
    objects: SmallVec<[Rc<Object<M>>; 1]>,
    /// Hit since the last sweep for room.
    hit: Cell<bool>,
}

/// One core's view of a store.
pub(crate) struct Local<M> {
    store: Arc<Store<M>>,
    pages: RefCell<FxHashMap<u64, Page<M>>>,
}

impl<M: Copy + Send + Sync + 'static> Local<M> {
    pub fn new(store: Arc<Store<M>>) -> Local<M> {
        Local {
            store,
            pages: RefCell::default(),
        }
    }

    pub fn store(&self) -> &Arc<Store<M>> {
        &self.store
    }

    /// The latest object stored under `key` whose head and metadata `matches` accepts. `uri` is
    /// the hash that [`Store::invalidate`] takes; keys that share it are told apart.
    ///
    /// `matches` may be called with a lock held: it compares, and calls nothing of the store.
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
            make_room(&mut pages);
        }
        found
    }

    /// Makes the page of `uri` again from the index, and marks the object that answers used.
    fn load(
        &self,
        pages: &mut FxHashMap<u64, Page<M>>,
        uri: u64,
        key: &[u8],
        matches: impl Fn(&[u8], &M) -> bool,
    ) -> Option<Rc<Object<M>>> {
        let shard = self.store.shard(uri);
        let mut index = shard.lock();
        let epoch = shard.epoch();
        let latest = index.latest(uri, key, &matches).map(|slot| slot.version);
        let mut copies: SmallVec<[Slot<M>; 1]> = SmallVec::new();
        if let Some(slots) = index.slots.get_mut(&uri) {
            if let Some(at) = slots.iter().position(|s| Some(s.version) == latest) {
                slots[at].used = true;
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
            if let Some(object) = before.iter().find(same) {
                object.marked.set(slot.used);
                return object.clone();
            }
            Rc::new(Object {
                uri,
                body: Bytes::from_owner(slot.body.clone()),
                marked: Cell::new(slot.used),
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

    /// Drops the pages that are out of date, and with them the memory they hold.
    pub fn sweep(&self) {
        self.pages
            .borrow_mut()
            .retain(|&uri, page| page.epoch == self.store.shard(uri).epoch());
    }

    /// Sweeps whenever the store has evicted something, until the store shuts down. Every core
    /// runs this beside its work: a page that nobody asks for again holds the segment its
    /// objects were in, and the store cannot reuse what is held.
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
    pub(super) fn pages(&self) -> usize {
        self.pages.borrow().len()
    }
}

/// Drops an eighth of the pages: first those not hit since the last time, then any.
fn make_room<M>(pages: &mut FxHashMap<u64, Page<M>>) {
    let mut left = pages.len();
    for second_chance in [true, false] {
        pages.retain(|_, page| {
            if left <= MAX_PAGES - MAX_PAGES / 8 || second_chance && page.hit.replace(false) {
                return true;
            }
            left -= 1;
            false
        });
    }
}
