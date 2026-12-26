//! Eviction: the store's own thread, which keeps memory ready ahead of need.
//!
//! Segments go in the order they were filled. What was looked up since it was stored moves to
//! the youngest segment and the rest goes, so an object that is used stays and one that is not
//! lasts one round. The thread takes one shard's lock at a time and copies with none held.

use super::Store;
use super::index::Slot;
use super::segment::{Chore, Extent, Pool, Segment};
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Weak};

/// The store's thread. It ends with the store: a stop comes from [`Store::shutdown`] or from
/// the drop of the last reference.
pub(super) fn run<M: Copy + Send + Sync + 'static>(store: Weak<Store<M>>, pool: Arc<Pool>) {
    loop {
        match pool.chore() {
            Chore::Again => {}
            Chore::Stop => return,
            Chore::Evict => {
                let evicted = store.upgrade().is_some_and(|store| store.evict());
                if !evicted {
                    pool.pause();
                }
            }
        }
    }
}

impl<M: Copy + Send + Sync + 'static> Store<M> {
    /// Frees the segments with nothing in them, or else the oldest that can go. False when no
    /// memory has come free: every segment is being read from, or this one is still held
    /// somewhere.
    pub(super) fn evict(&self) -> bool {
        if self.segments.reap() {
            return true;
        }
        // Every segment may be spared once.
        for _ in 0..=self.segments.count() {
            let Some(segment) = self.segments.oldest() else {
                return false;
            };
            if self.spare(&segment) {
                self.segments.requeue(&segment);
                continue;
            }
            self.retire(&segment);
            // The cores look at their pages, which hold it too.
            self.evicted.send_modify(|_| {});
            return Arc::into_inner(segment).is_some();
        }
        false
    }

    /// Whether a segment made for one object stays for another round, because the object was
    /// used. Moving it would take as much memory again.
    fn spare(&self, segment: &Arc<Segment>) -> bool {
        let Some(uri) = segment.sole else {
            return false;
        };
        let shard = self.shard(uri);
        let mut index = shard.lock();
        let mut slots = index.slots.get_mut(&uri).into_iter().flatten();
        let used = slots.find(|slot| slot.used && slot.touches(segment));
        if let Some(slot) = used {
            slot.used = false;
            shard.bump();
            return true;
        }
        false
    }

    /// Takes every slot out of `segment`: used ones move, up to half a segment of them, and the
    /// others go.
    fn retire(&self, segment: &Arc<Segment>) {
        // No slot is added to it from here on, so one pass over the shards finds all.
        self.segments.retire(segment);
        let mut room = segment.len() / 2;
        let mut moving = Vec::new();
        for shard in &self.shards {
            let mut gone = Vec::new();
            let mut index = shard.lock();
            index.slots.retain(|&uri, slots| {
                slots.retain(|slot| {
                    if !slot.touches(segment) {
                        return true;
                    }
                    let parts = [&slot.record, &slot.body];
                    let inside = parts.into_iter().filter(|part| part.is_in(segment));
                    let len: usize = inside.map(Extent::len).sum();
                    if slot.used && len <= room {
                        room -= len;
                        moving.push((uri, slot.record.clone(), slot.body.clone()));
                        return true;
                    }
                    gone.push(slot.clone());
                    false
                });
                !slots.is_empty()
            });
            if !gone.is_empty() {
                shard.bump();
            }
            drop(index);
            self.evictions.fetch_add(gone.len() as u64, Relaxed);
            self.forget(gone);
        }
        for (uri, record, body) in moving {
            self.relocate(segment, uri, record, body);
        }
    }

    /// Copies what `segment` has of an object, and points the object's slot at the copy. The
    /// slot may have changed since `record` and `body` were read from it: a part of it that is
    /// another one by now stays as it is, and a slot that is gone stays gone.
    pub(super) fn relocate(&self, segment: &Arc<Segment>, uri: u64, record: Extent, body: Extent) {
        let inside = |part: &Extent| if part.is_in(segment) { part.len() } else { 0 };
        let (first, second) = (inside(&record), inside(&body));
        let parts = [&record, &body].into_iter().filter(|p| p.is_in(segment));
        let copy = self.write(uri, first + second, parts.map(|part| part.as_ref()));
        let copy = copy.map(|copy| copy.split_at(first));

        let shard = self.shard(uri);
        let mut gone = Vec::new();
        let mut index = shard.lock();
        if let Some(slots) = index.slots.get_mut(&uri) {
            slots.retain(|slot: &mut Slot<M>| {
                // A slot has the record or the body it had: a new object has both new.
                let same = slot.record == record || slot.body == body;
                if !same || !slot.touches(segment) {
                    return true;
                }
                let Some((new_record, new_body)) = &copy else {
                    gone.push(slot.clone());
                    return false;
                };
                if slot.record == record && record.is_in(segment) {
                    slot.record = new_record.clone();
                }
                if slot.body == body && body.is_in(segment) {
                    slot.body = new_body.clone();
                }
                slot.used = false;
                true
            });
            if slots.is_empty() {
                index.slots.remove(&uri);
            }
            shard.bump();
        }
        drop(index);
        self.evictions.fetch_add(gone.len() as u64, Relaxed);
        self.forget(gone);
    }
}
