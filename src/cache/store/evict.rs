use super::segment::{Chore, Extent, Pool, Segment};
use super::{Meta, Store};
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Weak};

pub(super) fn run<M: Meta>(store: Weak<Store<M>>, pool: Arc<Pool>) {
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

impl<M: Meta> Store<M> {
    pub(super) fn evict(&self) -> bool {
        if self.segments.reap() {
            return true;
        }
        for _ in 0..=self.segments.count() {
            let Some(segment) = self.segments.oldest() else {
                return false;
            };
            if self.spare(&segment) {
                self.segments.requeue(&segment);
                continue;
            }
            self.retire(&segment);
            self.evicted.send_modify(|_| {});
            return Arc::into_inner(segment).is_some();
        }
        false
    }

    pub(super) fn spare(&self, segment: &Arc<Segment>) -> bool {
        let Some(&uri) = segment.sole.get() else {
            return false;
        };
        let shard = self.shard(uri);
        let mut index = shard.lock();
        let mut slots = index.slots.get_mut(&uri).into_iter().flatten();
        let used = slots.find(|slot| slot.used.since(segment) && slot.touches(segment));
        if let Some(slot) = used {
            slot.used.clear(segment);
            shard.bump();
            return true;
        }
        false
    }

    fn retire(&self, segment: &Arc<Segment>) {
        self.segments.retire(segment);
        for (uri, record, body) in self.strip(segment) {
            self.relocate(segment, uri, record, body);
        }
    }

    pub(super) fn strip(&self, segment: &Arc<Segment>) -> Vec<(u64, Extent, Extent)> {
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
                    if slot.used.since(segment) && len <= room {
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
        moving
    }

    pub(super) fn relocate(&self, segment: &Arc<Segment>, uri: u64, record: Extent, body: Extent) {
        let inside = |part: &Extent| if part.is_in(segment) { part.len() } else { 0 };
        let (first, second) = (inside(&record), inside(&body));
        let parts = [&record, &body].into_iter().filter(|p| p.is_in(segment));
        let copy = self.write(uri, first + second, parts.map(Extent::bytes));
        let copy = copy.map(|copy| copy.split_at(first));
        self.repoint(segment, uri, (&record, &body), copy);
    }

    pub(super) fn repoint(
        &self,
        segment: &Arc<Segment>,
        uri: u64,
        old: (&Extent, &Extent),
        copy: Option<(Extent, Extent)>,
    ) {
        let (record, body) = old;

        let shard = self.shard(uri);
        let mut gone = Vec::new();
        let mut index = shard.lock();
        if let Some(slots) = index.slots.get_mut(&uri) {
            slots.retain_mut(|slot| {
                let same = slot.record == *record || slot.body == *body;
                if !same || !slot.touches(segment) {
                    return true;
                }
                let Some((new_record, new_body)) = &copy else {
                    gone.push(slot.clone());
                    return false;
                };
                if slot.record == *record && record.is_in(segment) {
                    slot.record = new_record.clone();
                }
                if slot.body == *body && body.is_in(segment) {
                    slot.body = new_body.clone();
                }
                slot.used.clear(segment);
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
