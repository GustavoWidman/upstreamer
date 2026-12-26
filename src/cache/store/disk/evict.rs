//! Eviction from the disk, in the way of the one from memory: files go in the order they were
//! filled, and what was looked up since it was written moves to the youngest.
//!
//! It runs ahead of need, an object at a time with the jobs looked at in between, so that the next
//! file can usually be made without a wait.

use super::thread::{Sealed, Thread};
use super::*;

/// How much of a body is copied at a time.
const PIECE: usize = 256 * 1024;

/// A file that is evicted, and the objects in it that move.
pub(in crate::cache::store) struct Moving {
    segment: Arc<Segment>,
    objects: std::vec::IntoIter<(u64, Extent, Extent)>,
}

impl<M: Meta> Thread<M> {
    /// Whether there is less room than for the next file.
    pub(super) fn wants_room(&self) -> bool {
        let resting = self.resting.is_some_and(|until| Instant::now() < until);
        let short = || self.files.held() + self.files.segment() > self.limit();
        self.moving.is_some() || !resting && !self.is_barred() && short()
    }

    /// Bytes of the files that nobody evicts.
    pub(super) fn kept(&self) -> usize {
        let sealed = self.sealed.iter().map(|s| s.segment.len()).sum::<usize>();
        sealed + self.open.as_ref().map_or(0, |open| open.segment.len())
    }

    /// Takes the next step: moves an object, or begins with another file. False when no file can
    /// go: every one is being read from, or as much as may be is evicted and still held.
    pub fn evict(&mut self, store: &Arc<Store<M>>) -> bool {
        if let Some(moving) = &mut self.moving {
            let segment = moving.segment.clone();
            match moving.objects.next() {
                Some((uri, record, body)) => self.relocate(store, &segment, uri, record, body),
                None => {
                    self.moving = None;
                    drop(segment);
                    // The cores that hold it still look at their pages now.
                    store.evicted.send_modify(|_| {});
                    self.resting = Some(Instant::now() + Duration::from_millis(50));
                    self.close_files();
                }
            }
            return true;
        }
        // The log's own reference is the last: there is none to make another from.
        let empty = |s: &Sealed| Arc::strong_count(&s.segment) == 1;
        if let Some(at) = self.sealed.iter().position(empty) {
            self.sealed.remove(at);
            return true;
        }
        let drafts = store.disk.as_ref().map_or(0, |d| d.drafts.load(Relaxed));
        let held = self.files.held().saturating_sub(self.kept() + drafts);
        if held >= self.files.size() / 4 {
            return false;
        }
        // Every file may be spared once.
        for _ in 0..=self.sealed.len() {
            let free = |s: &Sealed| s.segment.readers.load(Relaxed) == 0;
            let Some(sealed) = self.sealed.iter().position(free) else {
                return false;
            };
            let Some(sealed) = self.sealed.remove(sealed) else {
                return false;
            };
            if store.spare(&sealed.segment) {
                self.sealed.push_back(sealed);
                continue;
            }
            let segment = sealed.segment;
            segment.retire();
            self.moving = Some(Moving {
                objects: store.strip(&segment).into_iter(),
                segment,
            });
            self.unlink();
            store.evicted.send_modify(|_| {});
            return true;
        }
        false
    }

    /// Takes the file that is evicted out of the directory: it is read through its descriptor.
    fn unlink(&self) {
        let file = self.moving.as_ref().and_then(|m| m.segment.file());
        if let Some(file) = file {
            file.unlink();
        }
    }

    fn relocate(
        &mut self,
        store: &Arc<Store<M>>,
        segment: &Arc<Segment>,
        uri: u64,
        record: Extent,
        body: Extent,
    ) {
        let mut whole = true;
        let copy = self.append(store, body.len(), false, |open| {
            for at in (0..body.len()).step_by(PIECE) {
                // An error of the file it is read from.
                let Ok(piece) = body.read(at, PIECE) else {
                    whole = false;
                    break;
                };
                open.write(&piece)?;
            }
            Ok(())
        });
        let copy = copy.filter(|_| whole);
        let copy = copy.map(|copy| (record.clone(), copy));
        store.repoint(segment, uri, (&record, &body), copy);
    }

    /// Takes everything out of the files that could not be read or written.
    pub(super) fn drop_failed(&mut self, store: &Arc<Store<M>>) {
        let failed = |s: &Arc<Segment>| s.has_failed();
        let mut dead = Vec::new();
        if self.open.as_ref().is_some_and(|open| failed(&open.segment)) {
            dead.extend(self.open.take().map(|open| open.segment));
        }
        self.sealed.retain(|s| {
            let failed = failed(&s.segment);
            if failed {
                dead.push(s.segment.clone());
            }
            !failed
        });
        for segment in dead {
            segment.retire();
            for (uri, record, body) in store.strip(&segment) {
                store.repoint(&segment, uri, (&record, &body), None);
            }
            if let Some(file) = segment.file() {
                file.unlink();
            }
        }
        store.evicted.send_modify(|_| {});
    }
}
