use super::thread::{Sealed, Thread};
use super::*;

const PIECE: usize = 256 * 1024;

pub(in crate::cache::store) struct Moving {
    segment: Arc<Segment>,
    objects: std::vec::IntoIter<(u64, Extent, Extent)>,
}

impl<M: Meta> Thread<M> {
    pub(super) fn wants_room(&self) -> bool {
        let resting = self.resting.is_some_and(|until| Instant::now() < until);
        let short = || !self.has_room(self.files.segment());
        self.moving.is_some() || !resting && !self.is_barred() && short()
    }

    pub fn evict(&mut self, store: &Arc<Store<M>>) -> bool {
        if let Some(moving) = &mut self.moving {
            let segment = moving.segment.clone();
            match moving.objects.next() {
                Some((uri, record, body)) => self.relocate(store, &segment, uri, record, body),
                None => {
                    self.moving = None;
                    drop(segment);
                    store.evicted.send_modify(|_| {});
                    self.resting = Some(Instant::now() + Duration::from_millis(50));
                    self.close_files();
                }
            }
            return true;
        }
        let empty = |s: &Sealed| Arc::strong_count(&s.segment) == 1;
        if let Some(at) = self.sealed.iter().position(empty) {
            self.sealed.remove(at);
            return true;
        }
        let (bytes, files) = self.files.gone();
        if bytes >= self.files.size() / 4 || files >= self.files.most.div_ceil(4) {
            return false;
        }
        for _ in 0..=self.sealed.len() {
            let free = |s: &Sealed| s.segment.readers.load(Relaxed) == 0;
            let first = self.sealed.iter().position(free);
            let Some(sealed) = first.and_then(|at| self.sealed.remove(at)) else {
                return self.seal_large();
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

    fn seal_large(&mut self) -> bool {
        let segment = self.files.segment();
        let large = self.open.take_if(|open| open.segment.len() > segment);
        let sealed = large.map(Writer::seal);
        let some = sealed.is_some();
        self.sealed.extend(sealed);
        some
    }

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
