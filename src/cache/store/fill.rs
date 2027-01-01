use super::disk::{Job, Matches, Stream};
use super::index::{Joined, MAX_VARIANTS, Slot, Used};
use super::region::GRAIN;
use super::segment::Extent;
use super::{Meta, Object, Phase, Store};
use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;
use std::time::Duration;
use tokio::sync::watch;
use tokio::time::Instant;

const CHUNK: usize = 64 * 1024;

const MOMENT: Duration = Duration::from_millis(100);

pub(crate) enum Role<M: Meta> {
    Lead(FillGuard<M>),
    Follow(Follow<M>),
    Alone,
    Again,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Ended {
    Again,
    Alone,
    Declined,
    Failed,
}

pub(super) enum State<M> {
    Waiting,
    Head(Arc<Head<M>>),
    Whole(Arc<Head<M>>, Instant),
    Ended(Ended),
}

pub(super) struct Head<M> {
    pub bytes: Box<[u8]>,
    pub meta: M,
}

pub(crate) struct Follow<M> {
    state: watch::Receiver<State<M>>,
}

impl<M: Copy> Follow<M> {
    pub fn head_known(&self) -> bool {
        matches!(*self.state.borrow(), State::Head(_) | State::Whole(..))
    }

    pub async fn wait(mut self, deadline: Instant, shares: impl Fn(&[u8], &M) -> bool) -> Ended {
        loop {
            let (head, until) = match &*self.state.borrow_and_update() {
                State::Waiting => (None, deadline),
                State::Head(head) => (Some(head.clone()), deadline),
                State::Whole(head, until) => (Some(head.clone()), deadline.min(*until)),
                State::Ended(ended) => return *ended,
            };
            if head.is_some_and(|head| !shares(&head.bytes, &head.meta)) {
                return Ended::Again;
            }
            match tokio::time::timeout_at(until, self.state.changed()).await {
                Ok(Ok(())) => {}
                Ok(Err(_)) => return Ended::Again,
                Err(_) => return Ended::Alone,
            }
        }
    }
}

pub(crate) struct FillGuard<M: Meta> {
    pub(super) store: Arc<Store<M>>,
    pub(super) uri: u64,
    key: Arc<[u8]>,
    url: usize,
    version: u64,
    state: watch::Sender<State<M>>,
    head: Option<Arc<Head<M>>>,
    length: Option<usize>,
    pub(super) chunks: Vec<Vec<u8>>,
    pub(super) copied: usize,
    pub(super) charged: usize,
    pub(super) stream: Option<Arc<Stream<M>>>,
    asked: usize,
    arriving: bool,
    answered: bool,
    ended: Ended,
}

impl<M: Meta> Store<M> {
    pub fn fill(
        self: &Arc<Self>,
        uri: u64,
        key: &[u8],
        url: usize,
        stale: Option<&Object<M>>,
        matches: impl Fn(&[u8], &M) -> bool,
        shares: impl Fn(&[u8], &M) -> bool,
    ) -> Role<M> {
        self.role(uri, key, url, stale, matches, Some(shares))
    }

    pub fn validate(
        self: &Arc<Self>,
        uri: u64,
        key: &[u8],
        url: usize,
        stale: &Object<M>,
        matches: impl Fn(&[u8], &M) -> bool,
    ) -> Role<M> {
        let shares = None::<fn(&[u8], &M) -> bool>;
        self.role(uri, key, url, Some(stale), matches, shares)
    }

    fn role(
        self: &Arc<Self>,
        uri: u64,
        key: &[u8],
        url: usize,
        stale: Option<&Object<M>>,
        matches: impl Fn(&[u8], &M) -> bool,
        shares: Option<impl Fn(&[u8], &M) -> bool>,
    ) -> Role<M> {
        if !self.is(Phase::Open) || key.len() > Used::MAX_KEY {
            return Role::Alone;
        }
        let key: Arc<[u8]> = key.into();
        let room = self.copies.load(Relaxed) < self.most_copies();
        let mut index = self.shard(uri).lock();
        if let Some(latest) = index.latest(uri, &key, &matches)
            && stale.is_none_or(|stale| stale.slot.version != latest.version)
        {
            return Role::Again;
        }
        let joined = index.join(uri, &key, url, shares.as_ref(), room);
        let arriving = self.is_arriving();
        drop(index);
        match joined {
            Joined::Follow(state) => Role::Follow(Follow { state }),
            Joined::Alone => Role::Alone,
            Joined::Lead(version, state) => {
                self.segments.pool.open();
                Role::Lead(FillGuard {
                    store: self.clone(),
                    uri,
                    key,
                    url,
                    version,
                    state,
                    head: None,
                    length: None,
                    chunks: Vec::new(),
                    copied: 0,
                    charged: 0,
                    stream: None,
                    asked: 0,
                    arriving,
                    answered: false,
                    ended: Ended::Again,
                })
            }
        }
    }
}

impl<M: Meta> Store<M> {
    pub fn marked(&self, uri: u64, key: &[u8]) -> bool {
        self.shard(uri).lock().marked(uri, key)
    }
}

impl<M: Meta> FillGuard<M> {
    pub fn version(&self) -> u64 {
        self.version
    }

    pub fn asked(&self, asked: Vec<u8>) {
        if asked.is_empty() {
            return;
        }
        let mut index = self.store.shard(self.uri).lock();
        let mut fills = index.fills.iter_mut();
        if let Some(fill) = fills.find(|fill| fill.version == self.version) {
            fill.asked = asked;
        }
    }

    pub fn head(&mut self, bytes: &[u8], meta: M, length: Option<usize>) -> bool {
        self.answered = true;
        self.outdate_arrived();
        let record = self.key.len() + bytes.len();
        let known = record.saturating_add(length.unwrap_or(0));
        if known > self.store.largest() || record > self.store.segments.pool.largest() {
            self.mark();
            return false;
        }
        if !self.charge(record) {
            return false;
        }
        match self.store.disk {
            None => self.ask(known),
            Some(_) => self.ask(record),
        }
        if !self.stream(length) {
            self.no_room();
            return false;
        }
        let head = Arc::new(Head {
            bytes: bytes.into(),
            meta,
        });
        self.head = Some(head.clone());
        self.length = length;
        self.state.send_replace(State::Head(head));
        true
    }

    pub fn push(&mut self, mut piece: &[u8]) -> bool {
        let full = |chunk: &Vec<u8>| chunk.len() == chunk.capacity();
        while !piece.is_empty() {
            if self.chunks.last().is_none_or(full) {
                let left = self.length.map(|length| length.saturating_sub(self.copied));
                let size = match left {
                    Some(left) if left > 0 => left.min(CHUNK),
                    _ => self.copied.max(piece.len()).clamp(1024, CHUNK),
                };
                let chunk = Vec::with_capacity(size);
                if !self.charge(chunk.capacity()) {
                    return false;
                }
                if self.charged > self.asked && self.store.disk.is_none() {
                    self.ask(2 * self.charged);
                }
                self.chunks.push(chunk);
            }
            let Some(chunk) = self.chunks.last_mut() else {
                return false;
            };
            let (now, rest) = piece.split_at(piece.len().min(chunk.capacity() - chunk.len()));
            chunk.extend_from_slice(now);
            self.copied += now.len();
            piece = rest;
            if self.stream.is_some() && full(chunk) && !self.pass_on() {
                self.go_alone();
                return false;
            }
        }
        true
    }

    pub fn publish(mut self, matches: impl Fn(&[u8], &M) -> bool + Send + 'static) -> bool {
        let Some(head) = self.head.clone() else {
            return false;
        };
        if self.length.is_some_and(|length| length != self.copied) {
            return false;
        }
        let store = self.store.clone();
        if let Some(disk) = &store.disk {
            let until = Instant::now() + MOMENT;
            self.state.send_replace(State::Whole(head, until));
            disk.ask(Job::Publish(self, Box::new(matches)));
            return true;
        }
        let record = self.key.len() + head.bytes.len();
        let parts = [&*self.key, &*head.bytes];
        let parts = parts.into_iter().chain(self.chunks.iter().map(|c| &**c));
        let Some(object) = self.store.write(self.uri, record + self.copied, parts) else {
            self.no_room();
            return false;
        };
        let (record, body) = object.split_at(record);
        self.insert(record, body, head.meta, &matches)
    }

    pub(super) fn place(mut self, body: Option<Extent>, matches: &Matches<M>) {
        let Some(head) = self.head.clone() else {
            return;
        };
        let len = self.key.len() + head.bytes.len();
        let parts = [&*self.key, &*head.bytes].into_iter();
        let Some(record) = self.store.write(self.uri, len, parts) else {
            self.no_room();
            return;
        };
        let (record, empty) = record.split_at(len);
        self.insert(record, body.unwrap_or(empty), head.meta, matches);
    }

    fn insert(
        self,
        record: Extent,
        body: Extent,
        meta: M,
        matches: &impl Fn(&[u8], &M) -> bool,
    ) -> bool {
        let slot = Slot {
            version: self.version,
            record,
            key_len: self.key.len() as u32,
            body,
            meta,
            used: Used::new(self.url),
        };

        let shard = self.store.shard(self.uri);
        let mut replaced = Vec::new();
        let mut index = shard.lock();
        if slot.record.segment.is_retired()
            || slot.body.segment.is_retired()
            || !self.store.stores()
            || !index.settle(self.uri, &self.key, self.version, matches)
        {
            return false;
        }
        let slots = index.slots.entry(self.uri).or_default();
        let old = |s: &Slot<M>| s.answers(&self.key, matches);
        while let Some(at) = slots.iter().position(old) {
            replaced.push(slots.remove(at));
        }
        if slots.len() == MAX_VARIANTS {
            replaced.push(slots.remove(0));
            self.store.evictions.fetch_add(1, Relaxed);
        }
        slots.push(slot);
        self.store.objects.fetch_add(1, Relaxed);
        shard.bump();
        drop(index);
        self.store.forget(replaced);
        true
    }

    pub fn freshen(
        mut self,
        stale: &Object<M>,
        head: &[u8],
        meta: M,
        matches: impl Fn(&[u8], &M) -> bool,
    ) -> bool {
        let len = self.key.len() + head.len();
        let parts = [&*self.key, head].into_iter();
        let Some(mut record) = self.store.write(self.uri, len, parts) else {
            self.no_room();
            return false;
        };
        let shard = self.store.shard(self.uri);
        let mut index = shard.lock();
        if record.segment.is_retired()
            || !self.store.stores()
            || !index.settle(self.uri, &self.key, self.version, &matches)
        {
            return false;
        }
        let mut slots = index.slots.get_mut(&self.uri).into_iter().flatten();
        let Some(slot) = slots.find(|s| s.version == stale.slot.version && s.key() == &*self.key)
        else {
            return false;
        };
        std::mem::swap(&mut slot.record, &mut record);
        slot.meta = meta;
        slot.version = self.version;
        shard.bump();
        drop(index);
        drop(record);
        true
    }

    pub fn refuse(mut self) {
        self.mark();
    }

    fn mark(&mut self) {
        self.ended = Ended::Alone;
        let mut index = self.store.shard(self.uri).lock();
        index.mark(self.uri, &self.key);
    }

    pub fn outdate(&self) {
        self.outdate_arrived();
        self.store.tell(&self.key[self.url..]);
    }

    fn outdate_arrived(&self) {
        if self.arriving {
            self.store.outdates(self.uri);
            self.store.remove_arrived(self.uri);
        }
    }

    pub fn decline(mut self) {
        self.ended = Ended::Declined;
    }

    pub fn fail(mut self) {
        self.ended = Ended::Failed;
    }

    fn charge(&mut self, bytes: usize) -> bool {
        if self.ended == Ended::Alone {
            return false;
        }
        let most = self.store.most_copies();
        let own = self
            .store
            .disk
            .as_ref()
            .map_or(most, |disk| disk.most_held());
        if self.charged.saturating_add(bytes) > own {
            self.mark();
            return false;
        }
        let more = |held: usize| held.checked_add(bytes).filter(|&held| held <= most);
        let fits = self.store.copies.try_update(Relaxed, Relaxed, more);
        if fits.is_err() {
            self.no_room();
            return false;
        }
        self.charged += bytes;
        true
    }

    fn ask(&mut self, bytes: usize) {
        if bytes > GRAIN {
            let bytes = bytes.min(self.store.largest());
            self.store.segments.pool.ask(self.asked, bytes);
            self.asked = bytes;
        }
    }

    pub(super) fn go_alone(&mut self) {
        self.ended = Ended::Alone;
    }

    pub(super) fn no_room(&mut self) {
        self.go_alone();
        self.store.no_room.fetch_add(1, Relaxed);
    }
}

impl<M: Meta> Drop for FillGuard<M> {
    fn drop(&mut self) {
        self.store.shard(self.uri).lock().leave(self.version);
        self.store.copies.fetch_sub(self.charged, Relaxed);
        if let Some(stream) = &self.stream {
            stream.give_up();
        }
        if self.answered && self.store.disk.is_none() {
            self.store.tell(&self.key[self.url..]);
        }
        if self.asked > 0 {
            self.store.segments.pool.ask(self.asked, 0);
        }
        self.state.send_replace(State::Ended(self.ended));
    }
}

impl<M: Meta> Store<M> {
    pub(super) fn write<'a>(
        &self,
        uri: u64,
        len: usize,
        parts: impl Iterator<Item = &'a [u8]>,
    ) -> Option<Extent> {
        let mut draft = self.segments.reserve(len, uri)?;
        parts.for_each(|part| draft.write(part));
        Some(draft.finish())
    }
}
