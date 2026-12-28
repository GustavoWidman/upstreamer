//! Fills: requests to the origin whose responses are kept, one at a time for a key, so that
//! other requests for it wait for the response instead of asking for their own.
//!
//! The leader holds a [`FillGuard`], gives it a copy of the response as it passes and publishes
//! at its end. A follower holds a [`Follow`] and waits, on any core. The guard's end is the
//! fill's end, whatever led to it: dropping it wakes every follower.

use super::disk::{Job, Matches, Stream};
use super::index::{Joined, MAX_VARIANTS, Slot, Used};
use super::segment::Extent;
use super::{Meta, Object, Phase, Store};
use smallvec::smallvec;
use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;
use std::time::Duration;
use tokio::sync::watch;
use tokio::time::Instant;

/// The pieces a body is held in until it is published: small enough to come from the allocator's
/// free lists instead of from the system.
const CHUNK: usize = 64 * 1024;

/// How long others wait for a response that the origin has given and the disk has not taken yet. A
/// disk may take seconds, and the origin has just shown that it answers.
const MOMENT: Duration = Duration::from_millis(100);

/// What a request does about a key that missed.
pub(crate) enum Role<M: Meta> {
    /// Ask the origin, and give the guard what it answers.
    Lead(FillGuard<M>),
    /// Someone has asked already.
    Follow(Follow<M>),
    /// Ask the origin and store nothing.
    Alone,
    /// Look up again: an object that answers was stored since the lookup.
    Again,
}

/// How a follower's wait ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Ended {
    /// Look up again, and ask for a role again if that misses.
    Again,
    /// Ask the origin and store nothing: the response cannot be stored, or not in time.
    Alone,
    /// The response was for the leader only. Look up and ask again, unless the next one would be
    /// for its leader only for the same reason: whoever may find so goes alone, or such
    /// requests would be answered one after the other.
    Declined,
    /// The origin failed just now. Whoever has something else to answer with need not ask.
    Failed,
}

pub(super) enum State<M> {
    Waiting,
    Head(Arc<Head<M>>),
    /// The body is complete, and waits to be written. Nobody waits for that after the time given.
    Whole(Arc<Head<M>>, Instant),
    Ended(Ended),
}

pub(super) struct Head<M> {
    pub bytes: Box<[u8]>,
    pub meta: M,
}

/// A fill to wait for.
pub(crate) struct Follow<M> {
    state: watch::Receiver<State<M>>,
}

impl<M: Copy> Follow<M> {
    /// Whether the response's head is known. It answers the request then, or it would not be
    /// followed. A request that must see the head before it may share the response goes alone
    /// if not.
    pub fn head_known(&self) -> bool {
        matches!(*self.state.borrow(), State::Head(_) | State::Whole(..))
    }

    /// Waits for the end of the fill, or for a head that `shares` refuses, until `deadline`.
    /// `shares` as in [`Store::fill`].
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

/// The leader's end of a fill.
pub(crate) struct FillGuard<M: Meta> {
    pub(super) store: Arc<Store<M>>,
    pub(super) uri: u64,
    key: Arc<[u8]>,
    /// Where the URL starts in the key.
    url: usize,
    version: u64,
    state: watch::Sender<State<M>>,
    head: Option<Arc<Head<M>>>,
    /// The body's length, where the head tells it.
    length: Option<usize>,
    /// The pieces that are not on their way to the disk.
    pub(super) chunks: Vec<Vec<u8>>,
    pub(super) copied: usize,
    /// Bytes this fill counts for in `Store::copies`.
    pub(super) charged: usize,
    /// The file that a long body is written to while it arrives, of a store on disk.
    pub(super) stream: Option<Arc<Stream<M>>>,
    /// Memory asked of the pool ahead of publishing.
    asked: usize,
    /// Whether responses of the process before this one still arrived when the origin was asked.
    arriving: bool,
    /// The origin has given a response.
    answered: bool,
    /// What followers are told at the end.
    ended: Ended,
}

impl<M: Meta> Store<M> {
    /// The role of a request that found nothing it can be answered with. `stale` is the object
    /// it did find, when that one cannot be served as it is. `matches` is asked about stored
    /// objects, as in [`super::Local::lookup`], and `shares` about the heads of fills in flight:
    /// whether the request could be answered with that response as soon as it is stored. Both
    /// are asked under a lock. The URL is what `key` has from `url` on. `Alone` once the store has
    /// shut down.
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

    /// [`Store::fill`] for a request that found `stale` and that no response another waits for
    /// could answer: it leads a fill of its own, or is `Alone` when the key has as many as it
    /// may.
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
        // With the lock: what is stored later without a fill has arrived.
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
    /// Whether a response for the key was refused lately ([`FillGuard::refuse`]) and none was
    /// stored since.
    pub fn marked(&self, uri: u64, key: &[u8]) -> bool {
        self.shard(uri).lock().marked(uri, key)
    }
}

impl<M: Meta> FillGuard<M> {
    /// Names the fill among those of its URI.
    pub fn version(&self) -> u64 {
        self.version
    }

    /// Says what else than its key a [purge](Store::purge) may know the fill by. Comes before the
    /// origin is asked: a purge before it has nothing to drop.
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

    /// The response's head, and the length of its body where it is known. False: there is no
    /// room for a copy, or there never is for one so large, so drop the guard.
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

    /// Copies the next piece of the body. False: there is no room for it, so drop the guard.
    pub fn push(&mut self, mut piece: &[u8]) -> bool {
        let full = |chunk: &Vec<u8>| chunk.len() == chunk.capacity();
        while !piece.is_empty() {
            if self.chunks.last().is_none_or(full) {
                let left = self.length.map(|length| length.saturating_sub(self.copied));
                let size = match left {
                    Some(left) if left > 0 => left.min(CHUNK),
                    // Doubles the copy, so a short body takes no whole chunk.
                    _ => self.copied.max(piece.len()).clamp(1024, CHUNK),
                };
                let chunk = Vec::with_capacity(size);
                if !self.charge(chunk.capacity()) {
                    return false;
                }
                if self.charged > self.asked && self.store.disk.is_none() {
                    // As long again as what there is, by the time the end comes.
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

    /// Stores the response: the head given before and the pieces of the body. `matches` is the
    /// leader's own, and names what the response replaces. False: the response is not stored,
    /// because the URI was invalidated or a later response stored meanwhile, the body is not as
    /// long as announced, or no memory is ready. A store on disk does all this later, and says
    /// only whether it will: until it has, others follow the fill for a [`MOMENT`] more, and then
    /// ask for themselves.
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

    /// Stores the response with a body that is on the disk, or with an empty one.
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
        let slots = index.slots.entry(self.uri).or_insert_with(|| smallvec![]);
        let old = |s: &Slot<M>| s.answers(&self.key, matches);
        while let Some(at) = slots.iter().position(old) {
            replaced.push(slots.remove(at));
        }
        if slots.len() == MAX_VARIANTS {
            replaced.push(slots.remove(0));
            self.store.evictions.fetch_add(1, Relaxed);
        }
        slots.push(slot);
        // Under the lock: whoever removes the object takes it off the count after.
        self.store.objects.fetch_add(1, Relaxed);
        shard.bump();
        drop(index);
        self.store.forget(replaced);
        true
    }

    /// Stores a new head and metadata for `stale` over the body it has. `matches` as in
    /// [`FillGuard::publish`]. False: `stale` is not stored any more, or for the reasons there.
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
        // The old head, whose segment may go with it, now that the lock is free.
        drop(record);
        true
    }

    /// The response cannot be stored, whoever asks: for the next two minutes requests for the
    /// key do not wait for each other. See [`FillGuard::decline`] for a response that only this
    /// request cannot share.
    pub fn refuse(mut self) {
        self.mark();
    }

    fn mark(&mut self) {
        self.ended = Ended::Alone;
        let mut index = self.store.shard(self.uri).lock();
        index.mark(self.uri, &self.key);
    }

    /// The origin's answer cannot be stored, and nothing of the URL is here that it puts out of
    /// date. What the process before this one or the one after it has of the URL is.
    pub fn outdate(&self) {
        self.outdate_arrived();
        self.store.tell(&self.key[self.url..]);
    }

    /// What the process before this one sends of the URL is older than the origin's answer, whether
    /// it has arrived meanwhile or not.
    fn outdate_arrived(&self) {
        if self.arriving {
            // First: see `handover`.
            self.store.outdates(self.uri);
            self.store.remove_arrived(self.uri);
        }
    }

    /// The response cannot be stored for this request, and may be for another.
    pub fn decline(mut self) {
        self.ended = Ended::Declined;
    }

    /// The origin failed, which says nothing about its next response: the next request for the
    /// key is waited for again. Those that wait for this one are told.
    pub fn fail(mut self) {
        self.ended = Ended::Failed;
    }

    /// Counts `bytes` more of this copy against what all copies may hold.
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

    /// Has memory made ready for an object of `bytes`, if it gets a segment of its own.
    fn ask(&mut self, bytes: usize) {
        if bytes > self.store.segments.shared() {
            let bytes = bytes.min(self.store.largest());
            self.store.segments.pool.ask(self.asked, bytes);
            self.asked = bytes;
        }
    }

    /// Nothing is stored, for a reason that has been counted.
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
            // Also if it is stored: that may be too late for the process that takes over, which may
            // have asked the origin before.
            self.store.tell(&self.key[self.url..]);
        }
        if self.asked > 0 {
            self.store.segments.pool.ask(self.asked, 0);
        }
        self.state.send_replace(State::Ended(self.ended));
    }
}

impl<M: Meta> Store<M> {
    /// Writes `parts`, `len` bytes in all, into a segment.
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
