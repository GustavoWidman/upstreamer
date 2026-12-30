use super::super::disk::Noted;
use super::super::index::{MAX_VARIANTS, Slot, Used};
use super::super::segment::{Draft, Extent};
use super::super::{About, Meta, Phase, Picks, Store};
use super::wire::{self, Entry, Message};
use super::{CHANGES, FORMAT, Watched};
use crate::log::{info, warning};
use std::io::{self, BufRead, BufReader};
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use std::time::{Duration, Instant};

const PIECE: usize = 256 * 1024;
const ROOM: Duration = Duration::from_secs(1);

pub(crate) struct Ear<M: Meta> {
    stores: Mutex<Vec<Weak<Store<M>>>>,
    ended: Watched<Option<bool>>,
}

impl<M: Meta> Ear<M> {
    pub fn new() -> Arc<Ear<M>> {
        Arc::new(Ear {
            stores: Mutex::default(),
            ended: Watched::new(None),
        })
    }

    pub fn has_ended(&self) -> bool {
        self.ended.lock().is_some()
    }

    pub fn listen(self: &Arc<Self>, from: UnixStream) -> io::Result<()> {
        let ear = self.clone();
        let thread = std::thread::Builder::new().name("cache-receive".into());
        thread.spawn(move || Receiver::new(BufReader::with_capacity(PIECE, from), &ear).run())?;
        Ok(())
    }

    pub fn format(&self) -> u32 {
        self.taker().map_or(CHANGES, |_| FORMAT)
    }

    pub(in crate::cache::store) fn add(&self, store: &Arc<Store<M>>) {
        let mut stores = self.list();
        stores.retain(|store| store.strong_count() > 0);
        stores.push(Arc::downgrade(store));
    }

    fn list(&self) -> MutexGuard<'_, Vec<Weak<Store<M>>>> {
        self.stores.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn stores(&self) -> Vec<Arc<Store<M>>> {
        let list = self.list();
        let stores = list.iter().filter_map(Weak::upgrade);
        stores.filter(|store| !store.is(Phase::Closed)).collect()
    }

    fn taker(&self) -> Option<Arc<Store<M>>> {
        self.stores().into_iter().find(|store| store.is_arriving())
    }

    fn arrived(&self) {
        if let Some(inbound) = self.taker().as_ref().and_then(|s| s.inbound.as_ref()) {
            inbound.arrived();
        }
    }

    fn all_changed(&self) {
        self.stores().iter().for_each(|store| store.all_changed());
    }

    pub(in crate::cache::store) fn wait_for_end(&self, until: Instant) -> Option<bool> {
        self.ended.wait_until(until, |ended| ended.is_some());
        *self.ended.lock()
    }
}

pub(crate) struct Inbound<M: Meta> {
    pub ear: Arc<Ear<M>>,
    arriving: AtomicBool,
    noted: Mutex<Noted>,
}

impl<M: Meta> Inbound<M> {
    pub fn new(ear: &Arc<Ear<M>>, takes: bool) -> Inbound<M> {
        Inbound {
            ear: ear.clone(),
            arriving: AtomicBool::new(takes),
            noted: Mutex::default(),
        }
    }

    fn noted(&self) -> MutexGuard<'_, Noted> {
        self.noted.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(in crate::cache::store) fn note(&self, uri: u64) {
        if self.is_arriving() {
            self.noted().add(uri);
        }
    }

    pub(in crate::cache::store) fn note_purge(&self, picks: Arc<Picks>) {
        if self.is_arriving() {
            self.noted().purge(picks);
        }
    }

    pub(in crate::cache::store) fn note_all(&self) {
        self.noted().all();
    }

    pub(in crate::cache::store) fn is_arriving(&self) -> bool {
        self.arriving.load(Relaxed)
    }

    fn arrived(&self) {
        self.arriving.store(false, Relaxed);
        *self.noted() = Noted::default();
    }
}

struct Receiver<'a, R, M: Meta> {
    from: R,
    ear: &'a Ear<M>,
    left: u64,
    stored: u64,
    full: bool,
    record: Vec<u8>,
}

impl<M: Meta> Store<M> {
    pub(in crate::cache::store) fn hear_out(&self, until: Instant) -> Option<bool> {
        let inbound = self.inbound.as_ref();
        inbound.map_or(Some(true), |inbound| inbound.ear.wait_for_end(until))
    }

    fn all_changed(&self) {
        self.purge(Arc::new(|_, _, _| true));
        self.tell_all();
    }

    fn room(&self, len: usize, uri: u64, patience: Duration) -> Option<Draft> {
        let pool = &self.segments.pool;
        let own = if len > self.segments.shared() { len } else { 0 };
        pool.ask(0, own);
        let until = Instant::now() + patience;
        let draft = loop {
            if !pool.is_short()
                && let Some(draft) = self.segments.reserve(len, uri)
            {
                break Some(draft);
            }
            if Instant::now() >= until || !self.is(Phase::Open) {
                break None;
            }
            std::thread::sleep(Duration::from_millis(1));
        };
        pool.ask(own, 0);
        draft
    }

    fn refuses(&self, uri: u64, key: &[u8], url: usize, head: &[u8]) -> bool {
        let noted = |inbound: &Inbound<M>| {
            let noted = inbound.noted();
            let picked = |picks: &Arc<Picks>| picks(key, url, About::Head(head));
            noted.has(uri) || noted.purges.iter().any(picked)
        };
        !self.is(Phase::Open) || self.inbound.as_ref().is_none_or(noted)
    }

    fn adopt(&self, uri: u64, slot: Slot<M>) -> bool {
        let shard = self.shard(uri);
        let mut gone = None;
        let mut index = shard.lock();
        if slot.record.segment.is_retired()
            || self.refuses(uri, slot.key(), slot.used.url(), slot.head())
        {
            return false;
        }
        let slots = index.slots.entry(uri).or_default();
        let first = slots.is_empty();
        let variant = M::variant(slot.head());
        let same = |s: &Slot<M>| s.key() == slot.key() && M::variant(s.head()) == variant;
        match slots.iter().position(same) {
            Some(at) if slots[at].version >= slot.version => return false,
            Some(at) => gone = Some(slots.remove(at)),
            None if slots.len() == MAX_VARIANTS => return false,
            None => {}
        }
        slots.push(slot);
        self.objects.fetch_add(1, Relaxed);
        if !first {
            shard.bump();
        }
        drop(index);
        self.forget(gone);
        true
    }
}

impl<'a, R: BufRead, M: Meta> Receiver<'a, R, M> {
    fn new(from: R, ear: &'a Ear<M>) -> Self {
        Receiver {
            from,
            ear,
            left: 0,
            stored: 0,
            full: false,
            record: Vec::new(),
        }
    }

    fn run(mut self) {
        let heard = self.hear();
        if let Err(e) = &heard {
            warning!(
                "response cache: emptied, because the previous process did not report everything \
                 that its last requests change: {e}"
            );
            self.ear.arrived();
            self.ear.all_changed();
            let _ = io::copy(&mut self.from, &mut io::sink());
            self.ear.all_changed();
        }
        self.ear.ended.change(|ended| *ended = Some(heard.is_ok()));
    }

    fn hear(&mut self) -> io::Result<()> {
        let objects = wire::first(&mut self.from)?;
        let start = Instant::now();
        self.left = objects.unwrap_or(0);
        let takes = self.ear.taker().is_some();
        let mut arriving = true;
        loop {
            match wire::next(&mut self.from)? {
                Message::Object(entry) if self.left > 0 => {
                    self.left -= 1;
                    match self.ear.taker() {
                        Some(store) => self.object(&store, &entry)?,
                        None => self.pass(entry.record + entry.body)?,
                    }
                }
                Message::Changed(url) => {
                    let stores = self.ear.stores();
                    stores.iter().for_each(|store| store.changed(&url));
                }
                Message::All => self.ear.all_changed(),
                Message::Sent if arriving => {
                    (arriving, self.left) = (false, 0);
                    self.ear.arrived();
                    self.record = Vec::new();
                    let (stored, took) = (self.stored, start.elapsed().as_millis());
                    match objects {
                        _ if !takes => {}
                        Some(of) => info!(
                            "response cache: {stored} of {of} objects taken over in {took} ms"
                        ),
                        None => {
                            info!(
                                "response cache: empty, the previous process is of another version"
                            )
                        }
                    }
                }
                Message::End if !arriving => return Ok(()),
                _ => return Err(wire::damaged()),
            }
        }
    }

    fn object(&mut self, store: &Store<M>, entry: &Entry<M>) -> io::Result<()> {
        let len = entry.record + entry.body;
        if len > store.largest() {
            return self.pass(len);
        }
        wire::bytes(&mut self.from, entry.record, &mut self.record)?;
        let (key, head) = self.record.split_at(entry.key);
        M::variant(head).ok_or_else(wire::damaged)?;
        let uri = store.hash(&key[entry.url..]);
        if store.refuses(uri, key, entry.url, head) {
            return self.pass(entry.body);
        }
        let patience = if self.full { Duration::ZERO } else { ROOM };
        let draft = store.room(len, uri, patience);
        self.full = draft.is_none();
        let Some(mut draft) = draft else {
            return self.pass(entry.body);
        };
        draft.write(&self.record);
        wire::pieces(&mut self.from, entry.body, |piece| draft.write(piece))?;
        let (record, body): (Extent, Extent) = draft.finish().split_at(entry.record);
        let mut used = Used::new(entry.url);
        if entry.used {
            used.mark();
        }
        let slot = Slot {
            version: entry.version,
            record,
            key_len: entry.key as u32,
            used,
            body,
            meta: entry.meta,
        };
        self.stored += u64::from(store.adopt(uri, slot));
        Ok(())
    }

    fn pass(&mut self, len: usize) -> io::Result<()> {
        wire::pieces(&mut self.from, len, |_| {})
    }
}

#[cfg(any(test, feature = "internals"))]
pub mod harness {
    use super::*;

    #[cfg(feature = "internals")]
    pub fn input(data: &[u8]) {
        use crate::cache::policy::Freshness;

        let inbound = Inbound::new(&Ear::new(), true);
        let store = Store::<Freshness>::new(Store::<Freshness>::MIN_BUDGET, Some(inbound));
        let store = store.expect("a store");
        let mut stream = Vec::new();
        let _ = wire::begin(&mut stream, usize::MAX);
        stream.extend_from_slice(data);
        hear(&store, &*stream);
        assert!(store.stats().bytes <= Store::<Freshness>::MIN_BUDGET);
        store.shutdown();
    }

    pub(in crate::cache::store) fn hear<M: Meta>(store: &Arc<Store<M>>, from: impl BufRead) {
        let inbound = store.inbound.as_ref().expect("it hears");
        Receiver::new(from, &inbound.ear).run();
    }
}
