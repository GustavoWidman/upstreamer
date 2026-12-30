use super::super::index::Slot;
use super::super::{Meta, Phase, Store};
use super::{FORMAT, SENDING, STALLED, Watched, wire};
use crate::log::{info, warning};
use std::collections::HashMap;
use std::io::{self, BufWriter, Write};
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering::{Relaxed, Release};
use std::time::{Duration, Instant};

const PIECE: usize = 256 * 1024;
const MOST: usize = 1024 * 1024;

pub(crate) struct Heir {
    pub socket: UnixStream,
    pub format: u32,
}

pub(in crate::cache::store) struct Outbound {
    state: Watched<State>,
    stalled: AtomicBool,
}

#[derive(Default)]
struct State {
    over: Option<bool>,
    until: Option<Instant>,
    news: News,
    end: Option<bool>,
    done: bool,
}

#[derive(Default)]
struct News {
    urls: Vec<Vec<u8>>,
    bytes: usize,
    all: bool,
}

impl News {
    fn is_empty(&self) -> bool {
        self.urls.is_empty() && !self.all
    }

    fn all(&mut self) {
        (self.urls, self.bytes, self.all) = (Vec::new(), 0, true);
    }

    fn write(self, to: &mut impl Write) -> io::Result<()> {
        if self.all {
            wire::all(to)?;
        }
        self.urls.iter().try_for_each(|url| wire::changed(to, url))
    }
}

impl Outbound {
    pub fn new() -> Arc<Outbound> {
        Arc::new(Outbound {
            state: Watched::new(State::default()),
            stalled: AtomicBool::new(false),
        })
    }

    pub fn tell(&self, url: &[u8]) {
        self.state.change(|State { news, done, .. }| {
            if *done || news.all {
                return;
            }
            news.bytes += url.len();
            match news.bytes <= MOST {
                true => news.urls.push(url.to_vec()),
                false => news.all(),
            }
        });
    }

    pub fn tell_all(&self) {
        self.state.change(|state| state.news.all());
    }

    pub fn end(&self, all_told: bool) {
        self.state.change(|state| state.end = Some(all_told));
    }

    fn take(&self) -> News {
        std::mem::take(&mut self.state.lock().news)
    }

    fn wait(&self) -> (News, Option<bool>) {
        let waits = |state: &mut State| state.news.is_empty() && state.end.is_none();
        let mut state = self.state.wait_while(waits);
        (std::mem::take(&mut state.news), state.end)
    }

    #[cfg(test)]
    pub fn has_stalled(&self) -> bool {
        self.stalled.load(Relaxed)
    }
}

struct Line<'a> {
    socket: &'a UnixStream,
    out: &'a Outbound,
}

impl Write for Line<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        use io::ErrorKind::{TimedOut, WouldBlock};
        loop {
            match self.socket.write(bytes) {
                Err(e) if matches!(e.kind(), TimedOut | WouldBlock) => {
                    self.out.stalled.store(true, Relaxed);
                    if self.out.state.lock().end.is_some() {
                        return Err(e);
                    }
                }
                written => return written,
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<M: Meta> Store<M> {
    pub fn prepare(self: &Arc<Self>, heir: Heir) -> io::Result<()> {
        let _ = heir.socket.set_write_timeout(Some(STALLED));
        let (store, out) = (self.clone(), Outbound::new());
        let thread = std::thread::Builder::new().name("cache-send".into());
        let of_thread = out.clone();
        thread.spawn(move || run(store, &of_thread, heir))?;
        self.tell_by(out);
        Ok(())
    }

    pub(in crate::cache::store) fn tell_by(&self, out: Arc<Outbound>) {
        *self.outbound() = Some(out);
        self.telling.store(true, Release);
        for shard in &self.shards {
            drop(shard.lock());
        }
    }

    pub fn stay(&self) {
        self.telling.store(false, Release);
        if let Some(out) = self.outbound().take() {
            out.state.change(|state| state.over = Some(false));
        }
    }

    pub fn send(&self, grace: Duration) {
        self.turn_away();
        if let Some(out) = &*self.outbound() {
            out.state.change(|state| {
                state.over = Some(true);
                state.until = Some(Instant::now() + SENDING.max(grace));
            });
        }
    }

    pub(in crate::cache::store) fn finish_sending(&self, out: &Outbound, patience: Duration) {
        let now = Instant::now();
        let until = out.state.lock().until.map_or(now, |until| until.max(now)) + patience;
        out.end(self.hear_out(until).is_some());
        if !out.state.wait_until(until, |state| state.done) {
            warning!("the response cache was not all handed over in time");
        }
    }

    fn take_segments(&self) -> Vec<Vec<Slot<M>>> {
        let segments = self.segments.retire_all();
        self.segments.pool.leave();
        let places = segments.iter().zip(1..);
        let places: HashMap<_, usize> = places.map(|(s, place)| (Arc::as_ptr(s), place)).collect();
        let mut taken: Vec<_> = (0..=segments.len()).map(|_| Vec::new()).collect();
        for shard in &self.shards {
            let mut index = shard.lock();
            index.fills.clear();
            index.renumber();
            let slots = std::mem::take(&mut index.slots);
            shard.bump();
            drop(index);
            for slot in slots.into_values().flatten() {
                let place = places.get(&Arc::as_ptr(&slot.body.segment));
                taken[place.copied().unwrap_or(0)].push(slot);
            }
        }
        self.evicted.send_modify(|_| {});
        taken
    }

    fn send_objects(&self, out: &Outbound, to: &mut impl Write, wanted: bool) -> io::Result<()> {
        let start = Instant::now();
        let taken = self.take_segments();
        let travels = |slot: &&Slot<M>| M::travels(slot.key());
        let count = taken.iter().flatten().filter(travels).count();
        wire::begin(to, count)?;
        let (mut sent, mut fixed) = (0, Vec::new());
        let mut late = !wanted;
        for mut slots in taken {
            slots.sort_unstable_by_key(|slot| slot.body.start());
            for slot in slots {
                late |= start.elapsed() >= SENDING || out.stalled.load(Relaxed);
                if !late && travels(&&slot) {
                    out.take().write(to)?;
                    wire::object(to, &slot, &mut fixed)?;
                    sent += 1;
                }
                self.forget([slot]);
            }
        }
        wire::sent(to)?;
        to.flush()?;
        if wanted {
            let took = start.elapsed().as_millis();
            info!("response cache: {sent} of {count} objects handed over in {took} ms");
        }
        Ok(())
    }
}

fn run<M: Meta>(store: Arc<Store<M>>, out: &Outbound, heir: Heir) {
    let over = out.state.wait_while(|state| state.over.is_none()).over;
    if over == Some(false) {
        return;
    }
    let socket = &heir.socket;
    let mut to = BufWriter::with_capacity(PIECE, Line { socket, out });
    let told = stream(store, out, &mut to, heir.format == FORMAT);
    // Dropping `to` would write what is left in its buffer once more.
    let _ = to.into_parts();
    if let Err(e) = told {
        info!("the new process takes no more of the response cache: {e}");
    }
    out.state.change(|state| state.done = true);
}

pub(in crate::cache::store) fn stream<M: Meta>(
    store: Arc<Store<M>>,
    out: &Outbound,
    to: &mut impl Write,
    objects: bool,
) -> io::Result<()> {
    let sent = store.send_objects(out, to, objects);
    store.empty();
    drop(store);
    sent.and_then(|()| tell(out, to))
}

fn tell(out: &Outbound, to: &mut impl Write) -> io::Result<()> {
    loop {
        let (news, end) = out.wait();
        news.write(to)?;
        if end == Some(true) {
            wire::end(to)?;
        }
        to.flush()?;
        if end.is_some() {
            return Ok(());
        }
    }
}

impl<M: Meta> Store<M> {
    pub(in crate::cache::store) fn turn_away(&self) {
        self.enter(Phase::Loading, Phase::HandedOver);
        self.enter(Phase::Open, Phase::HandedOver);
        for shard in &self.shards {
            let _index = shard.lock();
            shard.bump();
        }
    }
}
