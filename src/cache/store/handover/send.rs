//! The process that has handed over: its responses go to the next one, and after them the URLs
//! that its last requests invalidate.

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

/// What is written to the socket at once, of short responses.
const PIECE: usize = 256 * 1024;
/// The bytes of URLs that wait to be told. When there are more, every URL is told of instead.
const MOST: usize = 1024 * 1024;

/// The process that has taken over, for a store in memory.
pub(crate) struct Heir {
    pub socket: UnixStream,
    /// Of the responses it reads. One that reads others is only told what changes.
    pub format: u32,
}

/// What the sending thread and the rest of the process say to each other.
pub(in crate::cache::store) struct Outbound {
    state: Watched<State>,
    /// The new process has taken nothing for a while.
    stalled: AtomicBool,
}

#[derive(Default)]
struct State {
    /// Whether the other process has taken over, once that is known.
    over: Option<bool>,
    /// When this process may still be there for its connections or for its responses.
    until: Option<Instant>,
    news: News,
    /// Nothing comes after this, and whether all of it was told.
    end: Option<bool>,
    /// The thread tells nothing any more: the next process has everything, or is gone.
    done: bool,
}

/// What is to be told.
#[derive(Default)]
struct News {
    urls: Vec<Vec<u8>>,
    bytes: usize,
    /// Every URL.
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

    /// What is stored for the URL is invalid in the next process too.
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

    /// What is stored for any URL is.
    pub fn tell_all(&self) {
        self.state.change(|state| state.news.all());
    }

    /// This process ends. False if there was more to tell than it knows.
    pub fn end(&self, all_told: bool) {
        self.state.change(|state| state.end = Some(all_told));
    }

    fn take(&self) -> News {
        std::mem::take(&mut self.state.lock().news)
    }

    /// Waits until there is something to be told, or the end.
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

/// The socket, which waits for a new process that takes nothing as long as this one has requests.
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
    /// Another process is about to take over. From here on it is told what changes here, by a
    /// thread that then waits for [`Store::send`] or [`Store::stay`]. Without that thread nobody
    /// could tell, so the other one must not take over after an error.
    pub fn prepare(self: &Arc<Self>, heir: Heir) -> io::Result<()> {
        // An error leaves it as it is, and then `finish_sending` is the bound.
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
        // Whoever changes something removes it with the lock and asks then whether to tell. So one
        // that does not tell had removed it before this ends, and so before the other process asked
        // the origin for anything.
        for shard in &self.shards {
            drop(shard.lock());
        }
    }

    /// The other process did not take over.
    pub fn stay(&self) {
        self.telling.store(false, Release);
        if let Some(out) = self.outbound().take() {
            out.state.change(|state| state.over = Some(false));
        }
    }

    /// The other process has taken over, and gets what is stored here. The memory goes back to the
    /// system as it is sent. No lookup that starts after this finds anything, and the caller waits
    /// for nothing. `grace` is what the connections here have left.
    pub fn send(&self, grace: Duration) {
        self.turn_away();
        if let Some(out) = &*self.outbound() {
            out.state.change(|state| {
                state.over = Some(true);
                state.until = Some(Instant::now() + SENDING.max(grace));
            });
        }
    }

    /// Waits until the process that has taken over has everything, for as long as the thread may
    /// send and at most `patience` more.
    pub(in crate::cache::store) fn finish_sending(&self, out: &Outbound, patience: Duration) {
        let now = Instant::now();
        let until = out.state.lock().until.map_or(now, |until| until.max(now)) + patience;
        // What the process before this one still changes is to be told as well.
        out.end(self.hear_out(until).is_some());
        if !out.state.wait_until(until, |state| state.done) {
            warning!("the response cache was not all handed over in time");
        }
    }

    /// Takes every object out of the index, by segment, oldest first.
    fn take_segments(&self) -> Vec<Vec<Slot<M>>> {
        // As in `clear`. Nothing is stored any more, so the memory comes free for good.
        let segments = self.segments.retire_all();
        self.segments.pool.leave();
        let places = segments.iter().zip(1..);
        let places: HashMap<_, usize> = places.map(|(s, place)| (Arc::as_ptr(s), place)).collect();
        let mut taken: Vec<_> = (0..=segments.len()).map(|_| Vec::new()).collect();
        for shard in &self.shards {
            let mut index = shard.lock();
            index.fills.clear();
            // The next process knows its own responses by their higher versions.
            index.renumber();
            let slots = std::mem::take(&mut index.slots);
            shard.bump();
            drop(index);
            for slot in slots.into_values().flatten() {
                // The body is what takes the room. A segment that was being evicted has no place:
                // it was the oldest.
                let place = places.get(&Arc::as_ptr(&slot.body.segment));
                taken[place.copied().unwrap_or(0)].push(slot);
            }
        }
        // The cores look at their pages, which hold the segments too.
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
    // Not to be written once more.
    let _ = to.into_parts();
    if let Err(e) = told {
        // It is gone. Or it takes nothing and this process ends: if it goes on after all, it
        // forgets what it could not be told of.
        info!("the new process takes no more of the response cache: {e}");
    }
    out.state.change(|state| state.done = true);
}

/// Writes all that there is to say to the next process. `objects`: it can read them.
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

/// Tells what changes until this process ends.
fn tell(out: &Outbound, to: &mut impl Write) -> io::Result<()> {
    loop {
        let (news, end) = out.wait();
        news.write(to)?;
        // One that could not be told everything learns that from an end without the word.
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
    /// Serves and stores nothing from here on: another process does.
    pub(in crate::cache::store) fn turn_away(&self) {
        self.enter(Phase::Loading, Phase::HandedOver);
        self.enter(Phase::Open, Phase::HandedOver);
        for shard in &self.shards {
            let _index = shard.lock();
            shard.bump();
        }
    }
}
