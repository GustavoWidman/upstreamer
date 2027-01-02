//! UDP forwards. A client is known by its address and has a session: a socket of its own to an
//! origin, from its first datagram until neither side has sent anything for a while.

use crate::forward::origin::{Load, Search};
use crate::log::warning;
use crate::metrics::{ForwardCounters, OpenForward};
use crate::net::listen::UDP_BUFFER;
use crate::net::udp::{BATCH, Peer, Sent};
use crate::net::{Address, Batch, Datagrams};
use crate::plan::{ListenerKey, UdpPlan};
use crate::proxy::timer::Deadline;
use crate::proxy::{self, ProxyError};
use crate::runtime::{Core, CoreSnapshot, out_of_resources};
use rustc_hash::FxSeededState;
use std::borrow::Borrow;
use std::cell::{Cell, RefCell};
use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashSet};
use std::future::poll_fn;
use std::hash::{BuildHasher, Hash, Hasher, RandomState};
use std::io;
use std::net::SocketAddr;
use std::ops::Range;
use std::os::fd::OwnedFd;
use std::rc::Rc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Wake, Waker, ready};
use std::time::Duration;

/// How long an origin has to answer before its session counts as open without an answer. Until
/// then the first datagrams are kept, for the next origin if this one's machine refuses them.
const TRIAL: Duration = Duration::from_secs(5);

/// How long a session is kept for late answers once new datagrams go to another process.
const LEAVING: Duration = Duration::from_secs(2);

/// What is kept of the first datagrams.
const KEEP: usize = 64;
const KEEP_BYTES: usize = 64 * 1024;

/// Into how many parts a second is cut, and how long one lasts.
const PARTS: u32 = 128;
const PART: Duration = Duration::from_nanos(1_000_000_000 / PARTS as u64);

const WARN_EVERY: u32 = 60;

/// The sessions of one core and one address.
pub(crate) struct Table {
    socket: Datagrams,
    key: ListenerKey,
    sessions: RefCell<HashSet<Known, FxSeededState>>,
    settled: RefCell<Settled>,
    door: Arc<Door>,
    /// Rings when the time of a settled session may be up.
    alarm: Waker,
    /// Another process reads the socket, or none does.
    leaving: Cell<bool>,
    warned: Cell<Option<u32>>,
}

/// A client whose datagrams go to one origin. An idle one costs little more than this and its
/// socket: a session has a task of its own only until an origin has it, and then the table's.
struct Session {
    peer: Peer,
    client: Address,
    /// The forward is gone from this address.
    over: Cell<bool>,
    refused: Cell<bool>,
    /// When something last came from either side, on the core's clock.
    used: Cell<u32>,
    /// How many seconds of silence end it, and when to look whether they have passed.
    idle: Cell<u32>,
    due: Cell<u32>,
    origin: RefCell<Option<Datagrams>>,
    kept: Cell<Option<Box<Kept>>>,
    counters: Rc<ForwardCounters>,
    load: Cell<Option<Load>>,
    open: Cell<Option<OpenForward>>,
    task: Cell<Option<Waker>>,
    _place: Place,
}

/// A session by its client.
struct Known(Rc<Session>);

/// The sessions that have an origin.
#[derive(Default)]
struct Settled {
    /// By the number that each rings with.
    sessions: Vec<Option<Rc<Session>>>,
    free: Vec<u32>,
    /// When to look at which. A session has one entry with the time it is due at, and others count
    /// for nothing.
    dues: BinaryHeap<Reverse<Due>>,
}

/// When to look at a session. The sessions of one second are spread over it by their numbers:
/// each that ends closes a socket, and the clients that come then wait for all that close at once.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Due {
    second: u32,
    part: u32,
    number: u32,
}

/// Where sessions ring when there is something to do for them.
#[derive(Default)]
struct Door(Mutex<Rung>);

#[derive(Default)]
struct Rung {
    numbers: Vec<u32>,
    task: Option<Waker>,
}

/// The waker of a session.
struct Bell {
    door: Arc<Door>,
    number: u32,
}

const ALARM: u32 = u32::MAX;

#[derive(Default)]
struct Kept {
    bytes: Vec<u8>,
    ends: Vec<usize>,
}

/// A session's place among those that the forward may have.
struct Place(Arc<AtomicU32>);

enum End {
    Answered,
    Refused,
    Quiet,
}

impl Table {
    pub fn new(fd: OwnedFd, key: ListenerKey) -> io::Result<Table> {
        let seed = RandomState::new().hash_one(0) as usize;
        let door = Arc::<Door>::default();
        Ok(Table {
            socket: Datagrams::listening(fd)?,
            key,
            sessions: RefCell::new(HashSet::with_hasher(FxSeededState::with_seed(seed))),
            settled: RefCell::default(),
            alarm: door.bell(ALARM),
            door,
            leaving: Cell::new(false),
            warned: Cell::new(None),
        })
    }

    /// Lets the sessions pass on late answers, while another process reads what clients send.
    pub fn leave(&self, core: &Core) {
        self.leaving.set(true);
        for Known(session) in &*self.sessions.borrow() {
            session.wake();
        }
        let soon = core.clock.mono.get() + LEAVING.as_secs() as u32;
        self.settled.borrow_mut().hurry(soon);
        self.alarm.wake_by_ref();
    }

    /// Lets another process read the socket, once `receive` is gone.
    pub fn rest(self: &Rc<Self>, core: &Rc<Core>) {
        let batch = &mut *core.datagrams.borrow_mut();
        self.socket
            .rest(batch, |batch, n| self.pass_on(core, batch, n));
    }

    /// Ends the sessions of every forward but this one. Each holds the socket, and while one does,
    /// the kernel gives it datagrams, which nobody reads once the address is no longer served.
    pub fn keep(&self, forward: Option<&Rc<ForwardCounters>>) {
        self.sessions.borrow_mut().retain(|Known(session)| {
            let stays = forward.is_some_and(|counters| Rc::ptr_eq(counters, &session.counters));
            if !stays {
                session.over.set(true);
                session.wake();
            }
            stays
        });
    }

    /// Passes on what clients send, until the task is dropped.
    pub async fn receive(self: Rc<Self>, core: Rc<Core>) {
        loop {
            let received = poll_fn(|cx| {
                let batch = &mut *core.datagrams.borrow_mut();
                let n = ready!(self.socket.poll_recv(cx, batch))?;
                self.pass_on(&core, batch, n);
                Poll::Ready(io::Result::Ok(n))
            });
            match received.await {
                // More is waiting, and the core has other work too.
                Ok(BATCH) => tokio::task::yield_now().await,
                Ok(_) => {}
                Err(e) => {
                    warning!("core {}: receive on {}: {e}", core.index, self.key.addr);
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        }
    }

    fn pass_on(self: &Rc<Self>, core: &Rc<Core>, batch: &mut Batch, n: usize) {
        let mut next = 0;
        while next < n {
            let from = next;
            let peer = batch.peer(from);
            next = (from + 1..n).find(|&i| batch.peer(i) != peer).unwrap_or(n);
            let Some(peer) = peer else { continue };
            let known = self
                .sessions
                .borrow()
                .get(&peer)
                .map(|known| known.0.clone());
            match known.or_else(|| self.open(core, peer)) {
                Some(session) => session.pass_on(batch, from..next, core.clock.mono.get()),
                None => {
                    let snap = core.snapshot();
                    if let Some((_, plan)) = snap.plan.udp_at(self.key.addr) {
                        core.forwards.of(&plan.name).lost(batch.count(from..next));
                    }
                }
            }
        }
        batch.clear();
    }

    fn open(self: &Rc<Self>, core: &Rc<Core>, peer: Peer) -> Option<Rc<Session>> {
        let snap = core.snapshot();
        let (index, plan) = snap.plan.udp_at(self.key.addr)?;
        let counters = core.forwards.of(&plan.name);
        let Some(place) = Place::take(snap.upstreams.sessions(index), plan.max_sessions) else {
            let why = format!("{} sessions are open", plan.max_sessions);
            self.warn(core, plan, &why);
            return None;
        };
        let session = Rc::new(Session {
            peer,
            client: Address::of(&peer),
            over: Cell::new(false),
            refused: Cell::new(false),
            used: Cell::new(core.clock.mono.get()),
            idle: Cell::default(),
            due: Cell::default(),
            origin: RefCell::default(),
            kept: Cell::new(Some(Box::default())),
            counters,
            load: Cell::default(),
            open: Cell::default(),
            task: Cell::default(),
            _place: place,
        });
        self.sessions.borrow_mut().insert(Known(session.clone()));
        core.opened(self.key);
        let (core, table, started) = (core.clone(), self.clone(), session.clone());
        tokio::task::spawn_local(async move {
            let plan = &snap.plan.udp[index];
            let found = tokio::select! {
                biased;
                () = started.over() => None,
                found = table.find(&core, &started, &snap, plan) => {
                    if found.is_none() {
                        started.counters.failed();
                    }
                    found
                }
            };
            match found {
                Some(load) => table.settle(&core, started, load, plan.idle),
                None => table.close(&core, &started),
            }
        });
        Some(session)
    }

    /// Gives a session that has an origin to the task that serves all of them.
    fn settle(self: &Rc<Self>, core: &Rc<Core>, session: Rc<Session>, load: Load, idle: Duration) {
        session.kept.take();
        session.open.set(Some(session.counters.connected()));
        session.load.set(Some(load));
        let idle = idle.as_millis().div_ceil(1000);
        session.idle.set(u32::try_from(idle).unwrap_or(u32::MAX));
        let leaving = self.leaving.get();
        let (number, first) = self.settled.borrow_mut().add(&session, leaving);
        if first {
            self.alarm.wake_by_ref();
        }
        let bell = self.door.bell(number);
        // What has come since the trial's last look rang for nobody.
        bell.wake_by_ref();
        session.task.set(Some(bell));
        if self.settled.borrow().len() == 1 {
            tokio::task::spawn_local(self.clone().serve(core.clone()));
        }
    }

    /// Passes answers on until no settled session is left.
    async fn serve(self: Rc<Self>, core: Rc<Core>) {
        let mut rung = Vec::new();
        let mut watch = Deadline::default();
        poll_fn(|cx| {
            self.door.answer(cx, &mut rung);
            for number in rung.drain(..) {
                if number == ALARM {
                    self.look(&core, &mut watch);
                    continue;
                }
                let settled = self.settled.borrow().get(number);
                if settled.is_some_and(|session| session.poll_settled(&core, &self)) {
                    self.end(&core, number);
                }
            }
            match self.settled.borrow().len() {
                0 => Poll::Ready(()),
                _ => Poll::Pending,
            }
        })
        .await;
    }

    /// Ends the sessions that have been quiet for too long, and sets the alarm for the next.
    fn look(&self, core: &Core, watch: &mut Deadline) {
        loop {
            let Some(due) = self.settled.borrow().next_due() else {
                return;
            };
            let left = due.after(core.clock.mono.get(), core.clock.since_tick());
            if left > Duration::ZERO {
                watch.set(Some(left));
                let expired = watch.poll_expired(&mut Context::from_waker(&self.alarm));
                if expired.is_pending() {
                    return;
                }
            } else if self.settled.borrow_mut().is_over(self.leaving.get()) {
                let session = self.end(core, due.number);
                #[cfg(target_os = "linux")]
                if let Some(origin) = session.origin.take() {
                    core.parted.keep(origin);
                }
                #[cfg(not(target_os = "linux"))]
                drop(session);
            }
        }
    }

    fn end(&self, core: &Core, number: u32) -> Rc<Session> {
        let session = self.settled.borrow_mut().remove(number);
        self.close(core, &session);
        session
    }

    fn close(&self, core: &Core, session: &Rc<Session>) {
        let unsent = session.kept.take().map_or(0, |kept| kept.ends.len());
        session.counters.lost(unsent as u64);
        let mut sessions = self.sessions.borrow_mut();
        let known = sessions.get(&session.peer);
        if known.is_some_and(|known| Rc::ptr_eq(&known.0, session)) {
            sessions.remove(&session.peer);
        }
        core.closed(self.key);
    }

    fn warn(&self, core: &Core, plan: &UdpPlan, why: &str) {
        let (now, last) = (core.clock.mono.get(), self.warned.get());
        if last.is_none_or(|last| now.saturating_sub(last) >= WARN_EVERY) {
            self.warned.set(Some(now));
            let name = &plan.name;
            warning!("forward {name}: {why}, so new clients are ignored");
        }
    }

    /// Finds an origin that answers, or that at least does not refuse.
    async fn find(
        &self,
        core: &Core,
        session: &Session,
        snap: &CoreSnapshot,
        plan: &UdpPlan,
    ) -> Option<Load> {
        let up = &*snap.upstreams;
        let limit = TRIAL.min(plan.idle);
        let client = session.peer.remote.ip();
        let mut search = Search::new(core, snap, &plan.name, plan.to, client);
        let try_out = async |addr| {
            session.start(connected(core, addr)?);
            match session.trial(core, self, limit).await {
                End::Refused => Err(io::ErrorKind::ConnectionRefused.into()),
                end => Ok(end),
            }
        };
        loop {
            let (id, held) = search.next()?;
            let error = match proxy::reach(core, up, id, &try_out).await {
                Ok((End::Quiet, _)) => {
                    // Its name may lead elsewhere by now.
                    core.upstreams.remember(id, up.epoch, None);
                    return Some(held.load);
                }
                Ok(_) => {
                    search.answered(id);
                    return Some(held.load);
                }
                Err(error) => error,
            };
            if let ProxyError::Dial(e) = &error {
                let no_port = e.kind() == io::ErrorKind::WouldBlock;
                if no_port || out_of_resources(e) {
                    let why = if no_port {
                        "no local port is free"
                    } else {
                        &e.to_string()
                    };
                    self.warn(core, plan, why);
                    return None;
                }
            }
            if !search.failed(id, &error) {
                return None;
            }
        }
    }
}

/// Without a free local port the error is `WouldBlock`.
fn connected(core: &Core, addr: SocketAddr) -> io::Result<Datagrams> {
    #[cfg(target_os = "linux")]
    if let Some(socket) = core.parted.connected(addr) {
        return Ok(socket);
    }
    loop {
        match Datagrams::connected(addr, UDP_BUFFER) {
            Err(e) if out_of_resources(&e) && core.upstreams.shed() => {}
            done => return done,
        }
    }
}

impl Session {
    fn pass_on(&self, batch: &mut Batch, messages: Range<usize>, now: u32) {
        self.used.set(now);
        count(&self.counters.bytes.to_origin, batch.len(messages.clone()));
        // What is kept is lost once no origin takes it.
        let unkept = match self.kept.take() {
            Some(mut kept) => {
                let took = kept.keep(batch, messages.clone());
                self.kept.set(Some(kept));
                batch.count(messages.clone()) - took
            }
            None => u64::MAX,
        };
        let Some(origin) = &*self.origin.borrow() else {
            return self.counters.lost(unkept);
        };
        let sent = batch.pass_on(messages, origin, None);
        self.counters.lost(sent.lost.min(unkept));
        if sent.refused {
            self.refused.set(true);
        }
        if sent.refused || sent.enough {
            self.wake();
        }
    }

    /// Sends what came so far to an origin, and from now on everything.
    fn start(&self, origin: Datagrams) {
        let kept = self.kept.take();
        let sent = match &kept {
            Some(kept) => origin.send(kept.datagrams(), None),
            None => Sent::default(),
        };
        self.kept.set(kept);
        self.refused.set(sent.refused);
        if !sent.refused {
            self.counters.lost(sent.lost);
        }
        self.origin.replace(Some(origin));
    }

    fn wake(&self) {
        if let Some(task) = self.task.take() {
            task.wake_by_ref();
            self.task.set(Some(task));
        }
    }

    /// Passes on the answers that are there, on `trial` the first ones alone. Ready with what ends
    /// the trial or the session.
    fn poll_answers(
        &self,
        cx: &mut Context<'_>,
        core: &Core,
        table: &Table,
        trial: bool,
    ) -> Poll<End> {
        let origin = self.origin.borrow();
        let origin = origin.as_ref().expect("a session has a socket by now");
        let batch = &mut *core.datagrams.borrow_mut();
        let answer = |batch: &mut Batch, n| {
            self.used.set(core.clock.mono.get());
            count(&self.counters.bytes.to_client, batch.len(0..n));
            let sent = batch.pass_on(0..n, &table.socket, Some(&self.client));
            self.counters.lost(sent.lost);
        };
        loop {
            let received = match self.refused.take() {
                true => Err(io::ErrorKind::ConnectionRefused.into()),
                false => ready!(origin.poll_recv(cx, batch)),
            };
            match received {
                Ok(n) => {
                    answer(batch, n);
                    if trial {
                        return Poll::Ready(End::Answered);
                    }
                    if n == BATCH {
                        cx.waker().wake_by_ref();
                        return Poll::Pending;
                    }
                }
                Err(_) => {
                    let mut end = End::Refused;
                    while let n @ 1.. = origin.recv_rest(batch) {
                        answer(batch, n);
                        if trial {
                            end = End::Answered;
                        }
                    }
                    return Poll::Ready(end);
                }
            }
        }
    }

    /// Passes answers on, and says whether the session has come to its end.
    fn poll_settled(&self, core: &Core, table: &Table) -> bool {
        let Some(bell) = self.task.take() else {
            return false;
        };
        let cx = &mut Context::from_waker(&bell);
        let over = self.over.get() || self.poll_answers(cx, core, table, false).is_ready();
        self.task.set(Some(bell));
        over
    }

    /// Waits for the first answer, for no longer than `limit`.
    async fn trial(&self, core: &Core, table: &Table, limit: Duration) -> End {
        let mut watch = Deadline::default();
        watch.set(Some(limit));
        poll_fn(|cx| {
            if let Poll::Ready(end) = self.poll_answers(cx, core, table, true) {
                return Poll::Ready(end);
            }
            self.expect_wake(cx);
            if table.leaving.get() && watch.left().is_some_and(|left| left > LEAVING) {
                watch.set(Some(LEAVING));
            }
            watch.poll_expired(cx).map(|()| End::Quiet)
        })
        .await
    }

    /// The second at which the session has been quiet for long enough, if nothing comes.
    fn ends_at(&self, leaving: bool) -> u32 {
        let most = if leaving {
            LEAVING.as_secs() as u32
        } else {
            u32::MAX
        };
        // The clock counts whole seconds, so the one it was last used in may have only begun.
        let quiet_from = self.used.get().saturating_add(1);
        quiet_from.saturating_add(self.idle.get().min(most))
    }

    async fn over(&self) {
        poll_fn(|cx| {
            self.expect_wake(cx);
            match self.over.get() {
                true => Poll::Ready(()),
                false => Poll::Pending,
            }
        })
        .await;
    }

    fn expect_wake(&self, cx: &Context<'_>) {
        let task = self.task.take();
        let known = task.filter(|task| task.will_wake(cx.waker()));
        self.task
            .set(Some(known.unwrap_or_else(|| cx.waker().clone())));
    }
}

impl Borrow<Peer> for Known {
    fn borrow(&self) -> &Peer {
        &self.0.peer
    }
}

impl Hash for Known {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.0.peer.hash(state);
    }
}

impl PartialEq for Known {
    fn eq(&self, other: &Known) -> bool {
        self.0.peer == other.0.peer
    }
}

impl Eq for Known {}

impl Settled {
    fn len(&self) -> usize {
        self.sessions.len() - self.free.len()
    }

    fn get(&self, number: u32) -> Option<Rc<Session>> {
        self.sessions.get(number as usize)?.clone()
    }

    /// Gives a session its number, and says whether it is the next that is due.
    fn add(&mut self, session: &Rc<Session>, leaving: bool) -> (u32, bool) {
        let number = self.free.pop().unwrap_or_else(|| {
            self.sessions.push(None);
            self.sessions.len() as u32 - 1
        });
        self.sessions[number as usize] = Some(session.clone());
        session.due.set(session.ends_at(leaving));
        let due = Due::new(session.due.get(), number);
        self.dues.push(Reverse(due));
        (number, self.next_due() == Some(due))
    }

    fn remove(&mut self, number: u32) -> Rc<Session> {
        let session = self.sessions[number as usize].take();
        self.free.push(number);
        if self.len() == 0 {
            *self = Settled::default();
        }
        session.expect("a session ends once")
    }

    fn next_due(&self) -> Option<Due> {
        self.dues.peek().map(|next| next.0)
    }

    /// Takes the next entry, which is due, and says whether its session has come to its end.
    fn is_over(&mut self, leaving: bool) -> bool {
        let Some(Reverse(due)) = self.dues.pop() else {
            return false;
        };
        let Some(Some(session)) = self.sessions.get(due.number as usize) else {
            return false;
        };
        if due.second != session.due.get() {
            return false;
        }
        let end = session.ends_at(leaving);
        if end > due.second {
            session.due.set(end);
            self.dues.push(Reverse(Due::new(end, due.number)));
        }
        end <= due.second
    }

    /// Has every session looked at by `soon`.
    fn hurry(&mut self, soon: u32) {
        let numbered = (0..).zip(&self.sessions);
        let dues = numbered.filter_map(|(number, session)| {
            let due = &session.as_ref()?.due;
            due.set(due.get().min(soon));
            Some(Reverse(Due::new(due.get(), number)))
        });
        self.dues = dues.collect();
    }
}

impl Due {
    fn new(second: u32, number: u32) -> Due {
        Due {
            second,
            part: number % PARTS,
            number,
        }
    }

    /// How long it is until then, `since` after the clock came to `second`.
    fn after(&self, second: u32, since: Duration) -> Duration {
        let since = since.min(PART * (PARTS - 1));
        let then = Duration::from_secs(self.second.into()) + PART * self.part;
        then.saturating_sub(Duration::from_secs(second.into()) + since)
    }
}

impl Door {
    fn bell(self: &Arc<Self>, number: u32) -> Waker {
        Arc::new(Bell {
            door: self.clone(),
            number,
        })
        .into()
    }

    fn rung(&self) -> MutexGuard<'_, Rung> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Swaps who has rung for `numbers`, which is empty, and has the next one wake this task.
    fn answer(&self, cx: &Context<'_>, numbers: &mut Vec<u32>) {
        let mut rung = self.rung();
        std::mem::swap(&mut rung.numbers, numbers);
        if !rung
            .task
            .as_ref()
            .is_some_and(|task| task.will_wake(cx.waker()))
        {
            rung.task = Some(cx.waker().clone());
        }
    }
}

impl Wake for Bell {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        let mut rung = self.door.rung();
        rung.numbers.push(self.number);
        if let ([_], Some(task)) = (&rung.numbers[..], &rung.task) {
            task.wake_by_ref();
        }
    }
}

fn count(cell: &Cell<u64>, n: u64) {
    cell.set(cell.get().wrapping_add(n));
}

impl Kept {
    /// Keeps the datagrams that there is room for, and says how many.
    fn keep(&mut self, batch: &Batch, messages: Range<usize>) -> u64 {
        let mut kept = 0;
        for datagram in messages.flat_map(|i| batch.datagrams(i)) {
            if self.ends.len() == KEEP || self.bytes.len() + datagram.len() > KEEP_BYTES {
                break;
            }
            self.bytes.extend_from_slice(datagram);
            self.ends.push(self.bytes.len());
            kept += 1;
        }
        kept
    }

    fn datagrams(&self) -> impl Iterator<Item = (&[u8], usize)> {
        let starts = std::iter::once(0).chain(self.ends.iter().copied());
        starts
            .zip(&self.ends)
            .map(|(start, &end)| (&self.bytes[start..end], end - start))
    }
}

impl Place {
    fn take(open: &Arc<AtomicU32>, most: u32) -> Option<Place> {
        let taken = open.fetch_add(1, Ordering::Relaxed);
        let place = Place(open.clone());
        (taken < most).then_some(place)
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn session(used: u32, idle: u32) -> Rc<Session> {
        let peer = Peer {
            remote: "192.0.2.1:53".parse().unwrap(),
            local: None,
        };
        Rc::new(Session {
            peer,
            client: Address::of(&peer),
            over: Cell::default(),
            refused: Cell::default(),
            used: Cell::new(used),
            idle: Cell::new(idle),
            due: Cell::default(),
            origin: RefCell::default(),
            kept: Cell::default(),
            counters: Rc::default(),
            load: Cell::default(),
            open: Cell::default(),
            task: Cell::default(),
            _place: Place(Arc::default()),
        })
    }

    /// The numbers of the sessions that end up to `now`, with the seconds they end in.
    fn ended(settled: &mut Settled, now: u32, leaving: bool) -> Vec<(u32, u32)> {
        let mut ended = Vec::new();
        while let Some(due) = settled.next_due().filter(|due| due.second <= now) {
            if settled.is_over(leaving) {
                settled.remove(due.number);
                ended.push((due.second, due.number));
            }
        }
        ended
    }

    #[test]
    fn a_session_ends_once_it_was_quiet_for_its_own_time() {
        let mut settled = Settled::default();
        let long = session(100, 60);
        assert_eq!(settled.add(&long, false), (0, true));
        assert_eq!(settled.add(&session(100, 10), false), (1, true));
        assert_eq!(settled.add(&session(100, 30), false), (2, false));
        assert_eq!(ended(&mut settled, 110, false), []);
        long.used.set(150);
        assert_eq!(
            ended(&mut settled, 1000, false),
            [(111, 1), (131, 2), (211, 0)]
        );
        assert_eq!((settled.len(), settled.next_due()), (0, None));
    }

    #[test]
    fn a_session_with_the_number_of_another_lasts_its_own_time() {
        let mut settled = Settled::default();
        settled.add(&session(100, 1000), false);
        for start in 100..110 {
            assert_eq!(settled.add(&session(start, 20), false).0, 1);
            settled.remove(1);
        }
        settled.add(&session(115, 20), false);
        assert_eq!(ended(&mut settled, 500, false), [(136, 1)]);
        assert_eq!(settled.dues.len(), 1);
    }

    #[test]
    fn what_another_process_took_over_ends_after_two_quiet_seconds() {
        let mut settled = Settled::default();
        let (quiet, heard) = (session(100, 3600), session(100, 3600));
        settled.add(&quiet, false);
        settled.add(&heard, false);
        settled.hurry(502);
        heard.used.set(501);
        assert_eq!(ended(&mut settled, 1000, true), [(502, 0), (504, 1)]);
    }

    #[test]
    fn sessions_that_were_last_used_at_once_end_one_after_the_other() {
        let mut settled = Settled::default();
        for _ in 0..1000 {
            settled.add(&session(100, 10), false);
        }
        let mut ends = Vec::new();
        while let Some(due) = settled.next_due() {
            assert!(settled.is_over(false));
            settled.remove(due.number);
            ends.push(due.after(111, Duration::ZERO));
        }
        assert!(ends.is_sorted() && ends[999] < Duration::from_secs(1));
        assert!(
            ends.chunk_by(|a, b| a == b)
                .all(|at_once| at_once.len() <= 8)
        );
        let last = Due::new(111, 127);
        assert_eq!(last.after(111, Duration::from_millis(1900)), Duration::ZERO);
        assert_eq!(last.after(110, Duration::from_millis(1900)), PART * 128);
    }

    /// An idle client of a forward costs this much, along with its socket.
    #[test]
    #[cfg(target_os = "linux")]
    fn a_session_is_small() {
        assert!(size_of::<Session>() <= 240, "{}", size_of::<Session>());
    }
}
