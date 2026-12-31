//! UDP forwards. A client is known by its address and has a session: a socket of its own to an
//! origin, from its first datagram until neither side has sent anything for a while.

use crate::forward::origin::{Held, Search};
use crate::log::warning;
use crate::metrics::ForwardCounters;
use crate::net::listen::UDP_BUFFER;
use crate::net::udp::{Address, BATCH, Batch, Datagrams, Peer, Sent};
use crate::plan::{ListenerKey, UdpPlan};
use crate::proxy::timer::Deadline;
use crate::proxy::{self, ProxyError};
use crate::runtime::{Core, CoreSnapshot, out_of_resources};
use rustc_hash::FxSeededState;
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::future::poll_fn;
use std::hash::{BuildHasher, RandomState};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::ops::Range;
use std::os::fd::OwnedFd;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::task::{Context, Poll, Waker, ready};
use std::time::Duration;

/// How long an origin has to answer before its session counts as open without an answer. Until
/// then the first datagrams are kept, for the next origin if this one's machine refuses them.
const TRIAL: Duration = Duration::from_secs(5);

/// How long a session is kept for late answers once new datagrams go to another process.
const LEAVING: Duration = Duration::from_secs(2);

/// What is kept of the first datagrams.
const KEEP: usize = 64;
const KEEP_BYTES: usize = 64 * 1024;

const WARN_EVERY: u32 = 60;

/// The sessions of one core and one address.
pub(crate) struct Table {
    socket: Datagrams,
    sessions: RefCell<HashMap<Peer, Rc<Session>, FxSeededState>>,
    /// Another process reads the socket, or none does.
    leaving: Cell<bool>,
    warned: Cell<Option<u32>>,
}

struct Session {
    forward: Arc<str>,
    client: Address,
    /// The forward is gone from this address.
    over: Cell<bool>,
    origin: RefCell<Option<Rc<Datagrams>>>,
    kept: RefCell<Option<Kept>>,
    counters: Rc<ForwardCounters>,
    /// When something last came from either side, on the core's clock.
    used: Cell<u32>,
    refused: Cell<bool>,
    task: RefCell<Option<Waker>>,
}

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
    pub fn new(fd: OwnedFd) -> io::Result<Table> {
        let seed = RandomState::new().hash_one(0) as usize;
        Ok(Table {
            socket: Datagrams::listening(fd)?,
            sessions: RefCell::new(HashMap::with_hasher(FxSeededState::with_seed(seed))),
            leaving: Cell::new(false),
            warned: Cell::new(None),
        })
    }

    /// Lets the sessions pass on late answers, while another process reads what clients send.
    pub fn leave(&self) {
        self.leaving.set(true);
        for session in self.sessions.borrow().values() {
            session.wake();
        }
    }

    /// Ends the sessions of every forward but this one. Each holds the socket, and while one does,
    /// the kernel gives it datagrams, which nobody reads once the address is no longer served.
    pub fn keep(&self, forward: Option<&str>) {
        self.sessions.borrow_mut().retain(|_, session| {
            let stays = forward == Some(&*session.forward);
            if !stays {
                session.over.set(true);
                session.wake();
            }
            stays
        });
    }

    /// Passes on what clients send, until the task is dropped.
    pub async fn receive(self: Rc<Self>, core: Rc<Core>, key: ListenerKey) {
        loop {
            let received = poll_fn(|cx| {
                let batch = &mut *core.datagrams.borrow_mut();
                let n = ready!(self.socket.poll_recv(cx, batch))?;
                self.pass_on(&core, key, batch, n);
                Poll::Ready(io::Result::Ok(n))
            });
            match received.await {
                // More is waiting, and the core has other work too.
                Ok(BATCH) => tokio::task::yield_now().await,
                Ok(_) => {}
                Err(e) => {
                    warning!("core {}: receive on {}: {e}", core.index, key.addr);
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        }
    }

    fn pass_on(self: &Rc<Self>, core: &Rc<Core>, key: ListenerKey, batch: &Batch, n: usize) {
        let mut next = 0;
        while next < n {
            let from = next;
            let peer = batch.peer(from);
            next = (from + 1..n).find(|&i| batch.peer(i) != peer).unwrap_or(n);
            let Some(peer) = peer else { continue };
            let known = self.sessions.borrow().get(&peer).cloned();
            match known.or_else(|| self.open(core, key, peer)) {
                Some(session) => session.pass_on(batch, from..next, core.clock.mono.get()),
                None => {
                    let snap = core.snapshot();
                    if let Some((_, plan)) = snap.plan.udp_at(key.addr) {
                        core.forwards.of(&plan.name).lost(batch.count(from..next));
                    }
                }
            }
        }
    }

    fn open(self: &Rc<Self>, core: &Rc<Core>, key: ListenerKey, peer: Peer) -> Option<Rc<Session>> {
        let snap = core.snapshot();
        let (index, plan) = snap.plan.udp_at(key.addr)?;
        let counters = core.forwards.of(&plan.name);
        let Some(place) = Place::take(snap.upstreams.sessions(index), plan.max_sessions) else {
            let why = format!("{} sessions are open", plan.max_sessions);
            self.warn(core, plan, &why);
            return None;
        };
        let session = Rc::new(Session {
            forward: plan.name.clone(),
            client: Address::of(&peer),
            over: Cell::new(false),
            origin: RefCell::default(),
            kept: RefCell::new(Some(Kept::default())),
            counters,
            used: Cell::new(core.clock.mono.get()),
            refused: Cell::new(false),
            task: RefCell::default(),
        });
        self.sessions.borrow_mut().insert(peer, session.clone());
        let tracked = core.track(key);
        let (core, table, running) = (core.clone(), self.clone(), session.clone());
        tokio::task::spawn_local(async move {
            tokio::select! {
                biased;
                () = running.over() => {}
                () = table.serve(&core, &running, peer.remote.ip(), snap, index) => {}
            }
            let unsent = running.kept.take().map_or(0, |kept| kept.ends.len());
            running.counters.lost(unsent as u64);
            let mut sessions = table.sessions.borrow_mut();
            if sessions
                .get(&peer)
                .is_some_and(|session| Rc::ptr_eq(session, &running))
            {
                sessions.remove(&peer);
            }
            drop((tracked, place));
        });
        Some(session)
    }

    fn warn(&self, core: &Core, plan: &UdpPlan, why: &str) {
        let (now, last) = (core.clock.mono.get(), self.warned.get());
        if last.is_none_or(|last| now.saturating_sub(last) >= WARN_EVERY) {
            self.warned.set(Some(now));
            let name = &plan.name;
            warning!("forward {name}: {why}, so new clients are ignored");
        }
    }

    /// The search is boxed: a session's task stays as it is until it ends, and is most of what an
    /// idle session takes here.
    #[expect(
        clippy::manual_async_fn,
        reason = "an async fn keeps a second copy of its arguments in its state"
    )]
    fn serve(
        &self,
        core: &Core,
        session: &Session,
        client: IpAddr,
        snap: Rc<CoreSnapshot>,
        index: usize,
    ) -> impl Future<Output = ()> {
        async move {
            let plan = &snap.plan.udp[index];
            let idle = plan.idle;
            let found = Box::pin(self.find(core, session, client, &snap, plan)).await;
            drop(snap);
            let Some((origin, _held)) = found else {
                return session.counters.failed();
            };
            session.kept.take();
            let _open = session.counters.connected();
            session.run(core, self, &origin, idle, false).await;
        }
    }

    /// Finds an origin that answers, or that at least does not refuse.
    async fn find(
        &self,
        core: &Core,
        session: &Session,
        client: IpAddr,
        snap: &CoreSnapshot,
        plan: &UdpPlan,
    ) -> Option<(Rc<Datagrams>, Held)> {
        let up = &*snap.upstreams;
        let limit = TRIAL.min(plan.idle);
        let mut search = Search::new(core, snap, &plan.name, plan.to, client);
        let try_out = async |addr| {
            let origin = Rc::new(connected(core, addr)?);
            session.start(&origin);
            match session.run(core, self, &origin, limit, true).await {
                End::Refused => Err(io::ErrorKind::ConnectionRefused.into()),
                end => Ok((origin, end)),
            }
        };
        loop {
            let (id, held) = search.next()?;
            let error = match proxy::reach(core, up, id, &try_out).await {
                Ok(((origin, End::Quiet), _)) => {
                    // Its name may lead elsewhere by now.
                    core.upstreams.remember(id, up.epoch, None);
                    return Some((origin, held));
                }
                Ok(((origin, _), _)) => {
                    search.answered(id);
                    return Some((origin, held));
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
    loop {
        match Datagrams::connected(addr, UDP_BUFFER) {
            Err(e) if out_of_resources(&e) && core.upstreams.shed() => {}
            done => return done,
        }
    }
}

impl Session {
    fn pass_on(&self, batch: &Batch, messages: Range<usize>, now: u32) {
        self.used.set(now);
        count(&self.counters.bytes.to_origin, batch.len(messages.clone()));
        // What is kept is lost once no origin takes it.
        let unkept = match &mut *self.kept.borrow_mut() {
            Some(kept) => batch.count(messages.clone()) - kept.keep(batch, messages.clone()),
            None => u64::MAX,
        };
        let Some(origin) = &*self.origin.borrow() else {
            return self.counters.lost(unkept);
        };
        let sent = batch.pass_on(messages, origin, None);
        self.counters.lost(sent.lost.min(unkept));
        if sent.refused {
            self.refused.set(true);
            self.wake();
        }
    }

    /// Sends what came so far to an origin, and from now on everything.
    fn start(&self, origin: &Rc<Datagrams>) {
        let sent = match &*self.kept.borrow() {
            Some(kept) => origin.send(kept.datagrams()),
            None => Sent::default(),
        };
        self.refused.set(sent.refused);
        if !sent.refused {
            self.counters.lost(sent.lost);
        }
        self.origin.replace(Some(origin.clone()));
    }

    fn wake(&self) {
        if let Some(task) = self.task.borrow_mut().take() {
            task.wake();
        }
    }

    /// Passes answers on until the session ends. On `trial` the first answer ends it too, and
    /// `limit` counts from the start.
    fn run(
        &self,
        core: &Core,
        table: &Table,
        origin: &Datagrams,
        limit: Duration,
        trial: bool,
    ) -> impl Future<Output = End> {
        let mut watch = Deadline::default();
        watch.set(Some(if trial { limit } else { self.left(core, limit) }));
        poll_fn(move |cx| {
            let batch = &mut *core.datagrams.borrow_mut();
            let answer = |batch: &Batch, n| {
                self.used.set(core.clock.mono.get());
                count(&self.counters.bytes.to_client, batch.len(0..n));
                let sent = batch.pass_on(0..n, &table.socket, Some(&self.client));
                self.counters.lost(sent.lost);
            };
            loop {
                let received = match self.refused.take() {
                    true => Poll::Ready(Err(io::ErrorKind::ConnectionRefused.into())),
                    false => origin.poll_recv(cx, batch),
                };
                match received {
                    Poll::Ready(Ok(n)) => {
                        answer(batch, n);
                        if trial {
                            return Poll::Ready(End::Answered);
                        }
                        if n == BATCH {
                            cx.waker().wake_by_ref();
                            return Poll::Pending;
                        }
                    }
                    Poll::Ready(Err(_)) => {
                        let mut end = End::Refused;
                        while let n @ 1.. = origin.recv_rest(batch) {
                            answer(batch, n);
                            if trial {
                                end = End::Answered;
                            }
                        }
                        return Poll::Ready(end);
                    }
                    Poll::Pending => break,
                }
            }
            self.expect_wake(cx);
            let leaving = table.leaving.get();
            let limit = if leaving { limit.min(LEAVING) } else { limit };
            if leaving && watch.left().is_some_and(|left| left > limit) {
                watch.set(Some(limit));
            }
            while watch.poll_expired(cx).is_ready() {
                let left = self.left(core, limit);
                if trial || left.is_zero() {
                    return Poll::Ready(End::Quiet);
                }
                watch.set(Some(left));
            }
            Poll::Pending
        })
    }

    /// How much of `limit` is left since something last came from either side.
    fn left(&self, core: &Core, limit: Duration) -> Duration {
        // The clock counts whole seconds, so the last of them may have only begun.
        let quiet = core.clock.mono.get().saturating_sub(self.used.get() + 1);
        limit.saturating_sub(Duration::from_secs(quiet.into()))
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
        let task = &mut *self.task.borrow_mut();
        if !task.as_ref().is_some_and(|task| task.will_wake(cx.waker())) {
            *task = Some(cx.waker().clone());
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

    fn datagrams(&self) -> impl Iterator<Item = &[u8]> {
        let starts = std::iter::once(0).chain(self.ends.iter().copied());
        starts
            .zip(&self.ends)
            .map(|(start, &end)| &self.bytes[start..end])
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
