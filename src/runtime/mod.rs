mod arrivals;
pub(crate) mod control;
pub(crate) mod handover;
#[cfg(any(test, feature = "internals"))]
pub mod harness;
mod image;
pub(crate) mod reload;
pub(crate) mod slots;

use crate::StartError;
use crate::access;
use crate::acme;
use crate::auth::logins::Remembered;
use crate::cache::{Cache, CoreCache};
use crate::exchange::{ConnInfo, ExchangePool, Proto, Scheme};
use crate::files::catalog::Catalog;
use crate::forward::udp;
use crate::limit::Limiters;
use crate::log::{debug, warning};
use crate::metrics;
use crate::net::buf::BufPool;
use crate::net::listen::{self, Inherited, Listener, SocketKind};
use crate::net::quic::Endpoint;
use crate::net::splice::Pipes;
use crate::net::{Socket, Transport};
use crate::plan::{ListenerKey, ListenerKind, Plan, RegexId, ServerParams};
use crate::proxy::pool::Pools;
use crate::tls::{self, CertStore, TicketKeys};
use crate::upstream::Upstreams;
use arrivals::{Arrival, Arrivals, Seat, Since};
use std::cell::{Cell, RefCell};
use std::io;
use std::net::SocketAddr;
use std::os::fd::OwnedFd;
use std::pin::Pin;
use std::rc::{Rc, Weak};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{Notify, mpsc, oneshot};
use tokio::task::JoinHandle;

#[derive(Clone)]
pub(crate) struct Generation {
    pub plan: Arc<Plan>,
    pub upstreams: Arc<Upstreams>,
    pub limits: Arc<Limiters>,
    pub cache: Option<Arc<Cache>>,
    pub metrics: Option<(Arc<metrics::Layout>, Arc<metrics::Hub>)>,
    pub acme: Option<Arc<acme::Challenges>>,
    pub tls: Option<TlsState>,
    pub access: Arc<access::Files>,
}

impl Generation {
    #[cfg(any(test, feature = "internals"))]
    pub fn standalone(plan: Plan, tls: Option<TlsState>, access: Arc<access::Files>) -> Generation {
        let plan = Arc::new(plan);
        let upstreams = crate::upstream::Registry::new(1).build(&plan);
        let metrics = plan.metrics.then(|| {
            (
                metrics::Layout::build(&plan, &upstreams),
                metrics::Hub::new(allowed_cpus().len()),
            )
        });
        Generation {
            limits: Limiters::carry(&plan, None),
            cache: Cache::carry(&plan, None, &mut crate::cache::Left::default()),
            upstreams,
            metrics,
            acme: None,
            tls,
            access,
            plan,
        }
    }
}

#[derive(Clone)]
pub(crate) struct TlsState {
    pub certs: Arc<CertStore>,
    pub tickets: Arc<TicketKeys>,
}

pub(crate) struct CoreSnapshot {
    this: Weak<CoreSnapshot>,
    pub plan: Arc<Plan>,
    pub upstreams: Arc<Upstreams>,
    pub limits: Arc<Limiters>,
    pub cache: Option<Rc<CoreCache>>,
    pub metrics: Option<metrics::Counters>,
    pub acme: Option<Arc<acme::Challenges>>,
    pub tls: Option<Arc<rustls::ServerConfig>>,
    pub quic: Option<Arc<rustls::ServerConfig>>,
    pub access: Arc<access::Files>,
    tls_state: Option<TlsState>,
}

impl CoreSnapshot {
    fn new(
        generation: &Generation,
        previous: Option<&CoreSnapshot>,
        retired: &Rc<RefCell<metrics::Retired>>,
    ) -> Rc<CoreSnapshot> {
        let plan = generation.plan.clone();
        let same_tls = previous.filter(|p| {
            Arc::ptr_eq(&p.plan, &plan)
                && match (&p.tls_state, &generation.tls) {
                    (Some(a), Some(b)) => {
                        Arc::ptr_eq(&a.certs, &b.certs) && Arc::ptr_eq(&a.tickets, &b.tickets)
                    }
                    (None, None) => true,
                    _ => false,
                }
        });
        let (tls, quic) = match (same_tls, &generation.tls) {
            (Some(p), _) => (p.tls.clone(), p.quic.clone()),
            (None, None) => (None, None),
            (None, Some(state)) => {
                let has = |kind| plan.listeners.iter().any(|l| l.key.kind == kind);
                (
                    has(ListenerKind::Https)
                        .then(|| tls::server_config(state.certs.clone(), state.tickets.clone())),
                    has(ListenerKind::Quic).then(|| {
                        tls::quic_server_config(state.certs.clone(), state.tickets.clone())
                    }),
                )
            }
        };
        let same_cache = |cache: &Arc<Cache>| {
            let previous = previous.and_then(|p| p.cache.as_ref());
            previous.filter(|p| Arc::ptr_eq(&p.shared, cache)).cloned()
        };
        let cache = generation.cache.as_ref();
        let cache = cache.map(|cache| {
            same_cache(cache).unwrap_or_else(|| Rc::new(CoreCache::new(cache.clone())))
        });
        Rc::new_cyclic(|this| CoreSnapshot {
            this: this.clone(),
            plan,
            upstreams: generation.upstreams.clone(),
            limits: generation.limits.clone(),
            cache,
            metrics: generation.metrics.as_ref().map(|(layout, hub)| {
                metrics::Counters::new(layout.clone(), hub.clone(), retired.clone())
            }),
            acme: generation.acme.clone(),
            tls,
            quic,
            access: generation.access.clone(),
            tls_state: generation.tls.clone(),
        })
    }

    pub fn shared(&self) -> Rc<CoreSnapshot> {
        self.this.upgrade().expect("a borrowed snapshot is alive")
    }
}

pub(crate) struct RegexCaches {
    pub caches: Vec<regex_automata::meta::Cache>,
    generation: u64,
}

impl RegexCaches {
    pub fn for_plan(plan: &Plan) -> RegexCaches {
        RegexCaches {
            caches: plan.regexes.iter().map(|r| r.create_cache()).collect(),
            generation: plan.generation,
        }
    }
    pub fn get(&mut self, plan: &Plan, id: RegexId) -> &mut regex_automata::meta::Cache {
        if self.generation != plan.generation {
            *self = RegexCaches::for_plan(plan);
        }
        &mut self.caches[id.0 as usize]
    }
}

pub(crate) static START: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();

/// The same clock as `Instant` on every platform, so a span read with one agrees with the
/// other: `CLOCK_MONOTONIC` on Linux, `CLOCK_UPTIME_RAW` on macOS, where `CLOCK_MONOTONIC` is
/// frequency-adjusted to network time and drifts from `Instant` while the system clock is
/// being corrected.
pub(crate) fn monotonic_nanos() -> u64 {
    #[cfg(target_vendor = "apple")]
    const CLOCK: libc::clockid_t = libc::CLOCK_UPTIME_RAW;
    #[cfg(not(target_vendor = "apple"))]
    const CLOCK: libc::clockid_t = libc::CLOCK_MONOTONIC;
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `ts` is a valid, writable timespec; CLOCK is always available.
    unsafe { libc::clock_gettime(CLOCK, &mut ts) };
    (ts.tv_sec as u64)
        .wrapping_mul(1_000_000_000)
        .wrapping_add(ts.tv_nsec as u64)
}

pub(crate) struct Clock {
    pub unix: Cell<i64>,
    pub mono: Cell<u32>,
    pub http_date: RefCell<[u8; 29]>,
    anchor: Cell<(Duration, u64)>,
}

impl Clock {
    pub fn new() -> Clock {
        let clock = Clock {
            unix: Cell::new(0),
            mono: Cell::new(0),
            http_date: RefCell::new(*b"Thu, 01 Jan 1970 00:00:00 GMT"),
            anchor: Cell::new((Duration::ZERO, 0)),
        };
        clock.tick();
        clock
    }
    pub fn tick(&self) {
        let wall = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default();
        self.anchor.set((wall, monotonic_nanos()));
        let now = Instant::now();
        let start = *START.get_or_init(|| now);
        self.mono
            .set(now.saturating_duration_since(start).as_secs() as u32);
        let now = wall.as_secs() as i64;
        if now != self.unix.get() {
            self.unix.set(now);
            *self.http_date.borrow_mut() = imf_fixdate(now);
        }
    }
    /// How long ago it ticked last, which it does every second.
    pub fn since_tick(&self) -> Duration {
        Duration::from_nanos(monotonic_nanos().saturating_sub(self.anchor.get().1))
    }
    pub fn wall(&self, at: u64) -> Duration {
        let (wall, anchor) = self.anchor.get();
        wall + Duration::from_nanos(at.saturating_sub(anchor))
    }
}

pub(crate) fn civil(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

fn imf_fixdate(t: i64) -> [u8; 29] {
    const DAYS: [&[u8; 3]; 7] = [b"Thu", b"Fri", b"Sat", b"Sun", b"Mon", b"Tue", b"Wed"];
    const MONTHS: [&[u8; 3]; 12] = [
        b"Jan", b"Feb", b"Mar", b"Apr", b"May", b"Jun", b"Jul", b"Aug", b"Sep", b"Oct", b"Nov",
        b"Dec",
    ];
    let days = t.div_euclid(86_400);
    let secs = t.rem_euclid(86_400);
    let (year, month, day) = civil(days);

    let mut out = *b"Thu, 01 Jan 1970 00:00:00 GMT";
    out[..3].copy_from_slice(DAYS[days.rem_euclid(7) as usize]);
    let digits = |out: &mut [u8], value: i64| {
        let mut v = value;
        for slot in out.iter_mut().rev() {
            *slot = b'0' + (v % 10) as u8;
            v /= 10;
        }
    };
    digits(&mut out[5..7], day);
    out[8..11].copy_from_slice(MONTHS[(month - 1) as usize]);
    digits(&mut out[12..16], year);
    digits(&mut out[17..19], secs / 3600);
    digits(&mut out[20..22], secs / 60 % 60);
    digits(&mut out[23..25], secs % 60);
    out
}

struct Bound {
    key: ListenerKey,
    task: Option<JoinHandle<()>>,
    socket: OwnedFd,
    quic: Option<Endpoint>,
    udp: Option<Rc<udp::Table>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Hold {
    All,
    Quic,
    Nothing,
}

impl Hold {
    fn covers(self, kind: ListenerKind) -> bool {
        match self {
            Hold::All => true,
            Hold::Quic => kind == ListenerKind::Quic,
            Hold::Nothing => false,
        }
    }

    /// Whether a socket that nothing took yet may still be wanted.
    fn keeps(self, transport: SocketKind) -> bool {
        match self {
            Hold::All => true,
            Hold::Quic => transport == SocketKind::Udp,
            Hold::Nothing => false,
        }
    }
}

#[derive(Clone)]
pub(crate) struct Drain {
    pub deadline: Instant,
    pub idle_close: Instant,
    pub released: Option<Arc<OwnedFd>>,
}

impl Drain {
    pub fn stop(deadline: Instant) -> Drain {
        Drain {
            deadline,
            idle_close: Instant::now(),
            released: None,
        }
    }
}

#[derive(Debug)]
pub(crate) struct BindFailure {
    pub addr: SocketAddr,
    pub error: io::Error,
}

pub(crate) struct Core {
    this: Weak<Core>,
    pub index: usize,
    snapshot: RefCell<Rc<CoreSnapshot>>,
    pub regex: RefCell<RegexCaches>,
    pub catalog: RefCell<Catalog>,
    pub bufs: BufPool,
    pub exchanges: ExchangePool,
    pub crowd: Rc<crate::proto::h2::Crowd>,
    pub requests: slots::Slots,
    pub h3_requests: slots::Slots,
    pub h3_runners: crate::proto::h3::Runners,
    pub upstreams: Pools,
    pub logins: RefCell<Remembered>,
    pub clock: Clock,
    pub access: access::Writer,
    pub retired: Rc<RefCell<metrics::Retired>>,
    pub connections: metrics::ConnCounters,
    pub forwards: metrics::Forwards,
    pub pipes: Pipes,
    pub datagrams: RefCell<crate::net::Batch>,
    #[cfg(target_os = "linux")]
    pub parted: crate::net::udp::Parted,
    pub draining: Cell<bool>,
    drain_started: Notify,
    pub keep_alive: Cell<bool>,
    pub closing_idle: Cell<bool>,
    idle_close_started: Notify,
    arrivals: Arrivals,
    receiving: RefCell<Option<JoinHandle<()>>>,
    conns: Cell<usize>,
    rested: Cell<usize>,
    conns_closed: Notify,
    pub tunnels: handover::moving::Outbound,
    listeners: RefCell<Vec<Bound>>,
    hold: Cell<Hold>,
    inherited: RefCell<Vec<Inherited>>,
}

impl Core {
    fn new(arrivals: Arrivals, generation: &Generation) -> Rc<Core> {
        let retired = Rc::default();
        Rc::new_cyclic(|this| Core {
            this: this.clone(),
            index: arrivals.index(),
            snapshot: RefCell::new(CoreSnapshot::new(generation, None, &retired)),
            regex: RefCell::new(RegexCaches::for_plan(&generation.plan)),
            catalog: RefCell::default(),
            logins: RefCell::default(),
            bufs: BufPool::default(),
            exchanges: ExchangePool::default(),
            crowd: Rc::default(),
            requests: slots::Slots::default(),
            h3_requests: slots::Slots::default(),
            h3_runners: crate::proto::h3::Runners::default(),
            upstreams: Pools::default(),
            clock: Clock::new(),
            access: access::Writer::new(generation.access.clone()),
            retired,
            connections: metrics::ConnCounters::default(),
            forwards: metrics::Forwards::default(),
            pipes: Default::default(),
            datagrams: RefCell::default(),
            #[cfg(target_os = "linux")]
            parted: Default::default(),
            draining: Cell::new(false),
            rested: Cell::new(0),
            drain_started: Notify::new(),
            keep_alive: Cell::new(true),
            closing_idle: Cell::new(false),
            idle_close_started: Notify::new(),
            arrivals,
            receiving: RefCell::default(),
            conns: Cell::new(0),
            conns_closed: Notify::new(),
            tunnels: handover::moving::Outbound::default(),
            listeners: RefCell::default(),
            hold: Cell::new(Hold::Nothing),
            inherited: RefCell::default(),
        })
    }
    pub fn shared(&self) -> Rc<Core> {
        self.this
            .upgrade()
            .expect("a core is borrowed from its `Rc`")
    }
    pub fn snapshot(&self) -> Rc<CoreSnapshot> {
        self.snapshot.borrow().clone()
    }
    pub async fn install(self: &Rc<Self>, generation: &Generation) -> Vec<BindFailure> {
        let old = self.snapshot();
        let new = CoreSnapshot::new(generation, Some(&old), &self.retired);
        if !Arc::ptr_eq(&old.plan, &new.plan) {
            *self.regex.borrow_mut() = RegexCaches::for_plan(&new.plan);
            self.catalog.borrow_mut().retain_immutable();
            self.upstreams.reset_pools();
        }
        if !Arc::ptr_eq(&old.upstreams, &new.upstreams)
            && !(old.upstreams.origins().is_empty() && new.upstreams.origins().is_empty())
        {
            self.upstreams.adopt(&old.upstreams, &new.upstreams);
        }
        self.access.adopt(&new.access);
        *self.snapshot.borrow_mut() = new.clone();
        let is_new =
            |cache: &&Rc<CoreCache>| old.cache.as_ref().is_none_or(|old| !Rc::ptr_eq(old, cache));
        if let Some(cache) = new.cache.as_ref().filter(is_new) {
            tokio::task::spawn_local(keep(cache.clone()));
        }
        let failures = self.sync_listeners(&new).await;
        self.arrivals.installed(new.plan.generation);
        failures
    }
    async fn sync_listeners(self: &Rc<Self>, snap: &CoreSnapshot) -> Vec<BindFailure> {
        let hold = self.hold.get();
        let wanted = &snap.plan.listeners;
        let (kept, gone): (Vec<Bound>, Vec<Bound>) = self
            .listeners
            .take()
            .into_iter()
            .partition(|b| wanted.iter().any(|l| l.key == b.key));
        for b in kept.iter().chain(&gone) {
            if let Some(table) = &b.udp {
                let forward = snap.plan.udp_at(b.key.addr);
                let counters = forward.map(|(_, plan)| self.forwards.of(&plan.name));
                table.keep(counters.as_ref());
            }
        }
        // A forward gets each client's datagrams only once HTTP/3 has left its address.
        let left: Vec<Endpoint> = gone
            .iter()
            .filter(|b| snap.plan.udp_at(b.key.addr).is_some())
            .filter_map(|b| b.quic.clone())
            .collect();
        close(gone).await;
        let sockets: Vec<_> = left.iter().map(Endpoint::socket).collect();
        for endpoint in left {
            end(endpoint).await;
        }
        let _ = tokio::time::timeout(FREED_WITHIN, freed(&sockets)).await;
        let mut bound = kept;
        let mut failures = Vec::new();
        for spec in wanted.iter().filter(|l| !hold.covers(l.key.kind)) {
            let served = match bound.iter_mut().find(|b| b.key == spec.key) {
                Some(b) => self.serve(b, snap),
                None => self.listen(spec.key, snap).map(|b| bound.push(b)),
            };
            if let Err(error) = served {
                failures.push(BindFailure {
                    addr: spec.key.addr,
                    error,
                });
            }
        }
        *self.listeners.borrow_mut() = bound;
        self.inherited
            .borrow_mut()
            .retain(|socket| hold.keeps(socket.transport));
        failures
    }
    fn listen(self: &Rc<Self>, key: ListenerKey, snap: &CoreSnapshot) -> io::Result<Bound> {
        let inherited = {
            let mut sockets = self.inherited.borrow_mut();
            let found = sockets.iter().position(|socket| socket.serves(key));
            found.map(|at| sockets.swap_remove(at))
        };
        let fd = match inherited {
            Some(socket) => socket.adopt(key.kind)?,
            None => listen::bind(key.addr, key.kind)?,
        };
        let socket = fd.try_clone()?;
        match key.kind {
            ListenerKind::Http | ListenerKind::Https | ListenerKind::Tcp => Ok(Bound {
                key,
                task: Some(self.accept_on(Listener::new(key, fd)?)),
                socket,
                quic: None,
                udp: None,
            }),
            ListenerKind::Udp => {
                let table = Rc::new(udp::Table::new(fd, key)?);
                let task = tokio::task::spawn_local(table.clone().receive(self.clone()));
                Ok(Bound {
                    key,
                    task: Some(task),
                    socket,
                    quic: None,
                    udp: Some(table),
                })
            }
            ListenerKind::Quic => {
                let config = snap
                    .quic
                    .clone()
                    .ok_or_else(|| io::Error::other("QUIC listener without a TLS config"))?;
                let config = quic_config(config, &snap.plan.server)?;
                let endpoint = Endpoint::new(fd, config, u8::try_from(self.index).ok())?;
                let task =
                    tokio::task::spawn_local(quic_accept_loop(self.clone(), key, endpoint.clone()));
                Ok(Bound {
                    key,
                    task: Some(task),
                    socket,
                    quic: Some(endpoint),
                    udp: None,
                })
            }
        }
    }
    fn serve(self: &Rc<Self>, bound: &mut Bound, snap: &CoreSnapshot) -> io::Result<()> {
        if let Some(endpoint) = &bound.quic {
            if let Some(config) = &snap.quic {
                let config = quic_config(config.clone(), &snap.plan.server)?;
                endpoint.set_server_config(Some(config));
            }
            return Ok(());
        }
        if bound.task.is_some() {
            return Ok(());
        }
        bound.task = Some(match &bound.udp {
            Some(table) => tokio::task::spawn_local(table.clone().receive(self.clone())),
            None => {
                let socket = listen::tuned(bound.socket.try_clone()?, bound.key.kind)?;
                self.accept_on(Listener::new(bound.key, socket)?)
            }
        });
        Ok(())
    }
    fn accept_on(self: &Rc<Self>, listener: Listener) -> JoinHandle<()> {
        tokio::task::spawn_local(accept_loop(self.clone(), listener))
    }
    /// Serves a connection that is to stay on this core.
    fn take(self: &Rc<Self>, arrival: Arrival) {
        let Arrival { key, sock, remote } = arrival;
        let since = Some(self.arrivals.arrived());
        self.opened(key);
        let core = self.clone();
        let scheme = match key.kind {
            ListenerKind::Tcp => {
                let conn = ConnGuard { core, key, since };
                let Some(sock) = self.registered(sock, remote) else {
                    return;
                };
                tokio::task::spawn_local(crate::forward::tcp::serve(conn, sock, remote));
                return;
            }
            ListenerKind::Https => Scheme::Https,
            _ => Scheme::Http,
        };
        let info = ConnInfo {
            remote,
            scheme,
            proto: Proto::H1,
            listener: key,
        };
        let conn = Accepted { core, info, since };
        let Some(sock) = self.registered(sock, remote) else {
            return;
        };
        match scheme {
            Scheme::Http => tokio::task::spawn_local(cleartext(conn, sock)),
            Scheme::Https => tokio::task::spawn_local(tls(conn, sock)),
        };
    }
    fn registered(&self, sock: OwnedFd, remote: SocketAddr) -> Option<Socket> {
        let sock = Socket::from_fd(sock);
        sock.inspect_err(|e| warning!("core {}: a connection of {remote}: {e}", self.index))
            .ok()
    }
    async fn pause(self: &Rc<Self>) {
        self.keep_alive.set(false);
        let accepting: Vec<JoinHandle<()>> = self
            .listeners
            .borrow_mut()
            .iter_mut()
            .filter_map(|bound| match &bound.quic {
                Some(endpoint) => {
                    endpoint.set_server_config(None);
                    None
                }
                None => bound.task.take(),
            })
            .collect();
        for task in accepting {
            task.abort();
            let _ = task.await;
        }
        for bound in &*self.listeners.borrow() {
            if let Some(table) = &bound.udp {
                table.rest(self);
            }
        }
    }
    async fn resume(self: &Rc<Self>) -> Vec<BindFailure> {
        self.keep_alive.set(true);
        self.sync_listeners(&self.snapshot()).await
    }
    async fn release(self: &Rc<Self>, hold: Hold) -> Vec<BindFailure> {
        self.hold.set(hold);
        self.sync_listeners(&self.snapshot()).await
    }
    fn sockets(&self) -> Vec<Inherited> {
        let listeners = self.listeners.borrow();
        let served = listeners.iter().map(|bound| {
            (
                SocketKind::of(bound.key.kind),
                bound.key.addr,
                &bound.socket,
            )
        });
        let inherited = self.inherited.borrow();
        let held = inherited.iter().map(|s| (s.transport, s.addr, &s.fd));
        served
            .chain(held)
            .filter_map(|(transport, addr, fd)| {
                Some(Inherited {
                    transport,
                    addr,
                    fd: fd.try_clone().ok()?,
                })
            })
            .collect()
    }
    pub async fn until_drain(&self) {
        if !self.draining.get() {
            self.drain_started.notified().await;
        }
    }
    pub(crate) fn rested(&self) {
        self.rested.set(self.rested.get() + 1);
    }
    /// mimalloc gives a page back a second after it emptied, but only from a later call into the
    /// allocator. A core that has gone quiet, such as one holding nothing but idle keep-alive
    /// connections after a burst of handshakes, makes no later call, and the pages the burst freed
    /// stay resident. So the core collects each tick. After its pools released buffers or its
    /// connections rested it collects at once, without the delay, because those pages are known to
    /// be unused.
    fn release_unused(&self) {
        #[cfg(target_os = "linux")]
        self.parted.trim();
        let released = self.bufs.trim()
            + crate::net::trim_pools()
            + self.exchanges.trim()
            + self.requests.trim()
            + self.h3_requests.trim()
            + self.h3_runners.trim()
            + crate::proto::h2::trim_tasks()
            + self.pipes.trim()
            + self.rested.replace(0);
        // SAFETY: `mi_collect` only frees and purges this thread's allocator state.
        unsafe { libmimalloc_sys::mi_collect(released > 0) };
    }
    pub async fn until_idle_close(&self) {
        if !self.closing_idle.get() {
            self.idle_close_started.notified().await;
        }
    }
    fn close_idle(&self) {
        self.closing_idle.set(true);
        self.idle_close_started.notify_waiters();
    }
    pub(crate) fn track(self: &Rc<Self>, key: ListenerKey) -> ConnGuard {
        self.opened(key);
        ConnGuard {
            core: self.clone(),
            key,
            since: None,
        }
    }
    #[cfg(any(test, feature = "internals"))]
    pub(crate) fn accept(self: &Rc<Self>, info: ConnInfo) -> Accepted {
        self.opened(info.listener);
        Accepted {
            core: self.clone(),
            info,
            since: None,
        }
    }
    pub(crate) fn opened(&self, key: ListenerKey) {
        self.connections.accepted(key);
        self.conns.set(self.conns.get() + 1);
    }
    pub(crate) fn closed(&self, key: ListenerKey) {
        self.connections.closed(key);
        let left = self.conns.get() - 1;
        self.conns.set(left);
        if left == 0 && self.draining.get() {
            self.conns_closed.notify_one();
        }
    }
    async fn drain(self: &Rc<Self>, drain: Drain) {
        self.draining.set(true);
        self.keep_alive.set(false);
        self.drain_started.notify_waiters();
        if drain.idle_close <= Instant::now() {
            self.close_idle();
        }
        let listeners = self.listeners.take();
        let endpoints: Vec<Endpoint> = listeners.iter().filter_map(|b| b.quic.clone()).collect();
        let tables: Vec<_> = listeners.iter().filter_map(|b| b.udp.clone()).collect();
        for table in &tables {
            table.leave(self);
        }
        close(listeners).await;
        let receiving = self.receiving.take();
        if let Some(receiving) = receiving {
            let _ = receiving.await;
        }
        for table in tables {
            table.rest(self);
        }
        let deadline = tokio::time::Instant::from_std(drain.deadline);
        let idle_close = tokio::time::Instant::from_std(drain.idle_close);
        let connections = async {
            while self.conns.get() > 0 {
                tokio::select! {
                    closed = tokio::time::timeout_at(deadline, self.conns_closed.notified()) => {
                        if closed.is_err() {
                            warning!(
                                "core {}: {} connections cut at the shutdown deadline",
                                self.index,
                                self.conns.get()
                            );
                            break;
                        }
                    }
                    () = tokio::time::sleep_until(idle_close), if !self.closing_idle.get() => {
                        self.close_idle();
                    }
                }
            }
        };
        // The connections' closing packets go out while their endpoints still run. At the
        // deadline the connections still open are closed rather than dropped, so their clients
        // learn at once instead of after their idle timeout.
        let datagrams = async {
            let mut sockets = Vec::with_capacity(endpoints.len());
            for endpoint in endpoints {
                sockets.push(endpoint.socket());
                let idle = tokio::time::timeout_at(deadline, endpoint.wait_idle()).await;
                if idle.is_err() {
                    end(endpoint).await;
                }
            }
            if let Some(released) = drain.released {
                let _ = tokio::time::timeout_at(deadline + CLOSE_GRACE, freed(&sockets)).await;
                drop(released);
            }
        };
        tokio::join!(connections, datagrams);
    }
}

/// The HTTP/3 application error code of a connection closed without an error (RFC 9114
/// section 8.1).
const H3_NO_ERROR: quinn_proto::VarInt = quinn_proto::VarInt::from_u32(0x100);

const CLOSE_GRACE: Duration = Duration::from_millis(100);

/// How long a reload waits for the sockets of endpoints that it has ended.
const FREED_WITHIN: Duration = Duration::from_secs(1);

fn quic_config(
    config: Arc<rustls::ServerConfig>,
    server: &ServerParams,
) -> io::Result<quinn_proto::ServerConfig> {
    let crypto =
        crate::net::quic::ServerTls::new(config).map_err(|e| io::Error::other(e.to_string()))?;
    let mut config = quinn_proto::ServerConfig::with_crypto(Arc::new(crypto));
    config
        .max_incoming(crate::net::listen::BACKLOG as usize)
        .transport_config(crate::proto::h3::transport(server));
    Ok(config)
}

async fn close(listeners: Vec<Bound>) {
    for b in listeners {
        if let Some(endpoint) = &b.quic {
            endpoint.set_server_config(None);
        }
        if let Some(task) = b.task {
            task.abort();
            let _ = task.await;
        }
    }
}

/// Ends an HTTP/3 endpoint and its connections, whose clients are told while it still runs.
async fn end(endpoint: Endpoint) {
    endpoint.close(H3_NO_ERROR, b"");
    let _ = tokio::time::timeout(CLOSE_GRACE, endpoint.wait_idle()).await;
    endpoint.stop();
}

/// An endpoint's driver stops reading the next time it runs, and its socket goes with the tasks of
/// its connections.
async fn freed(sockets: &[Weak<crate::net::quic::Socket>]) {
    while sockets.iter().any(|socket| socket.strong_count() > 0) {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
}

async fn quic_accept_loop(core: Rc<Core>, key: ListenerKey, endpoint: Endpoint) {
    while let Some(incoming) = endpoint.accept().await {
        let guard = core.track(key);
        tokio::task::spawn_local(crate::proto::h3::serve(core.clone(), incoming, key, guard));
    }
}

pub(crate) struct ConnGuard {
    pub core: Rc<Core>,
    pub key: ListenerKey,
    since: Option<Since>,
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.core.closed(self.key);
        if let Some(since) = self.since {
            self.core.arrivals.left(since);
        }
    }
}

pub(crate) struct Accepted {
    pub core: Rc<Core>,
    pub info: ConnInfo,
    since: Option<Since>,
}

impl Drop for Accepted {
    fn drop(&mut self) {
        self.core.closed(self.info.listener);
        if let Some(since) = self.since {
            self.core.arrivals.left(since);
        }
    }
}

pub(crate) enum ToCore {
    Install(Arc<Generation>, oneshot::Sender<Vec<BindFailure>>),
    Release(Hold, oneshot::Sender<Vec<BindFailure>>),
    Sockets(oneshot::Sender<Vec<Inherited>>),
    Pause(oneshot::Sender<()>),
    Resume(oneshot::Sender<Vec<BindFailure>>),
    Tunnels(OwnedFd),
    Drain(Drain, Option<OwnedFd>),
}

pub(crate) struct Worker {
    pub thread: std::thread::JoinHandle<()>,
    pub tx: mpsc::UnboundedSender<ToCore>,
}

#[cfg(test)]
pub(crate) fn spawn_workers(
    cpus: &[usize],
    initial: Arc<Generation>,
) -> Result<Vec<Worker>, StartError> {
    spawn_workers_with(cpus, initial, Vec::new(), Hold::Nothing)
}

pub(crate) fn spawn_workers_with(
    cpus: &[usize],
    initial: Arc<Generation>,
    inherited: Vec<Inherited>,
    hold: Hold,
) -> Result<Vec<Worker>, StartError> {
    let mut shares = deal(inherited, cpus.len()).into_iter();
    let (ready_tx, ready_rx) = std::sync::mpsc::channel();
    let mut workers = Vec::with_capacity(cpus.len());
    let mut failure = None;
    let seats = arrivals::seats(cpus.len(), initial.plan.generation);
    for (seat, &cpu) in seats.into_iter().zip(cpus) {
        let (tx, rx) = mpsc::unbounded_channel();
        let initial = initial.clone();
        let ready = ready_tx.clone();
        let inherited = shares.next().unwrap_or_default();
        let spawned = std::thread::Builder::new()
            .name(format!("upstreamer-core-{}", seat.index()))
            .spawn(move || worker_main(seat, cpu, rx, initial, inherited, hold, ready));
        match spawned {
            Ok(thread) => workers.push(Worker { thread, tx }),
            Err(e) => {
                failure = Some(StartError::Runtime(e));
                break;
            }
        }
    }
    drop(ready_tx);
    for _ in 0..workers.len() {
        let result = ready_rx.recv().unwrap_or_else(|_| {
            Err(StartError::Runtime(io::Error::other(
                "a core stopped during startup",
            )))
        });
        if let Err(e) = result {
            failure.get_or_insert(e);
        }
    }
    match failure {
        None => Ok(workers),
        Some(e) => {
            stop(workers, Instant::now());
            Err(e)
        }
    }
}

/// One share of `sockets` per core: the sockets of one address go to different cores, in
/// order, and those beyond the core count are closed (what is queued on them moves to the
/// address's other sockets where `net.ipv4.tcp_migrate_req` is on).
fn deal(sockets: Vec<Inherited>, cores: usize) -> Vec<Vec<Inherited>> {
    let mut shares: Vec<Vec<Inherited>> = (0..cores).map(|_| Vec::new()).collect();
    let mut dealt: Vec<(SocketKind, SocketAddr, usize)> = Vec::new();
    for socket in sockets {
        let key = (socket.transport, socket.addr);
        let at = match dealt.iter().position(|(t, a, _)| (*t, *a) == key) {
            Some(at) => at,
            None => {
                dealt.push((key.0, key.1, 0));
                dealt.len() - 1
            }
        };
        let next = dealt[at].2;
        dealt[at].2 += 1;
        if let Some(share) = shares.get_mut(next) {
            share.push(socket);
        }
    }
    shares
}

pub(crate) fn stop(workers: Vec<Worker>, deadline: Instant) {
    retire(workers, Drain::stop(deadline));
}

pub(crate) fn retire(workers: Vec<Worker>, drain: Drain) {
    start_drain(&workers, drain, Vec::new());
    join(workers);
}

pub(crate) fn start_drain(workers: &[Worker], drain: Drain, tunnels: Vec<OwnedFd>) {
    let mut tunnels = tunnels.into_iter();
    for w in workers {
        let _ = w.tx.send(ToCore::Drain(drain.clone(), tunnels.next()));
    }
}

pub(crate) fn join(workers: Vec<Worker>) {
    for w in workers {
        let _ = w.thread.join();
    }
}

fn worker_main(
    seat: Seat,
    cpu: usize,
    rx: mpsc::UnboundedReceiver<ToCore>,
    initial: Arc<Generation>,
    inherited: Vec<Inherited>,
    hold: Hold,
    ready: std::sync::mpsc::Sender<Result<(), StartError>>,
) {
    let index = seat.index();
    if let Err(e) = pin(cpu) {
        warning!("core {index}: cannot pin to cpu {cpu}: {e}");
    }
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(e) => {
            let _ = ready.send(Err(StartError::Runtime(e)));
            return;
        }
    };
    #[cfg(target_os = "epitaph")]
    let queue = crate::net::queue::open(index, crate::net::queue::POOL);
    let local = tokio::task::LocalSet::new();
    #[cfg(target_os = "epitaph")]
    if queue.is_some() {
        local.spawn_local(crate::net::queue::drive());
    }
    local.block_on(&runtime, async move {
        let (arrivals, inbox) = seat.take();
        let core = Core::new(arrivals, &initial);
        // The thread's own pools exist from the start: their first use registers their
        // destructors, which allocates, and the tick that trims them must not be that use.
        crate::net::trim_pools();
        crate::proto::h2::trim_tasks();
        core.hold.set(hold);
        core.inherited.replace(inherited);
        if let Some(f) = core
            .sync_listeners(&core.snapshot())
            .await
            .into_iter()
            .next()
        {
            let _ = ready.send(Err(StartError::Bind {
                addr: f.addr,
                error: f.error,
            }));
            return;
        }
        drop(initial);
        let _ = ready.send(Ok(()));
        tokio::task::spawn_local(tick(core.clone()));
        tokio::task::spawn_local(sweep(core.clone()));
        tokio::task::spawn_local(crate::upstream::health::probe_loop(core.clone()));
        if let Some(cache) = &core.snapshot().cache {
            tokio::task::spawn_local(keep(cache.clone()));
        }
        let receiving = tokio::task::spawn_local(receive(core.clone(), inbox));
        core.receiving.replace(Some(receiving));
        let ended = Rc::new(Ended::default());
        tokio::task::spawn_local(control(core, rx, ended.clone()));
        ended.wait().await;
    });
}

async fn keep(cache: Rc<CoreCache>) {
    cache.local.keep().await;
}

#[derive(Default)]
struct Ended {
    done: Cell<bool>,
    waiter: RefCell<Option<std::task::Waker>>,
}

impl Ended {
    fn set(&self) {
        self.done.set(true);
        if let Some(waker) = self.waiter.borrow_mut().take() {
            waker.wake();
        }
    }

    fn wait(&self) -> impl Future<Output = ()> + '_ {
        std::future::poll_fn(|cx| {
            if self.done.get() {
                return std::task::Poll::Ready(());
            }
            let mut waiter = self.waiter.borrow_mut();
            if !waiter.as_ref().is_some_and(|w| w.will_wake(cx.waker())) {
                *waiter = Some(cx.waker().clone());
            }
            std::task::Poll::Pending
        })
    }
}

async fn control(core: Rc<Core>, mut rx: mpsc::UnboundedReceiver<ToCore>, ended: Rc<Ended>) {
    struct EndOnDrop(Rc<Ended>);
    impl Drop for EndOnDrop {
        fn drop(&mut self) {
            self.0.set();
        }
    }
    let _end = EndOnDrop(ended);
    let index = core.index;
    while let Some(msg) = rx.recv().await {
        match msg {
            ToCore::Install(generation, done) => {
                let _ = done.send(core.install(&generation).await);
            }
            ToCore::Release(hold, done) => {
                let _ = done.send(core.release(hold).await);
            }
            ToCore::Sockets(done) => {
                let _ = done.send(core.sockets());
            }
            ToCore::Pause(done) => {
                core.pause().await;
                let _ = done.send(());
            }
            ToCore::Resume(done) => {
                let _ = done.send(core.resume().await);
            }
            ToCore::Tunnels(channel) => {
                tokio::task::spawn_local(handover::moving::receive(core.clone(), channel));
            }
            ToCore::Drain(drain, tunnels) => {
                if let Some(channel) = tunnels {
                    match handover::channel::Channel::new(channel) {
                        Ok(channel) => core.tunnels.open(channel),
                        Err(e) => {
                            warning!("core {index}: no tunnel moves to the successor: {e}");
                        }
                    }
                }
                core.drain(drain).await;
                break;
            }
        }
    }
}

#[cfg(target_os = "epitaph")]
fn pin(cpu: usize) -> io::Result<()> {
    // SAFETY: a zeroed cpu_set_t is the empty set; the size passed is the set's.
    unsafe {
        let mut set: libc::cpu_set_t = std::mem::zeroed();
        libc::CPU_SET(cpu, &mut set);
        if libc::sched_setaffinity(0, size_of::<libc::cpu_set_t>(), &set) != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Linux leads a thread away from a CPU that another program keeps busy, if it may.
#[cfg(not(target_os = "epitaph"))]
fn pin(_cpu: usize) -> io::Result<()> {
    Ok(())
}

pub(crate) fn allowed_cpus() -> Vec<usize> {
    #[cfg(any(target_os = "linux", target_os = "epitaph"))]
    {
        // SAFETY: sched_getaffinity fills the set whose size is passed.
        unsafe {
            let mut set: libc::cpu_set_t = std::mem::zeroed();
            if libc::sched_getaffinity(0, size_of::<libc::cpu_set_t>(), &mut set) == 0 {
                let cpus: Vec<usize> = (0..libc::CPU_SETSIZE as usize)
                    .filter(|&c| libc::CPU_ISSET(c, &set))
                    .collect();
                if !cpus.is_empty() {
                    return cpus;
                }
            }
        }
    }
    let n = std::thread::available_parallelism().map_or(1, |n| n.get());
    (0..n).collect()
}

pub(crate) const TICK: Duration = Duration::from_secs(1);

async fn tick(core: Rc<Core>) {
    let mut every = tokio::time::interval(TICK);
    every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        every.tick().await;
        core.clock.tick();
        core.arrivals.tick();
        core.crowd.tick();
        core.release_unused();
        core.access.flush();
        let dropped = core.access.take_dropped();
        if dropped > 0 {
            warning!("core {}: {dropped} access log lines dropped", core.index);
        }
        if core.snapshot().metrics.is_some() {
            metrics::publish(&core);
        }
    }
}

const CLOSES_PER_TURN: usize = 32;

async fn sweep(core: Rc<Core>) {
    let mut every = tokio::time::interval(Duration::from_secs(5));
    every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        every.tick().await;
        let snap = core.snapshot();
        if !snap.upstreams.origins().is_empty() {
            let mut swept = core.upstreams.sweep(&snap.upstreams, Instant::now());
            while !swept.is_empty() {
                swept.truncate(swept.len().saturating_sub(CLOSES_PER_TURN));
                tokio::task::yield_now().await;
            }
        }
    }
}

async fn next_turn() {
    tokio::task::yield_now().await;
}

async fn accepted(core: &Core, listener: &Listener) -> Arrival {
    let key = listener.key;
    loop {
        match listener.accept(Ok).await {
            Ok((sock, remote)) => return Arrival { key, sock, remote },
            Err(e) if out_of_resources(&e) => {
                if core.upstreams.shed() {
                    continue;
                }
                warning!("core {}: accept on {}: {e}", core.index, key.addr);
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            Err(e) => debug!("core {}: accept on {}: {e}", core.index, key.addr),
        }
    }
}

/// How many connections a core accepts before every other ready task has its turn.
///
/// If it is one, each of many that come together waits while all before it are served once more.
/// If it is large, a core that gets more than it can serve has ever more of them unanswered. A TLS
/// handshake takes a core as long as some twenty requests.
const fn at_once(kind: ListenerKind) -> usize {
    match kind {
        ListenerKind::Https => 4,
        _ => 16,
    }
}

async fn accept_loop(core: Rc<Core>, listener: Listener) {
    loop {
        for _ in 0..at_once(listener.key.kind) {
            let arrival = accepted(&core, &listener).await;
            if let Some(arrival) = core.arrivals.deal(arrival) {
                core.take(arrival);
            }
        }
        next_turn().await;
    }
}

/// Serves what other cores give this one, until it drains and has served what they gave before.
async fn receive(core: Rc<Core>, mut inbox: mpsc::UnboundedReceiver<Arrival>) {
    let mut taken = 0;
    loop {
        if core.draining.get() {
            inbox.close();
        }
        let next = tokio::select! {
            next = inbox.recv() => next,
            () = core.until_drain(), if !core.draining.get() => continue,
        };
        let Some(arrival) = next else {
            return;
        };
        taken += 1;
        let pause = taken >= at_once(arrival.key.kind);
        core.take(arrival);
        if pause {
            taken = 0;
            next_turn().await;
        }
    }
}

pub(crate) fn out_of_resources(e: &io::Error) -> bool {
    matches!(
        e.raw_os_error(),
        Some(libc::EMFILE | libc::ENFILE | libc::ENOBUFS | libc::ENOMEM)
    )
}

fn cleartext(conn: Accepted, sock: Socket) -> impl Future<Output = ()> {
    crate::proto::h1::server::serve(conn, Transport::Plain(sock))
}

fn tls(conn: Accepted, sock: Socket) -> impl Future<Output = ()> {
    tls_connection(Box::pin(handshake(conn, sock)))
}

#[expect(
    clippy::manual_async_fn,
    reason = "an async fn keeps a second copy of its arguments in its state"
)]
fn tls_connection(
    handshake: Pin<Box<impl Future<Output = Option<(Accepted, Transport, Proto)>>>>,
) -> impl Future<Output = ()> {
    async move {
        let Some((conn, io, proto)) = handshake.await else {
            return;
        };
        match proto {
            Proto::H2 => {
                let info = ConnInfo {
                    proto: Proto::H2,
                    ..conn.info
                };
                Box::pin(crate::proto::h2::serve(conn.core.clone(), io, info)).await;
                drop(conn);
            }
            _ => crate::proto::h1::server::serve(conn, io).await,
        }
    }
}

async fn handshake(conn: Accepted, sock: Socket) -> Option<(Accepted, Transport, Proto)> {
    let (config, timeout) = {
        let snap = conn.core.snapshot();
        (snap.tls.clone()?, snap.plan.server.header_timeout)
    };
    let accepted = tls::accept_within(sock, config, timeout).await;
    let core = &conn.core;
    if let Err(e) = &accepted {
        debug!("core {}: TLS from {}: {e:?}", core.index, conn.info.remote);
    }
    core.connections
        .handshake(conn.info.listener, accepted.is_ok());
    let (io, proto) = accepted.ok()?;
    Some((conn, io, proto))
}

#[cfg(test)]
pub(crate) mod testing {

    use super::*;
    use std::alloc::{GlobalAlloc, Layout, System};
    use std::io::{Read, Write};
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::{Mutex, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};

    struct Counting;

    thread_local! {
        static ALLOCS: Cell<u64> = const { Cell::new(0) };
        static ALLOC_BYTES: Cell<u64> = const { Cell::new(0) };
    }

    fn count(size: usize) {
        let _ = ALLOCS.try_with(|c| c.set(c.get() + 1));
        let _ = ALLOC_BYTES.try_with(|c| c.set(c.get() + size as u64));
    }

    // SAFETY: forwards to the system allocator; the counters are const thread-locals without
    // a destructor, so touching them never allocates.
    unsafe impl GlobalAlloc for Counting {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            count(layout.size());
            unsafe { System.alloc(layout) }
        }
        unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
            count(layout.size());
            unsafe { System.alloc_zeroed(layout) }
        }
        unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
            count(new_size);
            unsafe { System.realloc(ptr, layout, new_size) }
        }
        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            unsafe { System.dealloc(ptr, layout) }
        }
    }

    #[global_allocator]
    static GLOBAL: Counting = Counting;

    pub fn thread_allocations() -> u64 {
        ALLOCS.with(Cell::get)
    }

    pub fn thread_allocated_bytes() -> u64 {
        ALLOC_BYTES.with(Cell::get)
    }

    static DISRUPTION: RwLock<()> = RwLock::new(());

    pub fn counted_section() -> RwLockReadGuard<'static, ()> {
        DISRUPTION.read().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn counted_section_after(settle: impl FnOnce()) -> RwLockReadGuard<'static, ()> {
        let guard = counted_section();
        settle();
        guard
    }

    pub fn disruptive_section() -> RwLockWriteGuard<'static, ()> {
        DISRUPTION.write().unwrap_or_else(PoisonError::into_inner)
    }

    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct Served {
        pub requests: u64,
        pub allocations: u64,
        pub allocated_bytes: u64,
        pub log_writes: u64,
        pub lent: usize,
    }

    static SERVED: Mutex<Vec<(u16, usize, Served)>> = Mutex::new(Vec::new());

    pub fn observe(core: &Core, info: &ConnInfo) {
        let allocations = thread_allocations();
        let allocated_bytes = thread_allocated_bytes();
        let log_writes = core.access.writes();
        let lent = crate::net::buf::lent_out();
        let mut all = SERVED.lock().unwrap();
        let key = (info.listener.addr.port(), core.index);
        match all.iter_mut().find(|(port, core, _)| (*port, *core) == key) {
            Some((_, _, served)) => {
                served.requests += 1;
                served.allocations = allocations;
                served.allocated_bytes = allocated_bytes;
                served.log_writes = log_writes;
                served.lent = lent;
            }
            None => all.push((
                key.0,
                key.1,
                Served {
                    requests: 1,
                    allocations,
                    allocated_bytes,
                    log_writes,
                    lent,
                },
            )),
        }
    }

    pub fn served(port: u16, core: usize) -> Served {
        let all = SERVED.lock().unwrap();
        all.iter()
            .find(|(p, c, _)| (*p, *c) == (port, core))
            .map_or_else(Served::default, |(_, _, served)| *served)
    }

    pub fn plan(generation: u64, addrs: &[SocketAddr]) -> Plan {
        plan_from(
            generation,
            &serde_json::json!({
                "version": 1,
                "listen": { "http": addrs, "https": [] },
                "sites": [{
                    "name": "test",
                    "hosts": ["*"],
                    "routes": [{ "respond": { "body": format!("gen={generation:06}\n") } }],
                }],
            }),
        )
    }

    pub fn plan_from(generation: u64, config: &serde_json::Value) -> Plan {
        let config =
            crate::config::parse_config(crate::config::Format::Json, config.to_string().as_bytes())
                .unwrap_or_else(|e| panic!("{}: {}", e.pointer, e.message))
                .value;
        let sources = crate::plan::compile::FileSystem;
        match crate::plan::compile::compile(&config, &sources, generation) {
            Ok((plan, _)) => plan,
            Err(diagnostics) => panic!("{diagnostics:?}"),
        }
    }

    pub fn core(generation: &Generation) -> Rc<Core> {
        Core::new(Arrivals::alone(generation.plan.generation), generation)
    }

    pub fn generation(generation: u64, addrs: &[SocketAddr]) -> Arc<Generation> {
        Arc::new(Generation::standalone(
            plan(generation, addrs),
            None,
            Arc::default(),
        ))
    }

    pub fn origin(response: &'static [u8]) -> SocketAddr {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { return };
                std::thread::spawn(move || {
                    let mut buf = [0u8; 4096];
                    let mut pending = Vec::new();
                    loop {
                        match stream.read(&mut buf) {
                            Ok(0) | Err(_) => return,
                            Ok(n) => pending.extend_from_slice(&buf[..n]),
                        }
                        while let Some(end) = memchr::memmem::find(&pending, b"\r\n\r\n") {
                            pending.drain(..end + 4);
                            if stream.write_all(response).is_err() {
                                return;
                            }
                        }
                    }
                });
            }
        });
        addr
    }

    /// An address that nobody listens on. Its port is below those that a system gives to a
    /// connection, so none of another test takes it before a server of this one does.
    pub fn free_addr() -> SocketAddr {
        const PORTS: u32 = 20_000;
        static GIVEN: AtomicU32 = AtomicU32::new(0);
        loop {
            let at = std::process::id().wrapping_mul(641);
            let at = at.wrapping_add(GIVEN.fetch_add(1, Ordering::Relaxed));
            let addr = SocketAddr::from(([127, 0, 0, 1], (10_000 + at % PORTS) as u16));
            if std::net::TcpListener::bind(addr).is_ok() {
                return addr;
            }
        }
    }

    pub fn read_response(conn: &mut impl Read) -> io::Result<(String, Vec<u8>)> {
        let mut bytes = Vec::new();
        let mut chunk = [0u8; 4096];
        let head_len = loop {
            if let Some(i) = memchr::memmem::find(&bytes, b"\r\n\r\n") {
                break i + 4;
            }
            match conn.read(&mut chunk) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
                Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
                Ok(n) => bytes.extend_from_slice(&chunk[..n]),
            }
        };
        let mut body = bytes.split_off(head_len);
        let head = String::from_utf8(bytes).expect("an ASCII head");
        let length = head
            .lines()
            .find_map(|l| l.strip_prefix("content-length: "))
            .map_or(0, |v| v.parse().expect("a length"));
        assert!(body.len() <= length, "bytes after the response: {body:?}");
        let have = body.len();
        body.resize(length, 0);
        conn.read_exact(&mut body[have..])?;
        Ok((head, body))
    }

    pub fn get(conn: &mut std::net::TcpStream) -> io::Result<u64> {
        conn.write_all(b"GET / HTTP/1.1\r\nHost: test\r\n\r\n")?;
        let (head, body) = read_response(conn)?;
        assert!(head.starts_with("HTTP/1.1 200 OK\r\n"), "{head}");
        let body = std::str::from_utf8(&body).unwrap();
        Ok(body[4..10].parse().unwrap())
    }

    pub fn connect(addr: SocketAddr) -> std::net::TcpStream {
        let conn = std::net::TcpStream::connect(addr).unwrap();
        conn.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        conn
    }

    /// Whether a socket of this process listens on TCP `addr`: a stream socket bound to it
    /// without a peer (accepted connections have one). A connect cannot tell: with
    /// `SO_REUSEPORT`, any process of the same user (another test binary, say) may listen on
    /// the same port and accept it.
    pub fn listening_here(addr: SocketAddr) -> bool {
        let address = |fd, call: unsafe extern "C" fn(_, _, _) -> _| {
            // SAFETY: `try_init` hands a zeroed storage and its length to the call; a closed
            // fd only fails.
            unsafe {
                socket2::SockAddr::try_init(|storage, len| {
                    if call(fd, storage.cast(), len) == 0 {
                        Ok(())
                    } else {
                        Err(io::Error::last_os_error())
                    }
                })
            }
            .ok()
            .and_then(|(_, a)| a.as_socket())
        };
        // SAFETY: getdtablesize has no preconditions.
        let max = unsafe { libc::getdtablesize() };
        (0..max).any(|fd| {
            let mut kind: libc::c_int = 0;
            let mut len = size_of::<libc::c_int>() as libc::socklen_t;
            // SAFETY: the option buffer and its length match; a closed fd only fails.
            let stream = unsafe {
                libc::getsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_TYPE,
                    (&raw mut kind).cast(),
                    &mut len,
                )
            } == 0
                && kind == libc::SOCK_STREAM;
            stream
                && address(fd, libc::getsockname) == Some(addr)
                && address(fd, libc::getpeername).is_none()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::testing::*;
    use super::*;

    fn output_size<A, B, R>(_: fn(A, B) -> R) -> usize {
        size_of::<R>()
    }

    #[test]
    fn an_idle_connection_task_stays_small() {
        // tokio allocates a task in steps of 128 bytes, its future plus 96 of its own: up to
        // 416 bytes of future the task takes 512.
        for (kind, size) in [
            ("TLS", output_size(tls)),
            ("cleartext", output_size(cleartext)),
        ] {
            assert!(size <= 416, "{kind} connection future is {size} bytes");
        }
    }

    #[test]
    fn imf_fixdate_matches_rfc_examples() {
        assert_eq!(&imf_fixdate(0), b"Thu, 01 Jan 1970 00:00:00 GMT");
        assert_eq!(&imf_fixdate(784_111_777), b"Sun, 06 Nov 1994 08:49:37 GMT");
        assert_eq!(&imf_fixdate(951_782_400), b"Tue, 29 Feb 2000 00:00:00 GMT");
        assert_eq!(
            &imf_fixdate(4_107_542_399),
            b"Sun, 28 Feb 2100 23:59:59 GMT"
        );
        assert_eq!(
            &imf_fixdate(1_798_761_599),
            b"Thu, 31 Dec 2026 23:59:59 GMT"
        );
    }

    #[test]
    fn clock_tracks_system_time() {
        let clock = Clock::new();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        assert!((clock.unix.get() - now).abs() <= 1);
        assert_eq!(*clock.http_date.borrow(), imf_fixdate(clock.unix.get()));
    }

    #[test]
    fn cores_share_one_port() {
        let cores = allowed_cpus().into_iter().take(4).collect::<Vec<_>>();
        let addr = free_addr();
        let workers = spawn_workers(&cores, generation(1, &[addr])).unwrap();
        for _ in 0..400 {
            assert_eq!(get(&mut connect(addr)).unwrap(), 1);
        }
        stop(workers, Instant::now());
        let per_core: Vec<u64> = (0..cores.len())
            .map(|core| served(addr.port(), core).requests)
            .collect();
        println!(
            "connections per core over {} cores: {per_core:?}",
            cores.len()
        );
        if cfg!(any(target_os = "linux", target_os = "epitaph")) {
            assert!(
                per_core.iter().all(|&n| n > 0),
                "the kernel spreads connections over every core: {per_core:?}"
            );
        }
        assert_eq!(per_core.iter().sum::<u64>(), 400);
    }

    #[test]
    fn open_connections_are_even_over_the_cores() {
        let cpu = allowed_cpus()[0];
        let addr = free_addr();
        let workers = spawn_workers(&[cpu, cpu], generation(1, &[addr])).unwrap();
        let open: Vec<_> = (0..101)
            .map(|_| {
                let mut conn = connect(addr);
                assert_eq!(get(&mut conn).unwrap(), 1);
                conn
            })
            .collect();
        let [first, second] = [0, 1].map(|core| served(addr.port(), core).requests);
        assert_eq!(first + second, 101);
        assert!(first.abs_diff(second) <= 5, "{first} and {second}");
        drop(open);
        stop(workers, Instant::now());
    }

    #[cfg(target_os = "epitaph")]
    #[test]
    fn each_core_thread_is_pinned_to_its_cpu() {
        let cpus = allowed_cpus().into_iter().rev().take(2).collect::<Vec<_>>();
        let workers = spawn_workers(&cpus, generation(1, &[free_addr()])).unwrap();
        let cpus_of = |thread: libc::pid_t| -> Vec<usize> {
            // SAFETY: a zeroed cpu_set_t is the empty set, and sched_getaffinity fills the set
            // whose size is passed; every index is below that.
            unsafe {
                let mut set: libc::cpu_set_t = std::mem::zeroed();
                libc::sched_getaffinity(thread, size_of::<libc::cpu_set_t>(), &mut set);
                let all = 0..libc::CPU_SETSIZE as usize;
                all.filter(|&cpu| libc::CPU_ISSET(cpu, &set)).collect()
            }
        };
        // The CPUs of each core thread of the process. Other tests start and stop core threads
        // meanwhile, on the first CPUs only. Threads may vanish mid-scan, and a scan of a directory
        // whose entries come and go can miss one that stays. So only this test's CPUs are checked,
        // over as many scans as it takes to see them.
        let scan = || {
            let mut allowed = Vec::new();
            for task in std::fs::read_dir("/proc/self/task").unwrap().flatten() {
                let name = std::fs::read_to_string(task.path().join("comm")).unwrap_or_default();
                if name.trim() == "upstreamer-core" {
                    let thread = task.file_name().to_str().unwrap().parse().unwrap();
                    allowed.push(cpus_of(thread));
                }
            }
            allowed
        };
        let pinned = |allowed: &[Vec<usize>]| cpus.iter().all(|&cpu| allowed.contains(&vec![cpu]));
        let mut allowed = scan();
        for _ in 0..50 {
            if pinned(&allowed) {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
            allowed = scan();
        }
        stop(workers, Instant::now());
        for cpu in cpus {
            assert!(
                allowed.contains(&vec![cpu]),
                "a core thread allowed only cpu {cpu}: {allowed:?}"
            );
        }
    }

    #[test]
    fn bind_failure_is_a_start_failure() {
        let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = taken.local_addr().unwrap();
        match spawn_workers(&[0, 0], generation(1, &[addr])) {
            Err(StartError::Bind { addr: failed, .. }) => assert_eq!(failed, addr),
            Err(e) => panic!("unexpected error: {e}"),
            Ok(_) => panic!("bound a port another socket holds without SO_REUSEPORT"),
        }
    }

    #[test]
    fn zero_allocations_per_request_after_warm_up() {
        let addr = free_addr();
        let workers = spawn_workers(&[allowed_cpus()[0]], generation(7, &[addr])).unwrap();
        let mut conn = connect(addr);
        for _ in 0..2_000 {
            get(&mut conn).unwrap();
        }
        let counted = counted_section_after(|| {
            get(&mut conn).unwrap();
        });
        let before = served(addr.port(), 0).allocations;
        let requests = 20_000;
        for _ in 0..requests {
            assert_eq!(get(&mut conn).unwrap(), 7);
        }
        let after = served(addr.port(), 0).allocations;
        drop(counted);
        stop(workers, Instant::now());
        println!(
            "core thread allocations over {requests} keep-alive requests: {}",
            after - before
        );
        assert_eq!(after - before, 0, "allocations on the core thread");
    }

    #[test]
    fn a_logged_request_allocates_nothing_and_its_line_is_written_in_a_batch() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("access.log");
        let addr = free_addr();
        let plan = plan_from(
            9,
            &serde_json::json!({
                "version": 1,
                "listen": { "http": [addr], "https": [] },
                "sites": [{
                    "name": "test",
                    "hosts": ["*"],
                    "accessLog": path,
                    "routes": [{ "respond": { "body": "gen=000009\n" } }],
                }],
            }),
        );
        let (files, failures) = access::Files::open(&plan.access_logs);
        assert!(failures.is_empty(), "{failures:?}");
        let generation = Arc::new(Generation::standalone(plan, None, Arc::new(files)));
        let workers = spawn_workers(&[allowed_cpus()[0]], generation).unwrap();
        let mut conn = connect(addr);
        let warm_up = 2_000;
        for _ in 1..warm_up {
            get(&mut conn).unwrap();
        }
        let counted = counted_section_after(|| {
            get(&mut conn).unwrap();
        });
        let before = served(addr.port(), 0);
        let requests = 20_000;
        for _ in 0..requests {
            assert_eq!(get(&mut conn).unwrap(), 9);
        }
        let after = served(addr.port(), 0);
        drop(counted);
        stop(workers, Instant::now());
        let allocations = after.allocations - before.allocations;
        let writes = after.log_writes - before.log_writes;
        println!("{requests} logged requests: {allocations} allocations, {writes} log writes");
        assert_eq!(allocations, 0, "allocations on the core thread");
        assert!(
            writes > 0 && writes * 50 <= requests,
            "{writes} writes for {requests} lines"
        );
        let text = std::fs::read_to_string(&path).unwrap();
        let lines: Vec<serde_json::Value> = text
            .lines()
            .map(|line| serde_json::from_str(line).expect("a whole JSON line"))
            .collect();
        assert_eq!(
            lines.len() as u64,
            warm_up + requests,
            "written when the core stopped"
        );
        assert!(lines.iter().all(|l| l["status"] == 200 && l["bytes"] == 11));
    }

    #[test]
    #[ignore = "run under strace on Linux"]
    fn strace_load() {
        let requests: usize = std::env::var("UPSTREAMER_STRACE_REQUESTS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(20_000);
        let addr = free_addr();
        let workers = spawn_workers(&[allowed_cpus()[0]], generation(1, &[addr])).unwrap();
        let mut conn = connect(addr);
        for _ in 0..requests {
            get(&mut conn).unwrap();
        }
        drop(conn);
        stop(workers, Instant::now());
        println!("served {requests} keep-alive requests");
    }

    #[test]
    fn install_swaps_snapshot_and_listeners_by_key() {
        let (a, b, c) = (free_addr(), free_addr(), free_addr());
        let workers = spawn_workers(&[0], generation(1, &[a, b])).unwrap();
        let mut on_a = connect(a);
        let mut on_b = connect(b);
        assert_eq!(get(&mut on_a).unwrap(), 1);
        assert_eq!(get(&mut on_b).unwrap(), 1);

        let install = |generation: Arc<Generation>| {
            let (done, failures) = oneshot::channel();
            workers[0]
                .tx
                .send(ToCore::Install(generation, done))
                .ok()
                .unwrap();
            failures.blocking_recv().unwrap()
        };
        assert!(install(super::testing::generation(2, &[b, c])).is_empty());

        assert!(
            std::net::TcpStream::connect(a).is_err(),
            "the removed listener is closed"
        );
        assert_eq!(get(&mut on_b).unwrap(), 2, "kept listener, next request");
        std::io::Write::write_all(&mut on_a, b"GET / HTTP/1.1\r\nHost: test\r\n\r\n").unwrap();
        let (head, _) = read_response(&mut on_a).unwrap();
        assert!(
            head.starts_with("HTTP/1.1 404 Not Found\r\n")
                && head.contains("\r\nconnection: close\r\n"),
            "the new plan has no site for a connection of the removed listener: {head}"
        );
        let mut rest = Vec::new();
        assert_eq!(
            std::io::Read::read_to_end(&mut on_a, &mut rest).unwrap(),
            0,
            "and the connection is closed"
        );
        assert_eq!(get(&mut connect(c)).unwrap(), 2, "added listener");

        let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let busy = taken.local_addr().unwrap();
        let failures = install(super::testing::generation(3, &[b, c, busy]));
        assert_eq!(failures.len(), 1);
        assert_eq!(failures[0].addr, busy);
        assert_eq!(get(&mut on_b).unwrap(), 3, "other listeners keep serving");
        drop(taken);
        assert!(install(super::testing::generation(4, &[b, c, busy])).is_empty());
        assert_eq!(get(&mut connect(busy)).unwrap(), 4, "bound on retry");
        stop(workers, Instant::now());
    }

    #[test]
    fn a_held_listener_serves_nothing_until_released_then_what_queued_on_its_inherited_socket() {
        let inherited = Inherited::fresh(ListenerKind::Http);
        let addr = inherited.addr;
        let workers =
            spawn_workers_with(&[0], generation(1, &[addr]), vec![inherited], Hold::All).unwrap();
        let sockets = ask(&workers[0], ToCore::Sockets);
        assert_eq!(
            sockets.iter().map(|s| s.addr).collect::<Vec<_>>(),
            [addr],
            "a held socket is still one to hand on"
        );

        let mut early = connect(addr);
        std::io::Write::write_all(&mut early, b"GET / HTTP/1.1\r\nHost: test\r\n\r\n").unwrap();
        early
            .set_read_timeout(Some(Duration::from_millis(200)))
            .unwrap();
        let unanswered = read_response(&mut early).unwrap_err();
        assert!(
            matches!(
                unanswered.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
            ),
            "the connection waits in the socket's queue: {unanswered}"
        );

        let failures = ask(&workers[0], |done| ToCore::Release(Hold::Nothing, done));
        assert!(failures.is_empty(), "{failures:?}");
        early
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let (head, body) = read_response(&mut early).unwrap();
        assert!(head.starts_with("HTTP/1.1 200 OK\r\n"), "{head}");
        assert_eq!(body, b"gen=000001\n", "the queued request is answered");
        assert_eq!(ask(&workers[0], ToCore::Sockets).len(), 1);
        stop(workers, Instant::now());
    }

    fn ask<T>(worker: &Worker, message: impl FnOnce(oneshot::Sender<T>) -> ToCore) -> T {
        let (done, answer) = oneshot::channel();
        worker.tx.send(message(done)).ok().unwrap();
        answer.blocking_recv().unwrap()
    }

    fn requests(addr: SocketAddr, count: usize) -> Vec<std::net::TcpStream> {
        (0..count)
            .map(|_| {
                let mut conn = connect(addr);
                std::io::Write::write_all(&mut conn, b"GET / HTTP/1.1\r\nHost: test\r\n\r\n")
                    .unwrap();
                conn
            })
            .collect()
    }

    fn unanswered(conn: &mut std::net::TcpStream, why: &str) {
        conn.set_read_timeout(Some(Duration::from_millis(200)))
            .unwrap();
        let waited = read_response(conn).unwrap_err();
        assert!(
            matches!(
                waited.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
            ),
            "{why}: {waited}"
        );
        conn.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    }

    #[test]
    fn a_core_takes_some_connections_and_answers_them_before_it_takes_more() {
        const QUEUED: usize = 96;
        let addr = free_addr();
        let generation = generation(1, &[addr]);
        let key = generation.plan.listeners[0].key;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let most = tokio::task::LocalSet::new().block_on(&runtime, async {
            let core = core(&generation);
            let fd = crate::net::listen::bind(addr, key.kind).unwrap();
            let clients: Vec<_> = (0..QUEUED)
                .map(|_| {
                    let mut conn = connect(addr);
                    let request = b"GET / HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n";
                    std::io::Write::write_all(&mut conn, request).unwrap();
                    conn.set_nonblocking(true).unwrap();
                    conn
                })
                .collect();
            let listener = Listener::new(key, fd).unwrap();
            tokio::task::spawn_local(accept_loop(core.clone(), listener));
            let mut most = 0;
            for conn in clients {
                while conn.peek(&mut [0]).is_err() {
                    most = most.max(core.conns.get());
                    tokio::task::yield_now().await;
                }
            }
            most
        });
        let some = at_once(key.kind);
        assert!((some..=4 * some).contains(&most), "{most} open at once");
    }

    #[test]
    fn a_paused_core_accepts_nothing_and_serves_what_queued_once_it_resumes() {
        let addr = free_addr();
        let workers = spawn_workers(&[0], generation(1, &[addr])).unwrap();
        let mut kept = connect(addr);
        assert_eq!(get(&mut kept).unwrap(), 1);

        ask(&workers[0], ToCore::Pause);
        assert!(listening_here(addr), "the socket stays open");
        assert_eq!(
            get(&mut kept).unwrap(),
            1,
            "a connection accepted before goes on"
        );
        let mut queued = requests(addr, 8);
        unanswered(
            &mut queued[0],
            "a new connection waits in the socket's queue",
        );

        let failures = ask(&workers[0], ToCore::Resume);
        assert!(failures.is_empty(), "{failures:?}");
        for conn in &mut queued {
            let (head, body) = read_response(conn).unwrap();
            assert!(head.starts_with("HTTP/1.1 200 OK\r\n"), "{head}");
            assert_eq!(body, b"gen=000001\n", "every queued request is answered");
        }
        assert_eq!(get(&mut connect(addr)).unwrap(), 1, "and so are new ones");

        ask(&workers[0], ToCore::Pause);
        let install = |done| ToCore::Install(generation(2, &[addr]), done);
        assert!(ask(&workers[0], install).is_empty());
        assert_eq!(
            get(&mut connect(addr)).unwrap(),
            2,
            "a generation installed on a paused core is served"
        );
        stop(workers, Instant::now());
    }

    fn exchange(conn: &mut std::net::TcpStream) -> (String, bool) {
        std::io::Write::write_all(conn, b"GET / HTTP/1.1\r\nHost: test\r\n\r\n").unwrap();
        let (head, body) = read_response(conn).unwrap();
        assert!(head.starts_with("HTTP/1.1 200 OK\r\n"), "{head}");
        assert_eq!(body, b"gen=000001\n");
        let closes = head.contains("\r\nconnection: close\r\n");
        (head, closes)
    }

    #[test]
    fn a_paused_core_closes_each_connection_it_answers_until_it_resumes() {
        let addr = free_addr();
        let workers = spawn_workers(&[0], generation(1, &[addr])).unwrap();
        let mut answered = connect(addr);
        let mut idle = connect(addr);
        assert_eq!(get(&mut answered).unwrap(), 1);
        assert_eq!(get(&mut idle).unwrap(), 1);

        ask(&workers[0], ToCore::Pause);
        let (head, closes) = exchange(&mut answered);
        assert!(
            closes,
            "a request on a connection kept from before is answered with `Connection: close`: \
             the process handed the sockets may be reported in charge as soon as every core \
             has paused, before the drain reaches this one: {head}"
        );
        assert_eq!(
            std::io::Read::read(&mut answered, &mut [0; 1]).unwrap(),
            0,
            "and the connection closes"
        );

        assert!(ask(&workers[0], ToCore::Resume).is_empty());
        let (head, closes) = exchange(&mut idle);
        assert!(
            !closes,
            "a connection idle through a takeover that failed stays open: {head}"
        );
        assert_eq!(get(&mut idle).unwrap(), 1, "and serves its next request");
        let (head, closes) = exchange(&mut connect(addr));
        assert!(!closes, "and so does a new connection: {head}");
        stop(workers, Instant::now());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_takeover_that_failed_leaves_the_listener_of_a_forward_as_it_was() {
        let addr = free_addr();
        let plan = super::testing::plan_from(
            1,
            &serde_json::json!({
                "version": 1,
                "forwards": [{ "name": "db", "listen": [addr], "to": "127.0.0.1:9" }],
            }),
        );
        let generation = Arc::new(Generation::standalone(plan, None, Arc::default()));
        let workers = spawn_workers(&[0], generation).unwrap();
        let shared = ask(&workers[0], ToCore::Sockets).remove(0);
        let shared = socket2::Socket::from(shared.adopt(ListenerKind::Http).unwrap());
        let waits_for_bytes = || {
            listen::getsockopt_int(&shared, libc::IPPROTO_TCP, libc::TCP_DEFER_ACCEPT).unwrap() > 0
        };
        assert!(waits_for_bytes());
        ask(&workers[0], ToCore::Pause);
        assert!(ask(&workers[0], ToCore::Resume).is_empty());
        assert!(!waits_for_bytes());
        stop(workers, Instant::now());
    }

    #[test]
    fn what_queues_on_a_paused_core_is_served_by_the_process_handed_its_sockets() {
        let addr = free_addr();
        let before = spawn_workers(&[0], generation(1, &[addr])).unwrap();
        let handed = ask(&before[0], ToCore::Sockets);
        let after = spawn_workers_with(&[0], generation(2, &[addr]), handed, Hold::All).unwrap();

        ask(&before[0], ToCore::Pause);
        let mut queued = requests(addr, 32);
        unanswered(&mut queued[0], "neither set of cores accepts");
        stop(before, Instant::now());
        let mut late = requests(addr, 8);
        unanswered(
            &mut late[0],
            "the socket takes connections with one holder left",
        );

        let failures = ask(&after[0], |done| ToCore::Release(Hold::Nothing, done));
        assert!(failures.is_empty(), "{failures:?}");
        for conn in queued.iter_mut().chain(&mut late) {
            let (head, body) = read_response(conn).unwrap();
            assert!(head.starts_with("HTTP/1.1 200 OK\r\n"), "{head}");
            assert_eq!(
                body, b"gen=000002\n",
                "every connection made meanwhile is answered by the cores that took over"
            );
        }
        stop(after, Instant::now());
    }

    #[test]
    fn inherited_sockets_are_dealt_one_per_core_and_address() {
        let (first_a, first_b) = (
            Inherited::fresh(ListenerKind::Http),
            Inherited::fresh(ListenerKind::Http),
        );
        let (a, b) = (first_a.addr, first_b.addr);
        let more = |of: &Inherited| of.sibling(ListenerKind::Http);
        let sockets = vec![
            more(&first_a),
            more(&first_b),
            more(&first_a),
            first_a,
            first_b,
        ];
        let shares = deal(sockets, 2);
        let addrs: Vec<Vec<SocketAddr>> = shares
            .iter()
            .map(|share| share.iter().map(|s| s.addr).collect())
            .collect();
        assert_eq!(
            addrs,
            [vec![a, b], vec![a, b]],
            "each core gets one socket per address; the third socket of `a` has no core"
        );
        let alone = deal(vec![Inherited::fresh(ListenerKind::Http)], 2);
        assert!(alone[1].is_empty(), "a core without one binds its own");
    }

    #[test]
    fn an_idle_connection_outlives_the_start_of_a_drain_that_says_so() {
        let addr = free_addr();
        let workers = spawn_workers(&[0], generation(1, &[addr])).unwrap();
        let mut idle = connect(addr);
        get(&mut idle).unwrap();
        let now = Instant::now();
        let drain = Drain {
            deadline: now + Duration::from_secs(10),
            idle_close: now + Duration::from_millis(600),
            released: None,
        };
        let stopping = std::thread::spawn(move || retire(workers, drain));
        std::thread::sleep(Duration::from_millis(200));
        assert!(
            std::net::TcpStream::connect(addr).is_err(),
            "the listener is closed"
        );
        std::io::Write::write_all(&mut idle, b"GET / HTTP/1.1\r\nHost: test\r\n\r\n").unwrap();
        let (head, body) = read_response(&mut idle).unwrap();
        assert!(
            head.starts_with("HTTP/1.1 200 OK\r\n") && head.contains("\r\nconnection: close\r\n"),
            "a request on an idle connection is answered, and the connection closed: {head}"
        );
        assert_eq!(body, b"gen=000001\n");
        stopping.join().unwrap();
        assert!(
            now.elapsed() < Duration::from_secs(5),
            "the drain ends with its last connection"
        );

        let workers = spawn_workers(&[0], generation(1, &[addr])).unwrap();
        let mut idle = connect(addr);
        get(&mut idle).unwrap();
        let now = Instant::now();
        let drain = Drain {
            deadline: now + Duration::from_secs(10),
            idle_close: now + Duration::from_millis(300),
            released: None,
        };
        retire(workers, drain);
        let waited = now.elapsed();
        assert!(
            waited >= Duration::from_millis(250) && waited < Duration::from_secs(5),
            "a connection that stays idle is closed at `idle_close`: {waited:?}"
        );
        let mut rest = Vec::new();
        assert_eq!(std::io::Read::read_to_end(&mut idle, &mut rest).unwrap(), 0);
    }

    #[test]
    fn drain_closes_idle_connections_and_stops_accepting() {
        let addr = free_addr();
        let workers = spawn_workers(&[0], generation(1, &[addr])).unwrap();
        let mut idle = connect(addr);
        get(&mut idle).unwrap();
        let started = Instant::now();
        stop(workers, Instant::now() + Duration::from_secs(10));
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "an idle connection does not hold the drain until the deadline"
        );
        let mut rest = Vec::new();
        assert_eq!(
            std::io::Read::read_to_end(&mut idle, &mut rest).unwrap(),
            0,
            "the idle connection is closed"
        );
        assert!(std::net::TcpStream::connect(addr).is_err());
    }

    #[test]
    fn drain_cuts_a_stuck_request_at_the_deadline() {
        let addr = free_addr();
        let workers = spawn_workers(&[0], generation(1, &[addr])).unwrap();
        let mut stuck = connect(addr);
        std::io::Write::write_all(&mut stuck, b"GET / HTTP/1.1\r\n").unwrap();
        std::thread::sleep(Duration::from_millis(50));
        let started = Instant::now();
        stop(workers, Instant::now() + Duration::from_millis(300));
        let waited = started.elapsed();
        assert!(
            waited >= Duration::from_millis(250) && waited < Duration::from_secs(3),
            "a request in progress is waited for until the deadline, then cut: {waited:?}"
        );
    }

    #[test]
    fn regex_caches_follow_the_requested_plan() {
        let mut old = plan(1, &[free_addr()]);
        old.regexes = vec![regex_automata::meta::Regex::new("a(b)").unwrap()].into();
        let mut new = plan(2, &[free_addr()]);
        new.regexes = vec![
            regex_automata::meta::Regex::new("x").unwrap(),
            regex_automata::meta::Regex::new("(y)(z)").unwrap(),
        ]
        .into();
        let mut caches = RegexCaches::for_plan(&new);
        let input = regex_automata::Input::new("zab");
        let cache = caches.get(&old, RegexId(0));
        assert!(old.regexes[0].search_with(cache, &input).is_some());
        assert_eq!(caches.caches.len(), 1);
        caches.get(&new, RegexId(1));
        assert_eq!(caches.caches.len(), 2);
    }

    #[test]
    fn a_generation_with_the_same_plan_keeps_the_regex_caches_and_the_catalog() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("page.html");
        std::fs::write(&file, "x").unwrap();
        let root = dir.path().to_str().unwrap().as_bytes().to_vec();
        let config = |addr: SocketAddr| {
            serde_json::json!({
                "version": 1,
                "listen": { "http": [addr], "https": [] },
                "sites": [{
                    "name": "test",
                    "hosts": ["*"],
                    "routes": [{ "when": { "pathRegex": "^/(a)" }, "respond": { "body": "a" } }],
                }],
            })
        };
        let addr = free_addr();
        let first = Arc::new(Generation::standalone(
            plan_from(1, &config(addr)),
            None,
            Arc::default(),
        ));
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        tokio::task::LocalSet::new().block_on(&runtime, async {
            let core = Core::new(Arrivals::alone(1), &first);
            assert!(core.install(&first).await.is_empty());
            core.regex.borrow_mut().get(&first.plan, RegexId(0));
            let caches = core.regex.borrow().caches.as_ptr();
            assert!(core.catalog.borrow_mut().probe(&root, b"page.html"));
            std::fs::remove_file(&file).unwrap();

            let epoch = Generation {
                upstreams: crate::upstream::Registry::new(1).build(&first.plan),
                ..(*first).clone()
            };
            assert!(core.install(&epoch).await.is_empty());
            assert!(Arc::ptr_eq(&core.snapshot().upstreams, &epoch.upstreams));
            assert_eq!(
                core.regex.borrow().caches.as_ptr(),
                caches,
                "the same plan keeps its regex caches"
            );
            assert!(
                core.catalog.borrow_mut().probe(&root, b"page.html"),
                "and the catalog's entries"
            );

            let reload = Generation::standalone(plan_from(2, &config(addr)), None, Arc::default());
            assert!(core.install(&reload).await.is_empty());
            assert_ne!(
                core.regex.borrow().caches.as_ptr(),
                caches,
                "a new plan rebuilds them"
            );
            assert!(
                !core.catalog.borrow_mut().probe(&root, b"page.html"),
                "and drops mutable catalog entries"
            );
            core.drain(Drain::stop(Instant::now())).await;
        });
    }
}
