use super::conn::UpstreamConn;
use super::http2::Links;
use crate::plan::{OriginId, OriginKey, PoolId};
use crate::upstream::balance::PoolLocal;
use crate::upstream::{Epoch, Origin, Upstreams};
use smallvec::SmallVec;
use std::cell::{Cell, OnceCell, RefCell, RefMut};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Notify;

const NAME_TTL: Duration = Duration::from_secs(30);
const NO_PORT_RETRY: Duration = Duration::from_millis(250);

pub(crate) struct Pools {
    origins: RefCell<Origins>,
    pools: RefCell<Vec<PoolLocal>>,
    tls: [[OnceCell<Arc<rustls::ClientConfig>>; 2]; 2],
    now: Cell<Instant>,
}

#[derive(Default)]
struct Origins {
    epoch: Option<Epoch>,
    slots: Vec<Slot>,
}

type Idle = Box<UpstreamConn>;

#[derive(Default)]
struct Slot {
    idle: Vec<Idle>,
    resolved: Option<Resolved>,
    local: Rc<OriginLocal>,
    links: Option<Rc<Links>>,
}

impl Slot {
    fn newest(&mut self) -> Option<Idle> {
        while let Some(conn) = self.idle.pop() {
            if !conn.io.hung_up_or_readable() {
                return Some(conn);
            }
        }
        None
    }
}

#[derive(Debug, Default)]
pub(crate) struct OriginLocal {
    pub in_flight: Cell<u32>,
    pub fails: Cell<u8>,
    open: Cell<u32>,
    no_port_until: Cell<Option<Instant>>,
    waiting: Cell<u32>,
    returned: Notify,
}

#[derive(Debug)]
pub(crate) struct Open(Rc<OriginLocal>);

impl Drop for Open {
    fn drop(&mut self) {
        self.0.open.set(self.0.open.get() - 1);
    }
}

struct Waiting<'a>(&'a OriginLocal);

impl<'a> Waiting<'a> {
    fn new(local: &'a OriginLocal) -> Waiting<'a> {
        local.waiting.set(local.waiting.get() + 1);
        Waiting(local)
    }
}

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        self.0.waiting.set(self.0.waiting.get() - 1);
    }
}

#[derive(Debug)]
pub(crate) struct Busy(Rc<OriginLocal>);

impl Drop for Busy {
    fn drop(&mut self) {
        self.0.in_flight.set(self.0.in_flight.get() - 1);
    }
}

struct Resolved {
    addrs: SmallVec<SocketAddr, 4>,
    at: Instant,
}

impl Default for Pools {
    fn default() -> Self {
        Pools {
            origins: RefCell::default(),
            pools: RefCell::default(),
            tls: Default::default(),
            now: Cell::new(Instant::now()),
        }
    }
}

impl Pools {
    fn slot(&self, id: OriginId, epoch: Epoch) -> Option<RefMut<'_, Slot>> {
        let mut origins = self.origins.borrow_mut();
        if *origins.epoch.get_or_insert(epoch) != epoch {
            return None;
        }
        let index = id.0 as usize;
        if origins.slots.len() <= index {
            origins.slots.resize_with(index + 1, Slot::default);
        }
        Some(RefMut::map(origins, |o| &mut o.slots[index]))
    }

    pub fn links(&self, id: OriginId, epoch: Epoch) -> Rc<Links> {
        match self.slot(id, epoch) {
            Some(mut slot) => slot.links.get_or_insert_default().clone(),
            None => Rc::default(),
        }
    }

    pub fn checkout(
        &self,
        origin: &Origin,
        id: OriginId,
        epoch: Epoch,
    ) -> Option<Box<UpstreamConn>> {
        let _ = origin;
        let mut slot = self.slot(id, epoch)?;
        if slot.local.waiting.get() > 0 {
            return None;
        }
        slot.newest()
    }

    pub fn open(&self, id: OriginId, epoch: Epoch) -> Option<Open> {
        let local = self.local(id, epoch)?;
        local.open.set(local.open.get() + 1);
        Some(Open(local))
    }

    /// Records that a dial to `id` found no local port, and says whether to wait for a connection
    /// instead. With none open on this core none can be returned, and the dial has failed. A host
    /// that has no address to dial from gives the same error.
    pub fn found_no_port(&self, id: OriginId, epoch: Epoch) -> bool {
        let Some(local) = self.local(id, epoch).filter(|local| local.open.get() > 0) else {
            return false;
        };
        local
            .no_port_until
            .set(Some(Instant::now() + NO_PORT_RETRY));
        true
    }

    pub fn out_of_ports(&self, id: OriginId, epoch: Epoch) -> bool {
        self.local(id, epoch)
            .is_some_and(|local| local.no_port_until.get().is_some())
    }

    pub async fn returned(&self, id: OriginId, epoch: Epoch) -> Option<Box<UpstreamConn>> {
        let local = &*self.local(id, epoch)?;
        let _waiting = Waiting::new(local);
        while let Some(until) = local.no_port_until.get()
            && Instant::now() < until
        {
            let woken = tokio::time::timeout_at(until.into(), local.returned.notified()).await;
            if woken.is_ok()
                && let Some(conn) = self.slot(id, epoch)?.newest()
            {
                return Some(conn);
            }
        }
        local.no_port_until.set(None);
        None
    }

    pub fn checkin(&self, mut conn: Box<UpstreamConn>) {
        conn.busy = None;
        conn.reused = true;
        let Some(mut slot) = self.slot(conn.origin, conn.epoch) else {
            return;
        };
        conn.idle_since = self.now.get();
        slot.idle.push(conn);
        if slot.local.waiting.get() > 0 {
            slot.local.returned.notify_one();
        }
    }

    pub fn busy(&self, id: OriginId, epoch: Epoch) -> Option<Busy> {
        let slot = self.slot(id, epoch)?;
        slot.local.in_flight.set(slot.local.in_flight.get() + 1);
        Some(Busy(slot.local.clone()))
    }

    #[inline]
    pub fn in_flight(&self, id: OriginId, epoch: Epoch) -> u32 {
        let origins = self.origins.borrow();
        if origins.epoch != Some(epoch) {
            return 0;
        }
        origins
            .slots
            .get(id.0 as usize)
            .map_or(0, |slot| slot.local.in_flight.get())
    }

    pub fn local(&self, id: OriginId, epoch: Epoch) -> Option<Rc<OriginLocal>> {
        Some(self.slot(id, epoch)?.local.clone())
    }

    pub fn pool(&self, id: PoolId) -> RefMut<'_, PoolLocal> {
        let mut pools = self.pools.borrow_mut();
        let index = id.0 as usize;
        if pools.len() <= index {
            let base = self as *const Pools as u64 ^ self.seed();
            let mut next = pools.len() as u64;
            pools.resize_with(index + 1, || {
                next += 1;
                PoolLocal::seeded(base.wrapping_add(next.wrapping_mul(0x9e37_79b9_7f4a_7c15)))
            });
        }
        RefMut::map(pools, |p| &mut p[index])
    }

    fn seed(&self) -> u64 {
        let since = self.now.get().elapsed().as_nanos() as u64;
        let wall = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos() as u64;
        since ^ wall.rotate_left(17)
    }

    pub fn reset_pools(&self) {
        self.pools.borrow_mut().clear();
    }

    #[must_use]
    pub fn sweep(&self, upstreams: &Upstreams, now: Instant) -> Vec<Idle> {
        self.now.set(now);
        let mut swept = Vec::new();
        let mut origins = self.origins.borrow_mut();
        if origins.epoch != Some(upstreams.epoch) {
            return swept;
        }
        for (slot, origin) in origins.slots.iter_mut().zip(upstreams.origins()) {
            let down = origin.health.probe_down();
            if let Some(links) = &slot.links {
                links.sweep(now, origin.spec.idle, down);
            }
            swept.extend(slot.idle.extract_if(.., |conn| {
                down || now.duration_since(conn.idle_since) >= origin.spec.idle
                    || conn.io.hung_up_or_readable()
            }));
        }
        swept
    }

    pub fn shed(&self) -> bool {
        let mut shed = false;
        for slot in &mut self.origins.borrow_mut().slots {
            shed |= !slot.idle.is_empty();
            slot.idle.clear();
            shed |= slot.links.as_ref().is_some_and(|links| links.shed());
        }
        shed
    }

    pub fn adopt(&self, old: &Upstreams, new: &Upstreams) {
        let mut origins = self.origins.borrow_mut();
        let indexed_by_old = origins.epoch == Some(old.epoch);
        let slots = std::mem::take(&mut origins.slots);
        origins.epoch = Some(new.epoch);
        origins
            .slots
            .resize_with(new.origins().len(), Slot::default);
        if !indexed_by_old {
            return;
        }
        let index: HashMap<OriginKey, usize> = new
            .origins()
            .iter()
            .enumerate()
            .map(|(i, o)| (o.spec.key(), i))
            .collect();
        for (slot, was) in slots.into_iter().zip(old.origins()) {
            let Some(&now) = index.get(&was.spec.key()) else {
                continue;
            };
            let kept = &mut origins.slots[now];
            kept.local = slot.local;
            kept.links = slot.links;
            kept.idle.extend(slot.idle.into_iter().map(|mut conn| {
                conn.origin = OriginId(now as u16);
                conn.epoch = new.epoch;
                conn
            }));
        }
    }

    pub fn resolved(&self, id: OriginId, epoch: Epoch) -> Option<SmallVec<SocketAddr, 4>> {
        let slot = self.slot(id, epoch)?;
        let resolved = slot.resolved.as_ref()?;
        (resolved.at.elapsed() < NAME_TTL).then(|| resolved.addrs.clone())
    }

    pub fn remember(&self, id: OriginId, epoch: Epoch, addrs: Option<SmallVec<SocketAddr, 4>>) {
        if let Some(mut slot) = self.slot(id, epoch) {
            slot.resolved = addrs.map(|addrs| Resolved {
                addrs,
                at: Instant::now(),
            });
        }
    }

    pub fn client_tls(&self, verify: bool, http2: bool) -> Arc<rustls::ClientConfig> {
        self.tls[usize::from(http2)][usize::from(verify)]
            .get_or_init(|| {
                let mut config = (*crate::tls::client_config(verify)).clone();
                let protocol: &[u8] = if http2 { b"h2" } else { b"http/1.1" };
                config.alpn_protocols = vec![protocol.to_vec()];
                Arc::new(config)
            })
            .clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::{Socket, Transport};
    use crate::plan::Plan;
    use crate::proxy::UpstreamIo;
    use crate::proxy::timer::Deadline;
    use crate::runtime::testing::plan_from;
    use crate::upstream::Registry;
    use bytes::BytesMut;
    use std::net::{TcpListener, TcpStream};

    fn plan(generation: u64, origins: &[SocketAddr]) -> Plan {
        let routes: Vec<_> = origins
            .iter()
            .enumerate()
            .map(|(i, origin)| {
                serde_json::json!({
                    "when": { "path": format!("/{i}") },
                    "proxy": { "to": format!("http://{origin}"), "timeouts": { "idle": "30s" } },
                })
            })
            .collect();
        plan_from(
            generation,
            &serde_json::json!({
                "version": 1,
                "listen": { "http": ["127.0.0.1:1"], "https": [] },
                "sites": [{ "name": "pools", "hosts": ["*"], "routes": routes }],
            }),
        )
    }

    fn table(registry: &mut Registry, origins: &[SocketAddr]) -> Arc<Upstreams> {
        registry.build(&plan(1, origins))
    }

    struct Peer {
        listener: TcpListener,
        addr: SocketAddr,
    }

    impl Peer {
        fn new() -> Peer {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            Peer { listener, addr }
        }
        async fn connect(&self, table: &Upstreams, index: u16) -> (Box<UpstreamConn>, TcpStream) {
            let sock = Socket::connect(self.addr).await.unwrap();
            let (remote, _) = self.listener.accept().unwrap();
            let conn = Box::new(UpstreamConn {
                io: UpstreamIo::Plain(Transport::Plain(sock)),
                buf: BytesMut::new(),
                origin: OriginId(index),
                epoch: table.epoch,
                busy: None,
                idle_since: Instant::now(),
                reused: false,
                _open: None,
                watch: Deadline::default(),
            });
            (conn, remote)
        }
    }

    fn block_on<T>(test: impl Future<Output = T>) -> T {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(test)
    }

    fn port(conn: &UpstreamConn) -> u16 {
        let UpstreamIo::Plain(io) = &conn.io else {
            panic!("a cleartext connection");
        };
        let fd = io.socket().fd();
        socket2::SockRef::from(&fd)
            .peer_addr()
            .unwrap()
            .as_socket()
            .unwrap()
            .port()
    }

    #[test]
    fn every_connection_of_a_burst_is_kept_and_the_newest_used_first() {
        block_on(async {
            let peer = Peer::new();
            let up = table(&mut Registry::new(1), &[peer.addr]);
            let (origin, epoch) = (up.origin(OriginId(0)), up.epoch);
            let pools = Pools::default();
            assert!(pools.checkout(origin, OriginId(0), epoch).is_none());

            let mut remotes = Vec::new();
            let mut locals = Vec::new();
            for _ in 0..300 {
                let (conn, remote) = peer.connect(&up, 0).await;
                locals.push(conn.io_local_port());
                remotes.push(remote);
                pools.checkin(conn);
            }
            let reused: Vec<u16> =
                std::iter::from_fn(|| pools.checkout(origin, OriginId(0), epoch))
                    .map(|conn| conn.io_local_port())
                    .collect();
            locals.reverse();
            assert_eq!(reused, locals);
        });
    }

    #[test]
    fn shedding_closes_the_idle_connections_of_every_origin() {
        block_on(async {
            let (a, b) = (Peer::new(), Peer::new());
            let up = table(&mut Registry::new(1), &[a.addr, b.addr]);
            let pools = Pools::default();
            assert!(!pools.shed(), "there is nothing to close");
            let (to_a, mut at_a) = a.connect(&up, 0).await;
            let (to_b, mut at_b) = b.connect(&up, 1).await;
            pools.checkin(to_a);
            pools.checkin(to_b);
            assert!(pools.shed());
            for remote in [&mut at_a, &mut at_b] {
                assert_eq!(std::io::Read::read(remote, &mut [0; 1]).unwrap(), 0);
            }
            assert!(!pools.shed());
        });
    }

    #[test]
    fn without_a_free_port_requests_get_returned_connections_in_their_order() {
        block_on(async {
            let peer = Peer::new();
            let up = table(&mut Registry::new(1), &[peer.addr]);
            let (origin, id, epoch) = (up.origin(OriginId(0)), OriginId(0), up.epoch);
            let pools = Pools::default();
            assert!(
                !pools.found_no_port(id, epoch),
                "no connection can be returned"
            );
            let (mut conn, _remote) = peer.connect(&up, 0).await;
            conn._open = pools.open(id, epoch);
            assert!(pools.found_no_port(id, epoch));
            assert!(pools.out_of_ports(id, epoch));

            let served = RefCell::new(Vec::new());
            let request = async |name| {
                let conn = pools.returned(id, epoch).await.expect("a connection");
                served.borrow_mut().push(name);
                tokio::task::yield_now().await;
                pools.checkin(conn);
            };
            let holder = async {
                tokio::task::yield_now().await;
                pools.checkin(conn);
                assert!(
                    pools.checkout(origin, id, epoch).is_none(),
                    "it belongs to a request that waits"
                );
            };
            tokio::join!(
                request("first"),
                request("second"),
                request("third"),
                holder
            );
            assert_eq!(*served.borrow(), ["first", "second", "third"]);
            assert!(pools.checkout(origin, id, epoch).is_some());
        });
    }

    #[test]
    fn a_request_that_waits_for_a_port_dials_again_after_a_while() {
        block_on(async {
            let peer = Peer::new();
            let up = table(&mut Registry::new(1), &[peer.addr]);
            let (id, epoch) = (OriginId(0), up.epoch);
            let pools = Pools::default();
            let _open = pools.open(id, epoch);
            assert!(pools.found_no_port(id, epoch));
            let waited = Instant::now();
            assert!(pools.returned(id, epoch).await.is_none());
            assert!(waited.elapsed() >= NO_PORT_RETRY - Duration::from_millis(1));
            assert!(!pools.out_of_ports(id, epoch));
        });
    }

    #[test]
    fn a_connection_the_origin_closed_or_wrote_on_is_not_handed_out() {
        block_on(async {
            let peer = Peer::new();
            let up = table(&mut Registry::new(1), &[peer.addr]);
            let (origin, epoch) = (up.origin(OriginId(0)), up.epoch);
            let pools = Pools::default();
            let (quiet, _quiet_remote) = peer.connect(&up, 0).await;
            let quiet_port = quiet.io_local_port();
            let (closed, closed_remote) = peer.connect(&up, 0).await;
            let (chatty, mut chatty_remote) = peer.connect(&up, 0).await;
            pools.checkin(quiet);
            pools.checkin(closed);
            pools.checkin(chatty);
            drop(closed_remote);
            std::io::Write::write_all(&mut chatty_remote, b"HTTP/1.1 408 Request Timeout\r\n\r\n")
                .unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
            let conn = pools
                .checkout(origin, OriginId(0), epoch)
                .expect("the quiet connection");
            assert_eq!(conn.io_local_port(), quiet_port);
            assert!(
                pools.checkout(origin, OriginId(0), epoch).is_none(),
                "the other two were closed"
            );
        });
    }

    #[test]
    fn a_new_epoch_re_indexes_idle_connections_by_origin() {
        block_on(async {
            let (a, b, c) = (Peer::new(), Peer::new(), Peer::new());
            let mut registry = Registry::new(1);
            let old = table(&mut registry, &[a.addr, b.addr]);
            let new = table(&mut registry, &[c.addr, b.addr]);
            let pools = Pools::default();
            let (to_a, mut a_remote) = a.connect(&old, 0).await;
            let (to_b, _b_remote) = b.connect(&old, 1).await;
            pools.checkin(to_a);
            pools.checkin(to_b);

            pools.adopt(&old, &new);
            let mut end = [0u8; 1];
            assert_eq!(
                std::io::Read::read(&mut a_remote, &mut end).unwrap(),
                0,
                "the connection to the origin that left is closed"
            );
            assert!(
                pools
                    .checkout(new.origin(OriginId(0)), OriginId(0), new.epoch)
                    .is_none(),
                "the new first origin has no connection, whatever sat at index 0 before"
            );
            assert!(
                pools
                    .checkout(old.origin(OriginId(1)), OriginId(1), old.epoch)
                    .is_none(),
                "a request still running under the old epoch finds nothing by its ids"
            );
            let kept = pools
                .checkout(new.origin(OriginId(1)), OriginId(1), new.epoch)
                .expect("b's connection");
            assert_eq!(port(&kept), b.addr.port());
            assert_eq!((kept.origin, kept.epoch), (OriginId(1), new.epoch));

            let (stale, mut stale_remote) = a.connect(&old, 0).await;
            pools.checkin(stale);
            assert_eq!(
                std::io::Read::read(&mut stale_remote, &mut end).unwrap(),
                0,
                "a connection dialled under the old epoch is closed, not pooled under its old id"
            );
            assert!(
                pools
                    .checkout(new.origin(OriginId(0)), OriginId(0), new.epoch)
                    .is_none()
            );
        });
    }

    #[test]
    fn a_busy_guard_across_an_epoch_counts_down_its_own_origin() {
        let (a, b, c): (SocketAddr, SocketAddr, SocketAddr) = (
            "10.0.0.1:80".parse().unwrap(),
            "10.0.0.2:80".parse().unwrap(),
            "10.0.0.3:80".parse().unwrap(),
        );
        let mut registry = Registry::new(1);
        let old = table(&mut registry, &[a, b]);
        let new = table(&mut registry, &[c, b]);
        let pools = Pools::default();
        let on_a = pools.busy(OriginId(0), old.epoch).unwrap();
        let on_b = pools.busy(OriginId(1), old.epoch).unwrap();
        let on_b_too = pools.busy(OriginId(1), old.epoch).unwrap();
        assert_eq!(
            pools.local(OriginId(1), old.epoch).unwrap().in_flight.get(),
            2
        );

        pools.adopt(&old, &new);
        assert!(
            pools.busy(OriginId(1), old.epoch).is_none(),
            "ids of the old epoch find nothing"
        );
        let b_now = pools.local(OriginId(1), new.epoch).unwrap();
        assert_eq!(
            b_now.in_flight.get(),
            2,
            "b's requests stay in flight at its new index"
        );
        assert_eq!(
            pools.local(OriginId(0), new.epoch).unwrap().in_flight.get(),
            0
        );
        drop(on_b);
        assert_eq!(b_now.in_flight.get(), 1);
        drop(on_a);
        assert_eq!(
            pools.local(OriginId(0), new.epoch).unwrap().in_flight.get(),
            0,
            "a's guard counts down a's dropped counters, not c's"
        );
        drop(on_b_too);
        assert_eq!(b_now.in_flight.get(), 0);
    }

    #[test]
    fn a_sweep_takes_out_connections_idle_past_the_origins_limit() {
        block_on(async {
            let peer = Peer::new();
            let up = table(&mut Registry::new(1), &[peer.addr]);
            let (origin, epoch) = (up.origin(OriginId(0)), up.epoch);
            let idle = origin.spec.idle;
            let pools = Pools::default();
            let start = Instant::now();
            assert!(pools.sweep(&up, start).is_empty());
            let (conn, _remote) = peer.connect(&up, 0).await;
            pools.checkin(conn);
            let swept = pools.sweep(&up, start + idle - Duration::from_secs(1));
            assert!(swept.is_empty());
            let conn = pools
                .checkout(origin, OriginId(0), epoch)
                .expect("still fresh");
            pools.checkin(conn);
            assert_eq!(pools.sweep(&up, start + 2 * idle).len(), 1);
            assert!(pools.checkout(origin, OriginId(0), epoch).is_none());
        });
    }

    impl UpstreamConn {
        fn io_local_port(&self) -> u16 {
            let UpstreamIo::Plain(io) = &self.io else {
                panic!("a cleartext connection");
            };
            let fd = io.socket().fd();
            socket2::SockRef::from(&fd)
                .local_addr()
                .unwrap()
                .as_socket()
                .unwrap()
                .port()
        }
    }
}
