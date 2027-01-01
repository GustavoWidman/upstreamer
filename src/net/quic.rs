mod conn;
mod steer;
mod tls;

use bytes::{Bytes, BytesMut};
use conn::Conn;
pub(crate) use conn::{Connection, RecvStream, SendStream};
use quinn_proto::{
    ConnectionError, ConnectionHandle, DatagramEvent, EndpointConfig, ServerConfig, Transmit,
    VarInt,
};
use quinn_udp::{BATCH_SIZE, EcnCodepoint, RecvMeta, UdpSocketState};
use std::cell::{Cell, RefCell};
use std::collections::{BTreeSet, VecDeque};
use std::future::poll_fn;
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::os::fd::OwnedFd;
use std::rc::{self, Rc};
use std::sync::Arc;
use std::task::{Poll, Waker};
use std::time::{Duration, Instant};
use steer::{CoreCids, Datagram, Steer};
pub(crate) use tls::ServerTls;
use tokio::io::Interest;
use tokio::io::unix::{AsyncFd, AsyncFdReadyGuard};

/// Whether a receive that returns fewer datagrams than it had room for has emptied the
/// socket's queue. True of `recvmmsg`, which quinn-udp calls on Linux; on other systems its
/// receive may read one datagram however much room it has.
const SHORT_BATCH_EMPTIES_QUEUE: bool = cfg!(any(target_os = "linux", target_os = "epitaph"));

const READ_LIMIT: usize = 160;

const TURNS_PER_READ: usize = 2;

/// The most bytes one send carries: the largest IPv6 packet less its header and the UDP header,
/// which IPv4 takes as well.
const MAX_SEND: usize = u16::MAX as usize - 40 - 8;

const TURN_LIMIT: usize = 16 * 1024;

const SENDS_IN_A_ROW: usize = 2;

fn send_datagrams(mtu: u16, offload: usize) -> usize {
    (MAX_SEND / usize::from(mtu)).clamp(1, offload)
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Gone;

pub(crate) struct Socket {
    fd: AsyncFd<UdpSocket>,
    udp: UdpSocketState,
    isolated: Cell<bool>,
    steer: Option<Steer>,
}

#[derive(Debug)]
enum Received {
    Batch { count: usize, last: bool },
    Nothing,
}

impl Socket {
    fn new(fd: OwnedFd, core: Option<u8>) -> io::Result<Socket> {
        let socket = UdpSocket::from(fd);
        socket.set_nonblocking(true)?;
        let udp = UdpSocketState::new((&socket).into())?;
        let steer = match core {
            Some(core) => Some(Steer::new(core, socket.local_addr()?)),
            None => None,
        };
        Ok(Socket {
            fd: registered(socket, Interest::READABLE)?,
            udp,
            isolated: Cell::new(false),
            steer,
        })
    }

    fn batch_size(&self) -> usize {
        if SHORT_BATCH_EMPTIES_QUEUE && self.isolated.get() {
            BATCH_SIZE.min(4)
        } else {
            BATCH_SIZE
        }
    }

    fn receive(
        &self,
        guard: &mut AsyncFdReadyGuard<'_, UdpSocket>,
        bufs: &mut [IoSliceMut<'_>],
        metas: &mut [RecvMeta],
    ) -> Received {
        let room = self.batch_size().min(bufs.len());
        let received = guard.try_io(|fd| {
            let (bufs, metas) = (&mut bufs[..room], &mut metas[..room]);
            self.udp.recv(fd.get_ref().into(), bufs, metas)
        });
        let count = match received {
            Ok(Ok(count)) => count,
            // The error is about a datagram sent before, and says nothing of what waits behind it.
            Ok(Err(_)) => {
                return Received::Batch {
                    count: 0,
                    last: false,
                };
            }
            Err(_would_block) => return Received::Nothing,
        };
        self.isolated.set(count == 1);
        let last = SHORT_BATCH_EMPTIES_QUEUE && count < room;
        // The reactor is edge-triggered and turns only between tasks. So the readiness given up is
        // the one this receive used, and a datagram that arrives from here on raises it again. An
        // error also ends a batch short. The kernel keeps it for the next receive, which the next
        // datagram brings about.
        if last {
            guard.clear_ready();
        }
        Received::Batch { count, last }
    }

    fn send(&self, transmit: &Transmit, contents: &[u8]) -> bool {
        self.send_on(self.fd.get_ref(), transmit, contents).is_ok()
    }

    fn send_on(&self, fd: &UdpSocket, transmit: &Transmit, contents: &[u8]) -> io::Result<()> {
        let transmit = quinn_udp::Transmit {
            destination: transmit.destination,
            ecn: transmit
                .ecn
                .and_then(|ecn| EcnCodepoint::from_bits(ecn as u8)),
            contents: &contents[..transmit.size],
            segment_size: transmit.segment_size,
            src_ip: transmit.src_ip,
        };
        match self.udp.try_send(fd.into(), &transmit) {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Err(e),
            _ => Ok(()),
        }
    }

    fn blocked(&self, transmit: Transmit) -> Option<Blocked> {
        let fd = self.fd.get_ref().try_clone().ok()?;
        let room = registered(fd, Interest::WRITABLE).ok()?;
        Some(Blocked { transmit, room })
    }

    fn has_mail(&self) -> bool {
        self.steer
            .as_ref()
            .is_some_and(|steer| !steer.inbox.is_empty())
    }

    fn mail_first(&self) -> bool {
        self.has_mail()
            && self
                .steer
                .as_ref()
                .is_some_and(|steer| !steer.socket_next.get())
    }
}

fn registered(socket: UdpSocket, interest: Interest) -> io::Result<AsyncFd<UdpSocket>> {
    // SAFETY: the `AsyncFd` owns `socket`, whose descriptor stays open and the same until
    // the `AsyncFd` is dropped.
    Ok(unsafe { AsyncFd::register_with_interest(socket, interest) }?)
}

struct Blocked {
    transmit: Transmit,
    room: AsyncFd<UdpSocket>,
}

impl Blocked {
    async fn send(&self, socket: &Socket, contents: &[u8]) {
        while let Ok(mut guard) = self.room.writable().await {
            let sent = guard.try_io(|fd| socket.send_on(fd.get_ref(), &self.transmit, contents));
            if sent.is_ok() {
                return;
            }
        }
    }
}

struct Shared {
    socket: Rc<Socket>,
    state: RefCell<EndpointState>,
    calls: Rc<Calls>,
    holders: Cell<usize>,
    stopped: Cell<bool>,
}

#[derive(Default)]
struct Calls {
    queue: RefCell<VecDeque<Turn>>,
    driver: RefCell<Option<Waker>>,
    asleep: Cell<bool>,
}

enum Turn {
    Connection(ConnectionHandle),
    Accept,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Line {
    Empty,
    Queued,
    Open,
}

struct EndpointState {
    proto: quinn_proto::Endpoint,
    conns: Conns,
    incoming: VecDeque<quinn_proto::Incoming>,
    line: Line,
    closed: bool,
    accept: Option<Waker>,
    idle: Option<Waker>,
}

#[derive(Default)]
struct Conns {
    by_handle: Vec<Option<Rc<Conn>>>,
    open: usize,
}

impl Conns {
    fn insert(&mut self, conn: &Rc<Conn>) {
        let at = conn.handle.0;
        if self.by_handle.len() <= at {
            self.by_handle.resize(at + 1, None);
        }
        self.by_handle[at] = Some(conn.clone());
        self.open += 1;
    }

    fn get(&self, handle: ConnectionHandle) -> Option<Rc<Conn>> {
        self.by_handle.get(handle.0)?.clone()
    }

    fn remove(&mut self, handle: ConnectionHandle) {
        if self.by_handle[handle.0].take().is_some() {
            self.open -= 1;
        }
    }

    fn iter(&self) -> impl Iterator<Item = &Rc<Conn>> {
        self.by_handle.iter().flatten()
    }
}

impl Calls {
    fn wake(&self) {
        if self.asleep.replace(false)
            && let Some(driver) = &*self.driver.borrow()
        {
            driver.wake_by_ref();
        }
    }
}

impl Shared {
    fn is_done(&self) -> bool {
        self.stopped.get() || self.holders.get() == 0 && self.state.borrow().conns.open == 0
    }

    async fn called(&self) {
        poll_fn(|_| {
            let queued = !self.calls.queue.borrow().is_empty();
            let called = queued || self.socket.has_mail() || self.is_done();
            self.calls.asleep.set(!called);
            if called {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
        .await;
    }
}

pub(crate) struct Endpoint(Rc<Shared>);

impl Clone for Endpoint {
    fn clone(&self) -> Self {
        self.0.holders.set(self.0.holders.get() + 1);
        Endpoint(self.0.clone())
    }
}

impl Drop for Endpoint {
    fn drop(&mut self) {
        self.0.holders.set(self.0.holders.get() - 1);
        self.0.calls.wake();
    }
}

impl Endpoint {
    pub(crate) fn new(fd: OwnedFd, config: ServerConfig, core: Option<u8>) -> io::Result<Self> {
        let (endpoint, driver) = Endpoint::with_driver(fd, config, core)?;
        tokio::task::spawn_local(driver.run());
        Ok(endpoint)
    }

    fn with_driver(
        fd: OwnedFd,
        config: ServerConfig,
        core: Option<u8>,
    ) -> io::Result<(Self, Driver)> {
        let socket = Socket::new(fd, core)?;
        let mut endpoint = EndpointConfig::default();
        if let Some(core) = core {
            endpoint.cid_generator(move || Box::new(CoreCids { core }));
        }
        let payload = endpoint.get_max_udp_payload_size().min(64 * 1024) as usize;
        let received = payload * socket.udp.gro_segments() * BATCH_SIZE;
        let proto = quinn_proto::Endpoint::new(
            Arc::new(endpoint),
            Some(Arc::new(config)),
            !socket.udp.may_fragment(),
            None,
        );
        let shared = Rc::new(Shared {
            socket: Rc::new(socket),
            state: RefCell::new(EndpointState {
                proto,
                conns: Conns::default(),
                incoming: VecDeque::new(),
                line: Line::Empty,
                closed: false,
                accept: None,
                idle: None,
            }),
            calls: Rc::default(),
            holders: Cell::new(1),
            stopped: Cell::new(false),
        });
        let driver = Driver {
            shared: shared.clone(),
            timers: BTreeSet::new(),
            received: vec![0; received].into_boxed_slice(),
            sending: Vec::new(),
            answer: Vec::new(),
            mail: Vec::new(),
            reached: Vec::new(),
            blocked: None,
            turns: 0,
            turn: 0,
            tasks_first: false,
            row: 0,
        };
        Ok((Endpoint(shared), driver))
    }

    pub(crate) fn socket(&self) -> rc::Weak<Socket> {
        Rc::downgrade(&self.0.socket)
    }

    pub(crate) fn set_server_config(&self, config: Option<ServerConfig>) {
        let mut state = self.0.state.borrow_mut();
        state.proto.set_server_config(config.map(Arc::new));
    }

    pub(crate) fn close(&self, code: VarInt, reason: &[u8]) {
        let reason = Bytes::copy_from_slice(reason);
        let conns: Vec<_> = {
            let mut state = self.0.state.borrow_mut();
            state.close();
            state.conns.iter().cloned().collect()
        };
        for conn in conns {
            conn.close(code, reason.clone());
        }
    }

    /// Stops reading, and leaves connections that are still open or closing without an endpoint.
    pub(crate) fn stop(&self) {
        self.0.stopped.set(true);
        self.0.calls.wake();
    }

    pub(crate) async fn wait_idle(&self) {
        poll_fn(|cx| {
            let mut state = self.0.state.borrow_mut();
            if state.conns.open == 0 {
                return Poll::Ready(());
            }
            state.idle = Some(cx.waker().clone());
            Poll::Pending
        })
        .await;
    }

    pub(crate) async fn accept(&self) -> Option<Incoming> {
        poll_fn(|cx| {
            let mut state = self.0.state.borrow_mut();
            if state.closed {
                return Poll::Ready(None);
            }
            let first = match state.line {
                Line::Open => state.incoming.pop_front(),
                Line::Empty | Line::Queued => None,
            };
            let Some(incoming) = first else {
                state.accept = Some(cx.waker().clone());
                return Poll::Pending;
            };
            state.line = Line::Empty;
            if !state.incoming.is_empty() {
                state.queue_attempt(&self.0.calls);
                self.0.calls.wake();
            }
            Poll::Ready(Some(Incoming {
                proto: Some(incoming),
                endpoint: self.clone(),
            }))
        })
        .await
    }
}

impl EndpointState {
    fn queue_attempt(&mut self, calls: &Calls) {
        if self.line == Line::Empty {
            self.line = Line::Queued;
            calls.queue.borrow_mut().push_back(Turn::Accept);
        }
    }

    fn close(&mut self) {
        self.closed = true;
        self.line = Line::Empty;
        for incoming in self.incoming.drain(..) {
            self.proto.ignore(incoming);
        }
        let waiting = [self.accept.take(), self.idle.take()];
        waiting.into_iter().flatten().for_each(Waker::wake);
    }
}

pub(crate) struct Incoming {
    proto: Option<quinn_proto::Incoming>,
    endpoint: Endpoint,
}

impl Incoming {
    pub(crate) fn remote_address(&self) -> SocketAddr {
        self.proto
            .as_ref()
            .expect("only `accept` and the drop take it, which end the value")
            .remote_address()
    }

    pub(crate) async fn accept(mut self) -> Result<Connection, ConnectionError> {
        let shared = self.endpoint.0.clone();
        if shared.state.borrow().closed {
            return Err(ConnectionError::LocallyClosed);
        }
        let incoming = self.proto.take().expect("only the drop takes it as well");
        let mut answer = Vec::new();
        let accepted = {
            let mut state = shared.state.borrow_mut();
            state
                .proto
                .accept(incoming, Instant::now(), &mut answer, None)
        };
        let (handle, proto) = accepted.map_err(|error| {
            if let Some(transmit) = error.response {
                shared.socket.send(&transmit, &answer);
            }
            error.cause
        })?;
        let conn = Connection::new(&shared, handle, proto);
        conn.connected().await?;
        Ok(conn)
    }
}

impl Drop for Incoming {
    fn drop(&mut self) {
        if let Some(incoming) = self.proto.take() {
            let shared = &self.endpoint.0;
            let mut answer = Vec::new();
            let transmit = {
                let mut state = shared.state.borrow_mut();
                state.proto.refuse(incoming, &mut answer)
            };
            shared.socket.send(&transmit, &answer);
        }
    }
}

struct Driver {
    shared: Rc<Shared>,
    timers: BTreeSet<(Instant, ConnectionHandle)>,
    received: Box<[u8]>,
    sending: Vec<u8>,
    answer: Vec<u8>,
    mail: Vec<Datagram>,
    reached: Vec<ConnectionHandle>,
    blocked: Option<Blocked>,
    turns: usize,
    turn: usize,
    tasks_first: bool,
    row: usize,
}

impl Driver {
    async fn run(mut self) {
        let shared = self.shared.clone();
        let socket = &shared.socket;
        poll_fn(|cx| {
            if let Some(steer) = &socket.steer {
                steer.inbox.set_reader(Some(cx.waker().clone()));
            }
            shared.calls.driver.replace(Some(cx.waker().clone()));
            Poll::Ready(())
        })
        .await;
        let timer = tokio::time::sleep(Duration::ZERO);
        tokio::pin!(timer);
        let mut timer_at = None;
        while !shared.is_done() {
            if self.turns > 0 && self.blocked.is_none() {
                self.turns -= 1;
                self.serve_next();
            } else if socket.mail_first() {
                self.read_mail();
            } else {
                let due = self.timers.first().map(|&(at, _)| at);
                if let Some(at) = due
                    && due != timer_at
                {
                    timer.as_mut().reset(at.into());
                    timer_at = due;
                }
                let blocked = self.blocked.as_ref();
                tokio::select! {
                    biased;
                    () = async {
                        match blocked {
                            Some(blocked) => blocked.send(socket, &self.sending).await,
                            None => std::future::pending().await,
                        }
                    } => self.blocked = None,
                    readable = socket.fd.readable() => match readable {
                        Ok(mut guard) => self.read(&mut guard),
                        Err(_) => break,
                    },
                    () = &mut timer, if due.is_some() => {
                        self.expire(Instant::now());
                        self.dispatch();
                    }
                    () = shared.called(), if blocked.is_none() => self.serve_next(),
                }
                shared.calls.asleep.set(false);
            }
            if self.turn >= TURN_LIMIT {
                self.turn = 0;
                self.tasks_first = false;
                tokio::task::yield_now().await;
            } else if std::mem::take(&mut self.tasks_first) {
                ready_tasks().await;
            }
        }
    }

    fn read(&mut self, guard: &mut AsyncFdReadyGuard<'_, UdpSocket>) {
        let shared = self.shared.clone();
        let steer = shared.socket.steer.as_ref();
        if let Some(steer) = steer {
            steer.socket_next.set(false);
        }
        let mut space = std::mem::take(&mut self.received);
        let mut messages = space.chunks_mut(space.len() / BATCH_SIZE);
        let mut bufs: [IoSliceMut; BATCH_SIZE] = std::array::from_fn(|_| {
            IoSliceMut::new(messages.next().expect("a buffer for each message"))
        });
        let mut metas = [RecvMeta::default(); BATCH_SIZE];
        let now = Instant::now();
        let mut read = 0;
        while let Received::Batch { count, last } =
            shared.socket.receive(guard, &mut bufs, &mut metas)
        {
            read += 1;
            for (meta, buf) in metas.iter().zip(&bufs).take(count) {
                for datagram in buf[..meta.len].chunks(meta.stride.max(1)) {
                    read += 1;
                    if !steer.is_some_and(|steer| steer.pass(datagram, meta)) {
                        self.handle(now, meta.addr, meta.dst_ip, meta.ecn, datagram);
                    }
                }
            }
            if last {
                break;
            }
            if read >= READ_LIMIT {
                self.turn = TURN_LIMIT;
                break;
            }
        }
        self.received = space;
        self.expire(now);
        self.dispatch();
        let queued = shared.calls.queue.borrow().len();
        self.turns = if read >= READ_LIMIT {
            queued
        } else {
            queued.min(TURNS_PER_READ)
        };
    }

    fn dispatch(&mut self) {
        let state = self.shared.state.borrow();
        for handle in self.reached.drain(..) {
            if let Some(conn) = state.conns.get(handle) {
                self.tasks_first |= conn.dispatch();
            }
        }
    }

    fn read_mail(&mut self) {
        let shared = self.shared.clone();
        let Some(steer) = &shared.socket.steer else {
            return;
        };
        steer.socket_next.set(true);
        let mut mail = std::mem::take(&mut self.mail);
        steer.inbox.take(&mut mail, BATCH_SIZE);
        let now = Instant::now();
        for datagram in mail.drain(..) {
            self.turn += datagram.bytes.len();
            self.handle(
                now,
                datagram.addr,
                datagram.dst_ip,
                datagram.ecn,
                &datagram.bytes,
            );
        }
        self.mail = mail;
        self.dispatch();
    }

    fn handle(
        &mut self,
        now: Instant,
        from: SocketAddr,
        dst_ip: Option<IpAddr>,
        ecn: Option<EcnCodepoint>,
        datagram: &[u8],
    ) {
        let mut state = self.shared.state.borrow_mut();
        let state = &mut *state;
        self.answer.clear();
        let ecn = ecn.and_then(|ecn| quinn_proto::EcnCodepoint::from_bits(ecn as u8));
        let datagram = BytesMut::from(datagram);
        match state
            .proto
            .handle(now, from, dst_ip, ecn, datagram, &mut self.answer)
        {
            Some(DatagramEvent::ConnectionEvent(handle, event)) => {
                if let Some(conn) = state.conns.get(handle) {
                    conn.state.borrow_mut().proto.handle_event(event);
                    conn.queue();
                    if self.reached.last() != Some(&handle) {
                        self.reached.push(handle);
                    }
                }
            }
            Some(DatagramEvent::NewConnection(incoming)) if state.closed => {
                let transmit = state.proto.refuse(incoming, &mut self.answer);
                self.shared.socket.send(&transmit, &self.answer);
            }
            Some(DatagramEvent::NewConnection(incoming)) => {
                state.incoming.push_back(incoming);
                state.queue_attempt(&self.shared.calls);
            }
            Some(DatagramEvent::Response(transmit)) => {
                self.shared.socket.send(&transmit, &self.answer);
            }
            None => {}
        }
    }

    fn expire(&mut self, now: Instant) {
        while let Some(&(at, handle)) = self.timers.first()
            && at <= now
        {
            self.timers.pop_first();
            let conn = self.shared.state.borrow().conns.get(handle);
            if let Some(conn) = conn {
                let mut state = conn.state.borrow_mut();
                state.timeout = None;
                state.proto.handle_timeout(now);
                conn.queue();
                self.reached.push(handle);
            }
        }
    }

    fn serve_next(&mut self) {
        let next = self.shared.calls.queue.borrow_mut().pop_front();
        let handle = match next {
            Some(Turn::Connection(handle)) => handle,
            Some(Turn::Accept) => return self.admit(),
            None => return self.read_mail(),
        };
        // A connection that ended while queued may have left its handle to another one, which a
        // turn it did not ask for does not hurt.
        let conn = self.shared.state.borrow().conns.get(handle);
        if let Some(conn) = conn {
            conn.queued.set(false);
            self.serve(&conn);
        }
    }

    fn admit(&self) {
        let mut state = self.shared.state.borrow_mut();
        if state.line == Line::Queued {
            state.line = Line::Open;
            state.accept.take().into_iter().for_each(Waker::wake);
        }
    }

    fn serve(&mut self, conn: &Conn) {
        let sent = self.send(conn);
        if sent >= TURN_LIMIT && self.row + 1 < SENDS_IN_A_ROW {
            self.row += 1;
            conn.queue_first();
        } else {
            self.row = 0;
            if sent > 0 {
                conn.queue();
            }
        }
        let mut drained = false;
        loop {
            let event = conn.state.borrow_mut().proto.poll_endpoint_events();
            let Some(event) = event else {
                break;
            };
            drained |= event.is_drained();
            let mut endpoint = self.shared.state.borrow_mut();
            if let Some(event) = endpoint.proto.handle_event(conn.handle, event) {
                conn.state.borrow_mut().proto.handle_event(event);
                conn.queue();
            }
        }
        conn.dispatch();
        let timeout = if drained {
            None
        } else {
            conn.state.borrow_mut().proto.poll_timeout()
        };
        self.set_timeout(conn, timeout);
        if drained {
            let mut endpoint = self.shared.state.borrow_mut();
            endpoint.conns.remove(conn.handle);
            if endpoint.conns.open == 0
                && let Some(waker) = endpoint.idle.take()
            {
                waker.wake();
            }
        }
    }

    fn send(&mut self, conn: &Conn) -> usize {
        let socket = &self.shared.socket;
        self.sending.clear();
        let transmit = {
            let proto = &mut conn.state.borrow_mut().proto;
            let datagrams = send_datagrams(proto.current_mtu(), socket.udp.max_gso_segments());
            proto.poll_transmit(Instant::now(), datagrams, &mut self.sending)
        };
        let Some(transmit) = transmit else {
            return 0;
        };
        let sent = transmit.size;
        self.turn += sent;
        if !socket.send(&transmit, &self.sending) {
            self.blocked = socket.blocked(transmit);
        }
        sent
    }

    fn set_timeout(&mut self, conn: &Conn, timeout: Option<Instant>) {
        let before = std::mem::replace(&mut conn.state.borrow_mut().timeout, timeout);
        if before == timeout {
            return;
        }
        if let Some(before) = before {
            self.timers.remove(&(before, conn.handle));
        }
        if let Some(timeout) = timeout {
            self.timers.insert((timeout, conn.handle));
        }
    }
}

async fn ready_tasks() {
    let mut waited = false;
    poll_fn(|cx| {
        if std::mem::replace(&mut waited, true) {
            return Poll::Ready(());
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    })
    .await;
}

impl Drop for Driver {
    fn drop(&mut self) {
        if let Some(steer) = &self.shared.socket.steer {
            steer.inbox.set_reader(None);
        }
        let conns = {
            let mut state = self.shared.state.borrow_mut();
            state.close();
            std::mem::take(&mut state.conns)
        };
        conns.iter().for_each(|conn| conn.abandon());
        self.shared.calls.driver.take();
    }
}

#[cfg(test)]
mod tests;
