//! quinn on a core: where its tasks run and how it reads its socket.
//!
//! quinn drives every endpoint and every connection from a task of its own, which it starts
//! through its [`quinn::Runtime`]. Its tokio runtime puts them on the runtime's queue, while a
//! core's own tasks, the request streams among them, run in the core's `LocalSet`. Each time a
//! task of one queue wakes a task of the other, tokio's current-thread scheduler asks the
//! reactor for events before it switches: a system call that seldom finds anything, for every
//! HTTP/3 request. [`CoreRuntime`] starts quinn's tasks in the `LocalSet`, next to the tasks
//! they wake.
//!
//! [`CoreSocket`] is the UDP socket it gives quinn. quinn reads a socket until a receive finds
//! nothing, one system call per wake-up spent on the `EAGAIN`. Where a batch that comes back
//! short already says the queue is empty, [`CoreSocket`] gives up the socket's readiness
//! there, and the receive after it waits on the reactor.
//!
//! The reactor watches the socket for reading alone. A UDP socket turns writable again each
//! time the kernel frees a datagram it sent, right away on loopback and a veth, at the end of
//! the transmit on a NIC: watched for writing too, every response would end the reactor's
//! next wait at once, on an event no task waits for. A send goes straight to the socket, and
//! only one that finds it full has the reactor watch it for room, through a descriptor of its
//! own that goes once the room is there.
//!
//! The kernel gives each datagram to one core's socket by the addresses it travels between.
//! When a client's address changes (a NAT that forgets its mapping, a phone that moves from
//! Wi-Fi to its mobile network), a connection's datagrams start to arrive at another core,
//! which does not know the connection. So a connection ID issued here names its core
//! ([`CoreCids`]), and a [`CoreSocket`] passes a datagram for another core's connection to
//! that core's socket, which hands it to quinn as if it had read it: the connection migrates
//! as RFC 9000 section 9 describes, wherever its datagrams land.

use quinn::udp::{BATCH_SIZE, RecvMeta, Transmit, UdpSocketState};
use quinn::{
    AsyncTimer, AsyncUdpSocket, ConnectionId, ConnectionIdGenerator, Runtime, TokioRuntime,
    UdpSender,
};
use quinn_proto::InvalidCid;
use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::future::Future;
use std::hash::{BuildHasher, RandomState};
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::task::{Context, Poll, Waker, ready};
use std::time::{Duration, Instant};
use tokio::io::Interest;
use tokio::io::unix::AsyncFd;

/// Whether a receive that returns fewer datagrams than it had room for has emptied the
/// socket's queue. True of `recvmmsg`, which quinn-udp calls on Linux; on other systems its
/// receive may read one datagram however much room it has.
const SHORT_BATCH_EMPTIES_QUEUE: bool = cfg!(target_os = "linux");

/// quinn's tokio runtime, with quinn's tasks started in the calling core's `LocalSet` and
/// [`CoreSocket`] for a socket.
#[derive(Debug)]
pub(crate) struct CoreRuntime {
    /// The core's index when a connection ID can name it, for [`CoreSocket`] to pass on the
    /// datagrams of other cores' connections.
    pub core: Option<u8>,
}

/// The connection IDs of a core's endpoint: the core's index, a nonce, and a tag over both
/// under a key the process draws at start. The tag tells an ID issued here from any other
/// eight bytes, so no core passes on, or answers with a stateless reset, a datagram that
/// only looks like one of this process's connections.
#[derive(Debug)]
pub(crate) struct CoreCids {
    pub core: u8,
}

const CID_LEN: usize = 8;
const CID_NONCE: std::ops::Range<usize> = 1..4;
const CID_TAG: std::ops::Range<usize> = 4..8;

fn cid_tag(core: u8, nonce: &[u8]) -> [u8; 4] {
    static KEY: OnceLock<RandomState> = OnceLock::new();
    let hash = KEY.get_or_init(RandomState::new).hash_one((core, nonce));
    (hash as u32).to_le_bytes()
}

/// The core that issued `cid`, if this process did.
fn cid_core(cid: &[u8]) -> Option<u8> {
    let issued = cid.len() == CID_LEN && cid_tag(cid[0], &cid[CID_NONCE]) == cid[CID_TAG];
    issued.then(|| cid[0])
}

impl ConnectionIdGenerator for CoreCids {
    /// The nonce leaves a core 2^24 IDs, as quinn's own generator does; the endpoint asks
    /// again when it draws one in use.
    fn generate_cid(&mut self) -> ConnectionId {
        let mut cid = [0u8; CID_LEN];
        cid[0] = self.core;
        aws_lc_rs::rand::fill(&mut cid[CID_NONCE]).expect("the system gives random bytes");
        let tag = cid_tag(self.core, &cid[CID_NONCE]);
        cid[CID_TAG].copy_from_slice(&tag);
        ConnectionId::new(&cid)
    }

    fn validate(&self, cid: ConnectionId) -> Result<(), InvalidCid> {
        match cid_core(&cid) {
            Some(core) if core == self.core => Ok(()),
            _ => Err(InvalidCid),
        }
    }

    fn cid_len(&self) -> usize {
        CID_LEN
    }

    fn cid_lifetime(&self) -> Option<Duration> {
        None
    }
}

/// Datagrams other cores read for connections of one core's socket.
#[derive(Debug, Default)]
struct Inbox {
    /// How many wait, so the owner looks without taking the lock.
    waiting: AtomicUsize,
    state: Mutex<InboxState>,
}

#[derive(Debug, Default)]
struct InboxState {
    datagrams: VecDeque<(RecvMeta, Vec<u8>)>,
    /// The owner's endpoint task, when it waits for a datagram.
    reader: Option<Waker>,
}

/// More than a core passes on in one receive. A sender that outruns the owner loses
/// datagrams here, as it would in the socket's own buffer.
const INBOX_LIMIT: usize = 1024;

impl Inbox {
    fn push(&self, meta: RecvMeta, datagram: &[u8]) {
        let mut state = self.state.lock().expect("no holder of the lock panics");
        if state.datagrams.len() >= INBOX_LIMIT {
            return;
        }
        state.datagrams.push_back((meta, datagram.to_vec()));
        self.waiting.store(state.datagrams.len(), Ordering::Release);
        let reader = state.reader.take();
        drop(state);
        if let Some(reader) = reader {
            reader.wake();
        }
    }

    /// Moves waiting datagrams into `bufs`, one each. With none waiting and a `reader`, that
    /// task is woken by the next one.
    fn take(
        &self,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
        reader: Option<&Waker>,
    ) -> usize {
        let mut state = self.state.lock().expect("no holder of the lock panics");
        let mut taken = 0;
        while taken < bufs.len().min(meta.len()) {
            let Some((from, datagram)) = state.datagrams.pop_front() else {
                break;
            };
            // quinn's buffers hold the largest datagram a socket reads.
            if let Some(buf) = bufs[taken].get_mut(..datagram.len()) {
                buf.copy_from_slice(&datagram);
                meta[taken] = from;
                taken += 1;
            }
        }
        self.waiting.store(state.datagrams.len(), Ordering::Release);
        if taken == 0
            && let Some(reader) = reader
            && !state.reader.as_ref().is_some_and(|r| r.will_wake(reader))
        {
            state.reader = Some(reader.clone());
        }
        taken
    }
}

/// The inbox of each core's socket, by the address the sockets share and the core.
type Inboxes = Mutex<HashMap<(SocketAddr, u8), Weak<Inbox>>>;

fn inboxes() -> &'static Inboxes {
    static INBOXES: OnceLock<Inboxes> = OnceLock::new();
    INBOXES.get_or_init(Mutex::default)
}

/// What a socket needs to pass datagrams on and to be passed them.
#[derive(Debug)]
struct Steer {
    core: u8,
    /// The address every core's socket of this listener is bound to.
    local: SocketAddr,
    inbox: Arc<Inbox>,
    /// Set by a receive the inbox answered, for the next one to read the socket: datagrams
    /// that keep coming from other cores do not hold up the socket's own.
    socket_next: AtomicBool,
}

impl Steer {
    /// Passes `datagram` to the core its connection ID names, when that is another core of
    /// this listener. Only a packet with a short header is looked at: a long header belongs
    /// to a handshake, which stays where its first packet arrived (RFC 9000 section 9: no
    /// migration before the handshake is confirmed).
    fn pass(&self, datagram: &[u8], meta: &RecvMeta) -> bool {
        let elsewhere =
            datagram.len() > CID_LEN && datagram[0] & 0x80 == 0 && datagram[1] != self.core;
        if !elsewhere {
            return false;
        }
        let Some(core) = cid_core(&datagram[1..=CID_LEN]) else {
            return false;
        };
        let inboxes = inboxes().lock().expect("no holder of the lock panics");
        let Some(inbox) = inboxes.get(&(self.local, core)).and_then(Weak::upgrade) else {
            return false;
        };
        drop(inboxes);
        let mut meta = *meta;
        meta.len = datagram.len();
        meta.stride = datagram.len();
        inbox.push(meta, datagram);
        true
    }

    /// Passes on what of a receive belongs to other cores and closes the gaps it leaves,
    /// with the datagrams that stay in the order they were read. Returns how many of the
    /// `received` buffers still hold datagrams.
    fn sort(&self, bufs: &mut [IoSliceMut<'_>], meta: &mut [RecvMeta], received: usize) -> usize {
        let mut filled = 0;
        for at in 0..received {
            let len = meta[at].len;
            // A buffer holds one datagram, or several of `stride` bytes the kernel joined.
            let stride = meta[at].stride.max(1);
            let mut kept = 0;
            let mut from = 0;
            while from < len {
                let to = (from + stride).min(len);
                if !self.pass(&bufs[at][from..to], &meta[at]) {
                    if kept < from {
                        bufs[at].copy_within(from..to, kept);
                    }
                    kept += to - from;
                }
                from = to;
            }
            if kept == 0 && len > 0 {
                continue;
            }
            meta[at].len = kept;
            meta[at].stride = meta[at].stride.min(kept);
            if filled < at {
                // A buffer before this one was left with nothing.
                let (before, rest) = bufs.split_at_mut(at);
                before[filled][..kept].copy_from_slice(&rest[0][..kept]);
                meta[filled] = meta[at];
            }
            filled += 1;
        }
        filled
    }
}

impl Runtime for CoreRuntime {
    fn new_timer(&self, at: Instant) -> Pin<Box<dyn AsyncTimer>> {
        TokioRuntime.new_timer(at)
    }

    /// quinn starts a task where an endpoint is built and where a connection is accepted, both
    /// of which a core does from a task of its `LocalSet`.
    fn spawn(&self, future: Pin<Box<dyn Future<Output = ()> + Send>>) {
        tokio::task::spawn_local(future);
    }

    fn wrap_udp_socket(&self, socket: std::net::UdpSocket) -> io::Result<Box<dyn AsyncUdpSocket>> {
        Ok(Box::new(CoreSocket::new(socket, self.core)?))
    }

    fn now(&self) -> Instant {
        TokioRuntime.now()
    }
}

/// A core's UDP socket, as quinn uses it: the endpoint reads it, and each connection sends
/// on it through a [`Sender`] of its own. Only for a current-thread runtime: a receive that
/// empties the queue gives up the socket's readiness, which relies on the reactor reporting
/// no event while a task runs.
#[derive(Debug)]
pub(crate) struct CoreSocket {
    io: Arc<SocketIo>,
    /// After an isolated datagram, prepare fewer message headers for recvmmsg.
    /// Any larger receive restores the full batch on the next call.
    isolated: AtomicBool,
    steer: Option<Steer>,
}

/// The socket itself, shared by its reader and its senders, registered with the reactor for
/// reading alone.
#[derive(Debug)]
pub(crate) struct SocketIo {
    io: AsyncFd<std::net::UdpSocket>,
    state: UdpSocketState,
}

impl CoreSocket {
    /// quinn's hold on the socket: gone once its endpoint and every connection that sends
    /// on it are, which is when nothing in this process reads or writes the socket any more.
    pub fn hold(&self) -> Weak<SocketIo> {
        Arc::downgrade(&self.io)
    }

    pub fn new(socket: std::net::UdpSocket, core: Option<u8>) -> io::Result<Self> {
        let steer = match core {
            Some(core) => {
                let local = socket.local_addr()?;
                let inbox = Arc::new(Inbox::default());
                let mut inboxes = inboxes().lock().expect("no holder of the lock panics");
                inboxes.insert((local, core), Arc::downgrade(&inbox));
                Some(Steer {
                    core,
                    local,
                    inbox,
                    socket_next: AtomicBool::new(false),
                })
            }
            None => None,
        };
        socket.set_nonblocking(true)?;
        let io = SocketIo {
            state: UdpSocketState::new((&socket).into())?,
            io: registered(socket, Interest::READABLE)?,
        };
        Ok(Self {
            io: Arc::new(io),
            isolated: AtomicBool::new(false),
            steer,
        })
    }

    fn batch_size(&self) -> usize {
        if SHORT_BATCH_EMPTIES_QUEUE && self.isolated.load(Ordering::Relaxed) {
            BATCH_SIZE.min(4)
        } else {
            BATCH_SIZE
        }
    }
}

impl AsyncUdpSocket for CoreSocket {
    fn create_sender(&self) -> Pin<Box<dyn UdpSender>> {
        Box::pin(Sender {
            io: self.io.clone(),
            wait: None,
        })
    }

    fn poll_recv(
        &mut self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let inbox = self.steer.as_ref().map(|steer| &steer.inbox);
        if let Some(steer) = &self.steer
            && steer.inbox.waiting.load(Ordering::Acquire) > 0
            && !steer.socket_next.swap(false, Ordering::Relaxed)
        {
            let taken = steer.inbox.take(bufs, meta, None);
            if taken > 0 {
                steer.socket_next.store(true, Ordering::Relaxed);
                return Poll::Ready(Ok(taken));
            }
        }
        loop {
            let Poll::Ready(readable) = self.io.io.poll_read_ready(cx)? else {
                // Nothing on the socket: the task waits for another core's datagram as well.
                return match inbox.map(|inbox| inbox.take(bufs, meta, Some(cx.waker()))) {
                    Some(taken @ 1..) => Poll::Ready(Ok(taken)),
                    _ => Poll::Pending,
                };
            };
            let mut readable = readable;
            let room = bufs.len().min(self.batch_size());
            let state = &self.io.state;
            let received = readable
                .try_io(|socket| state.recv(socket.get_ref().into(), &mut bufs[..room], meta));
            let Ok(Ok(received)) = received else {
                continue;
            };
            if SHORT_BATCH_EMPTIES_QUEUE {
                self.isolated.store(received == 1, Ordering::Relaxed);
                // The reactor is edge-triggered and turns only between tasks, so the
                // readiness given up is the one this receive used, and a datagram that
                // arrives from here on raises it again. An error also ends a batch short:
                // the kernel keeps it for the next receive, which the next datagram brings
                // about.
                if received < room {
                    readable.clear_ready();
                }
            }
            drop(readable);
            let ours = match &self.steer {
                Some(steer) => steer.sort(bufs, meta, received),
                None => received,
            };
            // A receive that held only other cores' datagrams is no receive for quinn.
            if ours > 0 || received == 0 {
                return Poll::Ready(Ok(ours));
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.io.io.get_ref().local_addr()
    }

    fn may_fragment(&self) -> bool {
        self.io.state.may_fragment()
    }

    fn max_receive_segments(&self) -> usize {
        self.io.state.gro_segments()
    }
}

impl Drop for CoreSocket {
    fn drop(&mut self) {
        let Some(steer) = &self.steer else {
            return;
        };
        let mut inboxes = inboxes().lock().expect("no holder of the lock panics");
        let key = (steer.local, steer.core);
        // A socket bound to the address since then has the entry.
        if inboxes
            .get(&key)
            .is_some_and(|inbox| inbox.ptr_eq(&Arc::downgrade(&steer.inbox)))
        {
            inboxes.remove(&key);
        }
    }
}

/// `socket`, registered with the reactor for `interest` alone.
fn registered(
    socket: std::net::UdpSocket,
    interest: Interest,
) -> io::Result<AsyncFd<std::net::UdpSocket>> {
    // SAFETY: the `AsyncFd` owns `socket`, whose descriptor stays open and the same until
    // the `AsyncFd` is dropped.
    Ok(unsafe { AsyncFd::register_with_interest(socket, interest) }?)
}

/// One connection's sends on its core's socket. A send goes straight to the socket: only one
/// that finds it full registers a descriptor of the socket with the reactor, for writing, and
/// waits on it for room.
struct Sender {
    io: Arc<SocketIo>,
    wait: Option<AsyncFd<std::net::UdpSocket>>,
}

impl UdpSender for Sender {
    fn poll_send(
        mut self: Pin<&mut Self>,
        transmit: &Transmit<'_>,
        cx: &mut Context,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        loop {
            if let Some(wait) = &this.wait {
                drop(ready!(wait.poll_write_ready(cx))?);
                this.wait = None;
            }
            let io = &this.io;
            // quinn-udp reports only a full socket; any other failure drops the datagram,
            // as a lossy path would.
            match io.state.try_send(io.io.get_ref().into(), transmit) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    let socket = io.io.get_ref().try_clone()?;
                    this.wait = Some(registered(socket, Interest::WRITABLE)?);
                }
                sent => return Poll::Ready(sent),
            }
        }
    }

    fn max_transmit_segments(&self) -> usize {
        self.io.state.max_gso_segments()
    }
}

impl fmt::Debug for Sender {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Sender").finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::UdpSocket;
    use std::time::Duration;

    /// Room for one datagram, or for the run of them a kernel may coalesce into one buffer.
    const ROOM: usize = 2048;

    /// A [`CoreSocket`] on loopback and a plain socket that sends to it.
    fn pair() -> (CoreSocket, UdpSocket) {
        let receiver = UdpSocket::bind("127.0.0.1:0").unwrap();
        receiver.set_nonblocking(true).unwrap();
        let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
        sender.connect(receiver.local_addr().unwrap()).unwrap();
        (CoreSocket::new(receiver, None).unwrap(), sender)
    }

    /// The sockets of cores 0 and 1 of one listener, and a plain socket that sends to it.
    fn cores() -> ([CoreSocket; 2], UdpSocket) {
        use crate::net::listen;
        use crate::plan::ListenerKind;
        let any = "127.0.0.1:0".parse().unwrap();
        let first = UdpSocket::from(listen::bind(any, ListenerKind::Quic).unwrap());
        let addr = first.local_addr().unwrap();
        let second = UdpSocket::from(listen::bind(addr, ListenerKind::Quic).unwrap());
        let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
        sender.connect(addr).unwrap();
        let sockets = [(first, 0), (second, 1)]
            .map(|(socket, core)| CoreSocket::new(socket, Some(core)).unwrap());
        (sockets, sender)
    }

    /// A packet of `len` bytes of `mark` with a short header, for the connection `cid`.
    fn short(cid: &[u8], mark: u8, len: usize) -> Vec<u8> {
        let mut packet = vec![mark; len];
        packet[0] = 0x40;
        packet[1..=CID_LEN].copy_from_slice(cid);
        packet
    }

    /// Reads both cores' sockets as quinn does until `want` datagrams have come. Each comes
    /// with the core whose socket gave it out and the address it is said to come from.
    async fn arrivals(
        sockets: &mut [CoreSocket; 2],
        want: usize,
    ) -> Vec<(usize, Vec<u8>, SocketAddr)> {
        let mut arrivals = Vec::new();
        let read = std::future::poll_fn(|cx| {
            loop {
                let before = arrivals.len();
                for (core, socket) in sockets.iter_mut().enumerate() {
                    let mut space = vec![0u8; BATCH_SIZE * ROOM];
                    let mut meta = [RecvMeta::default(); BATCH_SIZE];
                    let mut bufs: Vec<IoSliceMut<'_>> =
                        space.chunks_mut(ROOM).map(IoSliceMut::new).collect();
                    let Poll::Ready(received) = socket.poll_recv(cx, &mut bufs, &mut meta) else {
                        continue;
                    };
                    for (buf, meta) in bufs.iter().zip(&meta).take(received.expect("receive")) {
                        for datagram in buf[..meta.len].chunks(meta.stride) {
                            arrivals.push((core, datagram.to_vec(), meta.addr));
                        }
                    }
                }
                if arrivals.len() >= want {
                    return Poll::Ready(());
                }
                if arrivals.len() == before {
                    return Poll::Pending;
                }
            }
        });
        tokio::time::timeout(Duration::from_secs(10), read)
            .await
            .expect("every datagram sent arrives");
        arrivals
    }

    /// One receive of up to a batch: how many buffers it filled, and the datagrams in them.
    fn batch(socket: &mut CoreSocket, cx: &mut Context) -> Poll<(usize, Vec<Vec<u8>>)> {
        let mut space = vec![0u8; BATCH_SIZE * ROOM];
        let mut meta = [RecvMeta::default(); BATCH_SIZE];
        let mut bufs: Vec<IoSliceMut<'_>> = space.chunks_mut(ROOM).map(IoSliceMut::new).collect();
        let received = ready!(socket.poll_recv(cx, &mut bufs, &mut meta)).expect("receive");
        let datagrams = bufs
            .iter()
            .zip(&meta)
            .take(received)
            .flat_map(|(buf, meta)| buf[..meta.len].chunks(meta.stride))
            .map(<[u8]>::to_vec)
            .collect();
        Poll::Ready((received, datagrams))
    }

    /// Reads the socket as quinn does, batch after batch until a receive finds nothing, and
    /// resolves once `want` datagrams have come.
    async fn receive(socket: &mut CoreSocket, want: usize) -> Vec<Vec<u8>> {
        let mut datagrams = Vec::new();
        let read = std::future::poll_fn(|cx| {
            loop {
                match batch(socket, cx) {
                    Poll::Ready((_, more)) => datagrams.extend(more),
                    Poll::Pending if datagrams.len() < want => return Poll::Pending,
                    Poll::Pending => return Poll::Ready(()),
                }
            }
        });
        tokio::time::timeout(Duration::from_secs(10), read)
            .await
            .expect("every datagram sent arrives");
        datagrams
    }

    /// Every datagram arrives, whatever the receive before it did to the socket's readiness:
    /// one alone, a short batch, a full one and more than one batch holds, sent to a socket
    /// nobody reads at the time and to one whose reader already waits.
    #[tokio::test]
    async fn datagrams_arrive_after_the_queue_was_emptied() {
        let (mut socket, sender) = pair();
        let mut sent = 0u32;
        let bursts = [
            1,
            1,
            3,
            BATCH_SIZE,
            1,
            2 * BATCH_SIZE + 1,
            1,
            BATCH_SIZE - 1,
            2,
        ];
        for (round, burst) in bursts.into_iter().enumerate() {
            let first = sent;
            let mut send = || {
                for _ in 0..burst {
                    sender.send(&sent.to_be_bytes()).unwrap();
                    sent += 1;
                }
            };
            let got = if round % 2 == 0 {
                send();
                receive(&mut socket, burst).await
            } else {
                let (got, ()) = tokio::join!(biased; receive(&mut socket, burst), async { send() });
                got
            };
            let expected: Vec<Vec<u8>> = (first..sent).map(|n| n.to_be_bytes().to_vec()).collect();
            assert_eq!(got, expected, "a burst of {burst}");
        }
    }

    /// A batch that comes back short leaves the socket unreadable without a receive to find
    /// that out, and a full batch leaves it readable, since more may wait.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_short_batch_gives_up_the_readiness() {
        let (mut socket, sender) = pair();
        let mut cx = Context::from_waker(std::task::Waker::noop());
        for burst in [1, BATCH_SIZE - 1, BATCH_SIZE, 2 * BATCH_SIZE + 3] {
            for _ in 0..burst {
                sender.send(b"datagram").unwrap();
            }
            let mut received = 0;
            while received < burst {
                drop(socket.io.io.readable().await.unwrap());
                let room = socket.batch_size();
                let Poll::Ready((filled, datagrams)) = batch(&mut socket, &mut cx) else {
                    continue;
                };
                received += datagrams.len();
                let readable = socket.io.io.try_io(Interest::READABLE, |_| Ok(())).is_ok();
                assert_eq!(readable, filled == room, "a burst of {burst}");
                if filled == 1 {
                    assert!(socket.batch_size() < BATCH_SIZE);
                } else {
                    assert_eq!(socket.batch_size(), BATCH_SIZE);
                }
            }
            if socket.io.io.try_io(Interest::READABLE, |_| Ok(())).is_ok() {
                assert!(
                    batch(&mut socket, &mut cx).is_pending(),
                    "the queue is empty"
                );
            }
        }
    }

    /// A connection ID tells which core issued it, to that core's endpoint and to no other,
    /// and no longer once a bit of it has changed.
    #[test]
    fn a_connection_id_names_its_core() {
        let mut ids = CoreCids { core: 3 };
        assert_eq!(ids.cid_len(), CID_LEN);
        for _ in 0..64 {
            let cid = ids.generate_cid();
            assert_eq!(cid.len(), CID_LEN);
            assert_eq!(cid_core(&cid), Some(3));
            assert!(ids.validate(cid).is_ok());
            assert!(CoreCids { core: 4 }.validate(cid).is_err());
            for bit in 0..8 * CID_LEN {
                let mut other = cid.to_vec();
                other[bit / 8] ^= 1 << (bit % 8);
                assert_eq!(cid_core(&other), None, "bit {bit} of {cid}");
                assert!(ids.validate(ConnectionId::new(&other)).is_err());
            }
        }
        assert_eq!(cid_core(&[]), None);
        assert_eq!(cid_core(&[3; CID_LEN + 1]), None);
    }

    /// RFC 9000 section 5.1: a connection ID keeps a change of address from delivering a
    /// connection's packets to the wrong endpoint. The kernel picks a core's socket by the
    /// addresses, so what one sender sends lands at one core, whatever connection it is for.
    /// A packet with a short header comes out of the socket of the core its connection ID
    /// names, in the order sent and with the sender's address. Every other datagram comes
    /// out once, of whichever socket: a long header, an ID no core issued, too few bytes.
    #[tokio::test]
    async fn a_packet_comes_out_of_the_socket_of_its_connections_core() {
        let (mut sockets, sender) = cores();
        let from = sender.local_addr().unwrap();
        let mut ids = [CoreCids { core: 0 }, CoreCids { core: 1 }];
        let mut mark = 0u8;
        for (round, burst) in [1, 5, BATCH_SIZE, 2 * BATCH_SIZE + 1, 2]
            .into_iter()
            .enumerate()
        {
            let mut sent: Vec<(Option<usize>, Vec<u8>)> = Vec::new();
            for n in 0..burst {
                let core = n % 2;
                let cid = ids[core].generate_cid();
                let packet = short(&cid, mark, 40 + n % 7);
                let (owner, datagram) = match n % 5 {
                    0 | 1 => (Some(core), packet),
                    2 => (None, [&[0xc0][..], &packet[1..]].concat()),
                    3 => (
                        None,
                        [&packet[..CID_LEN], &[!packet[CID_LEN]], &[mark]].concat(),
                    ),
                    _ => (None, packet[..CID_LEN].to_vec()),
                };
                sent.push((owner, datagram));
                mark += 1;
            }
            let send = || {
                for (_, datagram) in &sent {
                    sender.send(datagram).unwrap();
                }
            };
            let got = if round % 2 == 0 {
                send();
                arrivals(&mut sockets, burst).await
            } else {
                let (got, ()) =
                    tokio::join!(biased; arrivals(&mut sockets, burst), async { send() });
                got
            };
            assert_eq!(got.len(), burst, "a burst of {burst}");
            assert!(got.iter().all(|(_, _, addr)| *addr == from));
            for core in 0..2 {
                let of = |(owner, datagram): &(Option<usize>, Vec<u8>)| {
                    (*owner == Some(core)).then(|| datagram.clone())
                };
                let out: Vec<Vec<u8>> = got
                    .iter()
                    .filter(|(at, _, _)| *at == core)
                    .map(|(_, datagram, _)| (Some(core), datagram.clone()))
                    .filter_map(|arrived| sent.contains(&arrived).then_some(arrived.1))
                    .collect();
                let owned: Vec<Vec<u8>> = sent.iter().filter_map(of).collect();
                assert_eq!(out, owned, "core {core}, a burst of {burst}");
            }
            for (_, datagram) in sent.iter().filter(|(owner, _)| owner.is_none()) {
                let times = got.iter().filter(|(_, got, _)| got == datagram).count();
                assert_eq!(times, 1, "a burst of {burst}");
            }
        }
    }

    /// What a receive holds once the datagrams of another core's connections were passed on:
    /// the datagrams the kernel joined in one buffer close up, and so do the buffers around
    /// one left with none. Both cores get theirs in the order read, which spares QUIC the
    /// acknowledgement it sends at once for a packet out of order (RFC 9000 section 13.2.1).
    /// The other core is given its datagrams one by one.
    #[tokio::test]
    async fn a_receive_closes_the_gaps_of_what_it_passed_on() {
        let (sockets, _sender) = cores();
        let [ours, theirs] = [0, 1].map(|core| CoreCids { core }.generate_cid());
        let from: SocketAddr = "192.0.2.7:4433".parse().unwrap();
        let (a, c, e) = (
            short(&ours, b'a', 40),
            short(&ours, b'c', 40),
            short(&ours, b'e', 12),
        );
        let (b, d) = (short(&theirs, b'b', 40), short(&theirs, b'd', 40));
        let (f, g) = (short(&theirs, b'f', 40), short(&theirs, b'g', 40));
        let (h, i) = (short(&theirs, b'h', 30), short(&ours, b'i', 50));
        let (j, k) = (short(&ours, b'j', 40), short(&ours, b'k', 40));
        let l = short(&theirs, b'l', 40);
        let read = [
            vec![&a, &b, &c, &d, &e],
            vec![&f, &g],
            vec![&h],
            vec![&i],
            vec![&j, &k],
            vec![&l],
        ];
        let mut space = vec![0u8; read.len() * ROOM];
        let mut meta = [RecvMeta::default(); 6];
        let mut bufs: Vec<IoSliceMut<'_>> = space.chunks_mut(ROOM).map(IoSliceMut::new).collect();
        for (at, joined) in read.iter().enumerate() {
            let bytes: Vec<u8> = joined
                .iter()
                .flat_map(|datagram| datagram.iter().copied())
                .collect();
            bufs[at][..bytes.len()].copy_from_slice(&bytes);
            meta[at].len = bytes.len();
            meta[at].stride = joined[0].len();
            meta[at].addr = from;
        }
        let datagrams = |bufs: &[IoSliceMut<'_>], meta: &[RecvMeta], count: usize| {
            let filled = bufs.iter().zip(meta).take(count);
            filled
                .map(|(buf, meta)| {
                    assert_eq!(meta.addr, from);
                    let datagrams = buf[..meta.len].chunks(meta.stride);
                    datagrams.map(<[u8]>::to_vec).collect::<Vec<_>>()
                })
                .collect::<Vec<_>>()
        };

        let steer = sockets[0].steer.as_ref().unwrap();
        let kept = steer.sort(&mut bufs, &mut meta, read.len());
        assert_eq!(
            datagrams(&bufs, &meta, kept),
            [vec![a, c, e], vec![i], vec![j, k]]
        );
        let inbox = &sockets[1].steer.as_ref().unwrap().inbox;
        assert_eq!(inbox.waiting.load(Ordering::Acquire), 6);
        let passed = inbox.take(&mut bufs, &mut meta, None);
        assert_eq!(
            datagrams(&bufs, &meta, passed),
            [&b, &d, &f, &g, &h, &l].map(|datagram| vec![datagram.clone()])
        );
        assert_eq!(inbox.waiting.load(Ordering::Acquire), 0);

        // Whichever of a receive's datagrams are the other core's, each core gets its own in
        // the order read. A receive of nothing but the other core's leaves nothing.
        const READ: usize = 6;
        for theirs_at in 0..1u8 << READ {
            let mut owned = [Vec::new(), Vec::new()];
            for at in 0..READ {
                let owner = usize::from(theirs_at >> at & 1);
                let datagram = short([&ours, &theirs][owner], at as u8, 40 + at);
                bufs[at][..datagram.len()].copy_from_slice(&datagram);
                (meta[at].len, meta[at].stride) = (datagram.len(), datagram.len());
                owned[owner].push(vec![datagram]);
            }
            let kept = steer.sort(&mut bufs, &mut meta, READ);
            assert_eq!(datagrams(&bufs, &meta, kept), owned[0], "{theirs_at:06b}");
            let passed = inbox.take(&mut bufs, &mut meta, None);
            assert_eq!(datagrams(&bufs, &meta, passed), owned[1], "{theirs_at:06b}");
        }

        // And once the other core's socket is closed, its datagrams stay.
        let [first, second] = sockets;
        drop(second);
        let steer = first.steer.as_ref().unwrap();
        bufs[0][..h.len()].copy_from_slice(&h);
        (meta[0].len, meta[0].stride) = (h.len(), h.len());
        assert_eq!(steer.sort(&mut bufs, &mut meta, 1), 1);
        assert_eq!(datagrams(&bufs, &meta, 1), [vec![h]]);
    }

    /// Every sender of a socket with room sends, and its datagram arrives.
    #[tokio::test]
    async fn every_sender_of_a_socket_sends() {
        let (socket, peer) = pair();
        let to = peer.local_addr().unwrap();
        let mut senders = [socket.create_sender(), socket.create_sender()];
        for (n, sender) in senders.iter_mut().enumerate() {
            let contents = [n as u8; 8];
            let transmit = Transmit {
                destination: to,
                ecn: None,
                contents: &contents,
                segment_size: None,
                src_ip: None,
            };
            let sent = std::future::poll_fn(|cx| sender.as_mut().poll_send(&transmit, cx));
            tokio::time::timeout(Duration::from_secs(10), sent)
                .await
                .expect("the socket has room")
                .unwrap();
            let mut got = [0u8; 16];
            peer.set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            assert_eq!(peer.recv(&mut got).unwrap(), 8);
            assert_eq!(got[..8], contents);
        }
    }
}
