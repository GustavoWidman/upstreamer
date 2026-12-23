//! Tunnels that move from a predecessor to its successor.
//!
//! A tunnel moves when all of it is its two sockets and a [`Tunnel`] message: the client's
//! side is cleartext or TLS this process holds the keys of, the origin's side is cleartext,
//! and neither side has closed. Any other tunnel stays in the predecessor and ends with it.
//!
//! A core that drains towards a successor has a [`Channel`] to one of its cores. Each of its
//! tunnels takes a turn on it: it relays until the turn comes and both directions wait on
//! their sockets, sends itself, and waits for the answer. Accepted, the predecessor closes its
//! descriptors without a word on either socket: neither a `close_notify` nor a FIN, so the
//! client and the origin see nothing. Refused, or on a channel that broke, the tunnel goes on
//! in the predecessor from the buffers it was sent from and is not sent again.
//!
//! One process reads a tunnel's sockets at any time. The predecessor reads neither from the
//! moment it sends the tunnel until it has an answer or the channel is gone, and never again
//! after `accepted`. The successor answers `accepted` before its first read and reads only
//! if that byte was written. A channel carries one tunnel at a time, so an answer the
//! successor wrote is the next thing the predecessor reads: the successor does not go on
//! with a tunnel the predecessor resumes. A successor that dies after it accepted takes the
//! tunnel with it.
//!
//! The message holds the keys of the client's TLS session. It lives in a buffer that zeroes
//! itself on both sides, and nothing here logs any part of it.

use super::channel::{Answer, Channel, FDS, Offer};
use super::tunnel::{Account, Idle, Log, Metrics, Origin, Tunnel};
use crate::log::warning;
use crate::net::{Socket, TlsStream, Transport};
use crate::observe;
use crate::plan::{ListenerKey, ListenerKind, OriginId};
use crate::proxy::conn::UpstreamIo;
use crate::proxy::relay::{self, Ends, TunnelEnd};
use crate::proxy::timer::Deadline;
use crate::runtime::Core;
use bytes::BytesMut;
use std::cell::RefCell;
use std::future::poll_fn;
use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::rc::Rc;
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;
use tokio::sync::{Mutex, Notify, OwnedMutexGuard};

/// A core's channel to the successor, once it drains towards one that takes tunnels.
#[derive(Default)]
pub(crate) struct Outbound {
    /// `None` inside once the channel broke. An `Arc` for the guard a turn is, which outlives
    /// the borrow of this cell; it never leaves the core's thread.
    channel: RefCell<Option<Arc<Mutex<Option<Channel>>>>>,
    opened: Notify,
}

/// The channel for the length of one tunnel's turn.
type Turn = OwnedMutexGuard<Option<Channel>>;

impl Outbound {
    /// From here on every tunnel of the core takes a turn on `channel`.
    pub fn open(&self, channel: Channel) {
        self.channel
            .replace(Some(Arc::new(Mutex::new(Some(channel)))));
        self.opened.notify_waiters();
    }

    /// Resolves once the core has a channel and no other tunnel is on it. Until there is a
    /// channel a poll costs a borrow: the first one leaves the task's waker with the
    /// notification, which is all a later one could do.
    async fn turn(&self) -> Turn {
        let opened = self.opened.notified();
        tokio::pin!(opened);
        let mut watched = false;
        let channel = poll_fn(|cx| {
            if let Some(channel) = &*self.channel.borrow() {
                return Poll::Ready(channel.clone());
            }
            if !watched {
                watched = true;
                let _ = opened.as_mut().poll(cx);
            }
            Poll::Pending
        })
        .await;
        channel.lock_owned().await
    }
}

/// Relays a tunnel until it is over or has moved to the successor. True when it moved: its
/// sockets are the successor's, so the caller closes its descriptors and does nothing else
/// with them, and accounts nothing: the successor does at the tunnel's end.
///
/// `account` is asked once, when the tunnel is about to be sent, for what the request is
/// accounted with given the bytes delivered to the client so far. `None` keeps the tunnel.
pub(crate) async fn run<'a>(
    core: &Core,
    mut ends: Ends<'_>,
    watch: &mut Deadline,
    idle: Option<Duration>,
    sent: &mut u64,
    account: impl FnOnce(u64) -> Option<Account<'a>>,
) -> bool {
    let paused = relay::tunnel(ends.reborrow(), watch, idle, sent, core.tunnels.turn()).await;
    let Ok(TunnelEnd::Paused(mut turn)) = paused else {
        return false;
    };
    let left = idle.map(|after| Idle {
        after,
        left: watch.left().unwrap_or(after).min(after),
    });
    if give(core, &mut turn, &mut ends, left, account(*sent)).await {
        return true;
    }
    drop(turn);
    let never = std::future::pending::<()>();
    let _ = relay::tunnel(ends, watch, idle, sent, never).await;
    false
}

/// Sends a paused tunnel to the successor. False when it stays: it cannot move, the
/// successor refused it, or the channel broke, which closes the channel for the tunnels
/// after this one.
async fn give(
    core: &Core,
    turn: &mut Turn,
    ends: &mut Ends<'_>,
    idle: Option<Idle>,
    account: Option<Account<'_>>,
) -> bool {
    let (Some(channel), Some(account)) = (turn.as_mut(), account) else {
        return false;
    };
    #[cfg(target_os = "epitaph")]
    if leave_queue(ends).is_err() {
        return false;
    }
    let UpstreamIo::Plain(Transport::Plain(origin)) = &*ends.origin else {
        return false;
    };
    let Some((client, tls)) = ends.client.export(ends.to_origin) else {
        return false;
    };
    // The session's keys are in the message too from here on. The stream keeps its own until
    // it is dropped: after an accept, or when the tunnel ends here after a refusal.
    let message = Tunnel {
        tls,
        to_origin: &ends.to_origin[..],
        to_client: &ends.to_client[..],
        idle,
        account,
    }
    .encode();
    let Ok(message) = message else {
        return false;
    };
    match channel.offer(&message, [client, origin.fd()]).await {
        Ok(Answer::Accepted) => true,
        Ok(Answer::Refused) => false,
        Err(e) => {
            warning!(
                "core {}: the channel to the successor broke, the tunnels left stay here: {e}",
                core.index
            );
            **turn = None;
            false
        }
    }
}

/// Takes a tunnel's sockets out of the core's queue. What it had of them goes to the buffers.
#[cfg(target_os = "epitaph")]
fn leave_queue(ends: &mut Ends<'_>) -> io::Result<()> {
    if let UpstreamIo::Plain(origin) = &mut *ends.origin {
        origin.leave_queue(ends.to_client)?;
        ends.client.leave_queue(ends.to_origin)?;
    }
    Ok(())
}

/// A successor core's side of a channel: takes the tunnels the predecessor sends on it until
/// the predecessor closes it.
pub(crate) async fn receive(core: Rc<Core>, channel: OwnedFd) {
    let mut channel = match Channel::new(channel) {
        Ok(channel) => channel,
        Err(e) => {
            warning!("core {}: no tunnel is taken over: {e}", core.index);
            return;
        }
    };
    loop {
        let offer = match channel.next().await {
            Ok(Some(offer)) => offer,
            Ok(None) => return,
            Err(e) => {
                warning!(
                    "core {}: the channel from the predecessor broke: {e}",
                    core.index
                );
                return;
            }
        };
        match Adopted::new(&core, offer) {
            Ok(adopted) => {
                // Before the first read. Unwritten, the predecessor still has the tunnel:
                // dropping this one closes descriptors and touches neither socket.
                if channel.answer(Answer::Accepted).await.is_err() {
                    return;
                }
                tokio::task::spawn_local(adopted.run(core.clone()));
            }
            Err(reason) => {
                warning!("core {}: a tunnel was refused: {reason}", core.index);
                if channel.answer(Answer::Refused).await.is_err() {
                    return;
                }
            }
        }
    }
}

/// A tunnel a successor took, on its sockets, not yet read from.
struct Adopted {
    client: Transport,
    origin: Transport,
    to_origin: BytesMut,
    to_client: BytesMut,
    idle: Option<Idle>,
    account: Owned,
}

impl Adopted {
    /// Checks everything an offer claims before anything is done with its sockets. The
    /// reason it is refused names no byte of the message.
    fn new(core: &Core, offer: Offer) -> Result<Adopted, String> {
        if core.draining.get() {
            return Err("this process is stopping".to_owned());
        }
        let Offer { message, fds } = offer;
        let tunnel = Tunnel::decode(&message).map_err(|e| e.to_string())?;
        let [client, origin]: [OwnedFd; FDS] = fds
            .try_into()
            .map_err(|fds: Vec<OwnedFd>| format!("{} descriptors, not {FDS}", fds.len()))?;
        for (fd, side) in [(&client, "client"), (&origin, "origin")] {
            connected(fd.as_fd()).map_err(|e| format!("the {side}'s descriptor: {e}"))?;
        }
        let listener = tunnel.account.listener;
        let snap = core.snapshot();
        if !snap.plan.listeners.iter().any(|spec| spec.key == listener) {
            return Err(format!("no listener on {} here", listener.addr));
        }
        match (listener.kind, &tunnel.tls) {
            (ListenerKind::Http, None) | (ListenerKind::Https, Some(_)) => {}
            _ => return Err("its TLS state does not fit its listener".to_owned()),
        }
        if let Some(log) = &tunnel.account.log
            && log.request.iter().any(|byte| *byte < b' ')
        {
            return Err("its access log fields are no part of one line".to_owned());
        }
        let socket = |fd: OwnedFd, side: &str| {
            Socket::from_fd(fd).map_err(|e| format!("the {side}'s socket: {e}"))
        };
        let client = socket(client, "client")?;
        let client = match &tunnel.tls {
            None => Transport::Plain(client),
            Some(state) => {
                let stream = TlsStream::import(client, state)
                    .map_err(|e| format!("its TLS session: {e}"))?;
                Transport::Tls(Box::new(stream))
            }
        };
        let held = |bytes: &[u8]| {
            let mut buf = core.bufs.take_large();
            buf.extend_from_slice(bytes);
            buf
        };
        Ok(Adopted {
            client,
            origin: Transport::Plain(socket(origin, "origin")?),
            to_origin: held(tunnel.to_origin),
            to_client: held(tunnel.to_client),
            idle: tunnel.idle,
            account: Owned::of(&tunnel.account),
        })
    }

    /// The rest of the tunnel's life, as its connection's task: it counts as a connection of
    /// its listener and as a request in flight on its origin, and may move again.
    async fn run(self, core: Rc<Core>) {
        let Adopted {
            mut client,
            origin,
            mut to_origin,
            mut to_client,
            idle,
            account,
        } = self;
        let _open = core.track(account.listener);
        let _in_flight = account.pooled.then(|| account.busy(&core)).flatten();
        let mut origin = UpstreamIo::Plain(origin);
        // What was left of the idle timeout in the predecessor, not a new one.
        let mut watch = Deadline::default();
        watch.set(idle.map(|idle| idle.left));
        let mut sent = account.sent;
        let ends = Ends {
            client: &mut client,
            to_origin: &mut to_origin,
            origin: &mut origin,
            to_client: &mut to_client,
        };
        let idle = idle.map(|idle| idle.after);
        let moved = run(&core, ends, &mut watch, idle, &mut sent, |sent| {
            Some(account.view(sent))
        })
        .await;
        if !moved {
            observe::finish_account(&core, &account.view(sent));
            client.close().await;
        }
        core.bufs.put(to_origin);
        core.bufs.put(to_client);
    }
}

/// An [`Account`] that outlives its message.
struct Owned {
    started: u64,
    status: u16,
    sent: u64,
    listener: ListenerKey,
    label: Box<str>,
    host: Box<str>,
    port: u16,
    pooled: bool,
    log: Option<OwnedLog>,
    metrics: Option<OwnedMetrics>,
}

struct OwnedLog {
    path: Box<[u8]>,
    request: Box<[u8]>,
}

struct OwnedMetrics {
    site: Box<str>,
    route: Box<str>,
    answer: Option<(u16, u32)>,
}

impl Owned {
    fn of(account: &Account<'_>) -> Owned {
        Owned {
            started: account.started,
            status: account.status,
            sent: account.sent,
            listener: account.listener,
            label: account.origin.label.into(),
            host: account.origin.host.into(),
            port: account.origin.port,
            pooled: account.origin.pooled,
            log: account.log.map(|log| OwnedLog {
                path: log.path.into(),
                request: log.request.into(),
            }),
            metrics: account.metrics.map(|metrics| OwnedMetrics {
                site: metrics.site.into(),
                route: metrics.route.into(),
                answer: metrics.answer,
            }),
        }
    }

    /// The account with `sent` bytes delivered to the client.
    fn view(&self, sent: u64) -> Account<'_> {
        Account {
            started: self.started,
            status: self.status,
            sent,
            listener: self.listener,
            origin: Origin {
                label: &self.label,
                host: &self.host,
                port: self.port,
                pooled: self.pooled,
            },
            log: self.log.as_ref().map(|log| Log {
                path: &log.path,
                request: &log.request,
            }),
            metrics: self.metrics.as_ref().map(|metrics| Metrics {
                site: &metrics.site,
                route: &metrics.route,
                answer: metrics.answer,
            }),
        }
    }

    /// Counts the tunnel in flight on its origin, where this core serves that origin.
    fn busy(&self, core: &Core) -> Option<crate::proxy::pool::Busy> {
        let snap = core.snapshot();
        let origin = snap.upstreams.origins().iter().position(|origin| {
            *origin.label == *self.label
                && origin.spec.host == self.host
                && origin.spec.port == self.port
        })?;
        core.upstreams
            .busy(OriginId(origin as u16), snap.upstreams.epoch)
    }
}

/// Checks that `fd` is a connected TCP socket, what a tunnel's descriptor must be before this
/// process reads from it or writes to it, and makes sure it does not block.
fn connected(fd: BorrowedFd<'_>) -> io::Result<()> {
    let no = |what| Err(io::Error::new(io::ErrorKind::InvalidInput, what));
    let sock = socket2::SockRef::from(&fd);
    if sock.r#type()? != socket2::Type::STREAM {
        return no("not a stream socket");
    }
    if sock.local_addr()?.as_socket().is_none() {
        return no("not an IP socket");
    }
    #[cfg(any(target_os = "linux", target_os = "epitaph"))]
    if sock.protocol()? != Some(socket2::Protocol::TCP) {
        return no("not a TCP socket");
    }
    // A socket that listens, or never connected, has no peer.
    sock.peer_addr()?;
    sock.set_nonblocking(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::testing;
    use std::net::SocketAddr;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;
    use zeroize::Zeroizing;

    /// Runs `test` on a core's kind of runtime: one thread, local tasks.
    fn on_a_core(test: impl Future<Output = ()>) {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        tokio::task::LocalSet::new().block_on(&runtime, test);
    }

    /// A core that serves one cleartext listener on `addr`.
    fn core(addr: SocketAddr) -> Rc<Core> {
        testing::core(&testing::generation(1, &[addr]))
    }

    /// A connected TCP pair: a proxy's end and the peer's.
    async fn tcp() -> (OwnedFd, TcpStream) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer = TcpStream::connect(listener.local_addr().unwrap());
        let (ours, peer) = tokio::join!(listener.accept(), peer);
        let ours = ours.unwrap().0.into_std().unwrap();
        (ours.into(), peer.unwrap())
    }

    fn account(listener: SocketAddr) -> Account<'static> {
        Account {
            started: crate::runtime::monotonic_nanos(),
            status: 101,
            sent: 7,
            listener: ListenerKey {
                addr: listener,
                kind: ListenerKind::Http,
            },
            origin: Origin {
                label: "127.0.0.1:9",
                host: "127.0.0.1",
                port: 9,
                pooled: false,
            },
            log: None,
            metrics: None,
        }
    }

    fn message(account: Account<'_>) -> Zeroizing<Vec<u8>> {
        Tunnel {
            tls: None,
            to_origin: b"",
            to_client: b"",
            idle: None,
            account,
        }
        .encode()
        .unwrap()
    }

    /// A tunnel in `from` that ends once nothing moved for `idle`, between a client and an
    /// origin that are returned with what [`run`] says once the tunnel is over or has moved.
    async fn tunnel_in(
        from: &Rc<Core>,
        listener: SocketAddr,
        idle: Option<Duration>,
    ) -> (tokio::task::JoinHandle<bool>, TcpStream, TcpStream) {
        let (client, near) = tcp().await;
        let (origin, far) = tcp().await;
        let from = from.clone();
        let ran = tokio::task::spawn_local(async move {
            let mut client = Transport::Plain(Socket::from_fd(client).unwrap());
            let mut origin = UpstreamIo::Plain(Transport::Plain(Socket::from_fd(origin).unwrap()));
            let (mut to_origin, mut to_client) = (BytesMut::new(), BytesMut::new());
            let ends = Ends {
                client: &mut client,
                to_origin: &mut to_origin,
                origin: &mut origin,
                to_client: &mut to_client,
            };
            let mut sent = 7;
            let account = |_| Some(account(listener));
            let mut watch = Deadline::default();
            watch.set(idle);
            run(&from, ends, &mut watch, idle, &mut sent, account).await
        });
        (ran, near, far)
    }

    async fn relays(near: &mut TcpStream, far: &mut TcpStream) {
        let mut got = [0u8; 4];
        near.write_all(b"ping").await.unwrap();
        far.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"ping");
        far.write_all(b"pong").await.unwrap();
        near.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"pong");
    }

    #[test]
    fn a_tunnel_goes_on_in_the_core_its_channel_leads_to() {
        on_a_core(async {
            let listener = testing::free_addr();
            let (old, new) = (core(listener), core(listener));
            let (ours, theirs) = Channel::pair().unwrap();
            tokio::task::spawn_local(receive(new.clone(), theirs));
            let (ran, mut near, mut far) = tunnel_in(&old, listener, None).await;
            relays(&mut near, &mut far).await;

            old.tunnels.open(Channel::new(ours).unwrap());
            assert!(ran.await.unwrap(), "the tunnel left the core it was in");
            relays(&mut near, &mut far).await;

            drop(near);
            let mut rest = Vec::new();
            far.read_to_end(&mut rest).await.unwrap();
            assert!(
                rest.is_empty(),
                "the origin's side ends when the client's does"
            );
        });
    }

    /// A quiet tunnel is not given a new idle timeout by a move: the successor runs out what
    /// was left of it.
    #[test]
    fn a_moved_tunnel_keeps_what_was_left_of_its_idle_timeout() {
        on_a_core(async {
            const IDLE: Duration = Duration::from_secs(1);
            let listener = testing::free_addr();
            let (old, new) = (core(listener), core(listener));
            let (ours, theirs) = Channel::pair().unwrap();
            tokio::task::spawn_local(receive(new.clone(), theirs));
            let started = tokio::time::Instant::now();
            let (ran, mut near, _far) = tunnel_in(&old, listener, Some(IDLE)).await;
            tokio::time::sleep(IDLE * 6 / 10).await;

            old.tunnels.open(Channel::new(ours).unwrap());
            assert!(ran.await.unwrap(), "the tunnel left the core it was in");
            let _ = near.read_to_end(&mut Vec::new()).await;
            let ended = started.elapsed();
            assert!(
                ended >= IDLE && ended < IDLE * 3 / 2,
                "the tunnel ended {ended:?} after it began"
            );
        });
    }

    #[test]
    fn a_tunnel_that_is_refused_goes_on_where_it_was() {
        on_a_core(async {
            let listener = testing::free_addr();
            // The other core serves another listener: it refuses the tunnel.
            let (old, new) = (core(listener), core(testing::free_addr()));
            let (ours, theirs) = Channel::pair().unwrap();
            tokio::task::spawn_local(receive(new.clone(), theirs));
            let (ran, mut near, mut far) = tunnel_in(&old, listener, None).await;
            old.tunnels.open(Channel::new(ours).unwrap());
            relays(&mut near, &mut far).await;
            relays(&mut near, &mut far).await;
            drop(near);
            assert!(
                !ran.await.unwrap(),
                "the tunnel ended in the core it was in"
            );
        });
    }

    #[test]
    fn a_tunnel_goes_on_where_it_was_when_the_channel_breaks() {
        on_a_core(async {
            let listener = testing::free_addr();
            let old = core(listener);
            let (ours, theirs) = Channel::pair().unwrap();
            drop(theirs);
            let (ran, mut near, mut far) = tunnel_in(&old, listener, None).await;
            old.tunnels.open(Channel::new(ours).unwrap());
            relays(&mut near, &mut far).await;
            let (again, mut near2, mut far2) = tunnel_in(&old, listener, None).await;
            relays(&mut near2, &mut far2).await;
            drop((near, near2));
            assert!(!ran.await.unwrap() && !again.await.unwrap());
        });
    }

    /// A tunnel waits for its turn inside what pauses it. One that starts to end no longer
    /// moves, and must not keep a place in front of the tunnels that do.
    #[test]
    fn a_tunnel_that_starts_to_end_drops_what_would_pause_it() {
        struct Held(Rc<std::cell::Cell<bool>>);
        impl Drop for Held {
            fn drop(&mut self) {
                self.0.set(true);
            }
        }
        // More than the sockets between a core and a client that reads nothing take.
        const BACKLOG: usize = 32 << 20;
        on_a_core(async {
            let (client, mut near) = tcp().await;
            let (origin, _far) = tcp().await;
            let let_go = Rc::new(std::cell::Cell::new(false));
            let held = Held(let_go.clone());
            let tunnel = tokio::task::spawn_local(async move {
                let mut client = Transport::Plain(Socket::from_fd(client).unwrap());
                let mut origin =
                    UpstreamIo::Plain(Transport::Plain(Socket::from_fd(origin).unwrap()));
                let (mut to_origin, mut to_client) = (BytesMut::new(), BytesMut::zeroed(BACKLOG));
                let ends = Ends {
                    client: &mut client,
                    to_origin: &mut to_origin,
                    origin: &mut origin,
                    to_client: &mut to_client,
                };
                let pause = async move {
                    let _held = held;
                    std::future::pending::<()>().await
                };
                let (mut sent, mut watch) = (0, Deadline::default());
                let end = relay::tunnel(ends, &mut watch, None, &mut sent, pause);
                matches!(end.await, Ok(TunnelEnd::Over))
            });
            tokio::time::sleep(Duration::from_millis(50)).await;
            assert!(
                !let_go.get(),
                "a tunnel that runs keeps waiting to be paused"
            );

            near.shutdown().await.unwrap();
            for _ in 0..500 {
                if let_go.get() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert!(let_go.get(), "the client is done: the tunnel is ending");
            assert!(!tunnel.is_finished(), "with bytes left for its client");
            let mut rest = Vec::new();
            near.read_to_end(&mut rest).await.unwrap();
            assert_eq!(rest.len(), BACKLOG);
            assert!(tunnel.await.unwrap(), "delivered, the tunnel is over");
        });
    }

    /// Why `new` refuses the tunnel of `message` with `fds`.
    fn refusal(new: &Core, message: Zeroizing<Vec<u8>>, fds: Vec<OwnedFd>) -> String {
        match Adopted::new(new, Offer { message, fds }) {
            Ok(_) => panic!("the tunnel was taken"),
            Err(reason) => reason,
        }
    }

    #[test]
    fn a_core_takes_no_tunnel_it_cannot_vouch_for() {
        on_a_core(async {
            let listener = testing::free_addr();
            let new = core(listener);
            let pair = async || {
                let (client, _near) = tcp().await;
                let (origin, _far) = tcp().await;
                // The peers are dropped: a socket whose peer closed is still a connected one.
                vec![client, origin]
            };
            let good = || message(account(listener));
            assert!(
                Adopted::new(
                    &new,
                    Offer {
                        message: good(),
                        fds: pair().await
                    }
                )
                .is_ok()
            );

            let mut one = pair().await;
            one.pop();
            assert_eq!(refusal(&new, good(), one), "1 descriptors, not 2");

            let unix: OwnedFd = std::os::unix::net::UnixStream::pair().unwrap().0.into();
            let mut fds = pair().await;
            fds[1] = unix;
            let reason = refusal(&new, good(), fds);
            assert!(reason.starts_with("the origin's descriptor: "), "{reason}");

            let listening: OwnedFd = std::net::TcpListener::bind("127.0.0.1:0").unwrap().into();
            let mut fds = pair().await;
            fds[0] = listening;
            let reason = refusal(&new, good(), fds);
            assert!(reason.starts_with("the client's descriptor: "), "{reason}");

            let elsewhere = testing::free_addr();
            let reason = refusal(&new, message(account(elsewhere)), pair().await);
            assert_eq!(reason, format!("no listener on {elsewhere} here"));

            let mut tls = account(listener);
            tls.listener.kind = ListenerKind::Https;
            let reason = refusal(&new, message(tls), pair().await);
            assert!(reason.starts_with("no listener on "), "{reason}");

            let mut logged = account(listener);
            logged.log = Some(Log {
                path: b"/var/log/access.log",
                request: b"\"method\":\"GET\"}\n{\"forged\":true",
            });
            let reason = refusal(&new, message(logged), pair().await);
            assert_eq!(reason, "its access log fields are no part of one line");

            let mut cut = good();
            cut.pop();
            assert_eq!(refusal(&new, cut, pair().await), "a tunnel cut short");

            new.draining.set(true);
            let reason = refusal(&new, good(), pair().await);
            assert_eq!(reason, "this process is stopping");
        });
    }
}
