use super::channel::{Answer, Channel, FDS, Offer};
use super::stream;
use super::tunnel::{Account, Log, Metrics, Origin, Tunnel};
use super::wire::Idle;
use crate::forward::moving as forward;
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

#[derive(Default)]
pub(crate) struct Outbound {
    channel: RefCell<Option<Arc<Mutex<Option<Channel>>>>>,
    opened: Notify,
}

pub(crate) type Turn = OwnedMutexGuard<Option<Channel>>;

impl Outbound {
    pub fn open(&self, channel: Channel) {
        self.channel
            .replace(Some(Arc::new(Mutex::new(Some(channel)))));
        self.opened.notify_waiters();
    }

    pub async fn turn(&self) -> Turn {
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
        Box::pin(channel.lock_owned()).await
    }
}

pub(crate) async fn run<'a>(
    core: &Core,
    mut ends: Ends<'_>,
    watch: &mut Deadline,
    idle: Option<Duration>,
    sent: &mut u64,
    account: impl FnOnce(u64) -> Option<Account<'a>>,
) -> bool {
    let paused = relay::tunnel(
        &core.bufs,
        ends.reborrow(),
        watch,
        idle,
        sent,
        core.tunnels.turn(),
    )
    .await;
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
    let _ = relay::tunnel(&core.bufs, ends, watch, idle, sent, never).await;
    false
}

async fn give(
    core: &Core,
    turn: &mut Turn,
    ends: &mut Ends<'_>,
    idle: Option<Idle>,
    account: Option<Account<'_>>,
) -> bool {
    let Some(account) = account else {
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
    offer(core, turn, &message, [client, origin.fd()]).await
}

/// Offers the successor a client's connection and an origin's, and says whether it took them.
pub(crate) async fn offer(
    core: &Core,
    turn: &mut Turn,
    message: &[u8],
    fds: [BorrowedFd<'_>; FDS],
) -> bool {
    let Some(channel) = turn.as_mut() else {
        return false;
    };
    match channel.offer(message, fds).await {
        Ok(Answer::Accepted) => true,
        Ok(Answer::Refused) => false,
        Err(e) => {
            warning!(
                "core {}: the channel to the successor broke, its remaining tunnels stay here: {e}",
                core.index
            );
            **turn = None;
            false
        }
    }
}

#[cfg(target_os = "epitaph")]
fn leave_queue(ends: &mut Ends<'_>) -> io::Result<()> {
    if let UpstreamIo::Plain(origin) = &mut *ends.origin {
        origin.leave_queue(ends.to_client)?;
        ends.client.leave_queue(ends.to_origin)?;
    }
    Ok(())
}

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
        let adopted = match offer.message.first() {
            Some(&stream::VERSION) => forward::Adopted::new(&core, offer).map(Moved::Forward),
            _ => Adopted::new(&core, offer).map(Moved::Tunnel),
        };
        match adopted {
            Ok(adopted) => {
                if channel.answer(Answer::Accepted).await.is_err() {
                    return;
                }
                match adopted {
                    Moved::Tunnel(tunnel) => tokio::task::spawn_local(tunnel.run(core.clone())),
                    Moved::Forward(link) => tokio::task::spawn_local(link.run(core.clone())),
                };
            }
            Err(reason) => {
                warning!("core {}: a connection was refused: {reason}", core.index);
                if channel.answer(Answer::Refused).await.is_err() {
                    return;
                }
            }
        }
    }
}

enum Moved {
    Tunnel(Adopted),
    Forward(forward::Adopted),
}

struct Adopted {
    client: Transport,
    origin: Transport,
    to_origin: BytesMut,
    to_client: BytesMut,
    idle: Option<Idle>,
    account: Owned,
}

impl Adopted {
    fn new(core: &Core, offer: Offer) -> Result<Adopted, String> {
        if core.draining.get() {
            return Err("this process is stopping".to_owned());
        }
        let Offer { message, fds } = offer;
        let tunnel = Tunnel::decode(&message).map_err(|e| e.to_string())?;
        let [client, origin] = both(fds)?;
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

pub(crate) fn both(fds: Vec<OwnedFd>) -> Result<[OwnedFd; FDS], String> {
    let both: [OwnedFd; FDS] = fds
        .try_into()
        .map_err(|fds: Vec<OwnedFd>| format!("{} descriptors, not {FDS}", fds.len()))?;
    for (fd, side) in both.iter().zip(["client", "origin"]) {
        connected(fd.as_fd()).map_err(|e| format!("the {side}'s descriptor: {e}"))?;
    }
    Ok(both)
}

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
    sock.peer_addr()?;
    sock.set_nonblocking(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::buf::BufPool;
    use crate::runtime::testing;
    use std::net::SocketAddr;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;
    use zeroize::Zeroizing;

    fn on_a_core(test: impl Future<Output = ()>) {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        tokio::task::LocalSet::new().block_on(&runtime, test);
    }

    fn core(addr: SocketAddr) -> Rc<Core> {
        testing::core(&testing::generation(1, &[addr]))
    }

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

    #[test]
    fn a_tunnel_that_starts_to_end_drops_what_would_pause_it() {
        struct Held(Rc<std::cell::Cell<bool>>);
        impl Drop for Held {
            fn drop(&mut self) {
                self.0.set(true);
            }
        }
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
                let bufs = BufPool::default();
                let end = relay::tunnel(&bufs, ends, &mut watch, None, &mut sent, pause);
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

    #[test]
    fn a_tunnel_has_a_buffer_only_while_bytes_are_on_their_way() {
        const MESSAGE: &[u8] = b"a message";
        const BULK: usize = 1 << 20;
        on_a_core(async {
            let (client, mut near) = tcp().await;
            let (origin, mut far) = tcp().await;
            let bufs = Rc::new(BufPool::default());
            let pool = bufs.clone();
            tokio::task::spawn_local(async move {
                let mut client = Transport::Plain(Socket::from_fd(client).unwrap());
                let mut origin =
                    UpstreamIo::Plain(Transport::Plain(Socket::from_fd(origin).unwrap()));
                let (mut to_origin, mut to_client) = (pool.take(), pool.take());
                let ends = Ends {
                    client: &mut client,
                    to_origin: &mut to_origin,
                    origin: &mut origin,
                    to_client: &mut to_client,
                };
                let (mut sent, mut watch) = (0, Deadline::default());
                let never = std::future::pending::<()>();
                relay::tunnel(&pool, ends, &mut watch, None, &mut sent, never).await
            });
            let in_time = Duration::from_secs(20);
            let back = async |count: fn(&BufPool) -> usize, expected: usize| {
                let back = async {
                    while count(&bufs) != expected {
                        tokio::time::sleep(Duration::from_millis(1)).await;
                    }
                };
                tokio::time::timeout(in_time, back).await.is_ok()
            };
            assert!(
                back(BufPool::spare_small, 2).await,
                "a tunnel that waits gives up the buffers it began with"
            );

            let mut message = [0; MESSAGE.len()];
            near.write_all(MESSAGE).await.unwrap();
            far.read_exact(&mut message).await.unwrap();
            assert_eq!(message, MESSAGE);
            assert!(back(BufPool::spare_small, 2).await);
            assert_eq!(bufs.spare_large(), 0, "a message takes a small buffer");

            let (mut bulk, mut received) = (vec![b'x'; BULK], vec![0; BULK]);
            bulk[BULK - 1] = b'y';
            let (written, read) =
                tokio::join!(far.write_all(&bulk), near.read_exact(&mut received));
            written.unwrap();
            read.unwrap();
            assert!(received == bulk, "the bytes arrive as they were sent");
        });
    }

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
            assert_eq!(refusal(&new, cut, pair().await), "a message cut short");

            new.draining.set(true);
            let reason = refusal(&new, good(), pair().await);
            assert_eq!(reason, "this process is stopping");
        });
    }
}
