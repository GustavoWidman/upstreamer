use super::*;
use crate::plan::CertSource;
use crate::tls;
use quinn_proto::TransportConfig;
use quinn_proto::congestion::{Controller, ControllerFactory};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::{Context, Wake};
use tokio::task::LocalSet;

mod any;

/// How long a test waits for what is to happen at once. Connections are given far longer to
/// time out.
const PATIENCE: Duration = Duration::from_secs(20);
const IDLE: Duration = Duration::from_secs(60);

/// Runs `test` as a core runs its tasks.
fn on_core<T>(test: impl Future<Output = T>) -> T {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    LocalSet::new().block_on(&runtime, async {
        tokio::time::timeout(PATIENCE, test).await.expect("in time")
    })
}

fn transport(idle: Duration) -> TransportConfig {
    let mut transport = TransportConfig::default();
    transport.max_idle_timeout(Some(idle.try_into().unwrap()));
    transport
}

fn server_config(transport: TransportConfig) -> ServerConfig {
    // No such files: the name gets a self-signed certificate.
    let certs = [CertSource {
        cert: "a.crt".into(),
        key: "a.key".into(),
        names: ["a.test".into()].into(),
    }];
    let tickets = Arc::new(tls::TicketKeys::generate(3600));
    let crypto = tls::quic_server_config(Arc::new(tls::load(&certs, None).0), tickets);
    let crypto = quinn_proto::crypto::rustls::QuicServerConfig::try_from(crypto).unwrap();
    let mut config = ServerConfig::with_crypto(Arc::new(crypto));
    config.transport_config(Arc::new(transport));
    config
}

fn socket() -> (OwnedFd, SocketAddr) {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = socket.local_addr().unwrap();
    (socket.into(), addr)
}

/// The settings of a client that stays silent unless it has something to say.
fn client_config() -> quinn::ClientConfig {
    let mut crypto = (*tls::client_config(false)).clone();
    crypto.alpn_protocols = vec![b"h3".to_vec()];
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(crypto).unwrap();
    let mut config = quinn::ClientConfig::new(Arc::new(crypto));
    config.transport_config(Arc::new(transport(IDLE)));
    config
}

fn client() -> quinn::Endpoint {
    let mut client = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    client.set_default_client_config(client_config());
    client
}

/// A listener on one core with one connection, and the client of it.
struct Pair {
    endpoint: Endpoint,
    conn: Connection,
    client: quinn::Connection,
}

async fn pair(transport: TransportConfig) -> Pair {
    let (fd, addr) = socket();
    let endpoint = Endpoint::new(fd, server_config(transport), Some(0)).unwrap();
    let client = client();
    let (conn, client) = tokio::join!(
        async { endpoint.accept().await.unwrap().accept().await.unwrap() },
        async { client.connect(addr, "a.test").unwrap().await.unwrap() },
    );
    Pair {
        endpoint,
        conn,
        client,
    }
}

/// The last handle on a connection closes it when it goes, whether it is the connection's own
/// or a stream's, and the endpoint's socket goes with the endpoint.
#[test]
fn a_connection_closes_with_its_last_handle() {
    on_core(async {
        let Pair {
            endpoint,
            conn,
            client,
        } = pair(transport(IDLE)).await;
        let stream = conn.open_uni().await.unwrap();
        drop(conn.clone());
        drop(conn);
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(client.close_reason().is_none(), "a stream is open");
        drop(stream);
        let reason = client.closed().await;
        assert!(
            matches!(&reason, quinn::ConnectionError::ApplicationClosed(close)
                if close.error_code == 0u32.into()),
            "{reason}"
        );
        endpoint.wait_idle().await;
        let socket = endpoint.socket();
        assert_eq!(socket.strong_count(), 1);
        drop(endpoint);
        while socket.strong_count() > 0 {
            tokio::task::yield_now().await;
        }
    });
}

/// A server that gives up on a handshake tells the client, rather than leave it to time out.
#[test]
fn a_handshake_given_up_closes_the_connection() {
    on_core(async {
        let (fd, addr) = socket();
        let endpoint = Endpoint::new(fd, server_config(transport(IDLE)), None).unwrap();
        let client = client();
        let connecting = client.connect(addr, "a.test").unwrap();
        let refused = tokio::task::spawn_local(async { connecting.await.unwrap_err() });
        {
            let incoming = endpoint.accept().await.unwrap();
            let mut handshake = std::pin::pin!(incoming.accept());
            poll_fn(|cx| {
                assert!(handshake.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            })
            .await;
        }
        refused.await.unwrap();
    });
}

/// The tasks of a connection whose client vanished find out when the connection times out.
#[test]
fn a_connection_that_times_out_ends_its_tasks() {
    on_core(async {
        let Pair {
            endpoint,
            conn,
            client: _client,
        } = pair(transport(Duration::from_millis(100))).await;
        let (streams, pushes) = tokio::join!(conn.accept_bi(), conn.accept_uni());
        assert!(streams.is_err() && pushes.is_err());
        assert!(conn.is_closed());
        endpoint.wait_idle().await;
    });
}

/// The tasks of a connection find out that its endpoint's driver is gone, which is how a
/// runtime that shuts down leaves them, and the socket goes with the last of them.
#[test]
fn a_connection_ends_with_its_driver() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let tasks = LocalSet::new();
    let Pair { endpoint, conn, .. } = tasks.block_on(&runtime, pair(transport(IDLE)));
    drop(tasks);
    runtime.block_on(async {
        assert!(conn.accept_bi().await.is_err());
        assert!(endpoint.accept().await.is_none());
        endpoint.wait_idle().await;
    });
    let socket = endpoint.socket();
    drop((endpoint, conn));
    assert_eq!(socket.strong_count(), 0);
}

/// A datagram another core passed on is handled when it comes, with nothing else going on.
#[test]
fn a_datagram_of_another_core_wakes_the_driver() {
    on_core(async {
        let (fd, _) = socket();
        let endpoint = Endpoint::new(fd, server_config(transport(IDLE)), Some(0)).unwrap();
        let inbox = &endpoint.0.socket.steer.as_ref().unwrap().inbox;
        for _ in 0..3 {
            tokio::time::sleep(Duration::from_millis(1)).await;
            inbox.push(Datagram {
                addr: "192.0.2.1:4433".parse().unwrap(),
                dst_ip: None,
                ecn: None,
                bytes: vec![0x40; 32],
            });
            while !inbox.is_empty() {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        }
    });
}

/// Datagrams another core passes on without end leave the core's other tasks their turns.
#[test]
fn a_full_inbox_leaves_the_tasks_their_turns() {
    on_core(async {
        let (fd, _) = socket();
        let endpoint = Endpoint::new(fd, server_config(transport(IDLE)), Some(0)).unwrap();
        tokio::task::yield_now().await;
        let inbox = &endpoint.0.socket.steer.as_ref().unwrap().inbox;
        let datagrams = 8 * TURN_LIMIT / 1200;
        for _ in 0..datagrams {
            inbox.push(Datagram {
                addr: "192.0.2.1:4433".parse().unwrap(),
                dst_ip: None,
                ecn: None,
                bytes: vec![0x40; 1200],
            });
        }
        let mut turns = 0;
        while !inbox.is_empty() {
            tokio::task::yield_now().await;
            turns += 1;
        }
        assert!(turns >= 4, "{datagrams} datagrams in {turns} turns");
    });
}

/// The answer to a request goes out with the acknowledgement of it, in one datagram, when the
/// request is long enough to be acknowledged at once.
#[test]
fn an_answer_goes_out_with_the_acknowledgement() {
    const REQUEST: usize = 4000;
    on_core(async {
        let Pair { conn, client, .. } = pair(transport(IDLE)).await;
        let (mut up, mut down) = client.open_bi().await.unwrap();
        let mut round = async || {
            up.write_all(&[b'?'; REQUEST]).await.unwrap();
            down.read_exact(&mut [0]).await.unwrap();
        };
        let server = tokio::task::spawn_local(async move {
            let (mut send, mut recv) = conn.accept_bi().await.unwrap();
            let mut read = 0;
            while let Ok(Some(chunks)) = recv.read().await {
                read += chunks.iter().map(Bytes::len).sum::<usize>();
                if read == REQUEST {
                    read = 0;
                    send.write_until(Bytes::from_static(b"!"), 0).await.unwrap();
                }
            }
        });
        round().await;
        // What the handshake leaves to be sent, and the discovery of the path's MTU.
        tokio::time::sleep(Duration::from_millis(50)).await;
        let received = || client.stats().udp_rx.datagrams;
        let before = received();
        for _ in 0..100 {
            round().await;
        }
        let datagrams = received() - before;
        assert!(datagrams <= 110, "100 answers took {datagrams} datagrams");
        server.abort();
    });
}

/// Every datagram of a receive is handled, however many the kernel joined in its buffers.
#[cfg(any(target_os = "linux", target_os = "epitaph"))]
#[test]
fn no_datagram_of_a_long_receive_is_lost() {
    const SENDS: usize = 15;
    const DATAGRAMS: usize = 60;
    on_core(async {
        let (fd, addr) = socket();
        let other = Steer::new(1, addr);
        let config = server_config(transport(IDLE));
        let (_endpoint, driver) = Endpoint::with_driver(fd, config, Some(0)).unwrap();
        // Short headers with a connection ID of the other core, and a number.
        let cid = quinn_proto::ConnectionIdGenerator::generate_cid(&mut CoreCids { core: 1 });
        let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
        let state = UdpSocketState::new((&sender).into()).unwrap();
        for send in 0..SENDS {
            let mut contents = Vec::new();
            for at in 0..DATAGRAMS {
                contents.push(0x40);
                contents.extend_from_slice(&cid);
                contents.extend_from_slice(&(send * DATAGRAMS + at).to_be_bytes());
            }
            let transmit = quinn_udp::Transmit {
                destination: addr,
                ecn: None,
                contents: &contents,
                segment_size: Some(contents.len() / DATAGRAMS),
                src_ip: None,
            };
            state.try_send((&sender).into(), &transmit).unwrap();
        }
        tokio::task::spawn_local(driver.run());
        let mut got = Vec::new();
        while got.len() < SENDS * DATAGRAMS {
            other.inbox.take(&mut got, usize::MAX);
            tokio::task::yield_now().await;
        }
        for (at, datagram) in got.iter().enumerate() {
            assert_eq!(datagram.bytes[9..], at.to_be_bytes());
        }
    });
}

/// RFC 9000 section 4.6: a stream that is over makes room for another. One the client stopped
/// is over once it is reset, also when the server only finished it.
#[test]
fn a_stopped_stream_makes_room_for_another() {
    on_core(async {
        let mut transport = transport(IDLE);
        transport.max_concurrent_bidi_streams(1u32.into());
        let Pair { conn, client, .. } = pair(transport).await;
        for _ in 0..3 {
            let (mut up, mut down) = client.open_bi().await.unwrap();
            up.write_all(b"request").await.unwrap();
            up.finish().unwrap();
            let (mut send, mut recv) = conn.accept_bi().await.unwrap();
            while recv.read().await.unwrap().is_some() {}
            assert_eq!(recv.read().await, Ok(None), "the end stays the end");
            down.stop(7u32.into()).unwrap();
            while send.write_until(Bytes::from_static(b"x"), 0).await.is_ok() {
                tokio::task::yield_now().await;
            }
            assert_eq!(send.finish(), Ok(()));
        }
    });
}

/// A stream the client reset is broken for good: no later read takes it for a whole one.
#[test]
fn a_reset_stream_stays_broken() {
    on_core(async {
        let Pair { conn, client, .. } = pair(transport(IDLE)).await;
        let mut up = client.open_uni().await.unwrap();
        up.write_all(b"half").await.unwrap();
        let mut recv = conn.accept_uni().await.unwrap();
        assert_eq!(recv.read().await.unwrap().unwrap()[0], "half");
        up.reset(7u32.into()).unwrap();
        assert_eq!(recv.read().await, Err(Gone));
        assert_eq!(recv.read().await, Err(Gone));
    });
}

/// What a stream carries is delivered once the client acknowledged its end. A stream the server
/// opened and goes on with, as HTTP/3 does with its control stream, holds nothing up.
#[test]
fn a_connection_knows_when_its_streams_are_delivered() {
    on_core(async {
        let Pair { conn, client, .. } = pair(transport(IDLE)).await;
        let waits = || {
            let mut cx = Context::from_waker(Waker::noop());
            std::pin::pin!(conn.delivered()).poll(&mut cx).is_pending()
        };
        let mut own = conn.open_uni().await.unwrap();
        assert!(!waits(), "a stream of the server's lasts");
        let (mut up, _down) = client.open_bi().await.unwrap();
        up.write_all(b"request").await.unwrap();
        let (mut send, _recv) = conn.accept_bi().await.unwrap();
        assert!(waits(), "the answer is still to come");
        send.finish().unwrap();
        assert!(waits(), "its end is not acknowledged");
        conn.delivered().await;
        own.finish().unwrap();
        assert!(waits(), "a stream of the server's ended");
        conn.delivered().await;
    });
}

/// A task that waits at a connection is held once, however often it is polled.
#[test]
fn a_waiting_task_is_held_once() {
    struct Task(AtomicUsize);
    impl Wake for Task {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }
    on_core(async {
        let Pair {
            conn,
            client: _client,
            ..
        } = pair(transport(IDLE)).await;
        let task = Arc::new(Task(AtomicUsize::new(0)));
        let waker = Waker::from(task.clone());
        let mut cx = Context::from_waker(&waker);
        for _ in 0..100 {
            assert!(std::pin::pin!(conn.accept_bi()).poll(&mut cx).is_pending());
        }
        assert!(Arc::strong_count(&task) <= 3, "the test's two and one more");
        conn.close(0u32.into(), b"");
        assert_eq!(task.0.load(Ordering::Relaxed), 1);
    });
}

/// A task that has yet to find its connection over does not keep the endpoint's socket, which
/// a process that takes over waits for.
#[test]
fn a_task_of_a_dead_connection_leaves_the_socket() {
    on_core(async {
        let Pair {
            endpoint,
            conn,
            client,
        } = pair(transport(IDLE)).await;
        let stream = conn.open_uni().await.unwrap();
        client.close(0u32.into(), b"");
        assert!(conn.accept_bi().await.is_err());
        endpoint.wait_idle().await;
        let socket = endpoint.socket();
        drop(endpoint);
        while socket.strong_count() > 0 {
            tokio::task::yield_now().await;
        }
        drop((conn, stream));
    });
}

/// A connection attempt taken before the endpoint closed is refused after.
#[test]
fn a_closed_endpoint_accepts_nothing() {
    on_core(async {
        let (fd, addr) = socket();
        let endpoint = Endpoint::new(fd, server_config(transport(IDLE)), None).unwrap();
        let client = client();
        let connecting = client.connect(addr, "a.test").unwrap();
        let refused = tokio::task::spawn_local(async { connecting.await.unwrap_err() });
        let incoming = endpoint.accept().await.unwrap();
        endpoint.close(0u32.into(), b"");
        assert!(incoming.accept().await.is_err());
        refused.await.unwrap();
    });
}

/// A connection attempt is accepted once every connection that was in the queue before it had
/// its turn, and the attempt after it once those that came meanwhile had theirs.
#[test]
fn a_connection_attempt_waits_for_the_connections_before_it() {
    on_core(async {
        let (fd, addr) = socket();
        let config = server_config(transport(IDLE));
        let (endpoint, mut driver) = Endpoint::with_driver(fd, config, None).unwrap();
        let shared = endpoint.0.clone();
        let queue = |connections: usize| {
            let turn = |i| Turn::Connection(ConnectionHandle(1000 + i));
            let mut queue = shared.calls.queue.borrow_mut();
            queue.extend((0..connections).map(turn));
        };
        let accept = async || {
            let mut accept = std::pin::pin!(endpoint.accept());
            poll_fn(|cx| Poll::Ready(accept.as_mut().poll(cx))).await
        };
        let client = client();
        let _connecting = [(); 2].map(|()| client.connect(addr, "a.test").unwrap());
        queue(3);
        while shared.state.borrow().incoming.len() < 2 {
            driver.read(&mut shared.socket.fd.readable().await.unwrap());
        }
        queue(2);
        for turns in [3, 2] {
            for _ in 0..turns {
                assert!(accept().await.is_pending());
                driver.serve_next();
            }
            assert!(accept().await.is_pending());
            driver.serve_next();
            assert!(accept().await.is_ready());
        }
        assert!(accept().await.is_pending());
        assert!(shared.calls.queue.borrow().is_empty());
    });
}

/// A congestion controller that lets everything go.
#[derive(Clone)]
struct NoControl;
impl Controller for NoControl {
    fn on_congestion_event(&mut self, _: Instant, _: Instant, _: bool, _: u64) {}
    fn on_mtu_update(&mut self, _: u16) {}
    fn window(&self) -> u64 {
        1 << 30
    }
    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }
    fn initial_window(&self) -> u64 {
        1 << 30
    }
    fn into_any(self: Box<Self>) -> Box<dyn std::any::Any> {
        self
    }
}
impl ControllerFactory for NoControl {
    fn build(self: Arc<Self>, _: Instant, _: u16) -> Box<dyn Controller> {
        Box::new(NoControl)
    }
}

/// Connections with a long body to send take turns of [`SENDS_IN_A_ROW`] sends, where the system
/// takes sends that long, and one with little to send has one.
#[test]
fn a_long_body_goes_out_a_few_sends_in_a_row() {
    on_core(async {
        let (fd, addr) = socket();
        let mut transport = transport(IDLE);
        transport.congestion_controller_factory(Arc::new(NoControl));
        let config = server_config(transport);
        let (endpoint, mut driver) = Endpoint::with_driver(fd, config, None).unwrap();
        let shared = endpoint.0.clone();
        let client = client();
        let connect = async || {
            let connecting = client.connect(addr, "a.test").unwrap();
            let accepted = async { endpoint.accept().await.unwrap().accept().await.unwrap() };
            let (conn, client) = tokio::join!(accepted, connecting);
            (conn, client.unwrap())
        };
        let pairs = {
            let mut connected =
                std::pin::pin!(async { [connect().await, connect().await, connect().await] });
            loop {
                tokio::select! {
                    biased;
                    pairs = &mut connected => break pairs,
                    () = shared.called() => driver.serve_next(),
                    readable = shared.socket.fd.readable() => driver.read(&mut readable.unwrap()),
                }
            }
        };
        while !shared.calls.queue.borrow().is_empty() {
            driver.serve_next();
        }
        let mut streams = Vec::new();
        for ((conn, _), len) in pairs.iter().zip([400_000, 100, 400_000]) {
            let mut stream = conn.open_uni().await.unwrap();
            stream.write_until(vec![b'x'; len].into(), 0).await.unwrap();
            streams.push(stream);
        }
        let datagrams = send_datagrams(1200, shared.socket.udp.max_gso_segments());
        let row = if datagrams * 1200 < TURN_LIMIT {
            1
        } else {
            SENDS_IN_A_ROW
        };
        let mut served = Vec::new();
        for _ in 0..2 * row + 1 {
            let Some(&Turn::Connection(next)) = shared.calls.queue.borrow().front() else {
                panic!("a connection is next");
            };
            served.push(
                pairs
                    .iter()
                    .position(|(conn, _)| conn.handle() == next)
                    .unwrap(),
            );
            driver.serve_next();
        }
        let long = |i| std::iter::repeat_n(i, row);
        assert_eq!(
            served,
            long(0).chain([1]).chain(long(2)).collect::<Vec<_>>()
        );
    });
}

/// A client that sends without end, and pays no heed to congestion, does not keep the driver
/// from sending for another on a core with much else to run.
#[test]
fn a_client_that_never_pauses_leaves_the_others_their_turns() {
    /// Sends back what comes on the client's streams.
    async fn echo(endpoint: Endpoint) {
        while let Some(incoming) = endpoint.accept().await {
            tokio::task::spawn_local(async move {
                let conn = incoming.accept().await.unwrap();
                while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                    tokio::task::spawn_local(async move {
                        while let Ok(Some([bytes, _])) = recv.read().await {
                            let _ = send.write_until(bytes, 0).await;
                        }
                    });
                }
            });
        }
    }
    /// Writes a byte at a time to `addr`, on a thread of its own, until `over`.
    fn heedless(addr: SocketAddr, over: Arc<AtomicBool>) -> std::thread::JoinHandle<()> {
        let mut config = client_config();
        let mut transport = transport(IDLE);
        transport.congestion_controller_factory(Arc::new(NoControl));
        config.transport_config(Arc::new(transport));
        std::thread::spawn(move || {
            on_core(async {
                let conn = client().connect_with(config, addr, "a.test").unwrap();
                let (mut up, _down) = conn.await.unwrap().open_bi().await.unwrap();
                while !over.load(Ordering::Relaxed) {
                    up.write_all(b"x").await.unwrap();
                    tokio::task::yield_now().await;
                }
            });
        })
    }
    on_core(async {
        let (fd, addr) = socket();
        let endpoint = Endpoint::new(fd, server_config(transport(IDLE)), Some(0)).unwrap();
        tokio::task::spawn_local(echo(endpoint));
        let conn = client().connect(addr, "a.test").unwrap().await.unwrap();
        let (mut up, mut down) = conn.open_bi().await.unwrap();
        let mut round = async || {
            up.write_all(b"?").await.unwrap();
            let answer = async { down.read_exact(&mut [0]).await.unwrap() };
            let answer = tokio::time::timeout(PATIENCE / 10, answer).await;
            answer.is_ok()
        };
        assert!(round().await);
        let over = Arc::new(AtomicBool::new(false));
        let other = heedless(addr, over.clone());
        for _ in 0..200 {
            tokio::task::spawn_local(async {
                loop {
                    let start = Instant::now();
                    while start.elapsed() < Duration::from_micros(5) {}
                    ready_tasks().await;
                }
            });
        }
        let start = Instant::now();
        let mut answered = true;
        while answered && start.elapsed() < Duration::from_millis(500) {
            answered = round().await;
        }
        over.store(true, Ordering::Relaxed);
        assert!(answered);
        while !other.is_finished() {
            tokio::task::yield_now().await;
        }
        other.join().unwrap();
    });
}

/// A send that found the socket full goes out once there is room, however much there is to
/// read.
#[test]
fn a_blocked_send_goes_out_between_full_reads() {
    on_core(async {
        let (fd, addr) = socket();
        let config = server_config(transport(IDLE));
        let (endpoint, mut driver) = Endpoint::with_driver(fd, config, None).unwrap();
        let receiver = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        driver.sending = b"late".to_vec();
        driver.blocked = endpoint.0.socket.blocked(Transmit {
            destination: receiver.local_addr().unwrap(),
            ecn: None,
            size: 4,
            segment_size: None,
            src_ip: None,
        });
        let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
        sender.set_nonblocking(true).unwrap();
        tokio::task::spawn_local(async move {
            loop {
                for _ in 0..READ_LIMIT + 10 {
                    let _ = sender.send_to(&[0x40; 32], addr);
                }
                tokio::task::yield_now().await;
            }
        });
        tokio::task::spawn_local(driver.run());
        let mut buf = [0; 8];
        let late = tokio::time::timeout(PATIENCE / 10, receiver.recv(&mut buf)).await;
        assert_eq!(late.expect("before long").unwrap(), 4);
    });
}

/// A send that found the socket full goes out once there is room, and the driver goes on.
#[test]
fn a_blocked_send_goes_out() {
    on_core(async {
        let (fd, addr) = socket();
        let config = server_config(transport(IDLE));
        let (endpoint, mut driver) = Endpoint::with_driver(fd, config, None).unwrap();
        let receiver = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        driver.sending = b"late".to_vec();
        driver.blocked = endpoint.0.socket.blocked(Transmit {
            destination: receiver.local_addr().unwrap(),
            ecn: None,
            size: 4,
            segment_size: None,
            src_ip: None,
        });
        assert!(driver.blocked.is_some());
        tokio::task::spawn_local(driver.run());
        let mut buf = [0; 8];
        assert_eq!(receiver.recv(&mut buf).await.unwrap(), 4);
        assert_eq!(&buf[..4], b"late");
        let client = client();
        let (accepted, connected) = tokio::join!(
            async { endpoint.accept().await.unwrap().accept().await },
            client.connect(addr, "a.test").unwrap(),
        );
        assert!(accepted.is_ok() && connected.is_ok());
    });
}

/// A batch that comes back short leaves the socket unreadable without a receive to find that
/// out, and a full batch leaves it readable, since more may wait.
#[cfg(any(target_os = "linux", target_os = "epitaph"))]
#[tokio::test]
async fn a_short_batch_gives_up_the_readiness() {
    let (fd, addr) = socket();
    let socket = Socket::new(fd, None).unwrap();
    let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
    let mut space = vec![0u8; BATCH_SIZE * 2048];
    for burst in [1, BATCH_SIZE - 1, BATCH_SIZE, 2 * BATCH_SIZE + 3] {
        for _ in 0..burst {
            sender.send_to(b"datagram", addr).unwrap();
        }
        let mut received = 0;
        while received < burst {
            let mut metas = [RecvMeta::default(); BATCH_SIZE];
            let mut bufs: Vec<_> = space.chunks_mut(2048).map(IoSliceMut::new).collect();
            let mut guard = socket.fd.readable().await.unwrap();
            let Received::Batch { count, last } = socket.receive(&mut guard, &mut bufs, &mut metas)
            else {
                continue;
            };
            drop(guard);
            received += count;
            let ready = socket.fd.try_io(Interest::READABLE, |_| Ok(())).is_ok();
            assert_eq!(ready, !last, "a burst of {burst}");
        }
    }
}

/// A send carries no more than one UDP payload, whatever the path and the offload take.
#[test]
fn a_send_fits_one_udp_payload() {
    assert_eq!(send_datagrams(1452, 64), 45);
    assert_eq!(send_datagrams(1200, 64), 54);
    assert_eq!(send_datagrams(1452, 10), 10);
    assert_eq!(send_datagrams(1452, 1), 1);
    assert_eq!(send_datagrams(u16::MAX, 64), 1);
}
