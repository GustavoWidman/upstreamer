use super::conn::{HELD, PIECE, ROOM, SHARED};
use super::*;
use crate::plan::CertSource;
use crate::tls;
use quinn_proto::TransportConfig;
use quinn_proto::congestion::{Controller, ControllerFactory};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::{Context, Wake};
use tokio::task::LocalSet;

mod any;

const PATIENCE: Duration = Duration::from_secs(20);
const IDLE: Duration = Duration::from_secs(60);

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
    let certs = [CertSource {
        cert: "a.crt".into(),
        key: "a.key".into(),
        names: ["a.test".into()].into(),
    }];
    let tickets = Arc::new(tls::TicketKeys::generate(3600));
    let crypto = tls::quic_server_config(Arc::new(tls::load(&certs, None).0), tickets);
    let crypto = ServerTls::new(crypto).unwrap();
    let mut config = ServerConfig::with_crypto(Arc::new(crypto));
    config.transport_config(Arc::new(transport));
    config
}

fn socket() -> (OwnedFd, SocketAddr) {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = socket.local_addr().unwrap();
    (socket.into(), addr)
}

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

struct Pair {
    endpoint: Endpoint,
    conn: Connection,
    client: quinn::Connection,
}

async fn pair(transport: TransportConfig) -> Pair {
    pair_with(transport, client()).await
}

async fn pair_with(transport: TransportConfig, client: quinn::Endpoint) -> Pair {
    let (fd, addr) = socket();
    let endpoint = Endpoint::new(fd, server_config(transport), Some(0)).unwrap();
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

#[test]
fn a_connection_starts_with_a_window_of_32_datagrams() {
    on_core(async {
        let transport = crate::proto::h3::transport(&Default::default());
        let transport = Arc::into_inner(transport).unwrap();
        let Pair { conn, .. } = pair(transport).await;
        assert_eq!(conn.stats().path.cwnd, 32 * 1200);
    });
}

#[test]
fn a_connection_follows_its_clients_key_updates() {
    on_core(async {
        let Pair { conn, client, .. } = pair(transport(IDLE)).await;
        for _ in 0..3 {
            client.force_key_update();
            let (mut up, mut down) = client.open_bi().await.unwrap();
            up.write_all(b"?").await.unwrap();
            let (mut send, mut recv) = conn.accept_bi().await.unwrap();
            assert_eq!(recv.read().await.unwrap().unwrap()[0], "?");
            send.write_until(Bytes::from_static(b"!"), 0).await.unwrap();
            down.read_exact(&mut [0]).await.unwrap();
            // The client starts no update while it keeps the keys before its last one, which is
            // three probe timeouts.
            tokio::time::sleep(client.rtt() * 9 + Duration::from_millis(100)).await;
        }
    });
}

#[test]
fn a_stopped_endpoint_lets_go_of_its_socket_though_a_connection_is_open() {
    on_core(async {
        let Pair { endpoint, conn, .. } = pair(transport(IDLE)).await;
        let socket = endpoint.socket();
        endpoint.stop();
        assert!(conn.accept_bi().await.is_err());
        drop((conn, endpoint));
        while socket.strong_count() > 0 {
            tokio::task::yield_now().await;
        }
    });
}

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

#[test]
fn answers_go_by_their_length() {
    on_core(async {
        let Pair { conn, client, .. } = pair(transport(IDLE)).await;
        let mut streams = Vec::new();
        let mut answer = async |length: Option<u64>| {
            let (mut up, down) = client.open_bi().await.unwrap();
            up.write_all(b"?").await.unwrap();
            let (mut send, recv) = conn.accept_bi().await.unwrap();
            send.line_up(length);
            streams.push((up, down, recv));
            send
        };
        let mut sends = Vec::new();
        for (length, place) in [
            (0, 0),
            (1023, 0),
            (1024, -1),
            (2047, -1),
            (16 << 10, -5),
            ((1 << 20) - 1, -10),
            (1 << 20, -11),
            (u64::MAX, -11),
        ] {
            sends.push(answer(Some(length)).await);
            assert_eq!(sends.last().unwrap().place(), place, "{length} bytes");
        }

        let mut endless = answer(None).await;
        assert_eq!(endless.place(), -5);
        let half = Bytes::from(vec![0; 8 << 10]);
        endless.write_until(half.clone(), 0).await.unwrap();
        assert_eq!(endless.place(), -5);
        endless.write_until(half, 0).await.unwrap();
        assert_eq!(endless.place(), -11);

        for _ in 0..40 {
            sends.push(answer(Some(512 << 10)).await);
        }
        assert_eq!(sends.last().unwrap().place(), -11, "enough passed the rest");
        sends.push(answer(Some(1)).await);
        assert_eq!(sends.last().unwrap().place(), 0);

        drop((sends, endless));
        conn.delivered().await;
        assert_eq!(answer(Some(512 << 10)).await.place(), -10);
    });
}

#[test]
fn uploads_that_wait_hold_4_mib_a_connection() {
    on_core(async {
        let transport = crate::proto::h3::transport(&Default::default());
        let transport = Arc::into_inner(transport).unwrap();
        let pair = pair(transport).await;
        let (mut streams, mut sent) = (Vec::new(), 0);
        for _ in 0..8 {
            let (mut up, down) = pair.client.open_bi().await.unwrap();
            let some = [0; 64 << 10];
            while let Ok(n) = tokio::time::timeout(Duration::from_millis(50), up.write(&some)).await
            {
                sent += n.unwrap();
            }
            streams.push((up, down));
        }
        assert_eq!(sent, 4 << 20);
    });
}

async fn answer(pair: &Pair, length: u64) -> (SendStream, quinn::RecvStream) {
    let (mut up, down) = pair.client.open_bi().await.unwrap();
    up.write_all(b"?").await.unwrap();
    let (mut send, _) = pair.conn.accept_bi().await.unwrap();
    send.line_up(Some(length));
    (send, down)
}

#[test]
fn a_long_answer_holds_little_more_than_is_on_its_way() {
    const LEN: usize = 32 << 20;
    on_core(async {
        let pair = pair(transport(IDLE)).await;
        let (mut send, mut down) = answer(&pair, LEN as u64).await;
        let (mut held, mut window) = (0, 0);
        let write = async {
            for _ in 0..LEN >> 20 {
                let mut bytes = Bytes::from(vec![0; 1 << 20]);
                while !bytes.is_empty() {
                    send.write(bytes.split_to(PIECE)).await.unwrap();
                    held = held.max(pair.conn.held());
                    window = window.max(pair.conn.stats().path.cwnd as usize);
                }
            }
            send.finish().unwrap();
        };
        let (_, read) = tokio::join!(write, down.read_to_end(LEN));
        assert_eq!(read.unwrap().len(), LEN);
        assert!(
            held <= window + ROOM + PIECE,
            "{held} with a window of {window}"
        );
        pair.conn.delivered().await;
        assert_eq!(pair.conn.held(), 0);
    });
}

#[test]
fn answers_that_their_client_leaves_take_no_room_from_the_others() {
    on_core(async {
        let mut narrow = transport(IDLE);
        narrow.stream_receive_window((16u32 << 10).into());
        let mut config = client_config();
        config.transport_config(Arc::new(narrow));
        let mut client = client();
        client.set_default_client_config(config);
        let pair = pair_with(transport(IDLE), client).await;
        let mut left = Vec::new();
        for _ in 0..64 {
            let (mut send, down) = answer(&pair, 1 << 20).await;
            let write = tokio::task::spawn_local(async move {
                let _ = send.write(vec![0; 1 << 20].into()).await;
            });
            left.push((write, down));
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(left.iter().all(|(write, _)| !write.is_finished()));
        let (mut send, mut down) = answer(&pair, 1 << 20).await;
        let write = async {
            send.write(vec![0; 1 << 20].into()).await.unwrap();
            send.finish().unwrap();
        };
        let (_, read) = tokio::join!(write, down.read_to_end(1 << 20));
        assert_eq!(read.unwrap().len(), 1 << 20);
    });
}

#[test]
fn a_short_answer_finds_room_when_the_long_ones_have_taken_theirs() {
    on_core(async {
        let pair = pair(transport(IDLE)).await;
        let (mut long, _long) = answer(&pair, 4 << 20).await;
        let (mut next, _next) = answer(&pair, 4 << 20).await;
        let (mut short, _short) = answer(&pair, 100 << 10).await;
        let mut cx = Context::from_waker(Waker::noop());
        let mut long = std::pin::pin!(long.write(vec![0; 4 << 20].into()));
        assert!(long.as_mut().poll(&mut cx).is_pending());
        let held = pair.conn.held();
        let mut next = std::pin::pin!(next.write(vec![0; 4 << 20].into()));
        assert!(next.as_mut().poll(&mut cx).is_pending());
        assert_eq!(pair.conn.held(), held, "the long answers share their room");
        let mut short = std::pin::pin!(short.write(vec![0; 100 << 10].into()));
        assert!(short.as_mut().poll(&mut cx).is_ready());
        assert_eq!(pair.conn.held(), held + (100 << 10));
    });
}

#[test]
fn a_connection_gets_less_when_the_others_of_its_core_hold_much() {
    on_core(async {
        let pair = pair(transport(IDLE)).await;
        let (mut send, mut down) = answer(&pair, 1 << 20).await;
        HELD.set(SHARED);
        let mut cx = Context::from_waker(Waker::noop());
        {
            let mut write = std::pin::pin!(send.write(vec![0; 1 << 20].into()));
            assert!(write.as_mut().poll(&mut cx).is_pending());
            assert_eq!(pair.conn.held(), PIECE);
            let read = async { down.read_exact(&mut vec![0; 1 << 20]).await.unwrap() };
            tokio::join!(async { write.await.unwrap() }, read);
        }
        send.finish().unwrap();
        pair.conn.delivered().await;
        assert_eq!(HELD.get(), SHARED);
    });
}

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

#[test]
fn a_client_that_never_pauses_leaves_the_others_their_turns() {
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

#[test]
fn a_send_fits_one_udp_payload() {
    assert_eq!(send_datagrams(1452, 64), 45);
    assert_eq!(send_datagrams(1200, 64), 54);
    assert_eq!(send_datagrams(1452, 10), 10);
    assert_eq!(send_datagrams(1452, 1), 1);
    assert_eq!(send_datagrams(u16::MAX, 64), 1);
}
