mod support;

use serde_json::{Value, json};
use std::collections::HashSet;
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use support::clients::{H3, reserve_udp, reusable_udp};
use support::{PATIENCE, Proxy, Reserved, eventually, payload, site};

struct Forwarding {
    proxy: Proxy,
    port: Reserved,
}

impl Forwarding {
    fn to(origins: Value) -> Forwarding {
        Forwarding::with(origins, json!({}))
    }

    fn with(origins: Value, more: Value) -> Forwarding {
        let port = reserve_udp();
        let proxy = Proxy::start_with(scraped(), forwards(&port, origins, more));
        Forwarding { proxy, port }
    }

    fn client(&self) -> UdpSocket {
        let client = socket();
        client.connect(self.port.addr).unwrap();
        client
    }

    fn metric(&self, series: &str) -> Option<u64> {
        let text = self.proxy.client().get("/metrics").text();
        let value = text.lines().find_map(|line| line.strip_prefix(series))?;
        Some(value.trim().parse().unwrap())
    }

    /// Waits for the sessions to be counted. The count lags behind, so one that is to go down has
    /// to be seen up first.
    fn has_open(&self, sessions: u64) {
        let what = format!("{sessions} sessions are open");
        eventually(&what, || self.metric(OPEN) == Some(sessions));
    }
}

const OPEN: &str = r#"upstreamer_forward_connections_open{forward="dns"}"#;
const LOST: &str = r#"upstreamer_forward_lost_datagrams_total{forward="dns"}"#;
const FAILED: &str = r#"upstreamer_forward_connections_total{forward="dns",result="failed"}"#;

fn scraped() -> Value {
    site(json!([{ "metrics": {} }]))
}

fn forwards(port: &Reserved, origins: Value, more: Value) -> Value {
    let mut forward = json!({
        "name": "dns", "protocol": "udp", "listen": [port.addr], "to": origins,
    });
    for (key, value) in more.as_object().unwrap() {
        forward[key] = value.clone();
    }
    json!({ "forwards": [forward] })
}

fn socket() -> UdpSocket {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.set_read_timeout(Some(PATIENCE)).unwrap();
    socket
}

/// An address that answers with "nothing listens here", held for as long as the socket lives.
/// Another reusable socket can bind it and answer.
fn refusing() -> (UdpSocket, SocketAddr) {
    let any = "127.0.0.1:0".parse().unwrap();
    let held = UdpSocket::from(reusable_udp(any).unwrap());
    // Connected to itself, it hears from nobody else.
    let addr = held.local_addr().unwrap();
    held.connect(addr).unwrap();
    (held, addr)
}

/// An origin that sends every datagram back.
struct Echo {
    addr: SocketAddr,
    answered: Arc<AtomicUsize>,
    /// The addresses that datagrams came from.
    peers: Arc<Mutex<HashSet<SocketAddr>>>,
}

impl Echo {
    fn start() -> Echo {
        Echo::on(socket())
    }

    fn on(socket: UdpSocket) -> Echo {
        socket.set_read_timeout(None).unwrap();
        let echo = Echo {
            addr: socket.local_addr().unwrap(),
            answered: Arc::default(),
            peers: Arc::default(),
        };
        let (answered, peers) = (echo.answered.clone(), echo.peers.clone());
        std::thread::spawn(move || {
            let mut buf = vec![0; 64 * 1024];
            while let Ok((n, peer)) = socket.recv_from(&mut buf) {
                answered.fetch_add(1, Ordering::SeqCst);
                peers.lock().unwrap().insert(peer);
                let _ = socket.send_to(&buf[..n], peer);
            }
        });
        echo
    }

    fn answered(&self) -> usize {
        self.answered.load(Ordering::SeqCst)
    }

    fn peers(&self) -> usize {
        self.peers.lock().unwrap().len()
    }
}

fn read(client: &UdpSocket) -> Vec<u8> {
    let mut buf = vec![0; 64 * 1024];
    let n = client.recv(&mut buf).expect("a datagram arrives");
    buf.truncate(n);
    buf
}

fn says(client: &UdpSocket, bytes: &[u8]) {
    client.send(bytes).unwrap();
    assert!(read(client) == bytes, "{} bytes come back", bytes.len());
}

fn hears_nothing(client: &UdpSocket, time: Duration) {
    client.set_read_timeout(Some(time)).unwrap();
    assert!(client.recv(&mut [0; 8]).is_err());
    client.set_read_timeout(Some(PATIENCE)).unwrap();
}

#[test]
fn datagrams_of_every_size_go_back_and_forth() {
    let origin = Echo::start();
    let forwarding = Forwarding::to(json!([origin.addr]));
    let client = forwarding.client();
    let largest = if cfg!(target_vendor = "apple") {
        // macOS sends none that are longer.
        9216
    } else if cfg!(target_os = "epitaph") {
        // A queue of the kernel lends none that are longer.
        65_472
    } else {
        65_507
    };
    for size in [1, 0, 512, 1200, 1472, 1473, 9000, largest, 3] {
        says(&client, &payload(size));
    }
    assert_eq!(origin.peers(), 1, "the client has one session");
}

#[test]
fn many_clients_at_once_get_their_own_answers_in_order() {
    let origin = Echo::start();
    let forwarding = Forwarding::to(json!(origin.addr));
    std::thread::scope(|scope| {
        for one in 0..8u32 {
            let client = forwarding.client();
            scope.spawn(move || {
                let datagram = |i: u32| {
                    let size = if i.is_multiple_of(7) { 100 } else { 1200 };
                    [one.to_be_bytes(), i.to_be_bytes()]
                        .concat()
                        .repeat(size / 8)
                };
                // All that is on its way at once fits into the origin's socket.
                for burst in 0..200 {
                    let numbers = burst * 8..(burst + 1) * 8;
                    for i in numbers.clone() {
                        client.send(&datagram(i)).unwrap();
                    }
                    for i in numbers {
                        assert!(read(&client) == datagram(i), "client {one}, datagram {i}");
                    }
                }
            });
        }
    });
    assert_eq!((origin.answered(), origin.peers()), (8 * 200 * 8, 8));
}

#[test]
fn an_origin_may_answer_many_times_and_later() {
    let origin = socket();
    let forwarding = Forwarding::to(json!(origin.local_addr().unwrap()));
    let client = forwarding.client();
    client.send(b"subscribe").unwrap();
    let mut buf = [0; 16];
    let (_, session) = origin.recv_from(&mut buf).unwrap();
    for round in 0..3u8 {
        for i in 0..50 {
            origin.send_to(&[round, i], session).unwrap();
        }
        for i in 0..50 {
            assert_eq!(read(&client), [round, i]);
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[test]
fn a_client_goes_to_the_next_origin_when_one_refuses() {
    let origin = Echo::start();
    let ((_a, gone), (_b, gone_too)) = (refusing(), refusing());
    let forwarding = Forwarding::to(json!([gone, gone_too, origin.addr]));
    for _ in 0..6 {
        let client = forwarding.client();
        for i in 0..5 {
            client.send(&[i]).unwrap();
        }
        // An origin that refuses gets the first of them, and the next origin all of them.
        for i in 0..5 {
            assert_eq!(read(&client), [i]);
        }
        says(&client, b"later");
    }
    assert_eq!(origin.peers(), 6);
}

#[test]
fn every_address_of_an_origins_name_is_tried() {
    // Some machines have ::1 for this name too, and there nothing listens.
    let origin = Echo::start();
    let forwarding = Forwarding::to(json!(format!("localhost:{}", origin.addr.port())));
    for _ in 0..3 {
        says(&forwarding.client(), b"ping");
    }
    assert_eq!(origin.peers(), 3);
}

#[test]
fn an_origin_that_is_back_gets_the_next_datagram() {
    let (_held, addr) = refusing();
    let forwarding = Forwarding::to(json!(addr));
    let client = forwarding.client();
    client.send(b"nobody").unwrap();
    eventually("the refusal is counted", || {
        [FAILED, LOST].map(|name| forwarding.metric(name)) == [Some(1); 2]
    });
    let origin = Echo::on(reusable_udp(addr).unwrap().into());
    says(&client, b"somebody");
    assert_eq!(origin.answered(), 1);
}

#[test]
fn an_origin_that_stops_leaves_its_clients_to_the_others() {
    let sockets = [socket(), socket()];
    let handles = sockets.each_ref().map(|s| s.try_clone().unwrap());
    let origins = sockets.map(Echo::on);
    // Every session of a hashed client asks the same origin first.
    let forwarding = Forwarding::with(
        json!(origins.each_ref().map(|origin| origin.addr)),
        json!({ "balance": { "hash": "{remote_host}" }, "health": { "passive": { "maxFails": 1 } } }),
    );
    let client = forwarding.client();
    says(&client, b"one");
    forwarding.has_open(1);
    let chosen = usize::from(origins[1].answered() == 1);

    let stopped = &handles[chosen];
    stopped.connect(origins[chosen].addr).unwrap();
    client.send(b"lost").unwrap();
    forwarding.has_open(0);
    for _ in 0..5 {
        says(&client, b"two");
    }
    assert_eq!(origins[1 - chosen].peers(), 1);
}

#[test]
fn clients_are_spread_and_a_hashed_client_keeps_its_origin() {
    let origins = [Echo::start(), Echo::start(), Echo::start(), Echo::start()];
    let to = json!(origins.each_ref().map(|origin| origin.addr));
    let spread = Forwarding::to(to.clone());
    for _ in 0..20 {
        says(&spread.client(), b"ping");
    }
    assert_eq!(origins.each_ref().map(Echo::peers), [5; 4]);

    let hashed = Forwarding::with(to, json!({ "balance": { "hash": "{remote_host}" } }));
    for _ in 0..12 {
        says(&hashed.client(), b"ping");
    }
    let mut peers = origins.each_ref().map(Echo::peers);
    peers.sort_unstable();
    assert_eq!(peers, [5, 5, 5, 17]);
}

#[test]
fn a_session_ends_once_neither_side_says_anything() {
    let origin = Echo::start();
    let idle = json!({ "timeouts": { "idle": "1s" } });
    let forwarding = Forwarding::with(json!([origin.addr]), idle);
    let client = forwarding.client();
    for _ in 0..8 {
        says(&client, b"busy");
        std::thread::sleep(Duration::from_millis(400));
    }
    assert_eq!(origin.peers(), 1, "it is kept while it is used");
    forwarding.has_open(1);
    forwarding.has_open(0);
    says(&client, b"again");
    assert_eq!(origin.peers(), 2, "the client gets another one");
}

#[test]
fn a_full_forward_ignores_new_clients_and_no_others() {
    let origin = Echo::start();
    let forwarding = Forwarding::with(
        json!(origin.addr),
        json!({ "maxSessions": 3, "timeouts": { "idle": "2s" } }),
    );
    let clients: Vec<UdpSocket> = (0..3).map(|_| forwarding.client()).collect();
    for client in &clients {
        says(client, b"in");
    }
    let late = forwarding.client();
    late.send(b"out").unwrap();
    late.send(b"out").unwrap();
    hears_nothing(&late, Duration::from_millis(300));
    eventually("both datagrams are counted", || {
        [LOST, FAILED].map(|name| forwarding.metric(name)) == [Some(2), Some(0)]
    });
    for client in &clients {
        says(client, b"still in");
    }
    forwarding.has_open(3);
    forwarding.has_open(0);
    says(&late, b"in at last");
}

#[test]
fn sessions_bytes_and_losses_are_counted() {
    let origin = Echo::start();
    let forwarding = Forwarding::to(json!([origin.addr]));
    let total = r#"upstreamer_forward_connections_total{forward="dns",result="connected"}"#;
    let up = r#"upstreamer_forward_bytes_total{forward="dns",to="origin"}"#;
    let down = r#"upstreamer_forward_bytes_total{forward="dns",to="client"}"#;
    let all = || [OPEN, total, up, down, LOST].map(|name| forwarding.metric(name));
    eventually("they start at zero", || all() == [Some(0); 5]);
    says(&forwarding.client(), &[7; 1000]);
    eventually("they are counted", || {
        all() == [1, 1, 1000, 1000, 0].map(Some)
    });
}

#[test]
fn a_reload_changes_the_origins_of_new_clients_only() {
    let (old, new) = (Echo::start(), Echo::start());
    let forwarding = Forwarding::to(json!([old.addr]));
    let kept = forwarding.client();
    says(&kept, b"before");
    let top = forwards(&forwarding.port, json!([new.addr]), json!({}));
    forwarding.proxy.rewrite_with(scraped(), top);
    forwarding.proxy.reload();
    says(&kept, b"after");
    says(&forwarding.client(), b"ping");
    assert_eq!((old.peers(), new.peers()), (1, 1));
    forwarding.has_open(2);

    forwarding.proxy.rewrite(scraped());
    forwarding.proxy.reload();
    forwarding.has_open(0);
    kept.send(b"gone").unwrap();
    hears_nothing(&kept, Duration::from_millis(200));
}

#[test]
fn a_forward_that_takes_anothers_address_takes_its_clients_too() {
    let (old, new) = (Echo::start(), Echo::start());
    let forwarding = Forwarding::to(json!([old.addr]));
    let client = forwarding.client();
    says(&client, b"before");
    let mut top = forwards(&forwarding.port, json!([new.addr]), json!({}));
    top["forwards"][0]["name"] = json!("another");
    forwarding.proxy.rewrite_with(scraped(), top);
    forwarding.proxy.reload();
    says(&client, b"after");
    assert_eq!((old.answered(), new.answered()), (1, 1));
}

#[test]
fn a_forward_gets_every_client_of_an_address_that_http3_leaves() {
    let (origin, port) = (Echo::start(), reserve_udp());
    let secure = json!([{
        "name": "secure",
        "hosts": ["secure.test"],
        "listen": [port.addr],
        "tls": { "cert": "/nonexistent/crt", "key": "/nonexistent/key", "http3": true },
        "routes": [{ "respond": { "body": "over HTTP/3" } }],
    }]);
    let proxy = Proxy::start(secure);
    let forwarding = Forwarding { proxy, port };
    let rt = tokio::runtime::Runtime::new().unwrap();
    let mut open = Vec::new();
    for _ in 0..8 {
        let mut h3 = rt
            .block_on(H3::connect(forwarding.port.addr, "secure.test"))
            .unwrap();
        assert_eq!(rt.block_on(h3.get("/")).unwrap().body, b"over HTTP/3");
        open.push(h3);
    }
    let top = forwards(&forwarding.port, json!(origin.addr), json!({}));
    forwarding.proxy.rewrite_with(scraped(), top);
    forwarding.proxy.reload();
    for _ in 0..32 {
        says(&forwarding.client(), b"ping");
    }
    for h3 in open {
        let told = rt.block_on(async { tokio::time::timeout(PATIENCE, h3.closed).await });
        told.expect("the connection ends").unwrap();
    }
}

#[test]
fn a_stop_still_passes_on_an_answer_that_is_due() {
    let origin = socket();
    let mut forwarding = Forwarding::to(json!(origin.local_addr().unwrap()));
    let client = forwarding.client();
    client.send(b"question").unwrap();
    let (_, session) = origin.recv_from(&mut [0; 16]).unwrap();
    forwarding.proxy.signal(libc::SIGTERM);
    std::thread::sleep(Duration::from_millis(500));
    origin.send_to(b"answer", session).unwrap();
    assert_eq!(read(&client), b"answer");
    let status = forwarding.proxy.exit_within(Duration::from_secs(6));
    assert!(status.expect("the proxy stops").success());
}
