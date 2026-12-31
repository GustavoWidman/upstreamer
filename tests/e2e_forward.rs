mod support;

use serde_json::{Value, json};
use std::io::{ErrorKind, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::sync::mpsc::{Receiver, channel};
use std::time::{Duration, Instant};
use support::{Origin, PATIENCE, Proxy, Reserved, closed_addr, eventually, payload, sha256, site};

struct Forwarding {
    proxy: Proxy,
    port: Reserved,
}

impl Forwarding {
    fn to(origins: Value) -> Forwarding {
        Forwarding::with(origins, json!({}))
    }

    fn with(origins: Value, more: Value) -> Forwarding {
        let port = Reserved::new();
        let proxy = Proxy::start_with(scraped(), forwards(&port, origins, more));
        Forwarding { proxy, port }
    }

    fn connect(&self) -> TcpStream {
        connect(self.port.addr)
    }

    fn reload(&self, origins: Value, more: Value) -> String {
        let top = forwards(&self.port, origins, more);
        self.proxy.rewrite_with(scraped(), top);
        self.proxy.reload()
    }

    fn metric(&self, series: &str) -> Option<u64> {
        let text = self.proxy.client().get("/metrics").text();
        let value = text.lines().find_map(|line| line.strip_prefix(series))?;
        Some(value.trim().parse().unwrap())
    }
}

fn scraped() -> Value {
    site(json!([{ "metrics": {} }]))
}

fn forwards(port: &Reserved, origins: Value, more: Value) -> Value {
    let mut forward = json!({ "name": "db", "listen": [port.addr], "to": origins });
    for (key, value) in more.as_object().unwrap() {
        forward[key] = value.clone();
    }
    json!({ "forwards": [forward] })
}

fn connect(addr: SocketAddr) -> TcpStream {
    let stream = TcpStream::connect(addr).expect("the proxy accepts");
    stream.set_read_timeout(Some(PATIENCE)).unwrap();
    stream.set_nodelay(true).unwrap();
    stream
}

fn echo() -> Origin {
    Origin::start(|mut stream, _| {
        let mut buf = vec![0; 64 * 1024];
        while let Ok(n @ 1..) = stream.read(&mut buf) {
            if stream.write_all(&buf[..n]).is_err() {
                return;
            }
        }
    })
}

/// An origin that says its name and keeps the connection until the client is done with it.
fn named(name: &'static str) -> Origin {
    Origin::start(move |mut stream, _| {
        let _ = stream.write_all(name.as_bytes());
        let _ = stream.read_to_end(&mut Vec::new());
    })
}

/// An origin that hands its connections to the test.
fn handed() -> (Origin, Receiver<TcpStream>) {
    let (to, from) = channel();
    let origin = Origin::start(move |stream, _| {
        let _ = to.send(stream);
    });
    (origin, from)
}

fn read(stream: &mut TcpStream, n: usize) -> Vec<u8> {
    let mut bytes = vec![0; n];
    stream.read_exact(&mut bytes).expect("the bytes arrive");
    bytes
}

fn says(stream: &mut TcpStream, bytes: &[u8]) {
    stream.write_all(bytes).unwrap();
    assert_eq!(read(stream, bytes.len()), bytes);
}

fn is_reset(stream: &mut TcpStream) -> bool {
    let read = stream.read_exact(&mut [0; 1]);
    read.is_err_and(|e| e.kind() == ErrorKind::ConnectionReset)
}

fn reset(stream: TcpStream) {
    let sock = socket2::SockRef::from(&stream);
    sock.set_linger(Some(Duration::ZERO)).unwrap();
}

#[test]
fn each_way_ends_by_itself_and_loses_nothing() {
    let origin = Origin::start(|mut stream, _| {
        let mut question = Vec::new();
        stream.read_to_end(&mut question).unwrap();
        stream.write_all(sha256(&question).as_bytes()).unwrap();
        question.reverse();
        stream.write_all(&question).unwrap();
    });
    let forwarding = Forwarding::to(json!([origin.addr]));
    for size in [0, 1, 65_536, 65_537, 9_000_001] {
        let mut client = forwarding.connect();
        let mut question = payload(size);
        client.write_all(&question).unwrap();
        client.shutdown(Shutdown::Write).unwrap();
        let mut answer = Vec::new();
        client.read_to_end(&mut answer).unwrap();
        let (hash, body) = answer.split_at(64);
        assert_eq!(hash, sha256(&question).as_bytes(), "{size} bytes up");
        question.reverse();
        assert!(body == question, "{size} bytes down");
    }
}

#[test]
fn both_ways_carry_bytes_at_the_same_time() {
    const SIZE: usize = 24 << 20;
    let origin = echo();
    let forwarding = Forwarding::to(json!([origin.addr]));
    let mut client = forwarding.connect();
    let mut writer = client.try_clone().unwrap();
    let writing = std::thread::spawn(move || {
        writer.write_all(&payload(SIZE)).unwrap();
        writer.shutdown(Shutdown::Write).unwrap();
    });
    let mut back = Vec::new();
    client.read_to_end(&mut back).unwrap();
    writing.join().unwrap();
    assert_eq!(sha256(&back), sha256(&payload(SIZE)));
}

#[test]
fn a_reader_that_pauses_gets_every_byte() {
    const SIZE: usize = 48 << 20;
    let origin = Origin::start(|mut stream, _| {
        let _ = stream.write_all(&payload(SIZE));
    });
    let forwarding = Forwarding::to(json!([origin.addr]));
    let mut client = forwarding.connect();
    let mut got = Vec::with_capacity(SIZE);
    let mut buf = vec![0; 1 << 20];
    loop {
        let n = client.read(&mut buf).unwrap();
        if n == 0 {
            break;
        }
        got.extend_from_slice(&buf[..n]);
        if got.len() < 4 << 20 {
            std::thread::sleep(Duration::from_millis(20));
        }
    }
    assert_eq!(sha256(&got), sha256(&payload(SIZE)));
}

#[test]
fn messages_of_every_size_go_back_and_forth() {
    let origin = echo();
    let forwarding = Forwarding::to(json!([origin.addr]));
    let mut client = forwarding.connect();
    let bytes = payload(1 << 20);
    for size in [
        1,
        7,
        100,
        4096,
        8191,
        65_536,
        200_000,
        1 << 20,
        3,
        65_536,
        1,
    ] {
        client.write_all(&bytes[..size]).unwrap();
        assert!(read(&mut client, size) == bytes[..size], "{size} bytes");
    }
}

#[test]
fn an_origin_may_speak_first() {
    let origin = named("220 ready");
    let forwarding = Forwarding::to(json!(origin.addr.to_string()));
    let mut client = forwarding.connect();
    assert_eq!(read(&mut client, 9), b"220 ready");
}

#[test]
fn a_reset_is_passed_on_from_either_end() {
    let (origin, accepted) = handed();
    let forwarding = Forwarding::to(json!([origin.addr]));

    let mut client = forwarding.connect();
    client.write_all(b"hello").unwrap();
    let mut server = accepted.recv_timeout(PATIENCE).unwrap();
    read(&mut server, 5);
    reset(server);
    assert!(is_reset(&mut client), "the origin's reset");

    let mut client = forwarding.connect();
    client.write_all(b"hello").unwrap();
    let mut server = accepted.recv_timeout(PATIENCE).unwrap();
    read(&mut server, 5);
    reset(client);
    assert!(is_reset(&mut server), "the client's reset");
}

#[test]
fn a_transfer_that_breaks_off_does_not_look_whole() {
    let (origin, accepted) = handed();
    let forwarding = Forwarding::to(json!([origin.addr]));
    for size in [10, 100_000, 4 << 20] {
        let mut client = forwarding.connect();
        let mut server = accepted.recv_timeout(PATIENCE).unwrap();
        let serving = std::thread::spawn(move || {
            server.write_all(&payload(size)).unwrap();
            reset(server);
        });
        let mut buf = vec![0; 256 * 1024];
        let end = loop {
            match client.read(&mut buf) {
                Ok(0) => break None,
                Ok(_) => std::thread::sleep(Duration::from_millis(5)),
                Err(e) => break Some(e.kind()),
            }
        };
        serving.join().unwrap();
        assert_eq!(end, Some(ErrorKind::ConnectionReset), "{size} bytes");
    }
}

/// Sends until neither the proxy nor the origin behind it takes any more.
fn fill(stream: &mut TcpStream) {
    stream
        .set_write_timeout(Some(Duration::from_millis(300)))
        .unwrap();
    while stream.write(&[7; 64 * 1024]).is_ok() {}
}

#[test]
fn a_reset_that_a_write_meets_first_is_passed_on_too() {
    let (origin, accepted) = handed();
    let forwarding = Forwarding::to(json!([origin.addr]));
    let mut client = forwarding.connect();
    let mut server = accepted.recv_timeout(PATIENCE).unwrap();
    server.write_all(b"half").unwrap();
    assert_eq!(read(&mut client, 4), b"half");
    fill(&mut client);
    reset(server);
    assert!(is_reset(&mut client));
}

/// How much the peer's kernel has yet to acknowledge, the end of the stream included.
#[cfg(target_os = "linux")]
fn unacknowledged(stream: &TcpStream) -> libc::c_int {
    use std::os::fd::AsRawFd;
    let mut count = 0;
    // SAFETY: TIOCOUTQ writes one int through the pointer.
    let r = unsafe { libc::ioctl(stream.as_raw_fd(), libc::TIOCOUTQ, &raw mut count) };
    assert_eq!(r, 0);
    count
}

#[cfg(target_os = "linux")]
#[test]
fn an_answer_is_whole_though_its_origin_closes_before_the_client_has_finished() {
    let (origin, accepted) = handed();
    let forwarding = Forwarding::to(json!([origin.addr]));
    for size in [1, 300_000, 2 << 20, 8 << 20] {
        let mut client = forwarding.connect();
        let mut server = accepted.recv_timeout(PATIENCE).unwrap();
        fill(&mut client);
        let serving = std::thread::spawn(move || {
            server.write_all(&payload(size)).unwrap();
            server.shutdown(Shutdown::Write).unwrap();
            while unacknowledged(&server) > 0 {
                std::thread::sleep(Duration::from_millis(1));
            }
            // Closing with the client's bytes unread resets the connection.
        });
        let (mut answer, mut buf) = (Vec::new(), vec![0; 64 * 1024]);
        loop {
            std::thread::sleep(Duration::from_millis(3));
            match client.read(&mut buf).expect("a clean end") {
                0 => break,
                n => answer.extend_from_slice(&buf[..n]),
            }
        }
        serving.join().unwrap();
        assert!(answer == payload(size), "{} of {size} bytes", answer.len());
    }
}

/// Sends `before`, an urgent byte and `after`, then finishes.
fn send_around_urgent(stream: &mut TcpStream, before: &[u8], after: &[u8]) {
    stream.write_all(before).unwrap();
    let urgent = socket2::SockRef::from(&*stream).send_out_of_band(b"!");
    assert_eq!(urgent.unwrap(), 1);
    stream.write_all(after).unwrap();
    stream.shutdown(Shutdown::Write).unwrap();
}

/// What the other end gets of that. On macOS the urgent byte arrives as an ordinary one.
fn received(before: &[u8], after: &[u8]) -> Vec<u8> {
    let urgent: &[u8] = if cfg!(target_vendor = "apple") {
        b"!"
    } else {
        b""
    };
    [before, urgent, after].concat()
}

#[test]
fn an_urgent_byte_does_not_stop_the_bytes_around_it() {
    let origin = Origin::start(|mut stream, _| {
        let mut question = Vec::new();
        stream.read_to_end(&mut question).unwrap();
        stream.write_all(sha256(&question).as_bytes()).unwrap();
    });
    let forwarding = Forwarding::to(json!([origin.addr]));
    let bytes = payload(8 << 20);
    for after in [40, bytes.len()] {
        let mut client = forwarding.connect();
        send_around_urgent(&mut client, &bytes, &bytes[..after]);
        assert_eq!(
            read(&mut client, 64),
            sha256(&received(&bytes, &bytes[..after])).as_bytes(),
            "{after} bytes after it"
        );
    }
}

#[test]
fn an_urgent_byte_of_an_origin_does_not_stop_the_bytes_around_it() {
    let (origin, accepted) = handed();
    let forwarding = Forwarding::to(json!([origin.addr]));
    let bytes = payload(8 << 20);
    for after in [40, bytes.len()] {
        let mut client = forwarding.connect();
        let mut server = accepted.recv_timeout(PATIENCE).unwrap();
        let mut answer = Vec::new();
        std::thread::scope(|scope| {
            scope.spawn(|| send_around_urgent(&mut server, &bytes, &bytes[..after]));
            client.read_to_end(&mut answer).expect("a clean end");
        });
        assert!(
            answer == received(&bytes, &bytes[..after]),
            "{} bytes, with {after} after the urgent one",
            answer.len()
        );
    }
}

#[test]
fn a_client_whose_origin_refuses_is_reset() {
    let forwarding = Forwarding::to(json!([closed_addr()]));
    assert!(is_reset(&mut forwarding.connect()));
    let failed = r#"upstreamer_forward_connections_total{forward="db",result="failed"}"#;
    eventually("the failure is counted", || {
        forwarding.metric(failed) == Some(1)
    });
}

#[test]
fn a_connection_goes_to_the_next_origin_when_one_refuses() {
    let origin = echo();
    let forwarding = Forwarding::to(json!([closed_addr(), closed_addr(), origin.addr]));
    for _ in 0..12 {
        says(&mut forwarding.connect(), b"ping");
    }
    assert_eq!(origin.connections(), 12);
}

#[test]
fn origins_take_turns_by_their_weight() {
    let (a, b) = (echo(), echo());
    let forwarding = Forwarding::to(json!([
        a.addr,
        { "address": b.addr.to_string(), "weight": 3 },
    ]));
    for _ in 0..40 {
        says(&mut forwarding.connect(), b"ping");
    }
    assert_eq!((a.connections(), b.connections()), (10, 30));
}

#[test]
fn the_origin_with_the_fewest_connections_is_next() {
    let (a, b) = (named("a"), named("b"));
    let forwarding = Forwarding::with(
        json!([a.addr, b.addr]),
        json!({ "balance": "leastConnections" }),
    );
    let next = || {
        let mut client = forwarding.connect();
        let name = read(&mut client, 1)[0];
        (name, client)
    };
    let mut open: Vec<_> = (0..16).map(|_| next()).collect();
    assert_eq!((a.connections(), b.connections()), (8, 8));

    open.retain(|(name, _)| *name == b'a');
    let gauge = r#"upstreamer_forward_connections_open{forward="db"}"#;
    eventually("the proxy sees them close", || {
        forwarding.metric(gauge) == Some(8)
    });
    for _ in 0..8 {
        let one = next();
        assert_eq!(one.0, b'b');
        open.push(one);
    }
}

#[test]
fn a_hashed_client_keeps_its_origin() {
    let origins = [echo(), echo(), echo(), echo()];
    let forwarding = Forwarding::with(
        json!(origins.each_ref().map(|origin| origin.addr)),
        json!({ "balance": { "hash": "{remote_host}" } }),
    );
    for _ in 0..12 {
        says(&mut forwarding.connect(), b"ping");
    }
    let mut counts = origins.each_ref().map(Origin::connections);
    counts.sort_unstable();
    assert_eq!(counts, [0, 0, 0, 12]);
}

#[test]
fn the_origin_is_told_the_address_of_the_client() {
    let (origin, accepted) = handed();
    let v1 = Forwarding::with(json!([origin.addr]), json!({ "proxyProtocol": "v1" }));
    let mut client = v1.connect();
    client.write_all(b"hello").unwrap();
    let from = client.local_addr().unwrap();
    let to = v1.port.addr;
    let line = format!(
        "PROXY TCP4 {} {} {} {}\r\nhello",
        from.ip(),
        to.ip(),
        from.port(),
        to.port()
    );
    let mut server = accepted.recv_timeout(PATIENCE).unwrap();
    assert_eq!(read(&mut server, line.len()), line.as_bytes());

    let v2 = Forwarding::with(json!([origin.addr]), json!({ "proxyProtocol": "v2" }));
    let mut client = v2.connect();
    let from = client.local_addr().unwrap();
    let mut server = accepted.recv_timeout(PATIENCE).unwrap();
    let header = read(&mut server, 28);
    assert_eq!(&header[..12], b"\r\n\r\n\0\r\nQUIT\n");
    assert_eq!(header[12..16], [0x21, 0x11, 0, 12]);
    assert_eq!(header[16..24], [127, 0, 0, 1, 127, 0, 0, 1]);
    assert_eq!(header[24..26], from.port().to_be_bytes());
    assert_eq!(header[26..28], v2.port.addr.port().to_be_bytes());
    client.write_all(b"hello").unwrap();
    assert_eq!(read(&mut server, 5), b"hello");
}

#[test]
fn a_connection_that_carries_nothing_is_closed() {
    let origin = echo();
    let forwarding = Forwarding::with(
        json!([origin.addr]),
        json!({ "timeouts": { "idle": "500ms" } }),
    );
    let mut client = forwarding.connect();
    for _ in 0..5 {
        std::thread::sleep(Duration::from_millis(200));
        says(&mut client, b"busy");
    }
    let quiet = Instant::now();
    assert_eq!(client.read(&mut [0; 1]).unwrap(), 0);
    let after = quiet.elapsed();
    assert!(
        after >= Duration::from_millis(450),
        "closed after {after:?}"
    );
}

#[test]
fn a_checked_origin_that_refuses_gets_no_connection() {
    let (up, down) = (echo(), closed_addr());
    let check = json!({ "interval": "100ms", "timeout": "1s", "unhealthyAfter": 1 });
    let forwarding = Forwarding::with(
        json!([up.addr, down]),
        json!({ "health": { "active": check, "passive": { "maxFails": 0 } } }),
    );
    let healthy = format!(r#"upstreamer_upstream_healthy{{origin="{down}"}}"#);
    eventually("the check fails", || forwarding.metric(&healthy) == Some(0));
    let retries = format!(r#"upstreamer_upstream_retries_total{{origin="{down}"}}"#);
    let before = forwarding.metric(&retries);
    for _ in 0..10 {
        says(&mut forwarding.connect(), b"ping");
    }
    std::thread::sleep(Duration::from_millis(1100));
    assert_eq!(forwarding.metric(&retries), before);
}

#[test]
fn connections_and_bytes_are_counted() {
    let origin = echo();
    let forwarding = Forwarding::to(json!([origin.addr]));
    let open = r#"upstreamer_forward_connections_open{forward="db"}"#;
    let total = r#"upstreamer_forward_connections_total{forward="db",result="connected"}"#;
    let up = r#"upstreamer_forward_bytes_total{forward="db",to="origin"}"#;
    let down = r#"upstreamer_forward_bytes_total{forward="db",to="client"}"#;
    eventually("it starts at zero", || forwarding.metric(open) == Some(0));
    let mut client = forwarding.connect();
    says(&mut client, &[7; 1000]);
    eventually("it is counted while open", || {
        [open, total, up, down].map(|name| forwarding.metric(name)) == [1, 1, 1000, 1000].map(Some)
    });
    drop(client);
    eventually("it is over", || forwarding.metric(open) == Some(0));
}

#[test]
fn a_reload_changes_the_origins_of_new_connections_only() {
    let (old, new) = (echo(), echo());
    let forwarding = Forwarding::to(json!([old.addr]));
    let mut kept = forwarding.connect();
    says(&mut kept, b"before");
    forwarding.reload(json!([new.addr]), json!({}));
    says(&mut kept, b"after");
    says(&mut forwarding.connect(), b"ping");
    assert_eq!((old.connections(), new.connections()), (1, 1));

    forwarding.proxy.rewrite(scraped());
    forwarding.proxy.reload();
    says(&mut kept, b"without its forward");
    eventually("the address is no longer served", || {
        TcpStream::connect(forwarding.port.addr).is_err()
    });
}

#[test]
fn a_stop_waits_for_open_connections_and_then_cuts_them() {
    let origin = echo();
    let mut forwarding = Forwarding::to(json!([origin.addr]));
    let mut client = forwarding.connect();
    says(&mut client, b"open");
    forwarding.proxy.signal(libc::SIGTERM);
    std::thread::sleep(Duration::from_millis(300));
    says(&mut client, b"still open");
    let status = forwarding.proxy.exit_within(Duration::from_secs(5));
    assert!(status.expect("the proxy stops").success());
    assert!(matches!(client.read(&mut [0; 1]), Ok(0) | Err(_)));
}
