use super::*;
use crate::net::Socket;
use rustls::crypto::aws_lc_rs::cipher_suite as suites;
use rustls::{ClientConnection, HandshakeKind, StreamOwned, SupportedCipherSuite};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

fn fixture_source(stem: &str, names: &[&str]) -> CertSource {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/tls");
    CertSource {
        cert: dir.join(format!("{stem}.crt")),
        key: dir.join(format!("{stem}.key")),
        names: names.iter().map(|n| Box::from(*n)).collect(),
    }
}

fn fixture_der(stem: &str) -> CertificateDer<'static> {
    let pem = std::fs::read(fixture_source(stem, &[]).cert).unwrap();
    CertificateDer::pem_slice_iter(&pem)
        .next()
        .unwrap()
        .unwrap()
}

fn store() -> Arc<CertStore> {
    let sources = [
        fixture_source("apex", &["example.test"]),
        fixture_source("wild", &["*.example.test"]),
        fixture_source("a", &["a.test"]),
        fixture_source("missing", &["new.test"]),
    ];
    Arc::new(load(&sources, None).0)
}

fn server(store: &Arc<CertStore>) -> Arc<rustls::ServerConfig> {
    server_config(store.clone(), Arc::new(TicketKeys::generate(3600)))
}

struct Client {
    config: Arc<rustls::ClientConfig>,
}

impl Client {
    fn new(alpn: &[&[u8]]) -> Client {
        Client::with(alpn, None)
    }
    fn with(alpn: &[&[u8]], suite: Option<SupportedCipherSuite>) -> Client {
        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
        if let Some(suite) = suite {
            provider.cipher_suites = vec![suite];
        }
        let provider = Arc::new(provider);
        let mut config = rustls::ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAnyCert { provider }))
            .with_no_client_auth();
        config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
        Client {
            config: Arc::new(config),
        }
    }
    fn connect(&self, addr: SocketAddr, sni: &str) -> StreamOwned<ClientConnection, TcpStream> {
        let name = ServerName::try_from(sni.to_owned()).unwrap();
        let conn = ClientConnection::new(self.config.clone(), name).unwrap();
        let tcp = TcpStream::connect(addr).unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let mut stream = StreamOwned::new(conn, tcp);
        while stream.conn.is_handshaking() {
            stream.conn.complete_io(&mut stream.sock).unwrap();
        }
        stream
    }
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

fn run<C: Send + 'static, R>(
    client: impl FnOnce(SocketAddr) -> C + Send + 'static,
    server: impl AsyncFnOnce(Socket) -> R,
) -> (R, C) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let client = std::thread::spawn(move || client(addr));
    let (tcp, _) = listener.accept().unwrap();
    tcp.set_nonblocking(true).unwrap();
    let served = runtime().block_on(async move {
        let sock = Socket::from_fd(tcp.into()).unwrap();
        server(sock).await
    });
    (served, client.join().unwrap())
}

async fn accepted(sock: Socket, config: Arc<rustls::ServerConfig>) -> (Transport, Proto) {
    accept_within(sock, config, Duration::from_secs(10))
        .await
        .expect("handshake")
}

async fn read_exactly(io: &mut Transport, want: usize) -> Vec<u8> {
    let mut buf = BytesMut::new();
    while buf.len() < want {
        if io.read(&mut buf).await.unwrap() == 0 {
            break;
        }
    }
    buf.to_vec()
}

fn pattern(len: usize) -> Vec<u8> {
    let mut x: u32 = 0x9e37_79b9;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            x as u8
        })
        .collect()
}

#[test]
fn sni_selects_exact_wildcard_and_self_signed_certificates() {
    let store = store();
    let self_signed = store.get("new.test").unwrap();
    assert_eq!(self_signed.origin, Origin::SelfSigned);
    let cases = [
        ("example.test", fixture_der("apex")),
        ("www.example.test", fixture_der("wild")),
        ("a.test", fixture_der("a")),
        ("new.test", self_signed.key.cert[0].clone()),
    ];
    for (sni, expected) in cases {
        let config = server(&store);
        let (echoed, (cert, reply)) = run(
            move |addr| {
                let mut tls = Client::new(&[]).connect(addr, sni);
                tls.write_all(b"ping").unwrap();
                let mut reply = [0u8; 4];
                tls.read_exact(&mut reply).unwrap();
                (tls.conn.peer_certificates().unwrap()[0].clone(), reply)
            },
            async |sock| {
                let (mut io, _) = accepted(sock, config).await;
                let got = read_exactly(&mut io, 4).await;
                io.write_all_vectored(&mut [IoSlice::new(&got)])
                    .await
                    .unwrap();
                got
            },
        );
        assert_eq!(cert, expected, "{sni}");
        assert_eq!((&echoed[..], &reply), (&b"ping"[..], b"ping"), "{sni}");
    }
}

#[test]
fn unknown_name_gets_an_alert_and_a_handshake_error() {
    let config = server(&store());
    let (served, client_err) = run(
        |addr| {
            let name = ServerName::try_from("other.test").unwrap();
            let conn = ClientConnection::new(Client::new(&[]).config, name).unwrap();
            let mut stream = StreamOwned::new(conn, TcpStream::connect(addr).unwrap());
            stream.write_all(b"x").unwrap_err()
        },
        async |sock| {
            accept_within(sock, config, Duration::from_secs(10))
                .await
                .err()
        },
    );
    assert!(matches!(served, Some(TlsError::Handshake(_))), "{served:?}");
    let alert = client_err.into_inner().unwrap();
    assert_eq!(
        alert.downcast_ref::<rustls::Error>(),
        Some(&rustls::Error::AlertReceived(
            rustls::AlertDescription::UnrecognisedName
        ))
    );
}

#[test]
fn what_follows_a_refused_message_in_its_record_is_left_unread() {
    let config = server(&store());
    let finished = [20, 0, 0, 0];
    for rest in [&finished[..], &finished[..3], &[]] {
        let config = config.clone();
        let record = [&[22, 3, 3, 0, 4 + rest.len() as u8], &finished[..], rest].concat();
        let (served, answer) = run(
            move |addr| {
                let mut stream = TcpStream::connect(addr).unwrap();
                stream.write_all(&record).unwrap();
                let mut answer = Vec::new();
                stream.read_to_end(&mut answer).unwrap();
                answer
            },
            async |sock| {
                accept_within(sock, config, Duration::from_secs(10))
                    .await
                    .err()
            },
        );
        assert!(matches!(served, Some(TlsError::Handshake(_))), "{served:?}");
        assert_eq!(answer, [21, 3, 3, 0, 2, 2, 10], "unexpected_message");
    }
}

#[test]
fn alpn_result_is_reported() {
    let store = store();
    type Offer = &'static [&'static [u8]];
    let cases: [(Offer, Proto); 4] = [
        (&[b"h2", b"http/1.1"], Proto::H2),
        (&[b"http/1.1", b"h2"], Proto::H2),
        (&[b"http/1.1"], Proto::H1),
        (&[], Proto::H1),
    ];
    for (offer, expected) in cases {
        let config = server(&store);
        let (proto, chosen) = run(
            move |addr| {
                let tls = Client::new(offer).connect(addr, "a.test");
                tls.conn.alpn_protocol().map(<[u8]>::to_vec)
            },
            async |sock| accepted(sock, config).await.1,
        );
        assert!(
            matches!(
                (proto, expected),
                (Proto::H2, Proto::H2) | (Proto::H1, Proto::H1)
            ),
            "offered {offer:?}"
        );
        let expected_alpn = match expected {
            Proto::H2 => Some(b"h2".to_vec()),
            _ if offer.is_empty() => None,
            _ => Some(b"http/1.1".to_vec()),
        };
        assert_eq!(chosen, expected_alpn, "offered {offer:?}");
    }
}

const MIB: usize = 1 << 20;

fn echo_mib(suite: Option<SupportedCipherSuite>) {
    let config = server(&store());
    let payload = pattern(MIB);
    let expected = payload.clone();
    let (received, echoed) = run(
        move |addr| {
            let mut tls = Client::with(&[], suite).connect(addr, "a.test");
            for chunk in payload.chunks(7777) {
                tls.write_all(chunk).unwrap();
            }
            let mut back = vec![0u8; MIB];
            tls.read_exact(&mut back).unwrap();
            back
        },
        async |sock| {
            let (mut io, _) = accepted(sock, config).await;
            let got = read_exactly(&mut io, MIB).await;
            let (a, rest) = got.split_at(3);
            let (b, c) = rest.split_at(40_000);
            io.write_all_vectored(&mut [
                IoSlice::new(a),
                IoSlice::new(&[]),
                IoSlice::new(b),
                IoSlice::new(c),
            ])
            .await
            .unwrap();
            got
        },
    );
    assert!(received == expected, "server received every byte in order");
    assert!(echoed == expected, "client received every byte in order");
}

#[test]
fn mib_echo_tls13_aes128() {
    echo_mib(Some(suites::TLS13_AES_128_GCM_SHA256));
}

#[test]
fn mib_echo_tls13_aes256() {
    echo_mib(Some(suites::TLS13_AES_256_GCM_SHA384));
}

#[test]
fn mib_echo_tls13_chacha() {
    echo_mib(Some(suites::TLS13_CHACHA20_POLY1305_SHA256));
}

#[test]
fn mib_echo_tls12_aes128() {
    echo_mib(Some(suites::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256));
}

#[test]
fn mib_echo_tls12_aes256() {
    echo_mib(Some(suites::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384));
}

#[test]
fn mib_echo_tls12_chacha() {
    echo_mib(Some(suites::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256));
}

struct Counting {
    tcp: TcpStream,
    read: Arc<AtomicUsize>,
}

impl Read for Counting {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.tcp.read(buf)?;
        self.read.fetch_add(n, Ordering::Relaxed);
        Ok(n)
    }
}

impl Write for Counting {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.tcp.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.tcp.flush()
    }
}

const HEADER: usize = 5;
const TYPE_BYTE: usize = 1;
const TAG: usize = 16;
const OVERHEAD: usize = HEADER + TYPE_BYTE + TAG;

#[test]
fn a_vectored_write_becomes_full_records() {
    let config = server(&store());
    let head = pattern(300);
    let body = pattern(2 * 16384 + 1000);
    let mut expected = head.clone();
    expected.extend_from_slice(&body);
    let total = expected.len();
    let ((), (wire, got)) = run(
        move |addr| {
            let tls =
                Client::with(&[], Some(suites::TLS13_AES_128_GCM_SHA256)).connect(addr, "a.test");
            let read = Arc::new(AtomicUsize::new(0));
            let counting = Counting {
                tcp: tls.sock,
                read: read.clone(),
            };
            let mut tls = StreamOwned::new(tls.conn, counting);
            // The first round trip also carries the session ticket; the payload is only sent
            // after the second message, so the count starts clean.
            tls.write_all(b"go").unwrap();
            tls.read_exact(&mut [0u8; 2]).unwrap();
            read.store(0, Ordering::Relaxed);
            tls.write_all(b"more").unwrap();
            let mut got = vec![0u8; total];
            tls.read_exact(&mut got).unwrap();
            (read.load(Ordering::Relaxed), got)
        },
        async |sock| {
            let (mut io, _) = accepted(sock, config).await;
            assert_eq!(read_exactly(&mut io, 2).await, b"go");
            io.write_all_vectored(&mut [IoSlice::new(b"ok")])
                .await
                .unwrap();
            assert_eq!(read_exactly(&mut io, 4).await, b"more");
            let mut parts = [
                IoSlice::new(&head[..100]),
                IoSlice::new(&head[100..]),
                IoSlice::new(&body),
            ];
            io.write_all_vectored(&mut parts).await.unwrap();
        },
    );
    assert!(got == expected);
    assert_eq!(
        wire,
        total + 3 * OVERHEAD,
        "300 + 2 * 16384 + 1000 bytes in three records: 16384, 16384, 1300"
    );
}

#[test]
fn poll_writes_between_flushes_share_full_records() {
    use tokio::io::AsyncWriteExt;
    let config = server(&store());
    let frames = [pattern(300), pattern(301), pattern(302), pattern(20_000)];
    let expected = frames.concat();
    let total = expected.len();
    let ((), (wire, got)) = run(
        move |addr| {
            let tls =
                Client::with(&[], Some(suites::TLS13_AES_128_GCM_SHA256)).connect(addr, "a.test");
            let read = Arc::new(AtomicUsize::new(0));
            let counting = Counting {
                tcp: tls.sock,
                read: read.clone(),
            };
            let mut tls = StreamOwned::new(tls.conn, counting);
            tls.write_all(b"go").unwrap();
            tls.read_exact(&mut [0u8; 2]).unwrap();
            read.store(0, Ordering::Relaxed);
            tls.write_all(b"more").unwrap();
            let mut got = vec![0u8; total];
            tls.read_exact(&mut got).unwrap();
            (read.load(Ordering::Relaxed), got)
        },
        async move |sock| {
            let (mut io, _) = accepted(sock, config).await;
            assert_eq!(read_exactly(&mut io, 2).await, b"go");
            io.write_all(b"ok").await.unwrap();
            io.flush().await.unwrap();
            assert_eq!(read_exactly(&mut io, 4).await, b"more");
            for frame in &frames {
                io.write_all(frame).await.unwrap();
            }
            io.flush().await.unwrap();
        },
    );
    assert!(got == expected);
    assert_eq!(
        wire,
        total + 2 * OVERHEAD,
        "four writes of 20903 bytes in two records: 16384, 4519"
    );
}

fn sealed_record(tls: &mut StreamOwned<ClientConnection, TcpStream>, data: &[u8]) -> Vec<u8> {
    tls.conn.writer().write_all(data).unwrap();
    let mut wire = Vec::new();
    while tls.conn.wants_write() {
        tls.conn.write_tls(&mut wire).unwrap();
    }
    wire
}

#[test]
fn a_record_split_across_reads_is_delivered_whole() {
    let config = server(&store());
    let (reads, ()) = run(
        |addr| {
            let mut tls = Client::new(&[]).connect(addr, "a.test");
            let one = sealed_record(&mut tls, b"first request");
            let two = sealed_record(&mut tls, b"second");
            let three = sealed_record(&mut tls, b"third, split");
            for piece in [&one[..3], &one[3..20]] {
                tls.sock.write_all(piece).unwrap();
                std::thread::sleep(Duration::from_millis(50));
            }
            let mut rest = one[20..].to_vec();
            rest.extend_from_slice(&two);
            rest.extend_from_slice(&three[..10]);
            tls.sock.write_all(&rest).unwrap();
            std::thread::sleep(Duration::from_millis(50));
            tls.sock.write_all(&three[10..]).unwrap();
            let _ = tls.read_to_end(&mut Vec::new());
        },
        async |sock| {
            let (mut io, _) = accepted(sock, config).await;
            let mut reads: Vec<Vec<u8>> = Vec::new();
            let mut buf = BytesMut::new();
            while reads.concat().len() < 31 {
                let n = io.read(&mut buf).await.unwrap();
                reads.push(buf.split_to(n).to_vec());
            }
            io.close().await;
            reads
        },
    );
    assert_eq!(reads.concat(), b"first requestsecondthird, split");
    let records = [&b"first request"[..], b"second", b"third, split"];
    let mut at = 0;
    for read in &reads {
        at += read.len();
        let mut end = 0;
        assert!(
            records.iter().any(|r| {
                end += r.len();
                end == at
            }),
            "every read ends at a record boundary: {reads:?}"
        );
    }
}

#[test]
fn records_read_into_a_large_buffer_open_where_they_land() {
    let config = server(&store());
    let first = pattern(40_000);
    let second = pattern(25_000);
    let expected = [&first[..], &second[..]].concat();
    let (got, ()) = run(
        move |addr| {
            let mut tls = Client::new(&[]).connect(addr, "a.test");
            let mut wire = sealed_record(&mut tls, &first);
            tls.conn.refresh_traffic_keys().unwrap();
            wire.extend(sealed_record(&mut tls, &second));
            tls.conn.send_close_notify();
            while tls.conn.wants_write() {
                tls.conn.write_tls(&mut wire).unwrap();
            }
            for piece in [&wire[..16_408], &wire[16_408..30_000], &wire[30_000..]] {
                tls.sock.write_all(piece).unwrap();
                std::thread::sleep(Duration::from_millis(50));
            }
        },
        async |sock| {
            let (mut io, _) = accepted(sock, config).await;
            let mut got = Vec::new();
            let mut buf = BytesMut::with_capacity(64 * 1024);
            loop {
                let n = io.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                got.extend_from_slice(&buf.split_to(n));
                buf.reserve(64 * 1024);
            }
            got
        },
    );
    assert!(
        got == expected,
        "every byte in order, then the end of the stream"
    );
}

#[test]
fn readable_does_not_wait_for_a_record_already_buffered() {
    use tokio::io::AsyncReadExt;
    let config = server(&store());
    let (second, ()) = run(
        |addr| {
            let mut tls = Client::new(&[]).connect(addr, "a.test");
            let mut both = sealed_record(&mut tls, b"a");
            both.extend_from_slice(&sealed_record(&mut tls, b"b"));
            tls.sock.write_all(&both).unwrap();
            let _ = tls.read_to_end(&mut Vec::new());
        },
        async |sock| {
            let (mut io, _) = accepted(sock, config).await;
            let mut one = [0u8; 1];
            io.read_exact(&mut one).await.unwrap();
            assert_eq!(&one, b"a");
            tokio::time::timeout(Duration::from_millis(500), io.readable())
                .await
                .expect("the second record is already here")
                .unwrap();
            io.read_exact(&mut one).await.unwrap();
            io.close().await;
            one
        },
    );
    assert_eq!(&second, b"b");
}

#[test]
fn a_stream_goes_on_after_resting_between_records() {
    for suite in [
        suites::TLS13_AES_128_GCM_SHA256,
        suites::TLS13_AES_256_GCM_SHA384,
        suites::TLS13_CHACHA20_POLY1305_SHA256,
        suites::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        suites::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        suites::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
    ] {
        let config = server(&store());
        let ((), (n, rest)) = run(
            move |addr| {
                let mut tls = Client::with(&[], Some(suite)).connect(addr, "a.test");
                for _ in 0..3 {
                    round_trip(&mut tls);
                }
                let mut rest = Vec::new();
                let n = tls.read_to_end(&mut rest);
                (n.map_err(|e| e.kind()), rest)
            },
            async |sock| {
                let (mut io, _) = accepted(sock, config).await;
                for _ in 0..3 {
                    io.rest();
                    echo_once(&mut io).await;
                }
                io.rest();
                io.close().await;
            },
        );
        assert_eq!((n, &rest[..]), (Ok(0), &b""[..]), "{suite:?}");
    }
}

#[test]
fn server_close_sends_close_notify() {
    let config = server(&store());
    let ((), (n, rest)) = run(
        |addr| {
            let mut tls = Client::new(&[]).connect(addr, "a.test");
            let mut rest = Vec::new();
            let n = tls.read_to_end(&mut rest);
            (n.map_err(|e| e.kind()), rest)
        },
        async |sock| {
            let (mut io, _) = accepted(sock, config).await;
            io.write_all_vectored(&mut [IoSlice::new(b"bye")])
                .await
                .unwrap();
            io.close().await;
        },
    );
    // rustls reports a TCP close without close_notify as UnexpectedEof.
    assert_eq!((n, &rest[..]), (Ok(3), &b"bye"[..]));
}

#[test]
fn a_last_write_carries_close_notify() {
    let config = server(&store());
    let (read_tx, read) = std::sync::mpsc::channel();
    let (after, ()) = run(
        move |addr| {
            let mut tls = Client::new(&[]).connect(addr, "a.test");
            tls.sock
                .set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            let mut rest = Vec::new();
            let n = tls.read_to_end(&mut rest).map_err(|e| e.kind());
            read_tx.send((n, rest)).unwrap();
        },
        async move |sock| {
            let (mut io, _) = accepted(sock, config).await;
            io.write_last(&mut [IoSlice::new(b"bye")]).await.unwrap();
            let got = tokio::task::spawn_blocking(move || read.recv().unwrap())
                .await
                .unwrap();
            assert_eq!((got.0, &got.1[..]), (Ok(3), &b"bye"[..]));
            let after = io.write_all_vectored(&mut [IoSlice::new(b"more")]).await;
            io.close().await;
            after.map_err(|e| e.kind())
        },
    );
    assert_eq!(after, Err(io::ErrorKind::BrokenPipe));
}

#[test]
fn poll_writes_leave_on_the_flush() {
    use tokio::io::AsyncWriteExt;
    let config = server(&store());
    let (written_tx, written) = std::sync::mpsc::channel();
    let (checked_tx, checked) = std::sync::mpsc::channel();
    let ((), (early, got)) = run(
        move |addr| {
            let mut tls = Client::new(&[b"h2"]).connect(addr, "a.test");
            written.recv().unwrap();
            tls.sock
                .set_read_timeout(Some(Duration::from_millis(200)))
                .unwrap();
            let early = tls.read(&mut [0u8; 1]).map_err(|e| e.kind());
            checked_tx.send(()).unwrap();
            tls.sock
                .set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            let mut got = [0u8; 11];
            tls.read_exact(&mut got).unwrap();
            (early, got)
        },
        async move |sock| {
            let (mut io, _) = accepted(sock, config).await;
            io.write_all(b"first").await.unwrap();
            io.write_all(b"second").await.unwrap();
            written_tx.send(()).unwrap();
            checked.recv().unwrap();
            io.flush().await.unwrap();
        },
    );
    assert!(
        matches!(
            early,
            Err(io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut)
        ),
        "nothing reaches the peer before the flush: {early:?}"
    );
    assert_eq!(&got, b"firstsecond");
}

#[test]
fn poll_shutdown_sends_close_notify() {
    use tokio::io::AsyncWriteExt;
    let config = server(&store());
    let ((), (n, rest)) = run(
        |addr| {
            let mut tls = Client::new(&[b"h2"]).connect(addr, "a.test");
            let mut rest = Vec::new();
            let n = tls.read_to_end(&mut rest);
            (n.map_err(|e| e.kind()), rest)
        },
        async |sock| {
            let (mut io, _) = accepted(sock, config).await;
            io.write_all(b"frame").await.unwrap();
            io.shutdown().await.unwrap();
            let after = io.write_all(b"late").await.map_err(|e| e.kind());
            assert_eq!(
                after,
                Err(io::ErrorKind::BrokenPipe),
                "nothing after close_notify"
            );
        },
    );
    assert_eq!((n, &rest[..]), (Ok(5), &b"frame"[..]));
}

#[test]
fn client_close_notify_ends_the_stream() {
    let config = server(&store());
    let (reads, ()) = run(
        |addr| {
            let mut tls = Client::new(&[]).connect(addr, "a.test");
            tls.write_all(b"last").unwrap();
            tls.conn.send_close_notify();
            tls.flush().unwrap();
            std::thread::sleep(Duration::from_millis(200));
        },
        async |sock| {
            let (mut io, _) = accepted(sock, config).await;
            let mut buf = BytesMut::new();
            let mut reads = Vec::new();
            for _ in 0..3 {
                reads.push(io.read(&mut buf).await.map_err(|e| e.kind()));
            }
            (reads, buf)
        },
    );
    assert_eq!(reads.1, b"last"[..]);
    assert_eq!(reads.0, [Ok(4), Ok(0), Ok(0)]);
}

/// One exchange, so the client has read the session ticket: a socket closed with unread bytes
/// sends RST, not FIN.
fn continue_exported(suite: SupportedCipherSuite) {
    use crate::net::TlsStream;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let config = server(&store());
    let tls13 = suite.version() == &rustls::version::TLS13;
    let ((), got) = run(
        move |addr| {
            let mut tls = Client::with(&[], Some(suite)).connect(addr, "a.test");
            let one = sealed_record(&mut tls, b"first record");
            let two = sealed_record(&mut tls, b"second");
            let three = sealed_record(&mut tls, b"third, split");
            let mut early = [one, two, three[..10].to_vec()].concat();
            tls.sock.write_all(&early).unwrap();
            let mut got = vec![0u8; 6];
            tls.read_exact(&mut got).unwrap();
            tls.sock.write_all(&three[10..]).unwrap();
            for round in 0..3u8 {
                if tls13 {
                    tls.conn.refresh_traffic_keys().unwrap();
                }
                tls.write_all(&[round; 5]).unwrap();
                early.resize(4, 0);
                tls.read_exact(&mut early).unwrap();
                got.extend_from_slice(&early);
            }
            assert_eq!(
                tls.read(&mut [0u8; 1]).unwrap(),
                0,
                "close_notify, then FIN"
            );
            got
        },
        async move |sock| {
            let (mut io, _) = accepted(sock, config).await;
            let mut first = [0u8; 5];
            io.read_exact(&mut first).await.unwrap();
            assert_eq!(&first, b"first");
            io.write_all(b"queued").await.unwrap();
            let Transport::Tls(mut tls) = io else {
                panic!("userspace TLS");
            };
            let fd = tls.sock.fd().try_clone_to_owned().unwrap();
            let mut opened = BytesMut::new();
            let state = tls.export(&mut opened).unwrap();
            assert_eq!(&opened[..], b" record");
            assert!(!state.tx.is_empty(), "the record that was being filled");
            let moved = TlsStream::import(Socket::from_fd(fd).unwrap(), &state).unwrap();
            drop(tls);
            let mut io = Transport::Tls(Box::new(moved));
            io.flush().await.unwrap();
            let mut rest = [0u8; 18];
            io.read_exact(&mut rest).await.unwrap();
            assert_eq!(&rest, b"secondthird, split");
            for round in 0..3u8 {
                let mut request = [0u8; 5];
                io.read_exact(&mut request).await.unwrap();
                assert_eq!(request, [round; 5]);
                io.write_all(&[b'a' + round; 4]).await.unwrap();
                io.flush().await.unwrap();
            }
            io.close().await;
        },
    );
    assert_eq!(got, b"queuedaaaabbbbcccc", "{suite:?}");
}

#[test]
fn an_exported_stream_continues_with_what_was_in_flight_tls13() {
    continue_exported(suites::TLS13_AES_128_GCM_SHA256);
    continue_exported(suites::TLS13_AES_256_GCM_SHA384);
    continue_exported(suites::TLS13_CHACHA20_POLY1305_SHA256);
}

#[test]
fn an_exported_stream_continues_with_what_was_in_flight_tls12() {
    continue_exported(suites::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256);
    continue_exported(suites::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384);
    continue_exported(suites::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256);
}

#[test]
fn a_stream_that_is_ending_is_not_exported() {
    let config = server(&store());
    run(
        |addr| {
            let mut tls = Client::new(&[]).connect(addr, "a.test");
            tls.conn.send_close_notify();
            tls.conn.complete_io(&mut tls.sock).unwrap();
            let _ = tls.read_to_end(&mut Vec::new());
        },
        async |sock| {
            let (mut io, _) = accepted(sock, config).await;
            assert_eq!(io.read(&mut BytesMut::new()).await.unwrap(), 0);
            let Transport::Tls(mut tls) = io else {
                panic!("userspace TLS");
            };
            assert!(tls.export(&mut BytesMut::new()).is_none());
        },
    );
}

fn round_trip(tls: &mut StreamOwned<ClientConnection, TcpStream>) {
    tls.write_all(b"?").unwrap();
    tls.read_exact(&mut [0u8; 1]).unwrap();
}

async fn echo_once(io: &mut Transport) {
    let got = read_exactly(io, 1).await;
    io.write_all_vectored(&mut [IoSlice::new(&got)])
        .await
        .unwrap();
}

#[test]
fn abrupt_close_between_records_is_end_of_stream() {
    let config = server(&store());
    let (read, ()) = run(
        |addr| {
            let mut tls = Client::new(&[]).connect(addr, "a.test");
            round_trip(&mut tls);
            tls.write_all(b"req").unwrap();
            drop(tls);
        },
        async |sock| {
            let (mut io, _) = accepted(sock, config).await;
            echo_once(&mut io).await;
            let mut buf = BytesMut::new();
            let first = io.read(&mut buf).await.map_err(|e| e.kind());
            let second = io.read(&mut buf).await.map_err(|e| e.kind());
            (first, second)
        },
    );
    assert_eq!(read, (Ok(3), Ok(0)));
}

#[test]
fn abrupt_close_inside_a_record_is_an_error() {
    let config = server(&store());
    let (read, ()) = run(
        |addr| {
            let mut tls = Client::new(&[]).connect(addr, "a.test");
            round_trip(&mut tls);
            let record = sealed_record(&mut tls, b"truncated");
            tls.sock.write_all(&record[..record.len() - 4]).unwrap();
        },
        async |sock| {
            let (mut io, _) = accepted(sock, config).await;
            echo_once(&mut io).await;
            io.read(&mut BytesMut::new()).await.map_err(|e| e.kind())
        },
    );
    assert_eq!(read, Err(io::ErrorKind::UnexpectedEof));
}

fn alert_received(tls: &mut StreamOwned<ClientConnection, TcpStream>) -> Option<rustls::Error> {
    let err = tls.read_to_end(&mut Vec::new()).err()?;
    err.into_inner()?
        .downcast::<rustls::Error>()
        .ok()
        .map(|e| *e)
}

#[test]
fn tampered_record_gets_bad_record_mac() {
    let config = server(&store());
    let (read, alert) = run(
        |addr| {
            let mut tls = Client::new(&[]).connect(addr, "a.test");
            round_trip(&mut tls);
            let mut record = sealed_record(&mut tls, b"payload");
            record[8] ^= 1;
            tls.sock.write_all(&record).unwrap();
            alert_received(&mut tls)
        },
        async |sock| {
            let (mut io, _) = accepted(sock, config).await;
            echo_once(&mut io).await;
            let read = io.read(&mut BytesMut::new()).await.map_err(|e| e.kind());
            io.close().await;
            read
        },
    );
    assert_eq!(read, Err(io::ErrorKind::InvalidData));
    assert_eq!(
        alert,
        Some(rustls::Error::AlertReceived(
            rustls::AlertDescription::BadRecordMac
        ))
    );
}

#[test]
fn a_flood_of_records_without_data_ends_the_stream() {
    let config = server(&store());
    let (read, alert) = run(
        |addr| {
            let mut tls = Client::new(&[]).connect(addr, "a.test");
            round_trip(&mut tls);
            // One past the 32 records without data the server tolerates, and no more: records
            // the server never reads would turn its close into a reset.
            for _ in 0..33 {
                tls.conn.refresh_traffic_keys().unwrap();
                tls.flush().unwrap();
            }
            alert_received(&mut tls)
        },
        async |sock| {
            let (mut io, _) = accepted(sock, config).await;
            echo_once(&mut io).await;
            let mut buf = BytesMut::new();
            let read = loop {
                match io.read(&mut buf).await {
                    Ok(0) => break Ok(0),
                    Ok(_) => continue,
                    Err(e) => break Err(e.kind()),
                }
            };
            io.close().await;
            read
        },
    );
    assert_eq!(read, Err(io::ErrorKind::InvalidData));
    assert_eq!(
        alert,
        Some(rustls::Error::AlertReceived(
            rustls::AlertDescription::UnexpectedMessage
        ))
    );
}

#[test]
fn a_client_hello_split_across_records_and_reads_completes() {
    let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let watched = done.clone();
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(20));
        if !watched.load(Ordering::Relaxed) {
            eprintln!("the handshake did not finish within 20 s");
            std::process::exit(101);
        }
    });
    let config = server(&store());
    let (proto, reply) = run(
        |addr| {
            let name = ServerName::try_from("a.test").unwrap();
            let mut conn = ClientConnection::new(Client::new(&[]).config, name).unwrap();
            let mut hello = Vec::new();
            conn.write_tls(&mut hello).unwrap();
            let body = &hello[5..];
            let mut wire = Vec::new();
            for part in [&body[..100], &body[100..300], &body[300..]] {
                wire.extend_from_slice(&hello[..3]);
                wire.extend_from_slice(&(part.len() as u16).to_be_bytes());
                wire.extend_from_slice(part);
            }
            let mut tcp = TcpStream::connect(addr).unwrap();
            tcp.set_nodelay(true).unwrap();
            for chunk in wire.chunks(64) {
                tcp.write_all(chunk).unwrap();
                std::thread::sleep(Duration::from_millis(2));
            }
            let mut tls = StreamOwned::new(conn, tcp);
            tls.write_all(b"ping").unwrap();
            let mut reply = [0u8; 4];
            tls.read_exact(&mut reply).unwrap();
            reply
        },
        async |sock| {
            let (mut io, proto) = accept_within(sock, config, Duration::from_secs(5))
                .await
                .expect("handshake");
            let got = read_exactly(&mut io, 4).await;
            io.write_all_vectored(&mut [IoSlice::new(&got)])
                .await
                .unwrap();
            proto
        },
    );
    done.store(true, Ordering::Relaxed);
    assert!(matches!(proto, Proto::H1));
    assert_eq!(&reply, b"ping");
}

#[test]
fn a_handshake_that_waits_for_its_client_holds_no_buffer() {
    let config = server(&store());
    let (go_on, waits) = std::sync::mpsc::channel::<()>();
    run(
        move |addr| {
            let name = ServerName::try_from("a.test").unwrap();
            let mut conn = ClientConnection::new(Client::new(&[]).config, name).unwrap();
            let mut tcp = TcpStream::connect(addr).unwrap();
            conn.write_tls(&mut tcp).unwrap();
            waits.recv().unwrap();
            let mut tls = StreamOwned::new(conn, tcp);
            round_trip(&mut tls);
        },
        async |sock| {
            net::trim_pools();
            let mut handshake =
                std::pin::pin!(accept_within(sock, config, Duration::from_secs(10)));
            let answered = tokio::time::timeout(Duration::from_millis(300), &mut handshake).await;
            assert!(answered.is_err(), "the client has not finished");
            assert_eq!(net::spare_ciphertext(), 2, "both buffers are back");
            go_on.send(()).unwrap();
            let (mut io, _) = handshake.await.expect("handshake");
            echo_once(&mut io).await;
        },
    );
}

#[test]
fn handshake_timeout_closes_a_silent_client() {
    for hello_prefix in [&b""[..], &[22, 3, 1, 0, 200, 1][..]] {
        let config = server(&store());
        let (served, eof_after) = run(
            move |addr| {
                let mut tcp = TcpStream::connect(addr).unwrap();
                tcp.write_all(hello_prefix).unwrap();
                tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                let start = Instant::now();
                let n = tcp.read(&mut [0u8; 16]).unwrap();
                (n, start.elapsed())
            },
            async |sock| {
                let start = Instant::now();
                let result = accept_within(sock, config, Duration::from_millis(300)).await;
                (result.err(), start.elapsed())
            },
        );
        assert!(
            matches!(served.0, Some(TlsError::Timeout)),
            "{:?}",
            served.0
        );
        assert!(served.1 >= Duration::from_millis(300));
        assert_eq!(eof_after.0, 0, "the client sees the connection closed");
        assert!(eof_after.1 < Duration::from_secs(2));
    }
}

#[test]
fn ticket_issued_on_one_core_resumes_on_another() {
    let store = store();
    let keys = Arc::new(TicketKeys::generate(3600));
    for suite in [
        suites::TLS13_AES_128_GCM_SHA256,
        suites::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
    ] {
        let client = Arc::new(Client::with(&[], Some(suite)));
        let mut kinds = Vec::new();
        for core in 0..2 {
            let config = server_config(store.clone(), keys.clone());
            let client = client.clone();
            let ((), kind) = run(
                move |addr| {
                    let mut tls = client.connect(addr, "a.test");
                    tls.write_all(b"x").unwrap();
                    let mut rest = Vec::new();
                    tls.read_to_end(&mut rest).unwrap();
                    tls.conn.handshake_kind()
                },
                async |sock| {
                    let (mut io, _) = accepted(sock, config).await;
                    read_exactly(&mut io, 1).await;
                    io.close().await;
                },
            );
            kinds.push((core, kind));
        }
        assert_eq!(
            kinds,
            [
                (0, Some(HandshakeKind::Full)),
                (1, Some(HandshakeKind::Resumed))
            ],
            "{:?}",
            suite.suite()
        );
    }
}

#[test]
fn session_ticket_leaves_with_the_first_response() {
    use tokio::io::AsyncWriteExt;
    let store = store();
    let keys = Arc::new(TicketKeys::generate(3600));
    for poll_writer in [false, true] {
        let client = Arc::new(Client::with(&[], Some(suites::TLS13_AES_128_GCM_SHA256)));
        let mut seen = Vec::new();
        for _ in 0..2 {
            let config = server_config(store.clone(), keys.clone());
            let client = client.clone();
            let ((), seen_here) = run(
                move |addr| {
                    let mut tls = client.connect(addr, "a.test");
                    tls.sock
                        .set_read_timeout(Some(Duration::from_millis(200)))
                        .unwrap();
                    let early = tls.sock.peek(&mut [0u8; 1]).map_err(|e| e.kind());
                    tls.sock
                        .set_read_timeout(Some(Duration::from_secs(10)))
                        .unwrap();
                    tls.write_all(b"x").unwrap();
                    let mut reply = [0u8; 2];
                    tls.read_exact(&mut reply).unwrap();
                    (early, reply, tls.conn.handshake_kind())
                },
                async move |sock| {
                    let (mut io, _) = accepted(sock, config).await;
                    read_exactly(&mut io, 1).await;
                    if poll_writer {
                        io.write_all(b"ok").await.unwrap();
                        io.flush().await.unwrap();
                    } else {
                        io.write_all_vectored(&mut [IoSlice::new(b"ok")])
                            .await
                            .unwrap();
                    }
                    io.close().await;
                },
            );
            seen.push(seen_here);
        }
        for (early, reply, _) in &seen {
            assert!(
                matches!(
                    early,
                    Err(io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut)
                ),
                "nothing follows the handshake until the response: {early:?}"
            );
            assert_eq!(reply, b"ok");
        }
        assert_eq!(
            seen.iter().map(|s| s.2).collect::<Vec<_>>(),
            [Some(HandshakeKind::Full), Some(HandshakeKind::Resumed)],
            "the ticket that came with the response resumes (poll writer: {poll_writer})"
        );
    }
}

#[test]
fn client_key_update_rotates_both_directions() {
    const RECORD: usize = 27;
    let config = server(&store());
    let ((), rounds) = run(
        |addr| {
            let tls = Client::new(&[]).connect(addr, "a.test");
            let read = Arc::new(AtomicUsize::new(0));
            let counting = Counting {
                tcp: tls.sock,
                read: read.clone(),
            };
            let mut tls = StreamOwned::new(tls.conn, counting);
            let mut rounds = Vec::new();
            for round in 0..3u8 {
                if round > 0 {
                    // rustls asks the peer to update too (update_requested).
                    tls.conn.refresh_traffic_keys().unwrap();
                }
                read.store(0, Ordering::Relaxed);
                tls.write_all(&[b'0' + round; 5]).unwrap();
                let mut reply = [0u8; 5];
                tls.read_exact(&mut reply).unwrap();
                rounds.push((reply, read.load(Ordering::Relaxed)));
            }
            rounds
        },
        async |sock| {
            let (mut io, _) = accepted(sock, config).await;
            let mut buf = BytesMut::new();
            for _ in 0..3 {
                while buf.len() < 5 {
                    assert!(io.read(&mut buf).await.unwrap() > 0);
                }
                let req = buf.split_to(5);
                io.write_all_vectored(&mut [IoSlice::new(&req)])
                    .await
                    .unwrap();
            }
        },
    );
    let replies: Vec<_> = rounds.iter().map(|r| r.0).collect();
    assert_eq!(replies, [*b"00000", *b"11111", *b"22222"]);
    assert_eq!(
        [rounds[1].1, rounds[2].1],
        [2 * RECORD; 2],
        "each requested update is answered with our KeyUpdate before the reply"
    );
}

#[test]
fn handshakes_that_interleave_on_a_thread_each_keep_their_own_traffic_secrets() {
    const CLIENTS: usize = 12;
    let config = server(&store());
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let start = Arc::new(std::sync::Barrier::new(CLIENTS));
    let clients: Vec<_> = (0..CLIENTS)
        .map(|i| {
            let start = start.clone();
            std::thread::spawn(move || {
                let suite = [
                    suites::TLS13_AES_128_GCM_SHA256,
                    suites::TLS13_AES_256_GCM_SHA384,
                    suites::TLS13_CHACHA20_POLY1305_SHA256,
                ][i % 3];
                let client = Client::with(&[], Some(suite));
                let name = ServerName::try_from("a.test").unwrap();
                let conn = ClientConnection::new(client.config.clone(), name).unwrap();
                let tcp = TcpStream::connect(addr).unwrap();
                tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
                let mut tls = StreamOwned::new(conn, tcp);
                start.wait();
                while tls.conn.is_handshaking() {
                    tls.conn.complete_io(&mut tls.sock).unwrap();
                }
                for round in 0..3u8 {
                    tls.conn.refresh_traffic_keys().unwrap();
                    let sent = [i as u8, round, 7, 7, 7];
                    tls.write_all(&sent).unwrap();
                    let mut reply = [0u8; 5];
                    tls.read_exact(&mut reply).unwrap();
                    assert_eq!(reply, sent, "client {i}, round {round}");
                }
            })
        })
        .collect();
    let accepted: Vec<TcpStream> = (0..CLIENTS).map(|_| listener.accept().unwrap().0).collect();
    let local = tokio::task::LocalSet::new();
    local.block_on(&runtime(), async {
        let serving: Vec<_> = accepted
            .into_iter()
            .map(|tcp| {
                tcp.set_nonblocking(true).unwrap();
                let config = config.clone();
                tokio::task::spawn_local(async move {
                    let sock = Socket::from_fd(tcp.into()).unwrap();
                    let (mut io, _) = self::accepted(sock, config).await;
                    let mut buf = BytesMut::new();
                    for _ in 0..3 {
                        while buf.len() < 5 {
                            assert!(io.read(&mut buf).await.unwrap() > 0);
                        }
                        let request = buf.split_to(5);
                        io.write_all_vectored(&mut [IoSlice::new(&request)])
                            .await
                            .unwrap();
                    }
                })
            })
            .collect();
        for task in serving {
            task.await.unwrap();
        }
    });
    for client in clients {
        client.join().unwrap();
    }
}

#[test]
fn echoed_requests_allocate_nothing_after_warm_up() {
    const WARM: usize = 20;
    const MEASURED: usize = 200;
    const REQUEST: &[u8] = b"GET /some/path HTTP/1.1\r\nHost: a.test\r\nUser-Agent: test\r\n\r\n";
    let config = server(&store());
    let _counted = crate::runtime::testing::counted_section();
    let (allocations, ()) = run(
        |addr| {
            let mut tls = Client::new(&[b"http/1.1"]).connect(addr, "a.test");
            let mut reply = [0u8; REQUEST.len()];
            for _ in 0..WARM + MEASURED {
                tls.write_all(REQUEST).unwrap();
                tls.read_exact(&mut reply).unwrap();
                assert_eq!(&reply[..], REQUEST);
            }
        },
        async |sock| {
            let (mut io, _) = accepted(sock, config).await;
            let mut buf = BytesMut::with_capacity(16 * 1024);
            let mut before = 0;
            for i in 0..WARM + MEASURED {
                if i == WARM {
                    before = crate::runtime::testing::thread_allocations();
                }
                io.readable().await.unwrap();
                while buf.len() < REQUEST.len() {
                    assert!(io.read(&mut buf).await.unwrap() > 0);
                }
                io.write_all_vectored(&mut [IoSlice::new(&buf)])
                    .await
                    .unwrap();
                buf.clear();
            }
            crate::runtime::testing::thread_allocations() - before
        },
    );
    assert_eq!(allocations, 0, "allocations for {MEASURED} echoed requests");
}

fn serve_http(addr_tx: std::sync::mpsc::Sender<SocketAddr>) -> std::thread::JoinHandle<Proto> {
    let config = server(&store());
    std::thread::spawn(move || {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        addr_tx.send(listener.local_addr().unwrap()).unwrap();
        let (tcp, _) = listener.accept().unwrap();
        tcp.set_nonblocking(true).unwrap();
        runtime().block_on(async move {
            let sock = Socket::from_fd(tcp.into()).unwrap();
            let (mut io, proto) = accepted(sock, config).await;
            let mut buf = BytesMut::new();
            while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                if io.read(&mut buf).await.unwrap() == 0 {
                    return proto;
                }
            }
            let body = b"hello over tls\n";
            let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len());
            io.write_all_vectored(&mut [IoSlice::new(head.as_bytes()), IoSlice::new(body)])
                .await
                .unwrap();
            io.close().await;
            proto
        })
    })
}

fn tool(name: &str) -> bool {
    let found = std::process::Command::new(name)
        .arg("version")
        .output()
        .is_ok();
    if !found {
        eprintln!("{name} not installed: skipped");
    }
    found
}

#[test]
fn curl_fetches_over_http11() {
    if !tool("curl") {
        return;
    }
    for version in ["--tlsv1.3", "--tls-max"] {
        let (tx, rx) = std::sync::mpsc::channel();
        let served = serve_http(tx);
        let addr = rx.recv().unwrap();
        let mut cmd = std::process::Command::new("curl");
        cmd.args(["--silent", "--show-error", "--insecure", "--http1.1"]);
        if version == "--tls-max" {
            cmd.args(["--tls-max", "1.2"]);
        } else {
            cmd.arg(version);
        }
        let out = cmd
            .arg("--resolve")
            .arg(format!("www.example.test:{}:127.0.0.1", addr.port()))
            .arg(format!("https://www.example.test:{}/", addr.port()))
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(out.stdout, b"hello over tls\n", "{version}");
        assert!(matches!(served.join().unwrap(), Proto::H1));
    }
}

#[test]
fn openssl_negotiates_h2_and_sni() {
    if !tool("openssl") {
        return;
    }
    for version in ["-tls1_3", "-tls1_2"] {
        let (tx, rx) = std::sync::mpsc::channel();
        let served = serve_http(tx);
        let addr = rx.recv().unwrap();
        let mut child = std::process::Command::new("openssl")
            .args([
                "s_client",
                "-connect",
                &addr.to_string(),
                "-servername",
                "a.test",
            ])
            .args(["-alpn", "h2", version, "-ign_eof"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n")
            .unwrap();
        let out = child.wait_with_output().unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(stdout.contains("ALPN protocol: h2"), "{version}: {stdout}");
        assert!(
            stdout.contains("subject=CN=a.test")
                || stdout.contains("CN = a.test")
                || stdout.contains("CN=a.test"),
            "{version}: {stdout}"
        );
        assert!(stdout.contains("hello over tls"), "{version}: {stdout}");
        assert!(matches!(served.join().unwrap(), Proto::H2));
    }
}

mod origins {
    use super::*;
    use crate::tls::record::harness::sealer;
    use rustls::ServerConnection;

    const HANDSHAKE: u8 = 22;
    const APPLICATION_DATA: u8 = 23;

    type Accepted = StreamOwned<ServerConnection, TcpStream>;

    fn config(suite: Option<SupportedCipherSuite>) -> Arc<rustls::ClientConfig> {
        let Some(suite) = suite else {
            return client_config(false);
        };
        let mut config = (*client_config(false)).clone();
        let mut provider = (**config.crypto_provider()).clone();
        provider.cipher_suites = vec![suite];
        let provider = Arc::new(provider);
        let logs = config.key_log.clone();
        config = rustls::ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[suite.version()])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAnyCert { provider }))
            .with_no_client_auth();
        config.enable_secret_extraction = true;
        config.key_log = logs;
        Arc::new(config)
    }

    fn accept(addr: SocketAddr, config: &Arc<rustls::ServerConfig>) -> Accepted {
        let tcp = TcpStream::connect(addr).unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        StreamOwned::new(ServerConnection::new(config.clone()).unwrap(), tcp)
    }

    async fn opened(sock: Socket, config: &Arc<rustls::ClientConfig>) -> Transport {
        let name = ServerName::try_from("example.test").unwrap();
        connect(sock, config.clone(), name).await.unwrap().0
    }

    async fn ask(io: &mut Transport) {
        let mut ping = [IoSlice::new(b"ping")];
        io.write_all_vectored(&mut ping).await.unwrap();
    }

    fn asked(tls: &mut Accepted) {
        let mut ping = [0; 4];
        tls.read_exact(&mut ping).unwrap();
        assert_eq!(&ping, b"ping");
    }

    #[test]
    fn a_mib_comes_whole_with_every_suite() {
        let data = pattern(1 << 20);
        let every = client_config(false);
        let suites = every.crypto_provider().cipher_suites.iter();
        // The certificates of these tests have ECDSA keys.
        let usable = suites.filter(|s| !format!("{:?}", s.suite()).contains("ECDHE_RSA"));
        for suite in usable {
            let (server, config) = (server(&store()), config(Some(*suite)));
            let sends = data.clone();
            let (got, ()) = run(
                move |addr| {
                    let mut tls = accept(addr, &server);
                    asked(&mut tls);
                    tls.write_all(&sends).unwrap();
                    tls.conn.send_close_notify();
                    tls.flush().unwrap();
                },
                async |sock| {
                    let mut io = opened(sock, &config).await;
                    ask(&mut io).await;
                    let mut got = BytesMut::with_capacity(64 * 1024);
                    let mut all = Vec::new();
                    while io.read(&mut got).await.unwrap() > 0 {
                        all.extend_from_slice(&got);
                        got.clear();
                    }
                    all
                },
            );
            assert!(got == data, "{suite:?}");
        }
    }

    #[test]
    fn a_ticket_resumes_the_next_connection() {
        for version in [
            suites::TLS13_AES_128_GCM_SHA256,
            suites::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        ] {
            let (server, config) = (server(&store()), config(Some(version)));
            for expected in [HandshakeKind::Full, HandshakeKind::Resumed] {
                let server = server.clone();
                let ((), kind) = run(
                    move |addr| {
                        let mut tls = accept(addr, &server);
                        asked(&mut tls);
                        tls.write_all(b"pong").unwrap();
                        tls.conn.handshake_kind().unwrap()
                    },
                    async |sock| {
                        let mut io = opened(sock, &config).await;
                        ask(&mut io).await;
                        assert_eq!(read_exactly(&mut io, 4).await, b"pong");
                    },
                );
                let plain = |kind| match kind {
                    HandshakeKind::Resumed => HandshakeKind::Resumed,
                    _ => HandshakeKind::Full,
                };
                assert_eq!(plain(kind), expected, "{version:?}");
            }
        }
    }

    #[test]
    fn an_origin_that_changes_its_keys_is_followed() {
        let (server, config) = (server(&store()), config(None));
        run(
            move |addr| {
                let mut tls = accept(addr, &server);
                for _ in 0..3 {
                    asked(&mut tls);
                    tls.conn.refresh_traffic_keys().unwrap();
                    tls.write_all(b"pong").unwrap();
                }
                asked(&mut tls);
            },
            async |sock| {
                let mut io = opened(sock, &config).await;
                for _ in 0..3 {
                    ask(&mut io).await;
                    assert_eq!(read_exactly(&mut io, 4).await, b"pong");
                }
                ask(&mut io).await;
            },
        );
    }

    /// What the stream reads when the origin answers with records of these types and contents, and
    /// whether the connection could be used again.
    fn answered(
        suite: SupportedCipherSuite,
        records: Vec<(u8, Vec<u8>)>,
        tail: &'static [u8],
    ) -> Result<(Vec<u8>, bool), String> {
        let (server, config) = (server(&store()), config(Some(suite)));
        let (got, ()) = run(
            move |addr| {
                let mut tls = accept(addr, &server);
                asked(&mut tls);
                let StreamOwned { conn, mut sock } = tls;
                let sending = conn.dangerous_extract_secrets().unwrap().tx;
                let mut seal = sealer(suite, &sending);
                let mut wire: Vec<u8> = records.iter().flat_map(|(t, p)| seal(*t, p)).collect();
                wire.extend_from_slice(tail);
                sock.write_all(&wire).unwrap();
                let _ = sock.read(&mut [0; 64]);
            },
            async |sock| {
                let mut io = opened(sock, &config).await;
                ask(&mut io).await;
                let mut buf = BytesMut::with_capacity(64 * 1024);
                while buf.len() < 4 {
                    match io.read(&mut buf).await {
                        Ok(0) => break,
                        Ok(_) => {}
                        Err(e) => return Err(e.to_string()),
                    }
                }
                Ok((buf.to_vec(), !io.hung_up_or_readable()))
            },
        );
        got
    }

    fn ticket(len: usize) -> Vec<u8> {
        let mut body = vec![0, 0, 14, 16, 1, 2, 3, 4, 1, 0];
        body.extend((len as u16).to_be_bytes());
        body.resize(body.len() + len, 7);
        body.extend([0, 0]);
        let mut message = vec![4, 0];
        message.extend((body.len() as u16).to_be_bytes());
        message.extend(body);
        message
    }

    #[test]
    fn handshake_messages_share_records_and_span_them() {
        let suite = suites::TLS13_AES_128_GCM_SHA256;
        let data = || (APPLICATION_DATA, b"pong".to_vec());
        let fine = |records, tail| answered(suite, records, tail).unwrap();
        let both = [ticket(40), ticket(50)].concat();
        let long = ticket(40_000);
        let whole = fine(vec![(HANDSHAKE, both), data()], b"");
        assert_eq!(whole, (b"pong".to_vec(), true));
        let pieces = long.chunks(16_000).map(|p| (HANDSHAKE, p.to_vec()));
        let split = fine(pieces.chain([data()]).collect(), b"");
        assert_eq!(split, (b"pong".to_vec(), true));
        let behind = fine(vec![data()], &[23, 3, 3]);
        assert_eq!(behind, (b"pong".to_vec(), false), "a record has begun");
    }

    #[test]
    fn what_an_origin_may_not_send_after_the_handshake_ends_the_stream() {
        let suite = suites::TLS13_AES_128_GCM_SHA256;
        let data = || (APPLICATION_DATA, b"pong".to_vec());
        let half = ticket(40)[..20].to_vec();
        let update = vec![24, 0, 0, 1, 0];
        let refused = [
            vec![(HANDSHAKE, half), data()],
            vec![(HANDSHAKE, [update, ticket(40)].concat()), data()],
            vec![(HANDSHAKE, vec![13, 0, 0, 0]), data()],
            vec![(HANDSHAKE, vec![0, 0, 0, 0]), data()],
            vec![(HANDSHAKE, vec![4, 1, 0, 0]), data()],
        ];
        for (i, records) in refused.into_iter().enumerate() {
            assert!(answered(suite, records, b"").is_err(), "{i}");
        }
    }

    #[test]
    fn a_wish_to_renegotiate_is_ignored() {
        let suite = suites::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256;
        let records = vec![
            (HANDSHAKE, vec![0, 0, 0, 0]),
            (APPLICATION_DATA, b"pong".to_vec()),
        ];
        assert_eq!(answered(suite, records, b"").unwrap().0, b"pong");
    }

    #[test]
    fn a_certificate_nobody_signed_is_refused() {
        let server = server(&store());
        let (error, ()) = run(
            move |addr| {
                let mut tls = accept(addr, &server);
                let error = tls.read(&mut [0; 4]).unwrap_err();
                assert!(error.to_string().contains("alert"), "{error}");
            },
            async |sock| {
                let name = ServerName::try_from("example.test").unwrap();
                match connect(sock, client_config(true), name).await {
                    Ok(_) => panic!("trusted"),
                    Err(e) => e.to_string(),
                }
            },
        );
        assert!(error.contains("certificate"), "{error}");
    }
}
