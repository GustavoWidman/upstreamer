//! HTTP/3 through the real binary: curl (when it is built with HTTP/3) and an h3 client on
//! quinn, against TLS sites whose certificate files do not exist, so the proxy answers with a
//! self-signed certificate per name and the clients accept any certificate.

mod support;

use bytes::{Buf, Bytes};
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;
use support::clients::reserve_udp;
use support::{Origin, Proxy, Reserved, ok, payload, sha256};

const HOST: &str = "h3.test";

/// A TLS site for `host` on `addr` with its own (missing) certificate files.
fn tls_site(host: &str, addr: SocketAddr, http3: bool, routes: Value) -> Value {
    json!({
        "name": host,
        "hosts": [host],
        "listen": [addr],
        "tls": {
            "cert": format!("/nonexistent/{host}.crt"),
            "key": format!("/nonexistent/{host}.key"),
            "redirectHttp": false,
            "http3": http3,
        },
        "routes": routes,
    })
}

/// The proxy serving one HTTP/3 site made of `routes`.
fn h3_proxy(routes: Value) -> (Proxy, Reserved) {
    let port = reserve_udp();
    let proxy = Proxy::start(json!([tls_site(HOST, port.addr, true, routes)]));
    (proxy, port)
}

/// Serves 1 MiB on GET and answers any other request with the SHA-256 of its body.
fn transfer_origin(blob: Arc<Vec<u8>>) -> Origin {
    Origin::answering(move |request| {
        if request.line().starts_with("GET ") || request.line().starts_with("HEAD ") {
            let mut response =
                format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", blob.len()).into_bytes();
            if request.line().starts_with("GET ") {
                response.extend_from_slice(&blob);
            }
            return response;
        }
        let data = match request.header("transfer-encoding") {
            Some(_) => support::dechunk(&request.body),
            None => request.body.clone(),
        };
        ok(&sha256(&data))
    })
}

/// An h3 connection on a UDP socket of its own. Clones open their requests on the same
/// connection.
#[derive(Clone)]
struct H3 {
    send: h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    _endpoint: quinn::Endpoint,
    authority: String,
}

/// Resolves with the error that ended the connection.
type Closed = tokio::task::JoinHandle<h3::error::ConnectionError>;

struct Reply {
    status: u16,
    headers: http::HeaderMap,
    body: Vec<u8>,
}

impl H3 {
    async fn connect(addr: SocketAddr) -> H3 {
        H3::connect_watched(addr).await.0
    }

    async fn connect_watched(addr: SocketAddr) -> (H3, Closed) {
        let (endpoint, quic) = quic(addr).await;
        let (mut driver, send) = h3::client::new(h3_quinn::Connection::new(quic))
            .await
            .unwrap();
        let closed =
            tokio::spawn(async move { std::future::poll_fn(|cx| driver.poll_close(cx)).await });
        let h3 = H3 {
            send,
            _endpoint: endpoint,
            authority: format!("{HOST}:{}", addr.port()),
        };
        (h3, closed)
    }

    async fn get(&mut self, path: &str) -> Reply {
        self.request("GET", path, &[], None).await.unwrap()
    }

    /// One request; `body` goes out in 64 KiB DATA frames.
    async fn request(
        &mut self,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: Option<&[u8]>,
    ) -> Result<Reply, String> {
        let mut request = http::Request::builder()
            .method(method)
            .uri(format!("https://{}{path}", self.authority));
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        let request = request.body(()).unwrap();
        let mut stream = self
            .send
            .send_request(request)
            .await
            .map_err(|e| e.to_string())?;
        let mut sent = Ok(());
        for chunk in body.unwrap_or_default().chunks(64 * 1024) {
            sent = stream.send_data(Bytes::copy_from_slice(chunk)).await;
            if sent.is_err() {
                break;
            }
        }
        if sent.is_ok() {
            sent = stream.finish().await;
        }
        // RFC 9114 section 4.1: a server may answer before the request is complete and stop
        // reading it, and a client must not discard a complete response for that.
        let response = match sent {
            Ok(()) => stream.recv_response().await.map_err(|e| e.to_string())?,
            Err(cut) => stream.recv_response().await.map_err(|_| cut.to_string())?,
        };
        let mut body = Vec::new();
        while let Some(mut data) = stream.recv_data().await.map_err(|e| e.to_string())? {
            body.extend_from_slice(&data.copy_to_bytes(data.remaining()));
        }
        Ok(Reply {
            status: response.status().as_u16(),
            headers: response.headers().clone(),
            body,
        })
    }

    /// What became of one request: its status, or the code the proxy reset the response
    /// with. A stop or reset that cuts the request short is not an error of the request.
    async fn outcome(
        &mut self,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: Option<&[u8]>,
    ) -> Result<u16, h3::error::Code> {
        let mut request = http::Request::builder()
            .method(method)
            .uri(format!("https://{}{path}", self.authority));
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        let mut stream = self
            .send
            .send_request(request.body(()).unwrap())
            .await
            .unwrap();
        if let Some(body) = body {
            let _ = stream.send_data(Bytes::copy_from_slice(body)).await;
        }
        let _ = stream.finish().await;
        let answered = tokio::time::timeout(support::PATIENCE, stream.recv_response())
            .await
            .expect("answered or reset");
        match answered {
            Ok(response) => {
                while stream.recv_data().await.unwrap().is_some() {}
                Ok(response.status().as_u16())
            }
            Err(h3::error::StreamError::RemoteTerminate { code, .. }) => Err(code),
            Err(e) => panic!("neither answered nor reset: {e}"),
        }
    }
}

/// A NAT between a client and `server`. What the client sends to `addr` goes on from a port
/// of the NAT's, and what the server answers there comes back from `addr`.
struct Nat {
    addr: SocketAddr,
    rebind: tokio::sync::mpsc::UnboundedSender<Rebind>,
}

/// When a [`Nat`] forgets its mapping. Each one tells its sender once it is done.
enum Rebind {
    Now(tokio::sync::oneshot::Sender<()>),
    /// As the bytes going up since this was asked pass each mark, after the datagram that
    /// passes it.
    Going(Vec<usize>, tokio::sync::oneshot::Sender<()>),
}

/// Which way a datagram crosses a [`Nat`]: up to the server, or down to the client.
#[derive(Clone, Copy, PartialEq)]
enum Way {
    Up,
    Down,
}

impl Nat {
    async fn before(server: SocketAddr) -> Nat {
        Nat::carrying(server, |_, _| true).await
    }

    /// A NAT on a path that loses every datagram `carries` is false for.
    async fn carrying(
        server: SocketAddr,
        mut carries: impl FnMut(Way, &[u8]) -> bool + Send + 'static,
    ) -> Nat {
        use tokio::net::UdpSocket;
        let inside = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = inside.local_addr().unwrap();
        let (rebind, mut rebinds) = tokio::sync::mpsc::unbounded_channel::<Rebind>();
        tokio::spawn(async move {
            let mut outside = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let mut client = None;
            let (mut up, mut down) = (vec![0u8; 1 << 16], vec![0u8; 1 << 16]);
            // The marks still to pass, counted in bytes gone up, and who waits for them.
            let mut gone_up = 0;
            let mut marks = std::collections::VecDeque::new();
            let mut marked: Option<tokio::sync::oneshot::Sender<()>> = None;
            loop {
                tokio::select! {
                    Ok((len, from)) = inside.recv_from(&mut up) => {
                        client = Some(from);
                        if carries(Way::Up, &up[..len]) {
                            let _ = outside.send_to(&up[..len], server).await;
                            gone_up += len;
                        }
                        while marks.front().is_some_and(|&mark| gone_up >= mark) {
                            marks.pop_front();
                            outside = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                        }
                        if marks.is_empty()
                            && let Some(done) = marked.take()
                        {
                            let _ = done.send(());
                        }
                    }
                    Ok((len, _)) = outside.recv_from(&mut down) => {
                        if let Some(client) = client
                            && carries(Way::Down, &down[..len])
                        {
                            let _ = inside.send_to(&down[..len], client).await;
                        }
                    }
                    rebound = rebinds.recv() => {
                        match rebound {
                            None => break,
                            Some(Rebind::Now(done)) => {
                                outside = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                                let _ = done.send(());
                            }
                            Some(Rebind::Going(at, done)) => {
                                marks = at.into_iter().map(|mark| gone_up + mark).collect();
                                marked = Some(done);
                            }
                        }
                    }
                }
            }
        });
        Nat { addr, rebind }
    }

    /// Forgets the mapping, as a NAT does for a flow that was quiet too long: the client's
    /// next datagram reaches the server from a new port, and nothing sent to the old one
    /// arrives.
    async fn rebind(&self) {
        let (rebound, done) = tokio::sync::oneshot::channel();
        self.rebind.send(Rebind::Now(rebound)).unwrap();
        done.await.unwrap();
    }

    /// Forgets the mapping each time the bytes the client sends from now on pass one of
    /// `marks`. The future resolves once they passed the last.
    fn rebind_going_up(&self, marks: &[usize]) -> impl Future<Output = ()> + use<> {
        let (rebound, done) = tokio::sync::oneshot::channel();
        self.rebind
            .send(Rebind::Going(marks.to_vec(), rebound))
            .unwrap();
        async move { done.await.unwrap() }
    }
}

/// A QUIC connection with ALPN h3 to `addr`, from a UDP socket of its own, that accepts any
/// certificate.
async fn quic(addr: SocketAddr) -> (quinn::Endpoint, quinn::Connection) {
    quic_with(addr, quinn::TransportConfig::default()).await
}

/// [`quic`] with the client's transport settings.
async fn quic_with(
    addr: SocketAddr,
    transport: quinn::TransportConfig,
) -> (quinn::Endpoint, quinn::Connection) {
    let mut crypto = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .dangerous()
    .with_custom_certificate_verifier(Arc::new(AnyCert))
    .with_no_client_auth();
    crypto.alpn_protocols = vec![b"h3".to_vec()];
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(crypto).unwrap();
    let mut config = quinn::ClientConfig::new(Arc::new(crypto));
    config.transport_config(Arc::new(transport));
    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    endpoint.set_default_client_config(config);
    let quic = endpoint.connect(addr, HOST).unwrap().await.unwrap();
    (endpoint, quic)
}

/// Appends `n` as a QUIC variable-length integer (RFC 9000 section 16).
fn varint(n: u64, out: &mut Vec<u8>) {
    match n {
        0..64 => out.push(n as u8),
        64..16_384 => out.extend_from_slice(&(n as u16 | 0x4000).to_be_bytes()),
        16_384..1_073_741_824 => out.extend_from_slice(&(n as u32 | 0x8000_0000).to_be_bytes()),
        _ => out.extend_from_slice(&(n | 0xc000_0000_0000_0000).to_be_bytes()),
    }
}

/// Reads a QUIC variable-length integer off the front of `bytes`.
fn take_varint(bytes: &mut &[u8]) -> Option<u64> {
    let len = 1 << (bytes.first()? >> 6);
    let (head, rest) = bytes.split_at_checked(len)?;
    *bytes = rest;
    let first = u64::from(head[0] & 0x3f);
    Some(head[1..].iter().fold(first, |n, &b| n << 8 | u64::from(b)))
}

/// An HTTP/3 frame: its type, the length of `payload`, `payload` (RFC 9114 section 7.1).
fn frame(ty: u64, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    varint(ty, &mut out);
    varint(payload.len() as u64, &mut out);
    out.extend_from_slice(payload);
    out
}

/// The field section of a GET of `/` from `authority`, QPACK-encoded from the static table
/// alone (RFC 9204 appendix A), followed by `ages` lines that each refer to the static
/// `age: 0`, one byte on the wire apiece.
fn get_section(authority: &str, ages: usize) -> Vec<u8> {
    // Required Insert Count 0, Base 0, then :method GET, :scheme https and :path /.
    let mut block = vec![0, 0, 0xc0 | 17, 0xc0 | 23, 0xc0 | 1];
    // :authority, a literal value after the static name at index 0.
    block.extend_from_slice(&[0x50, authority.len() as u8]);
    block.extend_from_slice(authority.as_bytes());
    block.extend(std::iter::repeat_n(0xc0 | 2, ages));
    block
}

/// What the proxy did with a request stream that carried `request` and ended: the bytes of
/// its response, or the code it reset the response with.
async fn raw_outcome(quic: &quinn::Connection, request: &[u8]) -> Result<Vec<u8>, u64> {
    let (mut send, mut recv) = quic.open_bi().await.unwrap();
    send.write_all(request).await.unwrap();
    let _ = send.finish();
    let read = tokio::time::timeout(support::PATIENCE, recv.read_to_end(1 << 16))
        .await
        .expect("answered or reset");
    match read {
        Ok(bytes) => Ok(bytes),
        Err(quinn::ReadToEndError::Read(quinn::ReadError::Reset(code))) => Err(code.into_inner()),
        Err(e) => panic!("neither answered nor reset: {e}"),
    }
}

/// Resolves once the proxy's GOAWAY frame has arrived on its control stream.
async fn goaway(quic: &quinn::Connection) {
    loop {
        let mut stream = quic.accept_uni().await.unwrap();
        let mut bytes = Vec::new();
        loop {
            let chunk = stream.read_chunk(usize::MAX, true).await.unwrap();
            bytes.extend_from_slice(&chunk.expect("the proxy ends none of its streams").bytes);
            // The control stream is the one of type 0; the others are QPACK's.
            if bytes[0] != 0x00 {
                break;
            }
            let mut frames = &bytes[1..];
            while let (Some(ty), Some(len)) = (take_varint(&mut frames), take_varint(&mut frames)) {
                if ty == 0x07 {
                    return;
                }
                let Some(rest) = frames.get(len as usize..) else {
                    break;
                };
                frames = rest;
            }
        }
    }
}

/// The code the proxy closes a new connection with once it carries a unidirectional stream
/// with each of `streams` on it, all left open.
async fn closed_with(addr: SocketAddr, streams: &[&[u8]]) -> u64 {
    closed_after(addr, streams, false).await
}

/// Like [`closed_with`], with each stream ended after its bytes when `end` holds.
async fn closed_after(addr: SocketAddr, streams: &[&[u8]], end: bool) -> u64 {
    let (_endpoint, quic) = quic(addr).await;
    let mut open = Vec::new();
    for bytes in streams {
        let mut send = quic.open_uni().await.unwrap();
        send.write_all(bytes).await.unwrap();
        if end {
            send.finish().unwrap();
        }
        open.push(send);
    }
    let closed = tokio::time::timeout(support::PATIENCE, quic.closed())
        .await
        .expect("the proxy closes the connection");
    match closed {
        quinn::ConnectionError::ApplicationClosed(close) => close.error_code.into_inner(),
        other => panic!("closed otherwise: {other}"),
    }
}

/// The payloads of the HEADERS frames on a response stream that carried `bytes`.
fn headers_frames(mut bytes: &[u8]) -> Vec<Vec<u8>> {
    let mut found = Vec::new();
    while let (Some(ty), Some(len)) = (take_varint(&mut bytes), take_varint(&mut bytes)) {
        let Some((payload, rest)) = bytes.split_at_checked(len as usize) else {
            break;
        };
        if ty == 0x01 {
            found.push(payload.to_vec());
        }
        bytes = rest;
    }
    found
}

#[derive(Debug)]
struct AnyCert;

impl rustls::client::danger::ServerCertVerifier for AnyCert {
    fn verify_server_cert(
        &self,
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &[rustls::pki_types::CertificateDer<'_>],
        _: &rustls::pki_types::ServerName<'_>,
        _: &[u8],
        _: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// curl with `args` against the site on `addr`; `None` (the test skips) when this curl has no
/// HTTP/3.
fn curl(addr: SocketAddr, args: &[&str]) -> Option<std::process::Output> {
    let version = support::curl(&["--version"])?;
    if !String::from_utf8_lossy(&version.stdout).contains("HTTP3") {
        eprintln!("skipped: curl is built without HTTP/3");
        return None;
    }
    let resolve = format!("{HOST}:{}:127.0.0.1", addr.port());
    let mut all = vec!["--insecure", "--resolve", &resolve];
    all.extend_from_slice(args);
    let output = support::curl(&all)?;
    assert!(
        output.status.success(),
        "curl {args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    Some(output)
}

fn url(addr: SocketAddr, path: &str) -> String {
    format!("https://{HOST}:{}{path}", addr.port())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_udp_port_reserved_for_the_proxy_goes_to_no_other_socket() {
    let port = reserve_udp();
    assert!(
        std::net::UdpSocket::bind(port.addr).is_err(),
        "another socket was given the UDP port reserved for the proxy"
    );
    let _proxy = Proxy::start(json!([tls_site(
        HOST,
        port.addr,
        true,
        json!([{ "respond": { "body": "held" } }]),
    )]));
    let mut h3 = H3::connect(port.addr).await;
    assert_eq!(
        h3.get("/").await.body,
        b"held",
        "the proxy answers on the port while it is held"
    );
}

#[test]
fn curl_gets_and_moves_a_megabyte_both_ways_over_h3() {
    let blob = Arc::new(payload(1 << 20));
    let origin = transfer_origin(blob.clone());
    let (_proxy, port) = h3_proxy(json!([
        { "when": { "path": "/hello" }, "respond": { "body": "hello" } },
        { "proxy": origin.url() },
    ]));
    let addr = port.addr;

    let Some(hello) = curl(addr, &["--http3-only", "-i", &url(addr, "/hello")]) else {
        return;
    };
    let hello = String::from_utf8_lossy(&hello.stdout).into_owned();
    assert!(hello.starts_with("HTTP/3 200"), "{hello}");
    assert!(hello.contains("content-length: 5\r\n"), "{hello}");
    assert!(hello.ends_with("\r\n\r\nhello"), "{hello}");

    let down = curl(addr, &["--http3-only", &url(addr, "/down")]).unwrap();
    assert_eq!(down.stdout.len(), blob.len(), "1 MiB down");
    assert_eq!(sha256(&down.stdout), sha256(&blob), "1 MiB down");

    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("blob");
    std::fs::write(&file, &*blob).unwrap();
    let data = format!("@{}", file.display());
    let up = curl(
        addr,
        &["--http3-only", "--data-binary", &data, &url(addr, "/up")],
    )
    .unwrap();
    assert_eq!(
        String::from_utf8_lossy(&up.stdout),
        sha256(&blob),
        "1 MiB up"
    );

    let head = curl(addr, &["--http3-only", "--head", &url(addr, "/down")]).unwrap();
    let head = String::from_utf8_lossy(&head.stdout).into_owned();
    assert!(
        head.contains("content-length: 1048576\r\n"),
        "HEAD keeps the origin's length: {head}"
    );
}

#[test]
fn alt_svc_on_tls_responses_of_http3_sites_only() {
    let (on, off) = (reserve_udp(), reserve_udp());
    let _proxy = Proxy::start(json!([
        tls_site(
            HOST,
            on.addr,
            true,
            json!([{ "respond": { "body": "on" } }])
        ),
        tls_site(
            "off.test",
            off.addr,
            false,
            json!([{ "respond": { "body": "off" } }])
        ),
    ]));
    let Some(h1) = curl(on.addr, &["--http1.1", "--head", &url(on.addr, "/")]) else {
        return;
    };
    let h1 = String::from_utf8_lossy(&h1.stdout).into_owned();
    assert!(
        h1.contains(&format!(
            "alt-svc: h3=\":{}\"; ma=86400\r\n",
            on.addr.port()
        )),
        "{h1}"
    );

    let h3 = curl(on.addr, &["--http3-only", "--head", &url(on.addr, "/")]).unwrap();
    let h3 = String::from_utf8_lossy(&h3.stdout).into_owned();
    assert!(h3.starts_with("HTTP/3 200"), "{h3}");
    assert!(!h3.contains("alt-svc"), "not repeated over h3: {h3}");

    let resolve = format!("off.test:{}:127.0.0.1", off.addr.port());
    let target = format!("https://off.test:{}/", off.addr.port());
    let plain = support::curl(&[
        "--insecure",
        "--resolve",
        &resolve,
        "--http1.1",
        "--head",
        &target,
    ])
    .unwrap();
    let plain = String::from_utf8_lossy(&plain.stdout).into_owned();
    assert!(plain.starts_with("HTTP/1.1 200"), "{plain}");
    assert!(!plain.contains("alt-svc"), "a site with http3 off: {plain}");
}

#[test]
fn each_address_of_an_http3_site_advertises_its_own_port() {
    use std::io::{Read, Write};
    let (first, second) = (reserve_udp(), reserve_udp());
    let mut site = tls_site(
        HOST,
        first.addr,
        true,
        json!([{ "respond": { "body": "on" } }]),
    );
    site["listen"] = json!([first.addr, second.addr]);
    let _proxy = Proxy::start(json!([site]));
    for port in [&first, &second] {
        let mut io = support::clients::TlsStream::connect_blocking(port.addr, HOST, &[b"http/1.1"]);
        io.write_all(format!("GET / HTTP/1.1\r\nHost: {HOST}\r\n\r\n").as_bytes())
            .unwrap();
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            io.read_exact(&mut byte).unwrap();
            head.push(byte[0]);
        }
        let head = String::from_utf8(head).unwrap();
        assert_eq!(
            support::header(&head, "alt-svc"),
            Some(format!("h3=\":{}\"; ma=86400", port.addr.port()).as_str()),
            "the HTTP/3 endpoint of the address the client reached: {head}"
        );
    }
}

/// Read the server's control and QPACK streams even with a small receive window.
fn read_critical_streams(quic: &quinn::Connection) {
    let peer = quic.clone();
    tokio::spawn(async move {
        while let Ok(mut uni) = peer.accept_uni().await {
            tokio::spawn(
                async move { while let Ok(Some(_)) = uni.read_chunk(1024, true).await {} },
            );
        }
    });
}

/// The first flow-control window can end inside the head, inside the body or past both.
/// The response must carry every byte exactly once in all three cases.
#[tokio::test]
async fn a_buffered_response_across_stream_windows() {
    let blob = Arc::new(payload(1024));
    let origin = transfer_origin(blob.clone());
    let (_proxy, port) = h3_proxy(json!([{ "proxy": origin.url() }]));
    let request = frame(0x01, &get_section(HOST, 0));
    for window in [8u32, 64, 4096] {
        let mut transport = quinn::TransportConfig::default();
        transport.stream_receive_window(window.into());
        let (_endpoint, quic) = quic_with(port.addr, transport).await;
        read_critical_streams(&quic);
        let response = raw_outcome(&quic, &request).await.unwrap();
        let mut bytes = response.as_slice();
        assert_eq!(take_varint(&mut bytes), Some(0x01));
        let len = take_varint(&mut bytes).unwrap() as usize;
        assert_eq!(&bytes[len..], frame(0x00, &blob), "window {window}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_megabyte_streams_both_ways_with_and_without_a_length() {
    let blob = Arc::new(payload(1 << 20));
    let origin = transfer_origin(blob.clone());
    let (_proxy, port) = h3_proxy(json!([{ "proxy": origin.url() }]));
    let mut h3 = H3::connect(port.addr).await;

    let down = h3.get("/down").await;
    assert_eq!(down.status, 200);
    assert_eq!(down.headers["content-length"], "1048576");
    assert_eq!(sha256(&down.body), sha256(&blob), "1 MiB down");

    let length = blob.len().to_string();
    let up = h3
        .request("POST", "/up", &[("content-length", &length)], Some(&blob))
        .await
        .unwrap();
    assert_eq!(
        String::from_utf8_lossy(&up.body),
        sha256(&blob),
        "with a length"
    );

    let up = h3.request("POST", "/up", &[], Some(&blob)).await.unwrap();
    assert_eq!(
        String::from_utf8_lossy(&up.body),
        sha256(&blob),
        "without a length, chunked to the origin"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn malformed_requests_are_reset_with_h3_message_error() {
    let complete = Arc::new(AtomicUsize::new(0));
    let origin = Origin::answering({
        let complete = complete.clone();
        move |_| {
            complete.fetch_add(1, Ordering::SeqCst);
            ok("got it")
        }
    });
    let (_proxy, port) = h3_proxy(json!([{ "proxy": origin.url() }]));
    let mut h3 = H3::connect(port.addr).await;
    /// What the request is, its fields, its body.
    type Case = (
        &'static str,
        &'static [(&'static str, &'static str)],
        Option<&'static [u8]>,
    );
    let cases: &[Case] = &[
        ("connection", &[("connection", "close")], None),
        ("keep-alive", &[("keep-alive", "timeout=5")], None),
        (
            "proxy-connection",
            &[("proxy-connection", "keep-alive")],
            None,
        ),
        (
            "transfer-encoding",
            &[("transfer-encoding", "chunked")],
            Some(b"5\r\nhello\r\n0\r\n\r\n"),
        ),
        ("upgrade", &[("upgrade", "websocket")], None),
        ("te other than trailers", &[("te", "gzip")], None),
        (
            "a length that is no number",
            &[("content-length", "5x")],
            Some(b"hello"),
        ),
        (
            "a signed length",
            &[("content-length", "+5")],
            Some(b"hello"),
        ),
        (
            "two lengths",
            &[("content-length", "5"), ("content-length", "6")],
            Some(b"hello"),
        ),
        (
            "a body shorter than its length",
            &[("content-length", "10")],
            Some(b"short"),
        ),
        (
            "a body longer than its length",
            &[("content-length", "2")],
            Some(b"too long"),
        ),
        ("a length without a body", &[("content-length", "3")], None),
    ];
    for (what, headers, body) in cases {
        assert_eq!(
            h3.outcome("POST", "/", headers, *body).await,
            Err(h3::error::Code::H3_MESSAGE_ERROR),
            "{what}"
        );
    }
    // RFC 9114 section 4.4: a CONNECT request carries neither :scheme nor :path. This one is
    // the GET section with :method CONNECT, static entry 15, so it has both.
    let (_endpoint, quic) = quic(port.addr).await;
    let mut connect = get_section(&h3.authority, 0);
    connect[2] = 0xc0 | 15;
    assert_eq!(
        raw_outcome(&quic, &frame(0x01, &connect)).await,
        Err(h3::error::Code::H3_MESSAGE_ERROR.value()),
        "CONNECT with :scheme and :path"
    );
    assert_eq!(
        complete.load(Ordering::SeqCst),
        0,
        "none reached the origin"
    );

    let te = h3.outcome("GET", "/", &[("te", "trailers")], None).await;
    assert_eq!(
        te,
        Ok(200),
        "te: trailers is the one TE a request may carry"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_qpack_stream_that_ends_or_carries_a_refused_instruction_closes_the_connection() {
    use h3::error::Code;
    let (_proxy, port) = h3_proxy(json!([{ "respond": { "body": "routed" } }]));
    // RFC 9204 section 4.2: the end of either stream, inside an instruction or not.
    for (what, stream) in [
        ("the encoder stream", &[0x02][..]),
        ("the decoder stream", &[0x03]),
        ("the encoder stream inside an instruction", &[0x02, 0x3f]),
    ] {
        assert_eq!(
            closed_after(port.addr, &[stream], true).await,
            Code::H3_CLOSED_CRITICAL_STREAM.value(),
            "{what} ends"
        );
    }
    // Section 4.3.1: a table capacity of 10,000,000,000, past the 0 the proxy allows.
    assert_eq!(
        closed_with(port.addr, &[&[0x02, 0x3f, 0xe1, 0xc7, 0xaf, 0xa0, 0x25]]).await,
        Code::QPACK_ENCODER_STREAM_ERROR.value(),
        "a table capacity past the limit"
    );
    // Section 4.4.3: an Insert Count Increment of 0.
    assert_eq!(
        closed_with(port.addr, &[&[0x03, 0x00]]).await,
        Code::QPACK_DECODER_STREAM_ERROR.value(),
        "an Insert Count Increment of 0"
    );
    // A table capacity of 0 and a Stream Cancellation are what a table of capacity 0 allows.
    let (_endpoint, quic) = quic(port.addr).await;
    let mut open = Vec::new();
    for bytes in [&[0x02, 0x20][..], &[0x03, 0x41]] {
        let mut send = quic.open_uni().await.unwrap();
        send.write_all(bytes).await.unwrap();
        open.push(send);
    }
    let get = frame(
        0x01,
        &get_section(&format!("{HOST}:{}", port.addr.port()), 0),
    );
    for _ in 0..2 {
        let fine = raw_outcome(&quic, &get).await;
        assert!(fine.is_ok(), "a GET beside valid instructions: {fine:?}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_frame_cut_inside_its_fields_or_on_the_wrong_stream_closes_with_its_code() {
    use h3::error::Code;
    let (_proxy, port) = h3_proxy(json!([{ "respond": { "body": "routed" } }]));
    // RFC 9114 section 7.1: the control stream's SETTINGS frame carries one byte, a setting
    // identifier with no value after it.
    assert_eq!(
        closed_with(port.addr, &[&[0x00, 0x04, 0x01, 0x01]]).await,
        Code::H3_FRAME_ERROR.value(),
        "a SETTINGS frame that ends inside a setting"
    );
    // Section 7.2.3: CANCEL_PUSH on a request stream is unexpected whatever it carries; this
    // one carries no push ID, ahead of the request's HEADERS.
    let (_endpoint, quic) = quic(port.addr).await;
    let (mut send, _recv) = quic.open_bi().await.unwrap();
    let mut request = vec![0x03, 0x00];
    request.extend(frame(
        0x01,
        &get_section(&format!("{HOST}:{}", port.addr.port()), 0),
    ));
    send.write_all(&request).await.unwrap();
    let closed = tokio::time::timeout(support::PATIENCE, quic.closed())
        .await
        .expect("the proxy closes the connection");
    assert!(
        matches!(&closed, quinn::ConnectionError::ApplicationClosed(c)
            if c.error_code.into_inner() == Code::H3_FRAME_UNEXPECTED.value()),
        "a CANCEL_PUSH on a request stream: {closed}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn push_the_proxy_never_offered_closes_the_connection() {
    use h3::error::Code;
    let (_proxy, port) = h3_proxy(json!([{ "respond": { "body": "routed" } }]));
    // The control stream type and an empty SETTINGS frame.
    let control: &[u8] = &[0x00, 0x04, 0x00];
    let cases: [(&str, &[&[u8]], Code); 4] = [
        (
            "a push stream from a client (RFC 9114 section 6.2.2)",
            &[control, &[0x01, 0x00]],
            Code::H3_STREAM_CREATION_ERROR,
        ),
        (
            "CANCEL_PUSH for a push never promised (section 7.2.3)",
            &[&[0x00, 0x04, 0x00, 0x03, 0x01, 0x00]],
            Code::H3_ID_ERROR,
        ),
        (
            "MAX_PUSH_ID 5, then 3 (section 7.2.7)",
            &[&[0x00, 0x04, 0x00, 0x0d, 0x01, 0x05, 0x0d, 0x01, 0x03]],
            Code::H3_ID_ERROR,
        ),
        (
            "MAX_PUSH_ID with an octet after its push ID (section 7.1)",
            &[&[0x00, 0x04, 0x00, 0x0d, 0x02, 0x05, 0x00]],
            Code::H3_FRAME_ERROR,
        ),
    ];
    for (what, streams, code) in cases {
        assert_eq!(
            closed_with(port.addr, streams).await,
            code.value(),
            "{what}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pseudo_header_or_host_repeated_or_out_of_order_resets_the_request() {
    let (_proxy, port) = h3_proxy(json!([{ "respond": { "body": "routed" } }]));
    let (_endpoint, quic) = quic(port.addr).await;
    let authority = format!("{HOST}:{}", port.addr.port());
    // RFC 9114 section 4.3.1: exactly one :path. The GET section, then `:path /` again.
    let mut repeated = get_section(&authority, 0);
    repeated.push(0xc0 | 1);
    // Section 4.3: no pseudo-header after a regular field. The GET section with its `:path /`
    // moved after an `age: 0`.
    let mut late = get_section(&authority, 1);
    late.remove(4);
    late.push(0xc0 | 1);
    // RFC 9110 section 7.2: one Host field at most. The GET section with `host` twice, a
    // literal name and the authority as its value both times.
    let mut host = vec![0x20 | 4];
    host.extend_from_slice(b"host");
    host.push(authority.len() as u8);
    host.extend_from_slice(authority.as_bytes());
    let mut two_hosts = get_section(&authority, 0);
    two_hosts.extend_from_slice(&host);
    let one_host = two_hosts.clone();
    two_hosts.extend_from_slice(&host);
    for (what, section) in [
        ("a repeated :path", repeated),
        ("a :path after age", late),
        ("two Host fields", two_hosts),
    ] {
        assert_eq!(
            raw_outcome(&quic, &frame(0x01, &section)).await,
            Err(h3::error::Code::H3_MESSAGE_ERROR.value()),
            "{what}"
        );
    }
    let fine = raw_outcome(&quic, &frame(0x01, &get_section(&authority, 1))).await;
    assert!(fine.is_ok(), "the same fields in order: {fine:?}");
    let fine = raw_outcome(&quic, &frame(0x01, &one_host)).await;
    assert!(
        fine.is_ok(),
        "one Host field that names the authority: {fine:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_data_frame_cut_short_by_the_end_of_the_stream_closes_with_h3_frame_error() {
    let complete = Arc::new(AtomicUsize::new(0));
    let origin = Origin::answering({
        let complete = complete.clone();
        move |_| {
            complete.fetch_add(1, Ordering::SeqCst);
            ok("got it")
        }
    });
    let (_proxy, port) = h3_proxy(json!([{ "proxy": origin.url() }]));
    let (_endpoint, quic) = quic(port.addr).await;
    let (mut send, _recv) = quic.open_bi().await.unwrap();
    // A POST with no content-length: the GET section with :method POST, static entry 20.
    let mut section = get_section(&format!("{HOST}:{}", port.addr.port()), 0);
    section[2] = 0xc0 | 20;
    let mut request = frame(0x01, &section);
    varint(0x00, &mut request);
    varint(10, &mut request);
    request.extend_from_slice(b"short");
    send.write_all(&request).await.unwrap();
    // The stream ends only once the proxy has taken what the DATA frame carried and gone to
    // the origin, so the end comes while 5 of its 10 bytes are still owed.
    tokio::time::timeout(support::PATIENCE, async {
        while origin.connections() == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the proxy forwards the request");
    send.finish().unwrap();
    let closed = tokio::time::timeout(support::PATIENCE, quic.closed())
        .await
        .expect("the proxy closes the connection");
    assert!(
        matches!(&closed, quinn::ConnectionError::ApplicationClosed(c)
            if u64::from(c.error_code) == 0x106),
        "closed with H3_FRAME_ERROR (RFC 9114 section 7.1): {closed}"
    );
    assert_eq!(
        complete.load(Ordering::SeqCst),
        0,
        "the origin got a body cut short as complete"
    );
}

/// A field line with a literal name of seven bytes or more and a literal value (RFC 9204
/// section 4.5.6).
fn literal_line(name: &str, value: &str) -> Vec<u8> {
    let mut line = vec![0x27, name.len() as u8 - 7];
    line.extend_from_slice(name.as_bytes());
    line.push(value.len() as u8);
    line.extend_from_slice(value.as_bytes());
    line
}

/// A POST of `hello` with no content-length, then a HEADERS frame of `trailers`.
fn post_with_trailers(authority: &str, trailers: &[u8]) -> Vec<u8> {
    let mut section = get_section(authority, 0);
    section[2] = 0xc0 | 20;
    let mut request = frame(0x01, &section);
    request.extend(frame(0x00, b"hello"));
    request.extend(frame(0x01, &[&[0, 0][..], trailers].concat()));
    request
}

/// RFC 9114 section 4.1: a request may end with trailers. The origin is sent the body
/// without them, and trailers that are malformed make the request so (section 4.1.2).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn trailers_are_checked_and_kept_from_the_origin() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let origin = Origin::answering({
        let seen = seen.clone();
        move |request| {
            seen.lock().unwrap().push(request.clone());
            ok("got it")
        }
    });
    let (_proxy, port) = h3_proxy(json!([{ "proxy": origin.url() }]));
    let (_endpoint, quic) = quic(port.addr).await;
    let authority = format!("{HOST}:{}", port.addr.port());

    let request = post_with_trailers(&authority, &literal_line("x-checksum", "abc"));
    let answered = raw_outcome(&quic, &request).await.expect("answered");
    let head = &headers_frames(&answered)[0];
    assert_eq!(head[2], 0xc0 | 25, "`:status 200`: {head:02x?}");
    {
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 1);
        assert_eq!(support::dechunk(&seen[0].body), b"hello");
        assert_eq!(seen[0].header("x-checksum"), None, "{}", seen[0].head);
        assert!(!seen[0].body.windows(10).any(|w| w == b"x-checksum"));
    }

    for (what, trailers) in [
        ("a name in upper case", literal_line("X-Checksum", "abc")),
        ("a connection field", literal_line("connection", "close")),
        // `:path /`, static entry 1.
        ("a pseudo-header", vec![0xc0 | 1]),
    ] {
        assert_eq!(
            raw_outcome(&quic, &post_with_trailers(&authority, &trailers)).await,
            Err(h3::error::Code::H3_MESSAGE_ERROR.value()),
            "{what}"
        );
    }
    let fine = raw_outcome(&quic, &frame(0x01, &get_section(&authority, 0))).await;
    assert!(fine.is_ok(), "the connection serves on: {fine:?}");
}

/// RFC 9114 section 4.1: nothing but frames of unknown types follows the trailers. An origin
/// takes the body, so the proxy reads the request to its end.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_frame_after_the_trailers_closes_with_h3_frame_unexpected() {
    let origin = Origin::answering(|_| ok("got it"));
    let (_proxy, port) = h3_proxy(json!([{ "proxy": origin.url() }]));
    let authority = format!("{HOST}:{}", port.addr.port());
    for (what, after) in [
        ("DATA", frame(0x00, b"late")),
        ("HEADERS", frame(0x01, &[0, 0])),
    ] {
        let (_endpoint, quic) = quic(port.addr).await;
        let (mut send, _recv) = quic.open_bi().await.unwrap();
        let mut request = post_with_trailers(&authority, &[]);
        request.extend(after);
        send.write_all(&request).await.unwrap();
        let closed = tokio::time::timeout(support::PATIENCE, quic.closed())
            .await
            .expect("the proxy closes the connection");
        assert!(
            matches!(&closed, quinn::ConnectionError::ApplicationClosed(c)
                if u64::from(c.error_code) == 0x105),
            "{what} after the trailers: {closed}"
        );
    }
    // A frame of an unknown type there is skipped like any other (section 9).
    let (_endpoint, quic) = quic(port.addr).await;
    let mut request = post_with_trailers(&authority, &[]);
    request.extend(frame(0x21, b"ignored"));
    let fine = raw_outcome(&quic, &request).await;
    assert!(
        fine.is_ok(),
        "an unknown frame after the trailers: {fine:?}"
    );
}

/// RFC 9114 section 4.1.1: a stream that ends before it carried a request is reset with
/// H3_REQUEST_INCOMPLETE, and the connection serves on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stream_that_ends_before_a_request_is_reset_with_h3_request_incomplete() {
    let (_proxy, port) = h3_proxy(json!([{ "respond": { "body": "routed" } }]));
    let (_endpoint, quic) = quic(port.addr).await;
    for (what, stream) in [
        ("no bytes", vec![]),
        ("a frame of an unknown type alone", frame(0x21, b"ignored")),
    ] {
        assert_eq!(
            raw_outcome(&quic, &stream).await,
            Err(h3::error::Code::H3_REQUEST_INCOMPLETE.value()),
            "{what}"
        );
    }
    let authority = format!("{HOST}:{}", port.addr.port());
    let fine = raw_outcome(&quic, &frame(0x01, &get_section(&authority, 0))).await;
    assert!(fine.is_ok(), "the connection serves on: {fine:?}");
}

/// RFC 9114 section 7.2.4: "The same setting identifier MUST NOT occur more than once in the
/// SETTINGS frame", and a frame of more settings than any client sends is refused unread.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn settings_repeated_or_past_any_use_close_the_connection() {
    use h3::error::Code;
    let (_proxy, port) = h3_proxy(json!([{ "respond": { "body": "routed" } }]));
    // The reserved setting 0x21 twice, with the same value.
    assert_eq!(
        closed_with(port.addr, &[&[0x00, 0x04, 0x04, 0x21, 0x00, 0x21, 0x00]]).await,
        Code::H3_SETTINGS_ERROR.value(),
        "a setting twice"
    );
    // A SETTINGS frame declared 1025 bytes long, none of them sent.
    assert_eq!(
        closed_with(port.addr, &[&[0x00, 0x04, 0x44, 0x01]]).await,
        Code::H3_EXCESSIVE_LOAD.value(),
        "SETTINGS longer than 64 settings take"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn events_arrive_one_by_one() {
    let (got_first, first_seen) = mpsc::channel::<()>();
    let first_seen = Arc::new(Mutex::new(first_seen));
    let origin = Origin::start(move |stream, _| {
        let mut conn = support::Client::over(stream);
        conn.request().unwrap();
        conn.send(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n\
              d\r\ndata: first\n\n\r\n",
        )
        .unwrap();
        first_seen
            .lock()
            .unwrap()
            .recv_timeout(support::PATIENCE)
            .expect("the client saw the first event before the second was sent");
        conn.send(b"e\r\ndata: second\n\n\r\n0\r\n\r\n").unwrap();
    });
    let (_proxy, port) = h3_proxy(json!([{ "proxy": origin.url() }]));
    let mut h3 = H3::connect(port.addr).await;
    let request = http::Request::get(format!("https://{}/events", h3.authority))
        .body(())
        .unwrap();
    let mut stream = h3.send.send_request(request).await.unwrap();
    stream.finish().await.unwrap();
    let response = stream.recv_response().await.unwrap();
    assert_eq!(response.headers()["content-type"], "text/event-stream");
    let mut first = stream.recv_data().await.unwrap().unwrap();
    assert_eq!(
        first.copy_to_bytes(first.remaining()),
        &b"data: first\n\n"[..]
    );
    got_first.send(()).unwrap();
    let mut rest = Vec::new();
    while let Some(mut data) = stream.recv_data().await.unwrap() {
        rest.extend_from_slice(&data.copy_to_bytes(data.remaining()));
    }
    assert_eq!(rest, b"data: second\n\n");
}

/// A client that wants no response any more, or that is gone, holds no request open at the
/// origin, whether the origin's head came before or not. The access log has the requests that
/// were answered, with what was sent of them.
#[tokio::test(flavor = "multi_thread")]
async fn a_request_given_up_by_its_client_ends_at_its_origin() {
    let (left, mut lefts) = tokio::sync::mpsc::unbounded_channel();
    let (asked, mut asks) = tokio::sync::mpsc::unbounded_channel();
    let origin = Origin::start(move |stream, _| {
        let mut conn = support::Client::over(stream);
        let request = conn.request().unwrap();
        if request.line().starts_with("GET /halfway") {
            conn.send(b"HTTP/1.1 200 OK\r\nContent-Length: 5000\r\n\r\nfirst")
                .unwrap();
        }
        asked.send(()).unwrap();
        conn.rest();
        left.send(request.line().to_owned()).unwrap();
    });
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("access.log");
    let port = reserve_udp();
    let mut site = tls_site(
        HOST,
        port.addr,
        true,
        json!([
            { "when": { "path": "/here" }, "respond": { "body": "here" } },
            { "proxy": origin.url() },
        ]),
    );
    site["accessLog"] = json!(log);
    let proxy = Proxy::start(json!([site]));
    for path in ["/silent", "/halfway"] {
        for whole_connection in [false, true] {
            let mut h3 = H3::connect(port.addr).await;
            let request = http::Request::get(format!("https://{}{path}", h3.authority))
                .body(())
                .unwrap();
            let mut stream = h3.send.send_request(request).await.unwrap();
            stream.finish().await.unwrap();
            asks.recv().await.unwrap();
            if path == "/halfway" {
                assert_eq!(stream.recv_response().await.unwrap().status(), 200);
                let mut first = stream.recv_data().await.unwrap().unwrap();
                assert_eq!(first.copy_to_bytes(first.remaining()), &b"first"[..]);
            }
            match whole_connection {
                false => stream.stop_sending(h3::error::Code::H3_REQUEST_CANCELLED),
                true => h3._endpoint.close(0u32.into(), b""),
            }
            let ended = tokio::time::timeout(support::PATIENCE, lefts.recv()).await;
            let ended = ended.unwrap_or_else(|_| panic!("{path} goes on at the origin"));
            assert_eq!(ended.unwrap(), format!("GET {path} HTTP/1.1"));
            if !whole_connection {
                assert_eq!(h3.get("/here").await.body, b"here");
            }
        }
    }
    drop(proxy);
    let log = std::fs::read_to_string(log).unwrap();
    let mut logged: Vec<_> = log
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .map(|line| (line["target"].to_string(), line["bytes"].as_u64().unwrap()))
        .collect();
    logged.sort();
    let (halfway, here) = (("\"/halfway\"".into(), 5), ("\"/here\"".into(), 4));
    assert_eq!(logged, [halfway.clone(), halfway, here.clone(), here]);
}

/// RFC 9000 section 9.3: an endpoint that receives a packet from a new address of its peer
/// sends to that address from then on. The client behind a NAT does not see its address
/// change and goes on with the connection it has. For the proxy, the address decides which
/// core's socket the kernel gives a datagram to, and the connection is served all the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_connection_outlives_the_changes_of_its_clients_address() {
    let blob = Arc::new(payload(1 << 20));
    let origin = transfer_origin(blob.clone());
    let (_proxy, port) = h3_proxy(json!([{ "proxy": origin.url() }]));
    let mut connections = Vec::new();
    for _ in 0..4 {
        let nat = Nat::before(port.addr).await;
        let mut h3 = H3::connect(nat.addr).await;
        h3.authority = format!("{HOST}:{}", port.addr.port());
        connections.push((nat, h3));
    }
    for change in 0..6 {
        for (nat, h3) in &mut connections {
            nat.rebind().await;
            let reply = tokio::time::timeout(support::PATIENCE, h3.request("HEAD", "/", &[], None))
                .await
                .unwrap_or_else(|_| panic!("no answer at the new address, change {change}"))
                .unwrap();
            assert_eq!(reply.status, 200);
        }
    }

    // And when it changes while a megabyte goes up. An upload, because the proxy learns a
    // new address from what the client sends: until the address is validated it may answer
    // there once (section 8.1), and a client that only reads sends nothing more if that
    // answer is lost. So it changes at a quarter, half and three quarters of the upload, and
    // the client sends from each new address what is left of it.
    let (nat, h3) = &mut connections[0];
    let quarter = blob.len() / 4;
    let changes = nat.rebind_going_up(&[quarter, 2 * quarter, 3 * quarter]);
    let length = [("content-length", &*blob.len().to_string())];
    let upload = h3.request("POST", "/up", &length, Some(&blob));
    let (up, ()) = tokio::time::timeout(support::PATIENCE, async { tokio::join!(upload, changes) })
        .await
        .expect("a megabyte goes up while the address changes");
    assert_eq!(String::from_utf8_lossy(&up.unwrap().body), sha256(&blob));
}

/// RFC 9000 section 8.1: "Prior to validating the client address, servers MUST NOT send more
/// than three times as many bytes as the number of bytes they have received." The site's
/// certificate is longer than three ClientHellos, and nothing the proxy sends reaches the
/// client, so its address is never validated.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_address_not_validated_draws_three_times_what_it_sent_at_most() {
    use std::sync::atomic::AtomicBool;
    let dir = tempfile::tempdir().unwrap();
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let names = (0..400).map(|n| format!("name-{n}.of-a-long-certificate.test"));
    let names: Vec<String> = std::iter::once(HOST.to_owned()).chain(names).collect();
    let cert = rcgen::CertificateParams::new(names)
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let pem = |label: &str, der: &[u8]| {
        let body = support::base64(der);
        let lines: Vec<&str> = body
            .as_bytes()
            .chunks(64)
            .map(|line| std::str::from_utf8(line).unwrap())
            .collect();
        let body = lines.join("\n");
        format!("-----BEGIN {label}-----\n{body}\n-----END {label}-----\n")
    };
    let (cert_path, key_path) = (dir.path().join("long.crt"), dir.path().join("long.key"));
    std::fs::write(&cert_path, pem("CERTIFICATE", cert.der())).unwrap();
    std::fs::write(&key_path, pem("PRIVATE KEY", &key.serialize_der())).unwrap();
    let port = reserve_udp();
    let mut site = tls_site(
        HOST,
        port.addr,
        true,
        json!([{ "respond": { "body": "routed" } }]),
    );
    site["tls"]["cert"] = json!(cert_path);
    site["tls"]["key"] = json!(key_path);
    let _proxy = Proxy::start(json!([site]));

    // `over`: the proxy started a datagram once it had sent three times what it had
    // received by then. quinn starts one whenever any of that budget is left, and fills it
    // (quinn-rs/quinn#1082), so the datagram that spends the budget may end past it: after a
    // small one, such as an acknowledgement sent while the certificate is still being
    // signed, by up to a datagram. `held`: it sent more than twice what it had received,
    // which only a proxy with more to send than it may does.
    let (over, held) = (
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicBool::new(false)),
    );
    let nat = Nat::carrying(port.addr, {
        let (over, held) = (over.clone(), held.clone());
        let (mut received, mut sent) = (0, 0);
        move |way, datagram| {
            match way {
                Way::Up => received += datagram.len(),
                Way::Down => {
                    over.fetch_or(sent >= 3 * received, Ordering::Relaxed);
                    sent += datagram.len();
                    held.fetch_or(sent > 2 * received, Ordering::Relaxed);
                }
            }
            way == Way::Up
        }
    })
    .await;

    // The client sends its first flight again and again, and each time the proxy may send
    // three times as much of what it still holds.
    let attempt = tokio::spawn(async move { quic(nat.addr).await });
    let deadline = tokio::time::Instant::now() + support::PATIENCE;
    while !held.load(Ordering::Relaxed) {
        assert!(tokio::time::Instant::now() < deadline, "the proxy answers");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(
        !over.load(Ordering::Relaxed),
        "a datagram started past three times what was received"
    );
    assert!(!attempt.is_finished(), "no handshake completes one way");
    attempt.abort();
}

/// RFC 9000 section 10.3: an endpoint answers a packet of a connection it no longer has
/// with a stateless reset, and the peer that missed the close ends the connection on it,
/// not at its idle timeout.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_packet_of_a_connection_the_proxy_closed_draws_a_stateless_reset() {
    use std::sync::atomic::AtomicBool;
    let (_proxy, port) = h3_proxy(json!([{ "respond": { "body": "routed" } }]));
    let lost = Arc::new(AtomicBool::new(false));
    let nat = Nat::carrying(port.addr, {
        let lost = lost.clone();
        move |way, _| way == Way::Up || !lost.load(Ordering::Relaxed)
    })
    .await;
    let (_endpoint, quic) = quic(nat.addr).await;

    // The proxy closes the connection over a push stream, which no client may open (RFC
    // 9114 section 6.2.2), and the close is lost on the way. Three probe timeouts later
    // the proxy has forgotten the connection.
    lost.store(true, Ordering::Relaxed);
    let mut push = quic.open_uni().await.unwrap();
    push.write_all(&[0x01, 0x00]).await.unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(quic.close_reason().is_none(), "the close was lost");

    lost.store(false, Ordering::Relaxed);
    let mut late = quic.open_uni().await.unwrap();
    late.write_all(&[0x21; 64]).await.unwrap();
    let closed = tokio::time::timeout(support::PATIENCE, quic.closed())
        .await
        .expect("the reset ends the connection");
    assert!(
        matches!(closed, quinn::ConnectionError::Reset),
        "closed by a stateless reset: {closed}"
    );
}

/// RFC 9000 section 14.3: the proxy looks for a datagram size above the 1200 bytes every
/// path carries. Section 14.4 and RFC 8899 section 4.3: when the path stops carrying the
/// size found (a route change, a tunnel), it goes back to one that passes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_datagram_size_follows_what_the_path_carries() {
    let blob = Arc::new(payload(1 << 20));
    let origin = transfer_origin(blob.clone());
    let (_proxy, port) = h3_proxy(json!([{ "proxy": origin.url() }]));
    let (carried, largest) = (
        Arc::new(AtomicUsize::new(usize::MAX)),
        Arc::new(AtomicUsize::new(0)),
    );
    let nat = Nat::carrying(port.addr, {
        let (carried, largest) = (carried.clone(), largest.clone());
        move |way, datagram| {
            if datagram.len() > carried.load(Ordering::Relaxed) {
                return false;
            }
            if way == Way::Down {
                largest.fetch_max(datagram.len(), Ordering::Relaxed);
            }
            true
        }
    })
    .await;
    let mut h3 = H3::connect(nat.addr).await;
    h3.authority = format!("{HOST}:{}", port.addr.port());

    let down = h3.get("/down").await;
    assert_eq!(sha256(&down.body), sha256(&blob));
    let found = largest.load(Ordering::Relaxed);
    assert!(found > 1200, "datagrams of up to {found} bytes");

    carried.store(1300, Ordering::Relaxed);
    let down = tokio::time::timeout(support::PATIENCE, h3.get("/down"))
        .await
        .expect("a megabyte comes down the narrower path");
    assert_eq!(sha256(&down.body), sha256(&blob));
    let length = [("content-length", &*blob.len().to_string())];
    let up = h3.request("POST", "/up", &length, Some(&blob));
    let up = tokio::time::timeout(support::PATIENCE, up)
        .await
        .expect("a megabyte goes up the narrower path")
        .unwrap();
    assert_eq!(String::from_utf8_lossy(&up.body), sha256(&blob));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn many_connections_with_many_streams_each() {
    let origin = Origin::answering(|request| ok(request.line()));
    let (_proxy, port) = h3_proxy(json!([{ "proxy": origin.url() }]));
    let mut tasks = Vec::new();
    for c in 0..16 {
        let h3 = H3::connect(port.addr).await;
        for s in 0..16 {
            let mut h3 = h3.clone();
            tasks.push(tokio::spawn(async move {
                let path = format!("/{c}/{s}");
                let reply = h3.get(&path).await;
                assert_eq!(reply.status, 200);
                assert_eq!(
                    String::from_utf8_lossy(&reply.body),
                    format!("GET {path} HTTP/1.1")
                );
            }));
        }
    }
    for task in tasks {
        task.await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reload_under_load_loses_no_request() {
    let port = reserve_udp();
    let addr = port.addr;
    let sites = move |generation: u32| {
        json!([tls_site(
            HOST,
            addr,
            true,
            json!([{ "respond": { "body": format!("gen {generation}") } }]),
        )])
    };
    let proxy = Arc::new(Proxy::start(sites(0)));
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut clients = Vec::new();
    for _ in 0..8 {
        let mut h3 = H3::connect(port.addr).await;
        let stop = stop.clone();
        clients.push(tokio::spawn(async move {
            let (mut served, mut failed) = (0u64, Vec::new());
            while !stop.load(Ordering::SeqCst) {
                match h3.request("GET", "/", &[], None).await {
                    Ok(reply) if reply.status == 200 => served += 1,
                    Ok(reply) => failed.push(format!("status {}", reply.status)),
                    Err(e) => failed.push(e),
                }
            }
            (h3, served, failed)
        }));
    }
    for generation in 1..=5 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        let proxy = proxy.clone();
        let status = tokio::task::spawn_blocking(move || {
            proxy.rewrite(sites(generation));
            proxy.reload()
        })
        .await
        .unwrap();
        assert!(status.contains("generation"), "{status}");
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    stop.store(true, Ordering::SeqCst);
    let mut total = 0;
    for client in clients {
        let (mut h3, served, failed) = client.await.unwrap();
        assert!(failed.is_empty(), "failed requests: {failed:?}");
        assert!(served > 0);
        total += served;
        assert_eq!(
            h3.get("/").await.body,
            b"gen 5",
            "a connection opened before the reloads gets the newest plan"
        );
    }
    println!("{total} h3 requests across 5 reloads, none failed");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn drain_sends_goaway_and_finishes_open_requests() {
    let (arrived, slow_arrived) = mpsc::channel::<()>();
    let arrived = Mutex::new(arrived);
    let origin = Origin::answering(move |_| {
        arrived.lock().unwrap().send(()).unwrap();
        std::thread::sleep(Duration::from_millis(500));
        ok("slow")
    });
    let (proxy, port) = h3_proxy(json!([{ "proxy": origin.url() }]));
    let (mut h3, closed) = H3::connect_watched(port.addr).await;
    let mut in_flight = h3.clone();
    let slow = tokio::spawn(async move { in_flight.get("/slow").await });
    tokio::task::spawn_blocking(move || slow_arrived.recv_timeout(support::PATIENCE).unwrap())
        .await
        .unwrap();

    proxy.signal(libc::SIGTERM);
    tokio::time::sleep(Duration::from_millis(100)).await;
    let after = h3.request("GET", "/late", &[], None).await;
    assert!(
        after.is_err(),
        "a request opened after the GOAWAY is refused"
    );

    let slow = slow.await.unwrap();
    assert_eq!((slow.status, &slow.body[..]), (200, &b"slow"[..]));
    let closed = tokio::time::timeout(support::PATIENCE, closed)
        .await
        .expect("the proxy closes the connection once its last stream is done")
        .unwrap();
    assert!(closed.is_h3_no_error(), "closed with H3_NO_ERROR: {closed}");
}

/// A proxy with an HTTP/3 site before `origin`, and a longer time to stop than any test takes.
fn patient_proxy(origin: &Origin) -> (Proxy, Reserved) {
    let port = reserve_udp();
    let sites = json!([tls_site(
        HOST,
        port.addr,
        true,
        json!([{ "proxy": origin.url() }])
    )]);
    let top = json!({ "timeouts": { "shutdown": "30s" } });
    (Proxy::start_with(sites, top), port)
}

/// A client on a path that carries nothing more, either way, from the moment 30 kB of a
/// response have come down it, until the test says so.
async fn cut_off(port: &Reserved) -> (Nat, H3, Arc<AtomicBool>) {
    let dark = Arc::new(AtomicBool::new(false));
    let nat = Nat::carrying(port.addr, {
        let (dark, mut down) = (dark.clone(), 0);
        move |way, datagram| {
            if way == Way::Down {
                let before = down;
                down += datagram.len();
                if before < 30_000 && down >= 30_000 {
                    dark.store(true, Ordering::SeqCst);
                }
            }
            !dark.load(Ordering::SeqCst)
        }
    })
    .await;
    let mut h3 = H3::connect(nat.addr).await;
    h3.authority = format!("{HOST}:{}", port.addr.port());
    (nat, h3, dark)
}

/// What the proxy handed to QUIC is not at the client yet, and on a path that is quiet for a
/// while it can neither arrive nor be acknowledged. A drain waits for that.
#[tokio::test(flavor = "multi_thread")]
async fn a_drain_delivers_responses_over_a_path_that_goes_quiet() {
    let blob = Arc::new(payload(300_000));
    let origin = transfer_origin(blob.clone());
    for silence in [400, 1000] {
        let (mut proxy, port) = patient_proxy(&origin);
        let (_nat, mut h3, dark) = cut_off(&port).await;
        let download = tokio::spawn(async move { h3.request("GET", "/", &[], None).await });
        while !dark.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        proxy.signal(libc::SIGTERM);
        tokio::time::sleep(Duration::from_millis(silence)).await;
        dark.store(false, Ordering::SeqCst);
        let down = tokio::time::timeout(support::PATIENCE, download)
            .await
            .expect("the download ends")
            .unwrap()
            .unwrap_or_else(|e| panic!("cut after {silence} ms of silence: {e}"));
        assert!(down.body == *blob, "{} bytes came", down.body.len());
        let exit = tokio::task::block_in_place(|| proxy.exit_within(Duration::from_secs(5)));
        assert!(exit.expect("nothing is left to wait for").success());
    }
}

/// A client that has gone does not keep the process for all of `timeouts.shutdown`.
#[tokio::test(flavor = "multi_thread")]
async fn a_drain_gives_up_on_a_client_that_has_gone() {
    let origin = transfer_origin(Arc::new(payload(300_000)));
    let (mut proxy, port) = patient_proxy(&origin);
    let (_nat, mut h3, dark) = cut_off(&port).await;
    let _download = tokio::spawn(async move { h3.request("GET", "/", &[], None).await });
    while !dark.load(Ordering::SeqCst) {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    proxy.signal(libc::SIGTERM);
    let exit = tokio::task::block_in_place(|| proxy.exit_within(Duration::from_secs(10)));
    assert!(exit.expect("the client is given up").success());
}

/// RFC 9114 section 4.1.1: a request the server did not process "SHOULD" be reset with
/// H3_REQUEST_REJECTED, and "Servers MUST NOT use the H3_REQUEST_REJECTED error code for
/// requests that were partially or fully processed." A request opened once the proxy drains
/// is past its GOAWAY (section 5.2), and the one an origin already has is answered.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_request_past_the_goaway_is_reset_with_h3_request_rejected() {
    use h3::error::Code;
    let (arrived, slow_arrived) = mpsc::channel::<()>();
    let arrived = Mutex::new(arrived);
    let origin = Origin::answering(move |_| {
        arrived.lock().unwrap().send(()).unwrap();
        std::thread::sleep(Duration::from_millis(500));
        ok("slow")
    });
    let (proxy, port) = h3_proxy(json!([{ "proxy": origin.url() }]));
    let (_endpoint, quic) = quic(port.addr).await;
    let authority = format!("{HOST}:{}", port.addr.port());
    let request = frame(0x01, &get_section(&authority, 0));
    let in_flight = tokio::spawn({
        let (quic, request) = (quic.clone(), request.clone());
        async move { raw_outcome(&quic, &request).await }
    });
    tokio::task::spawn_blocking(move || slow_arrived.recv_timeout(support::PATIENCE).unwrap())
        .await
        .unwrap();

    proxy.signal(libc::SIGTERM);
    tokio::time::timeout(support::PATIENCE, goaway(&quic))
        .await
        .expect("the proxy sends GOAWAY");
    assert_eq!(
        raw_outcome(&quic, &request).await,
        Err(Code::H3_REQUEST_REJECTED.value()),
        "a request opened after the GOAWAY"
    );
    let answered = in_flight.await.unwrap().expect("the request in flight");
    // Its DATA frame, after the HEADERS frame.
    let data = frame(0x00, b"slow");
    assert!(
        answered.windows(data.len()).any(|bytes| bytes == data),
        "answered in full: {answered:02x?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_body_left_unread_while_more_is_coming_leaves_the_core_serving() {
    let port = reserve_udp();
    let routes = json!([{ "respond": { "body": "routed" } }]);
    let _proxy = Proxy::start_with(
        json!([tls_site(HOST, port.addr, true, routes)]),
        json!({ "workers": 1 }),
    );
    let mut h3 = H3::connect(port.addr).await;
    let request = http::Request::post(format!("https://{}/", h3.authority))
        .header("content-length", "1000")
        .body(())
        .unwrap();
    let mut stream = h3.send.send_request(request).await.unwrap();
    stream
        .send_data(Bytes::from_static(b"the first of 1000 bytes"))
        .await
        .unwrap();
    let response = tokio::time::timeout(support::PATIENCE, stream.recv_response())
        .await
        .expect("answered while the rest of the body is still to come")
        .unwrap();
    assert_eq!(response.status(), 200);

    let fresh = tokio::time::timeout(support::PATIENCE, async {
        H3::connect(port.addr).await.get("/").await
    })
    .await
    .expect("the only core still serves new connections");
    assert_eq!((fresh.status, &fresh.body[..]), (200, &b"routed"[..]));
}

/// HTTP/1.1 and HTTP/2 refuse an authority with userinfo, which would pick a site by the
/// text before its first `:` while the origin reads the whole Host.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_authority_with_userinfo_is_refused_before_it_picks_a_site() {
    let origin = Origin::answering(|request| ok(&request.head));
    let (_proxy, port) = h3_proxy(json!([{ "proxy": origin.url() }]));
    let mut h3 = H3::connect(port.addr).await;
    let plain = h3.get("/").await;
    assert_eq!(plain.status, 200);
    h3.authority = format!("{HOST}:x@other.example:{}", port.addr.port());
    let userinfo = h3.get("/").await;
    assert_eq!(
        userinfo.status,
        400,
        "routed as {HOST}, the origin read: {}",
        String::from_utf8_lossy(&userinfo.body)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_head_of_many_thousand_fields_is_refused_and_the_proxy_goes_on() {
    let port = reserve_udp();
    let routes = json!([{ "respond": { "body": "routed" } }]);
    let _proxy = Proxy::start_with(
        json!([tls_site(HOST, port.addr, true, routes)]),
        json!({ "limits": { "maxHeadBytes": 1 << 20 } }),
    );
    let (_endpoint, quic) = quic(port.addr).await;
    let (mut send, mut recv) = quic.open_bi().await.unwrap();
    // 25,000 fields of 36 bytes each (RFC 9114 section 4.2.2) fit within 1 MiB, the size a
    // head may have here, and are more than `limits.maxHeaderFields` lets one hold.
    let authority = format!("{HOST}:{}", port.addr.port());
    let head = frame(0x01, &get_section(&authority, 25_000));
    send.write_all(&head).await.unwrap();
    send.finish().unwrap();
    let response = tokio::time::timeout(support::PATIENCE, recv.read_to_end(1 << 20))
        .await
        .expect("the stream ends")
        .unwrap_or_default();
    let heads = headers_frames(&response);
    // "431" as it is: the Huffman code (RFC 7541 appendix B) takes three bytes as well.
    let status_431 = *b"431";
    assert!(
        heads
            .first()
            .is_some_and(|h| h.windows(3).any(|w| w == status_431)),
        "answered 431 Request Header Fields Too Large: {heads:02x?}"
    );

    let fresh = tokio::time::timeout(support::PATIENCE, async {
        H3::connect(port.addr).await.get("/").await
    })
    .await
    .expect("the proxy still serves new connections");
    assert_eq!((fresh.status, &fresh.body[..]), (200, &b"routed"[..]));
}

/// Writes `total` bytes of zeros on `send` and returns how many it took before the proxy
/// stopped the stream or the connection, or before 10 seconds went by.
async fn pour(send: &mut quinn::SendStream, total: usize) -> usize {
    let chunk = vec![0u8; 1 << 20];
    let mut sent = 0;
    let _ = tokio::time::timeout(Duration::from_secs(10), async {
        while sent < total && send.write_all(&chunk).await.is_ok() {
            sent += chunk.len();
        }
    })
    .await;
    sent
}

/// The proxy's resident memory, where the system tells it.
#[cfg(not(target_os = "macos"))]
fn resident(proxy: &Proxy) -> Option<u64> {
    let status = std::fs::read_to_string(format!("/proc/{}/status", proxy.pid())).ok()?;
    let line = status.lines().find(|l| l.starts_with("VmRSS:"))?;
    let kib: u64 = line.split_whitespace().nth(1)?.parse().ok()?;
    Some(kib << 10)
}

/// The proxy's resident memory, where the system tells it.
#[cfg(target_os = "macos")]
fn resident(proxy: &Proxy) -> Option<u64> {
    // SAFETY: a zeroed proc_taskinfo is a valid value of the plain C struct.
    let mut info: libc::proc_taskinfo = unsafe { std::mem::zeroed() };
    let size = std::mem::size_of_val(&info) as libc::c_int;
    // SAFETY: proc_pidinfo writes at most `size` bytes into `info`.
    let written = unsafe {
        libc::proc_pidinfo(
            proxy.pid() as libc::c_int,
            libc::PROC_PIDTASKINFO,
            0,
            (&raw mut info).cast(),
            size,
        )
    };
    (written == size).then_some(info.pti_resident_size)
}

/// The memory the proxy holds: its resident size, which drops as soon as the allocator
/// returns a page.
#[cfg(not(target_os = "macos"))]
fn footprint(proxy: &Proxy) -> Option<u64> {
    resident(proxy)
}

/// The memory the proxy holds: its physical footprint. A page the allocator returns stays in
/// the resident size until the system reclaims it, but leaves the footprint at once.
#[cfg(target_os = "macos")]
fn footprint(proxy: &Proxy) -> Option<u64> {
    // SAFETY: a zeroed rusage_info_v2 is a valid value of the plain C struct.
    let mut info: libc::rusage_info_v2 = unsafe { std::mem::zeroed() };
    // SAFETY: proc_pid_rusage writes one rusage_info_v2 for RUSAGE_INFO_V2 into `info`.
    let read = unsafe {
        libc::proc_pid_rusage(
            proxy.pid() as libc::c_int,
            libc::RUSAGE_INFO_V2,
            (&raw mut info).cast(),
        )
    };
    (read == 0).then_some(info.ri_phys_footprint)
}

/// The proxy's [`footprint`] once what was sent to it has arrived: two readings 200 ms
/// apart within 256 KiB of each other, or the last of 20.
async fn settled(proxy: &Proxy) -> Option<u64> {
    let mut last = footprint(proxy)?;
    for _ in 0..20 {
        tokio::time::sleep(Duration::from_millis(200)).await;
        let now = footprint(proxy)?;
        if now.abs_diff(last) < 256 << 10 {
            return Some(now);
        }
        last = now;
    }
    Some(last)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_head_frame_longer_than_any_head_is_refused_unread() {
    let (_proxy, port) = h3_proxy(json!([{ "respond": { "body": "routed" } }]));
    let (_endpoint, quic) = quic(port.addr).await;
    let (mut send, _recv) = quic.open_bi().await.unwrap();
    let mut header = Vec::new();
    varint(0x01, &mut header);
    varint(1 << 40, &mut header);
    send.write_all(&header).await.unwrap();
    let taken = pour(&mut send, 64 << 20).await;
    assert!(
        taken <= 8 << 20,
        "the proxy took {} MiB of a HEADERS frame declared longer than limits.maxHeadBytes",
        taken >> 20
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_head_frame_longer_than_max_head_bytes_draws_431_before_its_payload() {
    let port = reserve_udp();
    let routes = json!([{ "respond": { "body": "routed" } }]);
    let _proxy = Proxy::start_with(
        json!([tls_site(HOST, port.addr, true, routes)]),
        json!({ "limits": { "maxHeadBytes": 4096 } }),
    );
    let (_endpoint, quic) = quic(port.addr).await;
    let (mut send, mut recv) = quic.open_bi().await.unwrap();
    let mut header = Vec::new();
    varint(0x01, &mut header);
    varint(4097, &mut header);
    send.write_all(&header).await.unwrap();
    let response = tokio::time::timeout(support::PATIENCE, recv.read_to_end(1 << 16))
        .await
        .expect("answered without waiting for the field section")
        .unwrap_or_default();
    let heads = headers_frames(&response);
    // "431" as it is: the Huffman code (RFC 7541 appendix B) takes three bytes as well.
    let status_431 = *b"431";
    assert!(
        heads
            .first()
            .is_some_and(|h| h.windows(3).any(|w| w == status_431)),
        "answered 431 Request Header Fields Too Large: {heads:02x?}"
    );
}

/// An unknown frame is skipped as it arrives, however long (RFC 9114 section 9): the proxy
/// takes all of it without holding it, and the connection goes on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_long_unknown_frame_on_the_control_stream_is_skipped_unbuffered() {
    const LONG: usize = 64 << 20;
    let (proxy, port) = h3_proxy(json!([{ "respond": { "body": "routed" } }]));
    let mut h3 = H3::connect(port.addr).await;
    assert_eq!(h3.get("/").await.status, 200);
    let before = resident(&proxy);
    let (_endpoint, quic) = quic(port.addr).await;
    let mut control = quic.open_uni().await.unwrap();
    // The control stream type, an empty SETTINGS frame, then a frame of a reserved type
    // (0x21, RFC 9114 section 7.2.8).
    let mut opening = vec![0x00, 0x04, 0x00];
    varint(0x21, &mut opening);
    varint(LONG as u64, &mut opening);
    control.write_all(&opening).await.unwrap();
    let taken = pour(&mut control, LONG).await;
    assert_eq!(
        taken,
        LONG,
        "the proxy took {} MiB of the frame",
        taken >> 20
    );
    match (before, resident(&proxy)) {
        (Some(before), Some(after)) => assert!(
            after.saturating_sub(before) < 16 << 20,
            "the proxy's memory grew by {} MiB while it took a frame it ignores",
            after.saturating_sub(before) >> 20
        ),
        _ => eprintln!("the proxy's memory is not measured here"),
    }
    assert!(served(&quic, &port).await, "the connection goes on serving");
    // Read in step after the frame: a second SETTINGS is H3_FRAME_UNEXPECTED (section 7.2.4).
    control.write_all(&[0x04, 0x00]).await.unwrap();
    let closed = tokio::time::timeout(support::PATIENCE, quic.closed())
        .await
        .expect("closed");
    assert!(
        matches!(&closed, quinn::ConnectionError::ApplicationClosed(close) if close.error_code == 0x105u32.into()),
        "a second SETTINGS closes with H3_FRAME_UNEXPECTED: {closed}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_long_unknown_frame_on_a_request_stream_is_skipped_unbuffered() {
    const LONG: usize = 64 << 20;
    let port = reserve_udp();
    let routes = json!([{ "respond": { "body": "routed" } }]);
    // Long enough a header timeout for the head to come after the frame.
    let proxy = Proxy::start_with(
        json!([tls_site(HOST, port.addr, true, routes)]),
        json!({ "timeouts": { "header": "120s" } }),
    );
    let mut h3 = H3::connect(port.addr).await;
    assert_eq!(h3.get("/").await.status, 200);
    let before = resident(&proxy);
    let (_endpoint, quic) = quic(port.addr).await;
    let (mut send, mut recv) = quic.open_bi().await.unwrap();
    // A frame of a reserved type ahead of the request's HEADERS, where RFC 9114 section 4.1
    // allows one.
    let mut opening = Vec::new();
    varint(0x21, &mut opening);
    varint(LONG as u64, &mut opening);
    send.write_all(&opening).await.unwrap();
    let taken = pour(&mut send, LONG).await;
    assert_eq!(
        taken,
        LONG,
        "the proxy took {} MiB of the frame",
        taken >> 20
    );
    match (before, resident(&proxy)) {
        (Some(before), Some(after)) => assert!(
            after.saturating_sub(before) < 16 << 20,
            "the proxy's memory grew by {} MiB while it took a frame it ignores",
            after.saturating_sub(before) >> 20
        ),
        _ => eprintln!("the proxy's memory is not measured here"),
    }
    let authority = format!("{HOST}:{}", port.addr.port());
    send.write_all(&frame(0x01, &get_section(&authority, 0)))
        .await
        .unwrap();
    send.finish().unwrap();
    let response = tokio::time::timeout(support::PATIENCE, recv.read_to_end(1 << 16))
        .await
        .expect("answered")
        .unwrap();
    assert_eq!(
        headers_frames(&response).first().map(|h| h[2]),
        Some(0xc0 | 25),
        "the request after the frame, on its stream, is answered 200"
    );
}

/// Whether a GET on a new stream of `quic` is answered 200.
async fn served(quic: &quinn::Connection, port: &Reserved) -> bool {
    let (mut send, mut recv) = quic.open_bi().await.unwrap();
    let authority = format!("{HOST}:{}", port.addr.port());
    send.write_all(&frame(0x01, &get_section(&authority, 0)))
        .await
        .unwrap();
    send.finish().unwrap();
    let response = tokio::time::timeout(support::PATIENCE, recv.read_to_end(1 << 16))
        .await
        .expect("answered or reset")
        .unwrap_or_default();
    // The first field line after the section's two-byte prefix, the static ":status 200"
    // (RFC 9204 appendix A).
    headers_frames(&response).first().map(|h| h[2]) == Some(0xc0 | 25)
}

/// As many streams as `limits.maxStreams` lets a connection open, each declaring a HEADERS
/// frame of `limits.maxHeadBytes` and fed a byte per packet.
/// The proxy holds what arrived, not the packets it came in, so a connection's heads cost at
/// most the bytes its limits let it send; and a head that has not arrived whole by the header
/// timeout is answered 408 however long the client keeps sending, as on h1, while the
/// connection goes on serving.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn heads_sent_a_byte_at_a_time_cost_what_arrived_and_end_at_the_header_timeout() {
    const STREAMS: usize = 512;
    const HEAD: usize = 16 << 10;
    const TIMEOUT: Duration = Duration::from_secs(10);
    let port = reserve_udp();
    let routes = json!([{ "respond": { "body": "routed" } }]);
    let proxy = Proxy::start_with(
        json!([tls_site(HOST, port.addr, true, routes)]),
        json!({
            "limits": { "maxHeadBytes": HEAD, "maxStreams": STREAMS },
            "timeouts": { "header": format!("{}s", TIMEOUT.as_secs()) },
        }),
    );
    let (_endpoint, quic) = quic(port.addr).await;
    let mut opening = Vec::new();
    varint(0x01, &mut opening);
    varint(HEAD as u64, &mut opening);
    let opened = std::time::Instant::now();
    let mut streams = Vec::with_capacity(STREAMS);
    for _ in 0..STREAMS {
        let (mut send, recv) = quic.open_bi().await.unwrap();
        send.write_all(&opening).await.unwrap();
        streams.push((send, recv));
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    let before = resident(&proxy);

    // The first KiB of every head, cut short on a machine too slow to send it in half the
    // header timeout so that every head is still held when the memory is read. That is a
    // sixteenth of what the limits allow, and the heads hold at most twice what arrived; the
    // rest of the bound is for what the transport and the allocator hold while the packets
    // arrive, which grows when the machine is busy.
    let mut sent = 0;
    while sent < 1024 && opened.elapsed() < TIMEOUT / 2 {
        for (send, _) in &mut streams {
            send.write_all(&[0]).await.unwrap();
        }
        sent += 1;
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    match (before, resident(&proxy)) {
        (Some(before), Some(after)) => {
            let grown = after.saturating_sub(before);
            let limits = (STREAMS * HEAD) as u64;
            eprintln!(
                "{STREAMS} heads of {sent} bytes each, sent a byte at a time: the proxy grew \
                 {} KiB, {:.2} times the {} KiB the limits allow",
                grown >> 10,
                grown as f64 / limits as f64,
                limits >> 10
            );
            assert!(
                grown <= limits,
                "{STREAMS} heads of {sent} bytes each, sent a byte at a time, grew the proxy by \
                 {} KiB, past the {} KiB that maxStreams heads of maxHeadBytes come to",
                grown >> 10,
                limits >> 10
            );
        }
        _ => eprintln!("the proxy's memory is not measured here"),
    }

    // "408" as it is: the Huffman code (RFC 7541 appendix B) takes three bytes as well.
    let status_408 = *b"408";
    for (i, (send, mut recv)) in streams.into_iter().enumerate() {
        let response = tokio::time::timeout(TIMEOUT + support::PATIENCE, recv.read_to_end(1 << 16))
            .await
            .unwrap_or_else(|_| panic!("head {i} still held {:?} after it began", opened.elapsed()))
            .unwrap_or_default();
        assert!(
            opened.elapsed() >= TIMEOUT,
            "head {i} answered {:?} after it began, before the header timeout",
            opened.elapsed()
        );
        let heads = headers_frames(&response);
        assert!(
            heads
                .first()
                .is_some_and(|h| h.windows(3).any(|w| w == status_408)),
            "head {i} answered 408 Request Timeout: {heads:02x?}"
        );
        // RFC 9114 section 4.1: the server asks the client to stop sending with H3_NO_ERROR.
        let stopped = tokio::time::timeout(support::PATIENCE, send.stopped()).await;
        assert!(
            matches!(stopped, Ok(Ok(Some(code))) if code.into_inner() == 0x100),
            "head {i} stopped with H3_NO_ERROR: {stopped:?}"
        );
    }

    assert!(
        served(&quic, &port).await,
        "a request on the same connection is answered"
    );
}

/// A client that reads nothing of a stream holds its 408 back for as long as it keeps the
/// connection, since QUIC flow control lets the proxy write no more than the client takes.
/// The part of the head the 408 answers is released when the 408 is decided, and each 408
/// arrives once its stream is read.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_head_answered_408_is_released_while_the_client_holds_the_408_back() {
    const STREAMS: usize = 128;
    const HEAD: usize = 64 << 10;
    const SENT: usize = HEAD / 4 * 3;
    const TIMEOUT: Duration = Duration::from_secs(5);
    let port = reserve_udp();
    let routes = json!([{ "respond": { "body": "routed" } }]);
    // The proxy's footprint is read once the heads have arrived and again once all of them
    // are answered 408. mimalloc returns the pages a free empties at once with
    // MIMALLOC_PURGE_DELAY=0, so a released head leaves the footprint when its 408 is
    // decided, and a head still held stays in it. Released, the heads have taken 0.9 to 1.25
    // times the bytes sent out of it; held, at most 0.08 times.
    // What the heads add on arrival is no measure of them: it also counts the packets they
    // came in and where the allocator put them, which differ between runs by up to half of it.
    let proxy = Proxy::start_in(
        json!([tls_site(HOST, port.addr, true, routes)]),
        json!({
            "limits": { "maxHeadBytes": HEAD, "maxStreams": STREAMS },
            "timeouts": { "header": format!("{}s", TIMEOUT.as_secs()) },
        }),
        &[("MIMALLOC_PURGE_DELAY", "0".as_ref())],
    );
    // Each stream the client opens grants 8 bytes until the client reads it, short of any
    // HEADERS frame. The proxy's control and QPACK streams are read as they come.
    let mut transport = quinn::TransportConfig::default();
    transport.stream_receive_window(8u32.into());
    let (_endpoint, quic) = quic_with(port.addr, transport).await;
    read_critical_streams(&quic);
    // A HEADERS frame of maxHeadBytes, three quarters of which is sent.
    let mut part = Vec::new();
    varint(0x01, &mut part);
    varint(HEAD as u64, &mut part);
    part.resize(part.len() + SENT, 0);

    let before = settled(&proxy).await;
    let mut streams = Vec::with_capacity(STREAMS);
    for _ in 0..STREAMS {
        let (mut send, recv) = quic.open_bi().await.unwrap();
        send.write_all(&part).await.unwrap();
        streams.push((send, recv));
    }
    let held = settled(&proxy).await;
    // The proxy decides a 408 when the head's stream has been open for the header timeout,
    // and asks the client to stop sending as it releases the head. Every head has been
    // released before the memory is read again, however late the proxy took up its stream.
    for (i, (send, _)) in streams.iter_mut().enumerate() {
        let stopped = tokio::time::timeout(TIMEOUT + support::PATIENCE, send.stopped()).await;
        assert!(
            matches!(stopped, Ok(Ok(Some(_)))),
            "head {i} stopped once answered 408: {stopped:?}"
        );
    }
    let answered = settled(&proxy).await;
    match (before, held, answered) {
        (Some(before), Some(held), Some(answered)) => {
            let grown = held.saturating_sub(before);
            let released = held.saturating_sub(answered);
            let sent = (STREAMS * SENT) as u64;
            eprintln!(
                "{STREAMS} heads of {} KiB grew the proxy by {} KiB; answered 408, they \
                 released {} KiB, {:.2} of the {} KiB sent",
                SENT >> 10,
                grown >> 10,
                released >> 10,
                released as f64 / sent as f64,
                sent >> 10
            );
            assert!(
                grown >= sent / 2,
                "{STREAMS} heads of {} KiB grew the proxy by {} KiB only: their memory is not \
                 measured",
                SENT >> 10,
                grown >> 10
            );
            assert!(
                released >= sent / 2,
                "{STREAMS} heads of {} KiB, answered 408, released {} KiB of the proxy's \
                 memory: the rest of the {} KiB sent is still held while their 408s wait",
                SENT >> 10,
                released >> 10,
                sent >> 10
            );
        }
        _ => eprintln!("the proxy's memory is not measured here"),
    }

    // "408" as it is: the Huffman code (RFC 7541 appendix B) takes three bytes as well.
    let status_408 = *b"408";
    for (i, (_send, mut recv)) in streams.into_iter().enumerate() {
        let response = tokio::time::timeout(support::PATIENCE, recv.read_to_end(1 << 16))
            .await
            .unwrap_or_else(|_| panic!("head {i}: no 408 once its stream is read"))
            .unwrap_or_default();
        let heads = headers_frames(&response);
        assert!(
            heads
                .first()
                .is_some_and(|h| h.windows(3).any(|w| w == status_408)),
            "head {i} answered 408 Request Timeout: {heads:02x?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_head_with_too_many_fields_is_refused() {
    let (_proxy, port) = h3_proxy(json!([{ "respond": { "body": "routed" } }]));
    let mut h3 = H3::connect(port.addr).await;
    let names: Vec<String> = (0..101).map(|i| format!("x-field-{i}")).collect();
    let fields: Vec<(&str, &str)> = names.iter().map(|n| (n.as_str(), "1")).collect();
    let many = h3.request("GET", "/", &fields, None).await.unwrap();
    assert_eq!(many.status, 431, "more fields than limits.maxHeaderFields");

    let fine = h3.get("/").await;
    assert_eq!((fine.status, &fine.body[..]), (200, &b"routed"[..]));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_response_sent_before_the_end_of_a_body_stops_it_with_h3_no_error() {
    let (_proxy, port) = h3_proxy(json!([{ "respond": { "body": "routed" } }]));
    let mut h3 = H3::connect(port.addr).await;
    let request = http::Request::post(format!("https://{}/", h3.authority))
        .header("content-length", "1000000")
        .body(())
        .unwrap();
    let mut stream = h3.send.send_request(request).await.unwrap();
    stream
        .send_data(Bytes::from_static(b"the first bytes of a million"))
        .await
        .unwrap();
    let response = tokio::time::timeout(support::PATIENCE, stream.recv_response())
        .await
        .expect("answered before the body is complete")
        .unwrap();
    assert_eq!(response.status(), 200);
    let mut body = Vec::new();
    while let Some(mut data) = stream.recv_data().await.unwrap() {
        body.extend_from_slice(&data.copy_to_bytes(data.remaining()));
    }
    assert_eq!(body, b"routed", "a complete response");
    // RFC 9114 section 4.1: the server asks the client to stop sending with H3_NO_ERROR.
    let chunk = Bytes::from(vec![0u8; 16 * 1024]);
    let stopped = tokio::time::timeout(support::PATIENCE, async {
        loop {
            if let Err(e) = stream.send_data(chunk.clone()).await {
                return e;
            }
        }
    })
    .await
    .expect("the proxy stops the rest of the body");
    assert!(
        matches!(
            stopped,
            h3::error::StreamError::RemoteTerminate { code, .. } if code == h3::error::Code::H3_NO_ERROR
        ),
        "stopped with H3_NO_ERROR: {stopped}"
    );
}
