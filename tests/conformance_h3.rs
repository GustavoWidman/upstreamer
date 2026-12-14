//! What RFC 9114, RFC 9000 and RFC 9001 require of the proxy as an HTTP/3 server, through the
//! real binary and a real QUIC client. docs/conformance/http3.md names the requirement each
//! test holds the proxy to.

mod support;

use bytes::{Buf, Bytes};
use h3::error::ConnectionError;
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use support::clients::{client_config, reserve_udp};
use support::{Origin, PATIENCE, Proxy, Reserved};

const HOST: &str = "h3.test";

/// The proxy serving one HTTP/3 site made of `routes`, with more top-level keys from `top`.
fn h3_proxy(routes: Value, top: Value) -> (Proxy, Reserved) {
    let port = reserve_udp();
    let site = json!({
        "name": HOST,
        "hosts": [HOST],
        "listen": [port.addr],
        "tls": {
            "cert": "/nonexistent/h3.crt",
            "key": "/nonexistent/h3.key",
            "redirectHttp": false,
            "http3": true,
        },
        "routes": routes,
    });
    (Proxy::start_with(json!([site]), top), port)
}

/// A QUIC client endpoint whose connections offer ALPN h3, accept any certificate and keep the
/// session tickets they are given, in a store of the endpoint's own. With `early_data`, a
/// connection resumed from a ticket that allows it sends 0-RTT.
fn client(early_data: bool) -> quinn_client::Endpoint {
    let mut crypto = (*client_config(&[b"h3"])).clone();
    crypto.enable_early_data = early_data;
    let crypto = quinn_client::crypto::rustls::QuicClientConfig::try_from(crypto).unwrap();
    let mut endpoint = quinn_client::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    endpoint.set_default_client_config(quinn_client::ClientConfig::new(Arc::new(crypto)));
    endpoint
}

type Requests = h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>;

/// HTTP/3 over `quic`: the request sender, and the error that ended the connection.
async fn h3_over(
    quic: quinn_client::Connection,
) -> (Requests, tokio::task::JoinHandle<ConnectionError>) {
    let (mut driver, send) = h3::client::new(h3_quinn::Connection::new(quic))
        .await
        .unwrap();
    let closed =
        tokio::spawn(async move { std::future::poll_fn(|cx| driver.poll_close(cx)).await });
    (send, closed)
}

fn request(method: &str, target: String) -> http::request::Builder {
    http::Request::builder().method(method).uri(target)
}

/// Sends `request` with no body and reads the whole response.
async fn exchange(
    send: &mut Requests,
    request: http::Request<()>,
) -> (http::response::Parts, Vec<u8>) {
    let mut stream = send.send_request(request).await.unwrap();
    stream.finish().await.unwrap();
    let response = stream.recv_response().await.unwrap();
    let mut body = Vec::new();
    while let Some(mut data) = stream.recv_data().await.unwrap() {
        body.extend_from_slice(&data.copy_to_bytes(data.remaining()));
    }
    (response.into_parts().0, body)
}

/// A QUIC server that takes 0-RTT, as the proxy would if it allowed early data: it answers
/// each bidirectional stream with `y`.
fn early_data_server() -> (quinn_client::Endpoint, SocketAddr) {
    let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let cert = rcgen::CertificateParams::new(vec![HOST.to_owned()])
        .unwrap()
        .self_signed(&key_pair)
        .unwrap();
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(key_pair.serialize_der().into());
    let mut crypto = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![cert.der().clone()], key)
    .unwrap();
    crypto.alpn_protocols = vec![b"h3".to_vec()];
    crypto.max_early_data_size = u32::MAX;
    let crypto = quinn_client::crypto::rustls::QuicServerConfig::try_from(crypto).unwrap();
    let config = quinn_client::ServerConfig::with_crypto(Arc::new(crypto));
    let endpoint = quinn_client::Endpoint::server(config, "127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = endpoint.local_addr().unwrap();
    let server = endpoint.clone();
    tokio::spawn(async move {
        while let Some(incoming) = server.accept().await {
            tokio::spawn(async move {
                let Ok(conn) = incoming.await else { return };
                while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                    let _ = recv.read_to_end(64).await;
                    let _ = send.write_all(b"y").await;
                    let _ = send.finish();
                }
            });
        }
    });
    (endpoint, addr)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_resumed_connection_sends_no_early_data() {
    // Against a server that allows early data, the client resumes its second connection with
    // 0-RTT: the client side of the test can send it.
    let (_server, addr) = early_data_server();
    let taker = client(true);
    let first = taker.connect(addr, HOST).unwrap().await.unwrap();
    let (mut send, mut recv) = first.open_bi().await.unwrap();
    send.write_all(b"x").await.unwrap();
    send.finish().unwrap();
    assert_eq!(recv.read_to_end(64).await.unwrap(), b"y");
    first.close(0u32.into(), b"");
    let second = taker.connect(addr, HOST).unwrap();
    assert!(
        second.into_0rtt().is_ok(),
        "the client sends 0-RTT where a ticket allows it"
    );

    // The proxy's session tickets allow no early data (RFC 9001 section 4.6.1): a request in
    // 0-RTT could be replayed. Its TLS config sets max_early_data_size to 0, and its tickets
    // are stateless, which rustls never lets carry early data (RFC 8446 section 8.1).
    let (_proxy, port) = h3_proxy(json!([{ "respond": { "body": "routed" } }]), json!({}));
    let resumer = client(true);
    let first = resumer.connect(port.addr, HOST).unwrap().await.unwrap();
    let (mut send, closed) = h3_over(first.clone()).await;
    let target = format!("https://{HOST}:{}/", port.addr.port());
    let get = request("GET", target).body(()).unwrap();
    assert_eq!(exchange(&mut send, get).await.1, b"routed");
    first.close(0u32.into(), b"");
    drop((send, closed));
    let second = resumer.connect(port.addr, HOST).unwrap();
    let Err(handshake) = second.into_0rtt() else {
        panic!("the proxy allowed 0-RTT");
    };
    handshake.await.expect("the full handshake still succeeds");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_connection_without_packets_closes_after_keep_alive() {
    let (_proxy, port) = h3_proxy(
        json!([{ "respond": { "body": "routed" } }]),
        json!({ "timeouts": { "keepAlive": "1s" } }),
    );
    // quinn's client would wait 30 seconds; the connection's idle timeout is the smaller of
    // the two sides' (RFC 9000 section 10.1).
    let quic = client(false)
        .connect(port.addr, HOST)
        .unwrap()
        .await
        .unwrap();
    let (mut send, closed) = h3_over(quic).await;
    let target = format!("https://{HOST}:{}/", port.addr.port());
    assert_eq!(
        exchange(&mut send, request("GET", target).body(()).unwrap())
            .await
            .1,
        b"routed"
    );
    let idle = Instant::now();
    let closed = tokio::time::timeout(Duration::from_secs(10), closed)
        .await
        .expect("the connection closes once idle")
        .unwrap();
    let after = idle.elapsed();
    assert!(
        matches!(closed, ConnectionError::Timeout { .. }),
        "closed by the idle timeout: {closed}"
    );
    assert!(
        (Duration::from_millis(900)..Duration::from_secs(5)).contains(&after),
        "closed {after:?} after the last packet"
    );
}

/// RFC 9221 section 3: an endpoint takes DATAGRAM frames only when it advertises
/// max_datagram_frame_size. Nothing in the proxy reads one, so it advertises none, and a client
/// may not send any.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_proxy_offers_no_datagrams() {
    let (_proxy, port) = h3_proxy(json!([{ "respond": { "body": "routed" } }]), json!({}));
    let quic = client(false)
        .connect(port.addr, HOST)
        .unwrap()
        .await
        .unwrap();
    assert_eq!(
        quic.max_datagram_size(),
        None,
        "the proxy advertised max_datagram_frame_size"
    );
    assert!(
        matches!(
            quic.send_datagram(Bytes::from_static(b"x")),
            Err(quinn_client::SendDatagramError::UnsupportedByPeer)
        ),
        "a datagram may be sent to the proxy"
    );
}

/// The slow read over HTTP/3 (CWE-400): a client asks for a response larger than the credit
/// it gives the stream, reads none of it, and keeps the connection from idling out with
/// PINGs. The response waits on the client with its origin connection, so the stream is reset
/// once the client has taken nothing for `timeouts.keepAlive`, and the connection goes on.
///
/// The wait for the reset starts where the response has filled the stream's window, not at
/// the request: how long the origin takes to start a response of this size is not the proxy's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stream_whose_client_takes_nothing_is_reset_after_keep_alive() {
    const LEN: usize = 64 << 20;
    /// The credit the client gives a stream.
    const WINDOW: u32 = 1 << 20;
    let origin = Origin::answering(|_| {
        let mut out = format!("HTTP/1.1 200 OK\r\nContent-Length: {LEN}\r\n\r\n").into_bytes();
        out.resize(out.len() + LEN, b'o');
        out
    });
    let (_proxy, port) = h3_proxy(
        json!([
            { "when": { "path": "/large" }, "proxy": origin.url() },
            { "respond": { "body": "routed" } },
        ]),
        json!({ "timeouts": { "keepAlive": "1s" } }),
    );
    let mut crypto = (*client_config(&[b"h3"])).clone();
    crypto.enable_early_data = false;
    let crypto = quinn_client::crypto::rustls::QuicClientConfig::try_from(crypto).unwrap();
    let mut config = quinn_client::ClientConfig::new(Arc::new(crypto));
    let mut transport = quinn_client::TransportConfig::default();
    transport.keep_alive_interval(Some(Duration::from_millis(200)));
    transport.stream_receive_window(WINDOW.into());
    config.transport_config(Arc::new(transport));
    let mut endpoint = quinn_client::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    endpoint.set_default_client_config(config);
    let quic = endpoint.connect(port.addr, HOST).unwrap().await.unwrap();
    let (mut send, _closed) = h3_over(quic.clone()).await;
    let target = |path: &str| format!("https://{HOST}:{}{path}", port.addr.port());
    // Polls the connection's counters until `reached`.
    let until =
        |reached: fn(&quinn_client::ConnectionStats, &quinn_client::ConnectionStats) -> bool| {
            let (quic, before) = (quic.clone(), quic.stats());
            async move {
                while !reached(&before, &quic.stats()) {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            }
        };

    let asked = Instant::now();
    // A window of stream data comes in more than a window of datagram bytes, so past this the
    // stream's credit is all but spent.
    let filled = until(|before, now| now.udp_rx.bytes - before.udp_rx.bytes >= WINDOW.into());
    let reset = until(|before, now| now.frame_rx.reset_stream > before.frame_rx.reset_stream);
    let large = request("GET", target("/large")).body(()).unwrap();
    let mut stream = send.send_request(large).await.unwrap();
    stream.finish().await.unwrap();
    tokio::time::timeout(PATIENCE, filled)
        .await
        .expect("the response fills the window of its stream");
    tokio::time::timeout(Duration::from_secs(5), reset)
        .await
        .expect("the stream is reset once nothing was taken for keepAlive");
    // The response cannot have waited on the client before the request was sent.
    let after = asked.elapsed();
    assert!(
        after >= Duration::from_millis(900),
        "reset {after:?} after the request, before keepAlive had passed"
    );
    let mut taken = 0;
    if stream.recv_response().await.is_ok() {
        while let Ok(Some(data)) = stream.recv_data().await {
            taken += data.remaining();
        }
    }
    assert!(taken < LEN, "{taken} bytes came, nothing was cut");
    assert_eq!(
        exchange(&mut send, request("GET", target("/")).body(()).unwrap())
            .await
            .1,
        b"routed",
        "the connection serves its other streams"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn connection_specific_fields_of_an_origin_stay_off_h3_responses() {
    let origin = Origin::answering(|_| {
        b"HTTP/1.1 200 OK\r\n\
          Connection: keep-alive, X-Hop\r\n\
          Keep-Alive: timeout=5\r\n\
          Proxy-Connection: keep-alive\r\n\
          Upgrade: h2c\r\n\
          X-Hop: 1\r\n\
          X-Mixed-Case: kept\r\n\
          Transfer-Encoding: chunked\r\n\
          \r\n\
          5\r\nhello\r\n0\r\n\r\n"
            .to_vec()
    });
    let (_proxy, port) = h3_proxy(json!([{ "proxy": origin.url() }]), json!({}));
    let quic = client(false)
        .connect(port.addr, HOST)
        .unwrap()
        .await
        .unwrap();
    let (mut send, _closed) = h3_over(quic).await;
    let target = format!("https://{HOST}:{}/", port.addr.port());
    let (head, body) = exchange(&mut send, request("GET", target).body(()).unwrap()).await;
    assert_eq!((head.status.as_u16(), &body[..]), (200, &b"hello"[..]));
    // RFC 9114 section 4.2: none of these may appear in an HTTP/3 field section, and the h3
    // client refuses a field name with an uppercase letter.
    for name in [
        "connection",
        "keep-alive",
        "proxy-connection",
        "upgrade",
        "transfer-encoding",
        "x-hop",
    ] {
        assert!(!head.headers.contains_key(name), "{name}: {head:?}");
    }
    assert_eq!(head.headers["x-mixed-case"], "kept");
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

/// The payload of the first HEADERS frame among the frames of a response stream.
fn first_head(mut bytes: &[u8]) -> Option<Vec<u8>> {
    while let (Some(ty), Some(len)) = (take_varint(&mut bytes), take_varint(&mut bytes)) {
        let (payload, rest) = bytes.split_at_checked(len as usize)?;
        if ty == 0x01 {
            return Some(payload.to_vec());
        }
        bytes = rest;
    }
    None
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_connect_request_is_not_implemented() {
    let (_proxy, port) = h3_proxy(json!([{ "respond": { "body": "routed" } }]), json!({}));
    let quic = client(false)
        .connect(port.addr, HOST)
        .unwrap()
        .await
        .unwrap();
    // RFC 9114 section 4.4: :method CONNECT and :authority alone, QPACK-encoded from the static
    // table (RFC 9204 appendix A).
    let authority = format!("{HOST}:{}", port.addr.port());
    let mut block = vec![0, 0, 0xc0 | 15, 0x50, authority.len() as u8];
    block.extend_from_slice(authority.as_bytes());
    let mut headers = vec![0x01];
    varint(block.len() as u64, &mut headers);
    headers.extend_from_slice(&block);
    let (mut send, mut recv) = quic.open_bi().await.unwrap();
    send.write_all(&headers).await.unwrap();
    send.finish().unwrap();
    let response = tokio::time::timeout(PATIENCE, recv.read_to_end(1 << 16))
        .await
        .expect("answered")
        .unwrap();
    // No dynamic table, then :status by its static name (index 24) with the value 501, in
    // the Huffman code, which takes two bytes for it (RFC 7541 appendix B).
    assert_eq!(
        first_head(&response).as_deref().and_then(|h| h.get(..7)),
        Some(&[0x00, 0x00, 0x5f, 0x09, 0x82, 0x6c, 0x01][..]),
        "answered 501 Not Implemented: the proxy opens no tunnel (RFC 9110 section 9.3.6)"
    );
}

/// Sends `section`, a field section QPACK-encoded from the static table, as a request's
/// HEADERS frame and ends the request; returns what the proxy did with the response stream.
async fn raw_request(
    quic: &quinn_client::Connection,
    section: &[u8],
) -> Result<Vec<u8>, quinn_client::ReadError> {
    let mut headers = vec![0x01];
    varint(section.len() as u64, &mut headers);
    headers.extend_from_slice(section);
    let (mut send, mut recv) = quic.open_bi().await.unwrap();
    send.write_all(&headers).await.unwrap();
    send.finish().unwrap();
    match tokio::time::timeout(PATIENCE, recv.read_to_end(1 << 16))
        .await
        .expect("answered or reset")
    {
        Ok(bytes) => Ok(bytes),
        Err(quinn_client::ReadToEndError::Read(e)) => Err(e),
        Err(e) => panic!("{e}"),
    }
}

/// A GET of `/` from `authority` up to its last pseudo-header: no dynamic table, :method GET,
/// :scheme https, then `path` (`None` for the static `/`), then :authority.
fn get_pseudo(authority: &str, path: Option<&str>) -> Vec<u8> {
    let mut block = vec![0, 0, 0xc0 | 17, 0xc0 | 23];
    match path {
        None => block.push(0xc0 | 1),
        Some(path) => {
            block.extend_from_slice(&[0x50 | 1, path.len() as u8]);
            block.extend_from_slice(path.as_bytes());
        }
    }
    block.extend_from_slice(&[0x50, authority.len() as u8]);
    block.extend_from_slice(authority.as_bytes());
    block
}

/// A QUIC connection to `addr` whose client PINGs every 200 ms, so it never idles out, and
/// gives each stream `window` bytes of credit.
async fn kept_alive(addr: SocketAddr, window: u32) -> quinn_client::Connection {
    let crypto = quinn_client::crypto::rustls::QuicClientConfig::try_from(
        (*client_config(&[b"h3"])).clone(),
    )
    .unwrap();
    let mut config = quinn_client::ClientConfig::new(Arc::new(crypto));
    let mut transport = quinn_client::TransportConfig::default();
    transport.keep_alive_interval(Some(Duration::from_millis(200)));
    transport.stream_receive_window(window.into());
    config.transport_config(Arc::new(transport));
    let mut endpoint = quinn_client::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    endpoint.set_default_client_config(config);
    endpoint.connect(addr, HOST).unwrap().await.unwrap()
}

/// A request stream carries no flag that says a head has no body: the proxy learns it from a
/// DATA frame or from the end of the stream. A client that sends a head and then neither is
/// answered 408 once `timeouts.keepAlive` has passed, the silence a request body is allowed
/// on HTTP/1.1 and HTTP/2, and its route is not run.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_request_whose_body_neither_starts_nor_ends_is_answered_408_after_keep_alive() {
    let (_proxy, port) = h3_proxy(
        json!([{ "respond": { "body": "routed" } }]),
        json!({ "timeouts": { "keepAlive": "2s" } }),
    );
    let quic = kept_alive(port.addr, 1 << 20).await;
    let section = get_pseudo(&format!("{HOST}:{}", port.addr.port()), None);
    let mut headers = vec![0x01];
    varint(section.len() as u64, &mut headers);
    headers.extend_from_slice(&section);
    let (mut send, mut recv) = quic.open_bi().await.unwrap();
    send.write_all(&headers).await.unwrap();
    let asked = Instant::now();
    let response = tokio::time::timeout(PATIENCE, recv.read_to_end(1 << 16))
        .await
        .expect("answered while the client holds its request open")
        .unwrap();
    let after = asked.elapsed();
    // "408" as it is: its Huffman code takes three bytes as well (RFC 7541 appendix B).
    assert!(
        first_head(&response).is_some_and(|h| h.windows(3).any(|w| w == b"408")),
        "answered 408 Request Timeout: {response:02x?}"
    );
    assert!(
        after >= Duration::from_millis(1900),
        "answered {after:?} after the head, before keepAlive had passed"
    );
}

/// The slow read of an early hint: a client that gives a request stream too little credit for
/// a 103 passed on, and keeps the connection from idling out with PINGs, would hold the
/// request, and its origin connection, for as long as it liked. A 103 that the stream does not
/// take within `timeouts.keepAlive` resets the stream with H3_INTERNAL_ERROR, as a final
/// response that waits as long does.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_early_hint_its_client_does_not_take_resets_the_stream_after_keep_alive() {
    let origin = Origin::answering(|_| {
        let hint = format!("</{}.css>; rel=preload", "x".repeat(64));
        format!(
            "HTTP/1.1 103 Early Hints\r\nLink: {hint}\r\n\r\n\
             HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
        )
        .into_bytes()
    });
    let (_proxy, port) = h3_proxy(
        json!([{ "proxy": { "to": origin.url(), "earlyHints": true } }]),
        json!({ "timeouts": { "keepAlive": "1s" } }),
    );
    // Eight bytes of credit per stream: short of any HEADERS frame of the 103.
    let quic = kept_alive(port.addr, 8).await;
    let peer = quic.clone();
    tokio::spawn(async move {
        while let Ok(mut uni) = peer.accept_uni().await {
            tokio::spawn(
                async move { while let Ok(Some(_)) = uni.read_chunk(1024, true).await {} },
            );
        }
    });
    let section = get_pseudo(&format!("{HOST}:{}", port.addr.port()), None);
    let mut headers = vec![0x01];
    varint(section.len() as u64, &mut headers);
    headers.extend_from_slice(&section);
    let (mut send, mut recv) = quic.open_bi().await.unwrap();
    send.write_all(&headers).await.unwrap();
    send.finish().unwrap();
    let reset = tokio::time::timeout(PATIENCE, recv.received_reset())
        .await
        .expect("the stream is reset while the client holds the 103 back");
    assert!(
        matches!(reset, Ok(Some(code)) if code.into_inner() == 0x102),
        "reset with H3_INTERNAL_ERROR: {reset:?}"
    );
}

/// RFC 9114 section 5.2: a draining server sends GOAWAY on its control stream, which is
/// subject to the client's flow control like any other. A client that gives the control
/// stream no credit past the SETTINGS, and keeps the connection from idling out, holds the
/// GOAWAY back: the drain goes on without it, and the connection, with no request open, is
/// closed with H3_NO_ERROR well before `timeouts.shutdown`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_drain_closes_a_connection_whose_client_holds_the_goaway_back() {
    let (proxy, port) = h3_proxy(
        json!([{ "respond": { "body": "routed" } }]),
        // A field section limit of 8192 makes the control stream's opening 8 bytes: its
        // type, then SETTINGS of 5 bytes, MAX_FIELD_SECTION_SIZE 8192 and a reserved setting.
        json!({
            "limits": { "maxHeadBytes": 8192 },
            "timeouts": { "shutdown": "10s" },
        }),
    );
    // Eight bytes of credit per stream, and the proxy's streams are never read: the
    // control stream takes its opening and nothing more.
    let quic = kept_alive(port.addr, 8).await;
    let section = get_pseudo(&format!("{HOST}:{}", port.addr.port()), None);
    let response = raw_request(&quic, &section).await.unwrap();
    assert!(
        first_head(&response).is_some(),
        "the connection serves a request"
    );
    let draining = Instant::now();
    proxy.signal(libc::SIGTERM);
    let closed = tokio::time::timeout(Duration::from_secs(5), quic.closed())
        .await
        .expect("the drain closes the connection while its GOAWAY waits");
    assert!(
        matches!(&closed, quinn_client::ConnectionError::ApplicationClosed(c)
            if c.error_code.into_inner() == 0x100),
        "closed with H3_NO_ERROR after {:?}: {closed}",
        draining.elapsed()
    );
}

const H3_MESSAGE_ERROR: u32 = 0x10e;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn malformed_pseudo_headers_and_names_reset_the_request() {
    let (_proxy, port) = h3_proxy(json!([{ "respond": { "body": "routed" } }]), json!({}));
    let quic = client(false)
        .connect(port.addr, HOST)
        .unwrap()
        .await
        .unwrap();
    let authority = format!("{HOST}:{}", port.addr.port());
    // RFC 9114 section 4.2: a field name with an uppercase letter, as a literal name.
    let mut uppercase = get_pseudo(&authority, None);
    uppercase.extend_from_slice(&[0x20 | 6]);
    uppercase.extend_from_slice(b"Accept");
    uppercase.extend_from_slice(&[3]);
    uppercase.extend_from_slice(b"*/*");
    // RFC 9114 section 4.3.1: :path is not empty for an https URI.
    let empty_path = get_pseudo(&authority, Some(""));
    // RFC 9114 section 4.3.1: :authority and Host, both present, are the same.
    let mut other_host = get_pseudo(&authority, None);
    other_host.extend_from_slice(&[0x20 | 4]);
    other_host.extend_from_slice(b"host");
    other_host.extend_from_slice(&[10]);
    other_host.extend_from_slice(b"other.test");
    for (what, section) in [
        ("an uppercase name", uppercase),
        ("an empty :path", empty_path),
        ("a Host that is not the :authority", other_host),
    ] {
        let outcome = raw_request(&quic, &section).await;
        assert!(
            matches!(outcome, Err(quinn_client::ReadError::Reset(code)) if code == H3_MESSAGE_ERROR.into()),
            "{what}: reset with H3_MESSAGE_ERROR, not {outcome:02x?}"
        );
    }
    let served = raw_request(&quic, &get_pseudo(&authority, None)).await;
    assert!(
        served.is_ok_and(|bytes| first_head(&bytes).is_some()),
        "the connection goes on"
    );
}

/// RFC 9114 section 10.3: "Requests or responses containing invalid field names MUST be treated
/// as malformed." A field name is a token (RFC 9110 section 5.1), and QPACK carries any bytes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_field_name_that_is_no_token_resets_the_request() {
    let (_proxy, port) = h3_proxy(json!([{ "respond": { "body": "routed" } }]), json!({}));
    let quic = client(false)
        .connect(port.addr, HOST)
        .unwrap()
        .await
        .unwrap();
    let authority = format!("{HOST}:{}", port.addr.port());
    // A literal field line with a literal name of `name`, and the value `b`.
    let named = |name: &[u8]| {
        let mut section = get_pseudo(&authority, None);
        // The length of the name, an integer with a prefix of three bits.
        match name.len() as u8 {
            short @ ..7 => section.push(0x20 | short),
            long => section.extend_from_slice(&[0x27, long - 7]),
        }
        section.extend_from_slice(name);
        section.extend_from_slice(&[1, b'b']);
        section
    };
    let token = |b: u8| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b);
    let mut names = vec![Vec::new()];
    names.extend((0..=u8::MAX).filter(|&b| !token(b)).map(|b| vec![b'x', b]));
    for name in names {
        let outcome = raw_request(&quic, &named(&name)).await;
        assert!(
            matches!(outcome, Err(quinn_client::ReadError::Reset(code)) if code == H3_MESSAGE_ERROR.into()),
            "a field named {:?}: reset with H3_MESSAGE_ERROR, not {outcome:02x?}",
            name.escape_ascii().to_string()
        );
    }
    let served = raw_request(&quic, &named(b"x-!#$%&'*+.^_`|~0")).await;
    assert!(
        served.is_ok_and(|bytes| first_head(&bytes).is_some()),
        "a name of every kind of token character is served, and the connection goes on"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_unidirectional_stream_of_unknown_type_is_stopped_and_the_connection_goes_on() {
    let (_proxy, port) = h3_proxy(json!([{ "respond": { "body": "routed" } }]), json!({}));
    let quic = client(false)
        .connect(port.addr, HOST)
        .unwrap()
        .await
        .unwrap();
    let mut unknown = quic.open_uni().await.unwrap();
    // A reserved stream type (RFC 9114 section 6.2.3), then data with no meaning.
    let mut opening = Vec::new();
    varint(0x1f * 3 + 0x21, &mut opening);
    unknown.write_all(&opening).await.unwrap();
    let stopped = tokio::time::timeout(PATIENCE, async {
        loop {
            if let Err(e) = unknown.write_all(&[0; 1024]).await {
                return e;
            }
        }
    })
    .await
    .expect("the proxy stops reading the stream");
    assert!(
        matches!(stopped, quinn_client::WriteError::Stopped(code) if code == 0x103u32.into()),
        "stopped with H3_STREAM_CREATION_ERROR: {stopped:?}"
    );
    let authority = format!("{HOST}:{}", port.addr.port());
    let served = raw_request(&quic, &get_pseudo(&authority, None)).await;
    assert!(
        served.is_ok_and(|bytes| first_head(&bytes).is_some()),
        "the connection goes on"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_http2_frame_type_closes_the_connection_with_h3_frame_unexpected() {
    let (_proxy, port) = h3_proxy(json!([{ "respond": { "body": "routed" } }]), json!({}));
    let quic = client(false)
        .connect(port.addr, HOST)
        .unwrap()
        .await
        .unwrap();
    let (mut send, _recv) = quic.open_bi().await.unwrap();
    // HTTP/2's PRIORITY frame type (0x02), empty (RFC 9114 section 7.2.8).
    send.write_all(&[0x02, 0x00]).await.unwrap();
    let closed = tokio::time::timeout(PATIENCE, quic.closed())
        .await
        .expect("closed");
    assert!(
        matches!(&closed, quinn_client::ConnectionError::ApplicationClosed(close) if close.error_code == 0x105u32.into()),
        "closed with H3_FRAME_UNEXPECTED: {closed}"
    );
}

/// A frame its stream may not carry is refused for its type however long it is declared, as
/// it is within the limit; only a frame the stream may carry is refused for being longer than
/// the proxy holds (RFC 9114 sections 6.2.1, 7.2.2, 7.2.4 and 7.2.5).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_frame_out_of_place_is_refused_for_its_type_however_long() {
    // H3_FRAME_UNEXPECTED, H3_EXCESSIVE_LOAD and H3_MISSING_SETTINGS (RFC 9114 section 8.1).
    const UNEXPECTED: u32 = 0x105;
    const EXCESSIVE_LOAD: u32 = 0x107;
    const MISSING_SETTINGS: u32 = 0x10a;
    let (_proxy, port) = h3_proxy(json!([{ "respond": { "body": "routed" } }]), json!({}));
    // Declared longer than the 32 KiB a request stream holds (limits.maxHeadBytes) and the
    // 1024 bytes the control stream holds.
    let long = |ty: u64| {
        let mut frame = Vec::new();
        varint(ty, &mut frame);
        varint(2 << 20, &mut frame);
        frame
    };
    // A request stream; the control stream's type with an empty SETTINGS frame; the type alone.
    let request = None;
    let control = Some(&[0x00, 0x04, 0x00][..]);
    let unsettled = Some(&[0x00][..]);
    let cases = [
        (request, 0x04, UNEXPECTED),         // SETTINGS, section 7.2.4
        (request, 0x05, UNEXPECTED),         // PUSH_PROMISE, section 7.2.5
        (control, 0x01, UNEXPECTED),         // HEADERS, section 7.2.2
        (control, 0x05, UNEXPECTED),         // PUSH_PROMISE, section 7.2.5
        (control, 0x04, UNEXPECTED),         // a second SETTINGS, section 7.2.4
        (unsettled, 0x01, MISSING_SETTINGS), // HEADERS ahead of SETTINGS, section 6.2.1
        (control, 0x07, EXCESSIVE_LOAD),     // GOAWAY, which the control stream carries
    ];
    for (opening, ty, code) in cases {
        let quic = client(false)
            .connect(port.addr, HOST)
            .unwrap()
            .await
            .unwrap();
        let (mut send, _recv) = match opening {
            Some(opening) => {
                let mut send = quic.open_uni().await.unwrap();
                send.write_all(opening).await.unwrap();
                (send, None)
            }
            None => {
                let (send, recv) = quic.open_bi().await.unwrap();
                (send, Some(recv))
            }
        };
        send.write_all(&long(ty)).await.unwrap();
        let closed = tokio::time::timeout(PATIENCE, quic.closed())
            .await
            .expect("closed");
        assert!(
            matches!(&closed, quinn_client::ConnectionError::ApplicationClosed(close) if close.error_code == code.into()),
            "frame type {ty:#x} after {opening:02x?} closes with {code:#x}: {closed}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn early_data_from_a_previous_hop_reaches_the_origin() {
    let origin =
        Origin::answering(|request| support::ok(request.header("early-data").unwrap_or("absent")));
    let (_proxy, port) = h3_proxy(json!([{ "proxy": origin.url() }]), json!({}));
    let quic = client(false)
        .connect(port.addr, HOST)
        .unwrap()
        .await
        .unwrap();
    let (mut send, _closed) = h3_over(quic).await;
    let target = format!("https://{HOST}:{}/", port.addr.port());
    // RFC 8470 section 5.1: an intermediary does not remove Early-Data.
    let get = request("GET", target)
        .header("early-data", "1")
        .body(())
        .unwrap();
    assert_eq!(exchange(&mut send, get).await.1, b"1");
}
