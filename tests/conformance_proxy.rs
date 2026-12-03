//! upstreamer as a gateway between a client and an origin, held to what RFC 9110, RFC 9112,
//! RFC 9113 and RFC 9114 ask of an intermediary. Each test is the evidence for rows of
//! `docs/conformance/proxy.md`: one upstreamer process, origins that are threads in the test,
//! and clients that read what crossed the wire.

mod support;

use serde_json::{Value, json};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use support::clients::{Fetched, H2, H3, reserve_udp};
use support::{Client, Origin, PATIENCE, Proxy, Reserved, closed_addr, ok, site};

const HOST: &str = "conformance.test";

/// An origin that answers each request with the head it received.
fn echo() -> Origin {
    Origin::answering(|request| ok(&request.head))
}

/// Every value of the field lines named `name` (any case) in `head`, in order.
fn values<'a>(head: &'a str, name: &str) -> Vec<&'a str> {
    head.lines()
        .skip(1)
        .filter_map(|line| line.split_once(':'))
        .filter(|(field, _)| field.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.trim())
        .collect()
}

/// Every value of `name` in an HTTP/2 or HTTP/3 response, in order.
fn header_values<'a>(fetched: &'a Fetched, name: &str) -> Vec<&'a str> {
    fetched
        .headers
        .get_all(name)
        .iter()
        .map(|v| v.to_str().unwrap())
        .collect()
}

/// A TLS site for [`HOST`] on `port`, served over HTTP/1.1, HTTP/2 and HTTP/3. Its certificate
/// files do not exist, so it answers with a self-signed certificate.
fn tls_site(port: SocketAddr, routes: Value) -> Value {
    json!([{
        "name": "tls",
        "hosts": [HOST],
        "listen": [port],
        "tls": {
            "cert": "/nonexistent/fullchain.pem",
            "key": "/nonexistent/key.pem",
            "redirectHttp": false,
            "http3": true,
        },
        "routes": routes,
    }])
}

/// The proxy with one TLS site proxying to `origin`, and the port it serves it on.
fn tls_proxy_to(origin: &Origin) -> (Proxy, Reserved) {
    let port = reserve_udp();
    let proxy = Proxy::start(tls_site(port.addr, json!([{ "proxy": origin.url() }])));
    (proxy, port)
}

fn get(uri: String) -> http::Request<()> {
    http::Request::get(uri).body(()).unwrap()
}

/// RFC 9110 §7.6.1: the Connection field and every field it names stay on the client's
/// connection, as do the fields known to be for one hop: Keep-Alive, TE, Upgrade (no upgrade
/// was asked for) and Proxy-Connection. Transfer-Encoding is this hop's framing, which the
/// gateway writes itself. Host stays though Connection names it: every HTTP/1.1 request needs
/// one (RFC 9112 §3.2).
#[test]
fn fields_for_one_hop_do_not_reach_the_origin() {
    let origin = echo();
    let proxy = Proxy::start(site(json!([{ "proxy": origin.url() }])));
    let mut client = proxy.client();
    let seen = client
        .roundtrip(
            "POST /form HTTP/1.1\r\n\
             Host: test\r\n\
             Connection: keep-alive, X-Hop, Host, TE\r\n\
             X-Hop: for this hop\r\n\
             Keep-Alive: timeout=5\r\n\
             TE: trailers\r\n\
             Upgrade: h2c\r\n\
             Proxy-Connection: keep-alive\r\n\
             Transfer-Encoding: chunked\r\n\
             \r\n\
             4\r\nbody\r\n0\r\n\r\n",
        )
        .text();
    for gone in [
        "connection",
        "x-hop",
        "keep-alive",
        "te",
        "upgrade",
        "proxy-connection",
    ] {
        assert!(values(&seen, gone).is_empty(), "{gone}:\n{seen}");
    }
    assert_eq!(values(&seen, "transfer-encoding"), ["chunked"], "{seen}");
    assert_eq!(values(&seen, "host"), ["test"], "{seen}");
}

/// RFC 9110 §5.1, §5.3, §11.6.2: fields the gateway does not know pass, as do Authorization
/// and Forwarded (RFC 7239 lets a proxy keep or drop it), and field lines of one name keep
/// their order.
#[test]
fn end_to_end_request_fields_pass_in_order() {
    let origin = echo();
    let proxy = Proxy::start(site(json!([{ "proxy": origin.url() }])));
    let mut client = proxy.client();
    let seen = client
        .roundtrip(
            "GET /fields HTTP/1.1\r\n\
             Host: test\r\n\
             X-List: 1\r\n\
             X-Unknown: kept\r\n\
             X-List: 2\r\n\
             Authorization: Bearer abc.def\r\n\
             Forwarded: for=192.0.2.60;proto=http\r\n\
             \r\n",
        )
        .text();
    assert_eq!(values(&seen, "x-list"), ["1", "2"], "{seen}");
    assert_eq!(values(&seen, "x-unknown"), ["kept"], "{seen}");
    assert_eq!(values(&seen, "authorization"), ["Bearer abc.def"], "{seen}");
    assert_eq!(
        values(&seen, "forwarded"),
        ["for=192.0.2.60;proto=http"],
        "{seen}"
    );
}

/// An origin's answer that carries fields for its own hop: the Connection it names, the
/// fields known to be for one hop, and end-to-end fields that must pass unchanged.
const HOP_RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\n\
    Connection: X-Hop\r\n\
    X-Hop: for this hop\r\n\
    Keep-Alive: timeout=5, max=100\r\n\
    Proxy-Connection: keep-alive\r\n\
    Upgrade: h2c\r\n\
    X-Kept: yes\r\n\
    Set-Cookie: a=1\r\n\
    Set-Cookie: b=2\r\n\
    WWW-Authenticate: Basic realm=\"conformance\"\r\n\
    Allow: GET, POST\r\n\
    Content-Length: 2\r\n\
    \r\n\
    ok";

const HOP_FIELDS: [&str; 5] = [
    "connection",
    "x-hop",
    "keep-alive",
    "proxy-connection",
    "upgrade",
];

/// RFC 9110 §7.6.1 toward the client, over HTTP/1.1: what the origin's Connection names and
/// the fields for one hop stay behind; Set-Cookie lines keep their order (§5.3), and
/// WWW-Authenticate (§11.6.1) and Allow (§10.2.1) pass unchanged.
#[test]
fn fields_for_one_hop_do_not_reach_the_client() {
    let origin = Origin::answering(|_| HOP_RESPONSE.to_vec());
    let proxy = Proxy::start(site(json!([{ "proxy": origin.url() }])));
    let mut client = proxy.client();
    let response = client.get("/");
    let head = &response.head;
    for gone in HOP_FIELDS {
        assert!(values(head, gone).is_empty(), "{gone}:\n{head}");
    }
    assert_eq!(values(head, "x-kept"), ["yes"]);
    assert_eq!(values(head, "set-cookie"), ["a=1", "b=2"]);
    assert_eq!(
        values(head, "www-authenticate"),
        ["Basic realm=\"conformance\""]
    );
    assert_eq!(values(head, "allow"), ["GET, POST"]);
    assert_eq!(response.text(), "ok");
}

/// The same answer to HTTP/2 and HTTP/3 clients, where connection-specific fields would make
/// the response malformed (RFC 9113 §8.2.2, RFC 9114 §4.2).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fields_for_one_hop_do_not_reach_http2_and_http3_clients() {
    let origin = Origin::answering(|_| HOP_RESPONSE.to_vec());
    let (_proxy, port) = tls_proxy_to(&origin);
    let mut h2 = H2::connect(port.addr, HOST).await.unwrap();
    let over_h2 = h2.fetch(get(h2.uri("/"))).await.unwrap();
    let mut h3 = H3::connect(port.addr, HOST).await.unwrap();
    let over_h3 = h3.fetch(get(h3.uri("/"))).await.unwrap();
    for response in [over_h2, over_h3] {
        for gone in HOP_FIELDS {
            assert!(
                header_values(&response, gone).is_empty(),
                "{gone}: {response:?}"
            );
        }
        assert_eq!(header_values(&response, "set-cookie"), ["a=1", "b=2"]);
        assert_eq!(header_values(&response, "x-kept"), ["yes"]);
        assert_eq!(response.text(), "ok");
    }
}

/// RFC 9110 §7.6.3: a gateway adds Via to each request it forwards, after any the client
/// sent, naming the protocol the client spoke (the name omitted for HTTP) and a pseudonym, not
/// its host. Responses get none, which the RFC leaves to a gateway.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn via_names_the_protocol_the_client_spoke() {
    let origin = echo();
    let (_tls, port) = tls_proxy_to(&origin);
    let plain = Proxy::start(site(json!([{ "proxy": origin.url() }])));

    let mut client = plain.client();
    let response = client.roundtrip("GET / HTTP/1.1\r\nHost: test\r\nVia: 1.1 cdn.example\r\n\r\n");
    assert_eq!(
        values(&response.text(), "via"),
        ["1.1 cdn.example", "1.1 upstreamer"]
    );
    assert!(
        values(&response.head, "via").is_empty(),
        "{}",
        response.head
    );
    let mut old = plain.client();
    let response = old.roundtrip("GET / HTTP/1.0\r\nHost: test\r\n\r\n");
    assert_eq!(values(&response.text(), "via"), ["1.0 upstreamer"]);

    let mut h2 = H2::connect(port.addr, HOST).await.unwrap();
    let response = h2.fetch(get(h2.uri("/"))).await.unwrap();
    assert_eq!(values(&response.text(), "via"), ["2 upstreamer"]);
    assert!(header_values(&response, "via").is_empty());
    let mut h3 = H3::connect(port.addr, HOST).await.unwrap();
    let response = h3.fetch(get(h3.uri("/"))).await.unwrap();
    assert_eq!(values(&response.text(), "via"), ["3 upstreamer"]);
}

/// RFC 9112 §3.2.2: a request in absolute-form is routed by its target's authority, which
/// replaces the Host the client sent, and the origin gets the origin-form of the target.
#[test]
fn an_absolute_form_target_replaces_the_host() {
    let origin = echo();
    let proxy = Proxy::start(site(json!([{ "proxy": origin.url() }])));
    let mut client = proxy.client();
    let seen = client
        .roundtrip("GET http://other.example:8080/a/b?q=1 HTTP/1.1\r\nHost: wrong.example\r\n\r\n")
        .text();
    assert_eq!(seen.lines().next(), Some("GET /a/b?q=1 HTTP/1.1"));
    assert_eq!(values(&seen, "host"), ["other.example:8080"]);
}

/// RFC 9113 §8.3.1 and RFC 9114 §4.3.1: an HTTP/1.1 origin gets a Host made from
/// `:authority`. RFC 9113 §8.2.3: cookie crumbs are joined with `; ` into one field. RFC 9112
/// §2.3: the origin is spoken to in HTTP/1.1 whatever the client spoke.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http2_and_http3_requests_reach_an_http11_origin_with_host_and_one_cookie() {
    let origin = echo();
    let (_proxy, port) = tls_proxy_to(&origin);
    let with_crumbs = |uri: String| {
        http::Request::get(uri)
            .header("cookie", "a=1")
            .header("accept", "*/*")
            .header("cookie", "b=2")
            .body(())
            .unwrap()
    };
    let mut h2 = H2::connect(port.addr, HOST).await.unwrap();
    let over_h2 = h2.fetch(with_crumbs(h2.uri("/x"))).await.unwrap().text();
    let mut h3 = H3::connect(port.addr, HOST).await.unwrap();
    let over_h3 = h3.fetch(with_crumbs(h3.uri("/x"))).await.unwrap().text();
    let authority = format!("{HOST}:{}", port.addr.port());
    for (seen, host) in [(&over_h2, HOST), (&over_h3, authority.as_str())] {
        assert_eq!(seen.lines().next(), Some("GET /x HTTP/1.1"), "{seen}");
        assert_eq!(values(seen, "host"), [host], "{seen}");
        assert_eq!(values(seen, "cookie"), ["a=1; b=2"], "{seen}");
    }
}

/// RFC 9113 §8.3.1: a request whose Host names another authority than `:authority` is
/// malformed, and the gateway refuses it rather than choose one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_http2_request_whose_host_disagrees_with_its_authority_is_refused() {
    let origin = echo();
    let (_proxy, port) = tls_proxy_to(&origin);
    let mut h2 = H2::connect(port.addr, HOST).await.unwrap();
    let request = http::Request::get(h2.uri("/"))
        .header("host", "elsewhere.example")
        .body(())
        .unwrap();
    assert_eq!(h2.fetch(request).await.unwrap().status, 400);
    assert_eq!(origin.connections(), 0);
}

/// RFC 9112 §3.2: the gateway, a client to the origin, sends Host in every HTTP/1.1 request,
/// empty when the request named no authority, as an HTTP/1.0 request without Host does.
#[test]
fn an_http10_request_without_a_host_reaches_the_origin_with_one() {
    let origin = echo();
    let proxy = Proxy::start(site(json!([{ "proxy": origin.url() }])));
    let mut client = proxy.client();
    let seen = client.roundtrip("GET /old HTTP/1.0\r\n\r\n").text();
    assert_eq!(seen.lines().next(), Some("GET /old HTTP/1.1"), "{seen}");
    assert_eq!(values(&seen, "host"), [""], "{seen}");
}

/// RFC 9110 §7.8: an Upgrade in an HTTP/1.0 request is ignored, so the origin is not asked
/// to switch: neither Upgrade nor `Connection: upgrade` reaches it.
#[test]
fn an_upgrade_in_an_http10_request_is_ignored() {
    let origin = echo();
    let proxy = Proxy::start(site(json!([{ "proxy": origin.url() }])));
    let mut client = proxy.client();
    let seen = client
        .roundtrip(
            "GET /ws HTTP/1.0\r\nHost: test\r\nConnection: upgrade\r\nUpgrade: websocket\r\n\r\n",
        )
        .text();
    assert!(values(&seen, "upgrade").is_empty(), "{seen}");
    assert!(values(&seen, "connection").is_empty(), "{seen}");
}

/// RFC 9113 §3.1 retires the "h2c" upgrade token. An origin that switched to it would carry
/// the client's HTTP/2 requests on the tunnel, past the routes that chose the origin ("h2c
/// smuggling"), so the gateway does not ask: the request reaches the origin as an ordinary
/// one, without Upgrade or `Connection: upgrade`, and is answered as one.
#[test]
fn an_upgrade_to_h2c_is_not_forwarded() {
    let origin = Origin::answering(|request| match request.header("upgrade") {
        Some(protocol) if protocol.eq_ignore_ascii_case("h2c") => {
            b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\r\n"
                .to_vec()
        }
        _ => ok(&request.head),
    });
    let proxy = Proxy::start(site(json!([{ "proxy": origin.url() }])));
    for upgrade in ["h2c", "websocket, h2c"] {
        let mut client = proxy.client();
        let response = client.roundtrip(&format!(
            "GET / HTTP/1.1\r\nHost: test\r\nConnection: Upgrade\r\nUpgrade: {upgrade}\r\n\
             HTTP2-Settings: AAMAAABkAARAAAAAAAIAAAAA\r\n\r\n"
        ));
        assert_eq!(response.status, 200, "{upgrade}: {}", response.head);
        let seen = response.text();
        assert!(values(&seen, "upgrade").is_empty(), "{upgrade}: {seen}");
        assert!(values(&seen, "connection").is_empty(), "{upgrade}: {seen}");
    }
}

/// RFC 9112 §6.3: a body ends where its Content-Length says. Bytes an origin sends past it are
/// not part of the response: they reach no client, and the connection that carried them is
/// not used again, where they would read as the next answer.
#[test]
fn bytes_past_an_origins_content_length_are_not_forwarded() {
    let origin = Origin::answering(|_| {
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok\
          HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\nsmuggled"
            .to_vec()
    });
    let proxy = Proxy::start_with(
        site(json!([{ "proxy": origin.url() }])),
        json!({ "workers": 1 }),
    );
    let mut client = proxy.client();
    assert_eq!(client.get("/1").text(), "ok");
    assert_eq!(client.get("/2").text(), "ok");
    assert_eq!(
        origin.connections(),
        2,
        "the connection with extra bytes was closed"
    );
}

/// RFC 9112 §2.3: an intermediary sends its own HTTP version. An origin that answers in
/// HTTP/1.0 reaches the client as HTTP/1.1, and an HTTP/1.0 client's request reaches the
/// origin as HTTP/1.1.
#[test]
fn the_gateway_speaks_its_own_http_version_both_ways() {
    let origin = Origin::answering(|request| {
        let line = request.line().to_owned();
        format!(
            "HTTP/1.0 200 OK\r\nContent-Length: {}\r\n\r\n{line}",
            line.len()
        )
        .into_bytes()
    });
    let proxy = Proxy::start(site(json!([{ "proxy": origin.url() }])));
    let mut client = proxy.client();
    let response = client.roundtrip("GET /v HTTP/1.0\r\nHost: test\r\n\r\n");
    assert!(
        response.head.starts_with("HTTP/1.1 200 OK\r\n"),
        "{}",
        response.head
    );
    assert_eq!(response.text(), "GET /v HTTP/1.1");
}

/// RFC 9110 §15.6.3: an invalid response from the origin is answered 502. RFC 9112 §6.3: a
/// response whose framing is invalid (Content-Length with Transfer-Encoding, Content-Lengths
/// that differ, one that is not a number) is discarded and the connection closed. RFC 9112
/// §5.2: a response with obs-fold may be discarded for a 502. A field name followed by
/// whitespace before its colon is refused the same way, and so is a 101 the client did not
/// ask for (RFC 9110 §7.8).
#[test]
fn an_invalid_response_is_answered_502() {
    let origin = Origin::answering(|request| {
        let path = request.line().split(' ').nth(1).unwrap().to_owned();
        let head: &[u8] = match path.as_str() {
            "/both" => b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n",
            "/lengths" => b"HTTP/1.1 200 OK\r\nContent-Length: 2, 3\r\n\r\n",
            "/letters" => b"HTTP/1.1 200 OK\r\nContent-Length: two\r\n\r\n",
            "/fold" => b"HTTP/1.1 200 OK\r\nX-A: 1\r\n folded\r\nContent-Length: 2\r\n\r\n",
            "/space" => b"HTTP/1.1 200 OK\r\nX-A : 1\r\nContent-Length: 2\r\n\r\n",
            "/switch" => b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
            _ => b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n",
        };
        [head, b"ok"].concat()
    });
    let proxy = Proxy::start(site(json!([{ "proxy": origin.url() }])));
    let mut client = proxy.client();
    for path in [
        "/both", "/lengths", "/letters", "/fold", "/space", "/switch",
    ] {
        let response = client.get(path);
        assert_eq!(response.status, 502, "{path}: {}", response.head);
    }
    assert_eq!(
        client.get("/fine").status,
        200,
        "the client's connection goes on"
    );
}

/// RFC 9110 §15.6.5: an origin that does not take the connection in time is answered 504.
/// A listener whose accept queue is full drops further connection attempts on Linux, so a
/// dial to it never completes.
#[cfg(target_os = "linux")]
#[test]
fn an_origin_that_does_not_take_the_connection_in_time_is_answered_504() {
    use socket2::{Domain, Socket, Type};
    use std::net::TcpStream;
    let listener = Socket::new(Domain::IPV4, Type::STREAM, None).unwrap();
    let any: SocketAddr = "127.0.0.1:0".parse().unwrap();
    listener.bind(&any.into()).unwrap();
    listener.listen(0).unwrap();
    let addr = listener.local_addr().unwrap().as_socket().unwrap();
    let _queued: Vec<TcpStream> = (0..2)
        .filter_map(|_| TcpStream::connect_timeout(&addr, Duration::from_millis(200)).ok())
        .collect();
    let proxy = Proxy::start(site(json!([{ "proxy": {
        "to": format!("http://{addr}"),
        "timeouts": { "dial": "500ms" },
    } }])));
    let mut client = proxy.client();
    let started = Instant::now();
    let response = client.get("/");
    let waited = started.elapsed();
    assert_eq!(response.status, 504, "{}", response.head);
    assert!(
        waited >= Duration::from_millis(450) && waited < PATIENCE,
        "after the 500 ms dial timeout: {waited:?}"
    );
    drop(listener);
}

/// RFC 9110 §15.6.3: an origin that refuses the connection is answered 502.
#[test]
fn an_origin_that_refuses_the_connection_is_answered_502() {
    let proxy = Proxy::start(site(
        json!([{ "proxy": format!("http://{}", closed_addr()) }]),
    ));
    assert_eq!(proxy.client().get("/").status, 502);
}

/// RFC 9110 §9.2.2: a request that is not idempotent is never sent twice. A POST without a
/// body on a pooled connection the origin closed after reading it fails with 502 rather than
/// going out again on a fresh connection, though nothing of it would need replaying.
#[test]
fn a_post_without_a_body_is_not_retried_on_a_fresh_connection() {
    let posts = Arc::new(AtomicUsize::new(0));
    let origin = Origin::start({
        let posts = posts.clone();
        move |stream, index| {
            let mut conn = Client::over(stream);
            while let Some(request) = conn.request() {
                if request.line().starts_with("POST ") {
                    posts.fetch_add(1, Ordering::SeqCst);
                    if index == 0 {
                        return;
                    }
                }
                if conn.send(&ok("fine")).is_err() {
                    return;
                }
            }
        }
    });
    let proxy = Proxy::start_with(
        site(json!([{ "proxy": origin.url() }])),
        json!({ "workers": 1 }),
    );
    let mut client = proxy.client();
    assert_eq!(client.get("/warm").status, 200);
    let response =
        client.roundtrip("POST /pay HTTP/1.1\r\nHost: test\r\nContent-Length: 0\r\n\r\n");
    assert_eq!(response.status, 502, "{}", response.head);
    assert_eq!(posts.load(Ordering::SeqCst), 1, "the POST went out once");
    assert_eq!(
        origin.connections(),
        1,
        "no fresh connection was dialled for it"
    );
}

/// RFC 9110 §9.2.2 across a pool: a POST that failed on one origin, body or not, does not move
/// to another. Round robin sends every other request to the origin that fails.
#[test]
fn a_post_without_a_body_does_not_move_to_another_origin() {
    let seen = Arc::new(AtomicUsize::new(0));
    let failing = Origin::start({
        let seen = seen.clone();
        move |stream, _| {
            let mut conn = Client::over(stream);
            if conn.request().is_some() {
                seen.fetch_add(1, Ordering::SeqCst);
            }
        }
    });
    let answering = Origin::answering({
        let seen = seen.clone();
        move |_| {
            seen.fetch_add(1, Ordering::SeqCst);
            ok("fine")
        }
    });
    let proxy = Proxy::start_with(
        site(json!([{ "proxy": {
            "to": [failing.url(), answering.url()],
            "retries": 3,
        } }])),
        json!({ "workers": 1 }),
    );
    let mut client = proxy.client();
    let statuses: Vec<u16> = (0..4)
        .map(|_| {
            client
                .roundtrip("POST /pay HTTP/1.1\r\nHost: test\r\nContent-Length: 0\r\n\r\n")
                .status
        })
        .collect();
    assert!(
        statuses.contains(&502),
        "the failing origin was picked: {statuses:?}"
    );
    assert_eq!(
        seen.load(Ordering::SeqCst),
        4,
        "each POST reached one origin once"
    );
}

/// RFC 9112 §6.3 and RFC 9110 §8.6: a body that ends before its Content-Length, or a chunked
/// body cut before its last chunk, is incomplete. The gateway does not present it as complete:
/// an HTTP/1.1 client sees the connection close short of the length, or without the last
/// chunk; an HTTP/2 client sees the stream reset, never ended.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_body_cut_short_by_the_origin_is_not_presented_as_complete() {
    let origin = Origin::start(|stream, _| {
        let mut conn = Client::over(stream);
        let Some(request) = conn.request() else {
            return;
        };
        let cut: &[u8] = match request.line() {
            "GET /chunked HTTP/1.1" => {
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n"
            }
            _ => b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nhello",
        };
        let _ = conn.send(cut);
    });
    let (_tls, port) = tls_proxy_to(&origin);
    let plain = Proxy::start(site(json!([{ "proxy": origin.url() }])));

    let mut client = plain.client();
    client
        .send(b"GET /length HTTP/1.1\r\nHost: test\r\n\r\n")
        .unwrap();
    let head = client.head().unwrap();
    assert_eq!(values(&head, "content-length"), ["10"], "{head}");
    assert_eq!(client.rest(), b"hello", "five bytes, then the close");

    let mut client = plain.client();
    client
        .send(b"GET /chunked HTTP/1.1\r\nHost: test\r\n\r\n")
        .unwrap();
    let head = client.head().unwrap();
    assert_eq!(values(&head, "transfer-encoding"), ["chunked"], "{head}");
    assert_eq!(
        String::from_utf8_lossy(&client.rest()),
        "5\r\nhello\r\n",
        "no last chunk, then the close"
    );

    let mut h2 = H2::connect(port.addr, HOST).await.unwrap();
    let cut = h2.fetch(get(h2.uri("/length"))).await;
    assert!(cut.is_err(), "the stream is reset: {cut:?}");
}

/// RFC 9110 §9.3.6, for the tunnel an upgrade opens: when one side closes, what it sent
/// still reaches the other side, and then both connections close.
#[test]
fn a_tunnel_delivers_what_a_side_sent_before_it_closed() {
    let origin = Origin::start(|stream, _| {
        let mut conn = Client::over(stream);
        if conn.request().is_none() {
            return;
        }
        let _ = conn.send(
            b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: x-test\r\n\r\n",
        );
        let got = conn.bytes(2);
        let mut reply = got;
        reply.extend_from_slice(b" bye");
        let _ = conn.send(&reply);
    });
    let proxy = Proxy::start(site(json!([{ "proxy": origin.url() }])));
    let mut client = proxy.client();
    client
        .send(b"GET /t HTTP/1.1\r\nHost: test\r\nConnection: Upgrade\r\nUpgrade: x-test\r\n\r\n")
        .unwrap();
    let head = client.head().unwrap();
    assert!(head.starts_with("HTTP/1.1 101 "), "{head}");
    client.send(b"hi").unwrap();
    assert_eq!(
        client.rest(),
        b"hi bye",
        "the origin's last bytes, then the close"
    );
}

/// RFC 9110 §7.6: an intermediary forwards a message to itself only when it is protected from
/// an infinite loop. Each pass adds a Via field line, so a request that keeps coming back
/// crosses the field limit (100 by default) and is refused with 431, which travels back out.
#[test]
fn a_proxy_that_forwards_to_itself_ends_the_loop() {
    let proxy = Proxy::start(site(json!([{ "respond": { "body": "not yet" } }])));
    proxy.rewrite(site(json!([{ "proxy": format!("http://{}", proxy.addr) }])));
    proxy.reload();
    let mut client = proxy.client();
    let started = Instant::now();
    let response = client.get("/loop");
    assert_eq!(response.status, 431, "{}", response.head);
    assert!(started.elapsed() < PATIENCE);
}

/// RFC 9110 §15.2 lets a gateway, an origin server to its clients, drop the 1xx answers of
/// the origins behind it: a 103 Early Hints is not forwarded, and the final answer is.
#[test]
fn an_origins_early_hints_are_not_forwarded() {
    let origin = Origin::answering(|_| {
        b"HTTP/1.1 103 Early Hints\r\nLink: </style.css>; rel=preload\r\n\r\n\
          HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
            .to_vec()
    });
    let proxy = Proxy::start(site(json!([{ "proxy": origin.url() }])));
    let mut client = proxy.client();
    let response = client.get("/");
    assert_eq!(response.status, 200, "{}", response.head);
    assert_eq!(response.text(), "ok");
}

/// RFC 9110 §7.7: content with a `no-transform` cache directive is not transformed; the
/// compression a site turns on leaves it alone.
#[test]
fn a_response_marked_no_transform_is_not_compressed() {
    let page = "<p>the same paragraph, again</p>\n".repeat(200);
    let origin = Origin::answering({
        let page = page.clone();
        move |request| {
            let directive = match request.line() {
                "GET /fixed HTTP/1.1" => "Cache-Control: no-transform\r\n",
                _ => "",
            };
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n{directive}Content-Length: {}\r\n\r\n{page}",
                page.len()
            )
            .into_bytes()
        }
    });
    let proxy = Proxy::start(site(json!([
        { "encode": ["gzip"] },
        { "proxy": origin.url() },
    ])));
    let mut client = proxy.client();
    let request =
        |path: &str| format!("GET {path} HTTP/1.1\r\nHost: test\r\nAccept-Encoding: gzip\r\n\r\n");
    let compressed = client.roundtrip(&request("/page"));
    assert_eq!(compressed.header("content-encoding"), Some("gzip"));
    let fixed = client.roundtrip(&request("/fixed"));
    assert_eq!(fixed.header("content-encoding"), None, "{}", fixed.head);
    assert_eq!(fixed.text(), page);
}
