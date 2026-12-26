//! upstreamer as a gateway between a client and an origin, held to what RFC 9110, RFC 9112,
//! RFC 9113 and RFC 9114 ask of an intermediary. Each test is the evidence for rows of
//! `docs/conformance/proxy.md`: one upstreamer process, origins that are threads in the test,
//! and clients that read what crossed the wire.

mod support;

use serde_json::{Value, json};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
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

/// RFC 9110 §5.1, §5.3, §11.6.2: fields the gateway does not know pass, as does
/// Authorization, and field lines of one name keep their order.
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
             \r\n",
        )
        .text();
    assert_eq!(values(&seen, "x-list"), ["1", "2"], "{seen}");
    assert_eq!(values(&seen, "x-unknown"), ["kept"], "{seen}");
    assert_eq!(values(&seen, "authorization"), ["Bearer abc.def"], "{seen}");
}

/// Fields that name the client's address, as a client could forge them. CF-Connecting-IP
/// comes twice.
const FORGED: [(&str, &str); 11] = [
    ("x-real-ip", "192.0.2.1"),
    ("cf-connecting-ip", "192.0.2.2"),
    ("cf-connecting-ip", "192.0.2.3"),
    ("true-client-ip", "192.0.2.4"),
    ("x-client-ip", "192.0.2.5"),
    ("client-ip", "192.0.2.6"),
    ("fastly-client-ip", "192.0.2.7"),
    ("x-cluster-client-ip", "192.0.2.8"),
    ("x-forwarded", "192.0.2.9"),
    ("forwarded-for", "192.0.2.10"),
    ("forwarded", "for=192.0.2.11;proto=https"),
];

/// The client address fields other than X-Real-IP and Forwarded.
const REPLACED: [&str; 8] = [
    "cf-connecting-ip",
    "true-client-ip",
    "x-client-ip",
    "client-ip",
    "fastly-client-ip",
    "x-cluster-client-ip",
    "x-forwarded",
    "forwarded-for",
];

/// The request head an HTTP/1.1 client sends for `/`, with `fields`.
fn request_with(fields: &[(&str, &str)]) -> String {
    let mut request = String::from("GET / HTTP/1.1\r\nHost: test\r\n");
    for (name, value) in fields {
        request.push_str(&format!("{name}: {value}\r\n"));
    }
    request + "\r\n"
}

/// What the origin read for a request carrying `fields`, sent over HTTP/1.1, HTTP/2 and
/// HTTP/3 in turn to a site whose only route is `proxy`.
async fn seen_over_each_protocol(proxy: Value, fields: &[(&str, &str)]) -> [String; 3] {
    let port = reserve_udp();
    let _tls = Proxy::start(tls_site(port.addr, json!([{ "proxy": proxy.clone() }])));
    let plain = Proxy::start(site(json!([{ "proxy": proxy }])));
    let over_h1 = plain.client().roundtrip(&request_with(fields)).text();
    let request = |uri: String| {
        let mut request = http::Request::get(uri);
        for (name, value) in fields {
            request = request.header(*name, *value);
        }
        request.body(()).unwrap()
    };
    let mut h2 = H2::connect(port.addr, HOST).await.unwrap();
    let over_h2 = h2.fetch(request(h2.uri("/"))).await.unwrap().text();
    let mut h3 = H3::connect(port.addr, HOST).await.unwrap();
    let over_h3 = h3.fetch(request(h3.uri("/"))).await.unwrap().text();
    [over_h1, over_h2, over_h3]
}

/// A client cannot choose the address an origin reads: X-Real-IP and every other client
/// address field it sends reach the origin as the client's address, one field each, and
/// RFC 7239 §4 lets the gateway remove Forwarded, which it does.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forged_client_address_fields_reach_the_origin_as_the_clients_address() {
    let origin = echo();
    let seen = seen_over_each_protocol(json!(origin.url()), &FORGED).await;
    for seen in &seen {
        assert_eq!(values(seen, "x-real-ip"), ["127.0.0.1"], "{seen}");
        for name in REPLACED {
            assert_eq!(values(seen, name), ["127.0.0.1"], "{name}:\n{seen}");
        }
        assert!(values(seen, "forwarded").is_empty(), "{seen}");
    }
}

/// Underscore spellings of the fields a proxy step writes. A server that hands fields to its
/// application as CGI variables reads `X_Forwarded_For` and `X-Forwarded-For` as one name.
const UNDERSCORED: [(&str, &str); 14] = [
    ("x_forwarded_for", "192.0.2.1"),
    ("x-forwarded_for", "192.0.2.2"),
    ("x_forwarded_proto", "https"),
    ("x_forwarded_host", "forged.example"),
    ("x_real_ip", "192.0.2.3"),
    ("cf_connecting_ip", "192.0.2.4"),
    ("true_client_ip", "192.0.2.5"),
    ("x_client_ip", "192.0.2.6"),
    ("client_ip", "192.0.2.7"),
    ("fastly_client_ip", "192.0.2.8"),
    ("x_cluster_client_ip", "192.0.2.9"),
    ("x_forwarded", "192.0.2.10"),
    ("forwarded_for", "192.0.2.11"),
    ("x_cluster-client_ip", "192.0.2.12"),
];

/// The class of CVE-2015-0219: an application that reads its fields as CGI variables
/// (`HTTP_X_FORWARDED_FOR`) cannot tell `X_Forwarded_For` from the X-Forwarded-For the
/// gateway wrote. An underscore spelling of a field the step writes does not reach the
/// origin, over any protocol; a field of another name passes with its underscores.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn underscore_spellings_of_forwarding_fields_do_not_reach_the_origin() {
    let origin = echo();
    let mut sent = UNDERSCORED.to_vec();
    sent.push(("x_trace_id", "kept"));
    let seen = seen_over_each_protocol(json!(origin.url()), &sent).await;
    for seen in &seen {
        for (name, _) in UNDERSCORED {
            assert!(values(seen, name).is_empty(), "{name}:\n{seen}");
        }
        assert_eq!(values(seen, "x_trace_id"), ["kept"], "{seen}");
        assert_eq!(values(seen, "x-forwarded-for"), ["127.0.0.1"], "{seen}");
        assert_eq!(values(seen, "x-real-ip"), ["127.0.0.1"], "{seen}");
    }
}

/// A spelling follows its field: with `clientAddressHeaders` off the client address fields
/// pass as the client sent them, underscored or not, and the X-Forwarded fields the step
/// still writes are still the only ones of their names.
#[test]
fn underscore_spellings_pass_with_the_fields_a_step_does_not_write() {
    let origin = echo();
    let proxy = Proxy::start(site(json!([{ "proxy": {
        "to": origin.url(),
        "clientAddressHeaders": false,
    } }])));
    let seen = proxy.client().roundtrip(&request_with(&UNDERSCORED)).text();
    for (name, value) in UNDERSCORED {
        let written = name.replace('_', "-").starts_with("x-forwarded-");
        let expected: &[&str] = if written { &[] } else { &[value] };
        assert_eq!(values(&seen, name), expected, "{name}:\n{seen}");
    }
}

/// X-Real-IP is always set; the other client address fields are replaced, never added.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_x_real_ip_is_added_to_a_request_without_client_address_fields() {
    let origin = echo();
    let seen = seen_over_each_protocol(json!(origin.url()), &[]).await;
    for seen in &seen {
        assert_eq!(values(seen, "x-real-ip"), ["127.0.0.1"], "{seen}");
        for name in REPLACED.into_iter().chain(["forwarded"]) {
            assert!(values(seen, name).is_empty(), "{name}:\n{seen}");
        }
    }
}

/// A client address field the step's `headers` names is left to that edit, which reads what
/// the client sent; the fields it does not name are still replaced.
#[test]
fn a_steps_headers_override_the_client_address_fields() {
    let origin = echo();
    let proxy = Proxy::start(site(json!([{ "proxy": {
        "to": origin.url(),
        "headers": {
            "X-Real-IP": "{peer_host}:{remote_port}",
            "cf-connecting-ip": "set",
            "True-Client-IP": null,
            "Forwarded": "for=edge",
            "X-Client-IP": "{header.x-client-ip}",
        },
    } }])));
    let seen = proxy.client().roundtrip(&request_with(&FORGED)).text();
    let port = values(&seen, "x-real-ip")[0]
        .strip_prefix("127.0.0.1:")
        .unwrap_or_else(|| panic!("{seen}"));
    assert!(port.parse::<u16>().is_ok(), "{seen}");
    assert_eq!(values(&seen, "cf-connecting-ip"), ["set"], "{seen}");
    assert!(values(&seen, "true-client-ip").is_empty(), "{seen}");
    assert_eq!(values(&seen, "forwarded"), ["for=edge"], "{seen}");
    assert_eq!(values(&seen, "x-client-ip"), ["192.0.2.5"], "{seen}");
    assert_eq!(values(&seen, "client-ip"), ["127.0.0.1"], "{seen}");
}

/// `clientAddressHeaders = false` leaves the client address fields as the client sent them
/// and adds no X-Real-IP; X-Forwarded-For is still the gateway's.
#[test]
fn client_address_headers_off_passes_the_clients_fields_unchanged() {
    let origin = echo();
    let proxy = Proxy::start(site(json!([{ "proxy": {
        "to": origin.url(),
        "clientAddressHeaders": false,
    } }])));
    let mut client = proxy.client();
    let seen = client.roundtrip(&request_with(&FORGED)).text();
    let mut forged: Vec<(&str, Vec<&str>)> = Vec::new();
    for (name, value) in FORGED {
        match forged.iter_mut().find(|(n, _)| *n == name) {
            Some((_, values)) => values.push(value),
            None => forged.push((name, vec![value])),
        }
    }
    for (name, sent) in forged {
        assert_eq!(values(&seen, name), sent, "{name}:\n{seen}");
    }
    assert_eq!(values(&seen, "x-forwarded-for"), ["127.0.0.1"], "{seen}");
    let seen = client.roundtrip(&request_with(&[])).text();
    assert!(values(&seen, "x-real-ip").is_empty(), "{seen}");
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
        Some(protocol) if protocol.to_ascii_lowercase().contains("h2c") => {
            b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\r\n"
                .to_vec()
        }
        _ => ok(&request.head),
    });
    let proxy = Proxy::start(site(json!([{ "proxy": origin.url() }])));
    for upgrade in [
        "h2c",
        "websocket, h2c",
        "h2c/2",
        "H2C-14",
        "websocket,h2c-17",
    ] {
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
#[cfg(any(target_os = "linux", target_os = "epitaph"))]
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

/// A 103 Early Hints with two Link fields (RFC 8297 section 2).
const HINTS: &[u8] = b"HTTP/1.1 103 Early Hints\r\n\
    Link: </style.css>; rel=preload; as=style\r\n\
    Link: </app.js>; rel=preload; as=script\r\n\r\n";

/// A 103 whose only Link is `</{name}>`.
fn hint(name: &str) -> Vec<u8> {
    format!("HTTP/1.1 103 Early Hints\r\nLink: </{name}>; rel=preload\r\n\r\n").into_bytes()
}

/// An origin that answers a request with a 103 for `name` and closes the connection, with
/// no final response.
fn hint_then_close(name: &'static str) -> Origin {
    Origin::start(move |stream, _| {
        let mut conn = Client::over(stream);
        if conn.request().is_some() {
            let _ = conn.send(&hint(name));
        }
    })
}

/// An origin that answers each request with `interim`, its 1xx heads, then 200 and `ok`.
fn hinting(interim: Vec<u8>) -> Origin {
    Origin::answering(move |_| [&interim[..], &ok("ok")].concat())
}

/// The proxy with one TLS site whose routes are `routes` then a step proxying to `origin`
/// with `earlyHints`, and more top-level keys from `top`.
fn hints_proxy(origin: &Origin, routes: Value, top: Value) -> (Proxy, Reserved) {
    let port = reserve_udp();
    let mut routes = routes.as_array().unwrap().clone();
    routes.push(json!({ "proxy": { "to": origin.url(), "earlyHints": true } }));
    let proxy = Proxy::start_with(tls_site(port.addr, Value::Array(routes)), top);
    (proxy, port)
}

/// The status and Link values of an interim response.
fn links(parts: &http::response::Parts) -> (u16, Vec<String>) {
    let links = parts.headers.get_all("link").iter();
    let links = links.map(|v| v.to_str().unwrap().to_owned()).collect();
    (parts.status.as_u16(), links)
}

/// A GET of `path` over HTTP/2 and over HTTP/3 to the proxy on `port`: for each, the interim
/// responses ahead of the final one, and the final one.
async fn interim_over_h2_and_h3(
    port: &Reserved,
    path: &str,
) -> [(Vec<http::response::Parts>, Fetched); 2] {
    let mut h2 = H2::connect(port.addr, HOST).await.unwrap();
    let mut early = Vec::new();
    let last = h2.fetch_interim(get(h2.uri(path)), |p| early.push(p)).await;
    let over_h2 = (early, last.unwrap());
    let mut h3 = H3::connect(port.addr, HOST).await.unwrap();
    let mut early = Vec::new();
    let last = h3.fetch_interim(get(h3.uri(path)), |p| early.push(p)).await;
    [over_h2, (early, last.unwrap())]
}

/// RFC 9110 §15.2 lets a gateway drop an origin's 1xx, and a step passes 103 Early Hints on
/// only when told to: by default neither an HTTP/2 nor an HTTP/3 client gets one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn early_hints_are_not_passed_on_by_default() {
    let origin = hinting(HINTS.to_vec());
    let (_proxy, port) = tls_proxy_to(&origin);
    for (early, last) in interim_over_h2_and_h3(&port, "/").await {
        assert!(early.is_empty(), "{early:?}");
        assert_eq!((last.status, last.text()), (200, "ok".into()));
    }
}

/// RFC 8297, RFC 9113 §8.1, RFC 9114 §4.1: a step with `earlyHints` passes the origin's 103
/// on to an HTTP/2 or HTTP/3 client as it arrives, Link fields and all, ahead of the final
/// response. The origin holds its 200 until the client has the 103, and says "late" when it
/// waited in vain.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_step_with_early_hints_passes_a_103_on_before_the_final_response() {
    let (go, wait) = mpsc::channel::<()>();
    let wait = Mutex::new(wait);
    let origin = Origin::start(move |stream, _| {
        let mut conn = Client::over(stream);
        while conn.request().is_some() {
            if conn.send(HINTS).is_err() {
                return;
            }
            let body = match wait.lock().unwrap().recv_timeout(PATIENCE) {
                Ok(()) => "ok",
                Err(_) => "late",
            };
            if conn.send(&ok(body)).is_err() {
                return;
            }
        }
    });
    let (_proxy, port) = hints_proxy(&origin, json!([]), json!({}));
    let hinted = |p: http::response::Parts| {
        go.send(()).unwrap();
        links(&p)
    };
    let both = [
        "</style.css>; rel=preload; as=style".to_owned(),
        "</app.js>; rel=preload; as=script".to_owned(),
    ];

    let mut h2 = H2::connect(port.addr, HOST).await.unwrap();
    let mut early = Vec::new();
    let last = h2.fetch_interim(get(h2.uri("/")), |p| early.push(hinted(p)));
    let last = last.await.unwrap();
    assert_eq!(early, [(103, both.to_vec())], "HTTP/2");
    assert_eq!((last.status, last.text()), (200, "ok".into()), "HTTP/2");

    let mut h3 = H3::connect(port.addr, HOST).await.unwrap();
    let mut early = Vec::new();
    let last = h3.fetch_interim(get(h3.uri("/")), |p| early.push(hinted(p)));
    let last = last.await.unwrap();
    assert_eq!(early, [(103, both.to_vec())], "HTTP/3");
    assert_eq!((last.status, last.text()), (200, "ok".into()), "HTTP/3");
}

/// RFC 8297 §3: some HTTP/1.1 clients mishandle 1xx, and browsers act on early hints over
/// HTTP/2 and HTTP/3 only, so an HTTP/1.1 client gets the final response alone.
#[test]
fn an_http11_client_gets_no_103() {
    let origin = hinting(HINTS.to_vec());
    let route = json!([{ "proxy": { "to": origin.url(), "earlyHints": true } }]);
    let proxy = Proxy::start(site(route));
    let mut client = proxy.client();
    let response = client.get("/");
    assert_eq!(response.status, 200, "{}", response.head);
    assert_eq!(response.text(), "ok");
    let next = client.get("/");
    assert_eq!(
        (next.status, next.text()),
        (200, "ok".into()),
        "{}",
        next.head
    );
}

/// RFC 9113 §8.2.2, RFC 9114 §4.2: a 103 passed on loses the fields for one hop, as a final
/// response does. The HTTP/2 client resets a stream whose HEADERS carry one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_103_passed_on_loses_the_fields_for_one_hop() {
    let origin = hinting(
        b"HTTP/1.1 103 Early Hints\r\n\
        Connection: X-Hop\r\n\
        X-Hop: for this hop\r\n\
        Keep-Alive: timeout=5\r\n\
        Proxy-Connection: keep-alive\r\n\
        Upgrade: h2c\r\n\
        Link: </style.css>; rel=preload\r\n\r\n"
            .to_vec(),
    );
    let (_proxy, port) = hints_proxy(&origin, json!([]), json!({}));
    for (early, last) in interim_over_h2_and_h3(&port, "/").await {
        let [hint] = &early[..] else {
            panic!("one 103: {early:?}");
        };
        assert_eq!(links(hint), (103, vec!["</style.css>; rel=preload".into()]));
        for gone in HOP_FIELDS {
            assert!(!hint.headers.contains_key(gone), "{gone}: {hint:?}");
        }
        assert_eq!((last.status, last.text()), (200, "ok".into()));
    }
}

/// A request passes on at most eight 103s, each with a field section (RFC 9113 §6.5.2) no
/// larger than `limits.maxHeadBytes`. The rest are dropped and counted on the origin.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_passes_on_eight_103s_each_within_max_head_bytes() {
    // 150 fields take 1.3 KiB on the wire, and a field section of 150 times 37 bytes.
    let large: String = (0..150).map(|i| format!("x{i:03}: v\r\n")).collect();
    let mut interim = format!("HTTP/1.1 103 Early Hints\r\n{large}\r\n").into_bytes();
    for i in 0..10 {
        interim.extend_from_slice(&hint(&format!("{i}.css")));
    }
    let origin = hinting(interim);
    let scrape = json!([{ "name": "scrape", "when": { "path": "/metrics" }, "metrics": {} }]);
    let top = json!({ "limits": { "maxHeadBytes": 4096 } });
    let (_proxy, port) = hints_proxy(&origin, scrape, top);
    let eight: Vec<_> = (0..8)
        .map(|i| (103, vec![format!("</{i}.css>; rel=preload")]))
        .collect();
    for (early, last) in interim_over_h2_and_h3(&port, "/").await {
        assert_eq!(early.iter().map(links).collect::<Vec<_>>(), eight);
        assert_eq!((last.status, last.text()), (200, "ok".into()));
    }
    // A request is counted once its response is sent, which its client may see first.
    let label = format!("origin=\"{}\"", origin.addr);
    let mut h2 = H2::connect(port.addr, HOST).await.unwrap();
    let started = Instant::now();
    let dropped = loop {
        let metrics = h2.fetch(get(h2.uri("/metrics"))).await.unwrap().text();
        let dropped = metrics
            .lines()
            .filter(|l| l.starts_with("upstreamer_upstream_early_hints_dropped_total{"))
            .find(|l| l.contains(&label))
            .and_then(|l| l.rsplit(' ').next()?.parse::<u64>().ok());
        if dropped == Some(6) || started.elapsed() > PATIENCE {
            break dropped;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    assert_eq!(
        dropped,
        Some(6),
        "the large 103 and the two past the eighth, of two requests"
    );
}

/// An origin's bytes past its final response are not a response: a 103 there reaches no
/// client.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_103_after_the_final_response_is_dropped() {
    let origin = Origin::answering(|_| [hint("early.css"), ok("ok"), hint("late.css")].concat());
    let (_proxy, port) = hints_proxy(&origin, json!([]), json!({}));
    for (early, last) in interim_over_h2_and_h3(&port, "/").await {
        let early: Vec<_> = early.iter().map(links).collect();
        assert_eq!(early, [(103, vec!["</early.css>; rel=preload".into()])]);
        assert_eq!((last.status, last.text()), (200, "ok".into()));
    }
}

/// Site headers, a `headers` step and compression edit the final response only: a 103 goes
/// on as the origin sent it, but for the fields for one hop.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_steps_that_edit_a_response_leave_its_103s_alone() {
    let page = "<p>the same paragraph, again</p>\n".repeat(200);
    let origin = Origin::answering({
        let page = page.clone();
        move |_| {
            let last = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\r\n{page}",
                page.len()
            );
            [&hint("style.css")[..], last.as_bytes()].concat()
        }
    });
    let port = reserve_udp();
    let mut sites = tls_site(
        port.addr,
        json!([
            { "encode": ["gzip"] },
            { "headers": { "X-Step": "step" } },
            { "proxy": { "to": origin.url(), "earlyHints": true } },
        ]),
    );
    sites[0]["headers"] = json!({ "X-Site": "site" });
    let _proxy = Proxy::start(sites);
    let mut h2 = H2::connect(port.addr, HOST).await.unwrap();
    let request = http::Request::get(h2.uri("/"))
        .header("accept-encoding", "gzip")
        .body(())
        .unwrap();
    let mut early = Vec::new();
    let last = h2.fetch_interim(request, |p| early.push(p)).await.unwrap();
    let [hint] = &early[..] else {
        panic!("one 103: {early:?}");
    };
    let names: Vec<&str> = hint.headers.keys().map(http::HeaderName::as_str).collect();
    assert_eq!(names, ["link"], "{hint:?}");
    assert_eq!(header_values(&last, "x-site"), ["site"]);
    assert_eq!(header_values(&last, "x-step"), ["step"]);
    assert_eq!(header_values(&last, "content-encoding"), ["gzip"]);
}

/// An error route answers with a final response only. The 103 the failed step passed on
/// stays with the client, and a 103 from the error route's own origin goes no further.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_error_route_answers_after_the_103_of_the_step_that_failed() {
    let failing = hint_then_close("first.css");
    let error_pages = Origin::answering(|_| [hint("error.css"), ok("error page")].concat());
    let port = reserve_udp();
    let mut sites = tls_site(
        port.addr,
        json!([{ "proxy": { "to": failing.url(), "earlyHints": true } }]),
    );
    sites[0]["errors"] = json!([{
        "status": [502],
        "routes": [{ "proxy": { "to": error_pages.url(), "earlyHints": true } }],
    }]);
    let _proxy = Proxy::start(sites);
    let mut h2 = H2::connect(port.addr, HOST).await.unwrap();
    let mut early = Vec::new();
    let last = h2.fetch_interim(get(h2.uri("/")), |p| early.push(links(&p)));
    let last = last.await.unwrap();
    assert_eq!(early, [(103, vec!["</first.css>; rel=preload".into()])]);
    assert_eq!((last.status, last.text()), (200, "error page".into()));
}

/// A client holds the hints of the origin that sent them, so a request that passed a 103 on
/// is not moved to another origin when that one fails: the failure is answered. A request
/// that passed none moves as before.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_that_passed_a_103_on_stays_on_its_origin() {
    let failing = hint_then_close("failing.css");
    let answering = Origin::answering(|_| [hint("answering.css"), ok("answered")].concat());
    let port = reserve_udp();
    let proxy = json!({ "to": [failing.url(), answering.url()], "retries": 1, "earlyHints": true });
    let _proxy = Proxy::start(tls_site(port.addr, json!([{ "proxy": proxy }])));
    let mut h2 = H2::connect(port.addr, HOST).await.unwrap();
    let mut outcomes = Vec::new();
    for _ in 0..2 {
        let mut early = Vec::new();
        let last = h2.fetch_interim(get(h2.uri("/")), |p| early.push(links(&p)));
        let last = last.await.unwrap();
        outcomes.push((early, last.status));
    }
    outcomes.sort();
    let hinted = |name: &str| vec![(103, vec![format!("</{name}>; rel=preload")])];
    assert_eq!(
        outcomes,
        [(hinted("answering.css"), 200), (hinted("failing.css"), 502)],
        "round robin starts one request on each origin"
    );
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
