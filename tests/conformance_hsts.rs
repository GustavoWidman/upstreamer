//! HTTP Strict Transport Security (RFC 6797) through the binary over a socket: the evidence for
//! `docs/conformance/hsts.md`. Each test names the sections it holds the server to.

mod support;

use serde_json::{Value, json};
use std::io::{Read, Write};
use std::net::SocketAddr;
use support::clients::{Fetched, H2, H3, TlsStream, reserve_udp};
use support::{Client, Origin, Proxy, Reserved, ok};

const HOST: &str = "hsts.test";
const STS: &str = "strict-transport-security";
const YEAR: &str = "max-age=31536000";

/// An origin that answers `/sts` with a Strict-Transport-Security of its own, and anything
/// else with a plain 200.
fn origin() -> Origin {
    Origin::answering(|request| {
        if request.head.starts_with("GET /sts ") {
            b"HTTP/1.1 200 OK\r\nStrict-Transport-Security: max-age=0\r\n\
              Content-Length: 2\r\n\r\nok"
                .to_vec()
        } else {
            ok("ok")
        }
    })
}

/// The routes every site here serves: `/ok` answers 200 itself, `/step` and `/unset` set and
/// remove the field with a `headers` step, `/proxied` and `/sts` go to `origin`, and anything
/// else is 404.
fn routes(origin: &Origin) -> Value {
    json!([
        { "when": { "path": "/step" }, "headers": { "Strict-Transport-Security": "max-age=5" } },
        { "when": { "path": "/unset" }, "headers": { "Strict-Transport-Security": false } },
        { "when": { "path": ["/ok", "/step", "/unset"] }, "respond": { "status": 200, "body": "ok" } },
        { "when": { "path": ["/proxied", "/sts"] }, "proxy": origin.url() },
    ])
}

/// A TLS site for [`HOST`] on the default addresses, whose plain HTTP is redirected: plain
/// HTTP on `http`, HTTPS and HTTP/3 on `https`.
struct Redirected {
    http: Reserved,
    https: Reserved,
    _origin: Origin,
    _proxy: Proxy,
}

impl Redirected {
    fn start(tls: Value) -> Redirected {
        let origin = origin();
        let (http, https) = (Reserved::new(), reserve_udp());
        let mut tls_site = json!({
            "cert": "/nonexistent/fullchain.pem",
            "key": "/nonexistent/key.pem",
        });
        for (key, value) in tls.as_object().into_iter().flatten() {
            tls_site[key] = value.clone();
        }
        let sites = json!([{
            "name": "tls",
            "hosts": [HOST],
            "tls": tls_site,
            "routes": routes(&origin),
        }]);
        let top = json!({ "listen": { "http": [http.addr], "https": [https.addr] } });
        let proxy = Proxy::start_with(sites, top);
        Redirected {
            http,
            https,
            _origin: origin,
            _proxy: proxy,
        }
    }
}

/// Every value of the field lines named `name` (any case) in an HTTP/1.1 `head`.
fn values(head: &str, name: &str) -> Vec<String> {
    head.lines()
        .skip(1)
        .filter_map(|line| line.split_once(':'))
        .filter(|(field, _)| field.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.trim().to_owned())
        .collect()
}

/// The status line and fields of a `GET path` over HTTP/1.1 on TLS.
fn h1_tls_head(addr: SocketAddr, path: &str) -> String {
    let mut io = TlsStream::connect_blocking(addr, HOST, &[b"http/1.1"]);
    let request = format!("GET {path} HTTP/1.1\r\nHost: {HOST}\r\nConnection: close\r\n\r\n");
    io.write_all(request.as_bytes()).unwrap();
    io.flush().unwrap();
    let mut raw = Vec::new();
    let mut chunk = [0u8; 4096];
    while !raw.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = io.read(&mut chunk).unwrap();
        assert!(n > 0, "the connection closed inside the head");
        raw.extend_from_slice(&chunk[..n]);
    }
    String::from_utf8_lossy(&raw).into_owned()
}

fn status(head: &str) -> u16 {
    head.split(' ').nth(1).unwrap().parse().unwrap()
}

fn get(uri: String) -> http::Request<()> {
    http::Request::get(uri).body(()).unwrap()
}

fn fetched(response: &Fetched) -> (u16, Vec<String>) {
    let values = response.headers.get_all(STS).iter();
    let values = values.map(|v| v.to_str().unwrap().to_owned()).collect();
    (response.status, values)
}

/// For each path, its status and Strict-Transport-Security values over HTTP/1.1 on TLS, over
/// HTTP/2 and over HTTP/3.
async fn over_each_protocol(addr: SocketAddr, paths: &[&str]) -> Vec<[(u16, Vec<String>); 3]> {
    let mut h2 = H2::connect(addr, HOST).await.unwrap();
    let mut h3 = H3::connect(addr, HOST).await.unwrap();
    let mut all = Vec::new();
    for path in paths {
        let head = h1_tls_head(addr, path);
        let h1 = (status(&head), values(&head, STS));
        let h2 = fetched(&h2.fetch(get(h2.uri(path))).await.unwrap());
        let h3 = fetched(&h3.fetch(get(h3.uri(path))).await.unwrap());
        all.push([h1, h2, h3]);
    }
    all
}

/// RFC 6797 §7.1, §6.1: a site whose plain HTTP is redirected sends one Strict-Transport-
/// Security field, `max-age=31536000`, on every response over a secure transport: one it
/// answers itself, a 404 and one from an origin, over HTTP/1.1, HTTP/2 and HTTP/3 alike.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_redirected_site_sends_hsts_on_every_secure_response() {
    let site = Redirected::start(json!({}));
    let paths = ["/ok", "/missing", "/proxied"];
    let all = over_each_protocol(site.https.addr, &paths).await;
    for (path, protocols) in paths.iter().zip(all) {
        let expected = if *path == "/missing" { 404 } else { 200 };
        for (protocol, got) in ["HTTP/1.1", "HTTP/2", "HTTP/3"].iter().zip(protocols) {
            assert_eq!(
                got,
                (expected, vec![YEAR.to_owned()]),
                "{path} over {protocol}"
            );
        }
    }
}

/// RFC 6797 §7.2: the plain-HTTP redirect of the same site carries no Strict-Transport-
/// Security, which a browser would ignore there.
#[test]
fn the_plain_http_redirect_carries_no_hsts() {
    let site = Redirected::start(json!({}));
    let mut client = Client::connect(site.http.addr);
    let response = client.roundtrip(&format!("GET /ok HTTP/1.1\r\nHost: {HOST}\r\n\r\n"));
    assert_eq!(response.status, 308, "{}", response.head);
    assert_eq!(values(&response.head, STS), Vec::<String>::new());
}

/// A field from the origin is passed on as it came, alone; a `headers` step sets or removes
/// the field after both, over HTTP/1.1, HTTP/2 and HTTP/3 alike.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_origins_hsts_is_kept_and_a_headers_step_has_the_last_word() {
    let site = Redirected::start(json!({}));
    let paths = ["/sts", "/step", "/unset"];
    let all = over_each_protocol(site.https.addr, &paths).await;
    let expected = [vec!["max-age=0"], vec!["max-age=5"], vec![]];
    for ((path, protocols), expected) in paths.iter().zip(all).zip(expected) {
        for (protocol, got) in ["HTTP/1.1", "HTTP/2", "HTTP/3"].iter().zip(protocols) {
            assert_eq!(got.1, expected, "{path} over {protocol}");
        }
    }
}

/// The site's policy, as written, replaces the default.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_site_policy_is_sent_as_written() {
    let policy = json!({ "maxAge": 63072000, "includeSubDomains": true, "preload": true });
    let site = Redirected::start(json!({ "hsts": policy }));
    let [protocols] = &over_each_protocol(site.https.addr, &["/ok"]).await[..] else {
        unreachable!()
    };
    for got in protocols {
        assert_eq!(
            got.1,
            ["max-age=63072000; includeSubDomains; preload"],
            "{protocols:?}"
        );
    }
}

/// A TLS site that does not keep its names off plain HTTP (its own addresses, or
/// `redirectHttp: false`) sends no Strict-Transport-Security unless it sets `hsts`: a browser
/// holding the name to HTTPS would no longer reach a plain-HTTP service under it on another
/// port (RFC 6797 §8.3).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_site_without_the_redirect_sends_hsts_only_when_set() {
    let origin = origin();
    let port = reserve_udp();
    let site = |hsts: Value| {
        json!([{
            "name": "own",
            "hosts": [HOST],
            "listen": [port.addr],
            "tls": {
                "cert": "/nonexistent/fullchain.pem",
                "key": "/nonexistent/key.pem",
                "hsts": hsts,
            },
            "routes": routes(&origin),
        }])
    };
    let proxy = Proxy::start(site(Value::Null));
    let mut h2 = H2::connect(port.addr, HOST).await.unwrap();
    let response = h2.fetch(get(h2.uri("/ok"))).await.unwrap();
    assert_eq!(fetched(&response), (200, vec![]), "unset");
    drop(h2);
    proxy.rewrite(site(json!(true)));
    assert_eq!(proxy.reload(), "serving generation 2");
    let mut h2 = H2::connect(port.addr, HOST).await.unwrap();
    let response = h2.fetch(get(h2.uri("/ok"))).await.unwrap();
    assert_eq!(
        fetched(&response),
        (200, vec![YEAR.to_owned()]),
        "hsts: true"
    );
}

/// RFC 6797 §6.1.1: `maxAge: 0` is sent as `max-age=0`, which tells a browser to forget the
/// policy.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn max_age_zero_is_sent_to_end_a_policy() {
    let site = Redirected::start(json!({ "hsts": { "maxAge": 0 } }));
    let mut h2 = H2::connect(site.https.addr, HOST).await.unwrap();
    let response = h2.fetch(get(h2.uri("/ok"))).await.unwrap();
    assert_eq!(fetched(&response), (200, vec!["max-age=0".to_owned()]));
}
