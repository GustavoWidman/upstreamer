//! The response cache (`proxy.cache`) through the real binary: what is answered from a stored
//! response, what reaches the origin, and what neither may do.

mod support;

use serde_json::{Value, json};
use std::io::Write;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use support::clients::{H2, H3, reserve_udp};
use support::{Client, Origin, Proxy, Request, Reserved, Response, payload, site};

const HOST: &str = "cache.test";

/// An origin that notes the requests it gets.
struct Noting {
    origin: Origin,
    seen: Arc<Mutex<Vec<Request>>>,
}

impl Noting {
    fn answering(answer: impl Fn(&Request) -> Vec<u8> + Send + Sync + 'static) -> Noting {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let origin = Origin::answering({
            let seen = seen.clone();
            move |request| {
                seen.lock().unwrap().push(request.clone());
                answer(request)
            }
        });
        Noting { origin, seen }
    }

    /// One that answers with these lines, and with the number of the request as the body.
    fn numbering(lines: &'static str) -> Noting {
        let count = Arc::new(Mutex::new(0));
        Noting::answering(move |_| {
            let mut count = count.lock().unwrap();
            *count += 1;
            ok(lines, count.to_string())
        })
    }

    fn count(&self) -> usize {
        self.seen.lock().unwrap().len()
    }

    /// A proxy with one cached step to this origin.
    fn cached(&self, cache: Value) -> Proxy {
        Proxy::start(site(self.routes(cache)))
    }

    fn routes(&self, cache: Value) -> Value {
        json!([{ "proxy": { "to": self.origin.url(), "cache": cache } }])
    }
}

/// A 200 with `lines` (each without its line end, separated by `\n`) and a Content-Length.
fn ok(lines: &str, body: impl AsRef<[u8]>) -> Vec<u8> {
    answer("200 OK", lines, body)
}

fn answer(status: &str, lines: &str, body: impl AsRef<[u8]>) -> Vec<u8> {
    let body = body.as_ref();
    let mut out = format!("HTTP/1.1 {status}\r\n");
    for line in lines.lines() {
        out.push_str(line);
        out.push_str("\r\n");
    }
    out.push_str(&format!("Content-Length: {}\r\n\r\n", body.len()));
    let mut out = out.into_bytes();
    out.extend_from_slice(body);
    out
}

fn chunked(lines: &str, body: &[u8]) -> Vec<u8> {
    let mut out = format!("HTTP/1.1 200 OK\r\n{lines}\r\nTransfer-Encoding: chunked\r\n\r\n");
    out = out.replace("\r\n\r\nTransfer", "\r\nTransfer");
    let mut out = out.into_bytes();
    for piece in body.chunks(10_000) {
        write!(out, "{:x}\r\n", piece.len()).unwrap();
        out.extend_from_slice(piece);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"0\r\n\r\n");
    out
}

fn get(proxy: &Proxy, path: &str, lines: &str) -> Response {
    ask(proxy, "GET", path, lines)
}

/// One request on a connection of its own.
fn ask(proxy: &Proxy, method: &str, path: &str, lines: &str) -> Response {
    let lines: String = lines.lines().map(|line| format!("{line}\r\n")).collect();
    let host = match lines.starts_with("Host:") {
        true => "",
        false => "Host: test\r\n",
    };
    proxy
        .client()
        .roundtrip(&format!("{method} {path} HTTP/1.1\r\n{host}{lines}\r\n"))
}

/// The proxy serving one cached site over HTTPS and HTTP/3.
fn tls_proxy(routes: Value) -> (Proxy, Reserved) {
    let port = reserve_udp();
    let sites = json!([{
        "name": HOST,
        "hosts": [HOST],
        "listen": [port.addr],
        "tls": {
            "cert": "/nonexistent/cache.crt",
            "key": "/nonexistent/cache.key",
            "redirectHttp": false,
            "http3": true,
        },
        "routes": routes,
    }]);
    (Proxy::start(sites), port)
}

// ---- Hits and misses ----

#[test]
fn a_stored_response_answers_every_core_without_the_origin() {
    let origin =
        Noting::answering(|_| ok("Cache-Control: max-age=60\nETag: \"a\"\nX-A: b", "page"));
    let proxy = origin.cached(json!(true));
    let first = get(&proxy, "/a?b=c", "");
    assert_eq!((first.status, &*first.text()), (200, "page"));
    assert_eq!(first.header("age"), None);
    for _ in 0..16 {
        let mut client = proxy.client();
        for _ in 0..2 {
            let hit = client.get("/a?b=c");
            assert_eq!((hit.status, &*hit.text()), (200, "page"));
            assert_eq!(hit.header("etag"), Some("\"a\""));
            assert_eq!(hit.header("x-a"), Some("b"));
            assert_eq!(hit.header("content-length"), Some("4"));
            assert_eq!(hit.header("date"), first.header("date"));
            let age: u32 = hit.header("age").expect("an age").parse().unwrap();
            assert!(age < 20);
        }
    }
    assert_eq!(origin.count(), 1);
    assert_eq!(get(&proxy, "/a?b=d", "").status, 200);
    assert_eq!(origin.count(), 2, "another URL");
}

/// Bodies on both sides of the sizes at which something changes, with their length declared
/// and without.
#[test]
fn bodies_of_every_size_come_back_whole() {
    let bodies = [0, 1, 1000, 65_535, 65_536, 65_537, 300_000, 3_000_000].map(payload);
    let bodies = Arc::new(bodies);
    let origin = Noting::answering({
        let bodies = bodies.clone();
        move |request| {
            let path = request.line().split(' ').nth(1).unwrap();
            let body = &bodies[path[2..].parse::<usize>().unwrap()];
            match &path[..2] {
                "/l" => ok("Cache-Control: max-age=60", body),
                _ => chunked("Cache-Control: max-age=60", body),
            }
        }
    });
    let proxy = origin.cached(json!(true));
    let mut old = proxy.client();
    for kind in ["l", "c"] {
        for (i, body) in bodies.iter().enumerate() {
            let before = origin.count();
            let path = format!("/{kind}{i}");
            for _ in 0..3 {
                let response = old.get(&path);
                assert!(response.body == *body, "{path}");
            }
            let mut last = proxy.client();
            last.send(format!("GET {path} HTTP/1.0\r\nHost: test\r\n\r\n").as_bytes())
                .unwrap();
            let head = last.head().unwrap();
            assert!(support::header(&head, "transfer-encoding").is_none());
            assert!(last.rest() == *body, "{path} over HTTP/1.0");
            assert_eq!(origin.count() - before, 1, "{path}");
        }
    }
    // A miss over HTTP/1.0 is stored like any other.
    let fresh = "/c4?old";
    let origin = Noting::answering(|_| chunked("Cache-Control: max-age=60", &payload(90_000)));
    let proxy = origin.cached(json!(true));
    let mut client = proxy.client();
    client
        .send(format!("GET {fresh} HTTP/1.0\r\nHost: test\r\n\r\n").as_bytes())
        .unwrap();
    client.head().unwrap();
    assert!(client.rest() == payload(90_000));
    assert!(proxy.client().get(fresh).body == payload(90_000));
    assert_eq!(origin.count(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn responses_are_stored_and_served_over_http2_and_http3() {
    let origin = Noting::answering(|request| {
        let body = payload(if request.line().contains("large") {
            2_000_000
        } else {
            500
        });
        match request.line().contains("chunked") {
            true => chunked("Cache-Control: max-age=60", &body),
            false => ok("Cache-Control: max-age=60", &body),
        }
    });
    let (_proxy, port) = tls_proxy(origin.routes(json!(true)));
    let mut h2 = H2::connect(port.addr, HOST).await.unwrap();
    let mut h3 = H3::connect(port.addr, HOST).await.unwrap();
    for path in ["/small", "/large", "/small-chunked", "/large-chunked"] {
        let body = payload(if path.contains("large") {
            2_000_000
        } else {
            500
        });
        let before = origin.count();
        for round in 0..3 {
            let request = || http::Request::get("x").body(()).unwrap();
            let (mut a, mut b) = (request(), request());
            *a.uri_mut() = h2.uri(path).parse().unwrap();
            *b.uri_mut() = h3.uri(path).parse().unwrap();
            for reply in [h2.fetch(a).await.unwrap(), h3.fetch(b).await.unwrap()] {
                assert_eq!(reply.status, 200);
                assert!(reply.body == body, "{path} {round}");
                assert_eq!(reply.headers.contains_key("age"), round > 0);
                if round > 0 {
                    assert_eq!(reply.headers["content-length"], body.len().to_string());
                }
            }
        }
        // The two clients name the host differently, with and without its port.
        assert_eq!(origin.count() - before, 2, "{path}");
    }
}

#[test]
fn what_may_not_be_stored_reaches_the_origin_each_time() {
    let fresh = "Cache-Control: max-age=60";
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("/says-nothing", ok("ETag: \"a\"", "x")),
        ("/no-store", ok("Cache-Control: no-store, max-age=60", "x")),
        ("/private", ok("Cache-Control: private, max-age=60", "x")),
        ("/cookie", ok(&format!("{fresh}\nSet-Cookie: a=b"), "x")),
        ("/vary-all", ok(&format!("{fresh}\nVary: *"), "x")),
        ("/server-error", answer("500 Oops", fresh, "x")),
        ("/forbidden", answer("403 Forbidden", fresh, "x")),
        ("/expired", ok("Expires: 0", "x")),
        ("/too-large", ok(fresh, payload(100_001))),
        ("/too-large-chunked", chunked(fresh, &payload(100_001))),
    ];
    let cases = Arc::new(cases);
    let origin = Noting::answering({
        let cases = cases.clone();
        move |request| {
            let case = cases.iter().find(|(path, _)| request.line().contains(path));
            case.unwrap().1.clone()
        }
    });
    let proxy = origin.cached(json!({ "maxObject": 100_000 }));
    for (path, answer) in cases.iter().rev() {
        let before = origin.count();
        for _ in 0..3 {
            let response = get(&proxy, path, "");
            assert_eq!(response.header("age"), None, "{path}");
            let whole = answer.ends_with(&response.body) || path.contains("chunked");
            assert!(whole && !response.body.is_empty(), "{path}");
        }
        assert_eq!(origin.count() - before, 3, "{path}");
    }
}

/// An origin that answers each connection's requests with `sends`, then closes it.
fn closing(sends: impl Fn() -> Vec<Vec<u8>> + Send + Sync + 'static) -> Origin {
    Origin::start(move |stream, _| {
        let mut conn = Client::over(stream);
        if conn.request().is_some() {
            for piece in sends() {
                let _ = conn.send(&piece);
                std::thread::sleep(Duration::from_millis(20));
            }
        }
    })
}

#[test]
fn a_body_that_the_origin_cut_short_or_ends_by_closing_is_not_stored() {
    for (head, body) in [
        ("Content-Length: 10\r\n", &b"half"[..]),
        ("Transfer-Encoding: chunked\r\n", b"4\r\nhalf\r\n"),
        ("Connection: close\r\n", b"whole?"),
    ] {
        let start = format!("HTTP/1.1 200 OK\r\nCache-Control: max-age=60\r\n{head}\r\n");
        let origin = closing(move || vec![start.clone().into_bytes(), body.to_vec()]);
        let routes = json!([{ "proxy": { "to": origin.url(), "cache": true } }]);
        let proxy = Proxy::start(site(routes));
        for asked in 1..=3 {
            let mut client = proxy.client();
            client
                .send(b"GET / HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n")
                .unwrap();
            let head = client.head().unwrap();
            assert!(head.starts_with("HTTP/1.1 200"), "{head}");
            assert_eq!(support::header(&head, "age"), None);
            client.rest();
            assert_eq!(origin.connections(), asked, "{head}");
        }
    }
}

#[test]
fn ttl_covers_what_the_origin_leaves_open() {
    let origin = Noting::answering(|request| {
        let line = request.line();
        let status = ["200", "301", "404", "410"]
            .iter()
            .find(|s| line.contains(**s));
        let lines = if line.contains("stated") {
            "Cache-Control: max-age=0"
        } else {
            ""
        };
        answer(&format!("{} X", status.unwrap()), lines, "x")
    });
    let common = origin.cached(json!({ "ttl": "1m" }));
    let by_status = origin.cached(json!({ "ttl": { "404": "1m" } }));
    for (proxy, path, asked) in [
        (&common, "/200", 1),
        (&common, "/301", 1),
        (&common, "/404", 2),
        (&common, "/200/stated", 2),
        (&by_status, "/200", 2),
        (&by_status, "/404", 1),
    ] {
        let before = origin.count();
        get(proxy, path, "");
        get(proxy, path, "");
        assert_eq!(origin.count() - before, asked, "{path}");
    }
}

#[test]
fn the_origins_word_to_the_cache_stays_there() {
    let origin = Noting::numbering("X-Accel-Expires: 60\nCache-Control: max-age=0");
    let proxy = origin.cached(json!(true));
    for _ in 0..3 {
        let response = get(&proxy, "/", "");
        assert_eq!(response.text(), "1");
        assert_eq!(response.header("x-accel-expires"), None);
        assert_eq!(response.header("cache-control"), Some("max-age=0"));
    }
    let refused = Noting::numbering("X-Accel-Expires: 0");
    let proxy = refused.cached(json!(true));
    get(&proxy, "/", "");
    assert_eq!(get(&proxy, "/", "").header("x-accel-expires"), None);
    assert_eq!(refused.count(), 2);
}
