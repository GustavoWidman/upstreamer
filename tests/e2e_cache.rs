//! The response cache (`proxy.cache`) through the real binary: what is answered from a stored
//! response, what reaches the origin, and what neither may do.

mod support;

use serde_json::{Value, json};
use std::io::Write;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use support::clients::{H2, H3, reserve_udp};
use support::{Client, Origin, Proxy, Request, Reserved, Response, eventually, payload, site};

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

    fn last(&self) -> Request {
        self.seen.lock().unwrap().last().expect("a request").clone()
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

// ---- Conditions, ranges and HEAD ----

const MODIFIED: &str = "Wed, 21 Oct 2015 07:28:00 GMT";

#[test]
fn a_stored_200_answers_conditions_and_ranges() {
    let origin = Noting::answering(|request| {
        let lines = format!(
            "Cache-Control: max-age=60\nETag: \"a\"\nLast-Modified: {MODIFIED}\nContent-Type: a/b"
        );
        match request.line().contains("missing") {
            true => answer("404 Not Found", &lines, "nothing"),
            false => ok(&lines, "0123456789"),
        }
    });
    let proxy = origin.cached(json!(true));
    get(&proxy, "/", "");
    get(&proxy, "/missing", "");
    let since = format!("If-Modified-Since: {MODIFIED}");
    let range = |etag: &str| format!("Range: bytes=2-4\nIf-Range: {etag}");
    let cases = [
        ("GET", "If-None-Match: \"a\"", 304, ""),
        ("GET", "If-None-Match: W/\"a\", \"b\"", 304, ""),
        ("GET", "If-None-Match: \"b\"", 200, "0123456789"),
        ("GET", &since, 304, ""),
        (
            "GET",
            "If-Modified-Since: Wed, 21 Oct 2015 07:27:59 GMT",
            200,
            "0123456789",
        ),
        ("GET", "Range: bytes=2-4", 206, "234"),
        ("GET", "Range: bytes=-3", 206, "789"),
        ("GET", "Range: bytes=0-1,3-4", 200, "0123456789"),
        ("GET", "Range: bytes=10-", 416, ""),
        ("GET", &range("\"a\""), 206, "234"),
        ("GET", &range("\"b\""), 200, "0123456789"),
        ("GET", "Range: bytes=2-4\nIf-None-Match: \"a\"", 304, ""),
        ("HEAD", "", 200, ""),
        ("HEAD", "Range: bytes=2-4", 200, ""),
        ("HEAD", "If-None-Match: \"a\"", 304, ""),
    ];
    for (method, lines, status, body) in cases {
        let mut client = proxy.client();
        client
            .send(format!("{method} / HTTP/1.1\r\nHost: test\r\n").as_bytes())
            .unwrap();
        for line in lines.lines() {
            client.send(format!("{line}\r\n").as_bytes()).unwrap();
        }
        client.send(b"\r\n").unwrap();
        let response = client.response(method == "HEAD").unwrap();
        assert_eq!(response.status, status, "{method} {lines}");
        assert!(response.header("age").is_some() || status == 416, "{lines}");
        assert!(response.header("date").is_some(), "{lines}");
        match status {
            304 => {
                assert_eq!(response.header("etag"), Some("\"a\""));
                assert_eq!(response.header("content-type"), None);
            }
            416 => assert_eq!(response.header("content-range"), Some("bytes */10")),
            _ => assert_eq!(response.text(), body, "{lines}"),
        }
        if method == "HEAD" && status == 200 {
            assert_eq!(response.header("content-length"), Some("10"));
        }
        // The connection is still in step.
        assert_eq!(client.get("/").text(), "0123456789");
    }
    assert_eq!(
        get(&proxy, "/", "Range: bytes=2-4").header("content-range"),
        Some("bytes 2-4/10")
    );
    for lines in ["If-None-Match: \"a\"", "Range: bytes=2-4", &since] {
        let response = get(&proxy, "/missing", lines);
        assert_eq!((response.status, &*response.text()), (404, "nothing"));
    }
    assert_eq!(origin.count(), 2);
    // These ask for more than a cache can say.
    for lines in [
        "If-Match: \"a\"",
        "If-Unmodified-Since: Wed, 21 Oct 2015 07:28:00 GMT",
    ] {
        get(&proxy, "/", lines);
        let (name, value) = lines.split_once(": ").unwrap();
        assert_eq!(origin.last().header(name), Some(value));
    }
    assert_eq!(origin.count(), 4);
}

/// Without a Last-Modified, a date is compared with that of the response (RFC 9111 §4.3.2).
#[test]
fn a_response_without_dates_is_dated_when_it_comes() {
    let origin = Noting::numbering("Cache-Control: max-age=60");
    let proxy = origin.cached(json!(true));
    get(&proxy, "/", "");
    let hit = get(&proxy, "/", "");
    let date = hit.header("date").expect("a date");
    let again = get(&proxy, "/", &format!("If-Modified-Since: {date}"));
    assert_eq!(again.status, 304);
    let before = get(&proxy, "/", &format!("If-Modified-Since: {MODIFIED}"));
    assert_eq!(before.text(), "1");
    assert_eq!(origin.count(), 1);
}

#[test]
fn a_miss_asks_for_the_whole_response_whatever_the_clients_conditions() {
    let origin =
        Noting::answering(|_| ok("Cache-Control: max-age=60\nETag: \"a\"", payload(100_000)));
    let proxy = origin.cached(json!(true));
    let response = get(&proxy, "/", "If-None-Match: \"a\"");
    assert_eq!((response.status, response.body.len()), (304, 0));
    assert_eq!(origin.last().header("if-none-match"), None);
    // Stored although no client has read it.
    eventually("the response is stored", || {
        get(&proxy, "/", "").header("age").is_some()
    });
    assert!(get(&proxy, "/", "").body == payload(100_000));
    let changed = get(&proxy, "/?other", "If-None-Match: \"b\"");
    assert_eq!((changed.status, changed.body.len()), (200, 100_000));
}

/// What is not stored may come in part, so the origin gets the client's own request.
#[test]
fn heads_and_ranges_that_miss_go_to_the_origin_as_they_came() {
    let origin = Noting::answering(|request| {
        let fresh = "Cache-Control: max-age=60\nETag: \"a\"";
        match (request.line().starts_with("HEAD"), request.header("range")) {
            (true, _) => format!(
                "HTTP/1.1 200 OK\r\n{}\r\nContent-Length: 4\r\n\r\n",
                fresh.replace('\n', "\r\n")
            )
            .into_bytes(),
            (_, Some(_)) => answer(
                "206 Partial Content",
                &format!("{fresh}\nContent-Range: bytes 1-2/4"),
                "ag",
            ),
            _ => ok(fresh, "page"),
        }
    });
    let proxy = origin.cached(json!(true));
    for asked in [1, 2] {
        let mut client = proxy.client();
        client
            .send(b"HEAD / HTTP/1.1\r\nHost: test\r\n\r\n")
            .unwrap();
        assert_eq!(
            client.response(true).unwrap().header("content-length"),
            Some("4")
        );
        assert_eq!(origin.count(), asked);
    }
    for asked in [3, 4] {
        let part = get(&proxy, "/", "Range: bytes=1-2");
        assert_eq!((part.status, &*part.text()), (206, "ag"));
        assert_eq!(origin.count(), asked);
    }
    assert_eq!(get(&proxy, "/", "").text(), "page");
    assert_eq!(get(&proxy, "/", "").text(), "page");
    assert_eq!(origin.count(), 5);
}

#[tokio::test(flavor = "multi_thread")]
async fn conditions_ranges_and_heads_over_http2_and_http3() {
    let origin = Noting::answering(|_| ok("Cache-Control: max-age=60\nETag: \"a\"", "0123456789"));
    let (_proxy, port) = tls_proxy(origin.routes(json!(true)));
    let mut h2 = H2::connect(port.addr, HOST).await.unwrap();
    let mut h3 = H3::connect(port.addr, HOST).await.unwrap();
    for round in 0..2 {
        for (method, name, value, status, body) in [
            ("GET", "if-none-match", "\"a\"", 304, ""),
            ("GET", "x-none", "", 200, "0123456789"),
            ("GET", "range", "bytes=1-2", 206, "12"),
            ("GET", "range", "bytes=20-", 416, ""),
            ("HEAD", "x-none", "", 200, ""),
        ] {
            let request = |uri: String| {
                let request = http::Request::builder().method(method).uri(uri);
                request.header(name, value).body(()).unwrap()
            };
            let a = h2.fetch(request(h2.uri("/"))).await.unwrap();
            let b = h3.fetch(request(h3.uri("/"))).await.unwrap();
            for reply in [a, b] {
                assert_eq!(reply.status, status, "{method} {name} {round}");
                if status != 416 {
                    assert_eq!(String::from_utf8_lossy(&reply.body), body);
                }
                if method == "HEAD" {
                    assert_eq!(reply.headers["content-length"], "10");
                }
            }
        }
    }
    assert_eq!(origin.count(), 2, "one for each spelling of the host");
}

// ---- What else a response depends on ----

#[test]
fn vary_keeps_the_answers_to_other_values_apart() {
    let origin = Noting::answering(|request| {
        let body = request.header("x-a").unwrap_or("none");
        ok("Cache-Control: max-age=60\nVary: X-A", body)
    });
    let proxy = origin.cached(json!(true));
    for _ in 0..2 {
        for (lines, body) in [
            ("X-A: 1", "1"),
            ("X-A: 2", "2"),
            ("", "none"),
            ("X-B: 1", "none"),
        ] {
            assert_eq!(get(&proxy, "/", lines).text(), body);
        }
    }
    assert_eq!(origin.count(), 3);
}

#[test]
fn accept_encoding_is_reduced_to_what_origins_know() {
    let origin = Noting::answering(|request| {
        let accepted = request.header("accept-encoding").unwrap_or("none");
        ok("Cache-Control: max-age=60\nVary: Accept-Encoding", accepted)
    });
    let proxy = origin.cached(json!(true));
    let body = |lines| get(&proxy, "/", lines).text();
    let both = body("Accept-Encoding: gzip, br");
    assert_eq!(body("Accept-Encoding: br;q=1.0, junk, gzip"), both);
    assert_eq!(body("Accept-Encoding: other, gzip;q=0.5, br;q=0.1"), both);
    assert_eq!(origin.count(), 1);
    assert_eq!(body("Accept-Encoding: gzip"), "gzip");
    assert_eq!(body(""), "none");
    assert_eq!(origin.count(), 3);
    // A client that refuses the unencoded form gets the origin's answer to its own list.
    for asked in [4, 5] {
        assert_eq!(
            body("Accept-Encoding: other, identity;q=0"),
            "other, identity;q=0"
        );
        assert_eq!(origin.count(), asked);
    }
}

#[test]
fn authorization_reads_and_stores_only_what_the_origin_shares() {
    let origin = Noting::answering(|request| {
        let line = request.line();
        let lines = match line {
            _ if line.contains("public") => "Cache-Control: public, max-age=60",
            _ if line.contains("plain") => "Cache-Control: max-age=60",
            _ => "",
        };
        ok(lines, request.header("authorization").unwrap_or("nobody"))
    });
    let proxy = origin.cached(json!({ "ttl": "1m" }));
    let (a, b) = ("Authorization: a", "Authorization: b");
    // What a request with credentials got is for its owner.
    for path in ["/plain", "/silent"] {
        for (lines, body) in [(a, "a"), (b, "b"), ("", "nobody"), ("", "nobody"), (a, "a")] {
            assert_eq!(get(&proxy, path, lines).text(), body, "{path}");
        }
    }
    assert_eq!(origin.count(), 8);
    for lines in [a, b, ""] {
        assert_eq!(get(&proxy, "/public", lines).text(), "a");
    }
    assert_eq!(origin.count(), 9);
}

#[test]
fn by_adds_to_what_a_response_depends_on() {
    let origin = Noting::numbering("Cache-Control: max-age=60");
    let proxy = origin.cached(json!({ "by": ["{header.X-Country}"] }));
    let body = |path, lines| get(&proxy, path, lines).text();
    assert_eq!(body("/", "X-Country: br"), "1");
    assert_eq!(body("/", "X-Country: pt"), "2");
    assert_eq!(body("/", ""), "3");
    assert_eq!(body("/", "X-Country: br"), "1");
    assert_eq!(body("/?a", "X-Country: br"), "4");
}

/// The host goes upstream with its port, and an origin may put it in links.
#[test]
fn hosts_with_other_ports_are_other_urls() {
    let origin = Noting::answering(|request| {
        ok("Cache-Control: max-age=60", request.header("host").unwrap())
    });
    let proxy = origin.cached(json!(true));
    for _ in 0..2 {
        for host in ["test", "test:81", "test:82", "TEST"] {
            let response = get(&proxy, "/", &format!("Host: {host}"));
            assert_eq!(response.text(), host);
        }
    }
    assert_eq!(origin.count(), 4);
}

#[test]
fn steps_that_send_other_requests_for_one_url_share_nothing() {
    let origin = Noting::answering(|request| {
        ok(
            "Cache-Control: max-age=60",
            request.header("x-tenant").unwrap_or("none"),
        )
    });
    let step = |ops: Value| json!({ "to": origin.origin.url(), "cache": true, "headers": ops });
    let proxy = Proxy::start(site(json!([
        { "when": { "header": { "X-Pick": "a" } }, "proxy": step(json!({ "X-Tenant": "a" })) },
        { "when": { "header": { "X-Pick": "b" } }, "proxy": step(json!({ "X-Tenant": "b" })) },
        { "when": { "header": { "X-Pick": "c" } }, "proxy": step(json!({ "X-Tenant": "{header.X-Of}" })) },
        { "proxy": { "to": origin.origin.url(), "cache": true } },
    ])));
    for _ in 0..2 {
        for (lines, body) in [
            ("X-Pick: a", "a"),
            ("X-Pick: b", "b"),
            ("X-Pick: c\nX-Of: 1", "1"),
            ("X-Pick: c\nX-Of: 2", "2"),
            ("", "none"),
        ] {
            assert_eq!(get(&proxy, "/", lines).text(), body);
        }
    }
    assert_eq!(origin.count(), 5);
}

/// The proxy writes the client's address into it, which the stored request does not tell.
#[test]
fn a_response_that_varies_on_the_clients_address_is_not_stored() {
    let origin = Noting::numbering("Cache-Control: max-age=60\nVary: X-Forwarded-For");
    let proxy = origin.cached(json!(true));
    assert_eq!(get(&proxy, "/", "").text(), "1");
    assert_eq!(get(&proxy, "/", "").text(), "2");
}

#[test]
fn a_request_with_no_store_may_be_answered_but_leaves_nothing() {
    let origin = Noting::numbering("Cache-Control: max-age=60");
    let proxy = origin.cached(json!(true));
    assert_eq!(get(&proxy, "/", "Cache-Control: no-store").text(), "1");
    assert_eq!(get(&proxy, "/", "").text(), "2");
    assert_eq!(get(&proxy, "/", "Cache-Control: no-store").text(), "2");
    assert_eq!(get(&proxy, "/", "Cache-Control: no-cache").text(), "2");
}
