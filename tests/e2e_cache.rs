mod support;

use serde_json::{Value, json};
use std::io::{Read, Write};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Barrier, Condvar, LazyLock, Mutex};
use std::time::{Duration, Instant};
use support::clients::{H2, H3, h1_tls_get, reserve_udp};
use support::{
    Client, Origin, PATIENCE, Proxy, Request, Reserved, Response, eventually, payload, site,
};

const HOST: &str = "cache.test";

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

    fn cached(&self, cache: Value) -> Proxy {
        Proxy::start(site(self.routes(cache)))
    }

    fn routes(&self, cache: Value) -> Value {
        json!([{ "proxy": { "to": self.origin.url(), "cache": cache } }])
    }
}

#[derive(Clone, Default)]
struct Gate(Arc<(Mutex<bool>, Condvar)>);

impl Gate {
    fn open(&self) {
        *self.0.0.lock().unwrap() = true;
        self.0.1.notify_all();
    }

    fn pass(&self) {
        let closed = self.0.0.lock().unwrap();
        let passed = self.0.1.wait_timeout_while(closed, PATIENCE, |open| !*open);
        assert!(!passed.unwrap().1.timed_out(), "the gate stayed closed");
    }
}

fn at_once(proxy: &Proxy, count: usize, path: &str, lines: &str) -> Vec<Response> {
    std::thread::scope(|scope| {
        let clients: Vec<_> = (0..count)
            .map(|_| scope.spawn(|| get(proxy, path, lines)))
            .collect();
        clients.into_iter().map(|c| c.join().unwrap()).collect()
    })
}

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
        ("/chunked-too-large", chunked(fresh, &payload(100_001))),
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
            let whole = match path.contains("chunked") {
                true => response.body == payload(100_001),
                false => answer.ends_with(&response.body) && !response.body.is_empty(),
            };
            assert!(whole, "{path}");
        }
        assert_eq!(origin.count() - before, 3, "{path}");
    }
}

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

/// A lifetime that is over before the response comes gives it to no one else, and neither do the
/// config's words on stale responses.
#[test]
fn what_arrives_stale_is_no_page_for_everyone() {
    let origin = Noting::answering(|request| {
        let known = ["if-modified-since", "if-none-match"];
        if known.iter().any(|name| request.header(name).is_some()) {
            return answer("304 Not Modified", "Age: 100", "");
        }
        let validator = match request.line().contains("tagged") {
            true => "ETag: \"1\"",
            false => "Last-Modified: Wed, 21 Oct 2015 07:28:00 GMT",
        };
        let user = request.header("cookie").unwrap_or("nobody");
        let lines = format!("Cache-Control: max-age=5\nAge: 100\n{validator}");
        ok(&lines, user)
    });
    for (cache, path) in [
        (json!(true), "/"),
        (json!({ "staleWhileRevalidate": "1h" }), "/"),
        (json!({ "staleWhileRevalidate": "1h" }), "/tagged"),
        (json!({ "staleIfError": "1h" }), "/tagged"),
    ] {
        let proxy = origin.cached(cache.clone());
        for user in ["user=alice", "user=bob"] {
            let page = get(&proxy, path, &format!("Cookie: {user}"));
            assert_eq!(page.text(), user, "{cache} {path}");
        }
    }
    let proxy = origin.cached(json!(true));
    let before = origin.count();
    for asked in 1..4 {
        let page = get(&proxy, "/tagged", "Cookie: user=alice");
        assert_eq!(page.text(), "user=alice");
        assert_eq!(
            origin.count(),
            before + asked,
            "the tag is confirmed at each use"
        );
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
    let miss = get(&proxy, "/", "");
    let date = miss.header("date").expect("a date");
    let hit = || get(&proxy, "/", "");
    eventually("it ages", || hit().header("age") != Some("0"));
    assert_eq!(hit().header("date"), Some(date), "still the first one's");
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
    eventually("the response is stored", || {
        get(&proxy, "/", "").header("age").is_some()
    });
    assert!(get(&proxy, "/", "").body == payload(100_000));
    let changed = get(&proxy, "/?other", "If-None-Match: \"b\"");
    assert_eq!((changed.status, changed.body.len()), (200, 100_000));
}

#[test]
fn the_origin_answers_conditions_on_what_cannot_be_stored() {
    let page = Page::new("Cache-Control: private", "Cache-Control: private");
    let proxy = page.noting.cached(json!(true));
    assert_eq!(get(&proxy, "/", "").status, 200);
    let again = get(&proxy, "/", "If-None-Match: \"1\"");
    assert_eq!(again.status, 304);
    assert_eq!(page.noting.last().header("if-none-match"), Some("\"1\""));
}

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

/// RFC 9110 §8.6.
#[tokio::test(flavor = "multi_thread")]
async fn a_stored_204_has_no_content_length() {
    let origin = Noting::answering(|_| {
        b"HTTP/1.1 204 No Content\r\nCache-Control: max-age=60\r\n\r\n".to_vec()
    });
    let proxy = origin.cached(json!(true));
    let mut client = proxy.client();
    let (_tls, port) = tls_proxy(origin.routes(json!(true)));
    let mut h2 = H2::connect(port.addr, HOST).await.unwrap();
    let mut h3 = H3::connect(port.addr, HOST).await.unwrap();
    for method in ["GET", "GET", "HEAD", "GET"] {
        let response = client.roundtrip(&format!("{method} / HTTP/1.1\r\nHost: test\r\n\r\n"));
        assert_eq!((response.status, response.body.len()), (204, 0));
        assert_eq!(response.header("content-length"), None, "{method}");
        let request = |uri: String| http::Request::builder().method(method).uri(uri);
        let a = h2.fetch(request(h2.uri("/")).body(()).unwrap()).await;
        let b = h3.fetch(request(h3.uri("/")).body(()).unwrap()).await;
        for reply in [a.unwrap(), b.unwrap()] {
            assert_eq!(reply.status, 204);
            assert!(!reply.headers.contains_key("content-length"), "{method}");
        }
    }
    assert_eq!(origin.count(), 3, "one for each spelling of the host");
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
    let both = body("Accept-Encoding: junk, gzip;q=0.5, br");
    assert_eq!(both, "br, gzip", "what the origin is sent");
    assert_eq!(body("Accept-Encoding: br;q=1.0, junk, gzip"), both);
    assert_eq!(body("Accept-Encoding: other, gzip;q=0.5, br;q=0.1"), both);
    assert_eq!(origin.count(), 1);
    assert_eq!(body("Accept-Encoding: gzip"), "gzip");
    assert_eq!(body(""), "none");
    assert_eq!(origin.count(), 3);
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

fn greeting(lines: &'static str) -> Noting {
    Noting::answering(move |request| {
        let cookie = request.header("cookie").unwrap_or("nobody").to_owned();
        ok(lines, cookie)
    })
}

const ALICE: &str = "Cookie: sid=alice; lang=en";
const BOB: &str = "Cookie: sid=bob; lang=en";

#[test]
fn ttl_does_not_cover_requests_with_a_cookie() {
    let origin = greeting("ETag: \"a\"");
    let proxy = origin.cached(json!({ "ttl": "10m", "staleIfError": "1h" }));
    let get = |lines| get(&proxy, "/", lines).text();
    for asked in [1, 2] {
        assert_eq!(get(ALICE), "sid=alice; lang=en");
        assert_eq!(origin.count(), asked);
    }
    assert_eq!(get(BOB), "sid=bob; lang=en");
    for _ in 0..2 {
        assert_eq!(get(""), "nobody");
        assert_eq!(origin.count(), 4);
    }
    assert_eq!(get(ALICE), "sid=alice; lang=en");
    assert_eq!(get(""), "nobody");
    assert_eq!(origin.count(), 5);
    let response = ask(&proxy, "HEAD", "/", BOB);
    assert_eq!((response.status, origin.count()), (200, 6));
}

#[test]
fn a_lifetime_of_the_origins_covers_requests_with_a_cookie() {
    let origin = greeting("Cache-Control: max-age=60");
    let proxy = origin.cached(json!({ "ttl": "10m" }));
    for lines in [ALICE, BOB, ""] {
        assert_eq!(get(&proxy, "/", lines).text(), "sid=alice; lang=en");
    }
    assert_eq!(origin.count(), 1);
}

#[test]
fn a_response_to_be_validated_by_its_date_is_for_one_user() {
    for control in ["no-cache", "max-age=0", "no-cache, max-age=60"] {
        for (tag, shared) in [("", false), ("\nETag: \"a\"", true)] {
            let origin = Noting::answering(move |request| {
                let asked = ["if-modified-since", "if-none-match"];
                if asked.iter().any(|name| request.header(name).is_some()) {
                    return b"HTTP/1.1 304 Not Modified\r\n\r\n".to_vec();
                }
                let lines = format!("Cache-Control: {control}\nLast-Modified: {MODIFIED}{tag}");
                ok(&lines, request.header("cookie").unwrap_or("nobody"))
            });
            let proxy = origin.cached(json!(true));
            let alice = get(&proxy, "/", ALICE).text();
            let bob = get(&proxy, "/", BOB).text();
            assert_eq!(alice == bob, shared, "{control}{tag}");
            assert_eq!(get(&proxy, "/", "").text() == alice, shared);
        }
    }
}

#[test]
fn ttl_covers_the_cookies_the_config_decides() {
    let origin = greeting("");
    let step = |headers: Value| {
        json!({ "proxy": {
            "to": origin.origin.url(), "headers": headers, "cache": { "ttl": "10m" },
        } })
    };
    let lang = "lang={cookie.lang}";
    let proxy = Proxy::start(site(json!([
        { "when": { "path": "/none/*" }, "requestHeaders": { "Cookie": false } },
        { "when": { "path": "/lang/*" }, "requestHeaders": { "Cookie": lang } },
        { "when": { "path": "/own/none" }, "proxy": step(json!({ "Cookie": false }))["proxy"] },
        { "when": { "path": "/own/lang" }, "proxy": step(json!({ "Cookie": lang }))["proxy"] },
        step(json!({})),
    ])));
    for path in ["/none/", "/own/none"] {
        let before = origin.count();
        for lines in [ALICE, BOB, ""] {
            assert_eq!(get(&proxy, path, lines).text(), "nobody", "{path}");
        }
        assert_eq!(origin.count() - before, 1, "{path}");
    }
    for path in ["/lang/", "/own/lang"] {
        let before = origin.count();
        for (lines, body) in [
            (ALICE, "lang=en"),
            (BOB, "lang=en"),
            ("Cookie: sid=carol; lang=pt", "lang=pt"),
        ] {
            assert_eq!(get(&proxy, path, lines).text(), body, "{path}");
        }
        assert_eq!(origin.count() - before, 2, "{path}");
    }
}

#[test]
fn requests_with_a_cookie_are_not_answered_one_after_the_other() {
    let origin = Noting::answering(|_| {
        std::thread::sleep(Duration::from_millis(500));
        ok("", "page")
    });
    let proxy = origin.cached(json!({ "ttl": "10m" }));
    let started = Instant::now();
    at_once(&proxy, 12, "/", ALICE);
    assert!(started.elapsed() < Duration::from_secs(4));
    assert_eq!(origin.count(), 12);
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

/// An origin that folds names answers `X_Lang` as it does X-Lang, whichever way the config reads
/// the field into `by`.
#[test]
fn by_tells_the_spellings_of_a_field_apart() {
    let read = [
        (json!([]), "{header.X-Lang}"),
        (
            json!([{ "set": { "lang": "{header.X-Lang}" } }]),
            "{vars.lang}",
        ),
        (
            json!([{ "when": { "header": { "X-Lang": "fr" } }, "set": { "lang": "fr" } }]),
            "{vars.lang}",
        ),
    ];
    for (before, by) in read {
        let origin = Noting::answering(|request| {
            let said = request.header("x-lang").or(request.header("x_lang"));
            ok("Cache-Control: max-age=60", said.unwrap_or("none"))
        });
        let mut routes = before.as_array().unwrap().clone();
        let cached = origin.routes(json!({ "by": [by] }));
        routes.extend(cached.as_array().unwrap().iter().cloned());
        let proxy = Proxy::start(site(json!(routes)));
        for _ in 0..2 {
            for (lines, body) in [("X_Lang: fr", "fr"), ("", "none"), ("X-Lang: fr", "fr")] {
                assert_eq!(get(&proxy, "/", lines).text(), body, "{lines} by {by}");
            }
        }
        assert_eq!(origin.count(), 3, "{by}");
    }
}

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
fn a_response_over_https_is_not_one_over_http() {
    let origin = Noting::answering(|request| {
        let scheme = request.header("x-forwarded-proto").unwrap();
        ok("Cache-Control: max-age=60", scheme)
    });
    let port = reserve_udp();
    let site =
        |name: &str| json!({ "name": name, "hosts": [HOST], "routes": origin.routes(json!(true)) });
    let mut tls = site("tls");
    tls["listen"] = json!([port.addr]);
    tls["tls"] =
        json!({ "cert": "/nonexistent/c", "key": "/nonexistent/k", "redirectHttp": false });
    let proxy = Proxy::start(json!([site("plain"), tls]));
    for _ in 0..2 {
        assert_eq!(get(&proxy, "/", &format!("Host: {HOST}")).text(), "http");
        assert_eq!(h1_tls_get(port.addr, HOST, "/").unwrap().text(), "https");
    }
    assert_eq!(origin.count(), 2);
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

#[test]
fn what_request_headers_set_keeps_answers_apart() {
    let origin = Noting::answering(|request| {
        let tenant = request.header("x-tenant").unwrap_or("none");
        ok("Cache-Control: max-age=60", tenant)
    });
    let proxy = Proxy::start(site(json!([
        { "when": { "header": { "Cookie": "tenant=*" } },
          "requestHeaders": { "X-Tenant": "{cookie.tenant}" } },
        { "when": { "header": { "X-Pick": "a" } }, "requestHeaders": { "X-Tenant": "constant" } },
        { "proxy": { "to": origin.origin.url(), "cache": true } },
    ])));
    for _ in 0..2 {
        for (lines, body) in [
            ("Cookie: tenant=1", "1"),
            ("Cookie: tenant=2", "2"),
            ("X-Pick: a", "constant"),
            ("", "none"),
            ("Cookie: tenant=1\nX-Pick: a", "constant"),
        ] {
            assert_eq!(get(&proxy, "/", lines).text(), body, "{lines}");
        }
    }
    assert_eq!(origin.count(), 4);
}

#[test]
fn a_request_told_of_only_by_an_address_is_kept_apart() {
    for value in ["staff {remote_host}", "{remote_host}"] {
        let origin = Noting::answering(|request| {
            let role = request.header("x-role").map_or("public", |_| "staff");
            ok("Cache-Control: max-age=60", role)
        });
        let proxy = Proxy::start(site(json!([
            { "when": { "header": { "X-Pass": "secret" } }, "requestHeaders": { "X-Role": value } },
            { "proxy": { "to": origin.origin.url(), "cache": true } },
        ])));
        for _ in 0..2 {
            assert_eq!(get(&proxy, "/", "X-Pass: secret").text(), "staff");
            assert_eq!(get(&proxy, "/", "").text(), "public");
        }
        assert_eq!(origin.count(), 2, "{value}");
    }
}

#[test]
fn a_step_does_not_serve_what_the_ttl_of_another_stored() {
    let origin = Noting::numbering("ETag: \"a\"");
    let to = origin.origin.url();
    let proxy = Proxy::start(site(json!([
        { "when": { "header": { "X-Pick": "a" } }, "proxy": { "to": to, "cache": { "ttl": "1m" } } },
        { "proxy": { "to": to, "cache": true } },
    ])));
    assert_eq!(get(&proxy, "/", "X-Pick: a").text(), "1");
    assert_eq!(get(&proxy, "/", "").text(), "2");
    assert_eq!(get(&proxy, "/", "X-Pick: a").text(), "1");
}

#[test]
fn fields_that_origins_build_urls_from_keep_answers_apart() {
    let names = [
        "X-Forwarded-Port",
        "X-Forwarded-Prefix",
        "X-Forwarded-Scheme",
        "X-Forwarded-Ssl",
        "X-Forwarded-Server",
        "X-Original-URL",
        "X-Rewrite-URL",
        "X-Original-Host",
        "X-Host",
        "X-HTTP-Method-Override",
    ];
    let spelt = names.map(|name| name.replace('-', "_"));
    let others = ["X.Forwarded.Port", "X-Forwarded_Port"];
    let names = names.into_iter().chain(spelt.iter().map(|name| &**name));
    for name in names.chain(others) {
        let origin = Noting::answering(|request| {
            let of = |line: &&str| line.to_lowercase().ends_with(": 1337");
            let sent = request.head.lines().find(of).unwrap_or("nothing");
            ok("Cache-Control: max-age=60", sent)
        });
        let proxy = origin.cached(json!(true));
        let line = format!("{name}: 1337");
        for _ in 0..2 {
            let sent = get(&proxy, "/", &line).text();
            assert_eq!(sent.to_lowercase(), line.to_lowercase());
            assert_eq!(get(&proxy, "/", "").text(), "nothing", "{name}");
        }
        assert_eq!(origin.count(), 2, "{name}");
    }
}

#[test]
fn a_client_address_in_request_headers_is_not_part_of_the_key() {
    let origin = Noting::answering(|request| {
        let varies = request
            .line()
            .contains("varies")
            .then_some("\nVary: X-Port");
        let lines = format!("Cache-Control: max-age=60{}", varies.unwrap_or_default());
        ok(&lines, request.header("x-port").unwrap())
    });
    let proxy = Proxy::start(site(json!([
        { "requestHeaders": { "X-Port": "{remote_port}" } },
        { "proxy": { "to": origin.origin.url(), "cache": true } },
    ])));
    let first = get(&proxy, "/", "").text();
    assert_eq!(get(&proxy, "/", "").text(), first);
    assert_eq!(origin.count(), 1);
    let mut client = proxy.client();
    for asked in 2..5 {
        client.get("/varies");
        assert_eq!(origin.count(), asked);
    }
}

#[test]
fn a_response_that_varies_on_the_clients_address_is_not_stored() {
    let origin = Noting::numbering("Cache-Control: max-age=60\nVary: X-Forwarded-For");
    let proxy = origin.cached(json!(true));
    assert_eq!(get(&proxy, "/", "").text(), "1");
    assert_eq!(get(&proxy, "/", "").text(), "2");
}

#[test]
fn a_response_that_varies_on_a_copy_of_the_address_is_not_stored() {
    let origin = Noting::numbering("Cache-Control: max-age=60\nVary: X-Client");
    let proxy = Proxy::start(site(json!([{ "proxy": {
        "to": origin.origin.url(),
        "cache": true,
        "headers": { "X-Client": "{header.X-Real-IP}" },
    } }])));
    for body in ["1", "2"] {
        assert_eq!(get(&proxy, "/", "").text(), body);
    }
    assert_eq!(origin.last().header("x-client"), Some("127.0.0.1"));
}

/// An origin that folds names answers `X_Lang` as it does X-Lang, which is all its Vary names.
#[test]
fn a_response_varies_on_every_spelling_of_the_field_it_names() {
    let origin = Noting::answering(|request| {
        let said = request.header("x-lang").or(request.header("x_lang"));
        ok(
            "Cache-Control: max-age=60\nVary: X-Lang",
            said.unwrap_or("none"),
        )
    });
    let proxy = origin.cached(json!(true));
    for _ in 0..2 {
        for (lines, body) in [("X_Lang: pt", "pt"), ("", "none"), ("X-Lang: fr", "fr")] {
            assert_eq!(get(&proxy, "/", lines).text(), body, "{lines}");
        }
    }
    assert_eq!(origin.count(), 3);
    get(&proxy, "/coded", "Accept_Encoding: br");
    assert_eq!(origin.last().header("accept_encoding"), None);
}

/// An origin that does not fold names answers `X_Lang` as it does a request without X-Lang.
#[test]
fn a_spelling_that_the_origin_ignores_does_not_stand_for_the_field() {
    let origin = Noting::answering(|request| {
        let said = request
            .header("x-lang")
            .or(request.header("accept-language"));
        ok(
            "Cache-Control: max-age=60\nVary: X-Lang, Accept-Language",
            said.unwrap_or("none"),
        )
    });
    let proxy = origin.cached(json!(true));
    for _ in 0..2 {
        for (lines, body) in [
            ("X_Lang: fr", "none"),
            ("X-Lang: fr", "fr"),
            ("Accept_Language: pt", "none"),
            ("Accept-Language: pt", "pt"),
            ("", "none"),
        ] {
            assert_eq!(get(&proxy, "/", lines).text(), body, "{lines}");
        }
    }
    assert_eq!(origin.count(), 5);
}

#[test]
fn an_encoded_response_varies_on_accept_encoding_unsaid() {
    let origin = Noting::answering(|request| match request.header("accept-encoding") {
        Some(coding) => ok(
            &format!("Cache-Control: max-age=60\nContent-Encoding: {coding}"),
            coding,
        ),
        None => ok("Cache-Control: max-age=60", "plain"),
    });
    let proxy = origin.cached(json!(true));
    for _ in 0..2 {
        for (lines, body) in [
            ("Accept-Encoding: zstd", "zstd"),
            ("Accept-Encoding: gzip", "gzip"),
        ] {
            let response = get(&proxy, "/", lines);
            assert_eq!(response.text(), body);
            assert_eq!(response.header("vary"), None);
        }
    }
    assert_eq!(origin.count(), 2);
    assert_eq!(get(&proxy, "/", "").text(), "plain");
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

fn open_later(gate: &Gate) {
    let gate = gate.clone();
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(300));
        gate.open();
    });
}

#[test]
fn one_request_fills_a_miss_for_all_that_wait() {
    let gate = Gate::default();
    let origin = Noting::answering({
        let gate = gate.clone();
        move |_| {
            gate.pass();
            ok("Cache-Control: max-age=60", payload(200_000))
        }
    });
    let proxy = origin.cached(json!(true));
    open_later(&gate);
    for response in at_once(&proxy, 24, "/", "") {
        assert!(response.status == 200 && response.body == payload(200_000));
    }
    assert_eq!(origin.count(), 1);
}

#[test]
fn requests_for_what_cannot_be_stored_do_not_wait_for_each_other() {
    let together = Arc::new(Barrier::new(8));
    let origin = Noting::answering({
        let together = together.clone();
        move |request| {
            if request.header("x-first").is_none() {
                together.wait();
            }
            ok("Cache-Control: private", "x")
        }
    });
    let proxy = origin.cached(json!(true));
    get(&proxy, "/", "X-First: 1");
    let started = Instant::now();
    at_once(&proxy, 8, "/", "");
    assert!(started.elapsed() < Duration::from_secs(4));
    assert_eq!(origin.count(), 9);
}

struct Halting {
    origin: Origin,
    asked: Arc<AtomicUsize>,
    gate: Gate,
}

impl Halting {
    const LEN: usize = 6_000_000;

    fn body() -> &'static [u8] {
        static BODY: LazyLock<Vec<u8>> = LazyLock::new(|| payload(Halting::LEN));
        &BODY
    }

    fn new(lines: &'static str, whole: bool) -> Halting {
        let (asked, gate) = (Arc::new(AtomicUsize::new(0)), Gate::default());
        let origin = Origin::start({
            let (asked, gate) = (asked.clone(), gate.clone());
            move |stream, _| {
                let mut conn = Client::over(stream);
                while conn.request().is_some() {
                    let answer = ok(lines, Halting::body());
                    let half = answer.len() - Halting::LEN / 2;
                    let sent = match asked.fetch_add(1, SeqCst) {
                        0 => {
                            let _ = conn.send(&answer[..half]);
                            gate.pass();
                            if !whole {
                                return;
                            }
                            conn.send(&answer[half..])
                        }
                        _ => conn.send(&answer),
                    };
                    if sent.is_err() {
                        return;
                    }
                }
            }
        });
        Halting {
            origin,
            asked,
            gate,
        }
    }

    fn cached(&self) -> Proxy {
        Proxy::start(site(self.routes()))
    }

    fn routes(&self) -> Value {
        json!([{ "proxy": { "to": self.origin.url(), "cache": true } }])
    }

    fn asked(&self) -> usize {
        self.asked.load(SeqCst)
    }
}

fn halfway(proxy: &Proxy) -> Client {
    let mut client = proxy.client();
    client
        .send(b"GET / HTTP/1.1\r\nHost: test\r\n\r\n")
        .unwrap();
    assert!(client.head().unwrap().contains("200"));
    client
}

#[test]
fn a_waiting_request_takes_over_from_a_client_that_left() {
    let origin = Halting::new("Cache-Control: max-age=60", true);
    let proxy = origin.cached();
    let leader = halfway(&proxy);
    std::thread::scope(|scope| {
        let waiting = scope.spawn(|| at_once(&proxy, 4, "/", ""));
        std::thread::sleep(Duration::from_millis(300));
        assert_eq!(origin.asked(), 1);
        let left = Instant::now();
        drop(leader);
        origin.gate.open();
        for response in waiting.join().unwrap() {
            assert!(response.body == Halting::body());
        }
        assert!(left.elapsed() < Duration::from_secs(3));
    });
    assert_eq!(origin.asked(), 2);
    assert!(get(&proxy, "/", "").header("age").is_some());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stream_that_is_reset_leaves_its_place_to_the_next() {
    for http3 in [false, true] {
        let origin = Halting::new("Cache-Control: max-age=60", true);
        let (_proxy, port) = tls_proxy(origin.routes());
        let leader = async {
            match http3 {
                false => {
                    let mut client = H2::connect(port.addr, HOST).await.unwrap();
                    client.get("/").await.map(drop).map_err(|e| e.to_string())
                }
                true => {
                    let mut client = H3::connect(port.addr, HOST).await.unwrap();
                    client.get("/").await.map(drop)
                }
            }
        };
        let halfway = async {
            while origin.asked() == 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            tokio::time::sleep(Duration::from_millis(300)).await;
        };
        tokio::select! {
            _ = leader => panic!("the origin holds the rest back"),
            () = halfway => {}
        }
        assert_eq!(origin.asked(), 1);
        origin.gate.open();
        let (left, addr) = (Instant::now(), port.addr);
        let body = match http3 {
            false => H2::connect(addr, HOST)
                .await
                .unwrap()
                .get("/")
                .await
                .unwrap(),
            true => H3::connect(addr, HOST)
                .await
                .unwrap()
                .get("/")
                .await
                .unwrap(),
        };
        assert!(body.body == Halting::body());
        assert!(left.elapsed() < Duration::from_secs(4), "HTTP/3: {http3}");
        assert_eq!(origin.asked(), 2);
    }
}

fn silent() -> (Origin, Arc<AtomicUsize>) {
    let left = Arc::new(AtomicUsize::new(0));
    let origin = Origin::start({
        let left = left.clone();
        move |stream, _| {
            let mut conn = Client::over(stream);
            if conn.request().is_some() {
                let head = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\
                            Cache-Control: max-age=60\r\nContent-Length: 5000\r\n\r\n";
                conn.send(head.as_bytes()).unwrap();
                conn.rest();
                left.fetch_add(1, SeqCst);
            }
        }
    });
    (origin, left)
}

fn ways(to: &str) -> Vec<Value> {
    let encode = json!({ "encode": ["gzip"] });
    vec![
        json!([{ "proxy": to }]),
        json!([{ "proxy": { "to": to, "cache": true } }]),
        json!([encode, { "proxy": to }]),
        json!([encode, { "proxy": { "to": to, "cache": true } }]),
    ]
}

#[test]
fn a_client_that_leaves_a_silent_origin_is_noticed() {
    let (origin, left) = silent();
    for (i, routes) in ways(&origin.url()).into_iter().enumerate() {
        let proxy = Proxy::start(site(routes.clone()));
        let mut client = proxy.client();
        client
            .send(b"GET / HTTP/1.1\r\nHost: test\r\nAccept-Encoding: gzip\r\n\r\n")
            .unwrap();
        assert!(client.head().unwrap().contains("200"), "{routes}");
        assert_eq!(left.load(SeqCst), i);
        drop(client);
        eventually("the proxy leaves too", || left.load(SeqCst) == i + 1);
    }
}

#[tokio::test]
async fn a_stream_that_is_reset_while_the_origin_is_silent_is_noticed() {
    let (origin, left) = silent();
    let mut before = 0;
    for routes in ways(&origin.url()) {
        let (_proxy, port) = tls_proxy(routes.clone());
        let mut h2 = H2::connect(port.addr, HOST).await.unwrap();
        let mut h3 = H3::connect(port.addr, HOST).await.unwrap();
        for http3 in [false, true] {
            let whole = async {
                match http3 {
                    false => h2.get("/").await.is_ok(),
                    true => h3.get("/").await.is_ok(),
                }
            };
            let cut = tokio::time::timeout(Duration::from_millis(400), whole).await;
            assert!(cut.is_err(), "the origin says no more");
            for _ in 0..200 {
                if left.load(SeqCst) > before {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            before += 1;
            assert_eq!(left.load(SeqCst), before, "HTTP/3: {http3}, {routes}");
        }
    }
}

#[test]
fn a_waiting_request_asks_again_when_the_origin_cut_the_body_short() {
    let origin = Halting::new("Cache-Control: max-age=60", false);
    let proxy = origin.cached();
    let mut leader = halfway(&proxy);
    std::thread::scope(|scope| {
        let waiting = scope.spawn(|| at_once(&proxy, 4, "/", ""));
        std::thread::sleep(Duration::from_millis(300));
        origin.gate.open();
        let got = leader.rest().len();
        assert!(got < Halting::LEN, "the client sees the cut");
        for response in waiting.join().unwrap() {
            assert!(response.body == Halting::body());
        }
    });
    assert_eq!(origin.asked(), 2);
}

#[test]
fn a_response_known_to_be_too_large_is_not_waited_for() {
    let origin = Halting::new("Cache-Control: max-age=60", true);
    let mut routes = origin.routes();
    routes[0]["proxy"]["cache"] = json!({ "maxObject": Halting::LEN - 1 });
    let proxy = Proxy::start(site(routes));
    let mut leader = halfway(&proxy);
    let sent = Instant::now();
    assert!(get(&proxy, "/", "").body == Halting::body());
    assert!(sent.elapsed() < Duration::from_secs(4));
    origin.gate.open();
    assert!(leader.bytes(Halting::LEN) == Halting::body());
}

#[test]
fn an_origin_that_stalls_in_a_body_holds_up_no_one_else_for_long() {
    let origin = Halting::new("Cache-Control: max-age=60", true);
    let proxy = origin.cached();
    let mut leader = halfway(&proxy);
    let started = Instant::now();
    for response in at_once(&proxy, 4, "/", "") {
        assert!(response.body == Halting::body());
    }
    let waited = started.elapsed();
    assert!(
        waited > Duration::from_secs(4) && waited < Duration::from_secs(8),
        "{waited:?}"
    );
    origin.gate.open();
    assert!(leader.bytes(Halting::LEN) == Halting::body());
    let asked = origin.asked();
    eventually("the first response is stored", || {
        get(&proxy, "/", "").header("age").is_some()
    });
    assert!(origin.asked() <= asked + 1);
}

#[test]
fn a_request_with_authorization_joins_only_what_it_may_read() {
    let gate = Gate::default();
    let origin = Noting::answering({
        let gate = gate.clone();
        move |request| {
            if request.header("authorization").is_none() {
                gate.pass();
            }
            ok(
                "Cache-Control: max-age=60",
                request.header("authorization").unwrap_or("nobody"),
            )
        }
    });
    let proxy = origin.cached(json!(true));
    std::thread::scope(|scope| {
        let leader = scope.spawn(|| get(&proxy, "/", ""));
        eventually("the origin is asked", || origin.count() == 1);
        let sent = Instant::now();
        assert_eq!(get(&proxy, "/", "Authorization: a").text(), "a");
        assert!(sent.elapsed() < Duration::from_secs(4));
        gate.open();
        assert_eq!(leader.join().unwrap().text(), "nobody");
    });
    for (lines, asked) in [
        ("Cache-Control: max-age=60", 2),
        ("Cache-Control: public, max-age=60", 1),
    ] {
        let origin = Halting::new(lines, true);
        let proxy = origin.cached();
        let mut leader = halfway(&proxy);
        std::thread::scope(|scope| {
            let other = scope.spawn(|| get(&proxy, "/", "Authorization: a"));
            eventually("the origin is asked", || origin.asked() == asked);
            std::thread::sleep(Duration::from_millis(300));
            assert_eq!(origin.asked(), asked, "{lines}");
            origin.gate.open();
            assert!(leader.bytes(Halting::LEN) == Halting::body());
            assert!(other.join().unwrap().body == Halting::body());
        });
        assert_eq!(origin.asked(), asked, "{lines}");
    }
}

#[test]
fn a_slow_client_gets_its_response_whole_while_the_cache_turns_over() {
    const LEN: usize = 4_000_000;
    let origin = Noting::answering(|request| {
        let mut body = payload(LEN);
        body[0] = request.line().len() as u8;
        ok("Cache-Control: max-age=600", body)
    });
    let top = json!({ "cache": { "size": "32MiB", "maxObject": 4_000_000 } });
    let proxy = Proxy::start_with(site(origin.routes(json!(true))), top);
    let path = |i: usize| format!("/{}", "x".repeat(i));
    let whole = get(&proxy, &path(1), "").body;
    eventually("the first is stored", || {
        get(&proxy, &path(1), "").header("age").is_some()
    });
    let asked = origin.count();
    let mut slow = proxy.client();
    slow.send(format!("GET {} HTTP/1.1\r\nHost: test\r\n\r\n", path(1)).as_bytes())
        .unwrap();
    slow.head().unwrap();
    for i in 2..30 {
        assert_eq!(get(&proxy, &path(i), "").body.len(), LEN);
    }
    assert!(slow.bytes(LEN) == whole);
    let before = origin.count();
    assert!(before > asked);
    for i in 2..10 {
        get(&proxy, &path(i), "");
    }
    assert!(origin.count() > before, "nothing was evicted");
}

const STALE: &str = "Cache-Control: max-age=60\nAge: 70";
const FRESH_FOR_A_SECOND: &str = "Cache-Control: max-age=60\nAge: 59";
const STALE_SWR: &str = "Cache-Control: max-age=60, stale-while-revalidate=600\nAge: 70";

struct Page {
    noting: Noting,
    version: Arc<AtomicUsize>,
    instead: Arc<Mutex<Option<Vec<u8>>>>,
    gate: Arc<Mutex<Option<Gate>>>,
}

impl Page {
    fn new(lines: &'static str, fresh: &'static str) -> Page {
        let version = Arc::new(AtomicUsize::new(1));
        let instead = Arc::new(Mutex::new(None::<Vec<u8>>));
        let gate = Arc::new(Mutex::new(None::<Gate>));
        let noting = Noting::answering({
            let (version, instead, gate) = (version.clone(), instead.clone(), gate.clone());
            move |request| {
                let tag = format!("\"{}\"", version.load(SeqCst));
                let gate = gate.lock().unwrap().clone();
                let condition = request.header("if-none-match");
                if let Some(gate) = gate.filter(|_| condition.is_some()) {
                    gate.pass();
                }
                if let Some(instead) = &*instead.lock().unwrap() {
                    return instead.clone();
                }
                if request.line().starts_with("POST") {
                    return ok("", "posted");
                }
                match condition == Some(&*tag) {
                    true => format!(
                        "HTTP/1.1 304 Not Modified\r\nETag: {tag}\r\n{}\r\n\r\n",
                        fresh.replace('\n', "\r\n")
                    )
                    .into_bytes(),
                    false => ok(&format!("{lines}\nETag: {tag}"), format!("page {tag}")),
                }
            }
        });
        Page {
            noting,
            version,
            instead,
            gate,
        }
    }

    fn change(&self) {
        self.version.fetch_add(1, SeqCst);
    }

    fn close(&self) -> Gate {
        let gate = Gate::default();
        *self.gate.lock().unwrap() = Some(gate.clone());
        gate
    }

    fn answer(&self, bytes: Option<Vec<u8>>) {
        *self.instead.lock().unwrap() = bytes;
    }
}

const FRESH: &str = "Cache-Control: max-age=60\nX-New: yes";

#[test]
fn an_expired_response_is_revalidated_and_served_with_the_new_head() {
    let page = Page::new(
        "Cache-Control: max-age=60\nAge: 70\nX-New: no\nX-Old: yes\nLast-Modified: Wed, 21 Oct 2015 07:28:00 GMT",
        FRESH,
    );
    let proxy = page.noting.cached(json!(true));
    assert_eq!(get(&proxy, "/", "").header("age"), Some("70"));
    let first = get(&proxy, "/", "If-None-Match: \"other\"");
    assert_eq!(page.noting.last().header("if-none-match"), Some("\"1\""));
    assert_eq!(
        page.noting.last().header("if-modified-since"),
        Some(MODIFIED)
    );
    for response in [first, get(&proxy, "/", "")] {
        assert_eq!((response.status, &*response.text()), (200, "page \"1\""));
        assert_eq!(response.header("x-new"), Some("yes"));
        assert_eq!(response.head.to_lowercase().matches("x-new").count(), 1);
        assert_eq!(response.header("x-old"), Some("yes"));
        assert!(response.header("date").is_some());
        assert!(response.header("age").unwrap().parse::<u32>().unwrap() < 20);
    }
    assert_eq!(page.noting.count(), 2);
}

#[test]
fn a_changed_page_replaces_the_expired_one() {
    let page = Page::new(STALE, FRESH);
    let proxy = page.noting.cached(json!(true));
    get(&proxy, "/", "");
    page.change();
    assert_eq!(get(&proxy, "/", "").text(), "page \"2\"");
    assert_eq!(get(&proxy, "/", "").text(), "page \"2\"");
    assert_eq!(page.noting.last().header("if-none-match"), Some("\"2\""));
    get(&proxy, "/", "");
    assert_eq!(page.noting.count(), 3);
}

#[test]
fn an_expiry_sends_one_request_for_all_that_wait() {
    let page = Page::new(FRESH_FOR_A_SECOND, FRESH);
    let proxy = page.noting.cached(json!(true));
    get(&proxy, "/", "");
    std::thread::sleep(Duration::from_millis(1100));
    open_later(&page.close());
    for response in at_once(&proxy, 16, "/", "") {
        assert_eq!(response.text(), "page \"1\"");
    }
    assert_eq!(page.noting.count(), 2);
}

#[test]
fn a_second_of_freshness_holds_whenever_in_a_second_the_answer_comes() {
    let origin = Noting::answering(|_| {
        std::thread::sleep(Duration::from_millis(150));
        ok("Cache-Control: max-age=1", "page")
    });
    let proxy = origin.cached(json!({ "statusHeader": true }));
    std::thread::scope(|scope| {
        for at in 0..10 {
            let proxy = &proxy;
            scope.spawn(move || {
                std::thread::sleep(Duration::from_millis(100 * at));
                let response = get(proxy, &format!("/{at}"), "");
                let status = response.header("cache-status").unwrap();
                assert!(status.contains("stored"), "{at}: {status}");
            });
        }
    });
}

#[test]
fn a_304_that_brings_what_forbids_to_store_reaches_one_client() {
    for (brings, name, value) in [
        (
            "Set-Cookie: session=1\nCache-Control: max-age=60",
            "set-cookie",
            "session=1",
        ),
        (
            "Cache-Control: private, max-age=60",
            "cache-control",
            "private, max-age=60",
        ),
        ("Cache-Control: no-store", "cache-control", "no-store"),
    ] {
        let page = Page::new(STALE, brings);
        let proxy = page.noting.cached(json!(true));
        get(&proxy, "/", "");
        let first = get(&proxy, "/", "");
        assert_eq!((first.status, &*first.text()), (200, "page \"1\""));
        assert_eq!(first.header(name), Some(value));
        let second = get(&proxy, "/", "");
        assert_ne!(second.header(name), Some(value));
        assert_eq!(page.noting.count(), 3);
        assert_eq!(
            page.noting.last().header("if-none-match"),
            None,
            "it is gone"
        );
    }
}

/// A 304 about another response than the stored one (RFC 9111 §4.3.4).
#[test]
fn a_304_for_something_else_has_the_request_sent_again() {
    let origin = Noting::answering(|request| match request.header("if-none-match") {
        Some(_) => b"HTTP/1.1 304 Not Modified\r\nETag: \"other\"\r\n\r\n".to_vec(),
        None => ok(&format!("{STALE}\nETag: \"a\""), "page"),
    });
    let proxy = origin.cached(json!(true));
    get(&proxy, "/", "");
    let response = get(&proxy, "/", "");
    assert_eq!((response.status, &*response.text()), (200, "page"));
    assert_eq!(origin.count(), 3);
}

#[test]
fn a_stale_response_is_served_while_one_request_revalidates_it() {
    let page = Page::new(STALE_SWR, FRESH);
    let proxy = page.noting.cached(json!(true));
    get(&proxy, "/", "");
    page.change();
    let gate = page.close();
    for _ in 0..4 {
        for response in at_once(&proxy, 4, "/", "") {
            assert_eq!(response.text(), "page \"1\"");
        }
    }
    eventually("the origin is asked", || page.noting.count() == 2);
    assert_eq!(page.noting.last().header("if-none-match"), Some("\"1\""));
    gate.open();
    eventually("the new page is served", || {
        get(&proxy, "/", "").text() == "page \"2\""
    });
}

#[test]
fn a_revalidation_in_the_background_stays_with_its_key() {
    let origin = Noting::answering(|request| {
        let tenant = request.header("x-tenant").unwrap_or("none");
        match request.header("if-none-match") {
            Some(_) => ok("Cache-Control: max-age=60", format!("new {tenant}")),
            None => ok(
                &format!("{STALE_SWR}\nETag: \"a\""),
                format!("old {tenant}"),
            ),
        }
    });
    let proxy = Proxy::start(site(json!([
        { "requestHeaders": { "X-Tenant": "{cookie.tenant}" } },
        { "proxy": { "to": origin.origin.url(), "cache": true } },
    ])));
    let body = |tenant: &str| get(&proxy, "/", &format!("Cookie: tenant={tenant}")).text();
    for tenant in ["1", "2"] {
        for _ in 0..2 {
            assert_eq!(body(tenant), format!("old {tenant}"));
        }
    }
    for tenant in ["1", "2"] {
        eventually("the new page is served", || {
            body(tenant) == format!("new {tenant}")
        });
    }
    assert_eq!(origin.count(), 4);
}

#[test]
fn revalidations_in_the_background_are_bounded() {
    const PAGES: usize = 100;
    let page = Page::new(STALE_SWR, FRESH);
    let sites = site(page.noting.routes(json!(true)));
    let proxy = Proxy::start_with(sites, json!({ "workers": 1 }));
    let get_all = || {
        for i in 0..PAGES {
            assert_eq!(get(&proxy, &format!("/{i}"), "").text(), "page \"1\"");
        }
    };
    get_all();
    let gate = page.close();
    get_all();
    let asked = || page.noting.count() - PAGES;
    eventually("the revalidations have begun", || asked() >= 64);
    get_all();
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(asked(), 64);
    gate.open();
    eventually("there is room for the rest", || {
        get_all();
        asked() == PAGES
    });
}

#[test]
fn a_body_too_large_for_the_cache_is_not_read_to_its_end_in_the_background() {
    let ended = Arc::new(AtomicUsize::new(0));
    let origin = Origin::start({
        let ended = ended.clone();
        move |stream, _| {
            let mut conn = Client::over(stream);
            while let Some(request) = conn.request() {
                if request.header("if-none-match").is_none() {
                    conn.send(&ok(&format!("{STALE_SWR}\nETag: \"a\""), "page"))
                        .unwrap();
                    continue;
                }
                let head = "HTTP/1.1 200 OK\r\nCache-Control: max-age=60\r\n\
                            Transfer-Encoding: chunked\r\n\r\n";
                conn.send(head.as_bytes()).unwrap();
                let piece = [&b"400\r\n"[..], &[b'x'; 1024], b"\r\n"].concat();
                while conn.send(&piece).is_ok() {
                    std::thread::sleep(Duration::from_millis(1));
                }
                ended.fetch_add(1, SeqCst);
                return;
            }
        }
    });
    let proxy = Proxy::start(site(json!([{ "proxy": {
        "to": origin.url(),
        "cache": { "maxObject": "64KiB" },
    } }])));
    for _ in 0..2 {
        assert_eq!(get(&proxy, "/", "").text(), "page");
    }
    eventually("the proxy leaves the body", || ended.load(SeqCst) == 1);
}

#[test]
fn a_304_in_the_background_makes_the_response_fresh() {
    let page = Page::new(STALE_SWR, FRESH);
    let proxy = page.noting.cached(json!(true));
    get(&proxy, "/", "");
    get(&proxy, "/", "");
    eventually("it is fresh", || {
        get(&proxy, "/", "").header("x-new") == Some("yes")
    });
    let asked = page.noting.count();
    for _ in 0..4 {
        get(&proxy, "/", "");
    }
    assert_eq!(page.noting.count(), asked);
}

#[test]
fn a_stale_response_stands_in_for_an_origin_that_fails() {
    let oops = |lines| Some(answer("503 Service Unavailable", lines, "oops"));
    for (cache, lines, stands_in) in [
        (
            json!(true),
            "Cache-Control: max-age=60, stale-if-error=600\nAge: 70",
            true,
        ),
        (json!({ "staleIfError": "10m" }), STALE, true),
        (json!({ "staleIfError": "5s" }), STALE, false),
        (json!(true), STALE, false),
        (
            json!({ "staleIfError": "10m" }),
            "Cache-Control: max-age=60, must-revalidate\nAge: 70",
            false,
        ),
    ] {
        let page = Page::new(lines, FRESH);
        let proxy = page.noting.cached(cache);
        get(&proxy, "/", "");
        for failure in [
            oops("Cache-Control: max-age=60"),
            Some(Vec::from(b"HTTP/9")),
        ] {
            page.answer(failure);
            let response = get(&proxy, "/", "");
            match stands_in {
                true => assert_eq!((response.status, &*response.text()), (200, "page \"1\"")),
                false => assert!(response.status >= 502, "{lines}: {}", response.status),
            }
        }
        page.answer(None);
        let after = get(&proxy, "/", "");
        assert_eq!(after.header("x-new"), Some("yes"), "{lines}: {after:?}");
        assert_eq!(page.noting.last().header("if-none-match"), Some("\"1\""));
    }
}

#[test]
fn a_failing_origin_is_asked_once_for_all_that_have_a_stale_response() {
    for failure in [
        answer("503 Service Unavailable", "", "oops"),
        b"HTTP/9".to_vec(),
    ] {
        let page = Page::new(FRESH_FOR_A_SECOND, FRESH);
        let proxy = page.noting.cached(json!({ "staleIfError": "10m" }));
        get(&proxy, "/", "");
        std::thread::sleep(Duration::from_millis(1100));
        page.answer(Some(failure));
        open_later(&page.close());
        for response in at_once(&proxy, 24, "/", "") {
            assert_eq!((response.status, &*response.text()), (200, "page \"1\""));
        }
        let asked = page.noting.count();
        assert!(asked < 6, "{asked} requests for 24");
        page.answer(None);
        open_later(&page.close());
        for response in at_once(&proxy, 24, "/", "") {
            assert_eq!(response.header("x-new"), Some("yes"));
        }
        assert_eq!(page.noting.count(), asked + 1);
    }
}

#[test]
fn a_failure_in_the_background_keeps_the_stale_response() {
    let page = Page::new(STALE_SWR, FRESH);
    let proxy = page.noting.cached(json!(true));
    get(&proxy, "/", "");
    page.answer(Some(answer("500 Oops", "", "oops")));
    for asked in 2..5 {
        eventually("the origin is asked again", || {
            assert_eq!(get(&proxy, "/", "").text(), "page \"1\"");
            page.noting.count() >= asked
        });
    }
}

#[test]
fn a_no_cache_response_is_validated_on_every_use() {
    let page = Page::new("Cache-Control: no-cache", "Cache-Control: no-cache");
    let proxy = page
        .noting
        .cached(json!({ "staleWhileRevalidate": "1h", "staleIfError": "1h" }));
    for asked in 1..4 {
        assert_eq!(get(&proxy, "/", "").text(), "page \"1\"");
        assert_eq!(page.noting.count(), asked);
    }
    page.answer(Some(answer("500 Oops", "", "oops")));
    assert_eq!(get(&proxy, "/", "").status, 500);
}

#[test]
fn responses_validated_on_every_use_are_validated_side_by_side() {
    for lines in ["Cache-Control: no-cache", "Cache-Control: max-age=0"] {
        let origin = Noting::answering(move |request| {
            let known = request.header("if-none-match") == Some("\"a\"");
            if known {
                std::thread::sleep(Duration::from_millis(200));
                return format!("HTTP/1.1 304 Not Modified\r\n{lines}\r\n\r\n").into_bytes();
            }
            ok(&format!("{lines}\nETag: \"a\""), "page")
        });
        let proxy = origin.cached(json!(true));
        get(&proxy, "/", "");
        let started = Instant::now();
        for response in at_once(&proxy, 30, "/", "") {
            assert_eq!(response.text(), "page");
        }
        let waited = started.elapsed();
        assert!(waited < Duration::from_secs(1), "{lines}: {waited:?}");
        let seen = origin.seen.lock().unwrap();
        let asked = seen.iter().filter(|r| r.header("if-none-match").is_some());
        assert!(asked.count() >= 16, "{lines}");
        assert_eq!(seen.len(), 31);
    }
}

#[test]
fn a_change_through_any_step_of_the_site_removes_what_is_stored() {
    let origin = Noting::answering(|request| match request.line() {
        line if line.starts_with("GET") => ok("Cache-Control: max-age=60\nVary: X-A", "page"),
        line if line.contains("fails") => answer("500 Oops", "", "oops"),
        line if line.contains("moves") => answer("303 See Other", "Location: /", ""),
        _ => ok("", "done"),
    });
    let proxy = Proxy::start(site(json!([
        { "when": { "method": "PATCH" }, "proxy": { "to": origin.origin.url() } },
        { "proxy": { "to": origin.origin.url(), "cache": true } },
    ])));
    let fill = |path: &str| {
        for lines in ["", "X-A: 1"] {
            get(&proxy, path, lines);
            assert!(get(&proxy, path, lines).header("age").is_some());
        }
    };
    for (method, path, removes) in [
        ("POST", "/a", true),
        ("PATCH", "/b", true),
        ("DELETE", "/c", true),
        ("PURGE", "/d", true),
        ("POST", "/moves", true),
        ("POST", "/fails", false),
        ("OPTIONS", "/e", false),
    ] {
        fill(path);
        fill("/other");
        ask(&proxy, method, path, "Content-Length: 0");
        for lines in ["", "X-A: 1"] {
            let removed = get(&proxy, path, lines).header("age").is_none();
            assert_eq!(removed, removes, "{method} {path}");
        }
        assert!(get(&proxy, "/other", "").header("age").is_some());
    }
}

/// Every site stores in one cache, so the site of the change does not matter, nor how the client
/// wrote the host.
#[test]
fn a_change_through_any_site_and_any_name_of_the_host_removes_what_is_stored() {
    let origin = Noting::answering(|request| match request.line() {
        line if line.starts_with("GET") => ok("Cache-Control: max-age=60", "page"),
        _ => ok("", "done"),
    });
    let to = origin.origin.url();
    let proxy = Proxy::start(json!([
        { "name": "cached", "hosts": ["test"], "routes": [
            { "when": { "method": ["GET", "POST"] }, "proxy": { "to": to, "cache": true } },
            { "error": 503 },
        ], "errors": [{ "status": [503], "routes": [{ "proxy": to }] }] },
        { "name": "plain", "hosts": ["plain.test"], "routes": [
            { "proxy": { "to": to, "headers": { "Host": "test" } } },
        ] },
        { "name": "of another host", "hosts": ["other.test"], "routes": [{ "proxy": to }] },
    ]));
    let stored = |host: &str| get(&proxy, "/", host).header("age").is_some();
    for (method, host, removes) in [
        ("POST", "test", true),
        ("POST", "TEST", true),
        ("POST", "test.", true),
        ("POST", "test:80", true),
        ("POST", "Test.:80", true),
        ("POST", "test:8080", false),
        ("DELETE", "test", true),
        ("POST", "plain.test", true),
        ("POST", "other.test", false),
    ] {
        get(&proxy, "/", "Host: test");
        assert!(stored("Host: test"));
        let change = ask(
            &proxy,
            method,
            "/",
            &format!("Host: {host}\nContent-Length: 0"),
        );
        assert_eq!(change.text(), "done", "{method} {host}");
        assert_eq!(!stored("Host: test"), removes, "{method} {host}");
    }
    for host in ["TEST", "test:80"] {
        get(&proxy, "/", &format!("Host: {host}"));
        ask(&proxy, "POST", "/", "Host: test\nContent-Length: 0");
        assert!(!stored(&format!("Host: {host}")), "{host}");
    }
}

/// The origin may have acted on the part that it got.
#[test]
fn a_change_whose_body_is_too_large_removes_what_is_stored_once_the_origin_got_some_of_it() {
    let origin = Noting::numbering("Cache-Control: max-age=60");
    let proxy = Proxy::start(site(json!([
        { "maxBody": 1000 },
        { "proxy": { "to": origin.origin.url(), "cache": true } },
    ])));
    let removed = |sent: &[&[u8]]| {
        get(&proxy, "/", "");
        assert!(get(&proxy, "/", "").header("age").is_some());
        let mut client = proxy.client();
        for piece in sent {
            client.send(piece).unwrap();
            std::thread::sleep(Duration::from_millis(100));
        }
        assert_eq!(client.response(false).unwrap().status, 413);
        get(&proxy, "/", "").header("age").is_none()
    };
    let head = b"POST / HTTP/1.1\r\nHost: test\r\nTransfer-Encoding: chunked\r\n\r\n";
    let large = chunk(1001);
    assert!(removed(&[head, &chunk(900), &large]));
    assert!(
        !removed(&[&[&head[..], &large].concat()]),
        "nothing was sent"
    );
    let told = b"POST / HTTP/1.1\r\nHost: test\r\nContent-Length: 1001\r\n\r\n";
    assert!(!removed(&[told]), "refused by its length");
}

fn chunk(size: usize) -> Vec<u8> {
    let data = "a".repeat(size);
    format!("{size:x}\r\n{data}\r\n").into_bytes()
}

#[test]
fn a_change_that_is_not_answered_removes_what_is_stored() {
    let left = Arc::new(AtomicUsize::new(0));
    let origin = Origin::start({
        let left = left.clone();
        move |stream, _| {
            let mut conn = Client::over(stream);
            while let Some(request) = conn.request() {
                let line = request.line();
                let answer = match line {
                    line if line.starts_with("GET") => ok("Cache-Control: max-age=60", "page"),
                    line if line.contains("malformed") => b"nonsense\r\n\r\n".to_vec(),
                    line if line.contains("silent") => {
                        std::thread::sleep(Duration::from_secs(1));
                        return;
                    }
                    line if line.contains("leaves") => {
                        conn.rest();
                        left.fetch_add(1, SeqCst);
                        return;
                    }
                    _ => return,
                };
                conn.send(&answer).unwrap();
            }
        }
    });
    let nobody = Reserved::new();
    let to = origin.url();
    let dead = format!("http://{}", nobody.addr);
    let timeouts = json!({ "dial": "300ms", "responseHeader": "300ms" });
    let proxy = Proxy::start(site(json!([
        { "when": { "method": "PATCH" }, "proxy": { "to": dead, "timeouts": timeouts } },
        { "when": { "method": "PUT" }, "proxy": { "to": [to, dead], "retries": 1, "timeouts": timeouts } },
        { "when": { "method": "POST", "path": "/silent" }, "proxy": { "to": to, "timeouts": timeouts } },
        { "proxy": { "to": to, "cache": true } },
    ])));
    let stored = |path: &str| get(&proxy, path, "").header("age").is_some();
    for (method, path, removes) in [
        ("POST", "/resets", true),
        ("POST", "/silent", true),
        ("POST", "/malformed", true),
        ("PATCH", "/not-sent", false),
        ("PUT", "/retried", true),
        ("PUT", "/retried", true),
    ] {
        get(&proxy, path, "");
        assert!(stored(path), "{path}");
        let status = ask(&proxy, method, path, "Content-Length: 0").status;
        assert!(status >= 502, "{method} {path}: {status}");
        assert_eq!(stored(path), !removes, "{method} {path}");
    }
    get(&proxy, "/leaves", "");
    let mut client = proxy.client();
    client
        .send(b"POST /leaves HTTP/1.1\r\nHost: test\r\nContent-Length: 0\r\n\r\n")
        .unwrap();
    std::thread::sleep(Duration::from_millis(100));
    drop(client);
    eventually("the origin is left too", || left.load(SeqCst) == 1);
    eventually("it is a change", || !stored("/leaves"));
}

#[test]
fn a_change_while_a_miss_is_filled_leaves_nothing_stored() {
    let origin = Halting::new("Cache-Control: max-age=60", true);
    let proxy = origin.cached();
    let mut leader = halfway(&proxy);
    assert_eq!(ask(&proxy, "POST", "/", "Content-Length: 0").status, 200);
    origin.gate.open();
    assert!(leader.bytes(Halting::LEN) == Halting::body());
    let asked = origin.asked();
    assert_eq!(get(&proxy, "/", "").header("age"), None);
    assert_eq!(origin.asked(), asked + 1);
}

#[test]
fn a_change_while_a_revalidation_runs_leaves_nothing_stored() {
    for lines in [STALE, STALE_SWR] {
        let page = Page::new(lines, FRESH);
        let proxy = page.noting.cached(json!(true));
        get(&proxy, "/", "");
        let gate = page.close();
        std::thread::scope(|scope| {
            let running = scope.spawn(|| get(&proxy, "/", ""));
            eventually("the origin is asked", || page.noting.count() == 2);
            ask(&proxy, "POST", "/", "Content-Length: 0");
            gate.open();
            assert_eq!(running.join().unwrap().text(), "page \"1\"");
        });
        std::thread::sleep(Duration::from_millis(200));
        let asked = page.noting.count();
        get(&proxy, "/", "");
        assert_eq!(page.noting.count(), asked + 1);
        assert_eq!(
            page.noting.last().header("if-none-match"),
            None,
            "it is gone"
        );
    }
}

#[test]
fn a_hit_is_encoded_for_each_client_and_stored_once() {
    let text = "words that repeat, ".repeat(20_000);
    let origin = Noting::answering({
        let text = text.clone();
        move |_| {
            ok(
                "Cache-Control: max-age=60\nETag: \"a\"\nContent-Type: text/plain",
                &text,
            )
        }
    });
    let proxy = Proxy::start(site(json!([
        { "encode": ["gzip"] },
        { "proxy": { "to": origin.origin.url(), "cache": true } },
    ])));
    for _ in 0..3 {
        let gzip = get(&proxy, "/", "Accept-Encoding: gzip");
        assert_eq!(gzip.header("content-encoding"), Some("gzip"));
        assert!(gzip.body.len() < text.len() / 10);
        let mut plain = Vec::new();
        flate2::read::GzDecoder::new(&gzip.body[..])
            .read_to_end(&mut plain)
            .unwrap();
        assert!(plain == text.as_bytes());
        let tag = gzip.header("etag").expect("a tag").to_owned();
        assert_ne!(tag, "\"a\"", "it names other bytes");
        let again = get(
            &proxy,
            "/",
            &format!("Accept-Encoding: gzip\nIf-None-Match: {tag}"),
        );
        assert_eq!((again.status, again.header("etag")), (304, Some(&*tag)));

        let identity = get(&proxy, "/", "");
        assert_eq!(identity.header("content-encoding"), None);
        assert!(identity.body == text.as_bytes());
        assert_eq!(identity.header("etag"), Some("\"a\""));
    }
    assert_eq!(origin.count(), 1);
}

fn texts(lines: &'static str) -> Noting {
    let count = AtomicUsize::new(0);
    Noting::answering(move |request| {
        let len = request.line().split(['/', ' ']).nth(2).unwrap();
        let mut text = format!("{} ", count.fetch_add(1, SeqCst) + 1);
        text += &"words that repeat, ".repeat(len.parse::<usize>().unwrap() / 19);
        ok(&format!("Content-Type: text/plain\n{lines}"), text)
    })
}

fn compressing(origin: &Noting) -> Value {
    let mut routes = origin.routes(json!(true));
    let steps = routes.as_array_mut().unwrap();
    steps.insert(0, json!({ "when": { "path": "/metrics" }, "metrics": {} }));
    steps.insert(1, json!({ "encode": ["zstd", "gzip"] }));
    site(routes)
}

fn decoded(coding: Option<&str>, body: &[u8]) -> String {
    let text = match coding {
        None => body.to_vec(),
        Some("gzip") => {
            let mut text = Vec::new();
            let read = flate2::read::GzDecoder::new(body).read_to_end(&mut text);
            read.expect("gzip");
            text
        }
        Some("zstd") => zstd::decode_all(body).expect("zstd"),
        Some(other) => panic!("encoded with {other}"),
    };
    String::from_utf8(text).unwrap()
}

fn objects(proxy: &Proxy) -> u64 {
    let metrics = get(proxy, "/metrics", "").text();
    let mut lines = metrics.lines();
    let count = lines.find_map(|line| line.strip_prefix("upstreamer_cache_objects "));
    count.expect("the metric").parse().unwrap()
}

#[test]
fn a_hit_is_compressed_once_for_each_coding() {
    let origin = texts("Cache-Control: max-age=60");
    let proxy = Proxy::start(compressing(&origin));
    let text = get(&proxy, "/20000", "").text();
    assert_eq!(objects(&proxy), 1);
    for (coding, copies) in [("gzip", 1), ("zstd", 2)] {
        let ask = format!("Accept-Encoding: {coding}");
        let first = get(&proxy, "/20000", &ask);
        for _ in 0..8 {
            let hit = get(&proxy, "/20000", &ask);
            assert_eq!(hit.header("content-encoding"), Some(coding));
            assert_eq!(hit.header("vary"), Some("Accept-Encoding"));
            let len = hit.header("content-length").map(|len| len.parse().unwrap());
            assert_eq!(len, Some(hit.body.len()));
            assert!(decoded(Some(coding), &hit.body) == text && hit.body == first.body);
        }
        assert_eq!(objects(&proxy), 1 + copies, "one copy more, in {coding}");
    }
    assert_eq!(get(&proxy, "/20000", "").text(), text);
    let part = get(&proxy, "/20000", "Accept-Encoding: gzip\nRange: bytes=0-99");
    assert_eq!((part.status, part.header("content-encoding")), (206, None));
    assert_eq!(part.text(), text[..100]);
    assert_eq!(origin.count(), 1);

    assert_eq!(
        ask(&proxy, "POST", "/20000", "Content-Length: 0").status,
        200
    );
    let next = get(&proxy, "/20000", "").text();
    assert_ne!(next, text);
    for _ in 0..2 {
        let hit = get(&proxy, "/20000", "Accept-Encoding: gzip");
        let hit = decoded(hit.header("content-encoding"), &hit.body);
        assert!(hit == next, "no copy of what was removed");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_long_body_is_compressed_beside_the_requests_for_it() {
    let origin = texts("Cache-Control: max-age=60");
    let routes = compressing(&origin)[0]["routes"].take();
    let (_proxy, port) = tls_proxy(routes);
    let mut h2 = H2::connect(port.addr, HOST).await.unwrap();
    let mut h3 = H3::connect(port.addr, HOST).await.unwrap();
    let text = h2.get("/3000000").await.unwrap().text();
    h3.get("/3000000").await.unwrap();
    for coding in ["gzip", "zstd"] {
        let request = |uri: String| {
            let request = http::Request::get(uri).header("accept-encoding", coding);
            request.body(()).unwrap()
        };
        let asking = async {
            loop {
                let replies = [
                    h2.fetch(request(h2.uri("/3000000"))).await.unwrap(),
                    h3.fetch(request(h3.uri("/3000000"))).await.unwrap(),
                ];
                let copies = replies.map(|reply| {
                    assert_eq!(reply.headers["content-encoding"], coding);
                    assert!(decoded(Some(coding), &reply.body)[2..] == text[2..]);
                    reply.headers.contains_key("content-length")
                });
                if copies == [true; 2] {
                    break;
                }
            }
        };
        let asking = tokio::time::timeout(PATIENCE, asking);
        asking.await.expect("there is a copy");
    }
    assert_eq!(origin.count(), 2, "one for each spelling of the host");
}

#[test]
fn a_copy_outlives_a_304_and_not_a_new_page() {
    let changed = Arc::new(AtomicBool::new(false));
    let origin = Noting::answering({
        let changed = changed.clone();
        move |request| {
            let (tag, word) = match changed.load(SeqCst) {
                false => ("\"1\"", "first, "),
                true => ("\"2\"", "second, "),
            };
            let lines = format!("Cache-Control: max-age=0\nContent-Type: text/plain\nETag: {tag}");
            match request.header("if-none-match") == Some(tag) {
                true => answer("304 Not Modified", &lines, ""),
                false => ok(&lines, word.repeat(30_000)),
            }
        }
    });
    let proxy = Proxy::start(compressing(&origin));
    let ask = || {
        let hit = get(&proxy, "/", "Accept-Encoding: zstd");
        let text = decoded(hit.header("content-encoding"), &hit.body);
        (hit.header("content-length").is_some(), text)
    };
    let first = "first, ".repeat(30_000);
    assert!(ask() == (false, first.clone()), "from the origin");
    eventually("there is a copy", || ask() == (true, first.clone()));
    for _ in 0..3 {
        let before = origin.count();
        assert!(ask() == (true, first.clone()));
        assert_eq!(origin.count(), before + 1, "each use is confirmed");
    }
    changed.store(true, SeqCst);
    let second = "second, ".repeat(30_000);
    assert!(ask() == (false, second.clone()));
    eventually("there is a copy of it", || ask() == (true, second.clone()));
}

#[test]
fn response_headers_are_edited_on_hits_too() {
    let origin = Noting::numbering("Cache-Control: max-age=60\nX-Powered-By: origin\nX-Own: 1");
    let mut sites = site(json!([
        { "headers": {
            "X-You": "{header.x-me}", "X-Powered-By": false,
            "Set-Cookie": "seen={header.x-me}", "Cache-Control": "no-store",
        } },
        { "proxy": { "to": origin.origin.url(), "cache": true } },
    ]));
    sites[0]["headers"] = json!({ "X-Site": "s" });
    let proxy = Proxy::start(sites);
    for me in ["a", "b", "c"] {
        let response = get(&proxy, "/", &format!("X-Me: {me}"));
        assert_eq!(response.text(), "1");
        assert_eq!(response.header("x-you"), Some(me));
        assert_eq!(response.header("set-cookie"), Some(&*format!("seen={me}")));
        assert_eq!(response.header("cache-control"), Some("no-store"));
        assert_eq!(response.header("x-powered-by"), None);
        assert_eq!(response.header("x-own"), Some("1"));
        assert_eq!(response.header("x-site"), Some("s"));
    }
}

#[test]
fn a_hit_takes_from_a_limit_and_its_refusal_is_not_stored() {
    let origin = Noting::numbering("Cache-Control: max-age=60");
    let proxy = Proxy::start(site(json!([
        { "limit": { "rate": "1/h", "burst": 3, "key": "{header.x-me}" } },
        { "proxy": { "to": origin.origin.url(), "cache": true } },
    ])));
    let status = |me: &str| get(&proxy, "/", &format!("X-Me: {me}")).status;
    assert_eq!([(); 4].map(|()| status("a")), [200, 200, 200, 429]);
    assert_eq!([(); 4].map(|()| status("b")), [200, 200, 200, 429]);
    assert_eq!(origin.count(), 1);
}

#[test]
fn error_routes_answer_where_no_stored_response_can() {
    let page = Page::new(STALE, FRESH);
    let mut sites = site(json!([{ "proxy": {
        "to": page.noting.origin.url(),
        "cache": { "staleIfError": "10m", "ttl": "1h" },
    } }]));
    sites[0]["errors"] =
        json!([{ "status": [502], "routes": [{ "respond": { "body": "sorry" } }] }]);
    let proxy = Proxy::start(sites);
    get(&proxy, "/", "");
    page.answer(Some(b"HTTP/9".to_vec()));
    for _ in 0..2 {
        assert_eq!(get(&proxy, "/", "").text(), "page \"1\"");
        let error = get(&proxy, "/other", "");
        assert_eq!((error.status, &*error.text()), (502, "sorry"));
        assert_eq!(error.header("age"), None);
    }
    page.answer(None);
    assert_eq!(
        get(&proxy, "/other", "").text(),
        "page \"1\"",
        "the error is not stored"
    );
}

#[test]
fn clients_of_a_trusted_proxy_share_a_response() {
    let (dir, log) = (tempfile::tempdir().unwrap(), "access.log");
    let origin = Noting::answering(|request| {
        let varies = request
            .line()
            .contains("varies")
            .then_some("\nVary: X-Forwarded-For");
        let lines = format!("Cache-Control: max-age=60{}", varies.unwrap_or_default());
        ok(&lines, request.header("x-forwarded-for").unwrap())
    });
    let mut sites = site(json!([
        { "headers": { "X-You": "{remote_host}" } },
        { "limit": { "rate": "1/h", "burst": 2, "key": "{remote_host}" } },
        { "proxy": { "to": origin.origin.url(), "cache": true } },
    ]));
    sites[0]["accessLog"] = json!(dir.path().join(log));
    let top = json!({ "trustedProxies": { "from": ["127.0.0.0/8"], "header": "X-Forwarded-For" } });
    let proxy = Proxy::start_with(sites, top);
    for (client, status) in [
        ("192.0.2.1", 200),
        ("192.0.2.2", 200),
        ("192.0.2.1", 200),
        ("192.0.2.1", 429),
    ] {
        let response = get(&proxy, "/", &format!("X-Forwarded-For: {client}"));
        assert_eq!(response.status, status);
        if status == 200 {
            assert!(
                response.text().starts_with("192.0.2.1"),
                "the first client's response"
            );
            assert_eq!(response.header("x-you"), Some(client));
        }
    }
    assert_eq!(origin.count(), 1);
    for asked in [2, 3] {
        get(
            &proxy,
            "/varies",
            &format!("X-Forwarded-For: 192.0.2.{asked}0"),
        );
        assert_eq!(origin.count(), asked);
    }
    let lines = logged(&dir.path().join(log), 6);
    let results = |client: &str| {
        let of = lines.iter().filter(|line| line["remote_ip"] == client);
        let mut results: Vec<_> = of.map(|line| line["cache"].to_string()).collect();
        results.sort();
        results
    };
    assert_eq!(results("192.0.2.1"), ["\"hit\"", "\"miss\"", "null"]);
    assert_eq!(results("192.0.2.2"), ["\"hit\""]);
}

fn logged(path: &std::path::Path, count: usize) -> Vec<Value> {
    let read = || {
        let text = std::fs::read_to_string(path).unwrap_or_default();
        text.lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect::<Vec<Value>>()
    };
    eventually("the log is written", || read().len() >= count);
    read()
}

#[test]
fn every_way_of_answering_is_told_to_the_client_the_log_and_the_metrics() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("access.log");
    let page = Page::new(
        "Cache-Control: max-age=60, stale-if-error=600\nAge: 70\nVary: X-A",
        FRESH,
    );
    let mut sites = site(json!([
        { "when": { "path": "/metrics" }, "metrics": {} },
        { "when": { "path": "/plain" }, "respond": {} },
        { "name": "pages", "proxy": {
            "to": page.noting.origin.url(),
            "cache": { "statusHeader": true },
        } },
    ]));
    sites[0]["accessLog"] = json!(log);
    let proxy = Proxy::start(sites);
    let status = |method: &str, path: &str, lines: &str| {
        let response = ask(&proxy, method, path, lines);
        response.header("cache-status").map(str::to_owned)
    };
    assert_eq!(status("GET", "/plain", ""), None);
    let told = |method, path, lines| status(method, path, lines).expect("Cache-Status");
    assert_eq!(
        told("GET", "/", ""),
        "upstreamer; fwd=uri-miss; stored; ttl=-10"
    );
    assert_eq!(
        told("GET", "/", "X-A: 1"),
        "upstreamer; fwd=vary-miss; stored; ttl=-10"
    );
    page.answer(Some(answer("503 Service Unavailable", "", "")));
    assert_eq!(
        told("GET", "/", ""),
        "upstreamer; fwd=stale; fwd-status=503; ttl=-10"
    );
    page.answer(None);
    assert_eq!(
        told("GET", "/", ""),
        "upstreamer; fwd=stale; fwd-status=304; stored; ttl=60"
    );
    let hit = told("GET", "/", "");
    assert!(hit.starts_with("upstreamer; hit; ttl="), "{hit}");
    assert_eq!(
        told("POST", "/", "Content-Length: 0"),
        "upstreamer; fwd=method"
    );
    assert_eq!(
        told("GET", "/", "If-Match: \"1\""),
        "upstreamer; fwd=bypass"
    );

    let lines = logged(&log, 8);
    let mut results: Vec<_> = lines.iter().map(|line| line["cache"].to_string()).collect();
    results.sort();
    let expected = [
        "\"bypass\"",
        "\"bypass\"",
        "\"hit\"",
        "\"miss\"",
        "\"miss\"",
        "\"revalidated\"",
        "\"stale\"",
        "null",
    ];
    assert_eq!(results, expected);
    let of = |result: &str| {
        let line = lines.iter().find(|line| line["cache"] == result);
        line.unwrap()["upstream"].clone()
    };
    assert_eq!(of("hit"), Value::Null, "a hit has no origin");
    assert_eq!(of("revalidated"), page.noting.origin.addr.to_string());

    let sample = |name: &str| {
        let text = get(&proxy, "/metrics", "").text();
        let line = text
            .lines()
            .find(|line| line.starts_with(name) && !line.starts_with('#'));
        line.and_then(|line| line.rsplit_once(' ')?.1.parse::<u64>().ok())
    };
    let result = |result: &str| {
        let labels = format!("{{site=\"test\",route=\"pages\",result=\"{result}\"}}");
        sample(&format!("upstreamer_cache_requests_total{labels}"))
    };
    let expected = [
        ("bypass", 2),
        ("hit", 1),
        ("miss", 2),
        ("stale", 1),
        ("revalidated", 1),
    ];
    eventually("every core has published", || {
        expected.iter().all(|&(name, n)| result(name) == Some(n))
    });
    assert_eq!(sample("upstreamer_cache_objects"), Some(0));
    assert!(sample("upstreamer_cache_bytes") > Some(0));
    assert_eq!(sample("upstreamer_cache_evictions_total"), Some(0));
    assert_eq!(sample("upstreamer_cache_no_room_total"), Some(0));
    assert_eq!(sample("upstreamer_cache_disk_errors_total"), None);
}

#[test]
fn a_tunnel_through_a_cached_step_is_none_of_the_caches() {
    let origin = Noting::answering(|_| {
        b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: echo\r\nConnection: Upgrade\r\n\r\n".to_vec()
    });
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("access.log");
    let mut sites = site(origin.routes(json!({ "statusHeader": true })));
    sites[0]["accessLog"] = json!(log);
    let proxy = Proxy::start(sites);
    let mut client = proxy.client();
    client
        .send(b"GET / HTTP/1.1\r\nHost: test\r\nUpgrade: echo\r\nConnection: Upgrade\r\n\r\n")
        .unwrap();
    let head = client.head().unwrap();
    assert!(head.starts_with("HTTP/1.1 101 "), "{head}");
    assert_eq!(support::header(&head, "cache-status"), None);
    drop(client);
    let line = &logged(&log, 1)[0];
    assert_eq!(
        (&line["status"], &line["cache"]),
        (&json!(101), &Value::Null)
    );
}

#[cfg(not(target_os = "macos"))]
fn threads(pid: u32) -> usize {
    let tasks = std::fs::read_dir(format!("/proc/{pid}/task"));
    tasks.expect("the process runs").count()
}

#[cfg(target_os = "macos")]
fn threads(pid: u32) -> usize {
    // SAFETY: a zeroed proc_taskinfo is a valid value of the plain C struct.
    let mut info: libc::proc_taskinfo = unsafe { std::mem::zeroed() };
    let size = std::mem::size_of_val(&info) as libc::c_int;
    // SAFETY: proc_pidinfo writes at most `size` bytes into `info`.
    let written = unsafe {
        libc::proc_pidinfo(
            pid as libc::c_int,
            libc::PROC_PIDTASKINFO,
            0,
            (&raw mut info).cast(),
            size,
        )
    };
    assert_eq!(written, size, "the process runs");
    info.pti_threadnum as usize
}

#[test]
fn a_reload_keeps_the_cache_and_one_of_another_size_starts_empty() {
    let origin = Noting::numbering("Cache-Control: max-age=600");
    let size = |size: &str| json!({ "cache": { "size": size } });
    let proxy = Proxy::start_with(site(origin.routes(json!(true))), size("64MiB"));
    let body = || get(&proxy, "/", "").text();
    let before = threads(proxy.pid());
    assert_eq!((body(), body()), ("1".into(), "1".into()));

    let mut sites = site(origin.routes(json!({ "statusHeader": true })));
    sites[0]["name"] = json!("renamed");
    proxy.rewrite_with(sites, size("64MiB"));
    proxy.reload();
    let response = get(&proxy, "/", "");
    assert!(
        response
            .header("cache-status")
            .unwrap()
            .starts_with("upstreamer; hit")
    );
    assert_eq!(response.text(), "1");

    proxy.rewrite_with(site(origin.routes(json!(true))), size("32MiB"));
    proxy.reload();
    assert_eq!((body(), body()), ("2".into(), "2".into()));
    eventually("one store is left", || threads(proxy.pid()) == before);

    proxy.rewrite(site(origin.routes(json!(false))));
    proxy.reload();
    assert_eq!((body(), body()), ("3".into(), "4".into()));
    eventually("no store is left", || threads(proxy.pid()) == before - 1);
}

#[test]
fn a_response_under_way_survives_the_store_it_was_meant_for() {
    let origin = Halting::new("Cache-Control: max-age=60", true);
    let proxy = origin.cached();
    let mut leader = halfway(&proxy);
    let top = json!({ "cache": { "size": "128MiB" } });
    proxy.rewrite_with(site(origin.routes()), top);
    proxy.reload();
    origin.gate.open();
    assert!(leader.bytes(Halting::LEN) == Halting::body());
    assert_eq!(leader.get("/").status, 200);
    assert_eq!(origin.asked(), 2);
    eventually("the new store has it", || {
        get(&proxy, "/", "").header("age").is_some()
    });
    let asked = origin.asked();
    assert_eq!(leader.get("/").status, 200);
    assert_eq!(origin.asked(), asked);
}

#[test]
fn what_a_request_changes_is_dropped_from_a_store_made_meanwhile() {
    let gate = Gate::default();
    let origin = Noting::answering({
        let (gate, posted) = (gate.clone(), AtomicBool::new(false));
        move |request| {
            if request.line().starts_with("POST") {
                gate.pass();
                posted.store(true, SeqCst);
            }
            let page = match posted.load(SeqCst) {
                true => "new",
                false => "old",
            };
            ok("Cache-Control: max-age=600", page)
        }
    });
    let proxy = origin.cached(json!(true));
    std::thread::scope(|scope| {
        let post = scope.spawn(|| ask(&proxy, "POST", "/", "Content-Length: 0"));
        eventually("the origin has the POST", || origin.count() == 1);
        let top = json!({ "cache": { "size": "32MiB" } });
        proxy.rewrite_with(site(origin.routes(json!(true))), top);
        proxy.reload();
        assert_eq!(get(&proxy, "/", "").text(), "old");
        gate.open();
        assert_eq!(post.join().unwrap().status, 200);
    });
    assert_eq!(get(&proxy, "/", "").text(), "new");
}

#[test]
fn a_stop_ends_the_process_with_a_fill_and_a_revalidation_under_way() {
    let page = Page::new(STALE_SWR, FRESH);
    let mut proxy = page.noting.cached(json!(true));
    get(&proxy, "/", "");
    let gate = page.close();
    get(&proxy, "/", "");
    eventually("the origin is asked", || page.noting.count() == 2);
    proxy.signal(libc::SIGTERM);
    let status = proxy.exit_within(Duration::from_secs(5)).expect("it stops");
    assert!(status.success(), "{status}");
    gate.open();
}
