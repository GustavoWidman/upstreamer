//! Request body limits (`limits.maxBody` and `maxBody` steps) through the real binary: what a
//! client is answered and what its origin sees, over HTTP/1.1, HTTP/2 and HTTP/3, for bodies
//! that declare their length and bodies that do not.

mod support;

use bytes::Bytes;
use serde_json::{Value, json};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};
use support::clients::{H2, H3, read_h2, reserve_udp};
use support::{Client, Origin, PATIENCE, Proxy, Reserved, dechunk, eventually, ok, site};

const HOST: &str = "upload.test";
const LIMIT: usize = 1000;

/// An origin that answers with the number of body bytes it got.
fn counting_origin() -> Origin {
    Origin::answering(|request| {
        let len = match request.header("transfer-encoding") {
            Some(_) => dechunk(&request.body).len(),
            None => request.body.len(),
        };
        ok(&len.to_string())
    })
}

/// The proxy serving one site over HTTPS and HTTP/3, on one worker.
fn tls_proxy(routes: Value, errors: Value) -> (Proxy, Reserved) {
    let port = reserve_udp();
    let sites = json!([{
        "name": HOST,
        "hosts": [HOST],
        "listen": [port.addr],
        "tls": {
            "cert": "/nonexistent/upload.crt",
            "key": "/nonexistent/upload.key",
            "redirectHttp": false,
            "http3": true,
        },
        "routes": routes,
        "errors": errors,
    }]);
    (Proxy::start_with(sites, json!({ "workers": 1 })), port)
}

fn post_with_length(path: &str, len: usize) -> String {
    format!(
        "POST {path} HTTP/1.1\r\nHost: test\r\nContent-Length: {len}\r\n\r\n{}",
        "x".repeat(len)
    )
}

/// The body in chunks of at most 300 bytes, one with an extension.
fn post_chunked(path: &str, len: usize) -> String {
    let mut request =
        format!("POST {path} HTTP/1.1\r\nHost: test\r\nTransfer-Encoding: chunked\r\n\r\n");
    let mut left = len;
    while left > 0 {
        let n = left.min(300);
        request.push_str(&format!("{n:x};part=1\r\n{}\r\n", "x".repeat(n)));
        left -= n;
    }
    request + "0\r\n\r\n"
}

/// The bytes an origin reads of a connection until it closes, handed over at the close, and
/// each read as it happens.
fn recording_origin() -> (Origin, mpsc::Receiver<Vec<u8>>, mpsc::Receiver<Vec<u8>>) {
    let (read, reads) = mpsc::channel();
    let (closed, closes) = mpsc::channel();
    let origin = Origin::start(move |mut stream, _| {
        let mut all = Vec::new();
        let mut buf = [0u8; 4096];
        while let Ok(n @ 1..) = std::io::Read::read(&mut stream, &mut buf) {
            all.extend_from_slice(&buf[..n]);
            let _ = read.send(buf[..n].to_vec());
        }
        let _ = closed.send(all);
    });
    (origin, reads, closes)
}

/// The data of a chunked request cut short: the bytes `x` after its head.
fn data_sent(raw: &[u8]) -> usize {
    let head = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
    raw[head..].iter().filter(|&&b| b == b'x').count()
}

#[test]
fn an_http1_body_passes_up_to_its_limit_and_not_a_byte_further() {
    let origin = counting_origin();
    let proxy = Proxy::start(site(
        json!([{ "maxBody": LIMIT }, { "proxy": origin.url() }]),
    ));
    for request in [post_with_length, post_chunked] {
        for len in [0, LIMIT - 1, LIMIT] {
            let mut client = proxy.client();
            let response = client.roundtrip(&request("/", len));
            assert_eq!(
                (response.status, response.text()),
                (200, len.to_string()),
                "{}",
                response.head
            );
            assert_eq!(client.get("/").status, 200, "the connection goes on");
        }
        let refused = proxy.client().roundtrip(&request("/", LIMIT + 1));
        assert_eq!(refused.status, 413, "{}", refused.head);
        assert!(
            refused
                .head
                .starts_with("HTTP/1.1 413 Content Too Large\r\n")
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_http2_or_http3_body_passes_up_to_its_limit_and_its_connection_outlives_a_refusal() {
    let origin = counting_origin();
    let (_proxy, port) = tls_proxy(
        json!([{ "maxBody": LIMIT }, { "proxy": origin.url() }]),
        json!([]),
    );
    let mut h2 = H2::connect(port.addr, HOST).await.unwrap();
    let mut h3 = H3::connect(port.addr, HOST).await.unwrap();
    for declared in [true, false] {
        for len in [LIMIT - 1, LIMIT, LIMIT + 1, LIMIT] {
            let body = vec![b'x'; len];
            let want = match len > LIMIT {
                true => (413, String::new()),
                false => (200, len.to_string()),
            };
            let reply = h2.post("/", &body, declared).await.unwrap();
            assert_eq!((reply.status, reply.text()), want, "h2 {len} {declared}");
            let reply = h3.post("/", &body, declared).await.unwrap();
            assert_eq!((reply.status, reply.text()), want, "h3 {len} {declared}");
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_declared_length_over_the_limit_reaches_no_origin() {
    let origin = counting_origin();
    let routes = json!([{ "maxBody": LIMIT }, { "proxy": origin.url() }]);
    let plain = Proxy::start(site(routes.clone()));
    let (_tls, port) = tls_proxy(routes, json!([]));
    let body = vec![b'x'; LIMIT + 1];
    let refused = plain.client().roundtrip(&post_with_length("/", body.len()));
    assert_eq!(refused.status, 413);
    let mut h2 = H2::connect(port.addr, HOST).await.unwrap();
    assert_eq!(h2.post("/", &body, true).await.unwrap().status, 413);
    let mut h3 = H3::connect(port.addr, HOST).await.unwrap();
    assert_eq!(h3.post("/", &body, true).await.unwrap().status, 413);
    assert_eq!(origin.connections(), 0);
}

#[test]
fn a_chunked_body_that_grows_past_its_limit_closes_both_connections() {
    let (origin, reads, closes) = recording_origin();
    let proxy = Proxy::start(site(
        json!([{ "maxBody": LIMIT }, { "proxy": origin.url() }]),
    ));
    let mut client = proxy.client();
    let chunk = format!("258\r\n{}\r\n", "x".repeat(600));
    client
        .send(
            format!("POST / HTTP/1.1\r\nHost: test\r\nTransfer-Encoding: chunked\r\n\r\n{chunk}")
                .as_bytes(),
        )
        .unwrap();
    let mut arrived = 0;
    while arrived < 600 {
        let read = reads.recv_timeout(PATIENCE).expect("the body streams");
        arrived += read.iter().filter(|&&b| b == b'x').count();
    }
    client.send(chunk.as_bytes()).unwrap();
    let refused = client.response(false).unwrap();
    assert_eq!(refused.status, 413, "{}", refused.head);
    assert_eq!(refused.header("connection"), Some("close"));
    assert!(client.closed());
    let raw = closes
        .recv_timeout(PATIENCE)
        .expect("the origin's connection closes");
    assert_eq!(
        data_sent(&raw),
        600,
        "the chunk that went over was held back"
    );
    assert!(
        !raw.ends_with(b"0\r\n\r\n"),
        "the origin sees a body cut short"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_http2_body_that_grows_past_its_limit_closes_its_origins_connection_only() {
    let (origin, _reads, closes) = recording_origin();
    let pages = counting_origin();
    let (_proxy, port) = tls_proxy(
        json!([
            { "maxBody": LIMIT },
            { "when": { "path": "/upload" }, "proxy": origin.url() },
            { "proxy": pages.url() },
        ]),
        json!([]),
    );
    let mut h2 = H2::connect(port.addr, HOST).await.unwrap();
    let (response, mut send) = h2.start_post("/upload", None).await.unwrap();
    for _ in 0..2 {
        send.send_data(Bytes::from(vec![b'x'; 600]), false).unwrap();
    }
    assert_eq!(read_h2(response).await.unwrap().status, 413);
    let raw = closes
        .recv_timeout(PATIENCE)
        .expect("the origin's connection closes");
    assert!(
        !raw.ends_with(b"0\r\n\r\n"),
        "the origin sees a body cut short"
    );
    let next = h2.post("/", b"next", false).await.unwrap();
    assert_eq!((next.status, next.text().as_str()), (200, "4"));
}

/// The answer to an HTTP/2 upload that goes over its limit after its origin has sent `early`.
async fn answer_after(early: &'static [u8]) -> (u16, Duration) {
    let (sent, early_sent) = mpsc::channel();
    let origin = Origin::start(move |stream, _| {
        let mut conn = Client::over(stream);
        if conn.head().is_some() {
            conn.send(early).unwrap();
            let _ = sent.send(());
            conn.rest();
        }
    });
    let (_proxy, port) = tls_proxy(
        json!([{ "maxBody": LIMIT }, { "proxy": origin.url() }]),
        json!([]),
    );
    let mut h2 = H2::connect(port.addr, HOST).await.unwrap();
    let (response, mut send) = h2.start_post("/", None).await.unwrap();
    send.send_data(Bytes::from(vec![b'x'; 600]), false).unwrap();
    tokio::task::spawn_blocking(move || early_sent.recv_timeout(PATIENCE).unwrap())
        .await
        .unwrap();
    // Loopback delivers the origin's bytes long before this passes.
    tokio::time::sleep(Duration::from_millis(100)).await;
    let over = Instant::now();
    send.send_data(Bytes::from(vec![b'x'; 600]), false).unwrap();
    let status = read_h2(response).await.unwrap().status;
    (status, over.elapsed())
}

#[tokio::test(flavor = "multi_thread")]
async fn an_answer_the_origin_gave_before_the_limit_was_passed_stands() {
    let (status, _) = answer_after(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n").await;
    assert_eq!(status, 403);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_interim_response_is_no_answer_to_wait_for() {
    let (status, waited) = answer_after(b"HTTP/1.1 100 Continue\r\n\r\n").await;
    assert_eq!(status, 413);
    assert!(waited < Duration::from_secs(5), "answered after {waited:?}");
}

#[test]
fn a_body_that_is_too_large_is_refused_without_100_continue() {
    let origin = counting_origin();
    let proxy = Proxy::start(site(
        json!([{ "maxBody": LIMIT }, { "proxy": origin.url() }]),
    ));
    let expecting = |len: usize| {
        format!(
            "PUT / HTTP/1.1\r\nHost: test\r\nContent-Length: {len}\r\nExpect: 100-continue\r\n\r\n"
        )
    };
    let mut client = proxy.client();
    client.send(expecting(LIMIT + 1).as_bytes()).unwrap();
    let head = client.head().expect("a final response");
    assert!(head.starts_with("HTTP/1.1 413 "), "{head}");
    assert_eq!(
        support::header(&head, "connection"),
        Some("close"),
        "{head}"
    );
    assert_eq!(origin.connections(), 0);

    let mut client = proxy.client();
    client.send(expecting(LIMIT).as_bytes()).unwrap();
    assert_eq!(client.head().unwrap(), "HTTP/1.1 100 Continue\r\n\r\n");
    client.send(&[b'x'; LIMIT]).unwrap();
    assert_eq!(client.response(false).unwrap().text(), LIMIT.to_string());
}

#[test]
fn the_last_max_body_step_that_runs_wins_over_the_top_level_limit() {
    let origin = counting_origin();
    let proxy = Proxy::start_with(
        site(json!([
            { "when": { "path": ["/site", "/large", "/any"] }, "maxBody": "1KB" },
            { "when": { "path": "/large" }, "maxBody": "2KB" },
            { "when": { "path": "/any" }, "maxBody": false },
            { "when": { "path": "/local" }, "respond": { "body": "local" } },
            { "proxy": origin.url() },
        ])),
        json!({ "limits": { "maxBody": 100 } }),
    );
    for request in [post_with_length, post_chunked] {
        for (path, len, status) in [
            ("/default", 100, 200),
            ("/default", 101, 413),
            ("/site", 1000, 200),
            ("/site", 1001, 413),
            ("/large", 2000, 200),
            ("/large", 2001, 413),
            ("/any", 50_000, 200),
        ] {
            let response = proxy.client().roundtrip(&request(path, len));
            assert_eq!(response.status, status, "{path} {len}");
        }
    }
    let local = proxy.client().roundtrip(&post_with_length("/local", 101));
    assert_eq!(local.status, 200, "only a proxy step reads the body");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_error_route_answers_a_body_that_is_too_large() {
    let origin = counting_origin();
    let pages = Origin::answering(|request| ok(&format!("page for {} bytes", request.body.len())));
    let routes = json!([{ "maxBody": LIMIT }, { "proxy": origin.url() }]);
    let (_tls, port) = tls_proxy(
        routes.clone(),
        json!([{ "status": [413], "routes": [
            { "headers": { "X-Limit": "1000" } },
            { "respond": { "body": "{err.status_code} {err.status_text}" } },
        ] }]),
    );
    let plain = Proxy::start(json!([{
        "name": "test", "hosts": ["*"], "routes": routes,
        "errors": [{ "status": [413], "routes": [{ "proxy": pages.url() }] }],
    }]));
    let body = vec![b'x'; LIMIT + 1];
    let mut h2 = H2::connect(port.addr, HOST).await.unwrap();
    for declared in [true, false] {
        let reply = h2.post("/", &body, declared).await.unwrap();
        assert_eq!(
            (reply.status, reply.text().as_str()),
            (413, "413 Content Too Large")
        );
    }
    for request in [post_with_length, post_chunked] {
        let page = plain.client().roundtrip(&request("/", LIMIT + 1));
        assert_eq!(
            page.text(),
            "page for 0 bytes",
            "an error route that proxies sends no body: {}",
            page.head
        );
    }
}

/// The sum of the samples of `family` whose labels contain `label`.
fn sum(text: &str, family: &str, label: &str) -> f64 {
    text.lines()
        .filter(|line| line.starts_with(&format!("{family}{{")) && line.contains(label))
        .filter_map(|line| line.rsplit_once(' ')?.1.parse::<f64>().ok())
        .sum()
}

#[test]
fn a_body_that_is_too_large_says_nothing_about_its_origin() {
    let uploads = Arc::new(AtomicUsize::new(0));
    let member = |name: &'static str| {
        let uploads = uploads.clone();
        Origin::start(move |stream, _| {
            let mut conn = Client::over(stream);
            while let Some(head) = conn.head() {
                if head.starts_with("PUT ") {
                    uploads.fetch_add(1, Ordering::SeqCst);
                    // The proxy cuts the body short.
                    conn.rest();
                    return;
                }
                conn.send(&ok(name)).unwrap();
            }
        })
    };
    let (a, b) = (member("a"), member("b"));
    let proxy = Proxy::start_with(
        site(json!([
            { "when": { "path": "/metrics" }, "metrics": {} },
            { "maxBody": LIMIT },
            { "proxy": {
                "to": [a.url(), b.url()],
                "retries": 1,
                "health": { "passive": { "maxFails": 1, "cooldown": "1h" } },
            } },
        ])),
        json!({ "workers": 1 }),
    );
    let mut client = proxy.client();
    client
        .send(b"PUT / HTTP/1.1\r\nHost: test\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nx\r\n")
        .unwrap();
    eventually("the upload reaches an origin", || {
        uploads.load(Ordering::SeqCst) == 1
    });
    client
        .send(format!("3e8\r\n{}\r\n", "x".repeat(LIMIT)).as_bytes())
        .unwrap();
    assert_eq!(client.response(false).unwrap().status, 413);

    let mut client = proxy.client();
    let pages: Vec<String> = (0..10).map(|_| client.get("/").text()).collect();
    assert_eq!(
        pages.iter().filter(|page| *page == "a").count(),
        5,
        "one failure ejects an origin, and neither is ejected: {pages:?}"
    );
    assert_eq!(uploads.load(Ordering::SeqCst), 1, "the PUT was not retried");
    eventually("the counters are published", || {
        let text = proxy.client().get("/metrics").text();
        sum(&text, "upstreamer_requests_total", "4xx") == 1.0
            && sum(&text, "upstreamer_upstream_responses_total", "") == 10.0
    });
    let text = proxy.client().get("/metrics").text();
    for family in [
        "upstreamer_upstream_failures_total",
        "upstreamer_upstream_retries_total",
    ] {
        assert!(text.contains(&format!("# TYPE {family} ")), "{text}");
        assert_eq!(sum(&text, family, ""), 0.0, "{family}\n{text}");
    }
}
