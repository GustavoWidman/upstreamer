//! Features that meet: each test drives the real binary through a combination of features,
//! protocols or lifecycle events whose interaction no single feature's tests cover. The
//! ledger in `docs/conformance/interactions.md` names the test of each combination.

mod support;

use serde_json::json;
use std::io::{BufRead, BufReader, Write};
use std::time::{Duration, Instant};
use support::{Client, Origin, Proxy, closed_addr, ok, site};

/// An origin that grants `Upgrade: echo` and then sends every line it reads back.
fn echo_tunnel_origin() -> Origin {
    Origin::start(|stream, _| {
        let mut conn = Client::over(stream.try_clone().unwrap());
        let Some(request) = conn.request() else {
            return;
        };
        assert_eq!(request.header("upgrade"), Some("echo"), "{}", request.head);
        conn.send(
            b"HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: echo\r\n\r\n",
        )
        .unwrap();
        let mut lines = BufReader::new(stream);
        let mut out = lines.get_ref().try_clone().unwrap();
        let mut line = String::new();
        while matches!(lines.read_line(&mut line), Ok(n) if n > 0) {
            if out.write_all(line.as_bytes()).is_err() {
                return;
            }
            line.clear();
        }
    })
}

/// Opens an `Upgrade: echo` tunnel through `proxy`, with `extra` request fields.
fn open_tunnel(proxy: &Proxy, extra: &str) -> (Client, String) {
    let mut client = proxy.client();
    client
        .send(
            format!(
                "GET /tunnel HTTP/1.1\r\nHost: test\r\nConnection: upgrade\r\nUpgrade: echo\r\n{extra}\r\n"
            )
            .as_bytes(),
        )
        .unwrap();
    let head = client.head().expect("a response to the upgrade");
    assert!(head.starts_with("HTTP/1.1 101 "), "{head}");
    (client, head)
}

/// Sends a line through an open tunnel and reads its echo.
fn echoed(client: &mut Client, line: &str) -> String {
    client.send(format!("{line}\n").as_bytes()).unwrap();
    client.head_line()
}

#[test]
fn the_client_a_trusted_proxy_names_has_a_rate_limit_bucket_of_its_own() {
    let proxy = Proxy::start_with(
        site(json!([
            { "limit": { "rate": "1/h", "burst": 1 } },
            { "respond": { "body": "ok" } },
        ])),
        json!({ "trustedProxies": { "from": ["127.0.0.0/8"], "header": "X-Real-IP" } }),
    );
    let mut client = proxy.client();
    let as_client = |client: &mut Client, ip: &str| {
        client
            .roundtrip(&format!(
                "GET / HTTP/1.1\r\nHost: test\r\nX-Real-IP: {ip}\r\n\r\n"
            ))
            .status
    };
    assert_eq!(as_client(&mut client, "198.51.100.1"), 200);
    assert_eq!(
        as_client(&mut client, "198.51.100.1"),
        429,
        "the forwarded client used its burst"
    );
    assert_eq!(
        as_client(&mut client, "203.0.113.9"),
        200,
        "another client behind the same trusted peer has a bucket of its own"
    );
}

#[test]
fn a_tunnel_open_at_a_stop_runs_until_the_shutdown_deadline() {
    let origin = echo_tunnel_origin();
    let mut proxy = Proxy::start_with(
        site(json!([{ "proxy": origin.url() }])),
        json!({ "timeouts": { "shutdown": "2s" } }),
    );
    let (mut client, _) = open_tunnel(&proxy, "");
    assert_eq!(echoed(&mut client, "before"), "before\n");
    let stopped = Instant::now();
    proxy.signal(libc::SIGTERM);
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(
        echoed(&mut client, "during the drain"),
        "during the drain\n",
        "a tunnel runs on while the process drains"
    );
    assert!(client.closed(), "the tunnel is cut at the deadline");
    let cut = stopped.elapsed();
    assert!(
        cut >= Duration::from_millis(1500),
        "cut after {cut:?}, before the shutdown deadline"
    );
    let status = proxy.exit_within(Duration::from_secs(10));
    assert!(status.is_some_and(|s| s.success()), "{status:?}");
}

#[test]
fn a_tunnel_outlives_a_reload_and_the_next_request_sees_the_new_config() {
    let origin = echo_tunnel_origin();
    let proxy = Proxy::start(site(json!([{ "proxy": origin.url() }])));
    let (mut client, _) = open_tunnel(&proxy, "");
    assert_eq!(echoed(&mut client, "before"), "before\n");
    proxy.rewrite(site(json!([{ "respond": { "body": "reloaded" } }])));
    let status = proxy.reload();
    assert!(!status.contains("failed"), "{status}");
    assert_eq!(
        proxy.client().get("/").text(),
        "reloaded",
        "a new connection gets the new config"
    );
    assert_eq!(
        echoed(&mut client, "after"),
        "after\n",
        "the tunnel opened before the reload still runs"
    );
}

#[test]
fn an_upgrade_through_an_encode_step_tunnels_uncompressed() {
    let origin = echo_tunnel_origin();
    let proxy = Proxy::start(site(json!([
        { "encode": ["gzip"] },
        { "proxy": origin.url() },
    ])));
    let (mut client, head) = open_tunnel(&proxy, "Accept-Encoding: gzip\r\n");
    assert_eq!(support::header(&head, "content-encoding"), None, "{head}");
    assert_eq!(echoed(&mut client, "plain"), "plain\n");
}

#[test]
fn an_error_route_that_proxies_keeps_the_failed_requests_body_from_its_origin() {
    let error_pages = Origin::answering(|request| {
        let mut seen = request.head.clone();
        seen.push_str(&format!("body={}", String::from_utf8_lossy(&request.body)));
        ok(&seen)
    });
    let proxy = Proxy::start(json!([{
        "name": "test",
        "hosts": ["*"],
        "routes": [{ "proxy": format!("http://{}", closed_addr()) }],
        "errors": [{ "status": [502], "routes": [{ "proxy": error_pages.url() }] }],
    }]));
    let mut client = proxy.client();
    let first = client
        .roundtrip("POST /upload HTTP/1.1\r\nHost: test\r\nContent-Length: 11\r\n\r\nhello world");
    let seen = first.text().to_ascii_lowercase();
    assert!(seen.starts_with("post /upload http/1.1\r\n"), "{seen}");
    assert!(
        !seen.contains("content-length") && !seen.contains("transfer-encoding"),
        "the error origin is not told of a body it does not get: {seen}"
    );
    assert!(seen.ends_with("body="), "{seen}");
    let second = client.get("/next");
    assert!(
        second
            .text()
            .to_ascii_lowercase()
            .starts_with("get /next http/1.1\r\n"),
        "the unread body was skipped, not read as the next request: {}",
        second.text()
    );
}

#[test]
fn an_upgrade_a_local_route_answers_gets_the_page_and_keeps_its_connection() {
    let proxy = Proxy::start(site(json!([{ "respond": { "body": "a page" } }])));
    let mut client = proxy.client();
    let page = client.roundtrip(
        "GET /chat HTTP/1.1\r\nHost: test\r\nConnection: upgrade\r\nUpgrade: websocket\r\n\r\n",
    );
    assert_eq!((page.status, page.text().as_str()), (200, "a page"));
    assert_eq!(
        page.header("upgrade"),
        None,
        "RFC 9110 §7.8: the upgrade is ignored"
    );
    assert_eq!(
        client.get("/next").text(),
        "a page",
        "the connection stays HTTP/1.1"
    );
}

#[test]
fn an_upgrade_moves_to_the_next_origin_of_a_pool_when_one_refuses() {
    let origin = echo_tunnel_origin();
    let proxy = Proxy::start_with(
        site(json!([{ "proxy": {
            "to": [format!("http://{}", closed_addr()), origin.url()],
            "health": { "passive": { "maxFails": 0 } },
        } }])),
        json!({ "workers": 1 }),
    );
    for round in 0..2 {
        let (mut client, _) = open_tunnel(&proxy, "");
        assert_eq!(echoed(&mut client, "line"), "line\n", "tunnel {round}");
    }
}

#[test]
fn an_http_1_0_client_gets_a_compressed_body_delimited_by_the_close() {
    let dir = tempfile::tempdir().unwrap();
    let page = "<p>paragraph</p>\n".repeat(200);
    std::fs::write(dir.path().join("page.html"), &page).unwrap();
    let proxy = Proxy::start(site(json!([
        { "encode": ["gzip"] },
        { "files": { "root": dir.path() } },
    ])));
    let mut client = proxy.client();
    let response =
        client.roundtrip("GET /page.html HTTP/1.0\r\nHost: test\r\nAccept-Encoding: gzip\r\n\r\n");
    assert_eq!(response.header("content-encoding"), Some("gzip"));
    assert_eq!(
        response.header("transfer-encoding"),
        None,
        "HTTP/1.0 has no chunked coding: {}",
        response.head
    );
    assert_eq!(response.header("connection"), Some("close"));
    let mut decoded = String::new();
    std::io::Read::read_to_string(
        &mut flate2::read::GzDecoder::new(&response.body[..]),
        &mut decoded,
    )
    .unwrap();
    assert_eq!(decoded, page);
}

#[test]
fn a_refused_request_that_expects_100_continue_never_gets_it() {
    let proxy = Proxy::start(site(json!([
        { "limit": { "rate": "1/h", "burst": 1, "key": "all" } },
        { "respond": { "body": "ok" } },
    ])));
    let mut client = proxy.client();
    assert_eq!(client.get("/").status, 200);
    client
        .send(b"PUT /f HTTP/1.1\r\nHost: test\r\nContent-Length: 100000\r\nExpect: 100-continue\r\n\r\n")
        .unwrap();
    let head = client.head().expect("a final response");
    assert!(
        head.starts_with("HTTP/1.1 429 "),
        "the refusal, not 100 Continue: {head}"
    );
    assert_eq!(
        support::header(&head, "connection"),
        Some("close"),
        "the body the client still holds back cannot be skipped: {head}"
    );
}

#[test]
fn a_hash_balance_keys_on_the_client_a_trusted_proxy_names() {
    let seen = |name: &'static str| Origin::answering(move |_| ok(name));
    let (a, b) = (seen("a"), seen("b"));
    let proxy = Proxy::start_with(
        site(json!([{ "proxy": {
            "to": [a.url(), b.url()],
            "balance": { "hash": "{remote_host}" },
        } }])),
        json!({ "trustedProxies": { "from": ["127.0.0.0/8"], "header": "X-Real-IP" } }),
    );
    let mut client = proxy.client();
    let mut origin_of = |ip: &str| {
        let answers: Vec<String> = (0..4)
            .map(|_| {
                client
                    .roundtrip(&format!(
                        "GET / HTTP/1.1\r\nHost: test\r\nX-Real-IP: {ip}\r\n\r\n"
                    ))
                    .text()
            })
            .collect();
        assert!(
            answers.iter().all(|a| *a == answers[0]),
            "{ip} sticks to one origin: {answers:?}"
        );
        answers[0].clone()
    };
    let origins: Vec<String> = (1..=16)
        .map(|i| origin_of(&format!("198.51.100.{i}")))
        .collect();
    assert!(
        origins.iter().any(|o| o == "a") && origins.iter().any(|o| o == "b"),
        "forwarded clients behind one peer spread over the pool: {origins:?}"
    );
}

#[test]
fn compression_leaves_encoded_partial_and_no_transform_answers_as_they_are() {
    const PAGE: usize = 4096;
    let origin = Origin::answering(|request| {
        let path = request.line().split(' ').nth(1).unwrap_or_default();
        let field = match path {
            "/encoded" => "Content-Encoding: br\r\n",
            "/partial" => "Content-Range: bytes 0-4095/10000\r\n",
            _ => "Cache-Control: no-transform\r\n",
        };
        let status = if path == "/partial" {
            "206 Partial Content"
        } else {
            "200 OK"
        };
        let mut response = format!(
            "HTTP/1.1 {status}\r\nContent-Type: text/html\r\n{field}Content-Length: {PAGE}\r\n\r\n"
        )
        .into_bytes();
        response.extend(std::iter::repeat_n(b'a', PAGE));
        response
    });
    let dir = tempfile::tempdir().unwrap();
    let page = "<p>paragraph</p>\n".repeat(200);
    std::fs::write(dir.path().join("page.html"), &page).unwrap();
    let proxy = Proxy::start(site(json!([
        { "encode": ["gzip"] },
        { "when": { "path": "/page.html" }, "files": { "root": dir.path() } },
        { "proxy": origin.url() },
    ])));
    let mut client = proxy.client();
    for (path, coding) in [
        ("/encoded", Some("br")),
        ("/partial", None),
        ("/kept", None),
    ] {
        let response = client.roundtrip(&format!(
            "GET {path} HTTP/1.1\r\nHost: test\r\nAccept-Encoding: gzip\r\n\r\n"
        ));
        assert_eq!(
            response.header("content-encoding"),
            coding,
            "{path}: {}",
            response.head
        );
        assert_eq!(
            response.body,
            vec![b'a'; PAGE],
            "{path}: the origin's bytes"
        );
    }
    let range = client.roundtrip(
        "GET /page.html HTTP/1.1\r\nHost: test\r\nAccept-Encoding: gzip\r\nRange: bytes=0-99\r\n\r\n",
    );
    assert_eq!(range.status, 206, "{}", range.head);
    assert_eq!(range.header("content-encoding"), None, "{}", range.head);
    assert_eq!(range.body, page.as_bytes()[..100]);
    assert_eq!(
        range.header("vary"),
        Some("Accept-Encoding"),
        "the whole file would have been compressed: {}",
        range.head
    );
}

#[test]
fn an_absolute_form_target_picks_the_site_and_the_host_its_origin_reads() {
    let origin = Origin::answering(|request| ok(&request.head));
    let site_for = |host: &str| {
        json!({
            "name": host,
            "hosts": [host],
            "routes": [{ "proxy": { "to": origin.url(), "headers": { "X-Site": host } } }],
        })
    };
    let proxy = Proxy::start(json!([site_for("a.test"), site_for("b.test")]));
    let seen = proxy
        .client()
        .roundtrip("GET http://a.test/x HTTP/1.1\r\nHost: b.test\r\n\r\n")
        .text()
        .to_ascii_lowercase();
    assert!(seen.starts_with("get /x http/1.1\r\n"), "{seen}");
    assert_eq!(support::header(&seen, "x-site"), Some("a.test"), "{seen}");
    assert_eq!(
        support::header(&seen, "host"),
        Some("a.test"),
        "RFC 9112 §3.2.2: the target's authority replaces Host: {seen}"
    );
}

#[test]
fn a_step_cannot_label_a_body_with_a_coding_compression_did_not_apply() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.json");
    std::fs::write(
        &path,
        json!({ "version": 1, "sites": site(json!([
            { "encode": ["gzip"] },
            { "headers": { "Content-Encoding": "gzip" } },
            { "respond": { "body": "plain" } },
        ])) })
        .to_string(),
    )
    .unwrap();
    let errors = upstreamer::check(upstreamer::CheckInput::Config { path, expect: None })
        .expect_err("Content-Encoding is the protocol layer's");
    let messages: Vec<String> = errors.iter().map(ToString::to_string).collect();
    assert!(
        messages.len() == 1 && messages[0].contains("`Content-Encoding` is a framing"),
        "{messages:?}"
    );
}
