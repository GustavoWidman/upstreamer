mod support;

use serde_json::json;
use std::io::{Read, Write};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};
use support::{
    Client, Origin, PATIENCE, Proxy, closed_addr, eventually, ok, payload, sha256, site,
};

fn proxy_to(origin: &Origin) -> Proxy {
    Proxy::start(site(json!([{ "proxy": origin.url() }])))
}

#[test]
fn a_thousand_requests_reuse_one_upstream_connection() {
    let origin = Origin::answering(|_| ok("pooled"));
    let proxy = Proxy::start_with(
        site(json!([{ "proxy": origin.url() }])),
        json!({ "workers": 1 }),
    );
    let mut client = proxy.client();
    for _ in 0..1000 {
        let response = client.get("/");
        assert_eq!((response.status, response.text().as_str()), (200, "pooled"));
    }
    assert_eq!(origin.connections(), 1, "one upstream connection");
}

fn burst(clients: &mut [Client]) {
    for client in &mut *clients {
        client.send(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n").unwrap();
    }
    for client in clients {
        assert_eq!(client.response(false).expect("an answer").status, 200);
    }
}

#[test]
fn a_burst_reuses_the_connections_of_the_burst_before() {
    const BURST: usize = 300;
    let all_in_flight = std::sync::Barrier::new(BURST);
    let origin = Origin::answering(move |_| {
        all_in_flight.wait();
        ok("pooled")
    });
    let proxy = Proxy::start_with(
        site(json!([{ "proxy": origin.url() }])),
        json!({ "workers": 1 }),
    );
    let mut clients: Vec<Client> = (0..BURST).map(|_| proxy.client()).collect();
    for _ in 0..3 {
        burst(&mut clients);
    }
    assert_eq!(
        origin.connections(),
        BURST,
        "one connection for each request of a burst"
    );
}

#[cfg(any(target_os = "linux", target_os = "epitaph"))]
#[test]
fn idle_origin_connections_give_their_descriptors_to_clients() {
    const BURST: usize = 100;
    let all_in_flight = std::sync::Barrier::new(BURST);
    let origin = Origin::answering(move |_| {
        all_in_flight.wait();
        ok("pooled")
    });
    let proxy = Proxy::start_with(
        site(json!([
            { "when": { "path": ["/held"] }, "respond": { "status": 200 } },
            { "proxy": origin.url() },
        ])),
        json!({ "workers": 1 }),
    );
    let open = std::fs::read_dir(format!("/proc/{}/fd", proxy.pid()))
        .unwrap()
        .count() as u64;
    let limit = open + 2 * BURST as u64 + BURST as u64 / 2;
    let limit = libc::rlimit {
        rlim_cur: limit,
        rlim_max: limit,
    };
    // SAFETY: `limit` outlives the call, which writes nothing back.
    let set = unsafe {
        libc::prlimit(
            proxy.pid() as libc::pid_t,
            libc::RLIMIT_NOFILE,
            &limit,
            std::ptr::null_mut(),
        )
    };
    assert_eq!(set, 0, "{}", std::io::Error::last_os_error());
    let mut first: Vec<Client> = (0..BURST).map(|_| proxy.client()).collect();
    burst(&mut first);
    let mut more: Vec<Client> = (0..BURST).map(|_| proxy.client()).collect();
    for client in &mut more {
        assert_eq!(client.get("/held").status, 200);
    }
}

/// While the kernel enlarges the table of a process with several threads, none of them gets a
/// descriptor.
#[cfg(target_os = "linux")]
#[test]
fn the_table_of_descriptors_is_large_before_the_first_connection() {
    let proxy = Proxy::start(site(json!([{ "respond": { "status": 200 } }])));
    let read = |file: &str| {
        std::fs::read_to_string(format!("/proc/{}/{file}", proxy.pid()))
            .unwrap()
            .lines()
            .find_map(|line| {
                let line = line
                    .strip_prefix("FDSize:")
                    .or_else(|| line.strip_prefix("Max open files"))?;
                line.split_whitespace().next()?.parse::<u64>().ok()
            })
            .unwrap()
    };
    let (size, limit) = (read("status"), read("limits"));
    assert!(
        size >= limit.min(1 << 16),
        "room for {size} of {limit} descriptors"
    );
}

#[test]
fn the_origin_gets_the_clients_request_with_forwarding_fields() {
    let origin = Origin::answering(|request| ok(&request.head));
    let proxy = Proxy::start(site(json!([{
        "proxy": {
            "to": origin.url(),
            "headers": { "X-Real-IP": "{remote_host}", "X-Dropped": null },
        }
    }])));
    let mut client = proxy.client();
    let response = client.roundtrip(
        "GET /a%20b/./c?sig=%2F%2f&x HTTP/1.1\r\n\
         Host: Example.Test:8080\r\n\
         X-Forwarded-For: 203.0.113.9\r\n\
         X-Dropped: 1\r\n\
         X-Kept: yes\r\n\
         Connection: keep-alive, X-Hop\r\n\
         X-Hop: secret\r\n\
         Keep-Alive: timeout=5\r\n\
         \r\n",
    );
    let seen = response.text();
    assert_eq!(
        seen.lines().next(),
        Some("GET /a%20b/./c?sig=%2F%2f&x HTTP/1.1"),
        "the request-target goes upstream byte for byte"
    );
    let field = |name| support::header(&seen, name);
    assert_eq!(
        field("host"),
        Some("Example.Test:8080"),
        "Host passes through"
    );
    assert_eq!(field("x-forwarded-for"), Some("127.0.0.1"));
    assert_eq!(field("x-forwarded-proto"), Some("http"));
    assert_eq!(field("x-forwarded-host"), Some("example.test"));
    assert_eq!(field("x-real-ip"), Some("127.0.0.1"));
    assert_eq!(field("x-kept"), Some("yes"));
    for gone in ["x-dropped", "x-hop", "keep-alive", "connection"] {
        assert_eq!(
            field(gone),
            None,
            "{gone} must not reach the origin:\n{seen}"
        );
    }
}

#[test]
fn a_stripped_prefix_is_cut_from_the_forwarded_target() {
    let origin = Origin::answering(|request| ok(request.line()));
    let proxy = Proxy::start(site(json!([
        { "when": { "path": "/daemon/*" },
          "routes": [{ "stripPrefix": "/daemon" }, { "proxy": origin.url() }] },
        { "respond": { "status": 404, "body": "no route" } },
    ])));
    let mut client = proxy.client();
    assert_eq!(
        client.get("/daemon/socket.io/?EIO=4&t=%2B").text(),
        "GET /socket.io/?EIO=4&t=%2B HTTP/1.1"
    );
    for (asked, sent) in [
        (
            "/daemon//admin.vhost/a%2Bb?x=//y",
            "/admin.vhost/a%2Bb?x=//y",
        ),
        ("/daemon////", "/"),
        ("/daemon/\\admin.vhost/x", "/%5Cadmin.vhost/x"),
        ("/daemon//\\admin.vhost/x", "/%5Cadmin.vhost/x"),
    ] {
        let seen = client.get(asked).text();
        assert_eq!(seen, format!("GET {sent} HTTP/1.1"), "{asked}");
    }
    assert_eq!(client.get("/other").status, 404);
}

/// The origin reads a field without the spaces around it (RFC 9110 §5.5), and so do the steps.
#[test]
fn a_step_sees_the_field_that_another_wrote_as_the_origin_reads_it() {
    let origin = Origin::answering(|request| ok(request.header("x-role").unwrap_or("none")));
    let proxy = Proxy::start(site(json!([
        { "requestHeaders": { "X-Role": "{query.role}" } },
        { "when": { "header": { "X-Role": "admin" } }, "respond": { "status": 403 } },
        { "proxy": origin.url() },
    ])));
    let mut client = proxy.client();
    for role in ["admin", "admin+", "+admin", "%20%09admin%0A", "%00admin"] {
        assert_eq!(client.get(&format!("/?role={role}")).status, 403, "{role}");
    }
    assert_eq!(client.get("/?role=a+user+").text(), "a user");
}

/// A browser reads `\\` as `/` and drops the spaces in front (WHATWG URL §4.4).
#[test]
fn a_redirect_built_from_a_request_stays_on_its_origin() {
    let proxy = Proxy::start(site(
        json!([{ "redirect": { "to": "{query.to}", "status": 302 } }]),
    ));
    let mut client = proxy.client();
    for host in ["//", "/\\", "\\\\", "\\/", "+//", "++/\\", "+\\\\"] {
        let asked = format!("/?to={}evil.example/", host.replace('\\', "%5C"));
        let response = client.get(&asked);
        assert_eq!(
            (response.status, response.header("location")),
            (400, None),
            "{asked}"
        );
    }
    for (asked, to) in [
        ("/a//b", "/a//b"),
        ("+/a", "/a"),
        ("https://a.test/", "https://a.test/"),
    ] {
        let response = client.get(&format!("/?to={asked}"));
        assert_eq!(response.header("location"), Some(to), "{asked}");
    }
}

/// The nested regex has the text of the one whose groups the step uses.
#[test]
fn the_groups_of_a_step_come_from_its_own_regex() {
    let regex = "^/admin/(.*)$";
    let nested = |key: &str| {
        json!([
            { "when": { "pathRegex": regex, (key): [{ "value": "{header.X-Test}", "regex": regex }] },
              "respond": { "body": "{re.1}" } },
            { "respond": { "body": "none" } },
        ])
    };
    for key in ["all", "any"] {
        let proxy = Proxy::start(site(nested(key)));
        let answer = proxy
            .client()
            .roundtrip("GET /admin/path HTTP/1.1\r\nHost: test\r\nX-Test: /admin/field\r\n\r\n");
        assert_eq!(answer.text(), "path", "{key}");
    }
}

#[test]
fn a_chunked_response_passes_through_byte_identical() {
    const BODY: &[u8] =
        b"5;ext=1\r\nhello\r\n3\r\nabc\r\n10\r\n0123456789abcdef\r\n0\r\nX-Trailer: t\r\n\r\n";
    let origin = Origin::answering(|_| {
        let mut response = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
        response.extend_from_slice(BODY);
        response
    });
    let proxy = Proxy::start_with(
        site(json!([{ "proxy": origin.url() }])),
        json!({ "workers": 1 }),
    );
    let mut client = proxy.client();
    for _ in 0..3 {
        client
            .send(b"GET / HTTP/1.1\r\nHost: test\r\n\r\n")
            .unwrap();
        let head = client.head().unwrap();
        assert_eq!(support::header(&head, "transfer-encoding"), Some("chunked"));
        assert_eq!(support::header(&head, "content-length"), None);
        assert_eq!(
            String::from_utf8_lossy(&client.chunked_raw()),
            String::from_utf8_lossy(BODY),
            "chunk sizes, extensions and trailers as the origin sent them"
        );
    }
    assert_eq!(
        origin.connections(),
        1,
        "the connection is reused after a chunked body"
    );
}

/// The Trailer field announces a message's trailer fields and is meant for every recipient
/// (RFC 9110 §6.6.2): it reaches the other side with the trailers it announces, both ways.
#[test]
fn the_trailer_field_passes_with_the_trailers_it_announces() {
    let origin = Origin::answering(|request| {
        let mut response = format!(
            "HTTP/1.1 200 OK\r\nTrailer: X-Checksum\r\nTransfer-Encoding: chunked\r\n\
             X-Request-Trailer: {}\r\n\r\n",
            request.header("trailer").unwrap_or("none")
        )
        .into_bytes();
        response.extend_from_slice(b"2\r\nok\r\n0\r\nX-Checksum: abc\r\n\r\n");
        response
    });
    let proxy = proxy_to(&origin);
    let mut client = proxy.client();
    client
        .send(
            b"POST / HTTP/1.1\r\nHost: test\r\nTrailer: X-Sum\r\nTransfer-Encoding: chunked\r\n\r\n\
              2\r\nhi\r\n0\r\nX-Sum: 1\r\n\r\n",
        )
        .unwrap();
    let head = client.head().unwrap();
    assert_eq!(
        support::header(&head, "trailer"),
        Some("X-Checksum"),
        "{head}"
    );
    assert_eq!(
        support::header(&head, "x-request-trailer"),
        Some("X-Sum"),
        "{head}"
    );
    assert_eq!(
        String::from_utf8_lossy(&client.chunked_raw()),
        "2\r\nok\r\n0\r\nX-Checksum: abc\r\n\r\n"
    );
}

#[test]
fn a_chunked_request_passes_through_byte_identical() {
    const BODY: &[u8] = b"4;a=b\r\nwiki\r\n5\r\npedia\r\n0\r\n\r\n";
    let origin = Origin::answering(|request| {
        if request.line().starts_with("POST ") {
            assert_eq!(request.header("transfer-encoding"), Some("chunked"));
            assert_eq!(request.header("content-length"), None);
        }
        ok(&String::from_utf8_lossy(&request.body))
    });
    let proxy = proxy_to(&origin);
    let mut client = proxy.client();
    client
        .send(b"POST /up HTTP/1.1\r\nHost: test\r\nTransfer-Encoding: chunked\r\n\r\n")
        .unwrap();
    for piece in BODY.chunks(7) {
        client.send(piece).unwrap();
        std::thread::sleep(Duration::from_millis(5));
    }
    let response = client.response(false).unwrap();
    assert_eq!(response.body, BODY);
    assert_eq!(
        client.get("/").status,
        200,
        "the client connection is reused"
    );
}

/// RFC 9112 §2.2: a request body whose chunk framing breaks is answered 400 and the connection
/// closed, whether it breaks in the bytes that came with the head or after part of the body went
/// upstream.
#[test]
fn a_request_body_with_broken_chunk_framing_gets_400() {
    let origin = Origin::start(|mut stream, _| {
        let mut sink = Vec::new();
        let _ = stream.read_to_end(&mut sink);
    });
    let proxy = proxy_to(&origin);
    let extension = format!("1;{}\r\na\r\n0\r\n\r\n", "x".repeat(5000));
    let cases: [&[&[u8]]; 5] = [
        &[b"zz\r\n"],
        &[b"10000000000000000\r\n"],
        &[b"5\r\nhelloX\r\n0\r\n\r\n"],
        &[extension.as_bytes()],
        &[b"5\r\nhello\r\n", b"5\nworld\r\n0\r\n\r\n"],
    ];
    for pieces in cases {
        let shown = String::from_utf8_lossy(&pieces.concat()[..])
            .chars()
            .take(30)
            .collect::<String>();
        let mut client = proxy.client();
        client
            .send(b"POST /up HTTP/1.1\r\nHost: test\r\nTransfer-Encoding: chunked\r\n\r\n")
            .unwrap();
        for piece in pieces {
            client.send(piece).unwrap();
            std::thread::sleep(Duration::from_millis(30));
        }
        let response = client
            .response(false)
            .unwrap_or_else(|| panic!("no response to {shown:?}"));
        assert_eq!(response.status, 400, "{shown:?}");
        assert_eq!(response.header("connection"), Some("close"), "{shown:?}");
        assert!(client.closed(), "{shown:?}");
    }
}

fn event_origin(framing: &'static str) -> (Origin, mpsc::Sender<&'static str>) {
    let (next, events) = mpsc::channel::<&'static str>();
    let events = Mutex::new(events);
    let origin = Origin::start(move |stream, _| {
        let mut conn = Client::over(stream);
        conn.request().unwrap();
        conn.send(
            format!("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n{framing}\r\n")
                .as_bytes(),
        )
        .unwrap();
        while let Ok(event) = events.lock().unwrap().recv() {
            let chunk = if framing.is_empty() {
                event.to_owned()
            } else {
                format!("{:x}\r\n{event}\r\n", event.len())
            };
            conn.send(chunk.as_bytes()).unwrap();
        }
    });
    (origin, next)
}

fn read_chunk(client: &mut Client) -> String {
    let size = client.head_line();
    let size = usize::from_str_radix(size.trim(), 16).unwrap();
    let data = client.bytes(size + 2);
    String::from_utf8_lossy(&data[..size]).into_owned()
}

#[test]
fn server_sent_events_arrive_one_by_one() {
    for framing in ["Transfer-Encoding: chunked\r\n", ""] {
        let (origin, next) = event_origin(framing);
        let proxy = proxy_to(&origin);
        let mut client = proxy.client();
        client
            .send(b"GET /api/live HTTP/1.1\r\nHost: test\r\nAccept: text/event-stream\r\n\r\n")
            .unwrap();
        let head = client.head().unwrap();
        assert!(head.starts_with("HTTP/1.1 200 OK\r\n"), "{head}");
        assert_eq!(
            support::header(&head, "content-type"),
            Some("text/event-stream")
        );
        assert_eq!(support::header(&head, "transfer-encoding"), Some("chunked"));
        for event in ["data: one\n\n", "data: two\n\n", "data: three\n\n"] {
            next.send(event).unwrap();
            assert_eq!(read_chunk(&mut client), event);
        }
    }
}

#[test]
fn a_websocket_echoes_through_the_proxy() {
    let origin = Origin::start(|stream, _| {
        let mut conn = Client::over(stream);
        let request = conn.request().unwrap();
        assert_eq!(request.line(), "GET /ws?room=1 HTTP/1.1");
        assert!(
            request
                .header("upgrade")
                .unwrap()
                .eq_ignore_ascii_case("websocket")
        );
        assert!(
            request
                .header("connection")
                .unwrap()
                .eq_ignore_ascii_case("upgrade")
        );
        assert_eq!(request.header("sec-websocket-version"), Some("13"));
        let accept = support::websocket_accept(request.header("sec-websocket-key").unwrap());
        conn.send(
            format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
            )
            .as_bytes(),
        )
        .unwrap();
        loop {
            let (opcode, payload) = support::read_websocket_frame(&mut conn);
            conn.send(&support::websocket_frame(opcode, &payload, None))
                .unwrap();
            if opcode == 8 {
                return;
            }
        }
    });
    let proxy = proxy_to(&origin);
    let mut client = proxy.client();
    let key = "dGhlIHNhbXBsZSBub25jZQ==";
    client
        .send(
            format!(
                "GET /ws?room=1 HTTP/1.1\r\nHost: test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
            )
            .as_bytes(),
        )
        .unwrap();
    let head = client.head().unwrap();
    assert!(
        head.starts_with("HTTP/1.1 101 Switching Protocols\r\n"),
        "{head}"
    );
    assert!(
        support::header(&head, "upgrade")
            .unwrap()
            .eq_ignore_ascii_case("websocket")
    );
    assert!(
        support::header(&head, "connection")
            .unwrap()
            .eq_ignore_ascii_case("upgrade")
    );
    assert_eq!(
        support::header(&head, "sec-websocket-accept"),
        Some("s3pPLMBiTxaQ9kYGzzhZRbK+xOo="),
        "the accept value of RFC 6455's sample key"
    );
    for text in ["hello", "second message"] {
        client
            .send(&support::websocket_frame(
                1,
                text.as_bytes(),
                Some([7, 11, 13, 17]),
            ))
            .unwrap();
        assert_eq!(
            support::read_websocket_frame(&mut client),
            (1, text.as_bytes().to_vec())
        );
    }
    client
        .send(&support::websocket_frame(8, b"", Some([1, 2, 3, 4])))
        .unwrap();
    assert_eq!(support::read_websocket_frame(&mut client), (8, Vec::new()));
    assert!(client.closed(), "the tunnel ends when the origin closes");
}

#[test]
fn an_upgrade_to_another_protocol_tunnels_bytes_both_ways() {
    const GREETING: &[u8] = b"\x01server-key-frame";
    let blob = Arc::new(payload(256 * 1024));
    let (closed_tx, closed) = mpsc::channel();
    let closed_tx = Mutex::new(closed_tx);
    let origin = Origin::start({
        let blob = blob.clone();
        move |stream, _| {
            let mut conn = Client::over(stream);
            let request = conn.request().unwrap();
            assert_eq!(request.header("upgrade"), Some("DERP"));
            let mut hello =
                b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: DERP\r\nConnection: Upgrade\r\n\r\n"
                    .to_vec();
            hello.extend_from_slice(GREETING);
            conn.send(&hello).unwrap();
            let got = conn.bytes(blob.len());
            conn.send(sha256(&got).as_bytes()).unwrap();
            conn.send(&blob).unwrap();
            let end = conn.closed();
            closed_tx.lock().unwrap().send(end).unwrap();
        }
    });
    let proxy = proxy_to(&origin);
    let mut client = proxy.client();
    client
        .send(b"GET /derp HTTP/1.1\r\nHost: test\r\nUpgrade: DERP\r\nConnection: Upgrade\r\n\r\n")
        .unwrap();
    let head = client.head().unwrap();
    assert!(head.starts_with("HTTP/1.1 101 "), "{head}");
    assert_eq!(support::header(&head, "upgrade"), Some("DERP"));
    assert_eq!(client.bytes(GREETING.len()), GREETING);
    client.send(&blob).unwrap();
    assert_eq!(
        String::from_utf8(client.bytes(64)).unwrap(),
        sha256(&blob),
        "256 KiB client to origin"
    );
    assert_eq!(sha256(&client.bytes(blob.len())), sha256(&blob), "and back");
    drop(client);
    assert!(
        closed.recv_timeout(PATIENCE).unwrap(),
        "the origin's side closes when the client goes"
    );
}

/// Tailscale opens its control channel with `POST /ts2021` and an Upgrade, which RFC 9110
/// §7.8 allows on any method. A body the request declares reaches the origin as its content,
/// and the tunnel starts right after it.
#[test]
fn a_post_that_asks_to_upgrade_tunnels_bytes_both_ways() {
    let origin = Origin::start(|stream, _| {
        let mut conn = Client::over(stream);
        let request = conn.request().unwrap();
        assert!(
            request.line().starts_with("POST /ts2021 "),
            "{}",
            request.head
        );
        assert_eq!(
            request.header("upgrade"),
            Some("tailscale-control-protocol")
        );
        let mut hello = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: tailscale-control-protocol\r\nConnection: upgrade\r\n\r\n".to_vec();
        hello.extend_from_slice(&request.body);
        conn.send(&hello).unwrap();
        let got = conn.bytes(b"pingmore".len());
        conn.send(&got).unwrap();
        conn.closed();
    });
    let proxy = proxy_to(&origin);
    let head = "POST /ts2021 HTTP/1.1\r\nHost: test\r\nConnection: upgrade\r\nUpgrade: tailscale-control-protocol\r\n";
    for (framing, body) in [("", ""), ("Content-Length: 5\r\n", "hello")] {
        let mut client = proxy.client();
        client
            .send(format!("{head}{framing}\r\n{body}ping").as_bytes())
            .unwrap();
        let response = client.head().unwrap();
        assert!(response.starts_with("HTTP/1.1 101 "), "{response}");
        assert_eq!(
            support::header(&response, "upgrade"),
            Some("tailscale-control-protocol")
        );
        assert_eq!(
            client.bytes(body.len()),
            body.as_bytes(),
            "the request body"
        );
        client.send(b"more").unwrap();
        assert_eq!(client.bytes(8), b"pingmore", "client to origin and back");
    }
}

fn transfer_origin(blob: Arc<Vec<u8>>) -> Origin {
    Origin::answering(move |request| {
        if request.line().starts_with("GET ") {
            let mut response =
                format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", blob.len()).into_bytes();
            response.extend_from_slice(&blob);
            return response;
        }
        let data = match request.header("transfer-encoding") {
            Some(_) => support::dechunk(&request.body),
            None => request.body.clone(),
        };
        ok(&sha256(&data))
    })
}

#[test]
fn a_megabyte_goes_up_and_down_intact() {
    let blob = Arc::new(payload(1 << 20));
    let origin = transfer_origin(blob.clone());
    let proxy = proxy_to(&origin);
    let mut client = proxy.client();

    let mut upload = format!(
        "POST /up HTTP/1.1\r\nHost: test\r\nContent-Length: {}\r\n\r\n",
        blob.len()
    )
    .into_bytes();
    upload.extend_from_slice(&blob);
    client.send(&upload).unwrap();
    assert_eq!(
        client.response(false).unwrap().text(),
        sha256(&blob),
        "1 MiB up"
    );

    let download = client.get("/down");
    assert_eq!(download.body.len(), blob.len());
    assert_eq!(sha256(&download.body), sha256(&blob), "1 MiB down");
}

#[test]
fn a_tls_upload_leaves_the_next_request_intact() {
    use support::clients::{TlsStream, read_h1_response};

    let blob = Arc::new(payload((1 << 20) + 17));
    let origin = transfer_origin(blob.clone());
    let port = support::Reserved::new();
    let mut sites = site(json!([{ "proxy": origin.url() }]));
    sites[0]["hosts"] = json!(["test.example"]);
    sites[0]["tls"] = json!({
        "cert": "/nonexistent/fullchain.pem",
        "key": "/nonexistent/key.pem",
        "redirectHttp": false,
        "http3": false,
    });
    let _proxy = Proxy::start_with(
        sites,
        json!({ "listen": { "http": [], "https": [port.addr] } }),
    );
    let mut client = TlsStream::connect_blocking(port.addr, "test.example", &[b"http/1.1"]);
    let mut upload = format!(
        "POST /up HTTP/1.1\r\nHost: test.example\r\nContent-Length: {}\r\n\r\n",
        blob.len()
    )
    .into_bytes();
    upload.extend_from_slice(&blob);
    upload.extend_from_slice(
        b"POST /next HTTP/1.1\r\nHost: test.example\r\nContent-Length: 3\r\n\r\n",
    );
    client.write_all(&upload).unwrap();
    client.flush().unwrap();
    assert_eq!(read_h1_response(&mut client).unwrap().text(), sha256(&blob));
    client.write_all(b"end").unwrap();
    assert_eq!(
        read_h1_response(&mut client).unwrap().text(),
        sha256(b"end")
    );
}

#[test]
fn curl_moves_a_megabyte_up_and_down() {
    let blob = Arc::new(payload(1 << 20));
    let origin = transfer_origin(blob.clone());
    let proxy = proxy_to(&origin);
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("blob");
    std::fs::write(&file, &*blob).unwrap();
    let data = format!("@{}", file.display());

    // curl sends `Expect: 100-continue` before a body this large and waits for the answer.
    let Some(up) = support::curl(&["--data-binary", &data, &proxy.url("/up")]) else {
        return;
    };
    assert!(
        up.status.success(),
        "{}",
        String::from_utf8_lossy(&up.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&up.stdout), sha256(&blob));

    let chunked = support::curl(&[
        "--data-binary",
        &data,
        "-H",
        "Transfer-Encoding: chunked",
        &proxy.url("/up"),
    ])
    .unwrap();
    assert_eq!(
        String::from_utf8_lossy(&chunked.stdout),
        sha256(&blob),
        "chunked upload"
    );

    let down = support::curl(&[&proxy.url("/down")]).unwrap();
    assert_eq!(sha256(&down.stdout), sha256(&blob));
}

#[test]
fn a_slow_request_head_is_cut_at_the_header_timeout() {
    let proxy = Proxy::start_with(
        site(json!([{ "respond": { "body": "ok" } }])),
        json!({ "timeouts": { "header": "300ms", "shutdown": "1s" } }),
    );
    let mut client = proxy.client();
    let started = Instant::now();
    client.send(b"GET / HTTP/1.1\r\nHost: test\r\n").unwrap();
    let stream = client.stream().try_clone().unwrap();
    std::thread::spawn(move || {
        let mut stream = stream;
        for _ in 0..40 {
            std::thread::sleep(Duration::from_millis(100));
            if stream.write_all(b"X-Slow: 1\r\n").is_err() {
                return;
            }
        }
    });
    let response = client.response(false).expect("an answer before the close");
    let waited = started.elapsed();
    assert_eq!(response.status, 408);
    assert_eq!(response.header("connection"), Some("close"));
    assert!(
        waited >= Duration::from_millis(280) && waited < Duration::from_secs(3),
        "cut after the 300 ms header timeout, whatever the client keeps sending: {waited:?}"
    );
    assert!(client.closed());
}

#[test]
fn an_idle_connection_is_closed_at_the_keep_alive_timeout() {
    let keep_alive = Duration::from_millis(600);
    let proxy = Proxy::start_with(
        site(json!([{ "respond": { "body": "ok" } }])),
        json!({ "timeouts": { "keepAlive": "600ms", "shutdown": "1s" } }),
    );
    let mut late = Vec::new();
    let (mut client, last_sent) = loop {
        match requests_apart(&proxy, Duration::from_millis(150), 2 * keep_alive) {
            Ok(kept) => break kept,
            Err(gap) => {
                assert!(
                    gap >= keep_alive,
                    "closed with a request sent within {gap:?} of the one before"
                );
                late.push(gap);
            }
        }
        assert!(
            late.len() < 5,
            "the test thread let the timeout pass between two requests on every connection: {late:?}"
        );
    };
    assert!(client.closed(), "closed without a response");
    let waited = last_sent.elapsed();
    assert!(
        waited >= keep_alive && waited < Duration::from_secs(3),
        "closed 600 ms after the last request: {waited:?}"
    );
}

fn requests_apart(
    proxy: &Proxy,
    every: Duration,
    lasting: Duration,
) -> Result<(Client, Instant), Duration> {
    let opened = Instant::now();
    let mut client = proxy.client();
    let mut sent = opened;
    while sent - opened < lasting {
        std::thread::sleep(every);
        let previous = std::mem::replace(&mut sent, Instant::now());
        client
            .send(b"GET / HTTP/1.1\r\nHost: test\r\n\r\n")
            .unwrap();
        let Some(response) = client.response(false) else {
            return Err(previous.elapsed());
        };
        assert_eq!(response.status, 200);
    }
    Ok((client, sent))
}

#[test]
fn a_client_that_leaves_mid_upload_closes_the_upstream_connection() {
    let (seen_tx, seen) = mpsc::channel();
    let seen_tx = Mutex::new(seen_tx);
    let origin = Origin::start(move |mut stream, _| {
        let mut received = 0;
        let mut chunk = [0u8; 16 * 1024];
        let end = loop {
            match stream.read(&mut chunk) {
                Ok(0) => break "closed",
                Ok(n) => received += n,
                Err(_) => break "reset",
            }
        };
        seen_tx.lock().unwrap().send((end, received)).unwrap();
    });
    let proxy = proxy_to(&origin);
    let mut client = proxy.client();
    client
        .send(b"POST /up HTTP/1.1\r\nHost: test\r\nContent-Length: 1048576\r\n\r\n")
        .unwrap();
    client.send(&payload(10_000)).unwrap();
    eventually("the origin gets the request", || origin.connections() == 1);
    std::thread::sleep(Duration::from_millis(100));
    drop(client);
    let (_, received) = seen
        .recv_timeout(PATIENCE)
        .expect("the origin's connection ends");
    assert!(
        (10_000..1_048_576).contains(&received),
        "the origin got the head and the bytes sent, then the close: {received}"
    );
}

#[test]
fn a_client_that_leaves_mid_download_closes_the_upstream_connection() {
    let (closed_tx, closed) = mpsc::channel();
    let closed_tx = Mutex::new(closed_tx);
    let origin = Origin::start(move |stream, _| {
        let mut conn = Client::over(stream);
        conn.request().unwrap();
        conn.send(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nfirst\r\n")
            .unwrap();
        closed_tx.lock().unwrap().send(conn.closed()).unwrap();
    });
    let proxy = proxy_to(&origin);
    let mut client = proxy.client();
    client
        .send(b"GET /live HTTP/1.1\r\nHost: test\r\n\r\n")
        .unwrap();
    client.head().unwrap();
    assert_eq!(read_chunk(&mut client), "first");
    drop(client);
    assert!(
        closed
            .recv_timeout(PATIENCE)
            .expect("the origin's connection ends"),
        "closed while the origin was silent"
    );
}

#[test]
fn a_client_that_leaves_while_the_origin_is_silent_closes_the_upstream_connection() {
    let (closed_tx, closed) = mpsc::channel();
    let closed_tx = Mutex::new(closed_tx);
    let origin = Origin::start(move |stream, _| {
        let mut conn = Client::over(stream);
        conn.request().unwrap();
        closed_tx.lock().unwrap().send(conn.closed()).unwrap();
    });
    let proxy = proxy_to(&origin);
    let mut client = proxy.client();
    client
        .send(b"GET /slow HTTP/1.1\r\nHost: test\r\n\r\n")
        .unwrap();
    eventually("the origin gets the request", || origin.connections() == 1);
    drop(client);
    let left = Instant::now();
    assert!(
        closed
            .recv_timeout(PATIENCE)
            .expect("the origin's connection ends")
    );
    assert!(
        left.elapsed() < Duration::from_secs(5),
        "noticed about a second into the origin's silence: {:?}",
        left.elapsed()
    );
}

#[test]
fn an_idle_upstream_connection_is_closed_after_its_idle_timeout() {
    let (closed_tx, closed) = mpsc::channel();
    let closed_tx = Mutex::new(closed_tx);
    let origin = Origin::start(move |stream, _| {
        let mut conn = Client::over(stream);
        while let Some(request) = conn.request() {
            conn.send(&ok(request.line())).unwrap();
        }
        closed_tx.lock().unwrap().send(Instant::now()).unwrap();
    });
    let proxy = Proxy::start(site(json!([{
        "proxy": { "to": origin.url(), "timeouts": { "idle": "1s" } }
    }])));
    let mut client = proxy.client();
    assert_eq!(client.get("/").status, 200);
    let idle_since = Instant::now();
    let closed_at = closed
        .recv_timeout(PATIENCE)
        .expect("the pooled connection is closed");
    let idle = closed_at.duration_since(idle_since);
    assert!(
        idle >= Duration::from_secs(1) && idle < Duration::from_secs(12),
        "kept for the 1 s idle timeout, closed by a sweep soon after: {idle:?}"
    );
    assert_eq!(
        client.get("/again").status,
        200,
        "the next request dials again"
    );
    assert_eq!(origin.connections(), 2);
}

#[test]
fn a_reload_keeps_the_pooled_connections_of_origins_that_stay() {
    let (closed_tx, closed) = mpsc::channel();
    let closed_tx = Mutex::new(closed_tx);
    let serve = |name: &'static str, closed: Option<Mutex<mpsc::Sender<()>>>| {
        Origin::start(move |stream, _| {
            let mut conn = Client::over(stream);
            while conn.request().is_some() {
                conn.send(&ok(name)).unwrap();
            }
            if let Some(closed) = &closed {
                closed.lock().unwrap().send(()).unwrap();
            }
        })
    };
    let (stays, goes) = (serve("stays", None), serve("goes", Some(closed_tx)));
    let sites = |other: Option<&Origin>| {
        let mut routes = vec![json!({ "when": { "path": "/stays" }, "proxy": stays.url() })];
        if let Some(other) = other {
            routes.insert(
                0,
                json!({ "when": { "path": "/goes" }, "proxy": other.url() }),
            );
        }
        routes.push(json!({ "respond": { "status": 404, "body": "no route" } }));
        site(json!(routes))
    };
    let proxy = Proxy::start_with(sites(Some(&goes)), json!({ "workers": 1 }));
    let mut client = proxy.client();
    assert_eq!(client.get("/stays").text(), "stays");
    assert_eq!(client.get("/goes").text(), "goes");

    proxy.rewrite(sites(None));
    proxy.reload();
    closed
        .recv_timeout(PATIENCE)
        .expect("the connection to the origin that left the config is closed");
    assert_eq!(client.get("/goes").status, 404);
    assert_eq!(client.get("/stays").text(), "stays");
    assert_eq!(
        stays.connections(),
        1,
        "the connection to the origin that stayed served the request after the reload"
    );
}

fn origin_with_a_stale_first_connection() -> (Origin, Arc<AtomicUsize>) {
    let unanswered = Arc::new(AtomicUsize::new(0));
    let origin = Origin::start({
        let unanswered = unanswered.clone();
        move |stream, index| {
            let mut conn = Client::over(stream);
            let mut served = 0;
            while let Some(request) = conn.request() {
                if index == 0 && served == 1 {
                    unanswered.fetch_add(1, Ordering::SeqCst);
                    return;
                }
                served += 1;
                conn.send(&ok(&format!("{} on connection {index}", request.line())))
                    .unwrap();
            }
        }
    });
    (origin, unanswered)
}

#[test]
fn a_request_that_dies_on_a_reused_connection_is_retried_for_get() {
    let (origin, unanswered) = origin_with_a_stale_first_connection();
    let proxy = Proxy::start_with(
        site(json!([{ "proxy": origin.url() }])),
        json!({ "workers": 1 }),
    );
    let mut client = proxy.client();
    assert_eq!(client.get("/1").text(), "GET /1 HTTP/1.1 on connection 0");
    let retried = client.get("/2");
    assert_eq!(
        (retried.status, retried.text().as_str()),
        (200, "GET /2 HTTP/1.1 on connection 1"),
        "sent again on a new connection"
    );
    assert_eq!(
        unanswered.load(Ordering::SeqCst),
        1,
        "the first try reached the origin"
    );
    assert_eq!(origin.connections(), 2);
}

#[test]
fn a_request_that_dies_on_a_reused_connection_is_not_retried_for_post() {
    let (origin, unanswered) = origin_with_a_stale_first_connection();
    let proxy = Proxy::start_with(
        site(json!([{ "proxy": origin.url() }])),
        json!({ "workers": 1 }),
    );
    let mut client = proxy.client();
    assert_eq!(client.get("/1").status, 200);
    let post =
        client.roundtrip("POST /pay HTTP/1.1\r\nHost: test\r\nContent-Length: 4\r\n\r\ncash");
    assert_eq!(
        post.status, 502,
        "a POST the origin may have acted on is not sent twice"
    );
    assert_eq!(unanswered.load(Ordering::SeqCst), 1);
    assert_eq!(origin.connections(), 1, "no second connection was tried");
    assert_eq!(
        client.get("/3").text(),
        "GET /3 HTTP/1.1 on connection 1",
        "the client's connection survives the 502"
    );
}

#[test]
fn a_connection_the_origin_closed_while_idle_is_not_used() {
    let origin = Origin::start(|stream, index| {
        let mut conn = Client::over(stream);
        if conn.request().is_some() {
            conn.send(&ok(&format!("connection {index}"))).unwrap();
        }
    });
    let proxy = Proxy::start_with(
        site(json!([{ "proxy": origin.url() }])),
        json!({ "workers": 1 }),
    );
    let mut client = proxy.client();
    for i in 0..5 {
        let post =
            client.roundtrip("POST /pay HTTP/1.1\r\nHost: test\r\nContent-Length: 4\r\n\r\ncash");
        assert_eq!(
            (post.status, post.text()),
            (200, format!("connection {i}")),
            "a POST never meets the closed connection"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn an_error_route_proxies_an_upgrade_request_without_the_upgrade() {
    let error_pages = Origin::answering(|request| ok(&request.head));
    let proxy = Proxy::start(json!([{
        "name": "test",
        "hosts": ["*"],
        "routes": [{ "proxy": format!("http://{}", closed_addr()) }],
        "errors": [{ "status": [502], "routes": [{ "proxy": error_pages.url() }] }],
    }]));
    let mut client = proxy.client();
    let error_page = client.roundtrip(
        "GET /chat HTTP/1.1\r\nHost: test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
    );
    let seen = error_page.text().to_ascii_lowercase();
    assert!(
        seen.starts_with("get /chat http/1.1\r\n"),
        "the error route proxies: {seen}"
    );
    assert!(
        !seen.contains("upgrade"),
        "without the upgrade, the error origin cannot grant it: {seen}"
    );
}

#[test]
fn an_error_route_forwards_the_clients_request_with_one_via() {
    let error_pages = Origin::answering(|request| ok(&request.head));
    let proxy = Proxy::start(json!([{
        "name": "test",
        "hosts": ["*"],
        "routes": [{ "proxy": {
            "to": format!("http://{}", closed_addr()),
            "headers": { "X-Origin-Key": "for the main origin", "User-Agent": null },
        } }],
        "errors": [{ "status": [502], "routes": [{ "proxy": error_pages.url() }] }],
    }]));
    let mut client = proxy.client();
    let seen = client
        .roundtrip("GET /page HTTP/1.1\r\nHost: test\r\nUser-Agent: probe\r\n\r\n")
        .text();
    let via: Vec<&str> = seen
        .lines()
        .filter_map(|line| line.split_once(':'))
        .filter(|(name, _)| name.eq_ignore_ascii_case("via"))
        .map(|(_, value)| value.trim())
        .collect();
    assert_eq!(via, ["1.1 upstreamer"], "one hop, one Via:\n{seen}");
    assert_eq!(support::header(&seen, "x-origin-key"), None, "{seen}");
    assert_eq!(
        support::header(&seen, "user-agent"),
        Some("probe"),
        "{seen}"
    );
}

#[test]
fn upstream_failures_go_through_the_error_routes() {
    let silent = Origin::start(|stream, _| {
        let mut conn = Client::over(stream);
        conn.request();
        conn.closed();
    });
    let refused = closed_addr();
    let proxy = Proxy::start(json!([{
        "name": "test",
        "hosts": ["*"],
        "routes": [
            { "when": { "path": "/refused" }, "proxy": format!("http://{refused}") },
            { "when": { "path": "/silent" },
              "proxy": { "to": silent.url(), "timeouts": { "responseHeader": "300ms" } } },
            { "when": { "path": "/unhandled" }, "error": 503 },
        ],
        "errors": [
            { "status": [502], "routes": [
                { "headers": { "X-Error": "{err.status_code}" } },
                { "respond": { "body": "no upstream ({err.status_code} {err.status_text})" } },
            ] },
            { "status": [504], "routes": [{ "respond": { "body": "too slow", "status": 504 } }] },
        ],
    }]));
    let mut client = proxy.client();

    let refused = client.get("/refused");
    assert_eq!(refused.status, 502);
    assert_eq!(refused.text(), "no upstream (502 Bad Gateway)");
    assert_eq!(refused.header("x-error"), Some("502"));
    assert_eq!(
        refused.header("content-type"),
        Some("text/plain; charset=utf-8")
    );

    let started = Instant::now();
    let silent = client.get("/silent");
    let waited = started.elapsed();
    assert_eq!((silent.status, silent.text().as_str()), (504, "too slow"));
    assert!(
        waited >= Duration::from_millis(280) && waited < Duration::from_secs(3),
        "after the 300 ms response-header timeout: {waited:?}"
    );

    let unhandled = client.get("/unhandled");
    assert_eq!(
        (unhandled.status, unhandled.body.len()),
        (503, 0),
        "no route for 503: bare"
    );
    assert_eq!(client.get("/nothing").status, 404, "all on one connection");
}

fn dating_origin() -> Origin {
    Origin::answering(|request| match request.line() {
        "GET /dated HTTP/1.1" => {
            b"HTTP/1.1 200 OK\r\nDate: Sun, 06 Nov 1994 08:49:37 GMT\r\nContent-Length: 0\r\n\r\n"
                .to_vec()
        }
        _ => b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_vec(),
    })
}

fn imf_fixdate(value: &str) -> bool {
    let b = value.as_bytes();
    b.len() == 29
        && value.ends_with(" GMT")
        && b[3] == b','
        && [5, 6, 12, 13, 14, 15, 17, 18, 20, 21, 23, 24]
            .iter()
            .all(|&i| b[i].is_ascii_digit())
}

/// A gateway that forwards a response without a Date adds one, the time the response arrived
/// (RFC 9110 §6.6.1); an origin's own Date passes as it was sent.
#[test]
fn a_response_without_a_date_is_forwarded_with_one() {
    let origin = dating_origin();
    let proxy = proxy_to(&origin);
    let mut client = proxy.client();

    let undated = client.get("/undated");
    let dates: Vec<&str> = undated
        .head
        .lines()
        .filter_map(|line| line.split_once(':'))
        .filter(|(name, _)| name.eq_ignore_ascii_case("date"))
        .map(|(_, value)| value.trim())
        .collect();
    assert_eq!(dates.len(), 1, "one Date: {}", undated.head);
    assert!(imf_fixdate(dates[0]), "an IMF-fixdate: {}", dates[0]);

    let dated = client.get("/dated");
    assert_eq!(
        dated.header("date"),
        Some("Sun, 06 Nov 1994 08:49:37 GMT"),
        "the origin's Date is the origin's"
    );
}

#[test]
fn an_error_step_inside_an_error_route_answers_the_status_it_names() {
    let proxy = Proxy::start(json!([{
        "name": "test",
        "hosts": ["*"],
        "headers": { "X-Site": "test" },
        "routes": [{ "error": 404 }],
        "errors": [
            { "status": [404], "routes": [{ "error": 410 }] },
            { "status": [410], "routes": [{ "respond": { "body": "not run twice" } }] },
        ],
    }]));
    let gone = proxy.client().get("/old");
    assert_eq!(
        (gone.status, gone.body.len(), gone.header("x-site")),
        (410, 0, Some("test")),
        "the named status, bare, with the site headers: {}",
        gone.head
    );
}

#[test]
fn a_405_from_files_names_the_methods_files_answer_only_when_answered_locally() {
    let dir = tempfile::tempdir().unwrap();
    for name in ["local", "proxied"] {
        std::fs::write(dir.path().join(name), name).unwrap();
    }
    let forms = Origin::answering(|_| {
        b"HTTP/1.1 405 Method Not Allowed\r\nAllow: POST\r\nContent-Length: 0\r\n\r\n".to_vec()
    });
    let proxy = Proxy::start(json!([{
        "name": "test",
        "hosts": ["*"],
        "routes": [{ "files": { "root": dir.path() } }],
        "errors": [{ "status": [405], "routes": [
            { "when": { "path": "/local" }, "respond": { "body": "no" } },
            { "proxy": forms.url() },
        ] }],
    }]));
    let mut client = proxy.client();
    let allows = |response: &support::Response| -> Vec<String> {
        response
            .head
            .lines()
            .filter_map(|line| line.split_once(':'))
            .filter(|(name, _)| name.eq_ignore_ascii_case("allow"))
            .map(|(_, value)| value.trim().to_owned())
            .collect()
    };
    let local = client.roundtrip("DELETE /local HTTP/1.1\r\nHost: test\r\n\r\n");
    assert_eq!(local.status, 405, "{}", local.head);
    assert_eq!(allows(&local), ["GET, HEAD"], "{}", local.head);
    let proxied = client.roundtrip("DELETE /proxied HTTP/1.1\r\nHost: test\r\n\r\n");
    assert_eq!(proxied.status, 405, "{}", proxied.head);
    assert_eq!(
        allows(&proxied),
        ["POST"],
        "an origin's 405 keeps its own Allow: {}",
        proxied.head
    );
}

#[test]
fn a_head_request_gets_the_head_only() {
    let origin = Origin::answering(|request| {
        assert_eq!(request.line(), "HEAD /file HTTP/1.1");
        b"HTTP/1.1 200 OK\r\nContent-Length: 12345\r\nETag: \"v1\"\r\n\r\n".to_vec()
    });
    let proxy = Proxy::start(site(json!([
        { "when": { "path": "/local" }, "respond": { "body": "seven b" } },
        { "proxy": origin.url() },
    ])));
    let mut client = proxy.client();
    let proxied = client.roundtrip("HEAD /file HTTP/1.1\r\nHost: test\r\n\r\n");
    assert_eq!(proxied.status, 200);
    assert_eq!(
        proxied.header("content-length"),
        Some("12345"),
        "the origin's length"
    );
    assert_eq!(proxied.header("etag"), Some("\"v1\""));

    let local = client.roundtrip("HEAD /local HTTP/1.1\r\nHost: test\r\n\r\n");
    assert_eq!(
        local.header("content-length"),
        Some("7"),
        "the length GET would send"
    );
    let get = client.get("/local");
    assert_eq!(
        get.text(),
        "seven b",
        "no body bytes were left on the connection"
    );
}

#[test]
fn expect_100_continue_is_answered_before_the_body_is_read() {
    let origin = Origin::answering(|request| {
        assert_eq!(request.header("expect"), None, "Expect is not forwarded");
        ok(&String::from_utf8_lossy(&request.body))
    });
    let proxy = Proxy::start(site(json!([
        { "when": { "path": "/local" }, "respond": { "status": 403, "body": "no" } },
        { "proxy": origin.url() },
    ])));
    let mut client = proxy.client();
    client
        .send(
            b"POST /up HTTP/1.1\r\nHost: test\r\nContent-Length: 5\r\nExpect: 100-continue\r\n\r\n",
        )
        .unwrap();
    assert_eq!(client.head().unwrap(), "HTTP/1.1 100 Continue\r\n\r\n");
    client.send(b"hello").unwrap();
    let response = client.response(false).unwrap();
    assert_eq!((response.status, response.text().as_str()), (200, "hello"));

    client
        .send(b"POST /local HTTP/1.1\r\nHost: test\r\nContent-Length: 5\r\nExpect: 100-continue\r\n\r\n")
        .unwrap();
    let refused = client.response(false).unwrap();
    assert_eq!(refused.status, 403);
    assert_eq!(refused.header("connection"), Some("close"));
    assert!(client.closed());
}

#[test]
fn pipelined_requests_are_answered_in_order() {
    let origin = Origin::answering(|request| ok(request.line()));
    let proxy = Proxy::start(site(json!([
        { "when": { "path": "/local" }, "respond": { "body": "local" } },
        { "proxy": origin.url() },
    ])));
    let mut client = proxy.client();
    let mut burst = String::new();
    for path in ["/a", "/local", "/b", "/c"] {
        burst.push_str(&format!("GET {path} HTTP/1.1\r\nHost: test\r\n\r\n"));
    }
    let (first, last) = burst.split_at(burst.len() - 9);
    client.send(first.as_bytes()).unwrap();
    std::thread::sleep(Duration::from_millis(50));
    client.send(last.as_bytes()).unwrap();
    let bodies: Vec<String> = (0..4)
        .map(|_| client.response(false).unwrap().text())
        .collect();
    assert_eq!(
        bodies,
        [
            "GET /a HTTP/1.1",
            "local",
            "GET /b HTTP/1.1",
            "GET /c HTTP/1.1"
        ]
    );
}

#[test]
fn an_unread_request_body_is_skipped_to_keep_the_connection() {
    let proxy = Proxy::start(site(
        json!([{ "respond": { "body": "ignored your body" } }]),
    ));
    let mut client = proxy.client();
    for body in ["with the head", ""] {
        let response = client.roundtrip(&format!(
            "POST / HTTP/1.1\r\nHost: test\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        ));
        assert_eq!(response.text(), "ignored your body");
    }
    client
        .send(b"POST / HTTP/1.1\r\nHost: test\r\nContent-Length: 6\r\n\r\n")
        .unwrap();
    assert_eq!(client.response(false).unwrap().status, 200);
    client.send(b"late..").unwrap();
    assert_eq!(
        client.get("/").text(),
        "ignored your body",
        "the late body was skipped"
    );
}

#[test]
fn an_http_1_0_client_gets_a_body_it_can_read() {
    let origin = Origin::answering(|request| {
        match request.line() {
        "GET /chunked HTTP/1.1" => {
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n3\r\ndef\r\n0\r\n\r\n"
                .to_vec()
        }
        _ => ok("sized"),
    }
    });
    let proxy = proxy_to(&origin);

    let mut client = proxy.client();
    client
        .send(b"GET /chunked HTTP/1.0\r\nHost: test\r\n\r\n")
        .unwrap();
    let head = client.head().unwrap();
    assert!(head.starts_with("HTTP/1.1 200 OK\r\n"), "{head}");
    assert_eq!(support::header(&head, "transfer-encoding"), None);
    assert_eq!(support::header(&head, "connection"), Some("close"));
    assert_eq!(
        client.rest(),
        b"abcdef",
        "chunk syntax removed, ended by the close"
    );

    let mut client = proxy.client();
    client
        .send(b"GET /sized HTTP/1.0\r\nHost: test\r\nConnection: keep-alive\r\n\r\n")
        .unwrap();
    let kept = client.response(false).unwrap();
    assert_eq!(kept.header("connection"), Some("keep-alive"));
    assert_eq!(kept.text(), "sized");
    client
        .send(b"GET /sized HTTP/1.0\r\nHost: test\r\n\r\n")
        .unwrap();
    assert_eq!(client.response(false).unwrap().text(), "sized");
    assert!(
        client.closed(),
        "HTTP/1.0 closes unless asked to keep alive"
    );
}

#[test]
fn a_close_delimited_origin_does_not_cost_the_client_its_connection() {
    let origin = Origin::start(|stream, _| {
        let mut conn = Client::over(stream);
        conn.request().unwrap();
        conn.send(b"HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n\r\nuntil the close")
            .unwrap();
    });
    let proxy = proxy_to(&origin);
    let mut client = proxy.client();
    for _ in 0..3 {
        let response = client.get("/");
        assert_eq!(response.header("transfer-encoding"), Some("chunked"));
        assert_eq!(response.text(), "until the close");
    }
    assert_eq!(
        origin.connections(),
        3,
        "each such response uses up an origin connection"
    );
}

#[test]
fn an_origin_that_answers_before_the_upload_ends_is_heard() {
    let origin = Origin::start(|stream, _| {
        let mut conn = Client::over(stream);
        conn.head().unwrap();
        conn.send(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 6\r\n\r\ndenied")
            .unwrap();
        conn.closed();
    });
    let proxy = proxy_to(&origin);
    let mut client = proxy.client();
    let stream = client.stream().try_clone().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let writer = std::thread::spawn({
        let stop = stop.clone();
        move || {
            let mut stream = stream;
            let _ = stream
                .write_all(b"PUT /big HTTP/1.1\r\nHost: test\r\nContent-Length: 67108864\r\n\r\n");
            let piece = payload(64 * 1024);
            for _ in 0..1024 {
                if stop.load(Ordering::Relaxed) || stream.write_all(&piece).is_err() {
                    return;
                }
            }
        }
    });
    let response = client.response(false).expect("the origin's answer");
    assert_eq!((response.status, response.text().as_str()), (403, "denied"));
    assert_eq!(response.header("connection"), Some("close"));
    stop.store(true, Ordering::Relaxed);
    drop(client);
    writer.join().unwrap();
}

/// Max-Forwards on TRACE and OPTIONS (RFC 9110 §7.6.2): at 0 the gateway answers as the final
/// recipient and forwards nothing; above 0 the origin gets the value less one. Other methods
/// keep the field as sent, and a request without one is forwarded without one (§9.3.7).
#[test]
fn max_forwards_counts_down_on_trace_and_options_and_stops_at_zero() {
    let origin = Origin::answering(|request| ok(&request.head));
    let proxy = proxy_to(&origin);
    let mut client = proxy.client();
    let mut send = |method: &str, max_forwards: Option<&str>| {
        let field = max_forwards.map_or(String::new(), |n| format!("Max-Forwards: {n}\r\n"));
        client.roundtrip(&format!(
            "{method} /resource HTTP/1.1\r\nHost: test\r\n{field}\r\n"
        ))
    };

    let options = send("OPTIONS", Some("0"));
    assert_eq!(options.status, 200, "{}", options.head);
    assert_eq!(options.header("content-length"), Some("0"));
    let trace = send("TRACE", Some("0"));
    assert_eq!(trace.status, 501, "{}", trace.head);
    assert_eq!(origin.connections(), 0, "a request at 0 goes no further");

    let seen = |response: support::Response| {
        let head = response.text();
        support::header(&head, "max-forwards").map(str::to_owned)
    };
    assert_eq!(seen(send("OPTIONS", Some("5"))).as_deref(), Some("4"));
    assert_eq!(seen(send("TRACE", Some("1"))).as_deref(), Some("0"));
    assert_eq!(
        seen(send("OPTIONS", Some("99999999999999999999999"))).as_deref(),
        Some("18446744073709551615"),
        "less one, or this gateway's maximum (2^64 - 1) when that is less"
    );
    assert_eq!(seen(send("GET", Some("0"))).as_deref(), Some("0"));
    assert_eq!(seen(send("OPTIONS", None)), None);
}

#[test]
fn a_request_for_no_site_or_with_a_bad_head_is_refused() {
    let proxy = Proxy::start(json!([
        { "name": "only", "hosts": ["known.test"], "routes": [{ "respond": { "body": "known" } }] }
    ]));
    let mut client = proxy.client();
    assert_eq!(
        client
            .roundtrip("GET / HTTP/1.1\r\nHost: KNOWN.test:80\r\n\r\n")
            .text(),
        "known"
    );
    let unknown = client.roundtrip("GET / HTTP/1.1\r\nHost: other.test\r\n\r\n");
    assert_eq!(unknown.status, 404);
    assert_eq!(unknown.header("connection"), Some("close"));
    assert!(client.closed());

    for (request, status) in [
        ("GET / HTTP/1.1\r\n\r\n", 400),
        (
            "GET / HTTP/1.1\r\nHost: known.test\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n",
            400,
        ),
        ("GET / HTTP/2.0\r\nHost: known.test\r\n\r\n", 505),
    ] {
        let mut client = proxy.client();
        let response = client.roundtrip(request);
        assert_eq!(response.status, status, "{request:?}");
        assert_eq!(response.header("connection"), Some("close"));
        assert!(response.header("date").is_some());
        assert!(client.closed());
    }
}

#[test]
fn an_oversized_head_gets_431() {
    let proxy = Proxy::start_with(
        site(json!([{ "respond": { "body": "ok" } }])),
        json!({ "limits": { "maxHeadBytes": 2048, "maxHeaderFields": 8 } }),
    );
    let mut client = proxy.client();
    let long = format!(
        "GET / HTTP/1.1\r\nHost: test\r\nX-Long: {}\r\n\r\n",
        "a".repeat(4096)
    );
    assert_eq!(client.roundtrip(&long).status, 431);

    let mut client = proxy.client();
    let many: String = (0..9).map(|i| format!("X-{i}: v\r\n")).collect();
    let request = format!("GET / HTTP/1.1\r\nHost: test\r\n{many}\r\n");
    assert_eq!(client.roundtrip(&request).status, 431);
}

type TlsStream = rustls::StreamOwned<rustls::ServerConnection, std::net::TcpStream>;

fn self_signed_origin(
    answer: impl Fn(&mut TlsStream, usize, usize) + Send + Sync + 'static,
) -> Origin {
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec!["origin.internal".to_owned()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let key = rustls::pki_types::PrivateKeyDer::try_from(key.serialize_der()).unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.der().clone()], key)
        .unwrap();
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let config = Arc::new(config);
    Origin::start(move |stream, index| {
        let tls = rustls::ServerConnection::new(config.clone()).unwrap();
        let mut stream = rustls::StreamOwned::new(tls, stream);
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            if stream.read(&mut byte).unwrap_or(0) == 0 {
                return;
            }
            head.push(byte[0]);
        }
        let mut served = 0;
        loop {
            answer(&mut stream, index, served);
            served += 1;
            head.clear();
            while !head.ends_with(b"\r\n\r\n") {
                if stream.read(&mut byte).unwrap_or(0) == 0 {
                    return;
                }
                head.push(byte[0]);
            }
        }
    })
}

#[test]
fn an_https_origin_with_a_self_signed_certificate_is_reached_when_verification_is_off() {
    let origin = self_signed_origin(|stream, index, served| {
        let alpn = stream.conn.alpn_protocol().map(String::from_utf8_lossy);
        let answer = ok(&format!(
            "request {served} on TLS connection {index}, alpn {alpn:?}"
        ));
        stream.write_all(&answer).unwrap();
    });
    let to = format!("https://{}", origin.addr);
    let proxy = Proxy::start_with(
        site(json!([
            { "when": { "path": "/verified" }, "proxy": to },
            { "proxy": { "to": to, "tlsSkipVerify": true } },
        ])),
        json!({ "workers": 1 }),
    );
    let mut client = proxy.client();
    assert_eq!(
        client.get("/").text(),
        "request 0 on TLS connection 0, alpn Some(\"http/1.1\")"
    );
    assert_eq!(
        client.get("/again").text(),
        "request 1 on TLS connection 0, alpn Some(\"http/1.1\")",
        "the TLS connection is pooled"
    );
    assert_eq!(
        client.get("/verified").status,
        502,
        "the same origin fails verification without tlsSkipVerify"
    );
}

fn second_answer_over_tls(first: impl Fn(&mut TlsStream) + Send + Sync + 'static) -> String {
    let origin = self_signed_origin(move |stream, index, _| match index {
        0 => first(stream),
        _ => stream
            .write_all(&ok("from a connection of its own"))
            .unwrap(),
    });
    let to = format!("https://{}", origin.addr);
    let proxy = Proxy::start_with(
        site(json!([{ "proxy": { "to": to, "tlsSkipVerify": true } }])),
        json!({ "workers": 1 }),
    );
    let first = proxy.client().get("/").text();
    assert!(!first.is_empty() && first.bytes().all(|b| b == b'x'));
    proxy.client().get("/").text()
}

#[test]
fn a_tls_connection_with_bytes_left_after_a_response_is_not_used_again() {
    let second = second_answer_over_tls(|stream| {
        // One record that fills the proxy's buffer to the last byte, and one behind it.
        let head = ok(&"x".repeat(10_000)).len() - 10_000;
        let mut sent = ok(&"x".repeat(16 * 1024 - head));
        assert_eq!(sent.len(), 16 * 1024);
        sent.extend(ok("left over"));
        stream.write_all(&sent).unwrap();
    });
    assert_eq!(second, "from a connection of its own");
}

#[test]
fn a_tls_connection_with_part_of_a_record_after_a_response_is_not_used_again() {
    let record = |stream: &mut TlsStream, answer: &[u8]| {
        stream.conn.writer().write_all(answer).unwrap();
        let mut record = Vec::new();
        while stream.conn.wants_write() {
            stream.conn.write_tls(&mut record).unwrap();
        }
        record
    };
    for part_of in ["its header", "its body"] {
        let second = second_answer_over_tls(move |stream| {
            let mut sent = record(stream, &ok("x"));
            let mut left_over = record(stream, &ok("left over"));
            let rest = left_over.split_off(if part_of == "its header" { 3 } else { 40 });
            sent.extend(left_over);
            stream.sock.write_all(&sent).unwrap();
            // The rest follows once the proxy sends another request here, or closes.
            let _ = stream.sock.peek(&mut [0]);
            let _ = stream.sock.write_all(&rest);
        });
        assert_eq!(second, "from a connection of its own", "part of {part_of}");
    }
}

#[test]
fn reloads_under_keep_alive_load_lose_no_request() {
    let origin = Origin::answering(|_| ok("from the origin"));
    let sites = |version: usize| {
        json!([{
            "name": "test",
            "hosts": ["*"],
            "headers": { "X-Config": version.to_string() },
            "routes": [
                { "when": { "path": "/local" }, "respond": { "body": "local" } },
                { "proxy": origin.url() },
            ],
        }])
    };
    let proxy = Proxy::start(sites(0));
    let stop = Arc::new(AtomicBool::new(false));
    let served = Arc::new(AtomicUsize::new(0));
    let clients: Vec<_> = (0..4)
        .map(|i| {
            let (stop, served) = (stop.clone(), served.clone());
            let mut client = proxy.client();
            std::thread::spawn(move || {
                let mut last = 0;
                while !stop.load(Ordering::Relaxed) {
                    let (path, body) = if i % 2 == 0 {
                        ("/proxied", "from the origin")
                    } else {
                        ("/local", "local")
                    };
                    let response = client.get(path);
                    assert_eq!((response.status, response.text().as_str()), (200, body));
                    let version: usize = response.header("x-config").unwrap().parse().unwrap();
                    assert!(
                        version >= last,
                        "configs never go back: {version} after {last}"
                    );
                    last = version;
                    served.fetch_add(1, Ordering::Relaxed);
                }
            })
        })
        .collect();

    const RELOADS: usize = 30;
    let mut probe = proxy.client();
    for version in 1..=RELOADS {
        proxy.rewrite(sites(version));
        let status = proxy.reload();
        assert_eq!(status, format!("serving generation {}", version + 1));
        assert_eq!(
            probe.get("/local").header("x-config"),
            Some(version.to_string().as_str()),
            "the next request on an open connection runs under the new config"
        );
    }
    stop.store(true, Ordering::Relaxed);
    for client in clients {
        client.join().expect("a client saw an error during reloads");
    }
    let served = served.load(Ordering::Relaxed);
    println!("{served} keep-alive requests on 4 connections across {RELOADS} reloads, 0 errors");
    assert!(served > RELOADS, "load ran during the reloads: {served}");
}

#[test]
#[ignore = "run under strace on Linux"]
fn strace_proxied_load() {
    let requests: usize = std::env::var("UPSTREAMER_STRACE_REQUESTS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(20_000);
    let origin = Origin::answering(|_| ok("0123456789abcdef"));
    let proxy = Proxy::start_with(
        site(json!([{ "proxy": origin.url() }])),
        json!({ "workers": 1 }),
    );
    let mut client = proxy.client();
    for _ in 0..requests {
        assert_eq!(client.get("/").status, 200);
    }
    drop(client);
    drop(proxy);
    println!(
        "proxied {requests} keep-alive requests over {} origin connection(s)",
        origin.connections()
    );
}

#[test]
fn large_bodies_cross_a_tls_connection_byte_identical() {
    const LEN: usize = (1 << 20) + 12_345;
    let body = payload(LEN);
    let mut chunked = Vec::new();
    let mut at = 0;
    for size in [1, 70_000, 16_384, 300_001, 5, LEN] {
        let size = size.min(LEN - at);
        if size == 0 {
            break;
        }
        chunked.extend_from_slice(format!("{size:x}\r\n").as_bytes());
        chunked.extend_from_slice(&body[at..at + size]);
        chunked.extend_from_slice(b"\r\n");
        at += size;
    }
    chunked.extend_from_slice(b"0\r\n\r\n");
    let (sent, framed) = (body.clone(), chunked.clone());
    let origin = Origin::answering(move |request| {
        if request.line().starts_with("GET /length") {
            let mut response =
                format!("HTTP/1.1 200 OK\r\nContent-Length: {LEN}\r\n\r\n").into_bytes();
            response.extend_from_slice(&sent);
            response
        } else if request.line().starts_with("GET /chunked") {
            let mut response = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
            response.extend_from_slice(&framed);
            response
        } else {
            ok(&sha256(&request.body))
        }
    });
    let port = support::Reserved::new();
    let mut sites = json!([{
        "name": "test",
        "hosts": ["test.example"],
        "routes": [{ "proxy": origin.url() }],
    }]);
    sites[0]["tls"] = json!({
        "cert": "/nonexistent/fullchain.pem",
        "key": "/nonexistent/key.pem",
        "redirectHttp": false,
        "http3": false,
    });
    let _proxy = Proxy::start_with(
        sites,
        json!({ "listen": { "http": [], "https": [port.addr] }, "workers": 1 }),
    );
    let mut io =
        support::clients::TlsStream::connect_blocking(port.addr, "test.example", &[b"http/1.1"]);

    for _ in 0..5 {
        io.write_all(b"GET /length HTTP/1.1\r\nHost: test.example\r\n\r\n")
            .unwrap();
        let reply = support::clients::read_h1_response(&mut io).unwrap();
        assert_eq!(reply.status, 200);
        assert!(reply.body == body, "the response body, byte for byte");
    }
    assert_eq!(origin.connections(), 1, "the origin's connection is reused");

    io.write_all(
        format!("POST /upload HTTP/1.1\r\nHost: test.example\r\nContent-Length: {LEN}\r\n\r\n")
            .as_bytes(),
    )
    .unwrap();
    for piece in body.chunks(100_003) {
        io.write_all(piece).unwrap();
    }
    let reply = support::clients::read_h1_response(&mut io).unwrap();
    assert_eq!(String::from_utf8_lossy(&reply.body), sha256(&body));

    io.write_all(b"GET /chunked HTTP/1.1\r\nHost: test.example\r\nConnection: close\r\n\r\n")
        .unwrap();
    let mut raw = Vec::new();
    io.read_to_end(&mut raw).unwrap();
    let end = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
    assert!(
        raw[end..] == chunked[..],
        "the chunked body, chunk syntax and all"
    );
}
