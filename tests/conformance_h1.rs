//! RFC 9112 conformance of the HTTP/1.1 server, through a socket: the evidence for the rows of
//! `docs/conformance/http1.md` that are about bytes on the wire. Each test names the section
//! whose requirement it holds the server to.

mod support;

use serde_json::json;
use std::io::{ErrorKind, Read, Write};
use std::time::Duration;
use support::{Client, Origin, Proxy, Response, ok, site};

/// Sends `request` on a fresh connection and reads its one response, after which the server
/// must have announced the close and closed.
fn closing_answer(proxy: &Proxy, request: &[u8]) -> Response {
    let shown = String::from_utf8_lossy(request);
    let mut client = proxy.client();
    client.send(request).unwrap();
    let response = client
        .response(request.starts_with(b"HEAD "))
        .unwrap_or_else(|| panic!("no response to {shown:?}"));
    assert_eq!(
        response.header("connection"),
        Some("close"),
        "{shown:?}: {}",
        response.head
    );
    assert!(client.closed(), "the connection closes after {shown:?}");
    response
}

/// An origin that answers each request with its request line as the body.
fn echo_origin() -> Origin {
    Origin::answering(|request| ok(request.line()))
}

/// Whether the server sends anything within `wait`, without consuming it.
fn sends_within(client: &Client, wait: Duration) -> bool {
    let stream = client.stream();
    stream.set_read_timeout(Some(wait)).unwrap();
    let mut byte = [0u8; 1];
    let sent = match stream.peek(&mut byte) {
        Ok(n) => n > 0,
        Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => false,
        Err(e) => panic!("peeking: {e}"),
    };
    stream.set_read_timeout(Some(support::PATIENCE)).unwrap();
    sent
}

/// RFC 9112 §2.2, §2.3, §3, §3.2, §5.1, §5.2, §6.1, §6.3, §7.1; RFC 9110 §5.5, §8.6: a
/// request head the grammar does not allow, or whose framing is ambiguous, is answered 400
/// and the connection closed, before anything reaches a route.
#[test]
fn malformed_and_ambiguous_heads_get_400_and_a_close() {
    let origin = Origin::answering(|request| panic!("reached the origin: {}", request.head));
    let proxy = Proxy::start(site(json!([{ "proxy": origin.url() }])));
    let cases: &[(&str, &[u8])] = &[
        // §2.2
        ("bare LF line ends", b"GET / HTTP/1.1\nHost: test\n\n"),
        (
            "bare LF after a field",
            b"GET / HTTP/1.1\r\nHost: test\nX-A: 1\r\n\r\n",
        ),
        (
            "bare CR in a value",
            b"GET / HTTP/1.1\r\nHost: test\r\nX-A: 1\r2\r\n\r\n",
        ),
        (
            "whitespace before the first field",
            b"GET / HTTP/1.1\r\n Host: test\r\n\r\n",
        ),
        // §2.3
        ("version in lower case", b"GET / http/1.1\r\nHost: test\r\n\r\n"),
        ("version without a minor", b"GET / HTTP/1\r\nHost: test\r\n\r\n"),
        // §3
        (
            "two spaces in the request line",
            b"GET  / HTTP/1.1\r\nHost: test\r\n\r\n",
        ),
        (
            "space after the version",
            b"GET / HTTP/1.1 \r\nHost: test\r\n\r\n",
        ),
        ("space in the target", b"GET /a b HTTP/1.1\r\nHost: test\r\n\r\n"),
        // RFC 9112 §3.2.1, RFC 3986 §3.5: a request-target has no fragment
        ("fragment in the path", b"GET /a#b HTTP/1.1\r\nHost: test\r\n\r\n"),
        (
            "fragment that hides a dot segment",
            b"GET /a#/../b HTTP/1.1\r\nHost: test\r\n\r\n",
        ),
        ("fragment in the query", b"GET /a?b#c HTTP/1.1\r\nHost: test\r\n\r\n"),
        (
            "fragment after an authority",
            b"GET http://test#/a HTTP/1.1\r\nHost: test\r\n\r\n",
        ),
        // §3.2
        ("HTTP/1.1 without Host", b"GET / HTTP/1.1\r\n\r\n"),
        (
            "two Hosts",
            b"GET / HTTP/1.1\r\nHost: test\r\nHost: test\r\n\r\n",
        ),
        (
            "two Hosts in HTTP/1.0",
            b"GET / HTTP/1.0\r\nHost: test\r\nHost: other\r\n\r\n",
        ),
        ("Host with a space", b"GET / HTTP/1.1\r\nHost: a b\r\n\r\n"),
        ("Host with a path", b"GET / HTTP/1.1\r\nHost: a/b\r\n\r\n"),
        ("Host with userinfo", b"GET / HTTP/1.1\r\nHost: u@test\r\n\r\n"),
        (
            "Host with a port that is no number",
            b"GET / HTTP/1.1\r\nHost: test:abc\r\n\r\n",
        ),
        (
            "Host with a list",
            b"GET / HTTP/1.1\r\nHost: test:1,other\r\n\r\n",
        ),
        (
            "Host with text after an address",
            b"GET / HTTP/1.1\r\nHost: [::1]test\r\n\r\n",
        ),
        (
            "absolute-form with a port that is no number",
            b"GET http://test:1,other/ HTTP/1.1\r\nHost: test\r\n\r\n",
        ),
        (
            "absolute-form with userinfo",
            b"GET http://u@test/ HTTP/1.1\r\nHost: test\r\n\r\n",
        ),
        // §5.1
        (
            "space before a colon",
            b"GET / HTTP/1.1\r\nHost: test\r\nX-A : 1\r\n\r\n",
        ),
        (
            "tab before a colon",
            b"GET / HTTP/1.1\r\nHost: test\r\nX-A\t: 1\r\n\r\n",
        ),
        // §5.2
        (
            "obs-fold",
            b"GET / HTTP/1.1\r\nHost: test\r\nX-A: 1\r\n 2\r\n\r\n",
        ),
        (
            "obs-fold with a tab",
            b"GET / HTTP/1.1\r\nHost: test\r\nX-A: 1\r\n\t2\r\n\r\n",
        ),
        // RFC 9110 §5.1, §5.5
        ("empty field name", b"GET / HTTP/1.1\r\nHost: test\r\n: 1\r\n\r\n"),
        (
            "separator in a field name",
            b"GET / HTTP/1.1\r\nHost: test\r\nX(A): 1\r\n\r\n",
        ),
        (
            "NUL in a value",
            b"GET / HTTP/1.1\r\nHost: test\r\nX-A: 1\x002\r\n\r\n",
        ),
        (
            "control byte in a value",
            b"GET / HTTP/1.1\r\nHost: test\r\nX-A: 1\x012\r\n\r\n",
        ),
        (
            "DEL in a value",
            b"GET / HTTP/1.1\r\nHost: test\r\nX-A: 1\x7f2\r\n\r\n",
        ),
        // §6.1, §6.3 rule 3
        (
            "Content-Length and Transfer-Encoding",
            b"POST / HTTP/1.1\r\nHost: test\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        ),
        (
            "Transfer-Encoding and Content-Length",
            b"POST / HTTP/1.1\r\nHost: test\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n0\r\n\r\n",
        ),
        (
            "Transfer-Encoding in HTTP/1.0",
            b"POST / HTTP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        ),
        // §6.3 rule 4
        (
            "chunked not last",
            b"POST / HTTP/1.1\r\nHost: test\r\nTransfer-Encoding: chunked, gzip\r\n\r\n",
        ),
        (
            "a coding without chunked",
            b"POST / HTTP/1.1\r\nHost: test\r\nTransfer-Encoding: identity\r\n\r\n",
        ),
        (
            "chunked twice",
            b"POST / HTTP/1.1\r\nHost: test\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n",
        ),
        // §7.1
        (
            "chunked with a parameter",
            b"POST / HTTP/1.1\r\nHost: test\r\nTransfer-Encoding: chunked;q=1\r\n\r\n",
        ),
        // §6.3 rule 5, RFC 9110 §8.6
        (
            "Content-Length not a number",
            b"POST / HTTP/1.1\r\nHost: test\r\nContent-Length: 1x\r\n\r\n",
        ),
        (
            "signed Content-Length",
            b"POST / HTTP/1.1\r\nHost: test\r\nContent-Length: +1\r\n\r\n",
        ),
        (
            "Content-Length past 64 bits",
            b"POST / HTTP/1.1\r\nHost: test\r\nContent-Length: 18446744073709551616\r\n\r\n",
        ),
        (
            "differing Content-Length list",
            b"POST / HTTP/1.1\r\nHost: test\r\nContent-Length: 1, 2\r\n\r\nab",
        ),
        (
            "differing Content-Length lines",
            b"POST / HTTP/1.1\r\nHost: test\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nab",
        ),
        (
            "underscore alias of Content-Length",
            b"POST / HTTP/1.1\r\nHost: test\r\nContent_Length: 1\r\n\r\na",
        ),
        (
            "underscore alias of Transfer-Encoding",
            b"POST / HTTP/1.1\r\nHost: test\r\nTransfer_Encoding: chunked\r\nContent-Length: 1\r\n\r\na",
        ),
    ];
    for (what, request) in cases {
        let response = closing_answer(&proxy, request);
        assert_eq!(response.status, 400, "{what}");
        assert!(response.header("date").is_some(), "{what}: a Date");
    }
}

/// RFC 9112 §3.2: HTTP/1.0 may omit Host; an empty Host is a valid one.
#[test]
fn host_may_be_absent_in_http_1_0_and_empty() {
    let proxy = Proxy::start(site(json!([{ "respond": { "body": "served" } }])));
    let mut client = proxy.client();
    assert_eq!(
        client
            .roundtrip("GET / HTTP/1.0\r\nConnection: keep-alive\r\n\r\n")
            .text(),
        "served"
    );
    assert_eq!(
        client.roundtrip("GET / HTTP/1.1\r\nHost:\r\n\r\n").text(),
        "served"
    );
}

/// RFC 9112 §3.2.2: the server accepts the absolute-form, routes by its authority instead of
/// Host, and the origin gets that authority as Host.
#[test]
fn an_absolute_form_target_replaces_host() {
    let origin = Origin::answering(|request| {
        ok(&format!(
            "{} host={}",
            request.line(),
            request.header("host").unwrap_or("-")
        ))
    });
    let proxy = Proxy::start(json!([
        { "name": "target", "hosts": ["target.test"], "routes": [{ "proxy": origin.url() }] },
        { "name": "other", "hosts": ["other.test"], "routes": [{ "respond": { "body": "wrong site" } }] },
    ]));
    let mut client = proxy.client();
    for scheme in ["http", "https"] {
        let response = client.roundtrip(&format!(
            "GET {scheme}://Target.test:8080/p?q=1 HTTP/1.1\r\nHost: other.test\r\n\r\n"
        ));
        assert_eq!(
            response.text(),
            "GET /p?q=1 HTTP/1.1 host=Target.test:8080",
            "{scheme}"
        );
    }
    let response = client.roundtrip("GET http://target.test HTTP/1.1\r\nHost: other.test\r\n\r\n");
    assert_eq!(
        response.text(),
        "GET / HTTP/1.1 host=target.test",
        "an empty path is sent as /"
    );
}

/// RFC 9112 §3: request lines of at least 8000 octets are served with the default limits.
#[test]
fn an_8000_octet_request_line_is_served() {
    let proxy = Proxy::start(site(json!([{ "respond": { "body": "served" } }])));
    let target = format!("/{}", "a".repeat(8000 - "GET / HTTP/1.1".len()));
    let line = format!("GET {target} HTTP/1.1");
    assert_eq!(line.len(), 8000);
    let mut client = proxy.client();
    let response = client.roundtrip(&format!("{line}\r\nHost: test\r\n\r\n"));
    assert_eq!((response.status, response.text().as_str()), (200, "served"));
}

/// RFC 9112 §2.2: empty lines before a request line are ignored, the first request's and a
/// pipelined one's.
#[test]
fn empty_lines_before_a_request_are_ignored() {
    let proxy = Proxy::start(site(json!([{ "respond": { "body": "served" } }])));
    let mut client = proxy.client();
    client
        .send(b"\r\nGET / HTTP/1.1\r\nHost: test\r\n\r\n\r\nGET / HTTP/1.1\r\nHost: test\r\n\r\n")
        .unwrap();
    for _ in 0..2 {
        assert_eq!(client.response(false).unwrap().text(), "served");
    }
}

/// RFC 9112 §6, §6.3 rule 6: a request's body is delimited by its framing whatever its
/// method, and a request without framing has none. Bytes inside a body are never read as a
/// request, whether the body goes to an origin or is skipped.
#[test]
fn a_request_hidden_in_a_body_is_never_served() {
    let origin = Origin::answering(|request| {
        assert!(
            !request.line().contains("smuggled"),
            "a body served as a request: {}",
            request.head
        );
        ok(&format!("{} body={}", request.line(), request.body.len()))
    });
    let proxy = Proxy::start(site(json!([
        { "when": { "path": "/local" }, "respond": { "body": "local" } },
        { "proxy": origin.url() },
    ])));
    let hidden = "GET /smuggled HTTP/1.1\r\nHost: test\r\n\r\n";
    let chunk = format!("{:x}\r\n{hidden}\r\n0\r\n\r\n", hidden.len());
    let mut client = proxy.client();
    client
        .send(
            format!(
                "GET /length HTTP/1.1\r\nHost: test\r\nContent-Length: {}\r\n\r\n{hidden}\
                 POST /chunked HTTP/1.1\r\nHost: test\r\nTransfer-Encoding: chunked\r\n\r\n{chunk}\
                 GET /local HTTP/1.1\r\nHost: test\r\nContent-Length: {}\r\n\r\n{hidden}\
                 GET /last HTTP/1.1\r\nHost: test\r\n\r\n",
                hidden.len(),
                hidden.len(),
            )
            .as_bytes(),
        )
        .unwrap();
    let answers: Vec<String> = (0..4)
        .map(|_| client.response(false).unwrap().text())
        .collect();
    assert_eq!(
        answers,
        [
            format!("GET /length HTTP/1.1 body={}", hidden.len()),
            format!("POST /chunked HTTP/1.1 body={}", chunk.len()),
            "local".into(),
            "GET /last HTTP/1.1 body=0".into(),
        ]
    );
}

/// RFC 9112 §7.1, §7.1.1, §7.1.2: chunk sizes with leading zeros, chunk extensions and
/// trailer fields are read; the chunked body reaches the origin as sent and the connection
/// goes on after it.
#[test]
fn a_chunked_body_with_extensions_and_trailers_is_read_to_its_end() {
    let origin = Origin::answering(|request| ok(&String::from_utf8_lossy(&request.body)));
    let proxy = Proxy::start(site(json!([{ "proxy": origin.url() }])));
    let body = "005;name=\"v\";x\r\nhello\r\n0000;last\r\nX-Checksum: 1\r\n\r\n";
    let mut client = proxy.client();
    let response = client.roundtrip(&format!(
        "POST / HTTP/1.1\r\nHost: test\r\nTransfer-Encoding: Chunked\r\n\r\n{body}"
    ));
    assert_eq!(response.text(), body);
    assert_eq!(client.get("/").status, 200, "the connection goes on");
}

/// RFC 9110 §8.6, §15.3.5, §15.4.5; RFC 9112 §6.1, §6.3 rule 1: a 204 and a 304 carry no
/// content and no framing field, from an origin or from a route, and the connection goes on.
#[test]
fn responses_without_content_carry_no_framing() {
    let origin = Origin::answering(|request| match request.line() {
        "GET /204 HTTP/1.1" => b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n".to_vec(),
        "GET /304 HTTP/1.1" => {
            b"HTTP/1.1 304 Not Modified\r\nETag: \"a\"\r\nContent-Length: 99\r\n\r\n".to_vec()
        }
        _ => ok("after"),
    });
    let proxy = Proxy::start(site(json!([
        { "when": { "path": "/local" }, "respond": { "status": 204, "body": "dropped" } },
        { "proxy": origin.url() },
    ])));
    let mut client = proxy.client();
    for path in ["/204", "/304", "/local"] {
        client
            .send(format!("GET {path} HTTP/1.1\r\nHost: test\r\n\r\n").as_bytes())
            .unwrap();
        let head = client.head().unwrap();
        for field in ["content-length", "transfer-encoding"] {
            assert_eq!(support::header(&head, field), None, "{path}: {head}");
        }
        assert_eq!(
            client.get("/after").text(),
            "after",
            "{path}: nothing follows the head"
        );
    }
}

/// RFC 9110 §15.2, §10.1.1: an HTTP/1.0 client gets no 1xx; its 100-continue expectation is
/// ignored and the body read without one.
#[test]
fn an_http_1_0_client_gets_no_interim_response() {
    let origin = Origin::answering(|request| ok(&String::from_utf8_lossy(&request.body)));
    let proxy = Proxy::start(site(json!([{ "proxy": origin.url() }])));
    let mut client = proxy.client();
    client
        .send(b"POST / HTTP/1.0\r\nContent-Length: 5\r\nExpect: 100-continue\r\n\r\n")
        .unwrap();
    assert!(
        !sends_within(&client, Duration::from_millis(300)),
        "no 100 Continue"
    );
    client.send(b"hello").unwrap();
    let response = client.response(false).unwrap();
    assert_eq!((response.status, response.text().as_str()), (200, "hello"));
}

/// RFC 9112 §9.6: after a request with the close option the server answers it, announces the
/// close and closes, without serving what was pipelined behind it.
#[test]
fn a_request_that_asks_to_close_is_the_last_served() {
    let origin = echo_origin();
    let proxy = Proxy::start(site(json!([{ "proxy": origin.url() }])));
    let mut client = proxy.client();
    client
        .send(
            b"GET /first HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n\
              GET /second HTTP/1.1\r\nHost: test\r\n\r\n",
        )
        .unwrap();
    let response = client.response(false).unwrap();
    assert_eq!(response.text(), "GET /first HTTP/1.1");
    assert_eq!(response.header("connection"), Some("close"));
    let rest = client.rest();
    assert!(
        rest.is_empty(),
        "nothing after the close: {:?}",
        String::from_utf8_lossy(&rest)
    );
}

/// RFC 9112 §9.8: the server sends its TLS closure alert before it closes, so the client can
/// tell the end of the data from a cut connection, and copes with a client that closes without
/// its own.
#[test]
fn a_tls_connection_ends_with_a_closure_alert() {
    let port = support::Reserved::new();
    let mut sites = json!([{
        "name": "test",
        "hosts": ["test.example"],
        "routes": [{ "respond": { "body": "served" } }],
    }]);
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
    let connect =
        || support::clients::TlsStream::connect_blocking(port.addr, "test.example", &[b"http/1.1"]);
    let mut cut = connect();
    cut.write_all(b"GET / HTTP/1.1\r\nHost: test.example\r\n\r\n")
        .unwrap();
    let mut status = [0u8; 15];
    cut.read_exact(&mut status).unwrap();
    assert_eq!(&status, b"HTTP/1.1 200 OK");
    drop(cut);

    let mut io = connect();
    io.write_all(b"GET / HTTP/1.1\r\nHost: test.example\r\nConnection: close\r\n\r\n")
        .unwrap();
    let mut raw = Vec::new();
    io.read_to_end(&mut raw)
        .expect("the stream ends with a closure alert, not a bare TCP close");
    let raw = String::from_utf8(raw).unwrap();
    assert!(
        raw.starts_with("HTTP/1.1 200 OK\r\n") && raw.ends_with("\r\n\r\nserved"),
        "{raw:?}"
    );
}

/// Reads `stream` to its end, however it ends, and returns how many bytes came.
fn drained(mut stream: impl Read) -> usize {
    let mut taken = 0;
    let mut chunk = vec![0u8; 1 << 16];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => return taken,
            Ok(n) => taken += n,
        }
    }
}

/// The slow read (the HTTP/1.1 form of CVE-2019-9517; CWE-400): a client that asks for a
/// response larger than the socket buffers and takes none of it. The response waits on the
/// client with its origin connection, its buffers and its file open, so the connection is
/// closed once the client has taken nothing for `timeouts.keepAlive`: of the bytes asked
/// for, the client finds what the kernel's buffers held, and then the end. From an origin,
/// from a file, and through TLS.
#[test]
fn a_client_that_takes_nothing_of_a_response_is_closed_after_the_keep_alive_timeout() {
    const LEN: usize = 64 << 20;
    // Made once: filling 64 MiB byte by byte takes an unoptimised build seconds on a slow or
    // throttled CPU, time in which the proxy has nothing to send and so nothing stalls.
    let mut response = format!("HTTP/1.1 200 OK\r\nContent-Length: {LEN}\r\n\r\n").into_bytes();
    response.resize(response.len() + LEN, b'o');
    let (answers, answered) = std::sync::mpsc::channel();
    let origin = Origin::answering(move |_| {
        let answer = response.clone();
        let _ = answers.send(());
        answer
    });
    let tree = tempfile::tempdir().unwrap();
    std::fs::write(tree.path().join("large.bin"), vec![b'f'; LEN]).unwrap();
    let (http, https) = (support::Reserved::new(), support::Reserved::new());
    let routes = json!([
        { "when": { "path": "/proxied" }, "proxy": origin.url() },
        { "files": { "root": tree.path() } },
    ]);
    let sites = json!([
        { "name": "clear", "hosts": ["clear.example"], "routes": routes },
        {
            "name": "tls",
            "hosts": ["tls.example"],
            "routes": routes,
            "tls": {
                "cert": "/nonexistent/fullchain.pem",
                "key": "/nonexistent/key.pem",
                "redirectHttp": false,
                "http3": false,
            },
        },
    ]);
    let _proxy = Proxy::start_with(
        sites,
        json!({
            "listen": { "http": [http.addr], "https": [https.addr] },
            "timeouts": { "keepAlive": "1s", "shutdown": "1s" },
        }),
    );
    let stalled = Duration::from_secs(3);
    for path in ["/proxied", "/large.bin"] {
        let request = |host: &str| format!("GET {path} HTTP/1.1\r\nHost: {host}\r\n\r\n");
        let mut client = Client::connect(http.addr);
        client.send(request("clear.example").as_bytes()).unwrap();
        let mut tls = support::clients::TlsStream::connect_blocking(
            https.addr,
            "tls.example",
            &[b"http/1.1"],
        );
        tls.write_all(request("tls.example").as_bytes()).unwrap();
        if path == "/proxied" {
            // The client stalls from the moment the origin answers both requests.
            for _ in 0..2 {
                answered.recv_timeout(support::PATIENCE).unwrap();
            }
        }
        std::thread::sleep(stalled);
        let taken = drained(client.stream());
        assert!(taken < LEN, "{path}: {taken} bytes came, nothing was cut");
        let taken = drained(&mut tls);
        assert!(
            taken < LEN,
            "{path} over TLS: {taken} bytes came, nothing was cut"
        );
    }
}
