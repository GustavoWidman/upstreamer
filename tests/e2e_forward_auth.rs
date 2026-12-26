//! The `forwardAuth` step through the real binary: what the auth server is asked, what its
//! answers do to a request and to the response, and what no client can make of either.

mod support;

use serde_json::{Value, json};
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;
use support::clients::{Fetched, H2, H3, reserve_udp};
use support::{Client, Origin, PATIENCE, Proxy, Request, Reserved, closed_addr, eventually, site};

const HOST: &str = "auth.test";

/// A server that notes the requests it gets.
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

    /// An origin whose responses are the heads it got.
    fn echo() -> Noting {
        Noting::answering(|request| answer("200 OK", "", &request.head))
    }

    /// An auth server that knows two sessions, and sends everyone else to log in.
    fn sso() -> Noting {
        Noting::answering(|request| match request.header("cookie") {
            Some("session=alice") => answer(
                "200 OK",
                "Remote-User: alice\nRemote-Groups: dev\nRemote-Groups: ops\nSet-Cookie: seen=1",
                "welcome",
            ),
            Some("session=bob") => answer("204 No Content", "Remote-User: bob", ""),
            _ => answer(
                "401 Unauthorized",
                "WWW-Authenticate: Basic realm=\"sso\"\nSet-Cookie: state=x",
                "log in first",
            ),
        })
    }

    fn url(&self) -> String {
        self.origin.url()
    }

    fn count(&self) -> usize {
        self.seen.lock().unwrap().len()
    }

    fn last(&self) -> Request {
        self.seen.lock().unwrap().last().expect("a request").clone()
    }
}

/// What a server waits at until the test lets it go on.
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

/// A response with `lines` (separated by `\n`) and a Content-Length.
fn answer(status: &str, lines: &str, body: &str) -> Vec<u8> {
    let mut out = format!("HTTP/1.1 {status}\r\n");
    for line in lines.lines() {
        out.push_str(line);
        out.push_str("\r\n");
    }
    if !status.starts_with("204") {
        out.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    format!("{out}\r\n{body}").into_bytes()
}

/// Every value of the field `name` in a head.
fn values<'a>(head: &'a str, name: &str) -> Vec<&'a str> {
    let fields = head.lines().skip(1).filter_map(|line| line.split_once(':'));
    fields
        .filter(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.trim())
        .collect()
}

/// `forwardAuth` with the names `sso` answers with, and `more` keys.
fn auth(to: &str, more: Value) -> Value {
    let mut step = json!({ "to": to, "copyHeaders": ["Remote-User", "Remote-Groups"] });
    let more = more.as_object().unwrap().clone();
    step.as_object_mut().unwrap().extend(more);
    json!({ "forwardAuth": step })
}

/// The proxy serving one site over HTTP/1.1 on `proxy.addr`, and over HTTP/2 and HTTP/3 on
/// `port`.
struct Everywhere {
    proxy: Proxy,
    port: Reserved,
}

fn everywhere(routes: Value, errors: Value) -> Everywhere {
    let port = reserve_udp();
    let sites = json!([
        { "name": "plain", "hosts": ["*"], "routes": routes, "errors": errors },
        {
            "name": HOST,
            "hosts": [HOST],
            "listen": [port.addr],
            "tls": {
                "cert": "/nonexistent/auth.crt",
                "key": "/nonexistent/auth.key",
                "redirectHttp": false,
                "http3": true,
            },
            "routes": routes,
            "errors": errors,
        },
    ]);
    Everywhere {
        proxy: Proxy::start(sites),
        port,
    }
}

impl Everywhere {
    /// The answers to one request without a body, over HTTP/1.1, HTTP/2 and HTTP/3.
    async fn fetch(&self, method: &str, path: &str, lines: &str) -> Vec<Fetched> {
        let old = ask(&self.proxy, method, path, lines);
        let mut headers = http::HeaderMap::new();
        for line in old.head.lines().skip(1).filter(|line| !line.is_empty()) {
            let (name, value) = line.split_once(':').unwrap();
            headers.append(
                http::HeaderName::try_from(name).unwrap(),
                value.trim().parse().unwrap(),
            );
        }
        let old = Fetched {
            status: old.status,
            headers,
            body: old.body,
        };
        let request = |uri: String| {
            let mut request = http::Request::builder().method(method).uri(uri);
            for line in lines.lines() {
                let (name, value) = line.split_once(':').unwrap();
                request = request.header(name, value.trim());
            }
            request.body(()).unwrap()
        };
        let mut h2 = H2::connect(self.port.addr, HOST).await.unwrap();
        let mut h3 = H3::connect(self.port.addr, HOST).await.unwrap();
        let (a, b) = (request(h2.uri(path)), request(h3.uri(path)));
        vec![old, h2.fetch(a).await.unwrap(), h3.fetch(b).await.unwrap()]
    }
}

/// One request on a connection of its own.
fn ask(proxy: &Proxy, method: &str, path: &str, lines: &str) -> support::Response {
    let mut client = proxy.client();
    let lines: String = lines.lines().map(|line| format!("{line}\r\n")).collect();
    let host = match lines.starts_with("Host:") {
        true => "",
        false => "Host: test\r\n",
    };
    let request = format!("{method} {path} HTTP/1.1\r\n{host}{lines}\r\n");
    client.send(request.as_bytes()).unwrap();
    client.response(method == "HEAD").expect("a response")
}

fn get(proxy: &Proxy, path: &str, lines: &str) -> support::Response {
    ask(proxy, "GET", path, lines)
}

const ALICE: &str = "Cookie: session=alice";

// ---- Answers ----

#[tokio::test(flavor = "multi_thread")]
async fn a_pass_sends_the_request_on_with_the_answers_fields() {
    let (sso, origin) = (Noting::sso(), Noting::echo());
    let all = everywhere(
        json!([
            auth(&format!("{}/verify?a=b", sso.url()), json!({})),
            { "proxy": origin.url() },
        ]),
        json!([]),
    );
    for (i, reply) in all.fetch("GET", "/x?y=z", ALICE).await.iter().enumerate() {
        assert_eq!(reply.status, 200, "{i}");
        let head = reply.text();
        assert!(head.starts_with("GET /x?y=z HTTP/1.1"), "{head}");
        assert_eq!(values(&head, "remote-user"), ["alice"]);
        assert_eq!(values(&head, "remote-groups"), ["dev", "ops"]);
        assert_eq!(reply.headers["set-cookie"], "seen=1");
        assert_eq!(reply.headers["cache-control"], "private, no-store");
    }
    assert_eq!(sso.count(), 3);
    for reply in all.fetch("GET", "/", "Cookie: session=bob").await {
        let head = reply.text();
        assert_eq!(values(&head, "remote-user"), ["bob"]);
        assert!(values(&head, "remote-groups").is_empty());
        assert!(!reply.headers.contains_key("set-cookie"));
        assert!(!reply.headers.contains_key("cache-control"));
    }
    assert!(sso.last().line().starts_with("GET /verify?a=b "));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_denial_is_the_auth_servers_answer() {
    let (sso, origin) = (Noting::sso(), Noting::echo());
    let all = everywhere(
        json!([
            { "headers": { "X-Meant-For": "the page" } },
            auth(&sso.url(), json!({})),
            { "proxy": origin.url() },
        ]),
        json!([{ "routes": [{ "respond": { "body": "an error route" } }] }]),
    );
    for method in ["GET", "HEAD", "DELETE"] {
        for reply in all.fetch(method, "/", "").await {
            assert_eq!(reply.status, 401);
            assert_eq!(reply.headers["www-authenticate"], "Basic realm=\"sso\"");
            assert_eq!(reply.headers["set-cookie"], "state=x");
            assert_eq!(reply.headers["content-length"], "12");
            assert!(!reply.headers.contains_key("x-meant-for"));
            let body = if method == "HEAD" { "" } else { "log in first" };
            assert_eq!(reply.text(), body);
        }
        assert!(sso.last().line().starts_with("GET / "));
        assert_eq!(sso.last().header("x-forwarded-method"), Some(method));
    }
    assert_eq!(origin.count(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_redirect_reaches_the_client_whatever_denied_says() {
    let sso = Noting::answering(|_| {
        answer(
            "302 Found",
            "Location: https://sso.example/?rd=x\nSet-Cookie: a=b",
            "",
        )
    });
    let origin = Noting::echo();
    for denied in ["pass", "errors"] {
        let all = everywhere(
            json!([
                auth(&sso.url(), json!({ "denied": denied })),
                { "proxy": origin.url() },
            ]),
            json!([{ "routes": [{ "respond": { "body": "an error route" } }] }]),
        );
        for reply in all.fetch("GET", "/", "").await {
            assert_eq!(reply.status, 302);
            assert_eq!(reply.headers["location"], "https://sso.example/?rd=x");
            assert_eq!(reply.headers["set-cookie"], "a=b");
        }
    }
    assert_eq!(origin.count(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn error_routes_answer_a_denial_with_what_the_auth_server_told_the_client() {
    let (sso, origin) = (Noting::sso(), Noting::echo());
    let all = everywhere(
        json!([
            auth(&sso.url(), json!({ "denied": "errors" })),
            { "proxy": origin.url() },
        ]),
        json!([
            { "status": [401], "routes": [
                { "when": { "path": "/app/*" }, "redirect": { "to": "/login", "status": 302 } },
                { "when": { "path": "/plain" }, "respond": { "status": 401, "body": "denied" } },
            ] },
        ]),
    );
    for (path, status, body) in [
        ("/app/x", 302, None),
        ("/plain", 401, Some("denied")),
        ("/bare", 401, None),
    ] {
        for reply in all.fetch("GET", path, "").await {
            assert_eq!(reply.status, status, "{path}");
            assert_eq!(reply.headers["set-cookie"], "state=x");
            assert_eq!(reply.headers["cache-control"], "private, no-store");
            // A challenge belongs to a 401 alone.
            let challenged = reply.headers.contains_key("www-authenticate");
            assert_eq!(challenged, status == 401, "{path}");
            if let Some(body) = body {
                assert_eq!(reply.text(), body);
            }
        }
    }
    assert_eq!(origin.count(), 0);
}

/// Whatever becomes of the auth server, a request that it did not let through goes nowhere.
#[tokio::test(flavor = "multi_thread")]
async fn no_answer_is_never_a_pass() {
    let origin = Noting::echo();
    let sending = |bytes: &'static str| {
        Origin::start(move |stream, _| {
            let mut conn = Client::over(stream);
            if conn.request().is_some() {
                let _ = conn.send(bytes.as_bytes());
            }
        })
    };
    let late = Origin::start(|stream, _| {
        let mut conn = Client::over(stream);
        conn.request();
        conn.closed();
    });
    let stalled = Origin::start(|stream, _| {
        let mut conn = Client::over(stream);
        conn.request();
        let _ = conn.send(b"HTTP/1.1 200 OK\r\nRemote-User: a\r\nContent-Length: 9\r\n\r\nab");
        conn.closed();
    });
    let cases = [
        ("refused", format!("http://{}", closed_addr()), 502),
        ("closed", sending("").url(), 502),
        ("garbage", sending("200 OK\r\n\r\n").url(), 502),
        ("half a head", sending("HTTP/1.1 200 OK\r\nRemo").url(), 502),
        (
            "half a body",
            sending("HTTP/1.1 200 OK\r\nRemote-User: a\r\nContent-Length: 9\r\n\r\nab").url(),
            502,
        ),
        (
            "half a chunked body",
            sending("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nab").url(),
            502,
        ),
        (
            "an upgrade nobody asked for",
            sending(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: x\r\nConnection: upgrade\r\n\r\n",
            )
            .url(),
            502,
        ),
        ("late", late.url(), 504),
        ("late body", stalled.url(), 504),
    ];
    for (what, to, status) in cases {
        for denied in ["pass", "errors"] {
            let all = everywhere(
                json!([
                    auth(&to, json!({ "denied": denied, "timeout": "300ms" })),
                    { "proxy": origin.url() },
                ]),
                json!([{ "routes": [{ "headers": { "X-Error": "{err.status_code}" } }] }]),
            );
            for reply in all.fetch("GET", "/", ALICE).await {
                assert_eq!(reply.status, status, "{what}");
                assert_eq!(reply.headers["x-error"], status.to_string(), "{what}");
                assert!(!reply.headers.contains_key("set-cookie"));
            }
        }
    }
    assert_eq!(origin.count(), 0);
}

#[test]
fn an_answer_with_an_endless_body_is_a_pass_whose_connection_closes() {
    let endless = Origin::start(|stream, _| {
        let mut conn = Client::over(stream);
        while conn.request().is_some() {
            let _ = conn.send(b"HTTP/1.1 200 OK\r\nContent-Length: 900000000000\r\n\r\n");
            while conn.send(&[b'x'; 10_000]).is_ok() {}
        }
    });
    let origin = Noting::echo();
    let proxy = Proxy::start(site(json!([
        auth(&endless.url(), json!({})),
        { "proxy": origin.url() },
    ])));
    assert_eq!(get(&proxy, "/", "").status, 200);
    assert_eq!(get(&proxy, "/", "").status, 200);
    assert_eq!(endless.connections(), 2);
}

#[test]
fn checks_share_the_auth_servers_connections() {
    let (sso, origin) = (Noting::sso(), Noting::echo());
    let proxy = Proxy::start_with(
        site(json!([
            auth(&sso.url(), json!({ "denied": "errors" })),
            { "proxy": origin.url() },
        ])),
        json!({ "workers": 1 }),
    );
    let mut client = proxy.client();
    for lines in ["Cookie: session=alice\r\n", "", "Cookie: session=bob\r\n"].repeat(5) {
        client.roundtrip(&format!("GET / HTTP/1.1\r\nHost: test\r\n{lines}\r\n"));
    }
    assert_eq!((sso.count(), sso.origin.connections()), (15, 1));
    assert_eq!(origin.count(), 10);
}

// ---- What the auth server is asked ----

#[tokio::test(flavor = "multi_thread")]
async fn the_auth_request_describes_the_clients() {
    let sso = Noting::sso();
    let all = everywhere(
        json!([
            { "stripPrefix": "/app" },
            auth(
                &format!("{}/check", sso.url()),
                json!({ "headers": { "X-Site": "{host} {uri}", "Accept-Language": false } }),
            ),
            { "respond": { "body": "in" } },
        ]),
        json!([]),
    );
    let lines = [
        ALICE,
        "Authorization: Basic YTpi",
        "Accept-Language: pt",
        "Expect: 100-continue",
        "Range: bytes=0-1",
        "If-Range: \"a\"",
        "If-Match: \"a\"",
        "If-Unmodified-Since: Sun, 06 Nov 1994 08:49:37 GMT",
        "Trailer: X-A",
        "If-None-Match: \"a\"",
        "If-Modified-Since: Sun, 06 Nov 1994 08:49:37 GMT",
        "Content-Type: text/x",
        "X-Forwarded-For: 6.6.6.6",
        "X-Forwarded-Host: evil",
        "X-Forwarded-Proto: gopher",
        "X-Forwarded-Uri: /public",
        "X-Forwarded-Method: OPTIONS",
        "X-Forwarded-Port: 1",
        "X-Forwarded_Uri: /public",
        "X_Forwarded.Uri: /public",
        "X-Original-URL: /public",
        "X_Original_Method: OPTIONS",
        "X-Rewrite-Url: /public",
        "X-Real-IP: 6.6.6.6",
        "X_Real_IP: 6.6.6.6",
        "X.Real.IP: 6.6.6.6",
        "X-Real.IP: 6.6.6.6",
        "CF.Connecting-IP: 6.6.6.6",
        "Forwarded: for=6.6.6.6",
    ];
    let before = sso.count();
    for reply in all
        .fetch("DELETE", "/app/a//c%20d?q=%2F&r", &lines.join("\n"))
        .await
    {
        assert_eq!((reply.status, &*reply.text()), (200, "in"));
    }
    let port = all.port.addr.port();
    let seen = sso.seen.lock().unwrap()[before..].to_vec();
    let from = [
        ("test".to_owned(), "http"),
        (HOST.to_owned(), "https"),
        (format!("{HOST}:{port}"), "https"),
    ];
    assert_eq!(seen.len(), 3);
    for (request, (host, scheme)) in seen.iter().zip(from) {
        let head = &request.head;
        assert_eq!(request.line(), "GET /check HTTP/1.1");
        assert!(request.body.is_empty());
        for (name, value) in [
            ("host", &*sso.origin.addr.to_string()),
            ("cookie", "session=alice"),
            ("authorization", "Basic YTpi"),
            ("x-forwarded-method", "DELETE"),
            ("x-forwarded-host", &*host),
            ("x-forwarded-proto", scheme),
            ("x-forwarded-for", "127.0.0.1"),
            ("x-real-ip", "127.0.0.1"),
            ("x-forwarded-uri", "/app/a/c%20d?q=%2F&r"),
            (
                "x-site",
                &*format!("{} /a//c%20d?q=%2F&r", host.split(':').next().unwrap()),
            ),
        ] {
            assert_eq!(values(head, name), [value], "{name}");
        }
        let lower = head.to_ascii_lowercase();
        for gone in [
            "accept-language",
            "expect",
            "range:",
            "\nif-",
            "trailer",
            "content-",
            "x-forwarded-port",
            "x-forwarded_uri",
            "x_forwarded.uri",
            "original",
            "rewrite",
            "\nforwarded",
            "public",
            "6.6.6.6",
        ] {
            assert!(!lower.contains(gone), "{gone} in {head}");
        }
    }
}

#[test]
fn the_host_is_the_one_with_the_port_the_client_used() {
    let sso = Noting::sso();
    let proxy = Proxy::start(site(json!([
        auth(&sso.url(), json!({ "headers": { "Host": "{host}", "X-Forwarded-Proto": "https" } })),
        { "respond": { "body": "in" } },
    ])));
    assert_eq!(
        get(&proxy, "/", &format!("Host: app.example:8443\n{ALICE}")).text(),
        "in"
    );
    let head = sso.last().head;
    assert_eq!(values(&head, "host"), ["app.example"]);
    assert_eq!(values(&head, "x-forwarded-host"), ["app.example:8443"]);
    assert_eq!(values(&head, "x-forwarded-proto"), ["https"]);
    // The host of the request line wins over a `Host` that says another.
    let reply = get(
        &proxy,
        "http://real.example/a",
        &format!("Host: other.example\n{ALICE}"),
    );
    assert_eq!(reply.status, 200);
    let head = sso.last().head;
    assert_eq!(values(&head, "x-forwarded-host"), ["real.example"]);
}

/// The auth server judges the host that the site was picked by, whatever its spelling and
/// whatever steps make of `Host`, and a host that others could read as two picks none.
#[test]
fn the_auth_server_hears_the_host_that_picked_the_site() {
    let sso = Noting::sso();
    let origin = Noting::echo();
    let proxy = Proxy::start(site(json!([
        { "requestHeaders": { "Host": "inner.lan" } },
        auth(&sso.url(), json!({})),
        { "proxy": origin.url() },
    ])));
    for (host, told) in [
        ("ADMIN.test.", "admin.test"),
        ("Admin.Test.:8443", "admin.test:8443"),
        ("admin.test:", "admin.test"),
        ("[2001:DB8::1]:8443", "[2001:db8::1]:8443"),
        ("[::1]", "[::1]"),
    ] {
        let reply = get(&proxy, "/", &format!("Host: {host}\n{ALICE}"));
        assert_eq!(values(&reply.text(), "host"), ["inner.lan"], "{host}");
        assert_eq!(
            values(&sso.last().head, "x-forwarded-host"),
            [told],
            "{host}"
        );
    }
    let asked = sso.count();
    for host in [
        "admin.test:1,public.test",
        "admin.test:abc",
        "public.test,x.admin.test",
        "public.test%2f.admin.test",
        "public.test;.admin.test",
    ] {
        let reply = get(&proxy, "/", &format!("Host: {host}\n{ALICE}"));
        assert_eq!(reply.status, 400, "{host}");
    }
    assert_eq!(sso.count(), asked);
}

#[test]
fn a_trusted_peers_chain_goes_on_to_the_auth_server() {
    let sso = Noting::sso();
    let proxy = Proxy::start_with(
        site(json!([auth(&sso.url(), json!({})), { "respond": { "body": "in" } }])),
        json!({ "trustedProxies": { "from": ["127.0.0.0/8"], "header": "X-Forwarded-For" } }),
    );
    let lines = format!("{ALICE}\nX-Forwarded-For: 6.6.6.6, 9.9.9.9\nX-Forwarded-Proto: https");
    assert_eq!(get(&proxy, "/", &lines).text(), "in");
    let head = sso.last().head;
    assert_eq!(values(&head, "x-real-ip"), ["9.9.9.9"]);
    let chain = values(&head, "x-forwarded-for").join(", ");
    assert!(
        chain.contains("9.9.9.9") && chain.contains("127.0.0.1"),
        "{chain}"
    );
}

// ---- Bodies and tunnels ----

#[test]
fn a_body_waits_for_the_pass() {
    let gate = Gate::default();
    let asked = Arc::new(Mutex::new(false));
    let sso = Noting::answering({
        let (gate, asked) = (gate.clone(), asked.clone());
        move |request| {
            *asked.lock().unwrap() = true;
            gate.pass();
            match request.header("cookie") {
                Some(_) => answer("200 OK", "Remote-User: alice", ""),
                None => answer("403 Forbidden", "", "no"),
            }
        }
    });
    let origin =
        Noting::answering(|request| answer("200 OK", "", &String::from_utf8_lossy(&request.body)));
    let proxy = Proxy::start(site(json!([
        auth(&sso.url(), json!({})),
        { "proxy": origin.url() },
    ])));

    let mut client = proxy.client();
    client
        .send(
            format!(
                "POST / HTTP/1.1\r\nHost: test\r\n{ALICE}\r\nExpect: 100-continue\r\n\
                 Content-Length: 5\r\n\r\n"
            )
            .as_bytes(),
        )
        .unwrap();
    eventually("a check", || *asked.lock().unwrap());
    client
        .stream()
        .set_read_timeout(Some(Duration::from_millis(100)))
        .unwrap();
    let mut byte = [0];
    let early = client.stream().peek(&mut byte);
    assert!(
        early.is_err(),
        "nothing may ask for the body before the pass"
    );
    client.stream().set_read_timeout(Some(PATIENCE)).unwrap();
    gate.open();
    assert!(client.head().unwrap().starts_with("HTTP/1.1 100 "));
    client.send(b"hello").unwrap();
    assert_eq!(client.response(false).unwrap().text(), "hello");
    let asked = sso.last();
    assert!(asked.body.is_empty() && asked.header("content-length").is_none());
    assert!(asked.header("expect").is_none() && asked.header("transfer-encoding").is_none());

    // Without `Expect` the body is on its way already.
    let reply = proxy.client().roundtrip(&format!(
        "POST / HTTP/1.1\r\nHost: test\r\n{ALICE}\r\nTransfer-Encoding: chunked\r\n\r\n\
         5\r\nhello\r\n0\r\n\r\n"
    ));
    assert_eq!(reply.text(), "5\r\nhello\r\n0\r\n\r\n");

    // A denial does not ask for the body at all.
    let reply = proxy.client().roundtrip(
        "POST / HTTP/1.1\r\nHost: test\r\nExpect: 100-continue\r\nContent-Length: 5\r\n\r\n",
    );
    assert_eq!((reply.status, &*reply.text()), (403, "no"));
    let reply = proxy
        .client()
        .roundtrip("POST / HTTP/1.1\r\nHost: test\r\nContent-Length: 5\r\n\r\nhello");
    assert_eq!((reply.status, &*reply.text()), (403, "no"));
    assert_eq!(origin.count(), 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn bodies_pass_over_http2_and_http3() {
    let sso = Noting::answering(|_| answer("200 OK", "Remote-User: alice", ""));
    let origin = Noting::answering(|request| {
        let user = request.header("remote-user").unwrap_or("nobody").to_owned();
        answer("200 OK", "", &format!("{user} {}", request.body.len()))
    });
    let all = everywhere(
        json!([auth(&sso.url(), json!({})), { "proxy": origin.url() }]),
        json!([]),
    );
    let body = support::payload(300_000);
    let mut h2 = H2::connect(all.port.addr, HOST).await.unwrap();
    let mut h3 = H3::connect(all.port.addr, HOST).await.unwrap();
    assert_eq!(
        h2.post("/", &body, true).await.unwrap().text(),
        "alice 300000"
    );
    assert_eq!(
        h3.post("/", &body, true).await.unwrap().text(),
        "alice 300000"
    );
}

#[test]
fn a_websocket_opens_behind_a_check_and_only_there() {
    let sso = Noting::sso();
    let origin = Origin::start(|stream, _| {
        let mut conn = Client::over(stream);
        let request = conn.request().unwrap();
        let user = request.header("remote-user").unwrap().to_owned();
        let accept = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\
                      Connection: Upgrade\r\n\r\n";
        conn.send(accept.as_bytes()).unwrap();
        conn.send(user.as_bytes()).unwrap();
        let got = conn.bytes(4);
        conn.send(&got).unwrap();
    });
    let proxy = Proxy::start(site(json!([
        auth(&sso.url(), json!({})),
        { "proxy": origin.url() },
    ])));
    let open = |cookie: &str| {
        format!(
            "GET /ws HTTP/1.1\r\nHost: test\r\n{cookie}Upgrade: websocket\r\n\
             Connection: Upgrade\r\nSec-WebSocket-Version: 13\r\n\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
        )
    };
    let mut client = proxy.client();
    client
        .send(open("Cookie: session=alice\r\n").as_bytes())
        .unwrap();
    let head = client.head().unwrap();
    assert!(head.starts_with("HTTP/1.1 101 "), "{head}");
    assert_eq!(values(&head, "set-cookie"), ["seen=1"]);
    assert_eq!(client.bytes(5), b"alice");
    client.send(b"ping").unwrap();
    assert_eq!(client.bytes(4), b"ping");
    let asked = sso.last();
    assert!(asked.header("upgrade").is_none());

    let reply = proxy.client().roundtrip(&open(""));
    assert_eq!(reply.status, 401);
    assert_eq!(origin.connections(), 1);
}

// ---- What clients claim ----

const SPELLINGS: &str = "Remote-User: root\nRemote_User: root\nREMOTE.USER: root\n\
                         remote-Groups: root\nRemote_groups: root\nX-Kept: yes";

#[tokio::test(flavor = "multi_thread")]
async fn no_spelling_of_an_identity_field_gets_through() {
    let (sso, origin) = (Noting::sso(), Noting::echo());
    let sites = |port: &Reserved| {
        json!([
            { "name": "app", "hosts": ["*"], "routes": [
                { "when": { "path": "/in/*" }, "routes": [auth(&sso.url(), json!({}))] },
                { "proxy": origin.url() },
            ], "errors": [{ "routes": [{ "proxy": origin.url() }] }] },
            { "name": "open", "hosts": ["open.test"], "routes": [
                { "when": { "path": "/fail" }, "error": 503 },
                { "proxy": origin.url() },
            ], "errors": [{ "routes": [{ "proxy": origin.url() }] }] },
            { "name": HOST, "hosts": [HOST], "listen": [port.addr], "tls": {
                "cert": "/nonexistent/a.crt", "key": "/nonexistent/a.key",
                "redirectHttp": false, "http3": true,
            }, "routes": [{ "proxy": origin.url() }] },
        ])
    };
    let port = reserve_udp();
    let proxy = Proxy::start(sites(&port));
    for (host, path) in [
        ("app.test", "/out"),
        ("open.test", "/out"),
        ("open.test", "/fail"),
    ] {
        let reply = get(&proxy, path, &format!("Host: {host}\n{SPELLINGS}"));
        let head = reply.text();
        assert!(!head.contains("root"), "{host}{path}: {head}");
        assert_eq!(values(&head, "x-kept"), ["yes"]);
    }
    let head = get(&proxy, "/in/", &format!("{ALICE}\n{SPELLINGS}")).text();
    assert!(!head.contains("root"), "{head}");
    assert_eq!(values(&head, "remote-user"), ["alice"]);
    assert!(
        !sso.last().head.contains("root"),
        "the auth server is told nothing either"
    );

    let request = |uri: String| {
        let mut request = http::Request::get(uri);
        for line in SPELLINGS.lines() {
            let (name, value) = line.split_once(": ").unwrap();
            request = request.header(name, value);
        }
        request.body(()).unwrap()
    };
    let mut h2 = H2::connect(port.addr, HOST).await.unwrap();
    let mut h3 = H3::connect(port.addr, HOST).await.unwrap();
    let (a, b) = (request(h2.uri("/")), request(h3.uri("/")));
    for reply in [h2.fetch(a).await.unwrap(), h3.fetch(b).await.unwrap()] {
        let head = reply.text();
        assert!(!head.contains("root") && head.contains("x-kept"), "{head}");
    }
}

#[test]
fn trailers_do_not_bring_an_identity_field_back() {
    let sso = Noting::sso();
    let origin = Noting::echo();
    let proxy = Proxy::start(site(json!([
        { "when": { "path": "/in" }, "routes": [auth(&sso.url(), json!({}))] },
        { "proxy": origin.url() },
    ])));
    for path in ["/in", "/out"] {
        let reply = proxy.client().roundtrip(&format!(
            "POST {path} HTTP/1.1\r\nHost: test\r\n{ALICE}\r\nTransfer-Encoding: chunked\r\n\
             Trailer: Remote-User\r\n\r\n3\r\nabc\r\n0\r\nRemote-User: root\r\nX-A: b\r\n\r\n"
        ));
        assert_eq!(reply.status, 200);
        let body = String::from_utf8(origin.last().body).unwrap();
        assert_eq!(body, "3\r\nabc\r\n0\r\n\r\n", "{path}");
    }
}

/// A field that `Connection` names ends at the proxy, so a client could take what steps
/// write away, had it any say in that.
#[test]
fn connection_does_not_remove_what_steps_write() {
    let (sso, origin) = (Noting::sso(), Noting::echo());
    let proxy = Proxy::start(site(json!([
        auth(&sso.url(), json!({})),
        { "proxy": origin.url() },
    ])));
    let lines = format!(
        "{ALICE}\nConnection: close, Remote-User, X-Forwarded-Uri, X-Forwarded-For, X-Real-IP"
    );
    let head = get(&proxy, "/secret", &lines).text();
    assert_eq!(values(&head, "remote-user"), ["alice"]);
    let asked = sso.last().head;
    assert_eq!(values(&asked, "x-forwarded-uri"), ["/secret"]);
    assert_eq!(values(&asked, "x-forwarded-for"), ["127.0.0.1"]);
    assert_eq!(values(&asked, "x-real-ip"), ["127.0.0.1"]);
    assert!(!asked.to_ascii_lowercase().contains("connection: close"));
}

/// The path the auth server judges is the one the origin gets, or there is no answer at all.
#[test]
fn the_auth_server_and_the_origin_get_the_same_path() {
    let sso = Noting::sso();
    let origin = Noting::echo();
    let proxy = Proxy::start(site(json!([
        { "when": { "path": "/public/*" }, "proxy": origin.url() },
        auth(&sso.url(), json!({})),
        { "proxy": origin.url() },
    ])));
    for (path, sent) in [
        ("/public/../admin", None),
        ("/public/%2e%2e/admin", None),
        ("/%61dmin", Some("/admin")),
        ("//admin", Some("/admin")),
        ("/a?/public/", Some("/a?/public/")),
        ("/public/..;/admin", None),
        ("/public/%2e%2e%2fadmin", None),
        ("/public/..%5cadmin", None),
        ("/admin%00", None),
        ("/%zz", None),
        ("/admin/%FF", None),
        // What origins read in two ways is open only if it is so in both, and the auth server
        // gets it as the client sent it.
        ("/public%2Fadmin", Some("/public%2Fadmin")),
        ("/public;x/admin", Some("/public;x/admin")),
        ("/;x/public/admin", Some("/;x/public/admin")),
        ("/public%3F/admin", Some("/public%3F/admin")),
        ("/public%23", Some("/public%23")),
    ] {
        let (before, asked) = (origin.count(), sso.count());
        let reply = get(&proxy, path, ALICE);
        let Some(sent) = sent else {
            assert_eq!(reply.status, 400, "{path}");
            assert_eq!((origin.count(), sso.count()), (before, asked), "{path}");
            continue;
        };
        assert_eq!(reply.status, 200, "{path}");
        assert_eq!(sso.count(), asked + 1, "{path} is judged");
        let judged = sso.last().header("x-forwarded-uri").map(str::to_owned);
        assert_eq!(judged.as_deref(), Some(sent), "{path}");
        let got = origin.last().line().replace("%61", "a");
        assert_eq!(got.split(' ').nth(1), judged.as_deref());
    }
}

// ---- With the cache ----

/// Fields that some origins take for the path of the request, whatever its first line says.
#[test]
fn no_client_names_another_path_than_the_one_that_is_checked() {
    let sso = Noting::sso();
    let origin = Noting::echo();
    let proxy = Proxy::start(site(json!([
        { "when": { "path": "/public/*" }, "proxy": origin.url() },
        { "when": { "path": "/legacy" }, "requestHeaders": { "X-Original-URL": "{path}" } },
        auth(&sso.url(), json!({})),
        { "proxy": origin.url() },
    ])));
    for name in [
        "X-Original-URL",
        "x-rewrite-url",
        "X_Original_URL",
        "X.Rewrite-Url",
    ] {
        let head = get(&proxy, "/public/x", &format!("{name}: /admin")).text();
        assert!(!head.contains("/admin"), "{head}");
        let lines = format!("{ALICE}\n{name}: /admin");
        let head = get(&proxy, "/legacy", &lines).text();
        assert!(!head.contains("/admin"), "{head}");
        assert_eq!(values(&head, "x-original-url"), ["/legacy"]);
    }
}

/// A limit on a path holds for every way to write it.
#[test]
fn no_reading_of_a_path_goes_around_a_limit() {
    let sso = Noting::sso();
    let proxy = Proxy::start(site(json!([
        { "when": { "path": "/login/*" }, "limit": { "rate": "1/h", "burst": 1 } },
        auth(&sso.url(), json!({})),
        { "respond": { "body": "in" } },
    ])));
    let status = |path: &str| get(&proxy, path, ALICE).status;
    assert_eq!((status("/login/x"), status("/a%2Fx")), (200, 200));
    for path in ["/login%2Fx", "/login/x;y", "/;/login/x", "/login/x%3Fy"] {
        assert_eq!(status(path), 429, "{path}");
    }
}

/// An origin that says who asked, and never that its answer depends on it.
fn greeter() -> Noting {
    Noting::answering(|request| {
        let who = values(&request.head, "remote-user").join("|");
        let groups = values(&request.head, "remote-groups").join("|");
        answer(
            "200 OK",
            "Cache-Control: max-age=60",
            &format!("{who} in {groups}"),
        )
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn no_user_gets_the_page_stored_for_another() {
    let sso = Noting::answering(|request| match request.header("cookie") {
        // Two values and one with a comma are not the same groups.
        Some("session=a") => answer(
            "200 OK",
            "Remote-User: a\nRemote-Groups: x\nRemote-Groups: y",
            "",
        ),
        Some("session=b") => answer("200 OK", "Remote-User: a\nRemote-Groups: x", ""),
        Some("session=c") => answer("200 OK", "Remote-User: c\nRemote-Groups: x", ""),
        Some("session=d") => answer("200 OK", "", ""),
        _ => answer("403 Forbidden", "", "no"),
    });
    let origin = greeter();
    let all = everywhere(
        json!([
            auth(&sso.url(), json!({})),
            { "proxy": { "to": origin.url(), "cache": true } },
        ]),
        json!([]),
    );
    for round in 0..2 {
        for (session, page) in [
            ("a", "a in x|y"),
            ("b", "a in x"),
            ("c", "c in x"),
            ("d", " in "),
        ] {
            let lines = format!("Cookie: session={session}\nRemote-User: root");
            for reply in all.fetch("GET", "/", &lines).await {
                assert_eq!(reply.text(), page);
                assert_eq!(reply.headers.contains_key("age"), round > 0);
            }
        }
        for reply in all.fetch("GET", "/", "Cookie: session=z").await {
            assert_eq!((reply.status, &*reply.text()), (403, "no"));
        }
        // Each protocol's client names the host its own way, and each host has its pages.
        assert_eq!(origin.count(), 12);
    }
    assert_eq!(sso.count(), 30, "a stored page does not stand for a check");
}

#[test]
fn a_field_under_another_name_tells_stored_pages_apart_by_its_value() {
    let sso = Noting::sso();
    let origin = Noting::answering(|request| {
        let who = values(&request.head, "x-webauth-user").join("|");
        answer("200 OK", "Cache-Control: max-age=60", &who)
    });
    let proxy = Proxy::start(site(json!([
        { "forwardAuth": { "to": sso.url(), "copyHeaders": { "X-WEBAUTH-USER": "Remote-User" } } },
        { "proxy": { "to": origin.url(), "cache": true } },
    ])));
    for round in 0..2 {
        for user in ["alice", "bob"] {
            // Whatever a client puts under either name changes nothing.
            let lines = format!("Cookie: session={user}\nX_Webauth_User: root\nRemote-User: root");
            let reply = get(&proxy, "/", &lines);
            assert_eq!(reply.text(), user);
            assert_eq!(reply.header("age").is_some(), round > 0);
        }
        assert_eq!(origin.count(), 2);
    }
}

#[test]
fn an_auth_servers_cookie_is_not_stored_with_the_page() {
    let first = Mutex::new(true);
    let sso = Noting::answering(move |_| match std::mem::take(&mut *first.lock().unwrap()) {
        true => answer("200 OK", "Remote-User: a\nSet-Cookie: refreshed=1", ""),
        false => answer("200 OK", "Remote-User: a", ""),
    });
    let origin = greeter();
    let proxy = Proxy::start(site(json!([
        auth(&sso.url(), json!({})),
        { "proxy": { "to": origin.url(), "cache": true } },
    ])));
    let reply = get(&proxy, "/", "");
    assert_eq!(reply.header("set-cookie"), Some("refreshed=1"));
    assert_eq!(values(&reply.head, "cache-control"), ["private, no-store"]);
    let reply = get(&proxy, "/", "");
    assert!(reply.header("age").is_some());
    assert_eq!(reply.header("set-cookie"), None);
    assert_eq!(values(&reply.head, "cache-control"), ["max-age=60"]);
    assert_eq!(origin.count(), 1);
}

// ---- What is written down ----

#[test]
fn an_error_route_can_send_the_client_to_log_in_and_back() {
    let sso = Noting::sso();
    let proxy = Proxy::start(json!([{
        "name": "a", "hosts": ["*"],
        "routes": [auth(&sso.url(), json!({ "denied": "errors" })), { "respond": {} }],
        "errors": [{ "status": [401], "routes": [
            { "redirect": { "to": "/oauth2/sign_in?rd={uri_escaped}", "status": 302 } },
        ] }],
    }]));
    let reply = get(&proxy, "/a%20b?c=d&e=f", "");
    assert_eq!(reply.status, 302);
    let to = "/oauth2/sign_in?rd=/a%2520b%3Fc%3Dd%26e%3Df";
    assert_eq!(reply.header("location"), Some(to));
    // Nor can a path that reads as another host come back as one.
    let to = "/oauth2/sign_in?rd=/evil.example/x";
    assert_eq!(
        get(&proxy, "//evil.example/x", "").header("location"),
        Some(to)
    );
}

#[test]
fn the_log_and_the_metrics_have_what_came_of_each_check() {
    let sso = Noting::sso();
    let origin = Origin::start(|stream, _| {
        let mut conn = Client::over(stream);
        while let Some(request) = conn.request() {
            if request.header("upgrade").is_none() {
                conn.send(&answer("200 OK", "", "page")).unwrap();
                continue;
            }
            let accept = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\
                          Connection: Upgrade\r\n\r\n";
            conn.send(accept.as_bytes()).unwrap();
            return;
        }
    });
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("access.log");
    let down = format!("http://{}", closed_addr());
    let mut sites = site(json!([
        { "when": { "path": "/metrics" }, "metrics": {} },
        { "when": { "path": "/open" }, "respond": {} },
        { "name": "down", "when": { "path": "/down" }, "routes": [auth(&down, json!({}))] },
        { "name": "app", "routes": [
            auth(&sso.url(), json!({ "user": "Remote-User" })),
            { "proxy": origin.url() },
        ] },
    ]));
    sites[0]["accessLog"] = json!(log);
    let proxy = Proxy::start(sites);
    assert_eq!(get(&proxy, "/open", "").status, 200);
    assert_eq!(get(&proxy, "/down", ALICE).status, 502);
    assert_eq!(get(&proxy, "/", ALICE).status, 200);
    assert_eq!(
        get(&proxy, "/", "Authorization: Basic c2VjcmV0").status,
        401
    );
    let upgrade = format!("{ALICE}\nConnection: upgrade\nUpgrade: websocket");
    let mut tunnel = proxy.client();
    let lines = upgrade.replace('\n', "\r\n");
    let request = format!("GET /ws HTTP/1.1\r\nHost: test\r\n{lines}\r\n\r\n");
    tunnel.send(request.as_bytes()).unwrap();
    assert!(tunnel.head().unwrap().contains(" 101 "));
    drop(tunnel);

    let read = || std::fs::read_to_string(&log).unwrap_or_default();
    eventually("five lines", || read().lines().count() == 5);
    let text = read();
    assert!(
        !text.contains("session") && !text.contains("c2VjcmV0"),
        "{text}"
    );
    let mut lines: Vec<(Value, Value, Value)> = text
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .map(|line: Value| {
            (
                line["target"].clone(),
                line["auth"].clone(),
                line["user"].clone(),
            )
        })
        .collect();
    lines.sort_by_key(|(target, auth, _)| format!("{target}{auth}"));
    assert_eq!(
        json!(lines),
        json!([
            ["/", "denied", null],
            ["/", "passed", "alice"],
            ["/down", "failed", null],
            ["/open", null, null],
            ["/ws", "passed", "alice"],
        ])
    );

    let has = |line: &str| {
        let text = get(&proxy, "/metrics", "").text();
        text.lines().any(|l| l == line)
    };
    for (route, result, count) in [
        ("app", "passed", 2),
        ("app", "denied", 1),
        ("app", "failed", 0),
        ("down", "failed", 1),
        ("down", "passed", 0),
    ] {
        let sample = format!(
            "upstreamer_auth_checks_total{{site=\"test\",route=\"{route}\",result=\"{result}\"}} {count}"
        );
        eventually(&sample, || has(&sample));
    }
    // A request that the auth server answered is one of the step's route.
    let sample = "upstreamer_requests_total{site=\"test\",route=\"app\",code=\"4xx\"} 1";
    eventually(sample, || has(sample));
}

// ---- Several steps ----

#[test]
fn a_step_replaces_only_the_fields_it_writes() {
    let first = Noting::answering(|_| {
        answer(
            "200 OK",
            "Remote-User: a\nX-Team: red\nAuthorization: Bearer 1\nSet-Cookie: one=1",
            "",
        )
    });
    let second = Noting::answering(|request| match request.header("x-deny") {
        Some(status) => answer(status, "Set-Cookie: two=2", "refused"),
        None => answer(
            "200 OK",
            "X-Role: b\nSet-Cookie: two=2\nSet-Cookie: three=3",
            "",
        ),
    });
    let origin = Noting::answering(|request| {
        let lines = "Set-Cookie: page=1\nCache-Control: public, max-age=60\n\
                     CDN-Cache-Control: max-age=60\nSurrogate-Control: max-age=60";
        answer("200 OK", lines, &request.head)
    });
    let step = |to: &Noting, names: Value, denied: &str| json!({ "forwardAuth": { "to": to.url(), "copyHeaders": names, "denied": denied } });
    let proxy = Proxy::start(json!([{
        "name": "a", "hosts": ["*"],
        "routes": [
            step(&first, json!(["Remote-User", "X-Team", "Authorization"]), "pass"),
            step(&second, json!(["Remote-User", "X-Role"]), "errors"),
            { "proxy": origin.url() },
        ],
        "errors": [{ "routes": [{ "proxy": origin.url() }] }],
    }]));
    let reply = get(&proxy, "/", "Authorization: Basic client\nX-Role: root");
    let head = reply.text();
    // The second step's answer has no user, so the request has none.
    assert!(values(&head, "remote-user").is_empty(), "{head}");
    assert_eq!(values(&head, "x-team"), ["red"]);
    assert_eq!(values(&head, "x-role"), ["b"]);
    assert_eq!(values(&head, "authorization"), ["Bearer 1"]);
    assert_eq!(
        values(&reply.head, "set-cookie"),
        ["page=1", "one=1", "two=2", "three=3"]
    );
    assert_eq!(values(&reply.head, "cache-control"), ["private, no-store"]);
    assert!(reply.header("cdn-cache-control").is_none());
    assert!(reply.header("surrogate-control").is_none());
    // The second auth server is told who the first one says it is.
    assert_eq!(values(&second.last().head, "remote-user"), ["a"]);

    // A credential that no step replaced is still the client's own.
    let lines = "X-Deny: 403 Forbidden\nAuthorization: Basic client";
    let alone = Proxy::start(json!([{
        "name": "a", "hosts": ["*"],
        "routes": [step(&second, json!(["X-Role"]), "errors"), { "proxy": origin.url() }],
        "errors": [{ "routes": [{ "proxy": origin.url() }] }],
    }]));
    let head = get(&alone, "/", lines).text();
    assert_eq!(values(&head, "authorization"), ["Basic client"]);

    // What the first step wrote is gone once the second refuses.
    for status in ["403 Forbidden", "500 Oops"] {
        let reply = get(&proxy, "/", &format!("X-Deny: {status}"));
        let head = reply.text();
        for name in ["remote-user", "x-team", "x-role", "authorization"] {
            assert!(values(&head, name).is_empty(), "{name} in {head}");
        }
        assert_eq!(
            values(&reply.head, "set-cookie"),
            ["page=1", "one=1", "two=2"]
        );
    }
}

#[test]
fn a_client_credential_does_not_outlive_a_pass_that_replaces_it() {
    let sso = Noting::sso();
    let origin = Noting::echo();
    let proxy = Proxy::start(site(json!([
        { "forwardAuth": { "to": sso.url(), "copyHeaders": ["Authorization"] } },
        { "proxy": origin.url() },
    ])));
    let head = get(&proxy, "/", &format!("{ALICE}\nAuthorization: Basic YTpi")).text();
    assert!(values(&head, "authorization").is_empty(), "{head}");
    assert_eq!(values(&sso.last().head, "authorization"), ["Basic YTpi"]);
}

#[test]
fn either_of_two_checks_can_guard_a_part_of_a_site() {
    let (sso, origin) = (Noting::sso(), Noting::echo());
    let key = Noting::answering(|request| match request.header("x-api-key") {
        Some("k") => answer("200 OK", "X-Service: robot", ""),
        _ => answer("403 Forbidden", "", "bad key"),
    });
    let proxy = Proxy::start(site(json!([
        { "firstOf": [
            { "when": { "header": { "X-Api-Key": "*" } },
              "forwardAuth": { "to": key.url(), "copyHeaders": ["X-Service"] } },
            auth(&sso.url(), json!({})),
        ] },
        { "proxy": origin.url() },
    ])));
    assert_eq!(
        values(&get(&proxy, "/", "X-Api-Key: k").text(), "x-service"),
        ["robot"]
    );
    assert_eq!(get(&proxy, "/", "X-Api-Key: z").text(), "bad key");
    assert_eq!(sso.count(), 0);
    assert_eq!(
        values(&get(&proxy, "/", ALICE).text(), "remote-user"),
        ["alice"]
    );
    assert_eq!(get(&proxy, "/", "").status, 401);
}

// ---- Time ----

#[test]
fn a_client_that_leaves_ends_its_check() {
    let (sso, left) = stuck();
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("access.log");
    let sorry = Noting::echo();
    let mut sites = site(json!([
        { "when": { "path": "/metrics" }, "metrics": {} },
        auth(&sso.url(), json!({ "timeout": "60s" })),
        { "respond": { "body": "in" } },
    ]));
    sites[0]["accessLog"] = json!(log);
    sites[0]["errors"] = json!([{ "routes": [{ "proxy": sorry.url() }] }]);
    let proxy = Proxy::start(sites);
    let mut client = proxy.client();
    client
        .send(b"GET /silent HTTP/1.1\r\nHost: test\r\n\r\n")
        .unwrap();
    eventually("a check", || sso.connections() == 1);
    drop(client);
    eventually("the end of the check", || left.load(SeqCst) == 1);
    let read = || std::fs::read_to_string(&log).unwrap_or_default();
    eventually("a line", || read().lines().count() == 1);
    let line: Value = serde_json::from_str(&read()).unwrap();
    assert_eq!(
        (&line["target"], &line["auth"]),
        (&json!("/silent"), &json!(null))
    );
    // The auth server did not fail, and nobody is there to read an error route's answer.
    uncounted(&proxy);
    assert_eq!(sorry.count(), 0);
}

/// No check came to an end: a step that finished none has no samples.
fn uncounted(proxy: &Proxy) {
    // What a worker counted is published within a second.
    std::thread::sleep(Duration::from_millis(1500));
    let text = get(proxy, "/metrics", "").text();
    let counted = |line: &str| line.starts_with("upstreamer_auth_checks_total{");
    assert!(!text.lines().any(counted), "{text}");
}

/// The check ends with its stream, before the auth server's answer and in the middle of it,
/// and leaves nothing: no connection to the auth server, no request that counts as open, no
/// token of a limit behind the step, and nothing that waits to be stored.
#[tokio::test(flavor = "multi_thread")]
async fn a_stream_given_up_ends_its_check_and_leaves_nothing() {
    let (sso, left) = stuck();
    let origin = Noting::answering(|_| answer("200 OK", "Cache-Control: max-age=60", "page"));
    let sorry = Noting::echo();
    let all = everywhere(
        json!([
            { "when": { "path": "/metrics" }, "metrics": {} },
            auth(&sso.url(), json!({ "timeout": "60s" })),
            { "limit": { "rate": "1/h", "burst": 1 } },
            { "proxy": { "to": origin.url(), "cache": true } },
        ]),
        json!([{ "status": [502], "routes": [{ "proxy": sorry.url() }] }]),
    );
    let mut ended = 0;
    for path in ["/silent", "/halfway"] {
        for http3 in [false, true] {
            for whole_connection in [false, true] {
                let what = format!("{path}, HTTP/3: {http3}, connection: {whole_connection}");
                let mut h2 = H2::connect(all.port.addr, HOST).await.unwrap();
                let mut h3 = H3::connect(all.port.addr, HOST).await.unwrap();
                let whole = async {
                    match http3 {
                        false => h2.get(path).await.is_ok(),
                        true => h3.get(path).await.is_ok(),
                    }
                };
                let cut = tokio::time::timeout(Duration::from_millis(300), whole).await;
                assert!(cut.is_err(), "{what}: the auth server says no more");
                if whole_connection {
                    h2.done.abort();
                    h3.endpoint.close(0u32.into(), b"");
                }
                ended += 1;
                eventually(&what, || left.load(SeqCst) == ended);
            }
        }
    }
    uncounted(&all.proxy);
    assert_eq!(
        (sso.connections(), origin.count(), sorry.count()),
        (ended, 0, 0)
    );
    let none = format!("upstreamer_upstream_in_flight{{origin=\"{}\"}} 0", sso.addr);
    eventually(&none, || {
        let text = get(&all.proxy, "/metrics", "").text();
        text.lines().any(|line| line == none)
    });

    let mut h3 = H3::connect(all.port.addr, HOST).await.unwrap();
    assert_eq!(h3.get("/silently").await.unwrap().text(), "page");
    assert_eq!(h3.get("/silently").await.unwrap().status, 429);
    assert_eq!(origin.count(), 1);
}

/// An auth server that says nothing about `/silent`, stops in the middle of its answer about
/// `/halfway`, and lets everything else pass; and how many connections were closed on it
/// while it had more to say.
fn stuck() -> (Origin, Arc<AtomicUsize>) {
    let left = Arc::new(AtomicUsize::new(0));
    let sso = Origin::start({
        let left = left.clone();
        move |stream, _| {
            let mut conn = Client::over(stream);
            while let Some(request) = conn.request() {
                match request.header("x-forwarded-uri") {
                    Some("/silent") => {}
                    Some("/halfway") => conn
                        .send(b"HTTP/1.1 200 OK\r\nContent-Length: 5000\r\n\r\nfirst")
                        .unwrap(),
                    _ => {
                        conn.send(&answer("200 OK", "", "")).unwrap();
                        continue;
                    }
                }
                conn.closed();
                left.fetch_add(1, SeqCst);
                return;
            }
        }
    });
    (sso, left)
}

#[test]
fn a_request_keeps_its_config_when_a_reload_comes_during_its_check() {
    let gate = Gate::default();
    let sso = Noting::answering({
        let gate = gate.clone();
        move |_| {
            gate.pass();
            answer("200 OK", "Remote-User: alice", "")
        }
    });
    let origin = Noting::echo();
    let proxy = Proxy::start(site(json!([
        auth(&sso.url(), json!({})),
        { "proxy": origin.url() },
    ])));
    let mut waiting = proxy.client();
    waiting
        .send(b"GET /old HTTP/1.1\r\nHost: test\r\n\r\n")
        .unwrap();
    eventually("a check", || sso.count() == 1);
    proxy.rewrite(site(json!([{ "respond": { "body": "new" } }])));
    proxy.reload();
    assert_eq!(get(&proxy, "/", "").text(), "new");
    gate.open();
    let head = waiting.response(false).unwrap().text();
    assert_eq!(values(&head, "remote-user"), ["alice"]);
    assert!(head.starts_with("GET /old "));
}
