//! The `basicAuth` step through the real binary: which logins pass, what the origin and the
//! client get to see, and what becomes of everyone else while passwords are hashed.

mod support;

use serde_json::{Value, json};
use std::io::ErrorKind;
use std::time::Duration;
use support::auth::{HOST, Noting, answer, ask, everywhere, get, hash, login, values};
use support::clients::{H2, H3};
use support::{Client, PATIENCE, Proxy, base64, eventually, site};

/// As little work as a hash may be.
const QUICK: u32 = 4;
/// As much as one may be: seconds.
const SLOW: u32 = 15;

/// A `basicAuth` step that knows `alice` with the password `a` and `bob` with `b`, and has `more`
/// keys.
fn auth(more: Value) -> Value {
    let mut step = json!({ "users": { "alice": hash(QUICK, "a"), "bob": hash(QUICK, "b") } });
    let more = more.as_object().unwrap().clone();
    step.as_object_mut().unwrap().extend(more);
    json!({ "basicAuth": step })
}

/// What a site with the default realm asks for.
const CHALLENGE: &str = "Basic realm=\"restricted\", charset=\"UTF-8\"";

/// How many threads hash.
fn threads() -> usize {
    (std::thread::available_parallelism().unwrap().get() / 2).clamp(1, 4)
}

// ---- Answers ----

#[tokio::test(flavor = "multi_thread")]
async fn a_user_passes_and_the_origin_is_told_the_name_alone() {
    let origin = Noting::echo();
    let all = everywhere(
        json!([
            { "requestHeaders": { "Remote-User": "nobody yet" } },
            auth(json!({ "userHeader": "Remote-User" })),
            { "proxy": origin.url() },
        ]),
        json!([]),
    );
    // The second round is of remembered logins.
    for _ in 0..2 {
        for (name, password) in [("alice", "a"), ("bob", "b")] {
            let lines = format!("{}\nRemote_User: root", login(name, password));
            for reply in all.fetch("GET", "/x?y=z", &lines).await {
                assert_eq!(reply.status, 200);
                let head = reply.text();
                assert!(head.starts_with("GET /x?y=z HTTP/1.1"), "{head}");
                assert_eq!(values(&head, "remote-user"), [name]);
                assert!(values(&head, "remote_user").is_empty(), "{head}");
                assert!(values(&head, "authorization").is_empty(), "{head}");
                assert!(!reply.headers.contains_key("www-authenticate"));
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn whoever_is_no_user_gets_a_401_and_the_origin_nothing() {
    let origin = Noting::echo();
    let all = everywhere(
        json!([auth(json!({ "realm": "the \"lab\"" })), { "proxy": origin.url() }]),
        json!([]),
    );
    let good = login("alice", "a");
    for lines in [
        "",
        "Authorization: Basic",
        "Authorization: Bearer YWxpY2U6YQ==",
        "Authorization: YWxpY2U6YQ==",
        // Without its padding.
        "Authorization: Basic YWxpY2U6YQ",
        &login("alice", "b"),
        &login("alice", ""),
        &login("alice", "a\n"),
        &login("Alice", "a"),
        &login("nobody", "a"),
        &login("", "a"),
        &format!("{good}\n{good}"),
        &format!("{good}\n{}", login("bob", "b")),
    ] {
        for method in ["GET", "HEAD", "DELETE"] {
            for reply in all.fetch(method, "/", lines).await {
                assert_eq!(reply.status, 401, "{method} {lines}");
                let challenge = "Basic realm=\"the \\\"lab\\\"\", charset=\"UTF-8\"";
                assert_eq!(reply.headers["www-authenticate"], challenge);
            }
        }
    }
    assert_eq!(origin.count(), 0);
}

/// No user of the config is in the way of a password that is longer than bcrypt reads.
#[test]
fn the_start_of_a_password_is_not_the_password() {
    let long = "x".repeat(72);
    let users = json!({ "users": { "alice": hash(QUICK, &long[..71]) } });
    let proxy = Proxy::start(site(json!([{ "basicAuth": users }, { "respond": {} }])));
    assert_eq!(get(&proxy, "/", &login("alice", &long[..71])).status, 200);
    assert_eq!(get(&proxy, "/", &login("alice", &long)).status, 401);
    assert_eq!(get(&proxy, "/", &login("alice", &long[..70])).status, 401);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_refusal_goes_through_the_error_routes_without_the_password() {
    let (origin, sorry) = (Noting::echo(), Noting::echo());
    let all = everywhere(
        json!([
            auth(json!({ "userHeader": "Remote-User" })),
            { "proxy": origin.url() },
        ]),
        json!([{ "status": [401], "routes": [
            { "when": { "path": "/app/*" }, "redirect": { "to": "/help", "status": 302 } },
            { "when": { "path": "/plain" }, "respond": { "status": 401, "body": "no" } },
            { "proxy": sorry.url() },
        ] }]),
    );
    let lines = format!("{}\nRemote-User: alice", login("alice", "wrong"));
    for (path, status) in [("/app/x", 302), ("/plain", 401), ("/x", 200)] {
        for reply in all.fetch("GET", path, &lines).await {
            assert_eq!(reply.status, status, "{path}");
            // A challenge belongs to a 401 alone.
            let challenge = reply.headers.get("www-authenticate");
            let want = (status == 401).then_some(CHALLENGE);
            assert_eq!(challenge.map(|c| c.to_str().unwrap()), want, "{path}");
            match path {
                "/plain" => assert_eq!(reply.text(), "no"),
                "/x" => {
                    let head = reply.text();
                    assert!(values(&head, "authorization").is_empty(), "{head}");
                    assert!(values(&head, "remote-user").is_empty(), "{head}");
                }
                _ => {}
            }
        }
    }
    assert_eq!((origin.count(), sorry.count()), (0, 3));
}

/// Whatever fails a request, before the check or after it.
#[tokio::test(flavor = "multi_thread")]
async fn no_error_route_sends_the_password_on() {
    let sorry = Noting::echo();
    let deny = Noting::answering(|_| answer("403 Forbidden", "", ""));
    let once = json!({ "rate": "1/h", "burst": 1, "key": "all" });
    let all = everywhere(
        json!([
            { "when": { "path": "/limit" }, "limit": once },
            { "when": { "path": "/error" }, "error": 404 },
            { "when": { "path": "/denied" },
              "forwardAuth": { "to": deny.url(), "denied": "errors" } },
            auth(json!({ "forwardAuthorization": true, "userHeader": "Remote-User" })),
            { "when": { "path": "/own" }, "requestHeaders": { "Authorization": "Bearer own" } },
            // Nothing listens there.
            { "proxy": "http://127.0.0.1:1" },
        ]),
        json!([
            { "routes": [
                { "when": { "path": "/named" },
                  "requestHeaders": { "Authorization": "Bearer theirs" } },
                { "proxy": sorry.url() },
            ] },
        ]),
    );
    let alice = login("alice", "a");
    all.fetch("GET", "/limit", "").await;
    for (path, user, kept) in [
        ("/limit", None, None),
        ("/error", None, None),
        ("/denied", None, None),
        ("/dead", Some("alice"), None),
        ("/own", Some("alice"), None),
        ("/named", Some("alice"), Some("Bearer theirs")),
    ] {
        for reply in all.fetch("GET", path, &alice).await {
            assert_eq!(reply.status, 200, "{path}");
            let head = reply.text();
            assert!(head.starts_with(&format!("GET {path} ")), "{head}");
            assert_eq!(
                values(&head, "authorization"),
                Vec::from_iter(kept),
                "{path}"
            );
            assert_eq!(values(&head, "remote-user"), Vec::from_iter(user), "{path}");
        }
    }
}

/// A login that no step here asks for is between the client and the origins.
#[test]
fn a_site_without_the_step_leaves_a_password_alone() {
    let origin = Noting::echo();
    let proxy = Proxy::start(json!([
        { "name": "guarded", "hosts": ["guarded.test"], "routes": [auth(json!({}))] },
        { "name": "open", "hosts": ["*"], "routes": [{ "error": 404 }],
          "errors": [{ "routes": [{ "proxy": origin.url() }] }] },
    ]));
    let alice = login("alice", "a");
    let head = get(&proxy, "/", &alice).text();
    let sent = alice.strip_prefix("Authorization: ").unwrap();
    assert_eq!(values(&head, "authorization"), [sent]);
}

#[test]
fn the_password_goes_on_only_when_the_step_says_so() {
    let origin = Noting::echo();
    let deny = Noting::answering(|_| answer("403 Forbidden", "", ""));
    let forward = json!({ "forwardAuthorization": true, "userHeader": "X-User" });
    let proxy = Proxy::start(json!([{
        "name": "a", "hosts": ["*"],
        "routes": [
            auth(forward),
            { "when": { "path": "/denied" },
              "forwardAuth": { "to": deny.url(), "denied": "errors" } },
            // Both have to let a request pass, and only the first one here is asked for a user
            // that the second knows as well.
            { "when": { "path": "/bob" }, "basicAuth": { "users": { "bob": hash(QUICK, "b") } } },
            { "proxy": origin.url() },
        ],
        "errors": [{ "status": [403], "routes": [{ "proxy": origin.url() }] }],
    }]));
    let alice = login("alice", "a");
    let head = get(&proxy, "/", &alice).text();
    let sent = alice.strip_prefix("Authorization: ").unwrap();
    assert_eq!(values(&head, "authorization"), [sent]);
    assert_eq!(values(&head, "x-user"), ["alice"]);

    // A later step that refuses the request leaves nothing of either for the error route.
    let head = get(&proxy, "/denied", &alice).text();
    assert!(values(&head, "authorization").is_empty(), "{head}");
    assert!(values(&head, "x-user").is_empty(), "{head}");

    assert_eq!(get(&proxy, "/bob", &alice).status, 401);
    let head = get(&proxy, "/bob", &login("bob", "b")).text();
    assert_eq!(values(&head, "x-user"), ["bob"]);
    assert!(values(&head, "authorization").is_empty(), "{head}");
}

#[test]
fn no_client_sends_the_user_header_to_any_site() {
    let origin = Noting::echo();
    let proxy = Proxy::start(json!([
        { "name": "guarded", "hosts": ["guarded.test"], "routes": [
            { "when": { "path": "/admin/*" }, "basicAuth": {
                "users": { "alice": hash(QUICK, "a") }, "userHeader": "Remote-User" } },
            { "proxy": origin.url() },
        ] },
        { "name": "open", "hosts": ["*"], "routes": [{ "proxy": origin.url() }] },
    ]));
    for host in ["guarded.test", "open.test"] {
        let lines = format!("Host: {host}\nRemote-User: root\nremote.user: root\nX-Other: 1");
        let head = get(&proxy, "/", &lines).text();
        assert!(!head.contains("root"), "{head}");
        assert_eq!(values(&head, "x-other"), ["1"]);
    }
    let guarded = "Host: guarded.test";
    for path in [
        "/admin/x",
        "/admin%2Fx",
        "//admin/x",
        "/ADMIN/x",
        "/x/%2e%2e/admin/x",
    ] {
        let reply = get(&proxy, path, guarded);
        assert!(
            matches!(reply.status, 400 | 401),
            "{path}: {}",
            reply.status
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_body_waits_for_the_pass() {
    let origin = Noting::answering(|request| {
        answer("200 OK", "", std::str::from_utf8(&request.body).unwrap())
    });
    let all = everywhere(
        json!([auth(json!({})), { "proxy": origin.url() }]),
        json!([]),
    );
    let mut client = all.proxy.client();
    let head = |lines: &str| {
        format!(
            "POST / HTTP/1.1\r\nHost: test\r\nContent-Length: 4\r\nExpect: 100-continue\r\n{lines}\r\n\r\n"
        )
    };
    client.send(head(&login("alice", "a")).as_bytes()).unwrap();
    assert!(client.head().unwrap().starts_with("HTTP/1.1 100 "));
    client.send(b"body").unwrap();
    assert_eq!(client.response(false).unwrap().text(), "body");
    client.send(head(&login("alice", "b")).as_bytes()).unwrap();
    assert!(client.head().unwrap().starts_with("HTTP/1.1 401 "));

    let mut h2 = H2::connect(all.port.addr, HOST).await.unwrap();
    assert_eq!(h2.post("/", b"body", true).await.unwrap().status, 401);
    let mut h3 = H3::connect(all.port.addr, HOST).await.unwrap();
    assert_eq!(h3.post("/", b"body", true).await.unwrap().status, 401);
    assert_eq!(origin.count(), 1);
}

// ---- Users that change ----

/// One request on a connection that stays open.
fn status(client: &mut Client, lines: &str) -> u16 {
    let request = format!("GET / HTTP/1.1\r\nHost: test\r\n{lines}\r\n\r\n");
    client.send(request.as_bytes()).unwrap();
    client.response(false).expect("a response").status
}

#[test]
fn a_reload_ends_the_access_of_a_user_whose_hash_changed_or_went() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("users");
    let write = |users: &[(&str, &str)]| {
        let line = |(name, password): &(&str, &str)| format!("{name}:{}\n", hash(QUICK, password));
        std::fs::write(&file, users.iter().map(line).collect::<String>()).unwrap();
    };
    write(&[("alice", "a"), ("bob", "b"), ("carol", "c")]);
    let sites = site(json!([{ "basicAuth": { "usersFile": file } }, { "respond": {} }]));
    let proxy = Proxy::start_with(sites, json!({ "workers": 4 }));
    // Enough connections for every core to have some, which they stay with.
    let mut clients: Vec<Client> = (0..64).map(|_| proxy.client()).collect();
    let mut all = |who: [(&str, &str); 4], want: [u16; 4]| {
        for client in &mut clients {
            let got = who.map(|(name, password)| status(client, &login(name, password)));
            assert_eq!(got, want, "{who:?}");
        }
    };
    let old = [("alice", "a"), ("bob", "b"), ("carol", "c"), ("alice", "z")];
    all(old, [200, 200, 200, 401]);

    write(&[("alice", "z"), ("carol", "c")]);
    all(old, [200, 200, 200, 401]);
    let status = proxy.reload();
    assert!(status.starts_with("serving generation 2"), "{status}");
    all(old, [401, 401, 200, 200]);

    // A file that is wrong, or gone, changes nothing.
    std::fs::write(&file, "alice:z\n").unwrap();
    let status = proxy.reload();
    assert!(!status.starts_with("serving generation 3"), "{status}");
    std::fs::remove_file(&file).unwrap();
    proxy.reload();
    all(old, [401, 401, 200, 200]);

    // Nor does the last user keep the access.
    write(&[]);
    let status = proxy.reload();
    assert!(status.starts_with("serving generation 5"), "{status}");
    all(old, [401; 4]);
}

// ---- While passwords are hashed ----

/// Sends a request for `path` and leaves the answer for later.
fn start(proxy: &Proxy, path: &str, lines: &str) -> Client {
    let mut client = proxy.client();
    let request = format!("GET {path} HTTP/1.1\r\nHost: test\r\n{lines}\r\n\r\n");
    client.send(request.as_bytes()).unwrap();
    client
}

/// Whether the proxy has sent `client` nothing yet.
fn waits(client: &Client) -> bool {
    let stream = client.stream();
    stream.set_nonblocking(true).unwrap();
    let peeked = stream.peek(&mut [0]);
    stream.set_nonblocking(false).unwrap();
    matches!(peeked, Err(e) if e.kind() == ErrorKind::WouldBlock)
}

/// Keeps every thread busy for the seconds that follow. Returns the clients that wait for them.
fn busy(proxy: &Proxy) -> Vec<Client> {
    let login = |n| login("slow", &format!("busy {n}"));
    let clients = (0..threads()).map(|n| start(proxy, "/busy", &login(n)));
    let clients = clients.collect();
    // Until the threads have taken them, they have the places of others in the queue.
    std::thread::sleep(Duration::from_millis(300));
    clients
}

fn slow_user() -> Value {
    json!({ "users": { "alice": hash(QUICK, "a"), "slow": hash(SLOW, "s") } })
}

#[test]
fn the_queue_is_full_after_eight_logins_and_nobody_else_waits() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("access.log");
    let mut sites = site(json!([
        { "when": { "path": "/open" }, "respond": {} },
        auth(slow_user()),
        { "respond": {} },
    ]));
    sites[0]["accessLog"] = json!(log);
    sites[0]["errors"] = json!([{ "status": [503], "routes": [
        { "respond": { "body": "again in {err.retry_after}" } },
    ] }]);
    let proxy = Proxy::start(sites);
    assert_eq!(get(&proxy, "/", &login("alice", "a")).status, 200);

    let busy = busy(&proxy);
    let wrong = |n: usize| login("slow", &format!("wrong {n}"));
    let mut queued: Vec<Client> = (0..8)
        .map(|n| start(&proxy, "/queued", &wrong(n)))
        .collect();
    // The same login again takes no place.
    queued.push(start(&proxy, "/queued", &wrong(7)));
    std::thread::sleep(Duration::from_millis(200));
    for name in ["slow", "alice", "nobody"] {
        let reply = get(&proxy, "/full", &login(name, "one more"));
        assert_eq!(reply.status, 503);
        assert_eq!(reply.header("retry-after"), Some("1"));
        assert_eq!(reply.text(), "again in 1");
    }
    // Whoever needs no thread is served, on every core and by every connection.
    for _ in 0..32 {
        let mut client = proxy.client();
        assert_eq!(status(&mut client, &login("alice", "a")), 200);
        assert_eq!(status(&mut client, ""), 401);
        assert_eq!(get(&proxy, "/open", "").status, 200);
    }
    assert!(busy.iter().chain(&queued).all(waits), "no hash is done yet");

    // Clients that leave take their logins with them: no check of theirs comes to an end. One
    // that only says that it sends no more has left too, and gets no answer.
    let mut half = queued.pop().unwrap();
    half.stream().shutdown(std::net::Shutdown::Write).unwrap();
    drop(queued);
    assert_eq!(half.rest(), b"");
    let lines = || {
        let text = std::fs::read_to_string(&log).unwrap_or_default();
        let lines = text.lines().map(|line| serde_json::from_str(line).unwrap());
        lines
            .filter(|line: &Value| line["target"] == "/queued")
            .collect::<Vec<_>>()
    };
    eventually("a line for each", || lines().len() == 9);
    assert!(lines().iter().all(|line| line["auth"].is_null()));
}

/// Whoever has one IPv6 address has the other 2^64 of its network.
#[test]
fn the_addresses_of_one_network_share_its_places_in_the_queue() {
    let sites = site(json!([auth(slow_user()), { "respond": {} }]));
    let proxy = Proxy::start_with(
        sites,
        json!({ "trustedProxies": { "from": ["127.0.0.0/8"], "header": "X-Real-IP" } }),
    );
    let _busy = busy(&proxy);
    let from = |address: &str| {
        let login = login("slow", address);
        start(&proxy, "/", &format!("X-Real-IP: {address}\r\n{login}"))
    };
    let queued: Vec<Client> = (1..=8)
        .map(|n| from(&format!("2001:db8:0:1:{n}::{n}")))
        .collect();
    std::thread::sleep(Duration::from_millis(200));
    let mut more = from("2001:db8:0:1:ffff::1");
    assert_eq!(more.response(false).unwrap().status, 503);
    let other = from("2001:db8:0:2::1");
    std::thread::sleep(Duration::from_millis(200));
    assert!(
        queued.iter().chain([&other]).all(waits),
        "no hash is done yet"
    );
}

#[test]
fn a_page_with_thirty_requests_costs_one_hash() {
    let proxy = Proxy::start(site(json!([auth(slow_user()), { "respond": {} }])));
    let _busy = busy(&proxy);
    // More than may wait, if each had to on its own.
    let mut page: Vec<Client> = (0..30)
        .map(|_| start(&proxy, "/", &login("slow", "s")))
        .collect();
    // What the client sends after it is not lost to whoever watches the connection.
    let next = format!(
        "GET /next HTTP/1.1\r\nHost: test\r\n{}\r\n\r\n",
        login("slow", "s")
    );
    std::thread::sleep(Duration::from_millis(1200));
    page[0].send(next.as_bytes()).unwrap();
    for client in &mut page {
        client
            .stream()
            .set_read_timeout(Some(3 * PATIENCE))
            .unwrap();
        assert_eq!(client.response(false).unwrap().status, 200);
    }
    assert_eq!(page[0].response(false).unwrap().status, 200);
}

/// A check that cannot be made says nothing about the password.
#[cfg(target_os = "linux")]
#[test]
fn a_hash_without_memory_is_a_503() {
    // 256 MiB.
    let costly =
        "$argon2id$v=19$m=262144,t=1,p=1$c29tZXNhbHQ$nf65EOgLrQMR/uIPnA4rEsF5h7TKyQwu9U1bMCHGi/4";
    let users = json!({ "users": { "alice": hash(QUICK, "a"), "eve": costly } });
    let proxy = Proxy::start(site(json!([auth(users), { "respond": {} }])));
    assert_eq!(get(&proxy, "/", &login("eve", "e")).status, 401);
    let statm = std::fs::read_to_string(format!("/proc/{}/statm", proxy.pid())).unwrap();
    let pages: u64 = statm.split(' ').next().unwrap().parse().unwrap();
    // SAFETY: `sysconf` reads a constant; `prlimit` reads `limit`, and has nowhere to write.
    let limited = unsafe {
        let most = pages * libc::sysconf(libc::_SC_PAGESIZE) as u64 + (128 << 20);
        let limit = libc::rlimit {
            rlim_cur: most,
            rlim_max: most,
        };
        libc::prlimit(
            proxy.pid() as i32,
            libc::RLIMIT_AS,
            &limit,
            std::ptr::null_mut(),
        )
    };
    assert_eq!(limited, 0, "{}", std::io::Error::last_os_error());
    let reply = get(&proxy, "/", &login("eve", "e"));
    assert_eq!(
        (reply.status, reply.header("retry-after")),
        (503, Some("1"))
    );
    assert_eq!(get(&proxy, "/", &login("alice", "a")).status, 200);
}

/// The threads and the resident memory of the proxy, in MiB.
#[cfg(target_os = "macos")]
fn footprint(proxy: &Proxy) -> (usize, usize) {
    // SAFETY: all of the struct is numbers, for which zeros are fine, and the call writes no more
    // than the size it is given.
    let (info, written, size) = unsafe {
        let mut info: libc::proc_taskinfo = std::mem::zeroed();
        let size = size_of_val(&info) as i32;
        let pid = proxy.pid() as i32;
        let to = (&raw mut info).cast();
        let written = libc::proc_pidinfo(pid, libc::PROC_PIDTASKINFO, 0, to, size);
        (info, written, size)
    };
    assert_eq!(written, size, "{}", std::io::Error::last_os_error());
    let mib = info.pti_resident_size >> 20;
    (info.pti_threadnum as usize, mib as usize)
}

/// The threads and the resident memory of the proxy, in MiB.
#[cfg(not(target_os = "macos"))]
fn footprint(proxy: &Proxy) -> (usize, usize) {
    let status = std::fs::read_to_string(format!("/proc/{}/status", proxy.pid())).unwrap();
    let field = |name: &str| {
        let line = status.lines().find_map(|line| line.strip_prefix(name));
        let number = line.unwrap().split_whitespace().next().unwrap();
        number.parse::<usize>().unwrap()
    };
    (field("Threads:"), field("VmRSS:") / 1024)
}

/// A client that resets its streams frees no thread and no memory early, and gets no more of
/// either than one that waits.
#[tokio::test(flavor = "multi_thread")]
async fn a_flood_of_logins_that_are_given_up_stays_in_its_bounds() {
    // 32 MiB each.
    let costly =
        "$argon2id$v=19$m=32768,t=2,p=1$c29tZXNhbHQ$nf65EOgLrQMR/uIPnA4rEsF5h7TKyQwu9U1bMCHGi/4";
    let users = json!({ "users": { "alice": hash(QUICK, "a"), "eve": costly } });
    let all = everywhere(json!([auth(users), { "respond": {} }]), json!([]));
    assert_eq!(get(&all.proxy, "/", &login("alice", "a")).status, 200);
    assert_eq!(get(&all.proxy, "/", &login("eve", "first")).status, 401);
    let (threads_before, memory_before) = footprint(&all.proxy);

    let mut most = 0;
    for round in 0..40 {
        // A connection with many resets is closed (`docs/conformance/http2.md`).
        let mut flood = H2::connect(all.port.addr, HOST).await.unwrap();
        let mut streams = Vec::new();
        for n in 0..50 {
            let line = login("eve", &format!("{round} {n}"));
            let value = line.strip_prefix("Authorization: ").unwrap();
            let request = http::Request::get(flood.uri("/"))
                .header("authorization", value)
                .body(())
                .unwrap();
            std::future::poll_fn(|cx| flood.send.poll_ready(cx))
                .await
                .unwrap();
            streams.push(flood.send.send_request(request, true).unwrap());
        }
        // The connection's task sends them, and then their resets.
        tokio::time::sleep(Duration::from_millis(5)).await;
        drop(streams);
        assert_eq!(get(&all.proxy, "/", &login("alice", "a")).status, 200);
        let (threads, memory) = footprint(&all.proxy);
        assert_eq!(threads, threads_before);
        most = most.max(memory);
    }
    // What each thread hashes in, and room for all else.
    let bound = memory_before + 32 * threads() + 32;
    assert!(most <= bound, "{most} MiB, from {memory_before}");

    // Nothing of it is left in the queue.
    let mut h3 = H3::connect(all.port.addr, HOST).await.unwrap();
    assert_eq!(h3.get("/").await.unwrap().status, 401);
    eventually("the end of the flood", || {
        get(&all.proxy, "/", &login("eve", "last")).status == 401
    });
    // And threads that wait hold no memory.
    eventually("the memory of the flood is given back", || {
        footprint(&all.proxy).1 <= memory_before + 32
    });
}

#[test]
fn a_stop_does_not_wait_for_a_hash() {
    let mut proxy = Proxy::start(site(json!([auth(slow_user()), { "respond": {} }])));
    // More work than there is time for.
    let _busy = busy(&proxy);
    let _more: Vec<Client> = (0..8)
        .map(|n| start(&proxy, "/", &login("slow", &n.to_string())))
        .collect();
    proxy.signal(libc::SIGTERM);
    // Requests get a second (`timeouts.shutdown`), and the threads that work for them no more.
    let status = proxy.exit_within(Duration::from_secs(4));
    assert_eq!(status.and_then(|status| status.code()), Some(0));
}

// ---- With the response cache ----

#[test]
fn users_with_a_name_of_their_own_share_no_stored_page_and_every_hit_has_passed() {
    let origin = Noting::answering(|request| {
        let who = values(&request.head, "x-user").join("|");
        answer("200 OK", "Cache-Control: max-age=60", &who)
    });
    let proxy = Proxy::start(site(json!([
        auth(json!({ "userHeader": "X-User" })),
        { "proxy": { "to": origin.url(), "cache": true } },
    ])));
    for round in 0..2 {
        for (name, password) in [("alice", "a"), ("bob", "b")] {
            let reply = get(
                &proxy,
                "/",
                &format!("{}\nX-User: x", login(name, password)),
            );
            assert_eq!(reply.text(), name);
            assert_eq!(reply.header("age").is_some(), round > 0);
        }
        for lines in ["", &login("alice", "b"), "X-User: alice"] {
            let reply = get(&proxy, "/", lines);
            assert_eq!((reply.status, reply.header("age")), (401, None));
        }
    }
    assert_eq!(origin.count(), 2);
}

/// RFC 9111 section 3.5: a response to a request with `Authorization` is stored only if it says
/// so. Without the field, the origin was told of no user.
#[test]
fn a_page_is_stored_as_the_origin_was_asked_for_it() {
    for (forward, shared, asked) in [(false, "", 1), (true, "", 4), (true, "public, ", 1)] {
        let origin = Noting::answering(move |_| {
            answer(
                "200 OK",
                &format!("Cache-Control: {shared}max-age=60"),
                "page",
            )
        });
        let proxy = Proxy::start(site(json!([
            auth(json!({ "forwardAuthorization": forward })),
            { "proxy": { "to": origin.url(), "cache": true } },
        ])));
        for (name, password) in [("alice", "a"), ("bob", "b"), ("alice", "a"), ("bob", "b")] {
            assert_eq!(get(&proxy, "/", &login(name, password)).text(), "page");
        }
        assert_eq!(origin.count(), asked, "forwarded: {forward}, {shared:?}");
    }
}

// ---- What is written down ----

#[test]
fn the_log_and_the_metrics_have_what_came_of_each_check() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("access.log");
    let mut sites = site(json!([
        { "when": { "path": "/metrics" }, "metrics": {} },
        { "when": { "path": "/open" }, "respond": {} },
        { "name": "app", "routes": [auth(json!({})), { "respond": {} }] },
    ]));
    sites[0]["accessLog"] = json!(log);
    let proxy = Proxy::start(sites);
    for (path, lines, status) in [
        ("/open", login("alice", "a"), 200),
        ("/passed", login("alice", "a"), 200),
        ("/wrong", login("alice", "b"), 401),
        ("/unknown", login("hunter2", "a"), 401),
        ("/none", String::new(), 401),
    ] {
        assert_eq!(get(&proxy, path, &lines).status, status, "{path}");
    }
    let read = || std::fs::read_to_string(&log).unwrap_or_default();
    eventually("five lines", || read().lines().count() == 5);
    let mut lines: Vec<Value> = read()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .map(|line: Value| json!([line["target"], line["auth"], line["user"]]))
        .collect();
    lines.sort_by_key(Value::to_string);
    assert_eq!(
        json!(lines),
        json!([
            ["/none", "denied", null],
            ["/open", null, null],
            ["/passed", "passed", "alice"],
            // Someone may have typed a password into the wrong field.
            ["/unknown", "denied", null],
            ["/wrong", "denied", "alice"],
        ])
    );
    for (result, count) in [("passed", 1), ("denied", 3), ("failed", 0)] {
        let sample = format!(
            "upstreamer_auth_checks_total{{site=\"test\",route=\"app\",result=\"{result}\"}} {count}"
        );
        eventually(&sample, || {
            let text = get(&proxy, "/metrics", "").text();
            text.lines().any(|line| line == sample)
        });
    }
}

/// Everything that can go wrong or right with a password, with debug messages on, and nothing in
/// the messages, the access log, the metrics or the answers that has one, or a hash.
#[test]
fn no_message_has_a_password_or_a_hash() {
    let dir = tempfile::tempdir().unwrap();
    let (messages, log, file) = (
        dir.path().join("messages"),
        dir.path().join("access.log"),
        dir.path().join("users"),
    );
    let good = format!("alice:{}\n", hash(QUICK, "sesame"));
    std::fs::write(&file, &good).unwrap();
    let down = format!("http://{}", support::closed_addr());
    let mut sites = site(json!([
        { "when": { "path": "/metrics" }, "metrics": {} },
        { "basicAuth": { "usersFile": file, "forwardAuthorization": true } },
        { "when": { "path": "/asked" }, "forwardAuth": { "to": down } },
        { "proxy": down },
    ]));
    sites[0]["accessLog"] = json!(log);
    let proxy = Proxy::start_debug(sites, json!({}), &messages);
    let mut seen = String::new();
    let mut requests = 0;
    for path in ["/", "/asked"] {
        for lines in [
            login("alice", "sesame"),
            login("alice", "mistake"),
            login("mistake", "sesame"),
            "Authorization: Basic mistake".to_owned(),
        ] {
            let reply = get(&proxy, path, &lines);
            assert!(matches!(reply.status, 401 | 502), "{}", reply.status);
            seen.push_str(&reply.head);
            seen.push_str(&reply.text());
            requests += 1;
        }
    }
    for wrong in ["alice:sesame", &good.replace("$04$", "$99$"), &good[6..]] {
        std::fs::write(&file, wrong).unwrap();
        seen.push_str(&proxy.reload());
    }
    let read = |path| std::fs::read_to_string(path).unwrap_or_default();
    eventually("the log", || read(&log).lines().count() == requests);
    seen.push_str(&get(&proxy, "/metrics", "").text());
    seen.push_str(&read(&log));
    let said = read(&messages);
    // Messages there are: of the origins that are down, and of the files that are wrong.
    assert!(said.contains("<7>") && said.contains("<3>"), "{said}");
    assert!(said.contains("the password of user \"alice\""), "{said}");
    seen.push_str(&said);
    let coded = |text: &str| base64(text.as_bytes());
    for secret in [
        "sesame",
        "mistake",
        &coded("alice:sesame"),
        &coded("alice:mistake"),
        &coded("mistake:sesame"),
        "$2b$",
        "$99$",
        &good.trim()[6 + 7..],
    ] {
        assert!(!seen.contains(secret), "{secret} in {seen}");
    }
}

#[test]
fn a_request_without_a_body_is_answered_whatever_its_method() {
    let proxy = Proxy::start(site(
        json!([auth(json!({})), { "respond": { "body": "in" } }]),
    ));
    for method in ["OPTIONS", "POST", "PROPFIND"] {
        assert_eq!(ask(&proxy, method, "/", "").status, 401, "{method}");
        let reply = ask(&proxy, method, "/", &login("alice", "a"));
        assert_eq!(reply.text(), "in", "{method}");
    }
}
