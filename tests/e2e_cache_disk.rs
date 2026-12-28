//! The response cache on disk (`cache.path`) through the real binary: what is read back from it,
//! what a reload does with it, and what happens when the disk or another process is in the way.

mod support;

use serde_json::{Value, json};
use std::io::Read;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use support::auth::{hash, login};
use support::clients::{H2, H3, h1_tls_get, reserve_udp};
use support::{Origin, Proxy, Request, Response, eventually, payload, site};

const HOST: &str = "disk.test";
const SMALL: usize = 20_000;
const LARGE: usize = 3_000_000;

/// An origin whose response to `/<length>/<anything>` has a body that long, which begins with the
/// number of the request. It confirms whatever it is asked to.
struct Pages {
    origin: Origin,
    seen: Arc<Mutex<Vec<Request>>>,
    /// It answers nothing but errors.
    down: Arc<AtomicBool>,
}

impl Pages {
    fn new(lines: &'static str) -> Pages {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let down = Arc::new(AtomicBool::new(false));
        let origin = Origin::answering({
            let (seen, down) = (seen.clone(), down.clone());
            move |request: &Request| {
                if down.load(Relaxed) {
                    return b"HTTP/1.1 503 Down\r\nContent-Length: 0\r\n\r\n".to_vec();
                }
                let path = request.line().split(' ').nth(1).unwrap();
                let len = path.split('/').nth(1).unwrap().parse().unwrap();
                let mut seen = seen.lock().unwrap();
                seen.push(request.clone());
                if request.header("if-none-match").is_some() {
                    return format!("HTTP/1.1 304 Not Modified\r\n{lines}\r\n\r\n").into_bytes();
                }
                let mut body = payload(len);
                let number = format!("{} ", seen.len());
                body[..number.len()].copy_from_slice(number.as_bytes());
                let mut out =
                    format!("HTTP/1.1 200 OK\r\n{lines}\r\nContent-Length: {len}\r\n\r\n")
                        .into_bytes();
                out.extend_from_slice(&body);
                out
            }
        });
        Pages { origin, seen, down }
    }

    fn lasting() -> Pages {
        Pages::new("Cache-Control: max-age=600")
    }

    fn count(&self) -> usize {
        self.seen.lock().unwrap().len()
    }

    fn routes(&self) -> Value {
        json!([{ "proxy": { "to": self.origin.url(), "cache": true } }])
    }

    fn site(&self) -> Value {
        site(self.routes())
    }

    /// A proxy whose cache is in `dir`, once that is open.
    fn cached(&self, dir: &Path) -> Proxy {
        let proxy = Proxy::start_with(self.site(), on_disk(dir));
        self.opened(&proxy);
        proxy
    }

    /// Waits until the cache stores something.
    fn opened(&self, proxy: &Proxy) {
        eventually("the cache opens", || is_hit(&get(proxy, "/100/probe")));
    }

    /// As [`stored`], of the site at `addr`, for every protocol there.
    async fn stored_over_tls(&self, addr: SocketAddr, path: &str) {
        let mut h2 = H2::connect(addr, HOST).await.unwrap();
        let mut h3 = H3::connect(addr, HOST).await.unwrap();
        let asking = async {
            loop {
                let asked = self.count();
                h1_tls_get(addr, HOST, path).unwrap();
                h2.get(path).await.unwrap();
                h3.get(path).await.unwrap();
                if self.count() == asked {
                    break;
                }
            }
        };
        let asking = tokio::time::timeout(Duration::from_secs(10), asking);
        asking.await.expect("it is stored");
    }
}

fn on_disk(dir: &Path) -> Value {
    json!({ "cache": { "path": dir, "size": "64MiB" } })
}

fn get(proxy: &Proxy, path: &str) -> Response {
    proxy.client().get(path)
}

fn is_hit(response: &Response) -> bool {
    assert_eq!(response.status, 200);
    response.header("age").is_some()
}

/// Waits until the response is stored: a client has it before the disk does.
fn stored(proxy: &Proxy, path: &str) {
    eventually("it is stored", || is_hit(&get(proxy, path)));
}

/// The files that bodies are in.
fn segments(dir: &Path) -> Vec<PathBuf> {
    let entries = std::fs::read_dir(dir).unwrap();
    let paths = entries.map(|entry| entry.unwrap().path());
    paths
        .filter(|path| path.extension().is_some_and(|e| e == "seg"))
        .collect()
}

/// Cuts every file short, as a disk that lost it would.
fn damage(dir: &Path) {
    let files = segments(dir);
    assert!(!files.is_empty());
    for path in files {
        let file = std::fs::OpenOptions::new().write(true).open(path).unwrap();
        file.set_len(0).unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn bodies_come_back_whole_over_every_protocol() {
    let pages = Pages::lasting();
    let dir = tempfile::tempdir().unwrap();
    let port = reserve_udp();
    let mut sites = pages.site();
    sites.as_array_mut().unwrap().push(json!({
        "name": "tls",
        "hosts": [HOST],
        "listen": [port.addr],
        "tls": {
            "cert": "/nonexistent/disk.crt",
            "key": "/nonexistent/disk.key",
            "redirectHttp": false,
            "http3": true,
        },
        "routes": pages.routes(),
    }));
    let proxy = Proxy::start_with(sites, on_disk(dir.path()));
    pages.opened(&proxy);
    let mut h2 = H2::connect(port.addr, HOST).await.unwrap();
    let mut h3 = H3::connect(port.addr, HOST).await.unwrap();
    let mut h1 = proxy.client();
    for len in [500, 65_536, 65_537, 300_000, LARGE] {
        let path = format!("/{len}/page");
        let first = h1.get(&path).body;
        assert_eq!(first.len(), len);
        stored(&proxy, &path);
        pages.stored_over_tls(port.addr, &path).await;
        let whole = [
            h2.get(&path).await.unwrap().body,
            h3.get(&path).await.unwrap().body,
            h1_tls_get(port.addr, HOST, &path).unwrap().body,
        ];
        let before = pages.count();
        for _ in 0..2 {
            assert!(h1.get(&path).body == first, "{path} over HTTP/1.1");
            assert!(
                h2.get(&path).await.unwrap().body == whole[0],
                "{path} over HTTP/2"
            );
            assert!(
                h3.get(&path).await.unwrap().body == whole[1],
                "{path} over HTTP/3"
            );
            let tls = h1_tls_get(port.addr, HOST, &path).unwrap().body;
            assert!(tls == whole[2], "{path} over TLS");
        }
        let part = format!("GET {path} HTTP/1.1\r\nHost: test\r\nRange: bytes=100-399\r\n\r\n");
        let part = h1.roundtrip(&part);
        assert_eq!(part.status, 206);
        assert!(part.body == first[100..400]);
        assert_eq!(pages.count(), before, "{path} is a hit for all");
    }
    assert!(!segments(dir.path()).is_empty());
}

/// Small ones are read before their head is sent, so the client sees nothing of it.
#[test]
fn a_small_body_that_cannot_be_read_is_asked_of_the_origin_again() {
    let pages = Pages::lasting();
    let dir = tempfile::tempdir().unwrap();
    let mut routes = pages.routes();
    let metrics = json!({ "when": { "path": "/metrics" }, "metrics": {} });
    routes.as_array_mut().unwrap().insert(0, metrics);
    let proxy = Proxy::start_with(site(routes), on_disk(dir.path()));
    pages.opened(&proxy);
    let sample = |name: &str| {
        let text = get(&proxy, "/metrics").text();
        let line = text.lines().find_map(|line| line.strip_prefix(name));
        line.expect(name).trim().parse::<usize>().unwrap()
    };
    let path = format!("/{SMALL}/a");
    let first = get(&proxy, &path).body;
    // The client has it before the disk does.
    eventually("both are stored", || {
        sample("upstreamer_cache_objects ") == 2
    });
    let files = segments(dir.path());
    let held = files.iter().map(|path| path.metadata().unwrap().len());
    let held = held.sum::<u64>() as usize;
    assert_eq!(sample("upstreamer_cache_bytes "), held);
    assert_eq!(sample("upstreamer_cache_disk_errors_total "), 0);
    damage(dir.path());
    let again = get(&proxy, &path);
    assert!(!is_hit(&again));
    assert_eq!(again.body.len(), SMALL);
    assert!(again.body != first);
    stored(&proxy, &path);
    let hit = get(&proxy, &path);
    assert!(is_hit(&hit) && hit.body == again.body, "stored anew");
    assert!(sample("upstreamer_cache_disk_errors_total ") > 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_large_body_that_cannot_be_read_is_cut_and_not_served_again() {
    let pages = Pages::lasting();
    let dir = tempfile::tempdir().unwrap();
    let proxy = pages.cached(dir.path());
    let path = format!("/{LARGE}/a");
    stored(&proxy, &path);
    damage(dir.path());
    let mut client = proxy.client();
    client
        .send(format!("GET {path} HTTP/1.1\r\nHost: test\r\n\r\n").as_bytes())
        .unwrap();
    assert!(client.head().unwrap().contains(&LARGE.to_string()));
    assert!(client.rest().len() < LARGE, "the connection ends");
    assert!(!is_hit(&get(&proxy, &path)));
    stored(&proxy, &path);
    assert_eq!(get(&proxy, &path).body.len(), LARGE);
}

/// The origin would confirm the stored response, whose body is not there to be sent.
#[test]
fn a_response_to_validate_that_cannot_be_read_is_asked_for_whole() {
    let pages = Pages::new("Cache-Control: no-cache\r\nETag: \"a\"");
    let dir = tempfile::tempdir().unwrap();
    let proxy = Proxy::start_with(pages.site(), on_disk(dir.path()));
    let path = format!("/{SMALL}/a");
    let conditional = || {
        let seen = pages.seen.lock().unwrap();
        seen.last().unwrap().header("if-none-match").is_some()
    };
    eventually("it is stored", || {
        get(&proxy, &path);
        conditional()
    });
    // The core that answers next has not read the body yet, or has it in memory.
    damage(dir.path());
    for _ in 0..16 {
        let asked = pages.count();
        assert_eq!(get(&proxy, &path).body.len(), SMALL);
        assert_eq!(pages.count(), asked + 1);
    }
}

/// `sendfile` reports the end of a client as it does that of a disk.
#[test]
fn a_client_that_leaves_in_a_body_does_not_cost_the_cache_the_file() {
    let pages = Pages::lasting();
    let dir = tempfile::tempdir().unwrap();
    let proxy = pages.cached(dir.path());
    let path = format!("/{LARGE}/a");
    stored(&proxy, &path);
    let whole = get(&proxy, &path).body;
    let asked = pages.count();
    for _ in 0..20 {
        let mut client = proxy.client();
        client
            .send(format!("GET {path} HTTP/1.1\r\nHost: test\r\n\r\n").as_bytes())
            .unwrap();
        client.head().unwrap();
        // Closed with bytes it has not read, so the proxy is sent a reset.
        client.bytes(1000);
        drop(client);
    }
    std::thread::sleep(Duration::from_millis(100));
    assert!(get(&proxy, &path).body == whole);
    assert_eq!(pages.count(), asked);
}

#[test]
fn a_reload_keeps_the_cache_on_disk_and_another_path_starts_empty() {
    let pages = Pages::lasting();
    let dirs = tempfile::tempdir().unwrap();
    let (a, b) = (dirs.path().join("a"), dirs.path().join("deep/b"));
    let proxy = pages.cached(&a);
    let path = format!("/{SMALL}/a");
    let to = |sites: Value, cache: Value| {
        proxy.rewrite_with(sites, json!({ "cache": cache }));
        proxy.reload();
    };
    let kept = |kept: bool| assert_eq!(is_hit(&get(&proxy, &path)), kept);
    kept(false);
    stored(&proxy, &path);
    // Another size applies to the cache there is, and so does everything else.
    for size in ["32MiB", "128MiB"] {
        let mut sites = pages.site();
        sites[0]["name"] = json!(size);
        to(sites, json!({ "path": a, "size": size, "memory": "9MiB" }));
        kept(true);
    }
    // To another path and back.
    let whole = get(&proxy, &path).body;
    to(pages.site(), json!({ "path": b }));
    eventually("the files at the first path go", || segments(&a).is_empty());
    pages.opened(&proxy);
    kept(false);
    stored(&proxy, &path);
    assert!(get(&proxy, &path).body != whole);
    to(pages.site(), json!({ "path": a }));
    pages.opened(&proxy);
    kept(false);
    stored(&proxy, &path);
    eventually("the files at the second path go", || {
        segments(&b).is_empty()
    });
    // The last cached step goes, and comes back.
    let plain = site(json!([{ "proxy": pages.origin.url() }]));
    to(plain, json!({ "path": a }));
    kept(false);
    kept(false);
    eventually("no file is left", || segments(&a).is_empty());
    to(pages.site(), json!({ "path": a }));
    pages.opened(&proxy);
    kept(false);
    stored(&proxy, &path);
}

#[test]
fn a_reload_to_a_smaller_size_evicts_the_rest() {
    let pages = Pages::lasting();
    let dir = tempfile::tempdir().unwrap();
    let proxy = pages.cached(dir.path());
    for i in 0..20 {
        stored(&proxy, &format!("/{}/{i}", 1_000_000));
    }
    let held = || -> u64 {
        let files = segments(dir.path());
        let lengths = files.iter().filter_map(|path| path.metadata().ok());
        lengths.map(|file| file.len()).sum()
    };
    assert!(held() >= 20_000_000);
    let top = json!({ "cache": { "path": dir.path(), "size": "8MiB" } });
    proxy.rewrite_with(pages.site(), top);
    proxy.reload();
    eventually("the rest is evicted", || held() <= 8 << 20);
    assert!(is_hit(&get(&proxy, "/1000000/19")));
    assert!(!is_hit(&get(&proxy, "/1000000/0")));
}

/// The file that small bodies share was made for the larger size.
#[test]
fn a_reload_to_a_far_smaller_size_goes_on_storing() {
    let pages = Pages::lasting();
    let dir = tempfile::tempdir().unwrap();
    let sized = |size: &str| json!({ "cache": { "path": dir.path(), "size": size } });
    let proxy = Proxy::start_with(pages.site(), sized("256MiB"));
    pages.opened(&proxy);
    proxy.rewrite_with(pages.site(), sized("8MiB"));
    proxy.reload();
    for i in 0..100 {
        let len = if i % 4 == 0 { 300_000 } else { 90_000 };
        stored(&proxy, &format!("/{len}/{i}"));
    }
}

/// Each long body has a file of its own, and a connection needs a descriptor too. A few of the
/// limit are for what the program that runs the tests leaves open in its children, as nix does.
#[test]
fn the_files_leave_descriptors_for_clients() {
    let pages = Pages::lasting();
    let dir = tempfile::tempdir().unwrap();
    let proxy = Proxy::start_limited(72, 72, pages.site(), on_disk(dir.path()));
    pages.opened(&proxy);
    for i in 0..40 {
        get(&proxy, &format!("/{}/{i}", 1_100_000));
        assert!(segments(dir.path()).len() <= 36);
    }
    stored(&proxy, "/1100000/39");
    let mut clients: Vec<_> = (0..8).map(|_| proxy.client()).collect();
    for client in &mut clients {
        assert!(is_hit(&client.get("/1100000/39")));
    }
}

/// The heads are in memory, which a body on its way from a file has no part of.
#[test]
fn slow_downloads_leave_the_memory_for_new_responses() {
    let pad = "p".repeat(8000);
    let lines = format!("Cache-Control: max-age=600\r\nContent-Type: a/b\r\nX-Pad: {pad}");
    let pages = Pages::new(lines.leak());
    let dir = tempfile::tempdir().unwrap();
    let mut routes = pages.routes();
    let steps = routes.as_array_mut().unwrap();
    steps.insert(0, json!({ "when": { "path": "/metrics" }, "metrics": {} }));
    steps.insert(1, json!({ "encode": ["gzip"] }));
    let cache = json!({ "path": dir.path(), "size": "256MiB", "memory": "8MiB" });
    let proxy = Proxy::start_with(site(routes), json!({ "cache": cache }));
    pages.opened(&proxy);
    let mut client = proxy.client();
    let mut small = |name: &str| {
        for i in 0..150 {
            client.get(&format!("/10/{name}/{i}"));
        }
    };
    let downloads: Vec<_> = ["a", "b", "c", "d"]
        .map(|name| {
            let path = format!("/12000000/{name}");
            stored(&proxy, &path);
            let mut slow = proxy.client();
            let request = format!("GET {path} HTTP/1.1\r\nHost: test\r\n\r\n");
            slow.send(request.as_bytes()).unwrap();
            assert!(slow.head().unwrap().contains("\r\nage: "));
            // Heads of a segment or more, so that the next download's is in another.
            small(name);
            slow
        })
        .into();
    for i in 0..10 {
        small(&i.to_string());
    }
    let metrics = get(&proxy, "/metrics").text();
    let no_room = "upstreamer_cache_no_room_total ";
    let count = metrics.lines().find_map(|line| line.strip_prefix(no_room));
    // A few find none when the thread that makes room gets no CPU in time.
    let count: usize = count.unwrap().parse().unwrap();
    assert!(count < 50, "{metrics}");
    drop(downloads);
}

/// Another process on the same path is a proxy without a cache until the first one ends.
#[test]
fn one_process_at_a_time_has_the_directory() {
    let pages = Pages::lasting();
    let dir = tempfile::tempdir().unwrap();
    let mut first = pages.cached(dir.path());
    let path = format!("/{LARGE}/a");
    stored(&first, &path);
    let whole = get(&first, &path).body;
    let second = Proxy::start_with(pages.site(), on_disk(dir.path()));
    for _ in 0..3 {
        std::thread::sleep(Duration::from_millis(100));
        assert!(!is_hit(&get(&second, &path)));
        let hit = get(&first, &path);
        assert!(is_hit(&hit) && hit.body == whole);
    }
    first.signal(libc::SIGTERM);
    assert!(first.exit_within(Duration::from_secs(5)).unwrap().success());
    pages.opened(&second);
}

// ---- From one process to the next ----

/// Ends the process with SIGTERM and waits for it.
fn stop(mut proxy: Proxy) {
    proxy.signal(libc::SIGTERM);
    let status = proxy.exit_within(Duration::from_secs(10));
    assert!(status.expect("it stops").success());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_restart_serves_what_was_stored_with_the_origin_down() {
    let pages = Pages::lasting();
    let dir = tempfile::tempdir().unwrap();
    let port = reserve_udp();
    let mut sites = pages.site();
    sites.as_array_mut().unwrap().push(json!({
        "name": "tls",
        "hosts": [HOST],
        "listen": [port.addr],
        "tls": {
            "cert": "/nonexistent/disk.crt",
            "key": "/nonexistent/disk.key",
            "redirectHttp": false,
            "http3": true,
        },
        "routes": pages.routes(),
    }));
    let paths = [500, 65_537, LARGE].map(|len| format!("/{len}/page"));
    let fetch = async |proxy: &Proxy| {
        let mut h2 = H2::connect(port.addr, HOST).await.unwrap();
        let mut h3 = H3::connect(port.addr, HOST).await.unwrap();
        let mut bodies = Vec::new();
        for path in &paths {
            bodies.push(proxy.client().get(path).body);
            bodies.push(h1_tls_get(port.addr, HOST, path).unwrap().body);
            bodies.push(h2.get(path).await.unwrap().body);
            bodies.push(h3.get(path).await.unwrap().body);
        }
        bodies
    };
    let proxy = Proxy::start_with(sites.clone(), on_disk(dir.path()));
    pages.opened(&proxy);
    let start = std::time::Instant::now();
    for path in &paths {
        stored(&proxy, path);
        pages.stored_over_tls(port.addr, path).await;
    }
    let first = fetch(&proxy).await;
    assert_eq!(first.len(), 12);
    std::thread::sleep(Duration::from_millis(1100));
    stop(proxy);

    pages.down.store(true, Relaxed);
    let proxy = Proxy::start_with(sites, on_disk(dir.path()));
    eventually("the cache opens", || {
        get(&proxy, "/100/probe").status == 200
    });
    let second = fetch(&proxy).await;
    assert!(first == second);
    let age: u64 = get(&proxy, &paths[0])
        .header("age")
        .unwrap()
        .parse()
        .unwrap();
    assert!((1..=start.elapsed().as_secs() + 2).contains(&age), "{age}");
}

/// A response of 300,000 bytes has its length only when it was compressed before it was asked for.
#[test]
fn a_restart_keeps_the_compressed_copies() {
    let pages = Pages::new("Cache-Control: max-age=600\r\nContent-Type: text/plain");
    let dir = tempfile::tempdir().unwrap();
    let mut routes = pages.routes();
    routes
        .as_array_mut()
        .unwrap()
        .insert(0, json!({ "encode": ["gzip"] }));
    let start = || Proxy::start_with(site(routes.clone()), on_disk(dir.path()));
    let ask = |proxy: &Proxy, path: &str| {
        let request = "HTTP/1.1\r\nHost: test\r\nAccept-Encoding: gzip\r\n\r\n";
        let request = format!("GET {path} {request}");
        let answer = proxy.client().roundtrip(&request);
        assert_eq!(answer.status, 200, "{path}");
        assert_eq!(answer.header("content-encoding"), Some("gzip"));
        let mut plain = Vec::new();
        let read = flate2::read::GzDecoder::new(&answer.body[..]).read_to_end(&mut plain);
        read.expect("gzip");
        (answer.header("content-length").is_some(), plain)
    };
    let paths = ["/20000/page", "/300000/page"];
    let proxy = start();
    pages.opened(&proxy);
    let first = paths.map(|path| {
        stored(&proxy, path);
        eventually("there is a copy", || ask(&proxy, path).0);
        get(&proxy, path).body
    });
    stop(proxy);

    pages.down.store(true, Relaxed);
    let proxy = start();
    eventually("the cache opens", || {
        get(&proxy, "/100/probe").status == 200
    });
    for (path, first) in paths.iter().zip(first) {
        assert!(ask(&proxy, path) == (true, first), "{path}");
    }
}

/// What is stored outlives the process, and no session does because of it.
#[test]
fn a_page_on_disk_is_served_to_its_user_after_a_check_each_time() {
    for basic in [false, true] {
        a_page_on_disk_is_served_after_a_check(basic);
    }
}

/// The check is a `basicAuth` step, or a `forwardAuth` one.
fn a_page_on_disk_is_served_after_a_check(basic: bool) {
    let (checks, closed) = (
        Arc::new(AtomicUsize::new(0)),
        Arc::new(AtomicBool::new(false)),
    );
    let auth = Origin::answering({
        let (checks, closed) = (checks.clone(), closed.clone());
        move |request: &Request| {
            checks.fetch_add(1, Relaxed);
            let session = request
                .header("cookie")
                .and_then(|c| c.strip_prefix("session="));
            match session.filter(|_| !closed.load(Relaxed)) {
                Some(user) => {
                    format!("HTTP/1.1 200 OK\r\nRemote-User: {user}\r\nContent-Length: 0\r\n\r\n")
                }
                None => "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n".to_owned(),
            }
            .into_bytes()
        }
    });
    let asked = Arc::new(AtomicUsize::new(0));
    let origin = Origin::answering({
        let asked = asked.clone();
        move |request: &Request| {
            asked.fetch_add(1, Relaxed);
            let len = request.line().split('/').nth(1).unwrap();
            let len = len.split(' ').next().unwrap().parse().unwrap();
            let mut body = payload(len);
            let user = request.header("remote-user").unwrap();
            body[..user.len()].copy_from_slice(user.as_bytes());
            let head = format!(
                "HTTP/1.1 200 OK\r\nCache-Control: max-age=600\r\nContent-Length: {len}\r\n\r\n"
            );
            [head.into_bytes(), body].concat()
        }
    });
    // For everyone with a `password`, or a session.
    let sites = |password: &str| {
        let users = json!({ "ann": hash(4, password), "bob": hash(4, password) });
        let step = match basic {
            true => json!({ "basicAuth": { "users": users, "userHeader": "Remote-User" } }),
            false => {
                json!({ "forwardAuth": { "to": auth.url(), "copyHeaders": ["Remote-User"] } })
            }
        };
        site(json!([step, { "proxy": { "to": origin.url(), "cache": true } }]))
    };
    let dir = tempfile::tempdir().unwrap();
    let fetch = |proxy: &Proxy, len: usize, user: &str| {
        let before = checks.load(Relaxed);
        let line = match (user, basic) {
            ("", _) => "X-User: ann".to_owned(),
            (user, true) => login(user, "p"),
            (user, false) => format!("Cookie: session={user}"),
        };
        let request = format!("GET /{len} HTTP/1.1\r\nHost: test\r\n{line}\r\n\r\n");
        let response = proxy.client().roundtrip(&request);
        assert_eq!(checks.load(Relaxed), before + usize::from(!basic));
        response
    };
    let each = || {
        [SMALL, LARGE]
            .into_iter()
            .flat_map(|len| [(len, "ann"), (len, "bob")])
    };
    let refused = if basic { 401 } else { 403 };
    let served = |proxy: &Proxy| {
        let before = asked.load(Relaxed);
        for (len, user) in each() {
            let response = fetch(proxy, len, user);
            assert!(is_hit(&response) && response.body.len() == len);
            assert!(response.body.starts_with(user.as_bytes()));
            let response = fetch(proxy, len, "");
            assert_eq!((response.status, response.body.len()), (refused, 0));
        }
        assert_eq!(asked.load(Relaxed), before);
    };
    let proxy = Proxy::start_with(sites("p"), on_disk(dir.path()));
    for (len, user) in each() {
        eventually("it is stored", || is_hit(&fetch(&proxy, len, user)));
    }
    served(&proxy);
    stop(proxy);

    let proxy = Proxy::start_with(sites("p"), on_disk(dir.path()));
    // A page of its own, which says when the cache is open.
    eventually("the cache opens", || is_hit(&fetch(&proxy, 100, "ann")));
    served(&proxy);
    // The sessions end, and the passwords change.
    closed.store(true, Relaxed);
    proxy.rewrite_with(sites("q"), on_disk(dir.path()));
    proxy.reload();
    for (len, user) in each() {
        let response = fetch(&proxy, len, user);
        assert_eq!((response.status, response.body.len()), (refused, 0));
    }
}

/// The process answers what it has begun before it ends, and what that changes is changed.
#[test]
fn a_change_answered_during_the_drain_of_a_stop_is_not_undone() {
    let origin = Origin::answering(|request| {
        if request.line().starts_with("POST") {
            std::thread::sleep(Duration::from_millis(400));
        }
        b"HTTP/1.1 200 OK\r\nCache-Control: max-age=600\r\nContent-Length: 2\r\n\r\nok".to_vec()
    });
    let sites = site(json!([{ "proxy": { "to": origin.url(), "cache": true } }]));
    let dir = tempfile::tempdir().unwrap();
    let start = || {
        let proxy = Proxy::start_with(sites.clone(), on_disk(dir.path()));
        eventually("the cache opens", || is_hit(&get(&proxy, "/probe")));
        proxy
    };
    let proxy = start();
    for path in ["/changed", "/other"] {
        stored(&proxy, path);
    }
    let mut client = proxy.client();
    client
        .send(b"POST /changed HTTP/1.1\r\nHost: test\r\nContent-Length: 0\r\n\r\n")
        .unwrap();
    std::thread::sleep(Duration::from_millis(100));
    proxy.signal(libc::SIGTERM);
    assert_eq!(client.response(false).unwrap().status, 200);
    stop(proxy);
    let proxy = start();
    assert!(is_hit(&get(&proxy, "/other")));
    assert!(!is_hit(&get(&proxy, "/changed")));
}

#[test]
fn a_process_that_is_killed_leaves_nothing_to_serve() {
    let pages = Pages::lasting();
    let dir = tempfile::tempdir().unwrap();
    let mut proxy = pages.cached(dir.path());
    let path = format!("/{LARGE}/a");
    stored(&proxy, &path);
    let old = segments(dir.path());
    assert!(!old.is_empty());
    proxy.signal(libc::SIGKILL);
    proxy
        .exit_within(Duration::from_secs(5))
        .expect("it is dead");
    let proxy = pages.cached(dir.path());
    assert!(!is_hit(&get(&proxy, &path)));
    let new = segments(dir.path());
    assert!(old.iter().all(|path| !new.contains(path)));
}

/// What the cache of the fixture was filled by: its step names this origin.
const RECORDED: &str = "127.0.0.1:47999";

fn recorded_site() -> Value {
    site(json!([
        { "when": { "path": "/app/*" }, "stripPrefix": "/app" },
        { "proxy": {
            "to": format!("http://{RECORDED}"),
            "cache": { "ttl": "1h", "by": ["{header.X-A}"] },
        } },
    ]))
}

fn fixture() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/cache")
}

/// The directory in the fixtures was left by the version that began the format it has. Where this
/// fails, what a user has stored is not found after an upgrade, or found and not understood.
///
/// If that is meant to be, and `FORMAT` in `src/cache/store/disk/saved.rs` has another number for
/// it, `record_a_cache` writes the fixture anew.
#[test]
fn a_cache_that_an_earlier_version_left_is_served() {
    let dir = tempfile::tempdir().unwrap();
    for entry in std::fs::read_dir(fixture()).unwrap() {
        let from = entry.unwrap().path();
        let to = dir.path().join(from.file_name().unwrap());
        std::fs::copy(&from, &to).unwrap();
        // As a store makes them, whatever a checkout does.
        let mode = std::fs::Permissions::from_mode(0o600);
        std::fs::set_permissions(&to, mode).unwrap();
        if to.extension().is_some_and(|e| e == "seg") {
            // Kept without the zeros at its end.
            let file = std::fs::OpenOptions::new().write(true).open(to).unwrap();
            file.set_len(2 << 20).unwrap();
        }
    }
    // The origin is not there.
    let proxy = Proxy::start_with(recorded_site(), on_disk(dir.path()));
    eventually("the cache opens", || get(&proxy, "/text").status == 200);
    let text = get(&proxy, "/text");
    assert_eq!(text.text(), "/text of X-A: none");
    assert_eq!(text.header("etag"), Some("\"1\""));
    assert!(text.header("age").is_some());
    let other = proxy
        .client()
        .roundtrip("GET /text HTTP/1.1\r\nHost: test\r\nX-A: b\r\n\r\n");
    assert_eq!(other.text(), "/text of X-A: b");
    let moved = get(&proxy, "/moved");
    assert_eq!(
        (moved.status, moved.header("location")),
        (301, Some("/text"))
    );
    let purged = std::process::Command::new(env!("CARGO_BIN_EXE_upstreamer"))
        .args(["purge", "test/app/*", "--reload-socket"])
        .arg(&proxy.reload_socket)
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&purged.stdout);
    assert_eq!(
        said, "purged 1 response\n",
        "by the address the client used"
    );
}

#[test]
#[ignore = "writes the fixture"]
fn record_a_cache() {
    let listener = std::net::TcpListener::bind(RECORDED).unwrap();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut client = support::Client::over(stream.unwrap());
            let request = client.request().unwrap();
            let path = request.line().split(' ').nth(1).unwrap();
            let body = format!("{path} of X-A: {}", request.header("x-a").unwrap_or("none"));
            let common = "Cache-Control: max-age=2147483648\r\nConnection: close\r\n";
            let response = match path {
                "/moved" => format!(
                    "HTTP/1.1 301 Moved Permanently\r\n{common}Location: /text\r\n\
                     Content-Length: 0\r\n\r\n"
                ),
                _ => format!(
                    "HTTP/1.1 200 OK\r\n{common}ETag: \"1\"\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                ),
            };
            client.send(response.as_bytes()).unwrap();
        }
    });
    let dir = tempfile::tempdir().unwrap();
    let proxy = Proxy::start_with(recorded_site(), on_disk(dir.path()));
    eventually("the cache opens", || is_hit(&get(&proxy, "/text")));
    let other = "GET /text HTTP/1.1\r\nHost: test\r\nX-A: b\r\n\r\n";
    for _ in 0..2 {
        proxy.client().roundtrip(other);
        get(&proxy, "/moved");
        get(&proxy, "/app/page");
    }
    stop(proxy);
    let to = fixture();
    let _ = std::fs::remove_dir_all(&to);
    std::fs::create_dir_all(&to).unwrap();
    std::fs::copy(dir.path().join("index"), to.join("index")).unwrap();
    for path in segments(dir.path()) {
        let mut bytes = std::fs::read(&path).unwrap();
        let end = bytes.iter().rposition(|&byte| byte != 0).unwrap();
        bytes.truncate(end + 1);
        std::fs::write(to.join(path.file_name().unwrap()), bytes).unwrap();
    }
}

/// A directory that cannot be used costs the cache and nothing else.
#[test]
fn a_path_that_is_no_directory_leaves_a_proxy_without_a_cache() {
    let pages = Pages::lasting();
    let file = tempfile::NamedTempFile::new().unwrap();
    let mut proxy = Proxy::start_with(pages.site(), on_disk(file.path()));
    let path = format!("/{SMALL}/a");
    for _ in 0..3 {
        std::thread::sleep(Duration::from_millis(50));
        assert!(!is_hit(&get(&proxy, &path)));
    }
    proxy.signal(libc::SIGTERM);
    assert!(proxy.exit_within(Duration::from_secs(5)).unwrap().success());
}
