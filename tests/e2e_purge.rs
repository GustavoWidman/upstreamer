//! `upstreamer purge` on a running proxy: which stored responses it removes, what it says and how
//! it exits.

mod support;

use serde_json::{Value, json};
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};
use support::clients::{h1_tls_get, reserve_udp};
use support::{Origin, PATIENCE, Proxy, Response, eventually, ok, site};

const HOST: &str = "purge.test";

/// The exit code of `upstreamer purge`, and what it printed.
fn purge_at(socket: &Path, args: &[&str]) -> (i32, String) {
    let mut command = Command::new(env!("CARGO_BIN_EXE_upstreamer"));
    let command = command.arg("purge").arg("--reload-socket").arg(socket);
    let out = command.args(args).output().unwrap();
    let printed = [out.stdout, out.stderr].concat();
    let printed = String::from_utf8(printed).unwrap();
    (out.status.code().unwrap(), printed.trim_end().to_owned())
}

fn purge(proxy: &Proxy, args: &[&str]) -> (i32, String) {
    purge_at(&proxy.reload_socket, args)
}

#[track_caller]
fn purged(proxy: &Proxy, args: &[&str], said: &str) {
    assert_eq!(purge(proxy, args), (0, said.to_owned()), "{args:?}");
}

/// Its answers can be stored, vary on `X-A`, and have the number of the request in them.
fn origin() -> Origin {
    let count = AtomicUsize::new(0);
    Origin::answering(move |_| {
        let body = count.fetch_add(1, SeqCst).to_string();
        let head = "HTTP/1.1 200 OK\r\nCache-Control: max-age=600\r\nVary: X-A\r\nContent-Length: ";
        format!("{head}{}\r\n\r\n{body}", body.len()).into_bytes()
    })
}

fn cached(origin: &Origin) -> Value {
    json!({ "proxy": { "to": origin.url(), "cache": true } })
}

fn get(proxy: &Proxy, host: &str, path: &str, lines: &str) -> Response {
    let request = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\n{lines}\r\n");
    let response = proxy.client().roundtrip(&request);
    assert_eq!(response.status, 200);
    response
}

fn is_hit(proxy: &Proxy, path: &str) -> bool {
    get(proxy, HOST, path, "").header("age").is_some()
}

fn store(proxy: &Proxy, paths: &[&str]) {
    for path in paths {
        eventually("it is stored", || is_hit(proxy, path));
    }
}

#[test]
fn a_url_goes_with_every_variant_and_nothing_else_does() {
    let origin = origin();
    let proxy = Proxy::start(site(json!([cached(&origin)])));
    store(&proxy, &["/a", "/a?b", "/ab", "/"]);
    let variant = |a: &str| get(&proxy, HOST, "/a", &format!("X-A: {a}\r\n"));
    for a in ["1", "2"] {
        variant(a);
        assert!(variant(a).header("age").is_some());
    }
    let elsewhere = || get(&proxy, "other.test", "/a", "").header("age").is_some();
    elsewhere();
    let with_port = || {
        get(&proxy, "purge.test:81", "/a", "")
            .header("age")
            .is_some()
    };
    with_port();

    purged(&proxy, &["https://purge.test/a"], "purged 0 responses");
    purged(&proxy, &["http://purge.test/a"], "purged 3 responses");
    for a in ["1", "2"] {
        assert_eq!(variant(a).header("age"), None);
    }
    assert!(!is_hit(&proxy, "/a"));
    assert!(["/a?b", "/ab", "/"].iter().all(|path| is_hit(&proxy, path)));
    assert!(elsewhere() && with_port());
    purged(&proxy, &["http://Purge.Test:81/a"], "purged 1 response");
    assert!(!with_port());
}

#[test]
fn prefixes_several_urls_and_everything_go_at_once() {
    let origin = origin();
    let proxy = Proxy::start(site(json!([cached(&origin)])));
    let all = ["/blog/a", "/blog/b?c", "/blogs", "/x", "/y"];
    store(&proxy, &all);
    purged(
        &proxy,
        &["purge.test/blog/*", "purge.test/blog/a", "purge.test/x"],
        "purged 3 responses",
    );
    assert!(is_hit(&proxy, "/blogs") && is_hit(&proxy, "/y"));
    assert!(!is_hit(&proxy, "/blog/a") && !is_hit(&proxy, "/blog/b?c") && !is_hit(&proxy, "/x"));
    purged(&proxy, &["--all"], "purged 5 responses");
    purged(&proxy, &["--all"], "purged 0 responses");
    assert!(all.iter().all(|path| !is_hit(&proxy, path)));
}

#[test]
fn compressed_copies_go_with_their_page() {
    let count = AtomicUsize::new(0);
    let origin = Origin::answering(move |_| {
        let body = format!("{} ", count.fetch_add(1, SeqCst)) + &"words ".repeat(5000);
        let head = "HTTP/1.1 200 OK\r\nCache-Control: max-age=600\r\nContent-Type: text/plain\r\n";
        format!("{head}Content-Length: {}\r\n\r\n{body}", body.len()).into_bytes()
    });
    let proxy = Proxy::start(site(json!([{ "encode": ["gzip"] }, cached(&origin)])));
    let compressed = || {
        let hit = get(&proxy, HOST, "/a", "Accept-Encoding: gzip\r\n");
        assert_eq!(hit.header("content-encoding"), Some("gzip"));
        hit.body
    };
    store(&proxy, &["/a"]);
    let before = compressed();
    assert!(compressed() == before);
    purged(&proxy, &["purge.test/a"], "purged 1 response");
    store(&proxy, &["/a"]);
    let after = compressed();
    assert!(after != before && compressed() == after);
    // The page, its copy, and the copy of the page before.
    purged(&proxy, &["--all"], "purged 3 responses");
    purged(&proxy, &["--all"], "purged 0 responses");
}

#[test]
fn a_url_without_a_scheme_is_for_http_and_https() {
    let origin = origin();
    let tls = reserve_udp();
    let mut sites = site(json!([cached(&origin)]));
    sites.as_array_mut().unwrap().push(json!({
        "name": HOST,
        "hosts": [HOST],
        "listen": [tls.addr],
        "tls": { "cert": "/nonexistent/a.crt", "key": "/nonexistent/a.key", "redirectHttp": false },
        "routes": [cached(&origin)],
    }));
    let proxy = Proxy::start(sites);
    h1_tls_get(tls.addr, HOST, "/a").unwrap();
    purged(&proxy, &["http://purge.test/a"], "purged 0 responses");
    store(&proxy, &["/a"]);
    purged(&proxy, &["http://purge.test/a"], "purged 1 response");
    store(&proxy, &["/a"]);
    purged(&proxy, &["purge.test/a"], "purged 2 responses");
}

#[test]
fn a_rewritten_page_is_found_by_its_address_and_by_the_origin_s() {
    let origin = origin();
    let proxy = Proxy::start(site(json!([
        { "when": { "path": "/app/*" }, "stripPrefix": "/app" },
        { "when": { "path": "/old/*" }, "rewrite": "/new" },
        { "proxy": {
            "to": origin.url(),
            "cache": true,
            "headers": { "Host": "origin.internal" },
        } },
    ])));
    for (page, gone) in [
        ("/app/a?b", "http://purge.test/app/a?b"),
        ("/app/a?b", "http://purge.test/a?b"),
        ("/app/a?b", "purge.test/app/*"),
        ("/old/x", "purge.test/old/x"),
        ("/old/x", "purge.test/new"),
    ] {
        store(&proxy, &[page]);
        purged(&proxy, &["origin.internal/*"], "purged 0 responses");
        purged(&proxy, &[gone], "purged 1 response");
        assert!(!is_hit(&proxy, page), "{gone}");
    }
}

/// The origin made its answer before what the purge is for: it is served, and not kept.
#[test]
fn what_is_being_fetched_is_not_stored_after_a_purge() {
    let (reached, asked) = mpsc::channel();
    let (go, gate) = mpsc::channel::<()>();
    let (gate, held) = (std::sync::Mutex::new(gate), Arc::new(AtomicBool::new(true)));
    let origin = Origin::answering({
        let held = held.clone();
        move |_| {
            if held.swap(false, SeqCst) {
                reached.send(()).unwrap();
                gate.lock().unwrap().recv_timeout(PATIENCE).unwrap();
            }
            let head = "HTTP/1.1 200 OK\r\nCache-Control: max-age=600\r\nContent-Length: 4\r\n\r\n";
            format!("{head}page").into_bytes()
        }
    });
    let proxy = Proxy::start(site(json!([
        { "when": { "path": "/app/*" }, "stripPrefix": "/app" },
        cached(&origin),
    ])));
    for path in ["/a", "/app/b"] {
        held.store(true, SeqCst);
        std::thread::scope(|scope| {
            let first = scope.spawn(|| get(&proxy, HOST, path, ""));
            asked.recv_timeout(PATIENCE).unwrap();
            purged(
                &proxy,
                &[&format!("purge.test{path}")],
                "purged 0 responses",
            );
            go.send(()).unwrap();
            assert_eq!(first.join().unwrap().text(), "page");
        });
        assert!(!is_hit(&proxy, path), "{path}");
        assert!(is_hit(&proxy, path), "{path}");
    }
}

#[test]
fn without_a_cache_or_a_proxy_there_is_nothing_to_purge() {
    let origin = Origin::answering(|_| ok("page"));
    let proxy = Proxy::start(site(json!([{ "proxy": origin.url() }])));
    let (code, said) = purge(&proxy, &["--all"]);
    assert_eq!(code, 1, "{said}");
    assert!(said.contains("no `proxy` step with a `cache`"), "{said}");

    let (code, said) = purge_at(Path::new("/nonexistent/reload"), &["--all"]);
    assert_eq!(code, 3, "{said}");
    assert!(said.contains("no process listens at"), "{said}");
}

#[test]
fn a_purge_holds_across_a_reload_and_a_restart_from_disk() {
    let origin = origin();
    let dir = tempfile::tempdir().unwrap();
    let on_disk = json!({ "cache": { "path": dir.path(), "size": "64MiB" } });
    let sites = site(json!([
        { "when": { "path": "/app/*" }, "stripPrefix": "/app" },
        cached(&origin),
    ]));
    let start = || Proxy::start_with(sites.clone(), on_disk.clone());
    let stop = |mut proxy: Proxy| {
        proxy.signal(libc::SIGTERM);
        let status = proxy.exit_within(Duration::from_secs(10));
        assert!(status.expect("it stops").success());
    };
    let proxy = start();
    store(&proxy, &["/a", "/app/b", "/app/c", "/d"]);
    purged(&proxy, &["purge.test/a"], "purged 1 response");
    proxy.reload();
    purged(&proxy, &["purge.test/app/b"], "purged 1 response");
    stop(proxy);

    let proxy = start();
    // The address a page was asked for by is kept with it.
    eventually("the cache opens", || is_hit(&proxy, "/d"));
    purged(&proxy, &["purge.test/app/*"], "purged 1 response");
    for path in ["/a", "/app/b", "/app/c"] {
        assert!(!is_hit(&proxy, path), "{path}");
    }
    stop(proxy);
}

/// Whoever says nothing, or nonsense, costs neither the proxy's clients nor its signals anything.
#[test]
fn clients_with_nothing_to_ask_hold_nobody_up() {
    let origin = origin();
    let proxy = Proxy::start(site(json!([cached(&origin)])));
    store(&proxy, &["/a"]);
    let silent = UnixStream::connect(&proxy.reload_socket).unwrap();
    let started = Instant::now();
    proxy.reload();
    assert!(is_hit(&proxy, "/a"));
    assert!(started.elapsed() < Duration::from_secs(3), "{started:?}");
    drop(silent);

    for odd in [
        &b"\xff\xfe\0\n"[..],
        b"\n",
        b"{\"version\":2,\"request\":\"purge\"}\n",
    ] {
        let mut client = UnixStream::connect(&proxy.reload_socket).unwrap();
        client.set_read_timeout(Some(PATIENCE)).unwrap();
        client.write_all(odd).unwrap();
        let mut said = String::new();
        let _ = client.read_to_string(&mut said);
        assert!(said.contains("refused"), "{said}");
    }
    purged(&proxy, &["--all"], "purged 1 response");
}
