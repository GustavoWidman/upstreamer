mod support;

use serde::Deserialize;
use serde_json::Value;
use std::io::{BufRead, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, mpsc};
use support::clients::TlsStream;
use support::{Client, Origin, Proxy, ok};

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

struct Site {
    proxy: Proxy,
    out: PathBuf,
    _fragments: tempfile::TempDir,
}

impl Site {
    fn start(config: &str, out: &Path, api: Option<&Origin>) -> Site {
        let routing = fixtures().join("routing");
        let fragments = tempfile::tempdir().unwrap();
        let subst = |text: String| {
            let text = text
                .replace("@out@", &out.display().to_string())
                .replace("@fixtures@", &fragments.path().display().to_string());
            match api {
                Some(api) => text.replace("http://127.0.0.1:7979", &api.url()),
                None => text,
            }
        };
        let config = routing.join(config);
        let siblings = config.parent().unwrap();
        let copies = fragments.path().join(siblings.file_name().unwrap());
        std::fs::create_dir(&copies).unwrap();
        for entry in std::fs::read_dir(siblings).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().is_some_and(|e| e == "json") {
                let text = subst(std::fs::read_to_string(&path).unwrap());
                std::fs::write(copies.join(path.file_name().unwrap()), text).unwrap();
            }
        }
        let mut doc: Value =
            serde_json::from_str(&subst(std::fs::read_to_string(&config).unwrap())).unwrap();
        let mut sites = doc["sites"].take();
        for site in sites.as_array_mut().unwrap() {
            site.as_object_mut().unwrap().remove("tls");
        }
        Site {
            proxy: Proxy::start(sites),
            out: out.to_path_buf(),
            _fragments: fragments,
        }
    }

    fn file(&self, rel: &str) -> Vec<u8> {
        std::fs::read(self.out.join(rel)).unwrap_or_else(|e| panic!("{rel}: {e}"))
    }
}

#[derive(Deserialize)]
struct Table {
    config: String,
    out: String,
    cases: Vec<Case>,
}

#[derive(Deserialize)]
struct Case {
    name: String,
    request: String,
    #[serde(default)]
    headers: Vec<(String, String)>,
    outcome: String,
    path: Option<String>,
    target: Option<String>,
    ops: Option<Vec<(String, Option<String>)>>,
    fail: Option<u16>,
    then: Option<String>,
}

fn served_file(root: &str, path: &str) -> Option<Vec<u8>> {
    let full = PathBuf::from(format!("{root}{path}"));
    for ext in [".br", ".zst", ".gz", ".etag"] {
        if path
            .strip_suffix(ext)
            .is_some_and(|base| Path::new(&format!("{root}{base}")).is_file())
        {
            return None;
        }
    }
    if full.is_dir() {
        return std::fs::read(full.join("index.html")).ok();
    }
    std::fs::read(full).ok()
}

struct Expected {
    status: u16,
    body: Option<Vec<u8>>,
    ops: bool,
}

fn expected(case: &Case, out: &str, target: &str, method: &str) -> Expected {
    let subst = |s: &str| s.replace("@out@", out);
    let outcome = subst(&case.outcome);
    let mut words = outcome.splitn(3, ' ');
    let (kind, first, second) = (
        words.next().unwrap(),
        words.next().unwrap_or_default(),
        words.next().unwrap_or_default(),
    );
    let request_path = target.split('?').next().unwrap();
    let routed_path = case.path.as_deref().unwrap_or(request_path);
    let known = |status: u16, body: Option<Vec<u8>>| Expected {
        status,
        body,
        ops: true,
    };
    let failed = |status: u16| match case.then.as_deref().map(subst).as_deref() {
        None => known(status, None),
        Some("bare") => known(status, Some(Vec::new())),
        Some(then) => {
            let root = then
                .strip_prefix("files ")
                .expect("an error page from files");
            let page = served_file(root, case.path.as_deref().unwrap_or("/404.html"));
            known(status, Some(page.expect("the error page exists")))
        }
    };
    match kind {
        "none" => known(404, Some(Vec::new())),
        "redirect" => known(first.parse().unwrap(), Some(Vec::new())),
        "respond" => known(first.parse().unwrap(), Some(second.as_bytes().to_vec())),
        "error" => failed(first.parse().unwrap()),
        "proxy" => {
            let target = case.target.as_deref().unwrap_or(target);
            let echoed = format!("{method} {target} HTTP/1.1");
            known(200, Some(echoed.into_bytes()))
        }
        "files" => match case.fail {
            Some(status) => failed(status),
            None => match served_file(first, routed_path) {
                Some(body) => known(200, Some(body)),
                None => Expected {
                    status: 404,
                    body: None,
                    ops: false,
                },
            },
        },
        other => panic!("{}: outcome {other:?}", case.name),
    }
}

fn replay(table: &str) -> usize {
    let routing = fixtures().join("routing");
    let table: Table =
        serde_json::from_str(&std::fs::read_to_string(routing.join(table)).unwrap()).unwrap();
    let out = routing.join(&table.out);
    let api = Origin::answering(|request| ok(request.line()));
    let site = Site::start(&table.config, &out, Some(&api));
    let out = out.display().to_string();

    let mut sent = 0;
    let mut problems = Vec::new();
    for case in &table.cases {
        let (method, url) = case.request.split_once(' ').unwrap();
        let Some(rest) = url.strip_prefix("https://") else {
            continue;
        };
        if case.fail.is_some_and(|status| status != 404) {
            continue;
        }
        let (host, target) = rest.split_at(rest.find('/').unwrap());
        let mut request = format!("{method} {target} HTTP/1.1\r\nHost: {host}\r\n");
        for (name, value) in &case.headers {
            request.push_str(&format!("{name}: {value}\r\n"));
        }
        if method == "POST" {
            request.push_str("Content-Length: 0\r\n");
        }
        request.push_str("\r\n");
        let response = site.proxy.client().roundtrip(&request);
        sent += 1;

        let mut problem = |what: String| problems.push(format!("{}: {what}", case.name));
        let expected = expected(case, &out, target, method);
        if response.status != expected.status {
            problem(format!(
                "status {} instead of {}",
                response.status, expected.status
            ));
            continue;
        }
        if let Some(body) = expected.body.filter(|_| method != "HEAD")
            && response.body != body
        {
            problem(format!(
                "body {:?} instead of {:?}",
                response.text(),
                String::from_utf8_lossy(&body)
            ));
        }
        if let Some(location) = case.outcome.strip_prefix("redirect ")
            && response.header("location") != location.split_once(' ').map(|(_, to)| to)
        {
            problem(format!("location {:?}", response.header("location")));
        }
        let ops = case
            .ops
            .as_deref()
            .filter(|_| expected.ops)
            .unwrap_or_default();
        for (i, (name, want)) in ops.iter().enumerate() {
            let last = ops.iter().rposition(|(n, _)| n.eq_ignore_ascii_case(name));
            if last != Some(i) {
                continue;
            }
            let (want, got) = (want.as_deref(), response.header(name));
            let matches = match (name.eq_ignore_ascii_case("vary"), want, got) {
                (true, Some(want), Some(got)) => got.starts_with(want),
                _ => want == got,
            };
            if !matches {
                problem(format!("{name}: {got:?} instead of {want:?}"));
            }
        }
    }
    assert!(problems.is_empty(), "{problems:#?}");
    sent
}

#[test]
fn the_portfolio_routing_table_holds_through_the_binary() {
    let sent = replay("portfolio.json");
    assert!(sent >= 90, "{sent} cases");
}

#[test]
fn the_heimdall_routing_table_holds_through_the_binary() {
    let sent = replay("heimdall.json");
    assert!(sent >= 20, "{sent} cases");
}

fn heimdall(api: &Origin) -> Site {
    Site::start(
        "heimdall/config.json",
        &fixtures().join("files/heimdall"),
        Some(api),
    )
}

fn get(client: &mut Client, path: &str, fields: &str) -> support::Response {
    client.roundtrip(&format!(
        "GET {path} HTTP/1.1\r\nHost: app.example.com\r\n{fields}\r\n"
    ))
}

#[test]
fn heimdall_serves_its_app_shell_assets_and_api() {
    let api = Origin::answering(|request| ok(&request.head));
    let site = heimdall(&api);
    let mut client = site.proxy.client();
    let index = site.file("index.html");

    for path in ["/", "/settings", "/feeds/42/items?unread=1"] {
        let shell = get(&mut client, path, "");
        assert_eq!(shell.status, 200, "{path}");
        assert_eq!(shell.body, index, "{path}");
        assert_eq!(
            shell.header("content-type"),
            Some("text/html; charset=utf-8")
        );
        assert_eq!(shell.header("cache-control"), Some("no-cache"));
        assert_eq!(shell.header("etag"), Some("\"Vh2c1Qx0aZ3kLm9PqR7sT4uW\""));
        assert_eq!(shell.header("last-modified"), None);
        assert_eq!(shell.header("server"), None);
        assert_eq!(shell.header("x-content-type-options"), Some("nosniff"));
        assert_eq!(shell.header("x-frame-options"), Some("DENY"));
        assert_eq!(shell.header("vary"), Some("Accept-Encoding"));
        assert!(shell.header("date").is_some());
    }

    let etag = String::from_utf8(site.file("index.html.etag")).unwrap();
    let etag = etag.trim();
    assert_eq!(etag.len(), 26);
    let fresh = get(&mut client, "/", &format!("If-None-Match: {etag}\r\n"));
    assert_eq!((fresh.status, fresh.body.len()), (304, 0));
    assert_eq!(fresh.header("etag"), Some(etag));
    assert_eq!(fresh.header("cache-control"), Some("no-cache"));
    let stale = get(&mut client, "/", "If-None-Match: \"another\"\r\n");
    assert_eq!(stale.status, 200);
    let dated = get(
        &mut client,
        "/",
        "If-Modified-Since: Thu, 01 Jan 2099 00:00:00 GMT\r\n",
    );
    assert_eq!(
        dated.status, 200,
        "If-Modified-Since never reaches the file server"
    );

    let br = get(&mut client, "/", "Accept-Encoding: gzip, br\r\n");
    assert_eq!(br.header("content-encoding"), Some("br"));
    assert_eq!(br.body, site.file("index.html.br"));
    let br_etag = String::from_utf8(site.file("index.html.br.etag")).unwrap();
    assert_eq!(br.header("etag"), Some(br_etag.as_str()));
    assert_eq!(br_etag.len(), 26);
    let br_fresh = get(
        &mut client,
        "/",
        &format!("Accept-Encoding: br\r\nIf-None-Match: {br_etag}\r\n"),
    );
    assert_eq!(
        br_fresh.status, 304,
        "heimdall's NixOS test revalidates the br answer"
    );
    let gzip = get(&mut client, "/settings", "Accept-Encoding: gzip\r\n");
    assert_eq!(gzip.header("content-encoding"), Some("gzip"));
    assert_eq!(gzip.body, site.file("index.html.gz"));

    let asset = "/_app/immutable/entry/app.Bk3d9f.js";
    let js = get(&mut client, asset, "Accept-Encoding: br\r\n");
    assert_eq!(js.status, 200);
    assert_eq!(
        js.header("cache-control"),
        Some("public, max-age=31536000, immutable")
    );
    assert_eq!(js.header("content-encoding"), Some("br"));
    assert_eq!(js.body, site.file("_app/immutable/entry/app.Bk3d9f.js.br"));
    let missing = get(&mut client, "/_app/immutable/entry/gone.js", "");
    assert_eq!((missing.status, missing.body.len()), (404, 0));
    assert_eq!(
        missing.header("x-frame-options"),
        Some("DENY"),
        "site headers on errors"
    );

    for sidecar in [
        "/index.html.etag",
        "/index.html.br",
        "/sw.js.etag",
        &format!("{asset}.br"),
    ] {
        assert_eq!(get(&mut client, sidecar, "").status, 404, "{sidecar}");
    }

    let post = client
        .roundtrip("POST /sw.js HTTP/1.1\r\nHost: app.example.com\r\nContent-Length: 2\r\n\r\nhi");
    assert_eq!(post.status, 405);
    assert_eq!(post.header("allow"), Some("GET, HEAD"));

    let head = client.roundtrip("HEAD /sw.js HTTP/1.1\r\nHost: app.example.com\r\n\r\n");
    assert_eq!(head.status, 200);
    assert_eq!(
        head.header("content-length"),
        Some(site.file("sw.js").len().to_string().as_str())
    );

    let api_call = get(
        &mut client,
        "/api/sync?since=5",
        "If-Modified-Since: Thu, 01 Jan 2099 00:00:00 GMT\r\n",
    );
    assert_eq!(api_call.status, 200);
    let seen = api_call.text();
    assert_eq!(seen.lines().next(), Some("GET /api/sync?since=5 HTTP/1.1"));
    assert_eq!(support::header(&seen, "host"), Some("app.example.com"));
    assert_eq!(support::header(&seen, "x-forwarded-proto"), Some("http"));
    assert!(support::header(&seen, "if-modified-since").is_some());
    assert_eq!(
        api_call.header("cache-control"),
        None,
        "the API sets its own caching"
    );
    assert_eq!(api_call.header("x-frame-options"), Some("DENY"));
    assert_eq!(api.connections(), 1);
}

#[test]
fn heimdall_event_stream_is_not_buffered_or_compressed() {
    const EVENT: &str = "event: ping\ndata: 1\n\n";
    let api = Origin::start(|stream, _| {
        let mut conn = Client::over(stream);
        conn.request().unwrap();
        conn.send(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-store\r\nTransfer-Encoding: chunked\r\n\r\n")
            .unwrap();
        conn.send(format!("{:x}\r\n{EVENT}\r\n", EVENT.len()).as_bytes())
            .unwrap();
        conn.closed();
    });
    let site = heimdall(&api);
    let mut client = site.proxy.client();
    client
        .send(b"GET /api/live HTTP/1.1\r\nHost: app.example.com\r\nAccept: text/event-stream\r\nAccept-Encoding: gzip, br, zstd\r\n\r\n")
        .unwrap();
    let head = client.head().unwrap();
    assert!(head.starts_with("HTTP/1.1 200 OK\r\n"), "{head}");
    assert_eq!(support::header(&head, "content-encoding"), None);
    assert_eq!(support::header(&head, "cache-control"), Some("no-store"));
    let size = client.head_line();
    assert_eq!(usize::from_str_radix(size.trim(), 16), Ok(EVENT.len()));
    assert_eq!(client.bytes(EVENT.len()), EVENT.as_bytes());
}

#[test]
fn portfolio_pages_are_negotiated_compressed_and_varied() {
    let routing = fixtures().join("routing");
    let out = routing.join("portfolio/out");
    let site = Site::start("portfolio/config.json", &out, None);
    let mut client = site.proxy.client();
    let home = |fields: &str| format!("GET / HTTP/1.1\r\nHost: example.org\r\n{fields}\r\n");

    let plain = client.roundtrip(&home(""));
    assert_eq!(plain.status, 200);
    assert_eq!(plain.body, site.file("site/e0/main/en/index.html"));
    assert_eq!(
        plain.header("content-type"),
        Some("text/html; charset=utf-8")
    );
    assert_eq!(plain.header("cache-control"), Some("private, no-cache"));
    assert_eq!(
        plain.header("vary"),
        Some("Cookie, Accept-Language, User-Agent, Accept, Accept-Encoding"),
        "the sidecar's Accept-Encoding joins the Vary the route set"
    );
    assert_eq!(plain.header("server"), None);
    assert_eq!(plain.header("last-modified"), None);

    let br = client.roundtrip(&home("Accept-Encoding: br, zstd, gzip\r\n"));
    assert_eq!(br.header("content-encoding"), Some("br"));
    assert_eq!(br.body, site.file("site/e0/main/en/index.html.br"));

    let pt = client.roundtrip(&home("Cookie: portfolio_lang=pt\r\n"));
    assert_eq!(pt.body, site.file("site/e0/main/pt/index.html"));

    let card = client.roundtrip(&home("User-Agent: curl/8.5.0\r\n"));
    assert_eq!(card.body, site.file("site/e0/main/en/_curl.txt"));
    assert_eq!(
        card.header("content-type"),
        Some("text/plain; charset=utf-8")
    );

    let missing = client.roundtrip("GET /nowhere HTTP/1.1\r\nHost: example.org\r\n\r\n");
    assert_eq!(missing.status, 404);
    assert_eq!(missing.body, site.file("site/e0/main/en/404.html"));
    assert_eq!(
        missing.header("content-type"),
        Some("text/html; charset=utf-8")
    );
    assert_eq!(
        missing.header("etag"),
        None,
        "an error page has no validator"
    );

    let slash = client.roundtrip("GET /blog/hello/?a=1&b=2 HTTP/1.1\r\nHost: example.org\r\n\r\n");
    assert_eq!(
        (slash.status, slash.header("location")),
        (301, Some("/blog/hello?a=1&b=2"))
    );
    assert_eq!(slash.header("content-length"), Some("0"));

    let blog = client.roundtrip("GET /hello HTTP/1.1\r\nHost: blog.example.org\r\n\r\n");
    assert_eq!(blog.body, site.file("site/e0/blog/en/hello/index.html"));
}

#[test]
fn a_large_page_is_compressed_on_the_fly_and_a_large_file_is_sent_whole() {
    let dir = tempfile::tempdir().unwrap();
    let page: String = (0..4000)
        .map(|i| format!("<p>paragraph {i}</p>\n"))
        .collect();
    std::fs::write(dir.path().join("page.html"), &page).unwrap();
    let blob = support::payload(3 << 20);
    std::fs::write(dir.path().join("blob.bin"), &blob).unwrap();
    let proxy = Proxy::start(support::site(serde_json::json!([
        { "encode": ["zstd", "gzip"] },
        { "files": { "root": dir.path() } },
    ])));
    let mut client = proxy.client();

    let gzip =
        client.roundtrip("GET /page.html HTTP/1.1\r\nHost: test\r\nAccept-Encoding: gzip\r\n\r\n");
    assert_eq!(gzip.header("content-encoding"), Some("gzip"));
    assert_eq!(gzip.header("vary"), Some("Accept-Encoding"));
    assert!(
        gzip.body.len() < page.len() / 4,
        "{} bytes",
        gzip.body.len()
    );
    let mut decoded = String::new();
    std::io::Read::read_to_string(
        &mut flate2::read::GzDecoder::new(&gzip.body[..]),
        &mut decoded,
    )
    .unwrap();
    assert_eq!(decoded, page);

    let zstd = client
        .roundtrip("GET /page.html HTTP/1.1\r\nHost: test\r\nAccept-Encoding: gzip, zstd\r\n\r\n");
    assert_eq!(
        zstd.header("content-encoding"),
        Some("zstd"),
        "the route's order decides"
    );
    assert_eq!(zstd::decode_all(&zstd.body[..]).unwrap(), page.as_bytes());

    let whole = client.get("/blob.bin");
    assert_eq!(
        whole.header("content-length"),
        Some(blob.len().to_string().as_str())
    );
    assert_eq!(support::sha256(&whole.body), support::sha256(&blob));
    let range = client
        .roundtrip("GET /blob.bin HTTP/1.1\r\nHost: test\r\nRange: bytes=1048570-2097160\r\n\r\n");
    assert_eq!(range.status, 206);
    assert_eq!(
        range.header("content-range"),
        Some(format!("bytes 1048570-2097160/{}", blob.len()).as_str())
    );
    assert_eq!(range.body, &blob[1048570..=2097160]);
    assert_eq!(
        client.get("/page.html").text(),
        page,
        "the connection outlives a sendfile"
    );
}

/// The bytes of a file are read to where the TLS records are sealed, and the head goes into the
/// first of them.
#[test]
fn a_file_arrives_whole_over_tls_at_every_length_and_with_every_head() {
    const RECORD: usize = 16 * 1024;
    let dir = tempfile::tempdir().unwrap();
    let blob = support::payload(1 << 20);
    std::fs::write(dir.path().join("blob.bin"), &blob).unwrap();
    std::fs::write(dir.path().join("empty.bin"), b"").unwrap();
    let mut routes = Vec::new();
    for long in [RECORD - 200, RECORD, RECORD + 200] {
        routes.push(serde_json::json!({
            "when": { "query": { "head": long.to_string() } },
            "headers": { "X-Long": "x".repeat(long) },
        }));
    }
    routes.push(serde_json::json!({ "files": { "root": dir.path() } }));
    let port = support::Reserved::new();
    let mut sites = support::site(routes.into());
    sites[0]["hosts"] = serde_json::json!(["test.example"]);
    sites[0]["tls"] = serde_json::json!({
        "cert": "/nonexistent/fullchain.pem",
        "key": "/nonexistent/key.pem",
        "redirectHttp": false,
        "http3": false,
    });
    let _proxy = Proxy::start_with(
        sites,
        serde_json::json!({ "listen": { "http": [], "https": [port.addr] } }),
    );
    let io = TlsStream::connect_blocking(port.addr, "test.example", &[b"http/1.1"]);
    let mut io = std::io::BufReader::new(io);
    let mut get = |target: &str, range: &str| {
        let request = format!("GET {target} HTTP/1.1\r\nHost: test.example\r\n{range}\r\n");
        io.get_mut().write_all(request.as_bytes()).unwrap();
        let (mut length, mut line) = (0, String::new());
        while line != "\r\n" {
            line.clear();
            io.read_line(&mut line).unwrap();
            if let Some(value) = line.strip_prefix("content-length: ") {
                length = value.trim_end().parse().unwrap();
            }
        }
        let mut body = vec![0; length];
        io.read_exact(&mut body).unwrap();
        body
    };

    assert_eq!(get("/empty.bin", ""), b"");
    assert!(get("/blob.bin", "") == blob);
    let around = |at: usize| at - 1..=at + 1;
    let lengths = [2, RECORD - 300, RECORD, 4 * RECORD - 300, 4 * RECORD].map(around);
    for head in ["", "?head=16184", "?head=16384", "?head=16584"] {
        for length in lengths.iter().cloned().flatten() {
            let range = format!("Range: bytes=70-{}\r\n", 70 + length - 1);
            let body = get(&format!("/blob.bin{head}"), &range);
            assert!(
                body == blob[70..70 + length],
                "{length} bytes after {head:?}"
            );
        }
    }
}

#[test]
fn a_compressed_body_reaches_the_client_while_the_origin_waits() {
    type Decode = Box<dyn FnMut(&[u8]) -> Vec<u8>>;
    let gzip = || -> Decode {
        let mut decoder = flate2::write::GzDecoder::new(Vec::new());
        Box::new(move |data| {
            decoder.write_all(data).unwrap();
            decoder.flush().unwrap();
            decoder.get_ref().clone()
        })
    };
    let zstd = || -> Decode {
        let mut decoder = zstd::stream::write::Decoder::new(Vec::new()).unwrap();
        Box::new(move |data| {
            decoder.write_all(data).unwrap();
            decoder.flush().unwrap();
            decoder.get_ref().clone()
        })
    };
    let noise = support::payload(300 << 10);
    let parts = [
        b"<p>a line of text</p>".to_vec(),
        noise[..40 << 10].to_vec(),
        b"<p>another line of text</p>".repeat(10_000),
        noise,
        b"<p>the end</p>".to_vec(),
    ];
    let (go, next) = mpsc::channel::<Vec<u8>>();
    let next = Mutex::new(next);
    let origin = Origin::start(move |stream, _| {
        let mut conn = Client::over(stream);
        while conn.request().is_some() {
            conn.send(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nTransfer-Encoding: chunked\r\n\r\n",
            )
            .unwrap();
            loop {
                let part = next.lock().unwrap().recv().unwrap_or_default();
                let mut chunk = format!("{:x}\r\n", part.len()).into_bytes();
                chunk.extend_from_slice(&part);
                chunk.extend_from_slice(b"\r\n");
                conn.send(&chunk).unwrap();
                if part.is_empty() {
                    break;
                }
            }
        }
    });
    let proxy = Proxy::start(support::site(serde_json::json!([
        { "encode": ["zstd", "gzip"] },
        { "proxy": origin.url() },
    ])));
    for (coding, mut decode) in [("gzip", gzip()), ("zstd", zstd())] {
        let mut client = proxy.client();
        client
            .send(
                format!("GET / HTTP/1.1\r\nHost: test\r\nAccept-Encoding: {coding}\r\n\r\n")
                    .as_bytes(),
            )
            .unwrap();
        let mut chunk = |client: &mut Client| {
            let size = usize::from_str_radix(client.head_line().trim(), 16).unwrap();
            let data = client.bytes(size + 2);
            (size, decode(&data[..size]))
        };
        let mut sent = Vec::new();
        for (i, part) in parts.iter().enumerate() {
            go.send(part.clone()).unwrap();
            sent.extend_from_slice(part);
            if i == 0 {
                let head = client.head().unwrap();
                assert_eq!(support::header(&head, "content-encoding"), Some(coding));
            }
            while chunk(&mut client).1.len() < sent.len() {}
        }
        go.send(Vec::new()).unwrap();
        let received = loop {
            if let (0, received) = chunk(&mut client) {
                break received;
            }
        };
        assert!(received == sent, "{coding}: the body arrives unchanged");
    }
}

fn page_routes(dir: &Path, origin: &Origin) -> Value {
    serde_json::json!([
        { "encode": ["gzip"] },
        { "when": { "path": "/page" }, "proxy": origin.url() },
        { "files": { "root": dir } },
    ])
}

fn page_origin(page: &'static str) -> Origin {
    Origin::answering(move |request| {
        if request.header("if-none-match") == Some("\"v1\"") {
            return b"HTTP/1.1 304 Not Modified\r\nETag: \"v1\"\r\n\r\n".to_vec();
        }
        let mut response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nETag: \"v1\"\r\n\r\n",
            page.len()
        )
        .into_bytes();
        if request.line().starts_with("GET ") {
            response.extend_from_slice(page.as_bytes());
        }
        response
    })
}

const PAGE: &str = "<p>a paragraph that is long enough to be worth compressing</p>\n\
    <p>a paragraph that is long enough to be worth compressing</p>\n\
    <p>a paragraph that is long enough to be worth compressing</p>\n\
    <p>a paragraph that is long enough to be worth compressing</p>\n\
    <p>a paragraph that is long enough to be worth compressing</p>\n\
    <p>a paragraph that is long enough to be worth compressing</p>\n\
    <p>a paragraph that is long enough to be worth compressing</p>\n\
    <p>a paragraph that is long enough to be worth compressing</p>\n\
    <p>a paragraph that is long enough to be worth compressing</p>\n\
    <p>a paragraph that is long enough to be worth compressing</p>\n";

fn representation(response: &support::Response) -> [(&'static str, Option<&str>); 4] {
    ["content-encoding", "etag", "vary", "accept-ranges"].map(|name| (name, response.header(name)))
}

#[test]
fn a_head_gets_the_compression_fields_of_its_get_from_a_file_and_from_an_origin() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("page.html"), PAGE).unwrap();
    let origin = page_origin(PAGE);
    let proxy = Proxy::start(support::site(page_routes(dir.path(), &origin)));
    let mut client = proxy.client();
    for path in ["/page", "/page.html"] {
        for accept in ["Accept-Encoding: gzip\r\n", ""] {
            let request = format!("{path} HTTP/1.1\r\nHost: test\r\n{accept}\r\n");
            let get = client.roundtrip(&format!("GET {request}"));
            let head = client.roundtrip(&format!("HEAD {request}"));
            assert_eq!((get.status, head.status), (200, 200), "{path}");
            assert_eq!(
                representation(&head),
                representation(&get),
                "RFC 9110 §9.3.2: a HEAD of {path} gets the fields of its GET ({accept:?})"
            );
        }
    }
}

#[test]
fn a_304_names_the_compressed_representation_it_revalidates() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("page.html"), PAGE).unwrap();
    let origin = page_origin(PAGE);
    let proxy = Proxy::start(support::site(page_routes(dir.path(), &origin)));
    let mut client = proxy.client();
    for path in ["/page", "/page.html"] {
        let gzip = format!("GET {path} HTTP/1.1\r\nHost: test\r\nAccept-Encoding: gzip\r\n");
        let get = client.roundtrip(&format!("{gzip}\r\n"));
        assert_eq!(get.header("content-encoding"), Some("gzip"), "{path}");
        let etag = get.header("etag").expect("a validator").to_owned();
        let revalidated = client.roundtrip(&format!("{gzip}If-None-Match: {etag}\r\n\r\n"));
        assert_eq!(revalidated.status, 304, "{path}: {}", revalidated.head);
        assert_eq!(
            (revalidated.header("etag"), revalidated.header("vary")),
            (Some(etag.as_str()), Some("Accept-Encoding")),
            "RFC 9110 §15.4.5: the 304 for {path} carries the ETag and Vary of its 200: {}",
            revalidated.head
        );
    }
}
