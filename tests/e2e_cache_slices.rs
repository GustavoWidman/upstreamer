//! Files that a cached step asks for and stores in slices (`proxy.cache.slice`): what of them
//! reaches the client, what the origin is asked for, and what a file that changes does.

mod support;

use serde_json::{Value, json};
use std::io::Read;
use std::ops::Range;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::SeqCst};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use support::clients::{H2, H3, h1_tls_get, reserve_udp};
use support::{Client, Origin, Proxy, Request, eventually, header};

const HOST: &str = "slices.test";
const SLICE: usize = 64 * 1024;
/// More than one response may take of the cache, and no multiple of a slice.
const LONG: usize = 1_000_001;

/// The bytes of a file of `len` bytes in one of its versions. No eight of them in a row are in
/// another version, or in another place of this one.
fn content(version: u64, len: usize) -> Vec<u8> {
    let words = (0..len.div_ceil(8) as u64).map(|i| (version << 40 | i).to_be_bytes());
    let mut bytes = words.collect::<Vec<_>>().concat();
    bytes.truncate(len);
    bytes
}

/// An origin with a file of `len` bytes at each `/<len>/<kind>`. One whose kind starts with
/// `changing` is another once its first slice was asked for.
struct Files {
    origin: Origin,
    /// The Range of each request, or its method and what else it asked.
    asked: Arc<Mutex<Vec<String>>>,
    version: Arc<AtomicU64>,
    down: Arc<AtomicBool>,
    /// Held, it keeps the origin from answering a request for the slice 3.
    gate: Arc<Mutex<()>>,
}

impl Files {
    fn new(lines: &'static str) -> Files {
        let asked = Arc::new(Mutex::new(Vec::new()));
        let version = Arc::new(AtomicU64::new(1));
        let down = Arc::new(AtomicBool::new(false));
        let gate = Arc::new(Mutex::new(()));
        let origin = Origin::answering({
            let (asked, version, down) = (asked.clone(), version.clone(), down.clone());
            let gate = gate.clone();
            move |request: &Request| {
                let range = request.header("range").unwrap_or("whole");
                let condition = request.header("if-none-match");
                let line = condition.map_or(range.to_owned(), |tag| format!("{range} {tag}"));
                asked.lock().unwrap().push(line);
                let _open = (range == slice(3)).then(|| gate.lock().unwrap());
                if down.load(SeqCst) {
                    return b"HTTP/1.1 503 Down\r\nContent-Length: 0\r\n\r\n".to_vec();
                }
                let answer = answer(request, version.load(SeqCst), lines);
                if request.line().contains("/changing") && range == slice(0) {
                    version.fetch_add(1, SeqCst);
                }
                answer
            }
        });
        Files {
            origin,
            asked,
            version,
            down,
            gate,
        }
    }

    fn lasting() -> Files {
        Files::new("Cache-Control: max-age=600")
    }

    fn step(&self) -> Value {
        json!({ "proxy": {
            "to": self.origin.url(),
            "cache": { "slice": "64KiB", "statusHeader": true },
        } })
    }

    fn proxy(&self) -> Proxy {
        let top = json!({ "cache": { "size": "64MiB", "maxObject": "256KiB" } });
        Proxy::start_with(support::site(json!([self.step()])), top)
    }

    /// What was asked since the last call.
    fn asked(&self) -> Vec<String> {
        std::mem::take(&mut *self.asked.lock().unwrap())
    }

    /// Has `client` ask for a file, and does `then` before the origin answers for the slice 3.
    fn meanwhile<T: Send>(&self, client: impl FnOnce() -> T + Send, then: impl FnOnce()) -> T {
        let shut = self.gate.lock().unwrap();
        std::thread::scope(|scope| {
            let client = scope.spawn(client);
            let asked = || self.asked.lock().unwrap().contains(&slice(3));
            eventually("the client waits for the slice", asked);
            then();
            drop(shut);
            client.join().unwrap()
        })
    }

    fn change(&self) -> u64 {
        self.version.fetch_add(1, SeqCst) + 1
    }
}

/// The answer to a request for `/<len>/<kind>`, of an origin that knows ranges.
fn answer(request: &Request, version: u64, lines: &str) -> Vec<u8> {
    let mut path = request.line().split(' ').nth(1).unwrap().split('/').skip(1);
    let len: usize = path.next().unwrap().parse().unwrap();
    let kind = path.next().unwrap_or_default();
    let etag = match kind {
        "weak" => format!("ETag: W/\"{version}\"\r\n"),
        "untagged" => String::new(),
        _ => format!("ETag: \"{version}\"\r\n"),
    };
    let head = |status: &str, more: &str, len: usize| {
        format!("HTTP/1.1 {status}\r\n{lines}\r\n{etag}{more}Content-Length: {len}\r\n\r\n")
            .into_bytes()
    };
    if request.line().starts_with("POST") {
        return head("200 OK", "", 0);
    }
    let tag = format!("\"{version}\"");
    if request.header("if-none-match") == Some(&tag) {
        return format!("HTTP/1.1 304 Not Modified\r\n{lines}\r\n{etag}\r\n").into_bytes();
    }
    let whole = content(version, len);
    let range = request.header("range").filter(|_| kind != "whole");
    let Some(range) = range.map(|range| bytes_of(range, len)) else {
        return [head("200 OK", "", len), whole].concat();
    };
    if range.start >= len {
        let more = format!("Content-Range: bytes */{len}\r\n");
        return head("416 Range Not Satisfiable", &more, 0);
    }
    let range = match kind {
        "less" => range.start..range.start + range.len().div_ceil(2),
        _ => range,
    };
    let total = match kind {
        "endless" => "*".to_owned(),
        _ => len.to_string(),
    };
    let more = format!(
        "Content-Range: bytes {}-{}/{total}\r\n",
        range.start,
        range.end - 1
    );
    let head = head("206 Partial Content", &more, range.len());
    [head, whole[range].to_vec()].concat()
}

/// The bytes that `bytes=a-b`, `bytes=a-` or `bytes=-n` is of a file.
fn bytes_of(range: &str, len: usize) -> Range<usize> {
    let (first, last) = range
        .strip_prefix("bytes=")
        .unwrap()
        .split_once('-')
        .unwrap();
    match (first.parse::<usize>(), last.parse::<usize>()) {
        (Ok(first), Ok(last)) => first..(last + 1).min(len),
        (Ok(first), Err(_)) => first..len,
        (Err(_), last) => len.saturating_sub(last.unwrap())..len,
    }
}

/// The range that a request for the slice `index` of a file of [`LONG`] bytes has. How long the file
/// is comes with its first slice, and no range goes past the end from then on.
fn slice(index: usize) -> String {
    let last = ((index + 1) * SLICE).min(LONG) - 1;
    format!("bytes={}-{last}", index * SLICE)
}

/// A response, whose body may have been cut.
struct Got {
    status: u16,
    head: String,
    body: Vec<u8>,
    cut: bool,
}

impl Got {
    fn header(&self, name: &str) -> Option<&str> {
        header(&self.head, name)
    }

    fn cache(&self) -> &str {
        self.header("cache-status").unwrap()
    }
}

/// One request on a connection of its own, over HTTP/1.1.
fn ask(proxy: &Proxy, method: &str, path: &str, lines: &str) -> Got {
    let mut client = proxy.client();
    let request =
        format!("{method} {path} HTTP/1.1\r\nHost: test\r\nConnection: close\r\n{lines}\r\n");
    client.send(request.as_bytes()).unwrap();
    let head = client.head().expect("a response");
    let body = client.rest();
    let status = head.split(' ').nth(1).unwrap().parse().unwrap();
    let len = header(&head, "content-length").and_then(|len| len.parse().ok());
    let bodiless = method == "HEAD" || status == 304;
    Got {
        status,
        cut: !bodiless && len != Some(body.len()),
        head,
        body,
    }
}

fn get(proxy: &Proxy, path: &str, lines: &str) -> Got {
    ask(proxy, "GET", path, lines)
}

#[track_caller]
fn whole(got: &Got, version: u64, len: usize) {
    assert_eq!((got.status, got.cut), (200, false), "{}", got.head);
    assert!(got.body == content(version, len), "{}", got.head);
    assert_eq!(got.header("content-range"), None);
    let etag = format!("\"{version}\"");
    assert_eq!(got.header("etag"), Some(&*etag));
}

#[track_caller]
fn part(got: &Got, version: u64, len: usize, range: Range<usize>) {
    assert_eq!((got.status, got.cut), (206, false), "{}", got.head);
    let expected = format!("bytes {}-{}/{len}", range.start, range.end - 1);
    assert_eq!(got.header("content-range"), Some(&*expected));
    assert!(got.body == content(version, len)[range], "{expected}");
}

#[test]
fn a_file_is_asked_for_and_stored_in_slices() {
    let files = Files::lasting();
    let proxy = files.proxy();
    let path = format!("/{LONG}/a");
    let first = get(&proxy, &path, "");
    whole(&first, 1, LONG);
    assert!(
        first.cache().contains("fwd=uri-miss; stored; ttl=600"),
        "{}",
        first.cache()
    );
    let slices: Vec<_> = (0..LONG.div_ceil(SLICE)).map(slice).collect();
    assert_eq!(files.asked(), slices);

    for _ in 0..4 {
        let hit = get(&proxy, &path, "");
        whole(&hit, 1, LONG);
        assert!(hit.cache().contains("; hit; "), "{}", hit.cache());
        assert!(hit.header("age").is_some());
    }
    let head = ask(&proxy, "HEAD", &path, "");
    assert_eq!(head.header("content-length"), Some(&*LONG.to_string()));
    for (lines, status) in [
        ("If-None-Match: \"1\"\r\n", 304),
        ("If-None-Match: \"0\"\r\n", 200),
        ("Range: bytes=2000000-\r\n", 416),
        ("If-Range: \"0\"\r\nRange: bytes=5-6\r\n", 200),
        ("If-Range: \"1\"\r\nRange: bytes=5-6\r\n", 206),
    ] {
        let got = get(&proxy, &path, lines);
        assert_eq!((got.status, got.cut), (status, false), "{lines}");
    }
    for range in [
        0..1,
        65_535..65_537,
        65_536..131_072,
        300_000..999_999,
        1_000_000..LONG,
    ] {
        let lines = format!("Range: bytes={}-{}\r\n", range.start, range.end - 1);
        part(&get(&proxy, &path, &lines), 1, LONG, range);
    }
    part(
        &get(&proxy, &path, "Range: bytes=-7\r\n"),
        1,
        LONG,
        LONG - 7..LONG,
    );
    assert_eq!(files.asked(), [""; 0]);
}

#[test]
fn a_range_asks_for_the_slices_it_is_in_and_no_more() {
    let files = Files::lasting();
    let proxy = files.proxy();
    let path = format!("/{LONG}/a");
    let range = |range: Range<usize>| {
        let lines = format!("Range: bytes={}-{}\r\n", range.start, range.end - 1);
        let got = get(&proxy, &path, &lines);
        part(&got, 1, LONG, range);
        got.cache().to_owned()
    };
    let status = range(200_000..200_010);
    assert!(status.contains("fwd=uri-miss; stored"), "{status}");
    assert_eq!(files.asked(), [slice(3)]);
    // The rest of the slice is stored after the client has its part.
    let hit = || range(196_608..262_144).contains("; hit; ");
    eventually("the slice is stored", hit);
    files.asked();
    let status = range(262_143..262_145);
    assert!(status.contains("; hit; "), "of the first bytes: {status}");
    assert_eq!(files.asked(), [slice(4)]);
    let status = range(0..10);
    assert!(status.contains("fwd=partial; ttl="), "{status}");
    assert_eq!(files.asked(), [slice(0)]);
    // How long the file is comes with the first slice.
    let other = format!("/{LONG}/b");
    let got = get(&proxy, &other, "Range: bytes=-10\r\n");
    part(&got, 1, LONG, LONG - 10..LONG);
    assert_eq!(files.asked(), [slice(0), slice(15)]);
    eventually("the file is whole", || {
        whole(&get(&proxy, &path, ""), 1, LONG);
        files.asked().is_empty()
    });
}

#[test]
fn a_file_of_one_slice_is_a_response_like_any_other() {
    let files = Files::lasting();
    let proxy = files.proxy();
    for len in [1, SLICE - 1, SLICE] {
        let path = format!("/{len}/a");
        let first = get(&proxy, &path, "Range: bytes=0-0\r\n");
        part(&first, 1, len, 0..1);
        assert!(first.cache().contains("; stored; "), "{}", first.cache());
        eventually("it is stored", || {
            get(&proxy, &path, "").cache().contains("; hit; ")
        });
        whole(&get(&proxy, &path, ""), 1, len);
        let path = format!("/{len}/b");
        whole(&get(&proxy, &path, ""), 1, len);
        assert_eq!(files.asked().len(), 2 + usize::from(false), "{len}");
    }
    let past = get(&proxy, "/10/c", "Range: bytes=10-\r\n");
    assert_eq!((past.status, past.cut), (416, false));
    assert_eq!(past.header("content-range"), Some("bytes */10"));
    let none = get(&proxy, "/10/d", "If-None-Match: \"1\"\r\n");
    assert_eq!((none.status, none.cut), (304, false));
    eventually("it is stored", || {
        get(&proxy, "/10/d", "").cache().contains("; hit; ")
    });
}

#[tokio::test(flavor = "multi_thread")]
async fn slices_come_whole_over_every_protocol() {
    let files = Files::lasting();
    let port = reserve_udp();
    let sites = json!([{
        "name": HOST,
        "hosts": [HOST],
        "listen": [port.addr],
        "tls": {
            "cert": "/nonexistent/slices.crt",
            "key": "/nonexistent/slices.key",
            "redirectHttp": false,
            "http3": true,
        },
        "routes": [files.step()],
    }]);
    let _proxy = Proxy::start(sites);
    let mut h2 = H2::connect(port.addr, HOST).await.unwrap();
    let mut h3 = H3::connect(port.addr, HOST).await.unwrap();
    let slices: Vec<_> = (0..16).map(slice).collect();
    // The first of each two asks the origin, the second the store.
    for i in 0..6 {
        let path = format!("/{LONG}/{}", i / 2);
        let body = match i / 2 {
            0 => h1_tls_get(port.addr, HOST, &path).unwrap().body,
            1 => h2.get(&path).await.unwrap().body,
            _ => h3.get(&path).await.unwrap().body,
        };
        assert!(body == content(1, LONG), "{i}");
        let asked = if i % 2 == 0 { &*slices } else { &[] };
        assert_eq!(files.asked(), asked, "{i}");
    }
    for range in [70_000..70_001, 131_000..400_000] {
        let lines = format!("bytes={}-{}", range.start, range.end - 1);
        let request = |uri: String| {
            let request = http::Request::get(uri).header("range", &lines);
            request.body(()).unwrap()
        };
        let path = format!("/{LONG}/{}", range.start);
        let replies = [
            h2.fetch(request(h2.uri(&path))).await.unwrap(),
            h3.fetch(request(h3.uri(&path))).await.unwrap(),
        ];
        for reply in replies {
            assert_eq!(reply.status, 206);
            assert!(reply.body == content(1, LONG)[range.clone()]);
        }
    }
}

#[test]
fn a_slice_is_asked_for_once_for_all_that_need_it() {
    let files = Files::lasting();
    let proxy = files.proxy();
    let path = format!("/{LONG}/a");
    std::thread::scope(|scope| {
        for i in 0..12 {
            let (proxy, path) = (&proxy, &path);
            scope.spawn(move || match i % 2 {
                0 => whole(&get(proxy, path, ""), 1, LONG),
                _ => {
                    let lines = format!("Range: bytes={}-\r\n", i * 70_000);
                    part(&get(proxy, path, &lines), 1, LONG, i * 70_000..LONG);
                }
            });
        }
    });
    let mut asked = files.asked();
    asked.sort();
    let all = asked.len();
    asked.dedup();
    assert_eq!(asked.len(), LONG.div_ceil(SLICE));
    // The file itself may be found out about by more than one: of those one asks and the others wait.
    assert!(all <= asked.len() + 1, "{all}");
}

/// What a client gets is of one version, or it is cut: the bytes of two are never put together.
#[test]
fn a_file_that_changes_is_never_sent_mixed() {
    let files = Files::lasting();
    let proxy = files.proxy();
    let path = format!("/{LONG}/a");
    part(&get(&proxy, &path, "Range: bytes=0-9\r\n"), 1, LONG, 0..10);
    eventually("the slice is stored", || {
        get(&proxy, &path, "Range: bytes=0-9\r\n")
            .cache()
            .contains("; hit; ")
    });
    let new = files.change();
    // The first slice is of the version before, and the rest cannot be had any more.
    let got = get(&proxy, &path, "");
    assert!(got.cut && got.status == 200);
    assert!(content(1, LONG).starts_with(&got.body) && got.body.len() <= SLICE);
    files.asked();
    let range = "Range: bytes=500000-500009\r\n";
    part(&get(&proxy, &path, range), new, LONG, 500_000..500_010);
    whole(&get(&proxy, &path, ""), new, LONG);
    // As they came for a while, since it was another file so soon.
    assert_eq!(files.asked(), ["bytes=500000-500009", "whole"]);

    // Found out before the head is sent, so nobody is cut.
    let path = format!("/{LONG}/b");
    part(
        &get(&proxy, &path, "Range: bytes=0-9\r\n"),
        new,
        LONG,
        0..10,
    );
    let newer = files.change();
    part(&get(&proxy, &path, range), newer, LONG, 500_000..500_010);
    whole(&get(&proxy, &path, ""), newer, LONG);
}

/// A file that is another by the end of the first response with it: origins that do not agree on the
/// ETag look the same. The next responses are whole, at the price of asking for each.
#[test]
fn a_file_that_origins_disagree_on_is_not_cut_again() {
    let files = Files::lasting();
    let proxy = files.proxy();
    let path = format!("/{LONG}/a");
    let got = files.meanwhile(|| get(&proxy, &path, ""), || assert_eq!(files.change(), 2));
    assert!(got.cut && got.status == 200);
    assert!(content(1, LONG).starts_with(&got.body) && got.body.len() <= 3 * SLICE);
    files.asked();
    for _ in 0..3 {
        whole(&get(&proxy, &path, ""), 2, LONG);
        assert_eq!(files.asked(), ["whole"]);
    }
}

#[test]
fn a_reload_does_not_cut_a_response() {
    let files = Files::lasting();
    let proxy = files.proxy();
    let path = format!("/{LONG}/a");
    let reload = |routes: Value| {
        proxy.rewrite(support::site(routes));
        proxy.reload();
    };
    let gone = || reload(json!([{ "respond": { "status": 204 } }]));
    whole(&files.meanwhile(|| get(&proxy, &path, ""), gone), 1, LONG);
    assert_eq!(get(&proxy, &path, "").status, 204);
}

/// Many clients, a file that changes all the time, slices that are evicted.
#[test]
fn whatever_comes_is_of_one_version() {
    let files = Files::new("Cache-Control: max-age=1");
    let top = json!({ "cache": { "size": "8MiB", "maxObject": "64KiB" } });
    let proxy = Proxy::start_with(support::site(json!([files.step()])), top);
    let done = AtomicBool::new(false);
    let counts = [const { AtomicU64::new(0) }; 2];
    std::thread::scope(|scope| {
        for thread in 0..6u64 {
            let (proxy, counts, done) = (&proxy, &counts, &done);
            scope.spawn(move || {
                let mut random = thread + 1;
                let mut next = |below: usize| {
                    random = random
                        .wrapping_mul(6_364_136_223_846_793_005)
                        .wrapping_add(1);
                    (random >> 33) as usize % below
                };
                while !done.load(SeqCst) {
                    let path = format!("/{LONG}/{}", next(12));
                    let start = next(LONG);
                    let range = match next(3) {
                        0 => 0..LONG,
                        1 => start..LONG,
                        _ => start..(start + 1 + next(200_000)).min(LONG),
                    };
                    let lines = match range.len() == LONG {
                        true => String::new(),
                        false => format!("Range: bytes={}-{}\r\n", range.start, range.end - 1),
                    };
                    let got = get(proxy, &path, &lines);
                    let version = got
                        .header("etag")
                        .unwrap()
                        .trim_matches('"')
                        .parse()
                        .unwrap();
                    let expected = &content(version, LONG)[range];
                    assert!(
                        expected.starts_with(&got.body),
                        "{path} {lines} {}",
                        got.head
                    );
                    assert_eq!(got.cut, got.body.len() < expected.len());
                    counts[usize::from(got.cut)].fetch_add(1, SeqCst);
                }
            });
        }
        for _ in 0..40 {
            std::thread::sleep(Duration::from_millis(100));
            files.change();
        }
        done.store(true, SeqCst);
    });
    let [whole, cut] = counts.map(|count| count.load(SeqCst));
    assert!(whole > cut, "{whole} whole, {cut} cut");
}

/// An origin that sends no parts that can be put together is asked as without slices.
#[test]
fn a_file_without_usable_parts_is_forwarded_as_it_is() {
    let files = Files::lasting();
    let proxy = files.proxy();
    for kind in ["weak", "untagged", "less", "endless"] {
        let path = format!("/{LONG}/{kind}");
        for (i, asked) in [vec![slice(0), "whole".into()], vec!["whole".into()]]
            .iter()
            .enumerate()
        {
            let got = get(&proxy, &path, "");
            assert_eq!((got.status, got.cut), (200, false), "{kind} {i}");
            assert!(got.body == content(1, LONG), "{kind} {i}");
            assert_eq!(files.asked(), *asked, "{kind} {i}");
        }
        let got = get(&proxy, &path, "Range: bytes=4-7\r\n");
        let sent = if kind == "less" { 4..6 } else { 4..8 };
        assert_eq!((got.status, &*got.body), (206, &content(1, LONG)[sent]));
        assert_eq!(files.asked(), ["bytes=4-7"], "{kind}");
    }
    // One that knows no ranges, with a body that can be stored whole.
    let first = get(&proxy, "/200000/whole", "Range: bytes=100000-100009\r\n");
    part(&first, 1, 200_000, 100_000..100_010);
    eventually("it is stored", || {
        get(&proxy, "/200000/whole", "").cache().contains("; hit; ")
    });
    whole(&get(&proxy, "/200000/whole", ""), 1, 200_000);
    assert_eq!(files.asked(), [slice(1)]);
    // An empty file has no first byte.
    let got = get(&proxy, "/0/a", "");
    assert_eq!((got.status, got.cut), (200, false));
    assert_eq!(files.asked(), [slice(0), "whole".into()]);
}

/// What the origin says of the bytes that it sent is not true of the bytes that the client gets.
#[test]
fn what_is_sent_is_not_described_as_the_slice() {
    let files = Files::new(
        "Cache-Control: max-age=600\r\nContent-Type: text/html\r\nContent-Digest: sha-256=:AA==:\r\nRepr-Digest: sha-256=:AB==:",
    );
    let routes = json!([{ "encode": ["gzip"] }, files.step()]);
    let proxy = Proxy::start_with(support::site(routes), json!({ "cache": {} }));
    let path = format!("/{LONG}/a");
    for lines in ["", "Range: bytes=70000-70009\r\n"] {
        for _ in 0..2 {
            let got = get(&proxy, &path, lines);
            assert_eq!(got.header("content-digest"), None);
            assert_eq!(got.header("repr-digest"), Some("sha-256=:AB==:"));
            assert!(!got.cut);
        }
    }
    let mut client = proxy.client();
    let request = format!("GET {path} HTTP/1.1\r\nHost: test\r\nAccept-Encoding: gzip\r\n\r\n");
    let gzip = client.roundtrip(&request);
    assert_eq!(gzip.header("content-encoding"), Some("gzip"));
    let mut plain = Vec::new();
    let read = flate2::read::GzDecoder::new(&gzip.body[..]).read_to_end(&mut plain);
    read.unwrap();
    assert!(plain == content(1, LONG));
}

#[test]
fn a_file_that_the_origin_confirms_keeps_its_slices() {
    let files = Files::new("Cache-Control: no-cache");
    let proxy = files.proxy();
    let path = format!("/{LONG}/a");
    whole(&get(&proxy, &path, ""), 1, LONG);
    files.asked();
    let got = get(&proxy, &path, "Range: bytes=200000-\r\n");
    part(&got, 1, LONG, 200_000..LONG);
    assert!(
        got.cache().contains("fwd=stale; fwd-status=304"),
        "{}",
        got.cache()
    );
    assert_eq!(files.asked(), [format!("{} \"1\"", slice(3))]);
    let new = files.change();
    whole(&get(&proxy, &path, ""), new, LONG);
    let asked = files.asked();
    assert_eq!(asked[0], format!("{} \"1\"", slice(0)));
    assert_eq!(asked[1..], (1..16).map(slice).collect::<Vec<_>>());
    whole(&get(&proxy, &path, ""), new, LONG);
    assert_eq!(files.asked(), [format!("{} \"{new}\"", slice(0))]);
}

#[test]
fn an_origin_that_fails_cuts_only_what_it_was_asked_for() {
    let files = Files::new("Cache-Control: max-age=1, stale-if-error=600");
    let proxy = files.proxy();
    let path = format!("/{LONG}/a");
    let head = "Range: bytes=0-65535\r\n";
    part(&get(&proxy, &path, head), 1, LONG, 0..SLICE);
    eventually("it is stored", || {
        get(&proxy, &path, head).cache().contains("; hit; ")
    });
    files.down.store(true, SeqCst);
    let got = get(&proxy, &path, "");
    assert!(got.cut && got.status == 200 && content(1, LONG).starts_with(&got.body));
    let got = get(&proxy, &path, "Range: bytes=500000-500009\r\n");
    assert_eq!((got.status, got.cut), (503, false));
    std::thread::sleep(Duration::from_millis(2100));
    // Stale, and still good for the slice that there is.
    part(&get(&proxy, &path, head), 1, LONG, 0..SLICE);
    let got = get(&proxy, &path, "Range: bytes=500000-500009\r\n");
    assert_eq!((got.status, got.cut), (503, false));
    files.down.store(false, SeqCst);
    whole(&get(&proxy, &path, ""), 1, LONG);
}

#[test]
fn a_file_goes_with_a_post_and_a_purge() {
    let files = Files::lasting();
    let proxy = files.proxy();
    let path = format!("/{LONG}/a");
    let store = || {
        whole(&get(&proxy, &path, ""), 1, LONG);
        assert_eq!(files.asked().len(), 16);
        whole(&get(&proxy, &path, ""), 1, LONG);
        assert_eq!(files.asked(), [""; 0]);
    };
    store();
    ask(&proxy, "POST", &path, "Content-Length: 0\r\n");
    files.asked();
    store();
    let purge = |what: &str| {
        let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_upstreamer"));
        let command = command.arg("purge").arg("--reload-socket");
        let done = command
            .arg(&proxy.reload_socket)
            .arg(what)
            .output()
            .unwrap();
        String::from_utf8(done.stdout).unwrap()
    };
    assert_eq!(purge(&format!("test{path}")), "purged 1 response\n");
    store();
    // The file, its slices and those of the two before.
    assert_eq!(purge("--all"), "purged 49 responses\n");
    store();
}

#[test]
fn slices_on_disk_outlive_a_restart() {
    let files = Files::lasting();
    let dir = tempfile::tempdir().unwrap();
    let start = |dir: &Path| {
        let top = json!({ "cache": { "path": dir, "size": "64MiB", "maxObject": "256KiB" } });
        Proxy::start_with(support::site(json!([files.step()])), top)
    };
    let path = format!("/{LONG}/a");
    let mut proxy = start(dir.path());
    eventually("the file is on the disk", || {
        files.asked();
        whole(&get(&proxy, &path, ""), 1, LONG);
        files.asked().is_empty()
    });
    proxy.signal(libc::SIGTERM);
    assert!(
        proxy
            .exit_within(Duration::from_secs(10))
            .unwrap()
            .success()
    );
    files.down.store(true, SeqCst);
    let proxy = start(dir.path());
    eventually("the cache opens", || get(&proxy, &path, "").status == 200);
    whole(&get(&proxy, &path, ""), 1, LONG);
    part(
        &get(&proxy, &path, "Range: bytes=-9\r\n"),
        1,
        LONG,
        LONG - 9..LONG,
    );
}

/// The disk has much to write, so what is stored of a file is not there yet when the file is another
/// already: one response is cut, and not the next with it.
#[test]
fn a_file_that_changes_on_its_way_to_the_disk_cuts_one_response() {
    const ROUNDS: usize = 40;
    let (files, others) = (Files::lasting(), Files::lasting());
    let dir = tempfile::tempdir().unwrap();
    let top = json!({ "cache": { "path": dir.path(), "size": "256MiB", "maxObject": "8MiB" } });
    let busy = json!({
        "when": { "path": "/4000000/*" },
        "proxy": { "to": others.origin.url(), "cache": {} },
    });
    let proxy = Proxy::start_with(support::site(json!([busy, files.step()])), top);
    let done = AtomicBool::new(false);
    let rounds: Vec<_> = std::thread::scope(|scope| {
        for client in 0..4 {
            let (proxy, done) = (&proxy, &done);
            scope.spawn(move || {
                let mut paths = (0..).map(|i| format!("/4000000/{client}-{i}"));
                while !done.load(SeqCst) {
                    get(proxy, &paths.next().unwrap(), "");
                }
            });
        }
        let _ends = Ends(&done);
        let cut = |i| {
            let path = format!("/{LONG}/changing{i}");
            [(); 2].map(|()| get(&proxy, &path, "").cut)
        };
        (0..ROUNDS).map(cut).collect()
    });
    // Where the disk has too much to write already, a file is forwarded as it comes.
    assert!(rounds.contains(&[true, false]), "no file was cut");
    let both = rounds.iter().filter(|cut| **cut == [true, true]).count();
    assert_eq!(both, 0, "of {ROUNDS} files were cut twice");
}

/// Ends what others do meanwhile, also if what it is meanwhile of fails.
struct Ends<'a>(&'a AtomicBool);

impl Drop for Ends<'_> {
    fn drop(&mut self) {
        self.0.store(true, SeqCst);
    }
}

/// A client that reads slowly holds one slice, not the file.
#[test]
fn a_client_that_leaves_costs_the_others_nothing() {
    let files = Files::lasting();
    let proxy = files.proxy();
    let path = format!("/{LONG}/a");
    for _ in 0..5 {
        let mut client: Client = proxy.client();
        client
            .send(format!("GET {path} HTTP/1.1\r\nHost: test\r\n\r\n").as_bytes())
            .unwrap();
        client.head().unwrap();
        client.bytes(100_000);
    }
    whole(&get(&proxy, &path, ""), 1, LONG);
    files.asked();
    whole(&get(&proxy, &path, ""), 1, LONG);
    assert_eq!(files.asked(), [""; 0]);
}

/// A slow client whose response began before a file changed finds out late. What is stored by then
/// is the new file, which has nothing to do with that response.
#[test]
fn an_old_response_leaves_the_new_file_alone() {
    const MIB: usize = 1 << 20;
    const LEN: usize = 48 * MIB;
    let version = Arc::new(AtomicU64::new(1));
    let asked = Arc::new(Mutex::new(Vec::new()));
    let origin = Origin::answering({
        let (version, asked) = (version.clone(), asked.clone());
        move |request: &Request| {
            let version = version.load(SeqCst);
            if request.line().starts_with("POST") {
                return b"HTTP/1.1 204 No Content\r\n\r\n".to_vec();
            }
            let range = request.header("range");
            asked
                .lock()
                .unwrap()
                .push(range.unwrap_or("whole").to_owned());
            let (status, more, len) = match range.map(|range| bytes_of(range, LEN)) {
                None => ("200 OK", String::new(), LEN),
                Some(Range { start, end }) => {
                    let more = format!("Content-Range: bytes {start}-{}/{LEN}\r\n", end - 1);
                    ("206 Partial Content", more, end - start)
                }
            };
            let head = format!(
                "HTTP/1.1 {status}\r\nCache-Control: max-age=600\r\nETag: \"{version}\"\r\n\
                 {more}Content-Length: {len}\r\n\r\n"
            );
            [head.into_bytes(), vec![version as u8; len]].concat()
        }
    });
    let count = || asked.lock().unwrap().len();
    let step = json!({ "proxy": {
        "to": origin.url(),
        "cache": { "slice": "1MiB", "statusHeader": true },
    } });
    let top = json!({ "cache": { "size": "512MiB" } });
    let proxy = Proxy::start_with(support::site(json!([step])), top);
    let mut slow = proxy.client();
    slow.send(b"GET /a HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n")
        .unwrap();
    slow.head().unwrap();
    // Until what is between the two is full.
    let mut before = 0;
    while before != count() {
        before = count();
        std::thread::sleep(Duration::from_millis(300));
    }
    assert!(before < 40, "the client is slow: {before}");

    version.store(2, SeqCst);
    ask(&proxy, "POST", "/a", "Content-Length: 0\r\n");
    let get_new = || {
        let before = count();
        let got = get(&proxy, "/a", "");
        assert_eq!((got.cut, got.header("etag")), (false, Some("\"2\"")));
        assert!(got.body.iter().all(|&b| b == 2));
        count() - before
    };
    assert_eq!(get_new(), 48);
    assert_eq!(get_new(), 0, "the new file is stored");
    let rest = slow.rest();
    assert!(
        rest.len() < LEN && rest.iter().all(|&b| b == 1),
        "cut, and never mixed"
    );
    let again = [get_new(), get_new()];
    assert_eq!(again, [0, 0], "asked {:?}", asked.lock().unwrap().last());
}

/// Two origins with an ETag of their own for one file, and clients that ask for the first bytes
/// before they ask for the rest, as Safari does for a video: one of them is cut, and not each.
#[test]
fn origins_that_disagree_do_not_cut_every_download() {
    let files = Files::lasting();
    let proxy = files.proxy();
    let path = format!("/{LONG}/a");
    let mut cut = 0;
    for _ in 0..6 {
        let probe = get(&proxy, &path, "Range: bytes=0-1\r\n");
        assert_eq!(probe.status, 206);
        std::thread::sleep(Duration::from_millis(200));
        // The next request goes to the other one.
        files.change();
        cut += usize::from(get(&proxy, &path, "").cut);
    }
    assert!(cut <= 1, "{cut} of 6 downloads were cut");
}

/// An origin that knows no ranges sends all of a file that is too large to be stored: the client gets
/// that, and not the bytes it asked for after the proxy has read all that comes before them.
#[test]
fn a_byte_does_not_cost_a_file() {
    use std::io::Write;
    const LEN: usize = 64 << 20;
    let sent = Arc::new(AtomicU64::new(0));
    let origin = Origin::start({
        let sent = sent.clone();
        move |stream, _| {
            let mut conn = Client::over(stream);
            while conn.request().is_some() {
                let head = format!(
                    "HTTP/1.1 200 OK\r\nCache-Control: max-age=60\r\nContent-Length: {LEN}\r\n\r\n"
                );
                conn.send(head.as_bytes()).unwrap();
                for _ in 0..LEN / SLICE {
                    if conn.stream().write_all(&[7; SLICE]).is_err() {
                        return;
                    }
                    sent.fetch_add(SLICE as u64, SeqCst);
                }
            }
        }
    });
    let cost = |cache: Value| {
        let step = json!({ "proxy": { "to": origin.url(), "cache": cache } });
        let top = json!({ "cache": { "size": "64MiB", "maxObject": "256KiB" } });
        let proxy = Proxy::start_with(support::site(json!([step])), top);
        sent.store(0, SeqCst);
        for i in 0..4 {
            let mut client = proxy.client();
            let last = LEN - 1;
            let request =
                format!("GET /?{i} HTTP/1.1\r\nHost: test\r\nRange: bytes={last}-\r\n\r\n");
            client.send(request.as_bytes()).unwrap();
            client.head().unwrap();
            client.bytes(1);
        }
        std::thread::sleep(Duration::from_millis(300));
        sent.load(SeqCst) >> 20
    };
    let plain = cost(json!({}));
    let sliced = cost(json!({ "slice": "64KiB" }));
    assert!(
        sliced <= 2 * plain + 1,
        "{sliced} MiB, without `slice` {plain}"
    );
}

/// An origin that compresses a file for whoever takes that, whole and with another ETag, and does
/// not say so in a Vary.
#[test]
fn a_client_that_takes_gzip_is_not_cut() {
    let origin = Origin::answering(|request: &Request| {
        if request
            .header("accept-encoding")
            .is_some_and(|ae| ae.contains("gzip"))
        {
            let head = "HTTP/1.1 200 OK\r\nCache-Control: max-age=60\r\nETag: W/\"1\"\r\n\
                        Content-Encoding: gzip\r\nContent-Length: 4\r\n\r\ngzip";
            return head.as_bytes().to_vec();
        }
        answer(request, 1, "Cache-Control: max-age=600")
    });
    let step = json!({ "proxy": {
        "to": origin.url(),
        "cache": { "slice": "64KiB", "statusHeader": true },
    } });
    let proxy = Proxy::start_with(support::site(json!([step])), json!({ "cache": {} }));
    let path = format!("/{LONG}/a");
    part(&get(&proxy, &path, "Range: bytes=0-9\r\n"), 1, LONG, 0..10);
    eventually("the slice is stored", || {
        let got = get(&proxy, &path, "Range: bytes=0-9\r\n");
        got.cache().contains("; hit; ")
    });
    let got = get(&proxy, &path, "Accept-Encoding: gzip\r\n");
    assert!(!got.cut, "{} bytes of {}", got.body.len(), got.head);
}

/// A small file with a weak ETag, as Express gives them all, came whole with the first answer.
#[test]
fn a_small_file_needs_no_strong_etag() {
    let files = Files::lasting();
    let proxy = files.proxy();
    for kind in ["weak", "untagged"] {
        let path = format!("/1000/{kind}");
        for _ in 0..2 {
            let got = get(&proxy, &path, "");
            assert_eq!((got.status, got.cut), (200, false));
        }
        assert_eq!(files.asked().len(), 1, "{kind}");
    }
}

/// A user with a session, and an origin that leaves the lifetime to the config: nothing is stored, and
/// nothing is asked for twice.
#[test]
fn a_cookie_does_not_double_the_requests() {
    let files = Files::new("X-A: b");
    let step = json!({ "proxy": {
        "to": files.origin.url(),
        "cache": { "slice": "64KiB", "ttl": "10m", "statusHeader": true },
    } });
    let proxy = Proxy::start_with(support::site(json!([step])), json!({ "cache": {} }));
    let path = format!("/{LONG}/a");
    for _ in 0..3 {
        whole(&get(&proxy, &path, "Cookie: session=1\r\n"), 1, LONG);
    }
    let rest = format!("bytes=65536-{}", LONG - 1);
    assert_eq!(files.asked().concat(), [slice(0), rest].concat().repeat(3));
    let range = "Cookie: session=1\r\nRange: bytes=500000-500009\r\n";
    part(&get(&proxy, &path, range), 1, LONG, 500_000..500_010);
    let last = "Cookie: session=1\r\nRange: bytes=-10\r\n";
    part(&get(&proxy, &path, last), 1, LONG, LONG - 10..LONG);
    let end = format!("bytes={}-{}", LONG - 10, LONG - 1);
    assert_eq!(files.asked(), [slice(7), slice(0), end]);
}

/// A connection on which the origin sent more than its answer is not used again.
#[tokio::test(flavor = "multi_thread")]
async fn a_connection_with_bytes_left_is_closed() {
    let origin = Origin::answering(|request: &Request| {
        let mut out = answer(request, 1, "Cache-Control: max-age=600");
        out.extend_from_slice(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nevil");
        out
    });
    let port = reserve_udp();
    let step = |slice: bool| {
        let cache = if slice {
            json!({ "slice": "64KiB" })
        } else {
            json!({})
        };
        json!({ "proxy": { "to": origin.url(), "cache": cache } })
    };
    let site = |route: Value| {
        json!([{
            "name": HOST, "hosts": [HOST], "listen": [port.addr],
            "tls": { "cert": "/nonexistent/s.crt", "key": "/nonexistent/s.key",
                     "redirectHttp": false, "http3": true },
            "routes": [route],
        }])
    };
    let mut opened = Vec::new();
    for slice in [false, true] {
        let proxy = Proxy::start_with(site(step(slice)), json!({ "workers": 1 }));
        let mut h3 = H3::connect(port.addr, HOST).await.unwrap();
        let before = origin.connections();
        for i in 0..5 {
            let path = format!("/40000/{i}");
            let request = http::Request::get(h3.uri(&path)).header("range", "bytes=0-39998");
            let reply = h3.fetch(request.body(()).unwrap()).await.unwrap();
            assert_eq!(reply.status, 206);
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        opened.push(origin.connections() - before);
        drop(proxy);
    }
    assert_eq!(opened, [5, 5], "without slices, with them");
}

/// [`whatever_comes_is_of_one_version`] with bodies on disk, or over HTTP/2 and HTTP/3, while the
/// config is reloaded with another size.
async fn storm(disk: bool) {
    let files = Files::new("Cache-Control: max-age=1");
    let dir = tempfile::tempdir().unwrap();
    let port = reserve_udp();
    let sites = json!([{
        "name": HOST, "hosts": [HOST], "listen": [port.addr],
        "tls": { "cert": "/nonexistent/s.crt", "key": "/nonexistent/s.key",
                 "redirectHttp": false, "http3": true },
        "routes": [files.step()],
    }]);
    let top = |size: &str| match disk {
        true => json!({ "cache": { "path": dir.path(), "size": size, "maxObject": "64KiB" } }),
        false => json!({ "cache": { "size": size, "maxObject": "64KiB" } }),
    };
    let proxy = Proxy::start_with(sites.clone(), top("8MiB"));
    let done = Arc::new(AtomicBool::new(false));
    let mut clients = Vec::new();
    for client in 0..6u64 {
        let done = done.clone();
        clients.push(tokio::spawn(async move {
            let mut h2 = H2::connect(port.addr, HOST).await.unwrap();
            let mut h3 = H3::connect(port.addr, HOST).await.unwrap();
            let mut random = client + 1;
            let mut next = |below: usize| {
                random = random
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1);
                (random >> 33) as usize % below
            };
            let mut counts = [0; 2];
            while !done.load(SeqCst) {
                let path = format!("/{LONG}/{}", next(8));
                let start = next(LONG);
                let range = start..(start + 1 + next(300_000)).min(LONG);
                let lines = format!("bytes={}-{}", range.start, range.end - 1);
                let uri = if client % 2 == 0 {
                    h2.uri(&path)
                } else {
                    h3.uri(&path)
                };
                let request = http::Request::get(uri)
                    .header("range", lines)
                    .body(())
                    .unwrap();
                let got = match client % 2 {
                    0 => h2.fetch(request).await.map_err(|e| e.to_string()),
                    _ => h3.fetch(request).await,
                };
                // A response that is cut is a stream that is reset.
                let Ok(got) = got else {
                    counts[1] += 1;
                    continue;
                };
                assert_eq!(got.status, 206);
                let etag = got.headers["etag"].to_str().unwrap();
                let version = etag.trim_matches('"').parse().unwrap();
                assert!(got.body == content(version, LONG)[range], "{path}");
                counts[0] += 1;
            }
            counts
        }));
    }
    for i in 0..30 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        files.change();
        if i % 10 == 9 {
            proxy.rewrite_with(
                sites.clone(),
                top(if i % 20 == 9 { "16MiB" } else { "8MiB" }),
            );
            proxy.reload();
        }
    }
    done.store(true, SeqCst);
    let mut all = [0; 2];
    for client in clients {
        let counts = client.await.unwrap();
        all = [all[0] + counts[0], all[1] + counts[1]];
    }
    assert!(all[0] > all[1], "{all:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn whatever_comes_over_h2_and_h3_is_of_one_version() {
    storm(false).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn whatever_comes_from_the_disk_is_of_one_version() {
    storm(true).await;
}
