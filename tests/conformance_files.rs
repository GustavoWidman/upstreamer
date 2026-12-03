//! The `files` step as an origin server: each test drives the real binary over a socket and
//! holds the file server to RFC 9110 (conditional requests, validators, ranges, content
//! negotiation, methods, and the mapping of paths to files). The ledger in
//! `docs/conformance/files.md` names the test of each requirement.

mod support;

use serde_json::{Value, json};
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use support::{Client, Proxy, Response, site};

/// The mtime of every file of the tree but `store.txt`: Sun, 06 Nov 1994 08:49:37 GMT.
const MTIME: u64 = 784_111_777;
const MTIME_DATE: &str = "Sun, 06 Nov 1994 08:49:37 GMT";
const SECOND_BEFORE: &str = "Sun, 06 Nov 1994 08:49:36 GMT";

/// A page with a brotli and a gzip sidecar. The sidecars hold stand-in bytes: the file
/// server sends a sidecar as it is.
const PAGE: &[u8] = b"<!doctype html><title>page</title><p>the identity bytes of the page</p>\n";
const PAGE_BR: &[u8] = b"the brotli sidecar of the page";
const PAGE_GZ: &[u8] = b"the gzip sidecar of the page";
/// 36 bytes with no sidecar.
const PLAIN: &[u8] = b"0123456789abcdefghijklmnopqrstuvwxyz";

/// A served tree, `<dir>/site`, with a file outside it at `<dir>/secret`.
struct Tree {
    dir: tempfile::TempDir,
}

impl Tree {
    fn new() -> Tree {
        let tree = Tree {
            dir: tempfile::tempdir().unwrap(),
        };
        tree.write("page.html", PAGE);
        tree.write("page.html.br", PAGE_BR);
        tree.write("page.html.gz", PAGE_GZ);
        tree.write("plain.txt", PLAIN);
        tree.write("empty.txt", b"");
        tree.write("dir/index.html", b"<p>the index of dir</p>\n");
        tree.write("noindex/other.txt", b"a directory without an index\n");
        tree.write("errors/404.html", b"<p>no such page</p>\n");
        // As every file of a Nix store path: its mtime is 1, which no Last-Modified can use.
        tree.write("store.txt", b"a file without a modification date\n");
        tree.touch("store.txt", UNIX_EPOCH + Duration::from_secs(1));
        std::fs::write(tree.dir.path().join("secret"), b"outside the root\n").unwrap();
        tree
    }

    fn root(&self) -> PathBuf {
        self.dir.path().join("site")
    }

    fn write(&self, rel: &str, bytes: &[u8]) {
        let path = self.root().join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, bytes).unwrap();
        self.touch(rel, UNIX_EPOCH + Duration::from_secs(MTIME));
    }

    fn touch(&self, rel: &str, at: SystemTime) {
        std::fs::File::options()
            .write(true)
            .open(self.root().join(rel))
            .unwrap()
            .set_modified(at)
            .unwrap();
    }

    /// The `files` step serving the tree, with the brotli and gzip sidecars.
    fn files(&self) -> Value {
        json!({ "files": { "root": self.root(), "precompressed": ["br", "gzip"] } })
    }

    /// A proxy whose one site runs `before`, then serves the tree.
    fn serve(&self, before: Value) -> Proxy {
        let mut routes = before.as_array().cloned().unwrap_or_default();
        routes.push(self.files());
        Proxy::start(site(Value::Array(routes)))
    }
}

/// Sends `method target` with `fields` (each ending in CRLF) and reads the response.
fn request(client: &mut Client, method: &str, target: &str, fields: &str) -> Response {
    client.roundtrip(&format!(
        "{method} {target} HTTP/1.1\r\nHost: test\r\n{fields}\r\n"
    ))
}

fn get(client: &mut Client, target: &str, fields: &str) -> Response {
    request(client, "GET", target, fields)
}

/// The ETag of a response, which must have one.
fn etag(response: &Response) -> String {
    response
        .header("etag")
        .unwrap_or_else(|| panic!("an ETag: {}", response.head))
        .to_owned()
}

#[test]
fn if_match_sends_the_file_only_for_a_current_strong_tag() {
    let tree = Tree::new();
    let proxy = tree.serve(json!([]));
    let mut client = proxy.client();
    let tag = etag(&get(&mut client, "/plain.txt", ""));
    for (fields, status) in [
        (format!("If-Match: {tag}\r\n"), 200),
        ("If-Match: *\r\n".to_owned(), 200),
        (format!("If-Match: \"other\", {tag}\r\n"), 200),
        (format!("If-Match: \"other\"\r\nIf-Match: {tag}\r\n"), 200),
        ("If-Match: \"other\"\r\n".to_owned(), 412),
        (format!("If-Match: W/{tag}\r\n"), 412),
        ("If-Match: not-a-tag\r\n".to_owned(), 412),
    ] {
        for method in ["GET", "HEAD"] {
            let response = request(&mut client, method, "/plain.txt", &fields);
            assert_eq!(
                response.status, status,
                "RFC 9110 §13.1.1: {method} with {fields:?}"
            );
        }
    }
    let partial = get(
        &mut client,
        "/plain.txt",
        &format!("If-Match: {tag}\r\nRange: bytes=0-3\r\n"),
    );
    assert_eq!(
        (partial.status, partial.body.as_slice()),
        (206, &PLAIN[..4])
    );
    let refused = get(
        &mut client,
        "/plain.txt",
        "If-Match: \"other\"\r\nRange: bytes=0-3\r\n",
    );
    assert_eq!(
        refused.status, 412,
        "RFC 9110 §13.1.1: a partial copy that changed is not completed"
    );
}

#[test]
fn if_match_compares_with_the_tag_of_the_representation_sent() {
    let tree = Tree::new();
    let page: String = (0..64).map(|i| format!("<p>paragraph {i}</p>\n")).collect();
    tree.write("long.html", page.as_bytes());
    let proxy = tree.serve(json!([{ "encode": ["gzip"] }]));
    let mut client = proxy.client();

    let identity = etag(&get(&mut client, "/page.html", ""));
    let br = etag(&get(&mut client, "/page.html", "Accept-Encoding: br\r\n"));
    let sidecar = get(
        &mut client,
        "/page.html",
        &format!("Accept-Encoding: br\r\nIf-Match: {br}\r\n"),
    );
    assert_eq!((sidecar.status, sidecar.body.as_slice()), (200, PAGE_BR));
    let other = get(
        &mut client,
        "/page.html",
        &format!("Accept-Encoding: br\r\nIf-Match: {identity}\r\n"),
    );
    assert_eq!(
        other.status, 412,
        "RFC 9110 §13.1.1: the identity tag does not name the brotli representation"
    );

    let compressed = get(&mut client, "/long.html", "Accept-Encoding: gzip\r\n");
    assert_eq!(compressed.header("content-encoding"), Some("gzip"));
    let plain = etag(&get(&mut client, "/long.html", ""));
    let matched = get(
        &mut client,
        "/long.html",
        &format!("Accept-Encoding: gzip\r\nIf-Match: {plain}\r\n"),
    );
    assert_eq!(matched.status, 200);
    assert_eq!(
        (matched.header("etag"), matched.body.as_slice()),
        (Some(plain.as_str()), page.as_bytes()),
        "RFC 9110 §13.1.1: the representation sent is the one If-Match named"
    );
    let gzip = get(
        &mut client,
        "/long.html",
        &format!(
            "Accept-Encoding: gzip\r\nIf-Match: {}\r\n",
            etag(&compressed)
        ),
    );
    assert_eq!(gzip.status, 412, "{}", gzip.head);
}

#[test]
fn if_unmodified_since_sends_the_file_only_if_unchanged_since() {
    let tree = Tree::new();
    let proxy = tree.serve(json!([]));
    let mut client = proxy.client();
    for (path, fields, status) in [
        (
            "/plain.txt",
            format!("If-Unmodified-Since: {MTIME_DATE}\r\n"),
            200,
        ),
        (
            "/plain.txt",
            "If-Unmodified-Since: Fri, 01 Jan 2010 00:00:00 GMT\r\n".to_owned(),
            200,
        ),
        (
            "/plain.txt",
            format!("If-Unmodified-Since: {SECOND_BEFORE}\r\n"),
            412,
        ),
        (
            "/plain.txt",
            "If-Unmodified-Since: yesterday\r\n".to_owned(),
            200,
        ),
        (
            "/plain.txt",
            format!("If-Unmodified-Since: {SECOND_BEFORE}, {SECOND_BEFORE}\r\n"),
            200,
        ),
        (
            "/plain.txt",
            format!(
                "If-Unmodified-Since: {SECOND_BEFORE}\r\nIf-Unmodified-Since: {SECOND_BEFORE}\r\n"
            ),
            200,
        ),
        (
            "/plain.txt",
            format!("If-Match: *\r\nIf-Unmodified-Since: {SECOND_BEFORE}\r\n"),
            200,
        ),
        (
            "/store.txt",
            "If-Unmodified-Since: Mon, 01 Jan 1990 00:00:00 GMT\r\n".to_owned(),
            200,
        ),
    ] {
        for method in ["GET", "HEAD"] {
            let response = request(&mut client, method, path, &fields);
            assert_eq!(
                response.status, status,
                "RFC 9110 §13.1.4: {method} {path} with {fields:?}"
            );
        }
    }
}

#[test]
fn preconditions_are_evaluated_in_the_order_of_rfc_9110() {
    let tree = Tree::new();
    let proxy = tree.serve(json!([]));
    let mut client = proxy.client();
    let tag = etag(&get(&mut client, "/plain.txt", ""));
    for (fields, status) in [
        (
            format!("If-Match: \"other\"\r\nIf-None-Match: {tag}\r\n"),
            412,
        ),
        (format!("If-Match: {tag}\r\nIf-None-Match: {tag}\r\n"), 304),
        (
            format!("If-Unmodified-Since: {SECOND_BEFORE}\r\nIf-None-Match: {tag}\r\n"),
            412,
        ),
        (
            format!("If-Unmodified-Since: {MTIME_DATE}\r\nIf-None-Match: {tag}\r\n"),
            304,
        ),
        (
            format!(
                "If-Match: {tag}\r\nIf-Unmodified-Since: {SECOND_BEFORE}\r\nIf-None-Match: \"other\"\r\n"
            ),
            200,
        ),
        (
            format!(
                "If-Unmodified-Since: {SECOND_BEFORE}\r\nIf-Modified-Since: {SECOND_BEFORE}\r\n"
            ),
            412,
        ),
        (
            format!(
                "If-Unmodified-Since: {SECOND_BEFORE}\r\nRange: bytes=0-3\r\nIf-Range: {tag}\r\n"
            ),
            412,
        ),
    ] {
        let response = get(&mut client, "/plain.txt", &fields);
        assert_eq!(
            response.status, status,
            "RFC 9110 §13.2.2: GET with {fields:?}"
        );
    }
}

#[test]
fn a_precondition_sent_on_several_lines_is_one_field() {
    let tree = Tree::new();
    let proxy = tree.serve(json!([]));
    let mut client = proxy.client();
    let tag = etag(&get(&mut client, "/plain.txt", ""));
    let listed = get(
        &mut client,
        "/plain.txt",
        &format!("If-None-Match: \"other\"\r\nIf-None-Match: {tag}\r\n"),
    );
    assert_eq!(
        listed.status, 304,
        "RFC 9110 §5.3, §13.1.2: the tag on the second line matches"
    );
    let dates = get(
        &mut client,
        "/plain.txt",
        &format!("If-Modified-Since: {MTIME_DATE}\r\nIf-Modified-Since: {MTIME_DATE}\r\n"),
    );
    assert_eq!(
        dates.status, 200,
        "RFC 9110 §13.1.3: an If-Modified-Since of more than one member is ignored"
    );
}

#[test]
fn if_modified_since_reads_every_http_date_format() {
    let tree = Tree::new();
    let proxy = tree.serve(json!([]));
    let mut client = proxy.client();
    for (date, status) in [
        ("Sunday, 06-Nov-94 08:49:37 GMT", 304),
        ("Sunday, 06-Nov-94 08:49:36 GMT", 200),
        ("Sun Nov  6 08:49:37 1994", 304),
        ("Sun Nov  6 08:49:36 1994", 200),
        ("Mon Nov 07 08:49:37 1994", 304),
        // Two-digit years: 2094 is more than 50 years ahead, so this is 1994 and the file is
        // newer; 2037 is not, so that one is 2037 and the file is older.
        ("Saturday, 05-Nov-94 08:49:37 GMT", 200),
        ("Thursday, 01-Jan-37 00:00:00 GMT", 304),
    ] {
        let response = get(
            &mut client,
            "/plain.txt",
            &format!("If-Modified-Since: {date}\r\n"),
        );
        assert_eq!(
            response.status, status,
            "RFC 9110 §5.6.7: If-Modified-Since: {date}"
        );
    }
}

/// Unix seconds of an IMF-fixdate.
fn unix_time(date: &str) -> i64 {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let parts: Vec<&str> = date.split([' ', ':']).collect();
    assert_eq!(parts.len(), 8, "an IMF-fixdate: {date}");
    let number = |i: usize| -> i64 { parts[i].parse().unwrap() };
    let month = MONTHS.iter().position(|m| *m == parts[2]).unwrap() as i64 + 1;
    let year = number(3) - i64::from(month <= 2);
    let era = year.div_euclid(400);
    let year_of_era = year - era * 400;
    let day_of_year = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + number(1) - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    let days = era * 146_097 + day_of_era - 719_468;
    days * 86_400 + number(4) * 3600 + number(5) * 60 + number(6)
}

#[test]
fn a_file_dated_in_the_future_is_last_modified_when_it_is_sent() {
    let tree = Tree::new();
    tree.touch(
        "plain.txt",
        SystemTime::now() + Duration::from_secs(365 * 86_400),
    );
    let proxy = tree.serve(json!([]));
    let mut client = proxy.client();
    for method in ["GET", "HEAD"] {
        let response = request(&mut client, method, "/plain.txt", "");
        let date = response.header("date").expect("a Date");
        let last_modified = response.header("last-modified").expect("a Last-Modified");
        assert!(
            unix_time(last_modified) <= unix_time(date),
            "RFC 9110 §8.8.2.1: {method} answered Last-Modified {last_modified}, after its Date {date}"
        );
    }
}

#[test]
fn a_suffix_range_of_an_empty_file_gets_the_empty_file() {
    let tree = Tree::new();
    let proxy = tree.serve(json!([]));
    let mut client = proxy.client();
    let suffix = get(&mut client, "/empty.txt", "Range: bytes=-5\r\n");
    assert_eq!(
        (
            suffix.status,
            suffix.header("content-length"),
            suffix.header("content-range")
        ),
        (200, Some("0"), None),
        "RFC 9110 §14.1.1: a suffix range is satisfiable on an empty file, so no 416; no 206 can \
         hold nothing, so the Range is ignored (§14.2)"
    );
    let from_start = get(&mut client, "/empty.txt", "Range: bytes=0-\r\n");
    assert_eq!(
        (from_start.status, from_start.header("content-range")),
        (416, Some("bytes */0")),
        "RFC 9110 §14.1.1: no first-pos is below a length of 0"
    );
}

#[test]
fn a_method_no_server_knows_gets_501() {
    let tree = Tree::new();
    let proxy = tree.serve(json!([]));
    let mut client = proxy.client();
    for method in ["BREW", "PROPFIND", "get"] {
        let response = request(&mut client, method, "/plain.txt", "Content-Length: 0\r\n");
        assert_eq!(
            (response.status, response.header("allow")),
            (501, None),
            "RFC 9110 §9.1: {method} is no method the file server recognizes"
        );
    }
    let post = request(&mut client, "POST", "/plain.txt", "Content-Length: 0\r\n");
    assert_eq!(
        (post.status, post.header("allow")),
        (405, Some("GET, HEAD")),
        "RFC 9110 §15.5.6: POST is known, and not a method of this resource"
    );
}
