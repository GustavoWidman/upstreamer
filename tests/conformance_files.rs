mod support;

use serde_json::{Value, json};
use std::ffi::CString;
use std::os::unix::ffi::OsStringExt;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use support::{Client, Proxy, Response, site};

const MTIME: u64 = 784_111_777;
const MTIME_DATE: &str = "Sun, 06 Nov 1994 08:49:37 GMT";
const SECOND_BEFORE: &str = "Sun, 06 Nov 1994 08:49:36 GMT";

const PAGE: &[u8] = b"<!doctype html><title>page</title><p>the identity bytes of the page</p>\n";
const PAGE_BR: &[u8] = b"the brotli sidecar of the page";
const PAGE_GZ: &[u8] = b"the gzip sidecar of the page";
const PLAIN: &[u8] = b"0123456789abcdefghijklmnopqrstuvwxyz";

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
        // Its mtime is 1, as for every file of a Nix store path, which no Last-Modified can use.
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

    fn files(&self) -> Value {
        json!({ "files": { "root": self.root(), "precompressed": ["br", "gzip"] } })
    }

    fn serve(&self, before: Value) -> Proxy {
        let mut routes = before.as_array().cloned().unwrap_or_default();
        routes.push(self.files());
        Proxy::start(site(Value::Array(routes)))
    }
}

fn request(client: &mut Client, method: &str, target: &str, fields: &str) -> Response {
    client.roundtrip(&format!(
        "{method} {target} HTTP/1.1\r\nHost: test\r\n{fields}\r\n"
    ))
}

fn get(client: &mut Client, target: &str, fields: &str) -> Response {
    request(client, "GET", target, fields)
}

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

#[test]
fn if_none_match_compares_weakly_and_answers_get_and_head_with_304() {
    let tree = Tree::new();
    let proxy = tree.serve(json!([]));
    let mut client = proxy.client();
    let tag = etag(&get(&mut client, "/plain.txt", ""));
    assert!(!tag.starts_with("W/"), "a file's tag is strong: {tag}");
    for (field, status) in [
        (tag.clone(), 304),
        (format!("W/{tag}"), 304),
        (format!("\"other\", {tag}"), 304),
        ("*".to_owned(), 304),
        ("\"other\"".to_owned(), 200),
        ("W/\"other\", \"another\"".to_owned(), 200),
        ("not-a-tag".to_owned(), 200),
    ] {
        for method in ["GET", "HEAD"] {
            let response = request(
                &mut client,
                method,
                "/plain.txt",
                &format!("If-None-Match: {field}\r\n"),
            );
            assert_eq!(
                response.status, status,
                "RFC 9110 §13.1.2: {method} with If-None-Match: {field}"
            );
            if status == 304 {
                assert_eq!(response.header("etag"), Some(tag.as_str()));
            } else {
                assert_eq!(response.header("content-length"), Some("36"));
            }
        }
    }
}

#[test]
fn a_304_carries_the_fields_its_200_would_and_no_other_metadata() {
    let tree = Tree::new();
    let proxy = tree.serve(json!([{ "headers": {
        "Cache-Control": "max-age=60",
        "Expires": "Thu, 01 Dec 2033 16:00:00 GMT",
    } }]));
    let mut client = proxy.client();
    let full = get(&mut client, "/page.html", "Accept-Encoding: br\r\n");
    assert_eq!(full.header("content-encoding"), Some("br"));
    let tag = etag(&full);
    let not_modified = get(
        &mut client,
        "/page.html",
        &format!("Accept-Encoding: br\r\nIf-None-Match: {tag}\r\n"),
    );
    assert_eq!(not_modified.status, 304, "{}", not_modified.head);
    for name in ["etag", "vary", "cache-control", "expires"] {
        assert_eq!(
            not_modified.header(name),
            full.header(name),
            "RFC 9110 §15.4.5: the 304 carries the {name} of its 200: {}",
            not_modified.head
        );
    }
    assert!(
        not_modified.header("date").is_some(),
        "{}",
        not_modified.head
    );
    for name in [
        "content-type",
        "content-encoding",
        "content-length",
        "last-modified",
        "accept-ranges",
        "content-range",
    ] {
        assert_eq!(
            not_modified.header(name),
            None,
            "RFC 9110 §15.4.5: no {name} on a 304 that has an ETag: {}",
            not_modified.head
        );
    }
    assert!(not_modified.body.is_empty());
}

#[test]
fn if_modified_since_answers_304_unless_the_file_changed_after_it() {
    let tree = Tree::new();
    let proxy = tree.serve(json!([]));
    let mut client = proxy.client();
    let full = get(&mut client, "/plain.txt", "");
    assert_eq!(
        full.header("last-modified"),
        Some(MTIME_DATE),
        "RFC 9110 §8.8.2: the mtime, as an IMF-fixdate (§5.6.7)"
    );
    let tag = etag(&full);
    for (fields, status) in [
        (format!("If-Modified-Since: {MTIME_DATE}\r\n"), 304),
        (
            "If-Modified-Since: Fri, 01 Jan 2010 00:00:00 GMT\r\n".to_owned(),
            304,
        ),
        (format!("If-Modified-Since: {SECOND_BEFORE}\r\n"), 200),
        ("If-Modified-Since: yesterday\r\n".to_owned(), 200),
        (
            "If-Modified-Since: sun, 06 nov 1994 08:49:37 gmt\r\n".to_owned(),
            200,
        ),
        (
            format!("If-Modified-Since: {MTIME_DATE}, {MTIME_DATE}\r\n"),
            200,
        ),
        (
            format!("If-None-Match: \"other\"\r\nIf-Modified-Since: {MTIME_DATE}\r\n"),
            200,
        ),
        (
            format!("If-None-Match: {tag}\r\nIf-Modified-Since: {SECOND_BEFORE}\r\n"),
            304,
        ),
    ] {
        for method in ["GET", "HEAD"] {
            let response = request(&mut client, method, "/plain.txt", &fields);
            assert_eq!(
                response.status, status,
                "RFC 9110 §13.1.3, §13.2.2: {method} with {fields:?}"
            );
        }
    }
}

#[test]
fn a_file_without_a_modification_date_has_no_last_modified_and_ignores_dates() {
    let tree = Tree::new();
    let proxy = tree.serve(json!([]));
    let mut client = proxy.client();
    let full = get(&mut client, "/store.txt", "");
    assert_eq!((full.status, full.header("last-modified")), (200, None));
    assert!(full.header("etag").is_some());
    let dated = get(
        &mut client,
        "/store.txt",
        "If-Modified-Since: Fri, 01 Jan 2099 00:00:00 GMT\r\n",
    );
    assert_eq!(
        dated.status, 200,
        "RFC 9110 §13.1.3: ignored where there is no modification date"
    );
}

#[test]
fn if_range_sends_the_range_only_for_the_current_strong_tag() {
    let tree = Tree::new();
    let proxy = tree.serve(json!([]));
    let mut client = proxy.client();
    let tag = etag(&get(&mut client, "/plain.txt", ""));
    let range = "Range: bytes=0-3\r\n";
    let partial = get(
        &mut client,
        "/plain.txt",
        &format!("{range}If-Range: {tag}\r\n"),
    );
    assert_eq!(
        (partial.status, partial.body.as_slice()),
        (206, &PLAIN[..4]),
        "RFC 9110 §13.1.5: the tag matches"
    );
    for if_range in [
        "\"other\"".to_owned(),
        format!("W/{tag}"),
        MTIME_DATE.to_owned(),
    ] {
        let whole = get(
            &mut client,
            "/plain.txt",
            &format!("{range}If-Range: {if_range}\r\n"),
        );
        assert_eq!(
            (
                whole.status,
                whole.body.as_slice(),
                whole.header("content-range")
            ),
            (200, PLAIN, None),
            "RFC 9110 §13.1.5: the Range is ignored for If-Range: {if_range}"
        );
    }
    let alone = get(&mut client, "/plain.txt", "If-Range: \"other\"\r\n");
    assert_eq!(
        (alone.status, alone.body.as_slice()),
        (200, PLAIN),
        "RFC 9110 §13.1.5: an If-Range without a Range is ignored"
    );
}

#[test]
fn preconditions_and_ranges_are_ignored_where_the_answer_is_no_2xx() {
    let tree = Tree::new();
    let errors_root = tree.root().join("errors");
    let proxy = Proxy::start(json!([{
        "name": "test",
        "hosts": ["*"],
        "routes": [{ "when": { "path": "/plain.txt" }, "files": { "root": tree.root() } }],
        "errors": [{ "status": [404], "routes": [
            { "rewrite": "/404.html" },
            { "files": { "root": errors_root } },
        ] }],
    }]));
    let mut client = proxy.client();
    let page = std::fs::read(errors_root.join("404.html")).unwrap();
    for fields in [
        "If-None-Match: *\r\n",
        "If-Modified-Since: Fri, 01 Jan 2099 00:00:00 GMT\r\n",
        "Range: bytes=0-3\r\n",
    ] {
        let missing = get(&mut client, "/missing.html", fields);
        assert_eq!(
            (missing.status, &missing.body),
            (404, &page),
            "RFC 9110 §13.2.1: the error page answers {fields:?}"
        );
        assert_eq!(
            missing.header("etag"),
            None,
            "an error page has no validator"
        );
        for method in ["POST", "OPTIONS"] {
            let refused = request(
                &mut client,
                method,
                "/plain.txt",
                &format!("Content-Length: 0\r\n{fields}"),
            );
            assert_eq!(refused.status, 405, "{method} with {fields:?}");
        }
    }
}

#[test]
fn a_range_is_ignored_when_preconditions_answer_304() {
    let tree = Tree::new();
    let proxy = tree.serve(json!([]));
    let mut client = proxy.client();
    let tag = etag(&get(&mut client, "/plain.txt", ""));
    let response = get(
        &mut client,
        "/plain.txt",
        &format!("If-None-Match: {tag}\r\nRange: bytes=0-3\r\n"),
    );
    assert_eq!(
        (response.status, response.header("content-range")),
        (304, None),
        "RFC 9110 §14.2: Range is evaluated after the preconditions"
    );
}

#[test]
fn single_byte_ranges_in_every_form() {
    let tree = Tree::new();
    let proxy = tree.serve(json!([]));
    let mut client = proxy.client();
    let full = get(&mut client, "/plain.txt", "");
    for (range, first, last) in [
        ("bytes=0-3", 0, 3),
        ("bytes=30-", 30, 35),
        ("bytes=-6", 30, 35),
        ("bytes=-100", 0, 35),
        ("bytes=10-1000", 10, 35),
        ("Bytes=0-0", 0, 0),
        ("bytes=35-35", 35, 35),
        ("bytes=0-99999999999999999999999", 0, 35),
        ("bytes=-99999999999999999999999", 0, 35),
        ("bytes=0-3,", 0, 3),
    ] {
        let partial = get(&mut client, "/plain.txt", &format!("Range: {range}\r\n"));
        assert_eq!(partial.status, 206, "RFC 9110 §14.2: {range}");
        assert_eq!(
            partial.header("content-range"),
            Some(format!("bytes {first}-{last}/36").as_str()),
            "RFC 9110 §14.4: {range}"
        );
        assert_eq!(partial.body, &PLAIN[first..=last], "{range}");
        for name in [
            "etag",
            "last-modified",
            "content-type",
            "accept-ranges",
            "cache-control",
        ] {
            assert_eq!(
                partial.header(name),
                full.header(name),
                "RFC 9110 §15.3.7: the 206 for {range} carries the {name} of the 200"
            );
        }
        assert!(partial.header("date").is_some());
    }
}

#[test]
fn unsatisfiable_ranges_get_416_with_the_current_length() {
    let tree = Tree::new();
    let proxy = tree.serve(json!([]));
    let mut client = proxy.client();
    for range in [
        "bytes=36-",
        "bytes=36-40",
        "bytes=-0",
        "bytes=99999999999999999999-",
    ] {
        let response = get(&mut client, "/plain.txt", &format!("Range: {range}\r\n"));
        assert_eq!(response.status, 416, "RFC 9110 §14.2: {range}");
        assert_eq!(
            response.header("content-range"),
            Some("bytes */36"),
            "RFC 9110 §14.4: {range}"
        );
        assert!(response.body.is_empty());
        assert!(response.header("date").is_some());
    }
}

#[test]
fn ranges_the_file_server_does_not_serve_get_the_whole_file() {
    let tree = Tree::new();
    let proxy = tree.serve(json!([]));
    let mut client = proxy.client();
    let head = request(&mut client, "HEAD", "/plain.txt", "Range: bytes=0-3\r\n");
    assert_eq!(
        (
            head.status,
            head.header("content-length"),
            head.header("content-range")
        ),
        (200, Some("36"), None),
        "RFC 9110 §14.2: range handling is defined for GET only"
    );
    for range in [
        "items=0-3",
        "bytes=5-2",
        "bytes=0-1,4-5",
        "bytes=0-1, -2",
        "bytes=abc",
        "bytes=",
        "bytes 0-3",
    ] {
        let whole = get(&mut client, "/plain.txt", &format!("Range: {range}\r\n"));
        assert_eq!(
            (
                whole.status,
                whole.body.as_slice(),
                whole.header("content-range")
            ),
            (200, PLAIN, None),
            "RFC 9110 §14.2: {range} is ignored"
        );
        assert_eq!(
            whole.header("content-type"),
            Some("text/plain; charset=utf-8")
        );
    }
}

#[test]
fn a_range_is_served_from_the_identity_representation() {
    let tree = Tree::new();
    let proxy = tree.serve(json!([]));
    let mut client = proxy.client();
    let identity = etag(&get(&mut client, "/page.html", ""));
    let br = get(&mut client, "/page.html", "Accept-Encoding: br\r\n");
    assert_eq!(br.header("content-encoding"), Some("br"));
    assert_eq!(br.header("accept-ranges"), Some("bytes"));
    let partial = get(
        &mut client,
        "/page.html",
        "Accept-Encoding: br\r\nRange: bytes=0-4\r\n",
    );
    assert_eq!(partial.status, 206);
    assert_eq!(partial.body, &PAGE[..5]);
    assert_eq!(partial.header("content-encoding"), None);
    assert_eq!(partial.header("etag"), Some(identity.as_str()));
    assert_eq!(
        partial.header("vary"),
        Some("Accept-Encoding"),
        "RFC 9110 §12.5.5: another Accept-Encoding gets another representation"
    );
    let resumed = get(
        &mut client,
        "/page.html",
        &format!(
            "Accept-Encoding: br\r\nRange: bytes=0-4\r\nIf-Range: {}\r\n",
            etag(&br)
        ),
    );
    assert_eq!(
        (resumed.status, resumed.body.as_slice()),
        (200, PAGE_BR),
        "RFC 9110 §13.1.5: the brotli tag names no representation a range is taken from"
    );
}

#[test]
fn a_206_carries_the_fields_its_200_would() {
    let tree = Tree::new();
    let proxy = tree.serve(json!([{ "headers": { "Cache-Control": "max-age=60" } }]));
    let mut client = proxy.client();
    let full = get(&mut client, "/page.html", "");
    let partial = get(&mut client, "/page.html", "Range: bytes=0-4\r\n");
    assert_eq!(partial.status, 206);
    for name in [
        "cache-control",
        "etag",
        "vary",
        "content-type",
        "last-modified",
        "accept-ranges",
    ] {
        assert!(full.header(name).is_some(), "{name}: {}", full.head);
        assert_eq!(
            partial.header(name),
            full.header(name),
            "RFC 9110 §15.3.7: the 206 carries the {name} of its 200"
        );
    }
    assert!(partial.header("date").is_some());
}

#[test]
fn precompressed_sidecars_follow_accept_encoding() {
    let tree = Tree::new();
    let proxy = tree.serve(json!([]));
    let mut client = proxy.client();
    for (accept, coding) in [
        (None, None),
        (Some("br, gzip"), Some("br")),
        (Some("gzip, br"), Some("br")),
        (Some("gzip, br;q=0.5"), Some("gzip")),
        (Some("br;q=0, gzip"), Some("gzip")),
        (Some("gzip;q=1.000, br;q=0.999"), Some("gzip")),
        (Some("*"), Some("br")),
        (Some("*, br;q=0"), Some("gzip")),
        (Some("BR"), Some("br")),
        (Some("x-gzip"), Some("gzip")),
        (Some(""), None),
        (Some("compress, deflate"), None),
        (Some("identity;q=0"), None),
        (Some("*;q=0"), None),
    ] {
        let fields = accept.map_or(String::new(), |a| format!("Accept-Encoding: {a}\r\n"));
        let response = get(&mut client, "/page.html", &fields);
        assert_eq!(response.status, 200, "{accept:?}");
        assert_eq!(
            response.header("content-encoding"),
            coding,
            "RFC 9110 §12.5.3: Accept-Encoding: {accept:?}"
        );
        let body = match coding {
            Some("br") => PAGE_BR,
            Some(_) => PAGE_GZ,
            None => PAGE,
        };
        assert_eq!(response.body, body, "{accept:?}");
        assert_eq!(
            response.header("vary"),
            Some("Accept-Encoding"),
            "RFC 9110 §12.5.5: Accept-Encoding: {accept:?}"
        );
    }
}

#[test]
fn each_representation_has_a_strong_tag_of_its_own() {
    let tree = Tree::new();
    let proxy = tree.serve(json!([]));
    let mut client = proxy.client();
    let tags = ["", "Accept-Encoding: br\r\n", "Accept-Encoding: gzip\r\n"]
        .map(|fields| etag(&get(&mut client, "/page.html", fields)));
    for tag in &tags {
        assert!(!tag.starts_with("W/"), "{tag}");
    }
    assert!(
        tags[0] != tags[1] && tags[1] != tags[2] && tags[0] != tags[2],
        "RFC 9110 §8.8.1: one strong tag on two representations would be weak: {tags:?}"
    );
    let [identity, br, _] = &tags;
    let stale = get(
        &mut client,
        "/page.html",
        &format!("Accept-Encoding: br\r\nIf-None-Match: {identity}\r\n"),
    );
    assert_eq!(
        (stale.status, stale.body.as_slice()),
        (200, PAGE_BR),
        "the identity tag does not revalidate the brotli representation"
    );
    let fresh = get(
        &mut client,
        "/page.html",
        &format!("Accept-Encoding: br\r\nIf-None-Match: {br}\r\n"),
    );
    assert_eq!(
        (fresh.status, fresh.header("etag")),
        (304, Some(br.as_str()))
    );
    let other = get(
        &mut client,
        "/page.html",
        &format!("If-None-Match: {br}\r\n"),
    );
    assert_eq!(
        (other.status, other.body.as_slice()),
        (200, PAGE),
        "the brotli tag does not revalidate the identity representation"
    );
}

#[test]
fn a_file_without_sidecars_does_not_vary() {
    let tree = Tree::new();
    let proxy = tree.serve(json!([]));
    let mut client = proxy.client();
    let response = get(&mut client, "/plain.txt", "Accept-Encoding: br, gzip\r\n");
    assert_eq!(
        (response.header("content-encoding"), response.header("vary")),
        (None, None),
        "{}",
        response.head
    );
}

#[test]
fn a_head_gets_the_fields_of_its_get() {
    let tree = Tree::new();
    let proxy = tree.serve(json!([]));
    let mut client = proxy.client();
    for (path, fields) in [
        ("/page.html", ""),
        ("/page.html", "Accept-Encoding: br\r\n"),
        ("/page.html", "Accept-Encoding: gzip\r\n"),
        ("/plain.txt", ""),
        ("/dir/", ""),
    ] {
        let get = request(&mut client, "GET", path, fields);
        let head = request(&mut client, "HEAD", path, fields);
        assert_eq!((get.status, head.status), (200, 200), "{path}");
        for name in [
            "content-type",
            "content-encoding",
            "content-length",
            "etag",
            "last-modified",
            "accept-ranges",
            "vary",
        ] {
            assert_eq!(
                head.header(name),
                get.header(name),
                "RFC 9110 §9.3.2: the HEAD of {path} ({fields:?}) has the {name} of its GET"
            );
        }
    }
    assert_eq!(
        get(&mut client, "/plain.txt", "").body,
        PLAIN,
        "no HEAD sent a body"
    );
}

#[test]
fn methods_the_file_server_does_not_answer_get_405_with_allow() {
    let tree = Tree::new();
    let proxy = tree.serve(json!([]));
    let mut client = proxy.client();
    for method in ["POST", "PUT", "DELETE", "PATCH", "OPTIONS"] {
        let response = request(&mut client, method, "/plain.txt", "Content-Length: 0\r\n");
        assert_eq!(
            (response.status, response.header("allow")),
            (405, Some("GET, HEAD")),
            "RFC 9110 §15.5.6: {method}"
        );
    }
}

#[test]
fn a_directory_answers_with_its_index_and_without_a_redirect() {
    let tree = Tree::new();
    let proxy = tree.serve(json!([]));
    let mut client = proxy.client();
    let index = std::fs::read(tree.root().join("dir/index.html")).unwrap();
    for path in ["/dir/", "/dir", "/dir/index.html"] {
        let response = get(&mut client, path, "");
        assert_eq!(
            (response.status, &response.body, response.header("location")),
            (200, &index, None),
            "{path}"
        );
        assert_eq!(
            response.header("content-type"),
            Some("text/html; charset=utf-8")
        );
    }
    for path in ["/noindex/", "/noindex", "/"] {
        assert_eq!(
            get(&mut client, path, "").status,
            404,
            "no listing of {path}"
        );
    }
}

#[test]
fn a_file_is_not_found_under_its_name_with_a_slash() {
    let tree = Tree::new();
    let proxy = tree.serve(json!([]));
    let mut client = proxy.client();
    assert_eq!(get(&mut client, "/plain.txt", "").body, PLAIN);
    for path in [
        "/plain.txt/",
        "/plain.txt//",
        "/plain.txt%2f",
        "/plain.txt/.",
        "/dir/index.html/",
    ] {
        assert_eq!(get(&mut client, path, "").status, 404, "{path}");
    }
    let root = tree.root();
    let proxy = Proxy::start(site(json!([
        { "tryFiles": { "root": root, "paths": ["{path}", "/plain.txt"] } },
        { "files": { "root": root } },
    ])));
    assert_eq!(get(&mut proxy.client(), "/plain.txt/", "").body, PLAIN);
}

#[test]
fn a_request_path_cannot_leave_the_root() {
    let tree = Tree::new();
    let proxy = tree.serve(json!([]));
    for (target, status, body) in [
        ("/../secret", 400, None),
        ("/dir/../../secret", 400, None),
        ("/%2e%2e/secret", 400, None),
        ("/%2E%2E/secret", 400, None),
        ("/%2e%2e%2fsecret", 400, None),
        ("/dir/..%2f..%2fsecret", 400, None),
        ("/dir/../plain.txt", 200, Some(PLAIN)),
        ("/dir/%2e%2e/plain.txt", 200, Some(PLAIN)),
        ("/dir%2f..%2fplain.txt", 200, Some(PLAIN)),
        ("/./plain.txt", 200, Some(PLAIN)),
        ("//plain.txt", 200, Some(PLAIN)),
        ("/plain.txt%00", 404, None),
        ("/plain.txt%00.html", 404, None),
        ("/%252e%252e/secret", 404, None),
    ] {
        let mut client = proxy.client();
        let response = get(&mut client, target, "");
        assert_eq!(response.status, status, "RFC 9110 §17.3: {target}");
        if let Some(body) = body {
            assert_eq!(response.body, body, "{target}");
        }
    }
}

/// A value of the request picks a directory below the one the config names, never one above it.
#[test]
fn a_value_in_a_root_cannot_leave_the_directory_the_config_names() {
    let dir = tempfile::tempdir().unwrap();
    let write = |name: &str, text: &str| {
        let path = dir.path().join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    };
    write("sites/alice/page.txt", "alice");
    write("sites/alice/notes/page.txt", "notes");
    write("page.txt", "outside");
    write("other/page.txt", "other");
    let at = |rest: &str| format!("{}/{rest}", dir.path().display());
    let proxy = Proxy::start(site(json!([
        {
            "when": { "header": { "x-probe": "*" } },
            "routes": [
                {
                    "when": { "file": { "root": at("sites/{query.user}"), "paths": ["{path}"] } },
                    "respond": { "body": "found" },
                },
                { "respond": { "body": "not found" } },
            ],
        },
        { "when": { "header": { "x-dir": "*" } }, "files": { "root": "{query.user}" } },
        { "when": { "header": { "x-dots": "*" } }, "files": { "root": at("sites/.{query.user}") } },
        { "when": { "header": { "x-own": "*" } }, "files": { "root": at("other/../sites/{query.user}") } },
        { "files": { "root": at("sites/{query.user}") } },
    ])));
    let mut client = proxy.client();
    for (user, fields, found) in [
        ("alice", "", "alice"),
        ("alice/notes", "", "notes"),
        ("alice", "X-Own: 1\r\n", "alice"),
    ] {
        let answer = get(&mut client, &format!("/page.txt?user={user}"), fields);
        assert_eq!(
            (answer.status, &*answer.text()),
            (200, found),
            "{user} {fields}"
        );
    }
    for (user, fields) in [
        ("..", ""),
        ("%2e%2e", ""),
        ("..%2f", ""),
        ("alice/../..", ""),
        ("..", "X-Own: 1\r\n"),
        (".", "X-Dots: 1\r\n"),
    ] {
        let answer = get(&mut client, &format!("/page.txt?user={user}"), fields);
        assert_eq!(answer.status, 404, "{user} {fields}: {}", answer.text());
    }
    for (user, seen) in [("alice", "found"), ("..", "not found")] {
        let answer = get(
            &mut client,
            &format!("/page.txt?user={user}"),
            "X-Probe: 1\r\n",
        );
        assert_eq!(answer.text(), seen, "{user}");
    }
    let whole = format!("{}?user=", at("page.txt"));
    let answer = get(&mut client, &whole, "X-Dir: 1\r\n");
    assert_eq!(answer.status, 404, "an empty root: {}", answer.text());
}

#[test]
fn the_file_servers_own_sidecars_are_never_served() {
    let tree = Tree::new();
    tree.write("tagged.txt", b"a file with an ETag sidecar\n");
    tree.write("tagged.txt.etag", b"\"v1\"\n");
    let proxy = Proxy::start(site(json!([{ "files": {
        "root": tree.root(),
        "precompressed": ["br", "gzip"],
        "etagSidecar": ".etag",
    } }])));
    let mut client = proxy.client();
    assert_eq!(
        get(&mut client, "/tagged.txt", "").header("etag"),
        Some("\"v1\"")
    );
    for path in [
        "/page.html.br",
        "/page.html.gz",
        "/tagged.txt.etag",
        "/page.html.br/",
        "/page.html.gz/",
        "/tagged.txt.etag/",
    ] {
        assert_eq!(get(&mut client, path, "").status, 404, "{path}");
    }
}

#[test]
fn a_symlink_under_the_root_is_followed() {
    let tree = Tree::new();
    std::os::unix::fs::symlink("../secret", tree.root().join("link.txt")).unwrap();
    let proxy = tree.serve(json!([]));
    let mut client = proxy.client();
    let response = get(&mut client, "/link.txt", "");
    assert_eq!(
        (response.status, response.body.as_slice()),
        (200, &b"outside the root\n"[..])
    );
}

#[test]
fn content_types_by_extension_with_a_charset_on_text() {
    let tree = Tree::new();
    let cases = [
        ("a.html", "text/html; charset=utf-8"),
        ("b.HTM", "text/html; charset=utf-8"),
        ("c.css", "text/css; charset=utf-8"),
        ("d.js", "text/javascript; charset=utf-8"),
        ("e.json", "application/json"),
        ("f.svg", "image/svg+xml"),
        ("g.png", "image/png"),
        ("h.woff2", "font/woff2"),
        ("i.wasm", "application/wasm"),
        ("j.unknown", "application/octet-stream"),
        ("noextension", "application/octet-stream"),
    ];
    for (name, _) in cases {
        tree.write(&format!("types/{name}"), b"x");
    }
    let proxy = tree.serve(json!([]));
    let mut client = proxy.client();
    for (name, content_type) in cases {
        let response = get(&mut client, &format!("/types/{name}"), "");
        assert_eq!(
            response.header("content-type"),
            Some(content_type),
            "RFC 9110 §8.3: {name}"
        );
    }
}

#[test]
fn a_changed_file_is_answered_with_its_new_validators() {
    let tree = Tree::new();
    let proxy = tree.serve(json!([]));
    let mut client = proxy.client();
    let before = get(&mut client, "/plain.txt", "");
    tree.write("plain.txt", b"new bytes");
    tree.touch("plain.txt", UNIX_EPOCH + Duration::from_secs(MTIME + 60));
    std::thread::sleep(Duration::from_millis(1100));
    let after = get(
        &mut client,
        "/plain.txt",
        &format!("If-None-Match: {}\r\n", etag(&before)),
    );
    assert_eq!(
        (after.status, after.body.as_slice()),
        (200, &b"new bytes"[..]),
        "RFC 9110 §8.8.3: the old tag does not revalidate the new bytes"
    );
    assert_ne!(after.header("etag"), before.header("etag"));
    assert_eq!(
        after.header("last-modified"),
        Some("Sun, 06 Nov 1994 08:50:37 GMT"),
        "RFC 9110 §8.8.2.1"
    );
}

#[test]
fn a_named_pipe_is_not_found_and_holds_up_nothing() {
    let tree = Tree::new();
    for name in ["pipe", "plain.txt.br", "plain.txt.etag"] {
        let path = CString::new(tree.root().join(name).into_os_string().into_vec()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
    }
    let mut files = tree.files();
    files["files"]["etagSidecar"] = json!(".etag");
    let proxy = Proxy::start(site(json!([files])));
    let mut client = proxy.client();
    assert_eq!(get(&mut client, "/pipe", "").status, 404);
    let plain = get(&mut client, "/plain.txt", "Accept-Encoding: br\r\n");
    assert_eq!((plain.status, plain.body.as_slice()), (200, PLAIN));
}
