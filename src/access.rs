use crate::decimal::{self, padded};
use crate::exchange::{ASpan, CacheResult, Exchange};
use crate::msg::{Status, Version};
use crate::plan::LogId;
use crate::plan::template::write_ip;
use std::cell::{Cell, RefCell};
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

pub(crate) const FLUSH_AT: usize = 32 * 1024;
const CAPACITY: usize = 64 * 1024;

#[derive(Debug, Default)]
pub(crate) struct Files {
    files: Box<[Option<File>]>,
}

#[derive(Debug)]
pub(crate) struct OpenFailure {
    pub path: PathBuf,
    pub error: io::Error,
}

impl Files {
    pub fn open(paths: &[PathBuf]) -> (Files, Vec<OpenFailure>) {
        let mut failures = Vec::new();
        let files = paths
            .iter()
            .map(|path| {
                OpenOptions::new()
                    .append(true)
                    .create(true)
                    .mode(0o640)
                    .open(path)
                    .map_err(|error| {
                        failures.push(OpenFailure {
                            path: path.clone(),
                            error,
                        })
                    })
                    .ok()
            })
            .collect();
        (Files { files }, failures)
    }

    fn get(&self, log: LogId) -> Option<&File> {
        self.files.get(log.0 as usize)?.as_ref()
    }
}

pub(crate) fn request_fields(ex: &mut Exchange) -> ASpan {
    let Exchange {
        req,
        conn,
        client,
        arena,
        ..
    } = ex;
    arena.build(|out| {
        let (mut agent, mut referer) = (None, None);
        for (name, value, _) in req.fields.live() {
            match name {
                b"user-agent" if agent.is_none() => agent = Some(value),
                b"referer" if referer.is_none() => referer = Some(value),
                _ => {}
            }
        }
        out.extend_from_slice(b"\"remote_ip\":\"");
        write_ip(out, *client);
        out.extend_from_slice(b"\",\"remote_port\":");
        decimal::push(out, conn.remote.port().into());
        out.extend_from_slice(b",\"host\":");
        push_str(out, req.host());
        out.extend_from_slice(b",\"method\":");
        push_str(out, req.method_bytes());
        out.extend_from_slice(b",\"target\":");
        push_str(out, req.raw_target());
        out.extend_from_slice(b",\"proto\":\"");
        out.extend_from_slice(proto(req.version));
        out.extend_from_slice(b"\",\"user_agent\":");
        push_opt(out, agent);
        out.extend_from_slice(b",\"referer\":");
        push_opt(out, referer);
        out.extend_from_slice(NO_AUTH);
    })
}

const NO_AUTH: &[u8] = b",\"auth\":null,\"user\":null";

pub(crate) fn auth_fields(ex: &mut Exchange, request: ASpan) -> ASpan {
    let Exchange { arena, auth, .. } = ex;
    let Some(auth) = auth else {
        return request;
    };
    let user = auth.user.map(|user| arena.get(user).to_vec());
    let sent = request.start as usize..request.end as usize - NO_AUTH.len();
    arena.build(|out| {
        out.extend_from_within(sent);
        out.extend_from_slice(b",\"auth\":");
        push_opt(out, auth.result.map(|result| result.name().as_bytes()));
        out.extend_from_slice(b",\"user\":");
        push_opt(out, user.as_deref());
    })
}

pub(crate) struct Line<'a> {
    pub ts: Duration,
    pub request: &'a [u8],
    pub status: Status,
    pub bytes: u64,
    pub duration: Duration,
    pub upstream: Option<(&'a str, u16)>,
    pub cache: Option<CacheResult>,
}

impl Line<'_> {
    pub fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(b"{\"ts\":\"");
        push_ts(out, self.ts);
        out.extend_from_slice(b"\",");
        out.extend_from_slice(self.request);
        out.extend_from_slice(b",\"status\":");
        decimal::push(out, self.status.code().into());
        out.extend_from_slice(b",\"bytes\":");
        decimal::push(out, self.bytes);
        out.extend_from_slice(b",\"duration\":");
        decimal::push_seconds(out, self.duration.as_micros() as u64);
        out.extend_from_slice(b",\"upstream\":");
        match self.upstream {
            None => out.extend_from_slice(b"null"),
            Some((host, port)) => {
                out.push(b'"');
                let bracket = host.contains(':') && !host.starts_with('[');
                if bracket {
                    out.push(b'[');
                }
                push_escaped(out, host.as_bytes());
                if bracket {
                    out.push(b']');
                }
                out.push(b':');
                decimal::push(out, port.into());
                out.push(b'"');
            }
        }
        out.extend_from_slice(b",\"cache\":");
        match self.cache {
            None => out.extend_from_slice(b"null"),
            Some(result) => {
                out.push(b'"');
                out.extend_from_slice(result.name().as_bytes());
                out.push(b'"');
            }
        }
        out.extend_from_slice(b"}\n");
    }
}

#[derive(Default)]
pub(crate) struct Writer {
    files: RefCell<Arc<Files>>,
    pending: RefCell<Vec<Vec<u8>>>,
    scratch: RefCell<Vec<u8>>,
    dropped: Cell<u64>,
    writes: Cell<u64>,
}

impl Writer {
    pub fn new(files: Arc<Files>) -> Writer {
        let writer = Writer::default();
        writer.adopt(&files);
        writer
    }

    pub(crate) fn append(&self, files: &Arc<Files>, log: LogId, line: impl FnOnce(&mut Vec<u8>)) {
        let Some(file) = files.get(log) else {
            self.dropped.set(self.dropped.get() + 1);
            return;
        };
        if !Arc::ptr_eq(files, &self.files.borrow()) {
            let mut scratch = self.scratch.borrow_mut();
            line(&mut scratch);
            self.write(file, &mut scratch);
            return;
        }
        let mut pending = self.pending.borrow_mut();
        let buf = &mut pending[log.0 as usize];
        if buf.capacity() == 0 {
            buf.reserve(CAPACITY);
        }
        line(buf);
        if buf.len() >= FLUSH_AT {
            self.write(file, buf);
        }
    }

    pub fn adopt(&self, files: &Arc<Files>) {
        if Arc::ptr_eq(files, &self.files.borrow()) {
            return;
        }
        self.flush();
        *self.files.borrow_mut() = files.clone();
        self.pending
            .borrow_mut()
            .resize_with(files.files.len(), Vec::new);
    }

    pub fn flush(&self) {
        let files = self.files.borrow();
        for (i, buf) in self.pending.borrow_mut().iter_mut().enumerate() {
            if let Some(file) = files.get(LogId(i as u16))
                && !buf.is_empty()
            {
                self.write(file, buf);
            }
        }
    }

    fn write(&self, mut file: &File, buf: &mut Vec<u8>) {
        self.writes.set(self.writes.get() + 1);
        let lost = match file.write(buf) {
            Ok(n) => &buf[n..],
            Err(_) => &buf[..],
        };
        if !lost.is_empty() {
            let lines = memchr::memchr_iter(b'\n', lost).count() as u64;
            self.dropped.set(self.dropped.get() + lines);
        }
        buf.clear();
    }

    pub fn take_dropped(&self) -> u64 {
        self.dropped.replace(0)
    }

    #[cfg(test)]
    pub fn writes(&self) -> u64 {
        self.writes.get()
    }
}

impl Drop for Writer {
    fn drop(&mut self) {
        self.flush();
    }
}

fn proto(version: Version) -> &'static [u8] {
    match version {
        Version::Http10 => b"HTTP/1.0",
        Version::Http11 => b"HTTP/1.1",
        Version::H2 => b"HTTP/2",
        Version::H3 => b"HTTP/3",
    }
}

fn push_ts(out: &mut Vec<u8>, since_epoch: Duration) {
    let (days, s) = (
        since_epoch.as_secs() / 86_400,
        (since_epoch.as_secs() % 86_400) as u32,
    );
    let (year, month, day) = crate::runtime::civil(days as i64);
    let mut text = *b"1970-01-01T00:00:00.000Z";
    text[..4].copy_from_slice(&padded::<4>(year as u32));
    text[5..7].copy_from_slice(&padded::<2>(month as u32));
    text[8..10].copy_from_slice(&padded::<2>(day as u32));
    text[11..13].copy_from_slice(&padded::<2>(s / 3600));
    text[14..16].copy_from_slice(&padded::<2>(s / 60 % 60));
    text[17..19].copy_from_slice(&padded::<2>(s % 60));
    text[20..23].copy_from_slice(&padded::<3>(since_epoch.subsec_millis()));
    out.extend_from_slice(&text);
}

fn push_opt(out: &mut Vec<u8>, value: Option<&[u8]>) {
    match value {
        Some(value) => push_str(out, value),
        None => out.extend_from_slice(b"null"),
    }
}

fn push_str(out: &mut Vec<u8>, bytes: &[u8]) {
    out.push(b'"');
    push_escaped(out, bytes);
    out.push(b'"');
}

fn push_escaped(out: &mut Vec<u8>, bytes: &[u8]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    // Nearly every string is plain. Without an early exit the compiler looks at 16 bytes at a time.
    let is_plain = |b: &u8| matches!(b, 0x20..0x7f) & (*b != b'"') & (*b != b'\\');
    if bytes.iter().fold(true, |plain, b| plain & is_plain(b)) {
        return out.extend_from_slice(bytes);
    }
    for chunk in bytes.utf8_chunks() {
        let valid = chunk.valid().as_bytes();
        let mut from = 0;
        for (i, &b) in valid.iter().enumerate() {
            let escape: &[u8] = match b {
                b'"' => b"\\\"",
                b'\\' => b"\\\\",
                0..0x20 | 0x7f => &[
                    b'\\',
                    b'u',
                    b'0',
                    b'0',
                    HEX[(b >> 4) as usize],
                    HEX[(b & 15) as usize],
                ],
                _ => continue,
            };
            out.extend_from_slice(&valid[from..i]);
            out.extend_from_slice(escape);
            from = i + 1;
        }
        out.extend_from_slice(&valid[from..]);
        if !chunk.invalid().is_empty() {
            out.extend_from_slice(b"\\ufffd");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exchange::{Auth, AuthResult, ConnInfo, Proto, Scheme};
    use crate::plan::{ListenerKey, ListenerKind};
    use serde_json::{Value, json};

    fn escaped(bytes: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        push_str(&mut out, bytes);
        out
    }

    fn parsed(bytes: &[u8]) -> String {
        let out = escaped(bytes);
        serde_json::from_slice::<String>(&out)
            .unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(&out)))
    }

    #[test]
    fn strings_escape_quotes_backslashes_and_control_bytes() {
        assert_eq!(escaped(b"plain/path?q=1"), b"\"plain/path?q=1\"");
        assert_eq!(escaped(b"a\"b\\c"), b"\"a\\\"b\\\\c\"");
        assert_eq!(
            escaped(b"\x00\t\n\x1b\x7f"),
            b"\"\\u0000\\u0009\\u000a\\u001b\\u007f\""
        );
        assert_eq!(parsed(b"a\"b\\c\x01"), "a\"b\\c\u{1}");
    }

    #[test]
    fn a_byte_to_escape_is_found_wherever_it_stands() {
        for len in [1, 15, 16, 17, 40] {
            for (at, byte) in (0..len).flat_map(|at| (0..=u8::MAX).map(move |b| (at, b))) {
                let mut text = vec![b'a'; len];
                text[at] = byte;
                assert_eq!(parsed(&text), String::from_utf8_lossy(&text));
            }
        }
    }

    #[test]
    fn invalid_utf8_becomes_a_replacement_character_and_valid_utf8_stays() {
        assert_eq!(
            parsed("caf\u{e9} \u{1f600}".as_bytes()),
            "caf\u{e9} \u{1f600}"
        );
        assert_eq!(parsed(b"a\xffb\xc3"), "a\u{fffd}b\u{fffd}");
        assert_eq!(
            parsed(b"\xe2\x82"),
            "\u{fffd}",
            "one truncated sequence, one mark"
        );
    }

    #[test]
    fn timestamps_are_rfc3339_utc_with_milliseconds() {
        let ts = |secs, millis| {
            let mut out = Vec::new();
            push_ts(
                &mut out,
                Duration::from_secs(secs) + Duration::from_millis(millis),
            );
            String::from_utf8(out).unwrap()
        };
        assert_eq!(ts(0, 0), "1970-01-01T00:00:00.000Z");
        assert_eq!(ts(784_111_777, 123), "1994-11-06T08:49:37.123Z");
        assert_eq!(ts(951_782_400, 999), "2000-02-29T00:00:00.999Z");
        assert_eq!(ts(1_798_761_599, 7), "2026-12-31T23:59:59.007Z");
    }

    fn exchange(raw: &[(&str, &str)]) -> Exchange {
        let conn = ConnInfo {
            remote: "[2001:db8::1]:40000".parse().unwrap(),
            scheme: Scheme::Https,
            proto: Proto::H2,
            listener: ListenerKey {
                addr: "[::]:443".parse().unwrap(),
                kind: ListenerKind::Https,
            },
        };
        let mut ex = Exchange::new(conn, 0);
        ex.req
            .set_line(b"GET", b"/api/x?q=\"1\"", Version::H2)
            .unwrap();
        ex.req.set_host(b"App.Example.com:443");
        for (name, value) in raw {
            ex.req.push_field(name.as_bytes(), value.as_bytes());
        }
        ex
    }

    fn line(ex: &Exchange, request: ASpan, upstream: Option<(&str, u16)>) -> (String, Value) {
        let mut out = Vec::new();
        Line {
            ts: Duration::from_millis(784_111_777_123),
            request: ex.arena.get(request),
            status: Status::new(502).unwrap(),
            bytes: 1234,
            duration: Duration::from_micros(1_500_042),
            upstream,
            cache: ex.cache,
        }
        .write(&mut out);
        assert_eq!(out.last(), Some(&b'\n'));
        assert_eq!(memchr::memchr_iter(b'\n', &out).count(), 1, "one line");
        let value = serde_json::from_slice(&out).unwrap();
        (String::from_utf8(out).unwrap(), value)
    }

    #[test]
    fn a_line_holds_every_field_in_order() {
        let mut ex = exchange(&[
            ("User-Agent", "curl/8.5.0"),
            ("Referer", "https://example.com/\x01"),
            ("User-Agent", "second"),
        ]);
        let request = request_fields(&mut ex);
        ex.cache = Some(CacheResult::Stale);
        ex.req.strip_prefix(b"/api");
        let (text, value) = line(&ex, request, Some(("::1", 8080)));
        let keys = [
            "ts",
            "remote_ip",
            "remote_port",
            "host",
            "method",
            "target",
            "proto",
            "user_agent",
            "referer",
            "auth",
            "user",
            "status",
            "bytes",
            "duration",
            "upstream",
            "cache",
        ];
        let at: Vec<usize> = keys
            .iter()
            .map(|k| text.find(&format!("\"{k}\":")).expect(k))
            .collect();
        assert!(at.is_sorted(), "fields in order: {text}");
        assert_eq!(value.as_object().unwrap().len(), keys.len());
        assert_eq!(
            value,
            json!({
                "ts": "1994-11-06T08:49:37.123Z",
                "remote_ip": "2001:db8::1",
                "remote_port": 40000,
                "host": "app.example.com",
                "method": "GET",
                "target": "/api/x?q=\"1\"",
                "proto": "HTTP/2",
                "user_agent": "curl/8.5.0",
                "referer": "https://example.com/\u{1}",
                "auth": null,
                "user": null,
                "status": 502,
                "bytes": 1234,
                "duration": 1.500042,
                "upstream": "[::1]:8080",
                "cache": "stale",
            })
        );
    }

    #[test]
    fn auth_steps_add_their_result_and_the_user() {
        let mut ex = exchange(&[("Referer", "r")]);
        let request = request_fields(&mut ex);
        let user = ex.arena.push(b"a\"b\n");
        ex.auth = Some(Box::new(Auth {
            result: Some(AuthResult::Denied),
            user: Some(user),
            ..Auth::default()
        }));
        let request = auth_fields(&mut ex, request);
        let (_, value) = line(&ex, request, None);
        assert_eq!(value["referer"], "r");
        assert_eq!(value["auth"], "denied");
        assert_eq!(value["user"], "a\"b\n");
        assert_eq!(value.as_object().unwrap().len(), 16);
    }

    #[test]
    fn absent_fields_and_no_upstream_are_null() {
        let mut ex = exchange(&[]);
        let request = request_fields(&mut ex);
        let (_, value) = line(&ex, request, None);
        assert_eq!(value["user_agent"], Value::Null);
        assert_eq!(value["referer"], Value::Null);
        assert_eq!(value["upstream"], Value::Null);
    }

    fn files(dir: &tempfile::TempDir, names: &[&str]) -> Arc<Files> {
        let paths: Vec<PathBuf> = names.iter().map(|n| dir.path().join(n)).collect();
        let (files, failures) = Files::open(&paths);
        assert!(failures.is_empty(), "{failures:?}");
        Arc::new(files)
    }

    fn text(dir: &tempfile::TempDir, name: &str) -> String {
        std::fs::read_to_string(dir.path().join(name)).unwrap_or_default()
    }

    fn numbered(n: usize) -> impl FnOnce(&mut Vec<u8>) {
        move |out| {
            let _ = writeln!(out, "{{\"n\":{n},\"pad\":\"{}\"}}", "x".repeat(200));
        }
    }

    #[test]
    fn lines_are_written_in_batches_of_whole_lines() {
        let dir = tempfile::tempdir().unwrap();
        let files = files(&dir, &["a.log", "b.log"]);
        let writer = Writer::new(files.clone());
        let lines = 2_000;
        for n in 0..lines {
            writer.append(&files, LogId((n % 2) as u16), numbered(n));
        }
        let before_flush = writer.writes();
        writer.flush();
        let (a, b) = (text(&dir, "a.log"), text(&dir, "b.log"));
        let parsed = |text: &str| -> Vec<u64> {
            text.lines()
                .map(|l| {
                    serde_json::from_str::<Value>(l).unwrap()["n"]
                        .as_u64()
                        .unwrap()
                })
                .collect()
        };
        assert_eq!(parsed(&a), (0..lines as u64).step_by(2).collect::<Vec<_>>());
        assert_eq!(parsed(&b), (1..lines as u64).step_by(2).collect::<Vec<_>>());
        let bytes = a.len() + b.len();
        assert!(
            before_flush <= (bytes / FLUSH_AT) as u64,
            "{before_flush} writes for {bytes} bytes before the flush"
        );
        assert!(writer.writes() <= before_flush + 2);
        assert_eq!(writer.take_dropped(), 0);
    }

    #[test]
    fn a_failed_write_drops_and_counts_its_lines() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("read-only.log");
        std::fs::write(&path, b"").unwrap();
        let files = Arc::new(Files {
            files: Box::new([Some(File::open(&path).unwrap()), None]),
        });
        let writer = Writer::new(files.clone());
        for n in 0..3 {
            writer.append(&files, LogId(0), numbered(n));
        }
        writer.append(&files, LogId(1), numbered(3));
        writer.flush();
        assert_eq!(writer.take_dropped(), 4, "3 failed to write, 1 had no file");
        assert_eq!(writer.take_dropped(), 0);
        assert_eq!(std::fs::read(&path).unwrap(), b"");
    }

    #[test]
    fn adopting_new_files_writes_pending_lines_to_the_old_ones() {
        let dir = tempfile::tempdir().unwrap();
        let old = files(&dir, &["access.log"]);
        let writer = Writer::new(old.clone());
        writer.append(&old, LogId(0), numbered(1));
        std::fs::rename(
            dir.path().join("access.log"),
            dir.path().join("access.log.1"),
        )
        .unwrap();
        let new = files(&dir, &["access.log"]);
        writer.adopt(&new);
        assert_eq!(text(&dir, "access.log.1").lines().count(), 1);
        writer.append(&new, LogId(0), numbered(2));
        writer.append(&old, LogId(0), numbered(3));
        assert_eq!(
            text(&dir, "access.log.1").lines().count(),
            2,
            "a request that began under the old files is written to them at once"
        );
        drop(writer);
        assert_eq!(
            text(&dir, "access.log").lines().count(),
            1,
            "written on drop"
        );
    }
}
