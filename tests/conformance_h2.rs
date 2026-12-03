//! What RFC 9113 (HTTP/2) and RFC 7541 (HPACK) require of the proxy as an HTTP/2 server, and
//! the attacks on HTTP/2 servers that h2spec does not try, through the real binary over TLS
//! with ALPN h2. docs/conformance/http2.md names the requirement or the attack each test holds
//! the proxy to.
//!
//! The requests and attacks are frames built here, written by a client that sends them as
//! given. An attack sends a bounded amount on one connection, and its test checks how that
//! connection ends, that another connection to the same core is served meanwhile, and, where
//! `/proc` tells them, that the proxy's memory and CPU time grew by no more than a bound.

mod support;

use serde_json::{Value, json};
use std::collections::VecDeque;
use std::future::poll_fn;
use std::io::{self, Read};
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::Poll;
use std::time::{Duration, Instant};
use support::clients::{H2, TlsStream};
use support::{Origin, PATIENCE, Proxy, Reserved, ok};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{mpsc, oneshot};

const HOST: &str = "h2.test";

const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

// RFC 9113 §6 frame types and flags, §7 error codes, §6.5.2 settings.
const DATA: u8 = 0x0;
const HEADERS: u8 = 0x1;
const PRIORITY: u8 = 0x2;
const RST_STREAM: u8 = 0x3;
const SETTINGS: u8 = 0x4;
const PING: u8 = 0x6;
const GOAWAY: u8 = 0x7;
const WINDOW_UPDATE: u8 = 0x8;
const CONTINUATION: u8 = 0x9;

const END_STREAM: u8 = 0x1;
const ACK: u8 = 0x1;
const END_HEADERS: u8 = 0x4;

const PROTOCOL_ERROR: u32 = 0x1;
const REFUSED_STREAM: u32 = 0x7;
const CANCEL: u32 = 0x8;
const ENHANCE_YOUR_CALM: u32 = 0xb;

const SETTINGS_MAX_CONCURRENT_STREAMS: u16 = 0x3;
const SETTINGS_INITIAL_WINDOW_SIZE: u16 = 0x4;
/// RFC 8441 §3.
const SETTINGS_ENABLE_CONNECT_PROTOCOL: u16 = 0x8;

/// What the frame budget covers at once (`BUDGET_BURST` in `src/proto/h2/engine.rs`).
const BURST: usize = 1000;
/// Frames a flood sends: half as many again as the budget covers. Past its GOAWAY the proxy
/// reads at most 64 KiB before it closes, and a close with input unread resets the connection,
/// which can discard the GOAWAY on its way to the client. Each flood stays within that.
const FLOOD: usize = BURST * 3 / 2;

/// The body of `/big`.
const BIG: usize = 256 * 1024;

type Io = TlsStream<tokio::net::TcpStream>;

/// The proxy serving `routes` for `HOST` on an HTTPS listener with ALPN h2 (self-signed, as
/// the certificate files do not exist), on one core unless `top` says otherwise, with more
/// top-level keys from `top`.
fn h2_proxy(routes: Value, mut top: Value) -> (Proxy, Reserved) {
    let port = Reserved::new();
    let site = json!({
        "name": HOST,
        "hosts": [HOST],
        "tls": {
            "cert": "/nonexistent/h2.crt",
            "key": "/nonexistent/h2.key",
            "redirectHttp": false,
            "http3": false,
        },
        "routes": routes,
    });
    top["listen"] = json!({ "http": [], "https": [port.addr] });
    if top.get("workers").is_none() {
        top["workers"] = json!(1);
    }
    (Proxy::start_with(json!([site]), top), port)
}

/// `/hold` waits on `origin`, `/big` is `BIG` bytes, anything else is "ok".
fn routes(origin: &Origin) -> Value {
    json!([
        { "when": { "path": "/hold" }, "proxy": origin.url() },
        { "when": { "path": "/big" }, "respond": { "body": "b".repeat(BIG) } },
        { "respond": { "body": "ok" } },
    ])
}

/// A frame: its header (RFC 9113 §4.1) and payload.
fn frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
    let len = payload.len().to_be_bytes();
    let mut out = vec![len[5], len[6], len[7], kind, flags];
    out.extend_from_slice(&stream.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn settings(values: &[(u16, u32)]) -> Vec<u8> {
    let mut payload = Vec::new();
    for (id, value) in values {
        payload.extend_from_slice(&id.to_be_bytes());
        payload.extend_from_slice(&value.to_be_bytes());
    }
    frame(SETTINGS, 0, 0, &payload)
}

fn ping(opaque: &[u8; 8]) -> Vec<u8> {
    frame(PING, 0, 0, opaque)
}

fn data(stream: u32, payload: &[u8], end_stream: bool) -> Vec<u8> {
    frame(
        DATA,
        if end_stream { END_STREAM } else { 0 },
        stream,
        payload,
    )
}

fn rst_stream(stream: u32, code: u32) -> Vec<u8> {
    frame(RST_STREAM, 0, stream, &code.to_be_bytes())
}

fn window_update(stream: u32, increment: u32) -> Vec<u8> {
    frame(WINDOW_UPDATE, 0, stream, &increment.to_be_bytes())
}

/// A PRIORITY frame that makes `stream` depend on `on` (RFC 9113 §6.3), weight 16.
fn priority(stream: u32, on: u32) -> Vec<u8> {
    let mut payload = on.to_be_bytes().to_vec();
    payload.push(15);
    frame(PRIORITY, 0, stream, &payload)
}

/// An HPACK string length or index with a 7-bit prefix (RFC 7541 §5.1).
fn length(out: &mut Vec<u8>, mut n: usize) {
    if n < 127 {
        return out.push(n as u8);
    }
    out.push(127);
    n -= 127;
    while n >= 128 {
        out.push(n as u8 | 0x80);
        n >>= 7;
    }
    out.push(n as u8);
}

/// A field block of literals without indexing, new names, raw strings (RFC 7541 §6.2.2).
fn block(fields: &[(&str, &str)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (name, value) in fields {
        out.push(0);
        length(&mut out, name.len());
        out.extend_from_slice(name.as_bytes());
        length(&mut out, value.len());
        out.extend_from_slice(value.as_bytes());
    }
    out
}

/// The pseudo-header fields of a request for `path` on this site.
fn request(method: &'static str, path: &'static str) -> Vec<(&'static str, &'static str)> {
    vec![
        (":method", method),
        (":scheme", "https"),
        (":authority", HOST),
        (":path", path),
    ]
}

/// A HEADERS frame that carries a whole field block.
fn headers(stream: u32, fields: &[(&str, &str)], end_stream: bool) -> Vec<u8> {
    let flags = END_HEADERS | if end_stream { END_STREAM } else { 0 };
    frame(HEADERS, flags, stream, &block(fields))
}

/// A frame as the proxy sent it.
#[derive(Debug, Clone)]
struct Frame {
    kind: u8,
    flags: u8,
    stream: u32,
    payload: Vec<u8>,
}

impl Frame {
    /// The error code of a RST_STREAM or GOAWAY frame.
    fn code(&self) -> u32 {
        let at = if self.kind == GOAWAY { 4 } else { 0 };
        u32::from_be_bytes(self.payload[at..at + 4].try_into().unwrap())
    }

    /// The status of a response's HEADERS frame whose `:status` the proxy has not sent on
    /// this connection before: a static table index (RFC 7541 Appendix A), or a literal with
    /// the indexed name `:status` and a raw string.
    fn status(&self) -> u16 {
        assert_eq!(self.kind, HEADERS, "{self:?}");
        let block = &self.payload;
        match block[0] {
            0x88 => 200,
            0x89 => 204,
            0x8a => 206,
            0x8b => 304,
            0x8c => 400,
            0x8d => 404,
            0x8e => 500,
            0x08 | 0x48 if block[1] == 3 => {
                std::str::from_utf8(&block[2..5]).unwrap().parse().unwrap()
            }
            _ => panic!("a block that does not start with a status: {block:02x?}"),
        }
    }

    fn settings(&self) -> Vec<(u16, u32)> {
        assert_eq!(self.kind, SETTINGS, "{self:?}");
        self.payload
            .chunks(6)
            .map(|s| {
                let value = u32::from_be_bytes(s[2..6].try_into().unwrap());
                (u16::from_be_bytes([s[0], s[1]]), value)
            })
            .collect()
    }
}

/// An HTTP/2 connection whose frames are written as built here. One task moves the bytes both
/// ways (`drive`), and keeps every frame the proxy sends in a queue.
struct Raw {
    out: mpsc::UnboundedSender<Command>,
    read: mpsc::UnboundedReceiver<Frame>,
    /// Frames taken from `read` while a flood was looking for a GOAWAY.
    seen: VecDeque<Frame>,
}

/// What the task of a connection is asked to do.
enum Command {
    /// Write the bytes, and say whether they were.
    Write(Vec<u8>, oneshot::Sender<io::Result<()>>),
    /// Read from the proxy, or stop reading, as a client that takes nothing.
    Read(bool),
}

impl Raw {
    /// A connection past the client's preface: the preface and an empty SETTINGS frame.
    async fn connect(addr: SocketAddr) -> Raw {
        let io = TlsStream::connect_tokio(addr, HOST, &[b"h2"]).expect("a TLS handshake");
        assert_eq!(io.tls.alpn_protocol(), Some(&b"h2"[..]), "ALPN chose h2");
        let (out, commands) = mpsc::unbounded_channel();
        let (frames, read) = mpsc::unbounded_channel();
        tokio::spawn(drive(io, commands, frames));
        let mut raw = Raw {
            out,
            read,
            seen: VecDeque::new(),
        };
        let mut hello = PREFACE.to_vec();
        hello.extend_from_slice(&settings(&[]));
        raw.send(&hello).await.expect("the preface is written");
        raw
    }

    /// Writes `bytes`; an error once the proxy has closed the connection, or if the bytes
    /// are not taken within `limit`.
    async fn send_within(&mut self, bytes: &[u8], limit: Duration) -> io::Result<()> {
        let (done, written) = oneshot::channel();
        if self.out.send(Command::Write(bytes.to_vec(), done)).is_err() {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        match tokio::time::timeout(limit, written).await {
            Ok(Ok(result)) => result,
            Ok(Err(_)) => Err(io::ErrorKind::BrokenPipe.into()),
            Err(_) => Err(io::ErrorKind::TimedOut.into()),
        }
    }

    async fn send(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.send_within(bytes, PATIENCE).await
    }

    /// Stops or resumes reading what the proxy sends.
    fn reading(&mut self, on: bool) {
        let _ = self.out.send(Command::Read(on));
    }

    /// Writes `frames` `times` times over, or fewer once the proxy has sent a GOAWAY or
    /// closed the connection. Returns how many times they were written in full.
    async fn flood(&mut self, frames: &[u8], times: usize) -> usize {
        let per_write = (64 * 1024 / frames.len()).max(1);
        let mut sent = 0;
        while sent < times {
            while let Ok(frame) = self.read.try_recv() {
                self.seen.push_back(frame);
            }
            if self.seen.iter().any(|f| f.kind == GOAWAY) {
                break;
            }
            let n = per_write.min(times - sent);
            if self.send(&frames.repeat(n)).await.is_err() {
                break;
            }
            sent += n;
        }
        sent
    }

    /// The next frame; `None` once the proxy has closed the connection.
    async fn next(&mut self) -> Option<Frame> {
        if let Some(frame) = self.seen.pop_front() {
            return Some(frame);
        }
        tokio::time::timeout(PATIENCE, self.read.recv())
            .await
            .expect("a frame or the end of the connection in time")
    }

    /// The first frame that `wanted` accepts; the frames before it are dropped.
    async fn until(&mut self, wanted: impl Fn(&Frame) -> bool) -> Frame {
        loop {
            let frame = self.next().await.expect("the connection stays open");
            if wanted(&frame) {
                return frame;
            }
        }
    }

    /// Sends a PING and waits for its ACK: every frame sent before it has been handled.
    async fn sync(&mut self) {
        self.send(&ping(b"in sync!"))
            .await
            .expect("the PING is written");
        self.until(|f| f.kind == PING && f.flags & ACK != 0 && f.payload == b"in sync!")
            .await;
    }

    /// Reads to the end of the connection, which a GOAWAY has to announce; returns its
    /// error code.
    async fn goaway(&mut self) -> u32 {
        let mut code = None;
        while let Some(frame) = self.next().await {
            if frame.kind == GOAWAY {
                code = Some(frame.code());
            }
        }
        code.expect("a GOAWAY before the end of the connection")
    }
}

/// Reads frames from `io` into `frames` and writes what `commands` asks, in one task: the
/// socket keeps one waker for each direction, and a task that only reads would take the
/// writer's when TLS flushes on a read. `frames` closes when the proxy closes its side; the
/// task ends once the `Raw` that sends `commands` is gone.
async fn drive(
    mut io: Io,
    mut commands: mpsc::UnboundedReceiver<Command>,
    frames: mpsc::UnboundedSender<Frame>,
) {
    let mut frames = Some(frames);
    let mut reading = true;
    let mut received = Vec::new();
    let mut chunk = vec![0u8; 64 * 1024];
    let mut writing: VecDeque<(Vec<u8>, usize, oneshot::Sender<io::Result<()>>)> = VecDeque::new();
    poll_fn(|cx| {
        loop {
            match commands.poll_recv(cx) {
                Poll::Ready(Some(Command::Write(bytes, done))) => {
                    writing.push_back((bytes, 0, done));
                }
                Poll::Ready(Some(Command::Read(on))) => reading = on,
                Poll::Ready(None) => return Poll::Ready(()),
                Poll::Pending => break,
            }
        }
        while let Some(to) = frames.as_ref().filter(|_| reading) {
            let mut buf = ReadBuf::new(&mut chunk);
            let closed = match Pin::new(&mut io).poll_read(cx, &mut buf) {
                Poll::Ready(Ok(())) if !buf.filled().is_empty() => {
                    received.extend_from_slice(buf.filled());
                    false
                }
                Poll::Ready(_) => true,
                Poll::Pending => break,
            };
            while received.len() >= 9 {
                let len = usize::from(received[0]) << 16
                    | usize::from(received[1]) << 8
                    | usize::from(received[2]);
                if received.len() < 9 + len {
                    break;
                }
                let _ = to.send(Frame {
                    kind: received[3],
                    flags: received[4],
                    stream: u32::from_be_bytes(received[5..9].try_into().unwrap()) & 0x7fff_ffff,
                    payload: received[9..9 + len].to_vec(),
                });
                received.drain(..9 + len);
            }
            if closed {
                frames = None;
            }
        }
        while let Some((bytes, at, _)) = writing.front_mut() {
            match Pin::new(&mut io).poll_write(cx, &bytes[*at..]) {
                Poll::Ready(Ok(n)) => {
                    *at += n;
                    if *at == bytes.len() {
                        let (.., done) = writing.pop_front().unwrap();
                        let _ = done.send(Ok(()));
                    }
                }
                Poll::Ready(Err(e)) => {
                    for (.., done) in writing.drain(..) {
                        let _ = done.send(Err(e.kind().into()));
                    }
                }
                Poll::Pending => break,
            }
        }
        let _ = Pin::new(&mut io).poll_flush(cx);
        Poll::Pending
    })
    .await
}

/// What the proxy has used so far: its resident memory, the most it ever held, and its CPU
/// time. `None` where `/proc` does not tell.
#[derive(Clone, Copy, Debug)]
struct Usage {
    resident: u64,
    peak: u64,
    cpu: Duration,
}

fn usage(proxy: &Proxy) -> Option<Usage> {
    let pid = proxy.pid();
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    let kib = |key: &str| -> Option<u64> {
        let line = status.lines().find(|l| l.starts_with(key))?;
        line.split_whitespace().nth(1)?.parse().ok()
    };
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // After the command name, in parentheses: the state, then utime and stime as the 12th
    // and 13th fields (proc(5)).
    let fields: Vec<&str> = stat[stat.rfind(')')? + 2..].split_whitespace().collect();
    let ticks = fields[11].parse::<u64>().ok()? + fields[12].parse::<u64>().ok()?;
    // SAFETY: sysconf reads a constant of the system.
    let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) } as u64;
    Some(Usage {
        resident: kib("VmRSS:")? << 10,
        peak: kib("VmHWM:")? << 10,
        cpu: Duration::from_millis(ticks * 1000 / hz),
    })
}

/// Checks that the proxy grew by at most `memory` bytes at any point between `before` and
/// `after`, and spent at most `cpu`.
fn bounded(what: &str, before: Option<Usage>, after: Option<Usage>, memory: u64, cpu: Duration) {
    let (Some(before), Some(after)) = (before, after) else {
        return eprintln!("{what}: memory and CPU not checked, no /proc to read them from");
    };
    let grown = after
        .peak
        .saturating_sub(before.resident.max(before.peak.min(after.peak)));
    let spent = after.cpu - before.cpu;
    eprintln!(
        "{what}: grew {} KiB, spent {} ms",
        grown >> 10,
        spent.as_millis()
    );
    assert!(
        grown <= memory,
        "{what}: the proxy grew by {} KiB, more than {} KiB",
        grown >> 10,
        memory >> 10
    );
    assert!(
        spent <= cpu,
        "{what}: the proxy spent {} ms of CPU, more than {} ms",
        spent.as_millis(),
        cpu.as_millis()
    );
}

/// The bounds every attack is held to: 16 MiB more memory at most, and a second of CPU.
fn attack_bounded(what: &str, before: Option<Usage>, after: Option<Usage>) {
    bounded(what, before, after, 16 << 20, Duration::from_secs(1));
}

/// `GET /` on a connection of its own, answered within `within`.
async fn served(addr: SocketAddr, within: Duration) {
    let started = Instant::now();
    let reply = tokio::time::timeout(within, async {
        let mut h2 = H2::connect(addr, HOST).await.expect("an h2 connection");
        h2.get("/").await.expect("a response")
    })
    .await
    .unwrap_or_else(|_| panic!("another connection was not served within {within:?}"));
    assert_eq!(reply.status, 200, "after {:?}", started.elapsed());
}

/// `served` on a task of its own, started now.
fn others(addr: SocketAddr) -> tokio::task::JoinHandle<()> {
    tokio::spawn(served(addr, Duration::from_secs(5)))
}

/// An origin that reads each request and never answers, holding its connections until the
/// proxy closes them.
fn silent_origin() -> Origin {
    Origin::start(|mut stream, _| {
        let mut buf = [0u8; 4096];
        while matches!(stream.read(&mut buf), Ok(n) if n > 0) {}
    })
}

/// Opens streams 1, 3, ... on `raw` to `/hold`, `count` of them, and waits until each has
/// reached `origin`: their work is in progress until the connection ends.
async fn hold_streams(raw: &mut Raw, origin: &Origin, count: usize) {
    let fields = request("GET", "/hold");
    let mut opening = Vec::new();
    for n in 0..count as u32 {
        opening.extend_from_slice(&headers(1 + 2 * n, &fields, true));
    }
    raw.send(&opening).await.unwrap();
    let deadline = Instant::now() + PATIENCE;
    while origin.connections() < count {
        assert!(
            Instant::now() < deadline,
            "{} streams reached the origin",
            origin.connections()
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// RFC 9113 §6.9.2: a change of SETTINGS_INITIAL_WINDOW_SIZE moves the window of every open
/// stream. A SETTINGS frame holds 2,730 settings and may repeat that one each time, so a
/// server that moves every window for each of them spends settings times streams on one
/// frame of 16 KiB. The proxy spends what the settings and the streams cost, added.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_settings_frame_of_window_changes_costs_its_settings_plus_its_streams() {
    const STREAMS: usize = 128;
    const FRAMES: usize = 600;
    let origin = silent_origin();
    let (proxy, port) = h2_proxy(
        json!([
            { "when": { "path": "/hold" }, "proxy": origin.url() },
            { "respond": { "body": "ok" } },
        ]),
        json!({ "limits": { "maxStreams": STREAMS } }),
    );
    let mut raw = Raw::connect(port.addr).await;
    hold_streams(&mut raw, &origin, STREAMS).await;
    raw.sync().await;

    let changes: Vec<(u16, u32)> = (0..2730)
        .map(|n| (SETTINGS_INITIAL_WINDOW_SIZE, 65_535 + n % 2))
        .collect();
    let frame = settings(&changes);
    assert_eq!(frame.len(), 9 + 16_380);
    let before = usage(&proxy);
    assert_eq!(
        raw.flood(&frame, FRAMES).await,
        FRAMES,
        "the proxy took every frame"
    );
    let others = tokio::spawn(served(port.addr, Duration::from_secs(5)));
    raw.sync().await;
    let after = usage(&proxy);
    others.await.unwrap();
    bounded(
        "SETTINGS of window changes",
        before,
        after,
        16 << 20,
        Duration::from_millis(500),
    );
}

/// Frames that cost the proxy more than they cost the client, because each needs a reply
/// (PING, CVE-2019-9512; SETTINGS, CVE-2019-9515), carries nothing (DATA without data,
/// CVE-2019-9518; a frame of an unknown type), or asks for work the proxy does not do
/// (PRIORITY, CVE-2019-9513). 1,500 of one kind on a connection: it ends with
/// ENHANCE_YOUR_CALM once the frame budget's burst of 1,000 is spent.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn floods_of_frames_that_cost_more_than_they_carry_end_at_the_budget() {
    let origin = silent_origin();
    let (proxy, port) = h2_proxy(routes(&origin), json!({}));
    let floods = [
        ("PING", ping(b"flooding")),
        ("SETTINGS", settings(&[])),
        ("PRIORITY on an idle stream", priority(1001, 3)),
        ("PRIORITY on an open stream", priority(1, 3)),
        ("DATA without data", data(1, b"", false)),
        ("a frame of an unknown type", frame(0x42, 0, 0, b"?")),
    ];
    for (what, flood) in floods {
        let before = usage(&proxy);
        let mut raw = Raw::connect(port.addr).await;
        // Stream 1 is in progress, its request body still to come.
        raw.send(&headers(1, &request("POST", "/hold"), false))
            .await
            .unwrap();
        let others = others(port.addr);
        let sent = raw.flood(&flood, FLOOD).await;
        assert_eq!(raw.goaway().await, ENHANCE_YOUR_CALM, "{what}: {sent} sent");
        others.await.unwrap();
        attack_bounded(what, before, usage(&proxy));
    }
}

/// CVE-2023-44487, Rapid Reset: requests opened and reset at once, 1,500 of them. A reset
/// drops a request's work before the next frame is read, so one reset in the read that
/// opened it never starts; and resets of streams still being answered are paid from the
/// frame budget. The connection ends with ENHANCE_YOUR_CALM, little of the work having
/// reached the origin.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rapid_reset_ends_the_connection_having_started_little_work() {
    let origin = silent_origin();
    let (proxy, port) = h2_proxy(routes(&origin), json!({}));
    let fields = request("GET", "/hold");
    let mut pairs = Vec::new();
    for n in 0..FLOOD as u32 {
        pairs.extend_from_slice(&headers(1 + 2 * n, &fields, true));
        pairs.extend_from_slice(&rst_stream(1 + 2 * n, CANCEL));
    }
    let before = usage(&proxy);
    let mut raw = Raw::connect(port.addr).await;
    let others = others(port.addr);
    raw.flood(&pairs, 1).await;
    let mut end = None;
    while let Some(frame) = raw.next().await {
        // Nothing answers a reset, nor a request reset before its answer (RFC 9113 §5.4.2,
        // §6.4).
        assert_eq!(frame.stream, 0, "{frame:?}");
        if frame.kind == GOAWAY {
            end = Some(frame.code());
        }
    }
    assert_eq!(end, Some(ENHANCE_YOUR_CALM));
    others.await.unwrap();
    attack_bounded("Rapid Reset", before, usage(&proxy));
    assert!(
        origin.connections() < 100,
        "{} of the reset requests reached the origin",
        origin.connections()
    );
}

/// CVE-2025-8671, MadeYouReset: requests followed by a frame that makes the server reset
/// the stream itself, whose work a server that counts only the client's resets goes on
/// doing. Every stream error the proxy answers drops the stream's work and is paid from the
/// frame budget, like the client's own resets (CVE-2019-9514, the reset flood).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn made_you_reset_ends_the_connection_having_started_little_work() {
    let origin = silent_origin();
    let (proxy, port) = h2_proxy(routes(&origin), json!({}));
    let post = [
        (":method", "POST"),
        (":scheme", "https"),
        (":authority", HOST),
        (":path", "/hold"),
        ("content-length", "1"),
    ];
    let mut frames = Vec::new();
    let mut errors = Vec::new();
    // About 750 streams spend the budget, as a third of the faults cost two tokens.
    for n in 0..(BURST * 6 / 5) as u32 {
        let id = 1 + 2 * n;
        frames.extend_from_slice(&headers(id, &post, false));
        let (provoke, code) = match n % 6 {
            // RFC 9113 §6.9: an increment of 0.
            0 => (window_update(id, 0), PROTOCOL_ERROR),
            // §6.9.1: a window past 2^31-1.
            1 => (window_update(id, 0x7fff_ffff), 0x3),
            // §8.1.1: more data than the content-length.
            2 => (data(id, b"ab", false), PROTOCOL_ERROR),
            // §8.1: trailers that do not end the stream.
            3 => (headers(id, &[("x-t", "1")], false), PROTOCOL_ERROR),
            // §6.3: a PRIORITY frame of 4 octets.
            4 => (frame(PRIORITY, 0, id, &[0; 4]), 0x6),
            // §5.3.1: a stream that depends on itself.
            _ => (priority(id, id), PROTOCOL_ERROR),
        };
        frames.extend_from_slice(&provoke);
        errors.push((id, code));
    }
    let before = usage(&proxy);
    let mut raw = Raw::connect(port.addr).await;
    let others = others(port.addr);
    raw.flood(&frames, 1).await;
    let mut resets = Vec::new();
    let mut end = None;
    while let Some(frame) = raw.next().await {
        match frame.kind {
            RST_STREAM => resets.push((frame.stream, frame.code())),
            GOAWAY => end = Some(frame.code()),
            _ => {}
        }
    }
    assert_eq!(end, Some(ENHANCE_YOUR_CALM));
    // A PRIORITY frame is paid for, and so is the reset it provokes.
    assert!(resets.len() >= BURST / 2, "{} resets", resets.len());
    assert_eq!(
        resets,
        errors[..resets.len()],
        "each stream reset for its fault"
    );
    others.await.unwrap();
    attack_bounded("MadeYouReset", before, usage(&proxy));
    assert!(
        origin.connections() < 100,
        "{} of the reset requests reached the origin",
        origin.connections()
    );
}

/// The CONTINUATION flood (CERT/CC VU#421644, 2024): a field block that never ends. Its
/// CONTINUATION frames are paid from the frame budget, and its bytes are held to
/// SETTINGS_MAX_HEADER_LIST_SIZE (64 KiB): empty frames or full ones, the connection ends
/// with ENHANCE_YOUR_CALM, the proxy having held at most one block.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_field_block_that_never_ends_is_bounded_in_frames_and_bytes() {
    let origin = silent_origin();
    let (proxy, port) = h2_proxy(routes(&origin), json!({}));
    // The fourth full frame takes the block past 64 KiB.
    for (what, piece, times) in [("empty", 0, FLOOD), ("16 KiB", 16_384, 6)] {
        let before = usage(&proxy);
        let mut raw = Raw::connect(port.addr).await;
        let start = frame(HEADERS, END_STREAM, 1, &block(&request("GET", "/")));
        raw.send(&start).await.unwrap();
        let others = others(port.addr);
        let sent = raw
            .flood(&frame(CONTINUATION, 0, 1, &vec![0; piece]), times)
            .await;
        assert_eq!(raw.goaway().await, ENHANCE_YOUR_CALM, "{what}: {sent} sent");
        others.await.unwrap();
        attack_bounded(&format!("CONTINUATION, {what}"), before, usage(&proxy));
    }
}

/// A field block left unfinished holds the connection for `timeouts.header`, after which it
/// ends with ENHANCE_YOUR_CALM.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_field_block_left_unfinished_ends_the_connection_at_the_header_timeout() {
    let (proxy, port) = h2_proxy(
        json!([{ "respond": { "body": "ok" } }]),
        json!({ "timeouts": { "header": "1s" } }),
    );
    let before = usage(&proxy);
    let mut raw = Raw::connect(port.addr).await;
    let started = Instant::now();
    raw.send(&frame(HEADERS, END_STREAM, 1, &block(&request("GET", "/"))))
        .await
        .unwrap();
    let others = others(port.addr);
    assert_eq!(raw.goaway().await, ENHANCE_YOUR_CALM);
    let held = started.elapsed();
    assert!(
        (Duration::from_millis(900)..Duration::from_secs(5)).contains(&held),
        "closed after {held:?}"
    );
    others.await.unwrap();
    attack_bounded("a field block left unfinished", before, usage(&proxy));
}

/// A field block of literals that each add an entry to the dynamic table first, then refer
/// to it `refs` times (RFC 7541 §6.1): the pseudo-header fields of `GET /`, then a 4,000-byte
/// value under the name `x`.
fn bomb(refs: usize) -> Vec<u8> {
    let mut out = block(&request("GET", "/"));
    out.push(0x40);
    length(&mut out, 1);
    out.push(b'x');
    length(&mut out, 4000);
    out.extend_from_slice(&[b'v'; 4000]);
    out.extend(std::iter::repeat_n(0x80 | 62, refs));
    out
}

/// The HPACK bomb (CVE-2016-6581 and its kin): a 16 KiB field block that names a 4,000-byte
/// table entry 12,000 times, 48 MB once decoded; and the 0-length headers leak
/// (CVE-2019-9516), a block of 4,000 empty fields. The decoded size is counted against
/// SETTINGS_MAX_HEADER_LIST_SIZE and the fields against `limits.maxHeaderFields`, and
/// nothing is kept past either: 50 of each are answered 431 (RFC 6585), the proxy's memory
/// and CPU bounded. A block of 10,000 table size updates (RFC 7541 §4.2) before its fields
/// is served as any other.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn field_blocks_that_decode_past_the_limits_are_refused_unkept() {
    let (proxy, port) = h2_proxy(json!([{ "respond": { "body": "ok" } }]), json!({}));
    let bomb = bomb(12_000);
    let mut empty = block(&request("GET", "/"));
    for _ in 0..4000 {
        empty.extend_from_slice(&[0, 1, b'x', 0]);
    }
    for (what, bytes) in [("HPACK bomb", bomb), ("empty fields", empty)] {
        assert!(bytes.len() <= 16_384, "{what}: one frame");
        let before = usage(&proxy);
        let mut raw = Raw::connect(port.addr).await;
        let others = others(port.addr);
        let mut requests = Vec::new();
        for n in 0..50 {
            let flags = END_HEADERS | END_STREAM;
            requests.extend_from_slice(&frame(HEADERS, flags, 1 + 2 * n, &bytes));
        }
        raw.send(&requests).await.unwrap();
        let first = raw.until(|f| f.kind == HEADERS).await;
        assert_eq!((first.stream, first.status()), (1, 431), "{what}");
        for n in 1..50 {
            let next = raw.until(|f| f.kind == HEADERS).await;
            assert_eq!(
                next.stream,
                1 + 2 * n,
                "{what}: each request answered in turn"
            );
        }
        others.await.unwrap();
        attack_bounded(what, before, usage(&proxy));
    }

    let mut updates = vec![0x20; 10_000];
    updates.extend_from_slice(&[0x3f, 0xe1, 0x1f]);
    updates.extend_from_slice(&block(&request("GET", "/")));
    let mut raw = Raw::connect(port.addr).await;
    raw.send(&frame(HEADERS, END_HEADERS | END_STREAM, 1, &updates))
        .await
        .unwrap();
    let answer = raw.until(|f| f.kind == HEADERS).await;
    assert_eq!(answer.status(), 200, "a block of size updates");
}

/// RFC 9113 §5.1.2: the proxy advertises SETTINGS_MAX_CONCURRENT_STREAMS as
/// `limits.maxStreams` and refuses streams past it with REFUSED_STREAM, which tells the client
/// the request was not processed (§8.7). The connection goes on, and a stream that ends makes
/// room. Refusals are stream errors paid from the frame budget, so 1,500 requests past the
/// limit end the connection with ENHANCE_YOUR_CALM, none of them having reached the origin.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn streams_past_the_limit_are_refused_and_the_connection_goes_on() {
    let origin = silent_origin();
    let (proxy, port) = h2_proxy(routes(&origin), json!({ "limits": { "maxStreams": 4 } }));
    let mut raw = Raw::connect(port.addr).await;
    let advertised = raw
        .until(|f| f.kind == SETTINGS && f.flags & ACK == 0)
        .await;
    assert!(
        advertised
            .settings()
            .contains(&(SETTINGS_MAX_CONCURRENT_STREAMS, 4)),
        "{advertised:?}"
    );
    hold_streams(&mut raw, &origin, 4).await;
    for stream in [9, 11] {
        raw.send(&headers(stream, &request("GET", "/"), true))
            .await
            .unwrap();
        let refused = raw.until(|f| f.stream == stream).await;
        assert_eq!((refused.kind, refused.code()), (RST_STREAM, REFUSED_STREAM));
    }
    raw.send(&rst_stream(1, CANCEL)).await.unwrap();
    raw.send(&headers(13, &request("GET", "/"), true))
        .await
        .unwrap();
    let answer = raw.until(|f| f.stream == 13).await;
    assert_eq!(answer.status(), 200, "the room stream 1 left");

    let before = usage(&proxy);
    let others = others(port.addr);
    let fields = request("GET", "/hold");
    let mut more = Vec::new();
    for n in 0..FLOOD as u32 {
        more.extend_from_slice(&headers(15 + 2 * n, &fields, true));
    }
    raw.flood(&more, 1).await;
    let mut refused = 0;
    let mut end = None;
    while let Some(frame) = raw.next().await {
        match frame.kind {
            RST_STREAM => {
                assert_eq!(frame.code(), REFUSED_STREAM, "{frame:?}");
                refused += 1;
            }
            GOAWAY => end = Some(frame.code()),
            _ => {}
        }
    }
    assert_eq!(end, Some(ENHANCE_YOUR_CALM));
    assert!(refused >= BURST - 10, "{refused} refused");
    // The request that took the room stream 1 left may have reached the origin before the
    // connection ended; no refused one did.
    assert!(
        origin.connections() <= 5,
        "{} requests reached the origin",
        origin.connections()
    );
    others.await.unwrap();
    attack_bounded("streams past the limit", before, usage(&proxy));
}

/// An origin that answers every request with `len` bytes.
fn large_origin(len: usize) -> Origin {
    Origin::answering(move |_| {
        let mut out = format!("HTTP/1.1 200 OK\r\nContent-Length: {len}\r\n\r\n").into_bytes();
        out.resize(out.len() + len, b'o');
        out
    })
}

/// CVE-2019-9517, internal data buffering: a client that asks for large responses on many
/// streams, with its windows wide open, and reads none of them. The proxy queues at most its
/// high mark (64 KiB) for the connection, reads each origin's body a piece at a time as it is
/// queued, and closes the connection once the client has taken nothing for
/// `timeouts.keepAlive`: of 100 MiB asked for, the client finds what the kernel's buffers
/// held, and then the end of the connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_that_reads_nothing_holds_bounded_memory_and_is_closed() {
    const ASKED: usize = 100 << 20;
    let origin = large_origin(1 << 20);
    let (proxy, port) = h2_proxy(
        json!([
            { "when": { "path": "/large" }, "proxy": origin.url() },
            { "respond": { "body": "ok" } },
        ]),
        json!({ "timeouts": { "keepAlive": "1s" } }),
    );
    let mut raw = Raw::connect(port.addr).await;
    raw.sync().await;
    let before = usage(&proxy);
    raw.reading(false);
    let mut asking = settings(&[(SETTINGS_INITIAL_WINDOW_SIZE, 1 << 30)]);
    asking.extend_from_slice(&window_update(0, 1 << 30));
    let fields = request("GET", "/large");
    for n in 0..(ASKED >> 20) as u32 {
        asking.extend_from_slice(&headers(1 + 2 * n, &fields, true));
    }
    raw.send(&asking).await.unwrap();
    let others = others(port.addr);
    tokio::time::sleep(Duration::from_secs(3)).await;
    others.await.unwrap();
    attack_bounded("a client that reads nothing", before, usage(&proxy));
    raw.reading(true);
    let mut received = 0;
    while let Some(frame) = raw.next().await {
        if frame.kind == DATA {
            received += frame.payload.len();
        }
    }
    assert!(
        received < ASKED,
        "the connection was not closed: {received} bytes delivered"
    );
}

/// RFC 9113 §6.9: a client that gives no window (SETTINGS_INITIAL_WINDOW_SIZE 0, and no
/// WINDOW_UPDATE) gets the response head and no data. The stream that waits for window is
/// reset with CANCEL a second past `timeouts.keepAlive`, so it holds its work no longer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stream_without_window_is_reset_after_the_keep_alive_timeout() {
    let origin = silent_origin();
    let (proxy, port) = h2_proxy(
        routes(&origin),
        json!({ "timeouts": { "keepAlive": "1s" } }),
    );
    let before = usage(&proxy);
    let mut raw = Raw::connect(port.addr).await;
    raw.send(&settings(&[(SETTINGS_INITIAL_WINDOW_SIZE, 0)]))
        .await
        .unwrap();
    let others = others(port.addr);
    let started = Instant::now();
    raw.send(&headers(1, &request("GET", "/big"), true))
        .await
        .unwrap();
    let head = raw.until(|f| f.kind == HEADERS).await;
    assert_eq!(head.status(), 200);
    let reset = raw.until(|f| f.stream == 1).await;
    assert_eq!(
        (reset.kind, reset.code()),
        (RST_STREAM, CANCEL),
        "{reset:?}"
    );
    let waited = started.elapsed();
    assert!(
        (Duration::from_millis(900)..Duration::from_secs(5)).contains(&waited),
        "reset after {waited:?}"
    );
    others.await.unwrap();
    attack_bounded("a stream without window", before, usage(&proxy));
}

/// CVE-2019-9511, the data dribble: a window opened a byte at a time. Each WINDOW_UPDATE
/// lets the proxy send that much more and no more, in as many DATA frames at most as there
/// were updates; 100,000 updates on the connection's window cost what they carry.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_window_opened_a_byte_at_a_time_gets_a_byte_at_a_time() {
    const UPDATES: usize = 20_000;
    let origin = silent_origin();
    let (proxy, port) = h2_proxy(routes(&origin), json!({}));
    let mut raw = Raw::connect(port.addr).await;
    raw.send(&settings(&[(SETTINGS_INITIAL_WINDOW_SIZE, 0)]))
        .await
        .unwrap();
    raw.send(&headers(1, &request("GET", "/big"), true))
        .await
        .unwrap();
    let head = raw.until(|f| f.kind == HEADERS).await;
    assert_eq!(head.status(), 200);

    let before = usage(&proxy);
    let others = others(port.addr);
    raw.flood(&window_update(1, 1), UPDATES).await;
    raw.flood(&window_update(0, 1), 100_000).await;
    // DATA a window allows goes out in the wake that read it, after a PING read along with
    // it: a second PING, sent once the first is answered, comes back after all of it.
    let (mut frames, mut bytes) = (0, 0);
    for opaque in [b"first!!!", b"second!!"] {
        raw.send(&ping(opaque)).await.unwrap();
        loop {
            let frame = raw.next().await.expect("the connection stays open");
            match frame.kind {
                DATA => {
                    frames += 1;
                    bytes += frame.payload.len();
                }
                PING if frame.payload == opaque => break,
                _ => {}
            }
        }
    }
    assert_eq!(bytes, UPDATES, "a byte for each byte of window");
    assert!(frames <= UPDATES, "{frames} DATA frames");
    others.await.unwrap();
    attack_bounded("WINDOW_UPDATE a byte at a time", before, usage(&proxy));
}

/// RFC 9113 §6.5.3: a server MAY end a connection whose peer does not acknowledge its
/// SETTINGS in time. Nothing in the proxy waits on the acknowledgement: a client that never
/// sends one is served, and its connection stays up.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_that_never_acknowledges_settings_is_served() {
    let (_proxy, port) = h2_proxy(json!([{ "respond": { "body": "ok" } }]), json!({}));
    let mut raw = Raw::connect(port.addr).await;
    for stream in [1, 3] {
        raw.send(&headers(stream, &request("GET", "/"), true))
            .await
            .unwrap();
        let answer = raw.until(|f| f.kind == HEADERS).await;
        assert_eq!((answer.stream, answer.status()), (stream, 200));
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

/// RFC 8441 §3: the proxy does not send SETTINGS_ENABLE_CONNECT_PROTOCOL, so it offers no
/// extended CONNECT, and a request with `:protocol` carries a pseudo-header field this server
/// does not define: malformed (RFC 9113 §8.3), reset with PROTOCOL_ERROR. WebSockets go over
/// HTTP/1.1.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn extended_connect_is_not_offered() {
    let origin = silent_origin();
    let (_proxy, port) = h2_proxy(routes(&origin), json!({}));
    let mut raw = Raw::connect(port.addr).await;
    let advertised = raw
        .until(|f| f.kind == SETTINGS && f.flags & ACK == 0)
        .await;
    assert!(
        !advertised
            .settings()
            .iter()
            .any(|&(id, _)| id == SETTINGS_ENABLE_CONNECT_PROTOCOL),
        "{advertised:?}"
    );
    let websocket = [
        (":method", "CONNECT"),
        (":protocol", "websocket"),
        (":scheme", "https"),
        (":authority", HOST),
        (":path", "/hold"),
    ];
    raw.send(&headers(1, &websocket, false)).await.unwrap();
    let reset = raw.until(|f| f.stream == 1).await;
    assert_eq!((reset.kind, reset.code()), (RST_STREAM, PROTOCOL_ERROR));
    assert_eq!(origin.connections(), 0);
}

/// RFC 9113 §8.2.3: the cookie field lines of a request are joined with "; " into one before
/// it goes on over HTTP/1.1.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cookie_crumbs_reach_the_origin_as_one_field() {
    let origin = Origin::answering(|request| ok(&request.head));
    let (_proxy, port) = h2_proxy(json!([{ "proxy": origin.url() }]), json!({}));
    let mut h2 = H2::connect(port.addr, HOST).await.unwrap();
    let request = http::Request::get(h2.uri("/"))
        .header("cookie", "a=1")
        .header("x-between", "b")
        .header("cookie", "b=2")
        .header("cookie", "c=3")
        .body(())
        .unwrap();
    let seen = h2.fetch(request).await.unwrap().text();
    let cookies: Vec<&str> = seen
        .lines()
        .filter_map(|line| line.split_once(':'))
        .filter(|(name, _)| name.eq_ignore_ascii_case("cookie"))
        .map(|(_, value)| value.trim())
        .collect();
    assert_eq!(cookies, ["a=1; b=2; c=3"], "{seen}");
    // §8.3.1: a Host made for HTTP/1.1 takes the value of :authority.
    assert!(seen.lines().any(|line| line == "host: h2.test"), "{seen}");
}

/// RFC 9113 §3.3: HTTP/2 with prior knowledge is a choice of the server, and this one serves
/// HTTP/2 over TLS only. On a cleartext listener the preface reads as an HTTP/1.1 request
/// line of version 2.0: 505 (HTTP Version Not Supported), and the connection closes.
#[test]
fn the_preface_on_a_cleartext_listener_is_answered_505() {
    let proxy = Proxy::start(support::site(json!([{ "respond": { "body": "ok" } }])));
    let mut client = proxy.client();
    let mut hello = PREFACE.to_vec();
    hello.extend_from_slice(&settings(&[]));
    client.send(&hello).unwrap();
    let head = client.head().expect("an answer");
    assert!(head.starts_with("HTTP/1.1 505 "), "{head}");
    let _ = client.rest();
    assert!(client.closed());
}

/// RFC 9113 §3.2: "h2c" names HTTP/2 over cleartext, and a server does not select it in TLS.
/// A client that offers it alone gets no protocol: the handshake fails.
#[test]
fn h2c_is_not_negotiated_over_tls() {
    let (_proxy, port) = h2_proxy(json!([{ "respond": { "body": "ok" } }]), json!({}));
    match TlsStream::connect_blocking_checked(port.addr, HOST, &[b"h2c"]) {
        Err(_) => {}
        Ok(io) => assert_eq!(io.tls.alpn_protocol(), None),
    }
}

/// RFC 9113 §9.1.1, RFC 9110 §15.5.20: a request for a host the proxy serves no site for, on
/// a connection over TLS, is answered 421 (Misdirected Request), so the client can retry it
/// on a connection of its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_request_for_a_host_without_a_site_is_misdirected() {
    let (_proxy, port) = h2_proxy(json!([{ "respond": { "body": "ok" } }]), json!({}));
    let mut raw = Raw::connect(port.addr).await;
    let elsewhere = [
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", "elsewhere.test"),
        (":path", "/"),
    ];
    raw.send(&headers(1, &elsewhere, true)).await.unwrap();
    let answer = raw.until(|f| f.kind == HEADERS).await;
    assert_eq!(answer.status(), 421);
}
