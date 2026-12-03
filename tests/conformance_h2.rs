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
use support::{Origin, PATIENCE, Proxy, Reserved};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{mpsc, oneshot};

const HOST: &str = "h2.test";

const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

// RFC 9113 §6 frame types and flags, §7 error codes, §6.5.2 settings.
const HEADERS: u8 = 0x1;
const SETTINGS: u8 = 0x4;
const PING: u8 = 0x6;

const END_STREAM: u8 = 0x1;
const ACK: u8 = 0x1;
const END_HEADERS: u8 = 0x4;

const SETTINGS_INITIAL_WINDOW_SIZE: u16 = 0x4;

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
    payload: Vec<u8>,
}

/// An HTTP/2 connection whose frames are written as built here. One task moves the bytes both
/// ways (`drive`), and keeps every frame the proxy sends in a queue.
struct Raw {
    out: mpsc::UnboundedSender<Outgoing>,
    read: mpsc::UnboundedReceiver<Frame>,
}

/// Bytes to write, and where to say whether they were.
type Outgoing = (Vec<u8>, oneshot::Sender<io::Result<()>>);

impl Raw {
    /// A connection past the client's preface: the preface and an empty SETTINGS frame.
    async fn connect(addr: SocketAddr) -> Raw {
        let io = TlsStream::connect_tokio(addr, HOST, &[b"h2"]).expect("a TLS handshake");
        assert_eq!(io.tls.alpn_protocol(), Some(&b"h2"[..]), "ALPN chose h2");
        let (out, outgoing) = mpsc::unbounded_channel();
        let (frames, read) = mpsc::unbounded_channel();
        tokio::spawn(drive(io, outgoing, frames));
        let mut raw = Raw { out, read };
        let mut hello = PREFACE.to_vec();
        hello.extend_from_slice(&settings(&[]));
        raw.send(&hello).await.expect("the preface is written");
        raw
    }

    /// Writes `bytes`; an error once the proxy has closed the connection.
    async fn send(&mut self, bytes: &[u8]) -> io::Result<()> {
        let (done, written) = oneshot::channel();
        if self.out.send((bytes.to_vec(), done)).is_err() {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        match tokio::time::timeout(PATIENCE, written).await {
            Ok(Ok(result)) => result,
            Ok(Err(_)) => Err(io::ErrorKind::BrokenPipe.into()),
            Err(_) => Err(io::ErrorKind::TimedOut.into()),
        }
    }

    /// Writes `frames` `times` times over, or fewer once the proxy closes the connection.
    /// Returns how many times they were written in full.
    async fn flood(&mut self, frames: &[u8], times: usize) -> usize {
        let per_write = (64 * 1024 / frames.len()).max(1);
        let mut sent = 0;
        while sent < times {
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
}

/// Reads frames from `io` into `frames` and writes what comes from `outgoing`, in one task:
/// the socket keeps one waker for each direction, and a task that only reads would take the
/// writer's when TLS flushes on a read. `frames` closes when the proxy closes its side; the
/// task ends once the `Raw` that sends to `outgoing` is gone.
async fn drive(
    mut io: Io,
    mut outgoing: mpsc::UnboundedReceiver<Outgoing>,
    frames: mpsc::UnboundedSender<Frame>,
) {
    let mut frames = Some(frames);
    let mut received = Vec::new();
    let mut chunk = vec![0u8; 64 * 1024];
    let mut writing: VecDeque<(Vec<u8>, usize, oneshot::Sender<io::Result<()>>)> = VecDeque::new();
    poll_fn(|cx| {
        while let Some(to) = &frames {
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
                    payload: received[9..9 + len].to_vec(),
                });
                received.drain(..9 + len);
            }
            if closed {
                frames = None;
            }
        }
        loop {
            match outgoing.poll_recv(cx) {
                Poll::Ready(Some((bytes, done))) => writing.push_back((bytes, 0, done)),
                Poll::Ready(None) => return Poll::Ready(()),
                Poll::Pending => break,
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
