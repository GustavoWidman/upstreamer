//! WebSocket over TLS (RFC 6455): a client whose messages come back as they are, and the closed
//! loop of many of them. bench-origin's `/echo` is the far end.
//!
//! The load prints `BENCH_MESSAGES {json}`. Every echo is compared with what was sent, whose first
//! bytes count the connection's messages, so an answer to another one is no answer.

use std::net::SocketAddr;
use std::sync::{Arc, Barrier};
use std::time::{Duration, Instant};

use base64::Engine;
use boring::ssl::SslConnector;
use hdrhistogram::Histogram;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

use crate::dist::mix;
use crate::replay::tls_connector;
use crate::sys;
use crate::trace::Protocol;

pub type Failure = &'static str;

const KEY: &str = "dGhlIHNhbXBsZSBub25jZQ==";
const GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const READ_BUFFER: usize = 64 << 10;
const MAX_HEAD: usize = 16 << 10;

const BINARY: u8 = 2;
const CLOSE: u8 = 8;
const PING: u8 = 9;
const PONG: u8 = 10;
const LAST: u8 = 0x80;
const MASKED: u8 = 0x80;

/// The parts of a frame that arrived whole: its opcode and where its payload lies.
struct Frame {
    opcode: u8,
    start: usize,
    end: usize,
}

/// The frame that `bytes` begin with, or None until all of it is there. A server masks nothing,
/// and what bench-origin sends comes in one piece.
fn first_frame(bytes: &[u8]) -> Result<Option<Frame>, Failure> {
    let &[kind, len, ref rest @ ..] = bytes else {
        return Ok(None);
    };
    if kind & 0xf0 != LAST || len & MASKED != 0 {
        return Err("bad frame");
    }
    let (start, len) = match (len, rest) {
        (126, &[a, b, ..]) => (4, u16::from_be_bytes([a, b]).into()),
        (127, &[a, b, c, d, e, f, g, h, ..]) => {
            (10, u64::from_be_bytes([a, b, c, d, e, f, g, h]) as usize)
        }
        (126 | 127, _) => return Ok(None),
        (len, _) => (2, len.into()),
    };
    let end = start + len;
    Ok((bytes.len() >= end).then_some(Frame {
        opcode: kind & 0x0f,
        start,
        end,
    }))
}

/// Appends a client's frame, whose payload every client must mask.
fn write_frame(out: &mut Vec<u8>, opcode: u8, payload: &[u8], mask: [u8; 4]) {
    out.push(LAST | opcode);
    match payload.len() {
        n @ 0..126 => out.push(MASKED | n as u8),
        n @ 126..=0xffff => {
            out.push(MASKED | 126);
            out.extend_from_slice(&(n as u16).to_be_bytes());
        }
        n => {
            out.push(MASKED | 127);
            out.extend_from_slice(&(n as u64).to_be_bytes());
        }
    }
    out.extend_from_slice(&mask);
    out.extend(payload.iter().zip(mask.iter().cycle()).map(|(b, m)| b ^ m));
}

pub struct WebSocket {
    io: tokio_boring::SslStream<BufReader<TcpStream>>,
    /// What was read and not yet used.
    read: Vec<u8>,
    out: Vec<u8>,
    masks: u64,
}

impl WebSocket {
    pub async fn open(
        target: SocketAddr,
        tls: &SslConnector,
        sni: &str,
        path: &str,
    ) -> Result<Self, Failure> {
        let sock = sys::socket(target, None, socket2::Type::STREAM).map_err(|_| "socket")?;
        let tcp = tokio::net::TcpSocket::from_std_stream(sock.into())
            .connect(target)
            .await
            .map_err(|_| "connect")?;
        tcp.set_nodelay(true).map_err(|_| "socket")?;
        let port = tcp.local_addr().map_err(|_| "socket")?.port();
        let mut configured = tls.configure().map_err(|_| "handshake")?;
        configured.set_verify_hostname(false);
        let tcp = BufReader::with_capacity(READ_BUFFER, tcp);
        let io = tokio_boring::connect(configured, sni, tcp)
            .await
            .map_err(|_| "handshake")?;
        let mut ws = Self {
            io,
            read: Vec::new(),
            out: Vec::new(),
            masks: mix(port.into()),
        };
        ws.upgrade(&format!("{sni}:{}", target.port()), path)
            .await?;
        Ok(ws)
    }

    async fn upgrade(&mut self, host: &str, path: &str) -> Result<(), Failure> {
        let request = format!(
            "GET {path} HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
             Sec-WebSocket-Key: {KEY}\r\nSec-WebSocket-Version: 13\r\n\r\n"
        );
        self.io
            .write_all(request.as_bytes())
            .await
            .map_err(|_| "closed")?;
        loop {
            self.fill().await?;
            let mut fields = [httparse::EMPTY_HEADER; 64];
            let mut answer = httparse::Response::new(&mut fields);
            match answer.parse(&self.read) {
                Ok(httparse::Status::Complete(len)) => {
                    let accept = answer
                        .headers
                        .iter()
                        .find(|h| h.name.eq_ignore_ascii_case("sec-websocket-accept"));
                    let agreed = answer.code == Some(101)
                        && accept.is_some_and(|h| h.value == accept_of(KEY).as_bytes());
                    self.read.drain(..len);
                    return if agreed { Ok(()) } else { Err("refused") };
                }
                Ok(httparse::Status::Partial) if self.read.len() < MAX_HEAD => {}
                _ => return Err("bad answer"),
            }
        }
    }

    async fn fill(&mut self) -> Result<(), Failure> {
        match self.io.read_buf(&mut self.read).await {
            Ok(n) if n > 0 => Ok(()),
            _ => Err("closed"),
        }
    }

    async fn send(&mut self, opcode: u8, payload: &[u8]) -> Result<(), Failure> {
        self.masks = mix(self.masks);
        let [a, b, c, d, ..] = self.masks.to_le_bytes();
        self.out.clear();
        write_frame(&mut self.out, opcode, payload, [a, b, c, d]);
        self.io.write_all(&self.out).await.map_err(|_| "closed")?;
        self.io.flush().await.map_err(|_| "closed")
    }

    /// The next message, which `take` looks at. Pings are answered on the way.
    async fn next<T>(&mut self, take: impl FnOnce(&[u8]) -> T) -> Result<T, Failure> {
        loop {
            let Some(frame) = first_frame(&self.read)? else {
                self.fill().await?;
                continue;
            };
            match frame.opcode {
                BINARY => {
                    let taken = take(&self.read[frame.start..frame.end]);
                    self.read.drain(..frame.end);
                    return Ok(taken);
                }
                PING => {
                    let payload = self.read[frame.start..frame.end].to_vec();
                    self.read.drain(..frame.end);
                    self.send(PONG, &payload).await?;
                }
                PONG => drop(self.read.drain(..frame.end)),
                CLOSE => return Err("closed"),
                _ => return Err("bad frame"),
            }
        }
    }

    /// Whether the message comes back as it is.
    pub async fn echo(&mut self, message: &[u8]) -> Result<bool, Failure> {
        self.send(BINARY, message).await?;
        self.next(|got| got == message).await
    }

    /// Says goodbye and waits until the far end has closed, which then keeps the closed connection.
    pub async fn close(&mut self) {
        if self.send(CLOSE, &[]).await.is_ok() {
            while self.next(|_| ()).await.is_ok() {}
            while self.fill().await.is_ok() {}
        }
    }

    /// Answers pings until the connection ends, as nothing else is due.
    pub async fn idle(&mut self) -> Failure {
        match self.next(|_| ()).await {
            Ok(()) => "unasked message",
            Err(why) => why,
        }
    }
}

fn accept_of(key: &str) -> String {
    let digest = boring::sha::sha1(format!("{key}{GUID}").as_bytes());
    base64::engine::general_purpose::STANDARD.encode(digest)
}

pub struct Config {
    pub target: SocketAddr,
    pub sni: String,
    pub path: String,
    pub connections: usize,
    pub bytes: usize,
    pub duration: Duration,
    pub cpus: Vec<usize>,
    pub threads: usize,
    pub timeout: Duration,
}

struct Tally {
    echoes: u64,
    wrong: u64,
    connect_errors: u64,
    errors: u64,
    /// In nanoseconds.
    latency: Histogram<u64>,
}

impl Tally {
    fn new() -> Self {
        Self {
            echoes: 0,
            wrong: 0,
            connect_errors: 0,
            errors: 0,
            latency: Histogram::new_with_bounds(100, 60_000_000_000, 3).expect("histogram"),
        }
    }
}

/// Sends one message after the other until the end of the window.
async fn converse(mut ws: WebSocket, cfg: Arc<Config>, start: Instant) -> Tally {
    let mut tally = Tally::new();
    let mut message = vec![b'x'; cfg.bytes];
    let end = start + cfg.duration;
    let mut sent = Instant::now();
    for count in 0u64.. {
        let n = message.len().min(8);
        message[..n].copy_from_slice(&count.to_le_bytes()[..n]);
        match tokio::time::timeout(cfg.timeout, ws.echo(&message)).await {
            Ok(Ok(same)) => {
                let now = Instant::now();
                if now >= end {
                    break;
                }
                tally.echoes += u64::from(same);
                tally.wrong += u64::from(!same);
                tally
                    .latency
                    .saturating_record((now - sent).as_nanos() as u64);
                sent = now;
            }
            Ok(Err(_)) | Err(_) => {
                tally.errors += 1;
                break;
            }
        }
    }
    tally
}

fn run_thread(cfg: Arc<Config>, index: usize, ready: Arc<Barrier>) -> Tally {
    if let Some(&cpu) = cfg.cpus.get(index) {
        sys::pin(cpu).expect("pin to CPU");
    }
    let mine = cfg.connections / cfg.threads + usize::from(index < cfg.connections % cfg.threads);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let local = tokio::task::LocalSet::new();
    local.block_on(&rt, async {
        let tls = tls_connector(Protocol::H1);
        let mut total = Tally::new();
        let mut opening = tokio::task::JoinSet::new();
        for _ in 0..mine {
            let (cfg, tls) = (cfg.clone(), tls.clone());
            opening.spawn_local(async move {
                let open = WebSocket::open(cfg.target, &tls, &cfg.sni, &cfg.path);
                tokio::time::timeout(cfg.timeout, open)
                    .await
                    .unwrap_or(Err("timeout"))
            });
        }
        let mut open = Vec::new();
        while let Some(opened) = opening.join_next().await {
            match opened.expect("task") {
                Ok(ws) => open.push(ws),
                Err(why) => {
                    if total.connect_errors == 0 {
                        eprintln!("bench-client: a connection did not open: {why}");
                    }
                    total.connect_errors += 1;
                }
            }
        }
        ready.wait();
        let start = Instant::now();
        let mut talks = tokio::task::JoinSet::new();
        for ws in open {
            talks.spawn_local(converse(ws, cfg.clone(), start));
        }
        while let Some(tally) = talks.join_next().await {
            add(&mut total, tally.expect("task"));
        }
        total
    })
}

fn add(total: &mut Tally, one: Tally) {
    total.echoes += one.echoes;
    total.wrong += one.wrong;
    total.connect_errors += one.connect_errors;
    total.errors += one.errors;
    total.latency.add(one.latency).expect("same bounds");
}

pub fn run(cfg: Config) -> Value {
    let ready = Arc::new(Barrier::new(cfg.threads));
    let cfg = Arc::new(cfg);
    let threads: Vec<_> = (0..cfg.threads)
        .map(|i| {
            let (cfg, ready) = (cfg.clone(), ready.clone());
            std::thread::spawn(move || run_thread(cfg, i, ready))
        })
        .collect();
    let mut total = Tally::new();
    for thread in threads {
        add(&mut total, thread.join().expect("thread"));
    }
    let ms = |ns: f64| ns / 1e6;
    let at = |q| ms(total.latency.value_at_quantile(q) as f64);
    let bytes = total.echoes * cfg.bytes as u64;
    json!({
        "answered": total.echoes,
        "duration_s": cfg.duration.as_secs_f64(),
        "body_bytes": bytes,
        "wrong": total.wrong,
        "connect_errors": total.connect_errors,
        "errors": total.errors,
        "p50_ms": at(0.5),
        "p99_ms": at(0.99),
        "p999_ms": at(0.999),
        "max_ms": ms(total.latency.max() as f64),
        "mean_ms": ms(total.latency.mean()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_and_the_handshake_are_those_of_the_rfc() {
        assert_eq!(accept_of(KEY), "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
        let mut out = Vec::new();
        write_frame(&mut out, 1, b"Hello", [0x37, 0xfa, 0x21, 0x3d]);
        assert_eq!(
            out,
            [
                0x81, 0x85, 0x37, 0xfa, 0x21, 0x3d, 0x7f, 0x9f, 0x4d, 0x51, 0x58
            ]
        );
    }

    #[test]
    fn a_frame_is_read_once_all_of_it_is_there() {
        for (head, len) in [
            (vec![0x82, 125], 125),
            (vec![0x82, 126, 1, 0], 256),
            (vec![0x82, 127, 0, 0, 0, 0, 0, 1, 0, 0], 65_536),
        ] {
            let whole = [head.clone(), vec![b'x'; len]].concat();
            for cut in [0, 1, head.len(), whole.len() - 1] {
                assert!(
                    matches!(first_frame(&whole[..cut]), Ok(None)),
                    "{cut} of {}",
                    whole.len()
                );
            }
            let next = [&whole[..], &[0x82]].concat();
            let frame = first_frame(&next).unwrap().unwrap();
            assert_eq!(
                (frame.opcode, frame.start, frame.end),
                (BINARY, head.len(), whole.len())
            );
        }
        // A part of a message, and a masked frame.
        assert!(first_frame(&[0x02, 0]).is_err());
        assert!(first_frame(&[0x82, 0x80, 0, 0, 0, 0]).is_err());
    }
}
