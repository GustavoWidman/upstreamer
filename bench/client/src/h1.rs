//! HTTP/1.1 over TLS: one connection per session, its requests one after another, as a
//! browser's connection sends them.

use std::cell::RefCell;
use std::fmt::Write as _;
use std::rc::Rc;
use std::time::Instant;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

use crate::headers;
use crate::replay::{Recorder, Shard, take_tls_ticket, tls_configure};
use crate::stats::ErrorKind;
use crate::trace::{Protocol, Session};

/// Reads responses at a fixed rate when the session is a slow reader.
pub struct Pace {
    rate: f64,
    start: Instant,
    bytes: u64,
}

impl Pace {
    pub fn new(read_bps: Option<u64>) -> Option<Self> {
        read_bps.map(|r| Pace {
            rate: r as f64,
            start: Instant::now(),
            bytes: 0,
        })
    }

    /// When the bytes read so far are due at the session's rate.
    pub fn due(&mut self, n: usize) -> Instant {
        self.bytes += n as u64;
        self.start + std::time::Duration::from_secs_f64(self.bytes as f64 / self.rate)
    }

    pub async fn read(pace: &mut Option<Self>, n: usize) {
        if let Some(p) = pace {
            let due = p.due(n);
            if due > Instant::now() {
                tokio::time::sleep_until(due.into()).await;
            }
        }
    }
}

pub async fn connect_tcp(shard: &Shard, s: &Session) -> Result<TcpStream, ErrorKind> {
    let target = shard.cfg.target;
    crate::stall::phase("socket");
    let sock = crate::sys::socket(target, shard.source(s.src), socket2::Type::STREAM)
        .map_err(|_| ErrorKind::Connect)?;
    let sock = tokio::net::TcpSocket::from_std_stream(sock.into());
    crate::stall::phase("tcp-connect");
    let tcp = sock.connect(target).await.map_err(|_| ErrorKind::Connect)?;
    tcp.set_nodelay(true).map_err(|_| ErrorKind::Connect)?;
    Ok(tcp)
}

pub type Tls = tokio_boring::SslStream<BufReader<Fair>>;

/// TCP and TLS, offering the user's ticket if the session is a returning user's.
pub async fn handshake(
    shard: &Shard,
    s: &Session,
    rec: &Rc<RefCell<Recorder>>,
) -> Result<Tls, ErrorKind> {
    let ticket = if s.returning {
        take_tls_ticket(s.user)
    } else {
        None
    };
    if ticket.is_some() && rec.borrow().measured {
        shard.stats.borrow_mut().tickets_offered += 1;
    }
    let tcp = connect_tcp(shard, s).await?;
    rec.borrow().connected();
    let cfg = tls_configure(
        shard.tls.as_ref().expect("TLS connector"),
        s.user,
        ticket.as_ref(),
    )?;
    // BoringSSL reads a record's header and then its body: through a buffer, one read of the
    // socket serves many records.
    let tcp = BufReader::with_capacity(64 << 10, Fair(tcp));
    crate::stall::phase("tls-handshake");
    let tls = tokio_boring::connect(cfg, &shard.cfg.sni, tcp)
        .await
        .map_err(|_| ErrorKind::Handshake)?;
    rec.borrow().handshake(tls.ssl().session_reused());
    Ok(tls)
}

pub async fn session(shard: &Rc<Shard>, s: &Session, rec: &Rc<RefCell<Recorder>>) {
    let mut tls = match handshake(shard, s, rec).await {
        Ok(t) => t,
        Err(kind) => return rec.borrow_mut().fail_rest(kind),
    };
    let origin = shard.origin();
    let referer = format!("{origin}{}", headers::PAGE);
    let cookie = headers::cookie(s.user, s.cookie as usize);
    let mut pace = Pace::new(s.read_bps);
    let mut buf = Vec::with_capacity(16 << 10);
    let mut req = String::with_capacity(1024);
    let mut intended = rec.borrow().start;
    for (i, r) in s.requests.iter().enumerate() {
        if i > 0 {
            rec.borrow().lag(intended);
        }
        req.clear();
        let _ = write!(
            req,
            "GET {} HTTP/1.1\r\nhost: {}\r\nconnection: keep-alive\r\n",
            r.path(),
            shard.cfg.authority
        );
        for h in headers::fields(r.kind, Protocol::H1, &origin, &referer, cookie.as_deref()) {
            let _ = write!(req, "{}: {}\r\n", h.name, h.value.as_str());
        }
        req.push_str("\r\n");
        crate::stall::phase("h1-write");
        if tls.write_all(req.as_bytes()).await.is_err() {
            return rec.borrow_mut().fail_rest(ErrorKind::Closed);
        }
        crate::stall::phase("h1-read");
        match response(&mut tls, &mut buf, &mut pace).await {
            Ok(resp) => {
                let mut rr = rec.borrow_mut();
                if !(200..300).contains(&resp.status) {
                    rr.bad(ErrorKind::Status);
                } else if resp.body != r.bytes {
                    rr.bad(ErrorKind::Size);
                } else {
                    rr.ok(intended, resp.body);
                }
                if resp.close && i + 1 < s.requests.len() {
                    return rr.fail_rest(ErrorKind::Closed);
                }
            }
            Err(kind) => return rec.borrow_mut().fail_rest(kind),
        }
        intended = Instant::now();
    }
    crate::stall::phase("tls-shutdown");
    let _ = tls.shutdown().await;
    crate::stall::phase("close");
}

pub struct Response {
    pub status: u16,
    pub body: u64,
    pub close: bool,
}

const MAX_HEAD: usize = 64 << 10;

async fn fill<S: AsyncRead + Unpin>(
    io: &mut S,
    buf: &mut Vec<u8>,
    limit: usize,
) -> Result<usize, ErrorKind> {
    use bytes::BufMut;
    buf.reserve(limit);
    // Into the vector's spare capacity, without zeroing it first.
    let mut room = (&mut *buf).limit(limit);
    match io.read_buf(&mut room).await {
        Ok(0) | Err(_) => Err(ErrorKind::Closed),
        Ok(n) => Ok(n),
    }
}

/// Socket bytes a thread reads before the reading task yields: a fraction of a millisecond of
/// decryption.
const YIELD_BYTES: usize = 128 << 10;

thread_local! {
    static READ_SINCE_YIELD: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// A TCP stream that makes its task yield once the thread has read YIELD_BYTES from its sockets.
/// While a server keeps a socket full, a reader never sees it run dry: HTTP/2's connection task
/// decrypts frames until it does, and tokio's budget allows 128 reads per poll, megabytes of
/// work during which the thread starts no session. Yielding hands the thread back to the
/// scheduler between those reads.
pub struct Fair(pub TcpStream);

impl AsyncRead for Fair {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if READ_SINCE_YIELD.with(|r| r.get()) >= YIELD_BYTES {
            READ_SINCE_YIELD.with(|r| r.set(0));
            cx.waker().wake_by_ref();
            return std::task::Poll::Pending;
        }
        let before = buf.filled().len();
        let out = std::pin::Pin::new(&mut self.0).poll_read(cx, buf);
        let n = buf.filled().len() - before;
        READ_SINCE_YIELD.with(|r| r.set(r.get() + n));
        out
    }
}

impl AsyncWrite for Fair {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

/// Reads one response and discards its body, counting it. Leaves any bytes past the response
/// in `buf`.
pub async fn response<S: AsyncRead + AsyncWrite + Unpin>(
    io: &mut S,
    buf: &mut Vec<u8>,
    pace: &mut Option<Pace>,
) -> Result<Response, ErrorKind> {
    let chunk = if pace.is_some() { 4 << 10 } else { 16 << 10 };
    loop {
        let (status, head, length, chunked, close) = loop {
            let mut hs = [httparse::EMPTY_HEADER; 64];
            let mut resp = httparse::Response::new(&mut hs);
            match resp.parse(buf) {
                Ok(httparse::Status::Complete(n)) => {
                    let mut length = None;
                    let mut chunked = false;
                    let mut close = false;
                    for h in resp.headers.iter() {
                        if h.name.eq_ignore_ascii_case("content-length") {
                            length = std::str::from_utf8(h.value)
                                .ok()
                                .and_then(|v| v.trim().parse::<u64>().ok());
                        } else if h.name.eq_ignore_ascii_case("transfer-encoding") {
                            chunked = h
                                .value
                                .split(|&b| b == b',')
                                .any(|t| t.trim_ascii().eq_ignore_ascii_case(b"chunked"));
                        } else if h.name.eq_ignore_ascii_case("connection") {
                            close = h
                                .value
                                .split(|&b| b == b',')
                                .any(|t| t.trim_ascii().eq_ignore_ascii_case(b"close"));
                        }
                    }
                    break (resp.code.unwrap_or(0), n, length, chunked, close);
                }
                Ok(httparse::Status::Partial) if buf.len() < MAX_HEAD => {
                    fill(io, buf, chunk).await?;
                }
                _ => return Err(ErrorKind::Protocol),
            }
        };
        buf.drain(..head);
        if (100..200).contains(&status) {
            continue;
        }
        let body = if chunked {
            chunked_body(io, buf, pace, chunk).await?
        } else if let Some(n) = length {
            let mut left = n;
            loop {
                let take = (left as usize).min(buf.len());
                buf.drain(..take);
                left -= take as u64;
                Pace::read(pace, take).await;
                if left == 0 {
                    break;
                }
                fill(io, buf, chunk).await?;
            }
            n
        } else {
            // No framing: the body runs to the end of the connection.
            let mut n = buf.len() as u64;
            buf.clear();
            loop {
                match fill(io, buf, chunk).await {
                    Ok(k) => {
                        n += k as u64;
                        buf.clear();
                        Pace::read(pace, k).await;
                    }
                    Err(_) => break,
                }
            }
            return Ok(Response {
                status,
                body: n,
                close: true,
            });
        };
        return Ok(Response {
            status,
            body,
            close,
        });
    }
}

async fn line<S: AsyncRead + Unpin>(
    io: &mut S,
    buf: &mut Vec<u8>,
    chunk: usize,
) -> Result<Vec<u8>, ErrorKind> {
    loop {
        if let Some(i) = buf.windows(2).position(|w| w == b"\r\n") {
            let l = buf[..i].to_vec();
            buf.drain(..i + 2);
            return Ok(l);
        }
        if buf.len() > MAX_HEAD {
            return Err(ErrorKind::Protocol);
        }
        fill(io, buf, chunk).await?;
    }
}

async fn chunked_body<S: AsyncRead + Unpin>(
    io: &mut S,
    buf: &mut Vec<u8>,
    pace: &mut Option<Pace>,
    chunk: usize,
) -> Result<u64, ErrorKind> {
    let mut total = 0u64;
    loop {
        let l = line(io, buf, chunk).await?;
        let size = l.split(|&b| b == b';').next().unwrap_or(&[]);
        let size = std::str::from_utf8(size)
            .ok()
            .and_then(|s| u64::from_str_radix(s.trim(), 16).ok())
            .ok_or(ErrorKind::Protocol)?;
        if size == 0 {
            while !line(io, buf, chunk).await?.is_empty() {}
            return Ok(total);
        }
        let mut left = size;
        while left > 0 {
            if buf.is_empty() {
                fill(io, buf, chunk).await?;
            }
            let take = (left as usize).min(buf.len());
            buf.drain(..take);
            left -= take as u64;
            Pace::read(pace, take).await;
        }
        total += size;
        if !line(io, buf, chunk).await?.is_empty() {
            return Err(ErrorKind::Protocol);
        }
    }
}
