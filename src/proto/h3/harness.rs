//! The HTTP/3 layer on an in-memory transport, for the fuzz target.
//!
//! One connection per input. The input names the streams a client opens and the bytes it
//! sends on each, as records of a kind byte, a length byte and that many bytes:
//!
//! - bit 7 of the kind: a unidirectional stream (control, QPACK, any other type the bytes
//!   start with); clear, a request stream;
//! - bits 0 to 2: which of the eight streams of that direction the bytes are appended to,
//!   each record as one read;
//! - bits 4 and 5, of the stream's last record: 2 ends the stream in a reset, 1 leaves a
//!   request stream open and ends a unidirectional one; otherwise a request stream ends and
//!   a unidirectional one stays open, as a client's critical streams do.
//!
//! The streams reach a [`Connection`] with the limits [`serve`](super::serve) gives it,
//! through a transport that holds their bytes in memory with no QUIC underneath and takes
//! whatever the server sends. Every request stream is treated as [`stream`](super::stream)
//! treats it up to the pipeline: its head within the header timeout, the verdict on it, its
//! body read to the end, a response.
//!
//! The runtime's clock is paused, so the header timeout and the idle timeout pass at once.

use super::conn::Connection;
use super::quic::{Code, Gone, Quic, RecvStream, SendStream};
use super::request::{NoHead, Outgoing, Request};
use crate::exchange::{ConnInfo, Exchange, Proto, Scheme};
use crate::msg::{RequestHead, Status};
use crate::plan::{ListenerKey, ListenerKind, ServerParams};
use crate::proto::head::{Limits, Verdict};
use bytes::Bytes;
use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::rc::Rc;
use std::time::Duration;
use tokio::sync::Notify;

const SERVER: ServerParams = ServerParams {
    header_timeout: Duration::from_secs(3),
    keep_alive: Duration::from_secs(5),
    shutdown: Duration::from_secs(1),
    max_head_bytes: 8192,
    max_header_fields: 32,
    max_streams: 8,
};
/// Longer than every wait of a connection: one still open after it never ends.
const HANG: Duration = Duration::from_secs(3600);
/// More than the server sends for eight requests: its settings, and a short response each.
const MAX_OUTPUT: u64 = 64 * 1024;

/// How a stream ends once its bytes are read.
#[derive(Clone, Copy)]
enum End {
    Fin,
    /// The client sends nothing more and nothing wakes the reader: a timeout ends the wait.
    Open,
    Reset,
}

struct Recv {
    reads: VecDeque<Bytes>,
    end: End,
}

impl RecvStream for Recv {
    async fn read(&mut self) -> Result<Option<Bytes>, Gone> {
        if let Some(read) = self.reads.pop_front() {
            return Ok(Some(read));
        }
        match self.end {
            End::Fin => Ok(None),
            End::Open => std::future::pending().await,
            End::Reset => Err(Gone),
        }
    }

    fn stop(&mut self, _code: Code) {
        self.reads.clear();
        self.end = End::Reset;
    }
}

/// What the server did to the connection as a whole.
#[derive(Default)]
struct Sent {
    bytes: Cell<u64>,
}

struct Send {
    sent: Rc<Sent>,
}

impl SendStream for Send {
    async fn write(&mut self, bytes: Bytes) -> Result<(), Gone> {
        self.sent
            .bytes
            .set(self.sent.bytes.get() + bytes.len() as u64);
        Ok(())
    }

    fn finish(&mut self) -> Result<(), Gone> {
        Ok(())
    }

    fn reset(&mut self, _code: Code) {}
}

/// The client's side of a connection: the streams of one input, all open from the start.
struct Client {
    uni: RefCell<VecDeque<Recv>>,
    bidi: RefCell<VecDeque<(Send, Recv)>>,
    sent: Rc<Sent>,
    closed: Cell<bool>,
    /// Wakes those who wait for a stream once the connection closes: none comes after the
    /// input's.
    closing: Notify,
}

impl Client {
    /// The next stream of `streams`, or the end of the connection once none is left.
    async fn accept<T>(&self, streams: &RefCell<VecDeque<T>>) -> Result<T, Gone> {
        if self.closed.get() {
            return Err(Gone);
        }
        let next = streams.borrow_mut().pop_front();
        match next {
            Some(stream) => Ok(stream),
            None => {
                self.closing.notified().await;
                Err(Gone)
            }
        }
    }
}

impl Quic for Client {
    type RecvStream = Recv;
    type SendStream = Send;

    async fn accept_bi(&self) -> Result<(Send, Recv), Gone> {
        self.accept(&self.bidi).await
    }

    async fn accept_uni(&self) -> Result<Recv, Gone> {
        self.accept(&self.uni).await
    }

    async fn open_uni(&self) -> Result<Send, Gone> {
        Ok(Send {
            sent: self.sent.clone(),
        })
    }

    fn close(&self, _code: Code) {
        self.closed.set(true);
        self.closing.notify_waiters();
    }
}

/// The streams of an input in the order their first records come.
fn streams(mut data: &[u8], sent: &Rc<Sent>) -> Client {
    // Bit 7 and bits 0 to 2 of a kind name the stream.
    let mut opened: Vec<(u8, VecDeque<Bytes>, u8)> = Vec::new();
    while let [kind, len, rest @ ..] = data {
        let (bytes, rest) = rest.split_at(usize::from(*len).min(rest.len()));
        data = rest;
        let name = kind & 0x87;
        let at = opened
            .iter()
            .position(|(known, ..)| *known == name)
            .unwrap_or_else(|| {
                opened.push((name, VecDeque::new(), 0));
                opened.len() - 1
            });
        if !bytes.is_empty() {
            opened[at].1.push_back(Bytes::copy_from_slice(bytes));
        }
        opened[at].2 = (kind >> 4) & 3;
    }
    let client = Client {
        uni: RefCell::default(),
        bidi: RefCell::default(),
        sent: sent.clone(),
        closed: Cell::new(false),
        closing: Notify::new(),
    };
    for (name, reads, end) in opened {
        let uni = name & 0x80 != 0;
        let end = match (end, uni) {
            (2, _) => End::Reset,
            (1, false) | (0 | 3, true) => End::Open,
            _ => End::Fin,
        };
        let recv = Recv { reads, end };
        if uni {
            client.uni.borrow_mut().push_back(recv);
        } else {
            let send = Send { sent: sent.clone() };
            client.bidi.borrow_mut().push_back((send, recv));
        }
    }
    client
}

thread_local! {
    static RUNTIME: tokio::runtime::Runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
        .unwrap();
}

/// Serves the connection `data` describes and checks what must hold of it: it ends, no head
/// the layer accepts is larger than the limit it was given, an accepted head is one the
/// routes and an origin can take, no more body arrives than the client sent, and the server
/// sends a bounded number of bytes.
pub fn input(data: &[u8]) {
    serve(data);
}

/// What the requests of a connection came to.
#[derive(Default)]
struct Seen {
    /// Heads accepted for the pipeline.
    run: Cell<u32>,
    /// Heads found malformed or answered without routing.
    refused: Cell<u32>,
    /// Heads that did not arrive within the header timeout.
    late: Cell<u32>,
    /// Bytes of request bodies.
    body: Cell<u64>,
}

fn count(cell: &Cell<u32>) {
    cell.set(cell.get() + 1);
}

fn serve(data: &[u8]) -> Rc<Seen> {
    let seen = Rc::new(Seen::default());
    RUNTIME.with(|rt| {
        let tasks = tokio::task::LocalSet::new();
        rt.block_on(tasks.run_until(connection(data, &seen)));
    });
    seen
}

async fn connection(data: &[u8], seen: &Rc<Seen>) {
    let sent = Rc::new(Sent::default());
    let served = async {
        let client = streams(data, &sent);
        let Ok(mut conn) = Connection::open(client, SERVER.max_head_bytes.into()).await else {
            return;
        };
        let mut requests = tokio::task::JoinSet::new();
        // Nothing comes after the input, so a wait as long as `keepAlive` is the one QUIC's
        // idle timeout ends.
        while let Ok(Some(request)) = tokio::time::timeout(SERVER.keep_alive, conn.accept()).await {
            requests.spawn_local(serve_request(request, seen.clone()));
        }
        while let Some(done) = requests.join_next().await {
            done.expect("a request's task ends without a panic");
        }
    };
    let ended = tokio::time::timeout(HANG, served).await;
    assert!(ended.is_ok(), "the connection never ended");
    assert!(
        seen.body.get() <= data.len() as u64,
        "{} bytes of request bodies from an input of {}",
        seen.body.get(),
        data.len()
    );
    let sent = sent.bytes.get();
    assert!(sent <= MAX_OUTPUT, "the server sent {sent} bytes");
}

/// One request stream, as [`stream`](super::stream) treats it up to the pipeline: the head
/// within the header timeout, the verdict on it, the body, a response.
async fn serve_request(request: Request<Client>, seen: Rc<Seen>) {
    let Request { mut recv, mut send } = request;
    let mut ex = Exchange::new(info(), 0);
    let limits = Limits {
        fields: SERVER.max_header_fields.into(),
        size: SERVER.max_head_bytes as usize,
    };
    let head = recv.head(&mut ex.req, limits);
    let verdict = match tokio::time::timeout(SERVER.header_timeout, head).await {
        Ok(Ok(verdict)) => verdict,
        Ok(Err(NoHead::Incomplete)) => return send.reset(Code::RequestIncomplete),
        Ok(Err(NoHead::Closed)) => return,
        Err(_) => {
            count(&seen.late);
            drop(recv);
            return respond(&mut send, 408).await;
        }
    };
    match verdict {
        Verdict::Malformed => {
            count(&seen.refused);
            recv.stop(Code::MessageError);
            send.reset(Code::MessageError);
        }
        Verdict::Respond(status) => {
            count(&seen.refused);
            drop(recv);
            respond(&mut send, status.code()).await;
        }
        Verdict::Run { length } => {
            routable(&ex.req);
            // RFC 9114 section 4.2.2: each field counts its name, its value and 32 bytes.
            let size: usize = (ex.req.fields.live())
                .map(|(name, value, _)| name.len() + value.len() + 32)
                .sum();
            assert!(
                size <= limits.size,
                "a head of {size} bytes within a limit of {}",
                limits.size
            );
            count(&seen.run);
            let Ok(Ok(body)) = tokio::time::timeout(SERVER.keep_alive, recv.body(length)).await
            else {
                return;
            };
            let mut received = 0;
            if let Some(mut body) = body {
                loop {
                    match tokio::time::timeout(SERVER.keep_alive, body.next_chunk()).await {
                        Ok(Ok(Some(data))) => {
                            received += data.len() as u64;
                            seen.body.set(seen.body.get() + data.len() as u64);
                        }
                        Ok(Ok(None)) => break,
                        Ok(Err(_)) | Err(_) => return,
                    }
                }
            }
            // An origin promised a length gets a body of it.
            assert!(
                length.is_none_or(|length| length == received),
                "a body of {received} bytes for a content-length of {length:?}"
            );
            respond(&mut send, 200).await;
        }
    }
}

async fn respond(send: &mut Outgoing<Client>, status: u16) {
    const BODY: &[u8] = b"body\n";
    let status = Status::new(status).expect("a status code");
    if (send.head(status, |_| {}, Some(BODY.len() as u64)).await).is_ok()
        && send.data(Bytes::from_static(BODY)).await.is_ok()
    {
        let _ = send.finish();
    }
}

/// What the routes and an HTTP/1.1 origin rely on in a head the driver accepted: a target
/// that is one token of a request line and has no fragment, a host and field names without
/// separators, and field values that end no line.
fn routable(req: &RequestHead) {
    assert_eq!(req.path().as_bytes().first(), Some(&b'/'));
    let mut target = Vec::new();
    req.write_upstream_target(&mut target);
    assert!(
        target == b"*" || target.first() == Some(&b'/'),
        "target {:?}",
        target.escape_ascii().to_string()
    );
    assert!(
        !target.iter().any(|&b| b <= b' ' || b == 0x7f || b == b'#'),
        "target {:?}",
        target.escape_ascii().to_string()
    );
    assert!(
        !req.host().iter().any(|&b| b <= b' ' || b == 0x7f),
        "host {:?}",
        req.host().escape_ascii().to_string()
    );
    for (name, value, _) in req.fields.live() {
        assert!(
            !name.is_empty() && name.iter().all(|&b| crate::msg::is_tchar(b)),
            "field name {:?}",
            name.escape_ascii().to_string()
        );
        assert!(
            !value.iter().any(|&b| matches!(b, 0 | b'\r' | b'\n')),
            "value of {:?}: {:?}",
            name.escape_ascii().to_string(),
            value.escape_ascii().to_string()
        );
    }
}

fn info() -> ConnInfo {
    let addr = "192.0.2.1:5000".parse().expect("an address");
    ConnInfo {
        remote: addr,
        local_port: 443,
        scheme: Scheme::Https,
        proto: Proto::H3,
        listener: ListenerKey {
            addr,
            kind: ListenerKind::Quic,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(kind: u8, bytes: &[u8]) -> Vec<u8> {
        [&[kind, bytes.len() as u8], bytes].concat()
    }

    fn frame(kind: u8, payload: &[u8]) -> Vec<u8> {
        [&[kind, payload.len() as u8], payload].concat()
    }

    /// A HEADERS frame: `:method` and `:scheme https` from QPACK's static table, `:path /`,
    /// `:authority example.com`, then `more` field lines.
    fn head(method: u8, more: &[u8]) -> Vec<u8> {
        let fields = [
            &[0, 0, method, 0xD7, 0xC1, 0x50, 11][..],
            b"example.com",
            more,
        ];
        frame(0x01, &fields.concat())
    }

    const GET: u8 = 0xD1;
    const POST: u8 = 0xD4;
    /// A request stream left open at the end of its bytes.
    const OPEN: u8 = 0x10;

    /// The control stream with empty SETTINGS, then `streams`.
    fn client(streams: &[Vec<u8>]) -> Vec<u8> {
        [record(0x80, &[0x00, 0x04, 0x00]), streams.concat()].concat()
    }

    #[test]
    fn a_request_reaches_the_driver_with_its_body() {
        let seen = serve(&client(&[
            record(0, &head(GET, &[])),
            // content-length: 5, and the body in two reads.
            record(1, &head(POST, &[0x54, 1, b'5'])),
            record(1, &frame(0x00, b"hel")),
            record(1, &frame(0x00, b"lo")),
        ]));
        assert_eq!((seen.run.get(), seen.refused.get()), (2, 0));
        assert_eq!(seen.body.get(), 5);
    }

    #[test]
    fn a_malformed_head_is_refused_and_a_late_one_times_out() {
        // te: gzip, a connection-specific field.
        let te = [&[0x22][..], b"te", &[4], b"gzip"].concat();
        let seen = serve(&client(&[
            record(0, &head(GET, &te)),
            record(1 | OPEN, &head(GET, &[])[..9]),
        ]));
        assert_eq!(
            (seen.run.get(), seen.refused.get(), seen.late.get()),
            (0, 1, 1)
        );
    }

    #[test]
    fn a_head_with_a_field_name_that_is_no_token_is_refused() {
        // x-": b, a name with a byte that is no token character.
        let quoted = [&[0x23][..], b"x-\"", &[1], b"b"].concat();
        let seen = serve(&client(&[
            record(0, &head(GET, &quoted)),
            record(1, &head(GET, &[])),
        ]));
        assert_eq!((seen.run.get(), seen.refused.get()), (1, 1));
    }
}
