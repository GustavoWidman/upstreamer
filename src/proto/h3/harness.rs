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
//! The streams reach an h3 server built with the limits [`serve`](super::serve) gives it,
//! through a transport that holds their bytes in memory with no QUIC underneath and takes
//! whatever the server sends. Every request h3 hands over is judged by the driver's own
//! [`head`](super::head), its body is read to the end, and it is answered.
//!
//! The runtime's clock is paused, so the header timeout and the idle timeout pass at once.

use super::{MAX_FIELD_SECTION, Verdict, head};
use crate::exchange::{ConnInfo, Exchange, Proto, Scheme};
use crate::msg::RequestHead;
use crate::plan::{ListenerKey, ListenerKind, ServerParams};
use bytes::{Buf, Bytes};
use h3::error::Code;
use h3::quic::{self, ConnectionErrorIncoming, StreamErrorIncoming, StreamId, WriteBuf};
use h3::server::{RequestResolver, RequestStream};
use std::cell::Cell;
use std::collections::VecDeque;
use std::rc::Rc;
use std::task::{Context, Poll};
use std::time::Duration;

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
    id: StreamId,
    reads: VecDeque<Bytes>,
    end: End,
}

impl quic::RecvStream for Recv {
    type Buf = Bytes;

    fn poll_data(
        &mut self,
        _cx: &mut Context<'_>,
    ) -> Poll<Result<Option<Bytes>, StreamErrorIncoming>> {
        if let Some(read) = self.reads.pop_front() {
            return Poll::Ready(Ok(Some(read)));
        }
        match self.end {
            End::Fin => Poll::Ready(Ok(None)),
            End::Open => Poll::Pending,
            End::Reset => Poll::Ready(Err(StreamErrorIncoming::StreamTerminated {
                error_code: Code::H3_REQUEST_CANCELLED.value(),
            })),
        }
    }

    fn stop_sending(&mut self, _error_code: u64) {
        self.reads.clear();
        self.end = End::Fin;
    }

    fn recv_id(&self) -> StreamId {
        self.id
    }
}

/// What the server did to the connection as a whole.
#[derive(Default)]
struct Sent {
    bytes: Cell<u64>,
    /// Streams the server opened.
    opened: Cell<u64>,
}

struct Send {
    id: StreamId,
    sent: Rc<Sent>,
}

impl quic::SendStream<Bytes> for Send {
    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        Poll::Ready(Ok(()))
    }

    fn send_data<T: Into<WriteBuf<Bytes>>>(&mut self, data: T) -> Result<(), StreamErrorIncoming> {
        let bytes = data.into().remaining() as u64;
        self.sent.bytes.set(self.sent.bytes.get() + bytes);
        Ok(())
    }

    fn poll_finish(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        Poll::Ready(Ok(()))
    }

    fn reset(&mut self, _reset_code: u64) {}

    fn send_id(&self) -> StreamId {
        self.id
    }
}

struct Bidi {
    send: Send,
    recv: Recv,
}

impl quic::SendStream<Bytes> for Bidi {
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        self.send.poll_ready(cx)
    }

    fn send_data<T: Into<WriteBuf<Bytes>>>(&mut self, data: T) -> Result<(), StreamErrorIncoming> {
        self.send.send_data(data)
    }

    fn poll_finish(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        self.send.poll_finish(cx)
    }

    fn reset(&mut self, reset_code: u64) {
        self.send.reset(reset_code);
    }

    fn send_id(&self) -> StreamId {
        self.send.id
    }
}

impl quic::RecvStream for Bidi {
    type Buf = Bytes;

    fn poll_data(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<Bytes>, StreamErrorIncoming>> {
        self.recv.poll_data(cx)
    }

    fn stop_sending(&mut self, error_code: u64) {
        self.recv.stop_sending(error_code);
    }

    fn recv_id(&self) -> StreamId {
        self.recv.id
    }
}

impl quic::BidiStream<Bytes> for Bidi {
    type SendStream = Send;
    type RecvStream = Recv;

    fn split(self) -> (Send, Recv) {
        (self.send, self.recv)
    }
}

/// QUIC stream ids (RFC 9000 section 2.1): the two low bits say who opened the stream and
/// whether it runs both ways.
const CLIENT_BIDI: u64 = 0;
const SERVER_BIDI: u64 = 1;
const CLIENT_UNI: u64 = 2;
const SERVER_UNI: u64 = 3;

fn id(index: u64, kind: u64) -> StreamId {
    StreamId::try_from(index * 4 + kind).expect("a small stream id")
}

#[derive(Clone)]
struct Opener(Rc<Sent>);

impl Opener {
    fn open(&self, kind: u64) -> Send {
        let index = self.0.opened.get();
        self.0.opened.set(index + 1);
        Send {
            id: id(index, kind),
            sent: self.0.clone(),
        }
    }
}

impl quic::OpenStreams<Bytes> for Opener {
    type BidiStream = Bidi;
    type SendStream = Send;

    fn poll_open_bidi(&mut self, _cx: &mut Context<'_>) -> Poll<Result<Bidi, StreamErrorIncoming>> {
        let send = self.open(SERVER_BIDI);
        let recv = Recv {
            id: send.id,
            reads: VecDeque::new(),
            end: End::Open,
        };
        Poll::Ready(Ok(Bidi { send, recv }))
    }

    fn poll_open_send(&mut self, _cx: &mut Context<'_>) -> Poll<Result<Send, StreamErrorIncoming>> {
        Poll::Ready(Ok(self.open(SERVER_UNI)))
    }

    fn close(&mut self, _code: Code, _reason: &[u8]) {}
}

/// The client's side of a connection: the streams of one input, all open from the start.
struct Transport {
    uni: VecDeque<Recv>,
    bidi: VecDeque<Bidi>,
    opener: Opener,
}

impl quic::OpenStreams<Bytes> for Transport {
    type BidiStream = Bidi;
    type SendStream = Send;

    fn poll_open_bidi(&mut self, cx: &mut Context<'_>) -> Poll<Result<Bidi, StreamErrorIncoming>> {
        self.opener.poll_open_bidi(cx)
    }

    fn poll_open_send(&mut self, cx: &mut Context<'_>) -> Poll<Result<Send, StreamErrorIncoming>> {
        self.opener.poll_open_send(cx)
    }

    fn close(&mut self, code: Code, reason: &[u8]) {
        self.opener.close(code, reason);
    }
}

impl quic::Connection<Bytes> for Transport {
    type RecvStream = Recv;
    type OpenStreams = Opener;

    fn poll_accept_recv(
        &mut self,
        _cx: &mut Context<'_>,
    ) -> Poll<Result<Recv, ConnectionErrorIncoming>> {
        match self.uni.pop_front() {
            Some(stream) => Poll::Ready(Ok(stream)),
            None => Poll::Pending,
        }
    }

    fn poll_accept_bidi(
        &mut self,
        _cx: &mut Context<'_>,
    ) -> Poll<Result<Bidi, ConnectionErrorIncoming>> {
        match self.bidi.pop_front() {
            Some(stream) => Poll::Ready(Ok(stream)),
            None => Poll::Pending,
        }
    }

    fn opener(&self) -> Opener {
        self.opener.clone()
    }
}

/// The streams of an input in the order their first records come, unidirectional ones first.
fn streams(mut data: &[u8], sent: &Rc<Sent>) -> Transport {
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
    let mut transport = Transport {
        uni: VecDeque::new(),
        bidi: VecDeque::new(),
        opener: Opener(sent.clone()),
    };
    for (name, reads, end) in opened {
        let uni = name & 0x80 != 0;
        let end = match (end, uni) {
            (2, _) => End::Reset,
            (1, false) | (0 | 3, true) => End::Open,
            _ => End::Fin,
        };
        if uni {
            let id = id(transport.uni.len() as u64, CLIENT_UNI);
            transport.uni.push_back(Recv { id, reads, end });
        } else {
            let id = id(transport.bidi.len() as u64, CLIENT_BIDI);
            transport.bidi.push_back(Bidi {
                send: Send {
                    id,
                    sent: sent.clone(),
                },
                recv: Recv { id, reads, end },
            });
        }
    }
    transport
}

thread_local! {
    static RUNTIME: tokio::runtime::Runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
        .unwrap();
}

/// Serves the connection `data` describes and checks what must hold of it: it ends, no head
/// h3 hands over is larger than the limit it was built with, a head the driver accepts is
/// one the routes and an origin can take, no more body arrives than the client sent, and
/// the server sends a bounded number of bytes.
pub fn input(data: &[u8]) {
    serve(data);
}

/// What the requests of a connection came to.
#[derive(Default)]
struct Seen {
    /// Heads the driver accepted for the pipeline.
    run: Cell<u32>,
    /// Heads it found malformed or answered without routing.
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
    let limit = u64::from(SERVER.max_head_bytes.min(MAX_FIELD_SECTION));
    let served = async {
        let mut builder = h3::server::builder();
        builder.max_field_section_size(limit);
        let Ok(mut conn) = builder.build::<_, Bytes>(streams(data, &sent)).await else {
            return;
        };
        let mut requests = tokio::task::JoinSet::new();
        // Nothing comes after the input, so a wait as long as `keepAlive` is the one QUIC's
        // idle timeout ends.
        while let Ok(Ok(Some(resolver))) =
            tokio::time::timeout(SERVER.keep_alive, conn.accept()).await
        {
            requests.spawn_local(request(resolver, limit, seen.clone()));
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
/// within the header timeout, the driver's verdict on it, the body, a response.
async fn request(mut resolver: RequestResolver<Transport, Bytes>, limit: u64, seen: Rc<Seen>) {
    let arrived = std::future::poll_fn(|cx| resolver.poll_head(cx));
    if tokio::time::timeout(SERVER.header_timeout, arrived)
        .await
        .is_err()
    {
        count(&seen.late);
        return respond(&mut resolver.into_stream(), 408).await;
    }
    let Ok((request, stream)) = resolver.resolve_request().await else {
        return;
    };
    let (parts, ()) = request.into_parts();
    // RFC 9114 section 4.2.2: each field counts its name, its value and 32 bytes.
    let size: usize = parts
        .headers
        .iter()
        .map(|(name, value)| name.as_str().len() + value.len() + 32)
        .sum();
    assert!(
        size as u64 <= limit,
        "a field section of {size} bytes within a limit of {limit}"
    );
    let (mut send, mut recv) = stream.split();
    let mut ex = Exchange::new(info(), 0);
    match head(&mut ex, &parts, &SERVER) {
        Verdict::Malformed => {
            count(&seen.refused);
            recv.stop_sending(Code::H3_MESSAGE_ERROR);
            send.stop_stream(Code::H3_MESSAGE_ERROR);
        }
        Verdict::Respond(status) => {
            count(&seen.refused);
            recv.stop_sending(Code::H3_NO_ERROR);
            respond(&mut send, status.code()).await;
        }
        Verdict::Run { .. } => {
            routable(&ex.req);
            count(&seen.run);
            loop {
                match tokio::time::timeout(SERVER.keep_alive, recv.recv_data()).await {
                    Ok(Ok(Some(data))) => seen.body.set(seen.body.get() + data.remaining() as u64),
                    Ok(Ok(None)) => break,
                    Ok(Err(_)) | Err(_) => return,
                }
            }
            respond(&mut send, 200).await;
        }
    }
}

async fn respond<S: quic::SendStream<Bytes>>(send: &mut RequestStream<S, Bytes>, status: u16) {
    let head = http::Response::builder()
        .status(status)
        .body(())
        .expect("a status code");
    if send.send_response(head).await.is_ok()
        && send.send_data(Bytes::from_static(b"body\n")).await.is_ok()
    {
        let _ = send.finish().await;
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
        // x-": b, a name the `http` crate takes although `"` is no token character.
        let quoted = [&[0x23][..], b"x-\"", &[1], b"b"].concat();
        let seen = serve(&client(&[
            record(0, &head(GET, &quoted)),
            record(1, &head(GET, &[])),
        ]));
        assert_eq!((seen.run.get(), seen.refused.get()), (1, 1));
    }
}
