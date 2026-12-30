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
//! through a transport that holds their bytes in memory with no QUIC underneath and keeps
//! what the server does to each stream. Every request stream is treated as
//! [`stream`](super::stream) treats it up to the pipeline: its head within the header
//! timeout, the verdict on it, its body read to the end, a response.
//!
//! The runtime's clock is paused, so the header timeout and the idle timeout pass at once.

use super::conn::Connection;
use super::frame::{self, Reader, Step, Take};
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
    max_body: None,
};
/// Longer than every wait of a connection: one still open after it never ends.
const HANG: Duration = Duration::from_secs(3600);
/// More than the server sends for eight requests: its settings, and a short response each.
const MAX_OUTPUT: u64 = 64 * 1024;

/// A stream of the connection: the client's, by the order of their first records among
/// those of their direction, or one the server opened.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Id {
    Request(usize),
    ClientUni(usize),
    ServerUni(usize),
}

/// Something the server did to the connection.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Did {
    Wrote(Id, Bytes),
    Finished(Id),
    Reset(Id, Code),
    Stopped(Id, Code),
    Closed(Code),
}

/// What became of a connection.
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
    /// Streams the server opened.
    opened: Cell<usize>,
    /// What the server did, in order.
    did: RefCell<Vec<Did>>,
}

impl Seen {
    fn did(&self, did: Did) {
        self.did.borrow_mut().push(did);
    }

    /// The bytes the server wrote on `stream`.
    fn wrote(&self, stream: Id) -> Vec<u8> {
        let did = self.did.borrow();
        let wrote = did.iter().filter_map(|did| match did {
            Did::Wrote(on, bytes) if *on == stream => Some(&bytes[..]),
            _ => None,
        });
        wrote.collect::<Vec<_>>().concat()
    }
}

fn count(cell: &Cell<u32>) {
    cell.set(cell.get() + 1);
}

/// How a stream ends once its bytes are read.
#[derive(Clone, Copy)]
enum End {
    Fin,
    /// The client sends nothing more and nothing wakes the reader: a timeout ends the wait.
    Open,
    Reset,
}

struct Recv {
    id: Id,
    reads: VecDeque<Bytes>,
    end: End,
    seen: Rc<Seen>,
}

impl RecvStream for Recv {
    async fn read(&mut self) -> Result<Option<[Bytes; 2]>, Gone> {
        if let Some(read) = self.reads.pop_front() {
            return Ok(Some([read, self.reads.pop_front().unwrap_or_default()]));
        }
        match self.end {
            End::Fin => Ok(None),
            End::Open => std::future::pending().await,
            End::Reset => Err(Gone),
        }
    }

    fn stop(&mut self, code: Code) {
        self.seen.did(Did::Stopped(self.id, code));
        self.reads.clear();
        self.end = End::Reset;
    }
}

struct Send {
    id: Id,
    seen: Rc<Seen>,
}

impl SendStream for Send {
    async fn write(&mut self, bytes: Bytes) -> Result<(), Gone> {
        self.seen.did(Did::Wrote(self.id, bytes));
        Ok(())
    }

    fn given_up(&self) -> impl Future<Output = ()> + use<> {
        std::future::pending()
    }

    fn finish(&mut self) -> Result<(), Gone> {
        self.seen.did(Did::Finished(self.id));
        Ok(())
    }

    fn reset(&mut self, code: Code) {
        self.seen.did(Did::Reset(self.id, code));
    }
}

/// The client's side of a connection: the streams of one input, all open from the start.
struct Client {
    uni: RefCell<VecDeque<Recv>>,
    bidi: RefCell<VecDeque<(Send, Recv)>>,
    seen: Rc<Seen>,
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
        let index = self.seen.opened.get();
        self.seen.opened.set(index + 1);
        Ok(Send {
            id: Id::ServerUni(index),
            seen: self.seen.clone(),
        })
    }

    fn close(&self, code: Code) {
        if !self.closed.replace(true) {
            self.seen.did(Did::Closed(code));
            self.closing.notify_waiters();
        }
    }

    fn is_closed(&self) -> bool {
        self.closed.get()
    }
}

/// The streams of an input in the order their first records come.
fn streams(mut data: &[u8], seen: &Rc<Seen>) -> Client {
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
        seen: seen.clone(),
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
        let seen = seen.clone();
        if uni {
            let mut uni = client.uni.borrow_mut();
            let id = Id::ClientUni(uni.len());
            uni.push_back(Recv {
                id,
                reads,
                end,
                seen,
            });
        } else {
            let mut bidi = client.bidi.borrow_mut();
            let id = Id::Request(bidi.len());
            let send = Send {
                id,
                seen: seen.clone(),
            };
            bidi.push_back((
                send,
                Recv {
                    id,
                    reads,
                    end,
                    seen,
                },
            ));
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
/// routes and an origin can take, no more body arrives than the client sent, a body is of
/// the length its head declared, the server sends a bounded number of bytes, and a response
/// it ends is whole frames in the order of a response.
#[cfg(feature = "internals")]
pub fn input(data: &[u8]) {
    serve(data);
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
    let served = async {
        let client = streams(data, seen);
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
    let did = seen.did.borrow();
    let mut sent = 0;
    for did in did.iter() {
        match did {
            Did::Wrote(_, bytes) => sent += bytes.len() as u64,
            Did::Finished(stream) => {
                let response = seen.wrote(*stream);
                assert!(
                    is_response(&response),
                    "{stream:?} ended after {:02x?}",
                    response
                );
            }
            _ => {}
        }
    }
    assert!(sent <= MAX_OUTPUT, "the server sent {sent} bytes");
}

/// Whether `bytes` are the frames of a response (RFC 9114 section 4.1): a HEADERS frame,
/// then DATA frames, each whole.
fn is_response(bytes: &[u8]) -> bool {
    let mut reader = Reader::new();
    reader.feed(Bytes::copy_from_slice(bytes));
    let mut frames = 0;
    loop {
        let judge = |ty| match ty {
            frame::HEADERS if frames == 0 => Ok(Take::Whole { max: usize::MAX }),
            frame::DATA if frames > 0 => Ok(Take::Pieces),
            _ => Err(()),
        };
        match reader.step(judge) {
            Ok(Step::Whole(_)) => frames += 1,
            Ok(Step::Piece(_)) => {}
            Ok(Step::More) => return frames > 0 && reader.between_frames(),
            Err(_) => return false,
        }
    }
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
    let length = match verdict {
        Verdict::Malformed => {
            count(&seen.refused);
            recv.stop(Code::MessageError);
            return send.reset(Code::MessageError);
        }
        Verdict::Respond(status) => {
            count(&seen.refused);
            drop(recv);
            return respond(&mut send, status.code()).await;
        }
        Verdict::Run { length } => length,
    };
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
    // The body to its end, or `None` when its reading ends before.
    let body = async {
        let mut received = 0;
        if let Some(mut body) = recv.body(length).await.ok()? {
            while let Some(data) = body.next_chunk().await.ok()? {
                received += data.len() as u64;
                seen.body.set(seen.body.get() + data.len() as u64);
            }
        }
        Some(received)
    };
    let received = tokio::time::timeout(SERVER.keep_alive, body).await;
    match received {
        // An origin promised a length gets a body of it.
        Ok(Some(received)) => {
            assert!(
                length.is_none_or(|length| length == received),
                "a body of {received} bytes for a content-length of {length:?}"
            );
            respond(&mut send, 200).await;
        }
        Ok(None) if recv.is_malformed() => {
            recv.stop(Code::MessageError);
            send.reset(Code::MessageError);
        }
        // The client reset the stream, or the connection closed for an error.
        Ok(None) => send.reset(Code::RequestIncomplete),
        // The rest of the body never came.
        Err(_) => {}
    }
}

async fn respond(send: &mut Outgoing<Client>, status: u16) {
    const BODY: &[u8] = b"body\n";
    let status = Status::new(status).expect("a status code");
    if (send
        .head(status, |_| {}, Some(BODY.len() as u64), &[])
        .await)
        .is_ok()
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

    /// `bytes` on one stream, in as many records as their length takes.
    fn records(kind: u8, bytes: &[u8]) -> Vec<u8> {
        bytes
            .chunks(255)
            .flat_map(|read| record(kind, read))
            .collect()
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

    /// A field line with a literal name of seven bytes or more and a literal value.
    fn line(name: &str, value: &str) -> Vec<u8> {
        let lengths = [0x27, name.len() as u8 - 7];
        [
            &lengths,
            name.as_bytes(),
            &[value.len() as u8],
            value.as_bytes(),
        ]
        .concat()
    }

    const GET: u8 = 0xD1;
    const POST: u8 = 0xD4;
    /// A request stream left open at the end of its bytes.
    const OPEN: u8 = 0x10;
    /// A stream the client resets after its bytes.
    const RESET: u8 = 0x20;
    /// A unidirectional stream.
    const UNI: u8 = 0x80;
    /// A unidirectional stream the client ends after its bytes.
    const ENDED: u8 = 0x10;

    /// The control stream with empty SETTINGS, then `streams`.
    fn client(streams: &[Vec<u8>]) -> Vec<u8> {
        [record(UNI, &[0x00, 0x04, 0x00]), streams.concat()].concat()
    }

    /// What the server did to `stream`, in order.
    fn on(seen: &Seen, stream: Id) -> Vec<Did> {
        let did = seen.did.borrow();
        let on = did.iter().filter(|did| match did {
            Did::Wrote(id, _) | Did::Finished(id) | Did::Reset(id, _) | Did::Stopped(id, _) => {
                *id == stream
            }
            Did::Closed(_) => false,
        });
        on.cloned().collect()
    }

    /// The code the server closed the connection with.
    fn closed(seen: &Seen) -> Option<Code> {
        let did = seen.did.borrow();
        did.iter().find_map(|did| match did {
            Did::Closed(code) => Some(*code),
            _ => None,
        })
    }

    /// The code the connection closes with once the client has sent `streams`.
    fn closes(streams: &[Vec<u8>]) -> Option<Code> {
        closed(&serve(&client(streams)))
    }

    /// The response the harness gives a request it ran or answered `status`: a HEADERS
    /// frame, the header of a DATA frame of five bytes, then the body and the end.
    fn response(stream: Id, status: &[u8]) -> Vec<Did> {
        let section = [&[0, 0][..], status].concat();
        let head = [&frame(0x01, &section)[..], &[0x00, 0x05]].concat();
        vec![
            Did::Wrote(stream, head.into()),
            Did::Wrote(stream, Bytes::from_static(b"body\n")),
            Did::Finished(stream),
        ]
    }

    /// `:status 200`, static entry 25.
    const OK: &[u8] = &[0xc0 | 25];
    /// `:status` by the name of static entry 24, then three digits.
    const STATUS_408: &[u8] = &[0x5f, 24 - 15, 3, b'4', b'0', b'8'];
    const STATUS_431: &[u8] = &[0x5f, 24 - 15, 3, b'4', b'3', b'1'];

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
        // RFC 9114 section 4.1.2: a malformed request ends both directions of its stream
        // with H3_MESSAGE_ERROR.
        assert_eq!(
            on(&seen, Id::Request(0)),
            [
                Did::Stopped(Id::Request(0), Code::MessageError),
                Did::Reset(Id::Request(0), Code::MessageError),
            ]
        );
        // The late one is stopped with H3_NO_ERROR before it is answered 408: nothing more
        // of it is read.
        let late = Id::Request(1);
        let answered = [
            vec![Did::Stopped(late, Code::NoError)],
            response(late, STATUS_408),
        ];
        assert_eq!(on(&seen, late), answered.concat());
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

    /// RFC 9114 sections 6.2.1 and 7.2.4, RFC 9204 section 4.2: the server's control stream
    /// starts with its SETTINGS, its QPACK streams carry their types alone, and none of the
    /// three ends before the connection, which closes with H3_NO_ERROR.
    #[test]
    fn the_server_opens_its_streams_with_its_settings_and_ends_none() {
        let seen = serve(&client(&[]));
        // SETTINGS_MAX_FIELD_SECTION_SIZE 8192, and a reserved setting to be ignored.
        let settings = [0x06, 0x60, 0x00, 0x21, 0x00];
        let control = [&[0x00][..], &frame(0x04, &settings)].concat();
        assert_eq!(
            on(&seen, Id::ServerUni(0)),
            [Did::Wrote(Id::ServerUni(0), control.into())]
        );
        for (stream, ty) in [(Id::ServerUni(1), 0x02), (Id::ServerUni(2), 0x03)] {
            let opened = Did::Wrote(stream, Bytes::copy_from_slice(&[ty]));
            assert_eq!(on(&seen, stream), [opened]);
        }
        assert_eq!(closed(&seen), Some(Code::NoError));
    }

    /// A response head and the header of the DATA frame that holds its whole body leave in
    /// one write, and the body follows as it is.
    #[test]
    fn a_response_is_a_headers_frame_and_one_data_frame_for_its_body() {
        let seen = serve(&client(&[record(0, &head(GET, &[]))]));
        assert_eq!(on(&seen, Id::Request(0)), response(Id::Request(0), OK));
    }

    /// RFC 9114 section 4.1.1: a stream that ends, or is reset, short of a request.
    #[test]
    fn a_stream_that_ends_short_of_a_request_is_reset_as_incomplete() {
        let seen = serve(&client(&[
            record(0, &[]),
            record(1 | RESET, &head(GET, &[])[..9]),
            // An unknown frame, then the end.
            record(2, &frame(0x21, b"ignored")),
        ]));
        for stream in (0..3).map(Id::Request) {
            assert_eq!(
                on(&seen, stream),
                [Did::Reset(stream, Code::RequestIncomplete)],
                "{stream:?}"
            );
        }
        assert_eq!((seen.run.get(), seen.refused.get()), (0, 0));
        assert_eq!(closed(&seen), Some(Code::NoError));
    }

    /// A HEADERS frame that declares more than a head may hold is answered 431 from its
    /// length, with none of its payload read; one byte less is waited for.
    #[test]
    fn a_head_frame_longer_than_the_limit_is_answered_431_from_its_length() {
        let seen = serve(&client(&[
            // 8193 bytes declared, and 8192.
            record(OPEN, &[0x01, 0x60, 0x01]),
            record(1 | OPEN, &[0x01, 0x60, 0x00]),
        ]));
        assert_eq!((seen.refused.get(), seen.late.get()), (1, 1));
        let (long, fits) = (Id::Request(0), Id::Request(1));
        let refused = [
            vec![Did::Stopped(long, Code::NoError)],
            response(long, STATUS_431),
        ];
        assert_eq!(on(&seen, long), refused.concat());
        let late = [
            vec![Did::Stopped(fits, Code::NoError)],
            response(fits, STATUS_408),
        ];
        assert_eq!(on(&seen, fits), late.concat());
    }

    /// RFC 9114 section 4.2.2: a head whose frame is within the limit and whose fields
    /// decode to more is answered 431 all the same. The frame arrives over many reads.
    #[test]
    fn a_head_that_decodes_to_more_than_the_limit_is_answered_431() {
        // `etag` by the name of static entry 7, with a value of 280 bytes: 284 bytes on the
        // wire, and 4 + 280 + 32 against the limit. 26 of them are 7384 and 8216.
        let field = [&[0x57, 0x7f, 0x99, 0x01][..], &[b'v'; 280]].concat();
        let section = [
            &[0, 0, GET, 0xD7, 0xC1, 0x50, 11][..],
            b"example.com",
            &field.repeat(26),
        ]
        .concat();
        // The frame's length, 7402, as a two-byte integer.
        assert_eq!(section.len(), 7402);
        let head = [&[0x01, 0x40 | 0x1c, 0xea][..], &section].concat();
        let seen = serve(&client(&[records(0, &head)]));
        assert_eq!((seen.run.get(), seen.refused.get()), (0, 1));
        let stream = Id::Request(0);
        let refused = [
            vec![Did::Stopped(stream, Code::NoError)],
            response(stream, STATUS_431),
        ];
        assert_eq!(on(&seen, stream), refused.concat());
        // One field less fits: 7118 bytes.
        let section = &section[..section.len() - field.len()];
        let head = [&[0x01, 0x40 | 0x1b, 0xce][..], section].concat();
        let seen = serve(&client(&[records(0, &head)]));
        assert_eq!((seen.run.get(), seen.refused.get()), (1, 0));
    }

    /// RFC 9114 section 4.1: a request may end with a HEADERS frame of trailers. They are
    /// checked like a head and dropped.
    #[test]
    fn a_request_with_trailers_is_run_and_malformed_trailers_reset_it() {
        let post = |trailers: &[u8]| {
            [
                head(POST, &[]),
                frame(0x00, b"hello"),
                frame(0x01, &[&[0, 0][..], trailers].concat()),
            ]
            .concat()
        };
        let seen = serve(&client(&[
            record(0, &post(&line("x-checksum", "abc"))),
            record(1, &post(&line("X-Checksum", "abc"))),
            record(2, &post(&line("connection", "close"))),
            // A frame of an unknown type after the trailers is skipped like any other.
            record(3, &[post(&[]), frame(0x21, b"ignored")].concat()),
        ]));
        assert_eq!(seen.run.get(), 4);
        for fine in [Id::Request(0), Id::Request(3)] {
            assert_eq!(on(&seen, fine), response(fine, OK), "{fine:?}");
        }
        for malformed in [Id::Request(1), Id::Request(2)] {
            assert_eq!(
                on(&seen, malformed),
                [
                    Did::Stopped(malformed, Code::MessageError),
                    Did::Reset(malformed, Code::MessageError),
                ],
                "{malformed:?}"
            );
        }
        assert_eq!(closed(&seen), Some(Code::NoError));
    }

    /// RFC 9114 section 4.1: "Receipt of an invalid sequence of frames MUST be treated as a
    /// connection error of type H3_FRAME_UNEXPECTED", and sections 7.2.3 to 7.2.8 for the
    /// frames a request stream never carries.
    #[test]
    fn a_frame_out_of_the_order_of_a_request_closes_the_connection() {
        let trailers = frame(0x01, &[0, 0]);
        let cases: &[(Vec<u8>, &str)] = &[
            (frame(0x00, b"early"), "DATA before the head"),
            (
                [head(POST, &[]), trailers.clone(), frame(0x00, b"late")].concat(),
                "DATA after the trailers",
            ),
            (
                [head(POST, &[]), trailers.clone(), trailers.clone()].concat(),
                "HEADERS after the trailers",
            ),
            (frame(0x04, &[]), "SETTINGS"),
            (frame(0x03, &[0]), "CANCEL_PUSH"),
            (frame(0x05, &[0]), "PUSH_PROMISE"),
            (frame(0x07, &[0]), "GOAWAY"),
            (frame(0x0d, &[0]), "MAX_PUSH_ID"),
            (frame(0x02, &[0; 5]), "HTTP/2's PRIORITY"),
            (
                [head(POST, &[]), frame(0x08, &[0; 4])].concat(),
                "HTTP/2's WINDOW_UPDATE after the head",
            ),
        ];
        for (stream, why) in cases {
            assert_eq!(
                closes(&[record(0, stream)]),
                Some(Code::FrameUnexpected),
                "{why}"
            );
        }
    }

    /// RFC 9114 section 7.1: a stream that ends inside a frame closes the connection with
    /// H3_FRAME_ERROR, whichever frame it is.
    #[test]
    fn a_stream_that_ends_inside_a_frame_closes_the_connection() {
        let cut = |stream: Vec<u8>| stream[..stream.len() - 1].to_vec();
        let cases: &[(Vec<u8>, &str)] = &[
            (cut(head(GET, &[])), "inside the head"),
            (head(GET, &[])[..1].to_vec(), "inside a frame's header"),
            (
                cut([head(POST, &[]), frame(0x00, b"body")].concat()),
                "inside DATA",
            ),
            (
                cut([head(POST, &[]), frame(0x01, &[0, 0])].concat()),
                "inside the trailers",
            ),
            (cut(frame(0x21, b"ignored")), "inside an unknown frame"),
        ];
        for (stream, why) in cases {
            let seen = serve(&client(&[record(0, stream)]));
            assert_eq!(closed(&seen), Some(Code::FrameError), "{why}");
            let answered = on(&seen, Id::Request(0)).contains(&Did::Finished(Id::Request(0)));
            assert!(!answered, "{why}: the request went on as a whole one");
        }
    }

    /// RFC 9114 section 4.1.2: a body of another length than its content-length.
    #[test]
    fn a_body_of_another_length_than_declared_resets_the_request() {
        let post = |length: u8, body: &[u8]| {
            let stream = [head(POST, &[0x54, 1, length]), frame(0x00, body)];
            stream.concat()
        };
        let seen = serve(&client(&[
            record(0, &post(b'9', b"short")),
            record(1, &post(b'2', b"too long")),
            // A length, and no body at all.
            record(2, &head(POST, &[0x54, 1, b'3'])),
            record(3, &post(b'5', b"right")),
        ]));
        // A body that ends short is known at the end of its stream, with nothing left to
        // stop; one that runs long, at the bytes past its length.
        for stream in [Id::Request(0), Id::Request(2)] {
            assert_eq!(
                on(&seen, stream),
                [Did::Reset(stream, Code::MessageError)],
                "{stream:?}"
            );
        }
        assert_eq!(
            on(&seen, Id::Request(1)),
            [
                Did::Stopped(Id::Request(1), Code::MessageError),
                Did::Reset(Id::Request(1), Code::MessageError),
            ]
        );
        assert_eq!(on(&seen, Id::Request(3)), response(Id::Request(3), OK));
    }

    /// RFC 9114 section 6.2 and RFC 9204 section 4.2: the client's unidirectional streams.
    #[test]
    fn the_clients_streams_are_held_to_their_types() {
        let request = record(0, &head(GET, &[]));
        let cases: &[(&[Vec<u8>], Code, &str)] = &[
            (
                &[record(UNI | 1, &[0x00, 0x04, 0x00])],
                Code::StreamCreationError,
                "a second control stream",
            ),
            (
                &[record(UNI | 1, &[0x01, 0x00])],
                Code::StreamCreationError,
                "a push stream",
            ),
            (
                &[record(UNI | 1, &[0x02]), record(UNI | 2, &[0x02])],
                Code::StreamCreationError,
                "a second QPACK encoder stream",
            ),
            (
                &[record(UNI | 1, &[0x03]), record(UNI | 2, &[0x03])],
                Code::StreamCreationError,
                "a second QPACK decoder stream",
            ),
            (
                &[record(UNI | 1 | ENDED, &[0x02])],
                Code::ClosedCriticalStream,
                "a QPACK encoder stream that ends",
            ),
            (
                &[record(UNI | 1 | RESET, &[0x03])],
                Code::ClosedCriticalStream,
                "a QPACK decoder stream that is reset",
            ),
            (
                &[record(UNI | 1, &[0x02, 0xc0 | 17, 1, b'v'])],
                Code::QpackEncoderStreamError,
                "an insertion into a table of capacity 0",
            ),
            (
                &[record(UNI | 1, &[0x03, 0x80])],
                Code::QpackDecoderStreamError,
                "an acknowledgement of a section that needed none",
            ),
            (
                &[record(0, &frame(0x01, &[0, 0, 0x80]))],
                Code::QpackDecompressionFailed,
                "a head that refers to the dynamic table",
            ),
            (
                &[record(0, &frame(0x01, &[]))],
                Code::QpackDecompressionFailed,
                "a head of no bytes",
            ),
            (
                // The control stream's type alone, a QPACK stream that says what a table of
                // capacity 0 allows, a stream that ends before its type, and a request.
                &[
                    record(UNI | 1, &[0x02, 0x20]),
                    record(UNI | 2, &[0x03, 0x41]),
                    record(UNI | 3 | ENDED, &[]),
                    request.clone(),
                ],
                Code::NoError,
                "streams within their rules",
            ),
        ];
        for (streams, code, why) in cases {
            assert_eq!(closes(streams), Some(*code), "{why}");
        }
        for (control, code, why) in [
            (
                &[0x00, 0x07, 0x01, 0x00][..],
                Code::MissingSettings,
                "GOAWAY first",
            ),
            (
                &[0x00, 0x04, 0x01, 0x01],
                Code::FrameError,
                "SETTINGS cut in a setting",
            ),
            (
                &[0x00, 0x04, 0x00, 0x04, 0x00],
                Code::FrameUnexpected,
                "SETTINGS twice",
            ),
            (
                &[0x00, 0x04, 0x00, 0x01, 0x00],
                Code::FrameUnexpected,
                "HEADERS",
            ),
            (
                &[0x00, 0x04, 0x00, 0x03, 0x01, 0x00],
                Code::IdError,
                "CANCEL_PUSH",
            ),
            (
                &[0x00, 0x04, 0x04, 0x21, 0x00, 0x21, 0x00],
                Code::SettingsError,
                "a setting twice",
            ),
            (
                &[0x00, 0x04, 0x44, 0x01],
                Code::ExcessiveLoad,
                "SETTINGS of 1025 bytes",
            ),
        ] {
            let seen = serve(&[record(UNI, control), request.clone()].concat());
            assert_eq!(closed(&seen), Some(code), "{why}");
        }
        let ended = serve(&record(UNI | ENDED, &[0x00, 0x04, 0x00]));
        assert_eq!(
            closed(&ended),
            Some(Code::ClosedCriticalStream),
            "a control stream that ends"
        );
    }

    /// RFC 9114 section 6.2.3: a stream of an unknown type is stopped, and the connection
    /// goes on. Section 9: so does it past a frame of an unknown type on the control stream.
    #[test]
    fn what_the_client_sends_of_unknown_types_is_passed_over() {
        let seen = serve(
            &[
                record(
                    UNI,
                    &[0x00, 0x04, 0x00, 0x21, 0x03, 1, 2, 3, 0x0d, 0x01, 0x05],
                ),
                // A stream type of two bytes, in two reads.
                record(UNI | 1, &[0x40]),
                record(UNI | 1, &[0x21, 0xff, 0xff]),
                record(0, &head(GET, &[])),
            ]
            .concat(),
        );
        assert_eq!(
            on(&seen, Id::ClientUni(1)),
            [Did::Stopped(Id::ClientUni(1), Code::StreamCreationError)]
        );
        assert_eq!(on(&seen, Id::Request(0)), response(Id::Request(0), OK));
        assert_eq!(closed(&seen), Some(Code::NoError));
    }

    /// RFC 9114 section 5.2: a GOAWAY carries the id of the first request stream that is
    /// not processed, one past the last accepted.
    #[test]
    fn a_goaway_names_the_first_request_stream_not_accepted() {
        let requests = [record(0, &head(GET, &[])), record(1, &head(GET, &[]))];
        for (accepted, id) in [(0, 0x00), (2, 0x08)] {
            let seen = Rc::new(Seen::default());
            RUNTIME.with(|rt| {
                let tasks = tokio::task::LocalSet::new();
                rt.block_on(tasks.run_until(async {
                    let client = streams(&client(&requests), &seen);
                    let mut conn = Connection::open(client, 8192).await.ok().unwrap();
                    let mut held = Vec::new();
                    for _ in 0..accepted {
                        held.push(conn.accept().await.unwrap());
                    }
                    conn.goaway();
                    // The frame is written by a task of the connection's.
                    tokio::task::yield_now().await;
                }));
            });
            let control = on(&seen, Id::ServerUni(0));
            let goaway = Did::Wrote(Id::ServerUni(0), Bytes::copy_from_slice(&[0x07, 0x01, id]));
            assert_eq!(control[1..], [goaway], "after {accepted} requests");
        }
    }
}
