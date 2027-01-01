use super::conn::Connection;
use super::frame::{self, Reader, Step, Take};
use super::quic::{Code, Gone, Quic, RecvStream, SendStream};
use super::request::{NoHead, Outgoing, Request};
use crate::exchange::{ConnInfo, Exchange, Proto, Scheme};
use crate::msg::{Fields, RequestHead, Status};
use crate::plan::{ListenerKey, ListenerKind, ServerParams};
use crate::proto::head::{Limits, Verdict};
use bytes::Bytes;
use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::rc::Rc;
use std::task::{Context, Poll, Waker};
use std::time::Duration;

const SERVER: ServerParams = ServerParams {
    header_timeout: Duration::from_secs(3),
    keep_alive: Duration::from_secs(5),
    shutdown: Duration::from_secs(1),
    max_head_bytes: 8192,
    max_header_fields: 32,
    max_streams: 8,
    max_h3_streams: 8,
    max_body: None,
};
const HANG: Duration = Duration::from_secs(3600);
const MAX_OUTPUT: u64 = 64 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Id {
    Request(usize),
    ClientUni(usize),
    ServerUni(usize),
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Did {
    Wrote(Id, Bytes),
    Finished(Id),
    Reset(Id, Code),
    Stopped(Id, Code),
    Closed(Code),
}

#[derive(Default)]
struct Seen {
    run: Cell<u32>,
    refused: Cell<u32>,
    late: Cell<u32>,
    body: Cell<u64>,
    opened: Cell<usize>,
    did: RefCell<Vec<Did>>,
}

impl Seen {
    fn did(&self, did: Did) {
        self.did.borrow_mut().push(did);
    }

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

#[derive(Clone, Copy)]
enum End {
    Fin,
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
    fn poll_read(&mut self, _: &mut Context<'_>) -> Poll<Result<Option<[Bytes; 2]>, Gone>> {
        if let Some(read) = self.reads.pop_front() {
            return Poll::Ready(Ok(Some([read, self.reads.pop_front().unwrap_or_default()])));
        }
        match self.end {
            End::Fin => Poll::Ready(Ok(None)),
            End::Open => Poll::Pending,
            End::Reset => Poll::Ready(Err(Gone)),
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

struct Client {
    uni: RefCell<VecDeque<Recv>>,
    bidi: RefCell<VecDeque<(Send, Recv)>>,
    seen: Rc<Seen>,
    closed: Cell<bool>,
    accepting: RefCell<Option<Waker>>,
}

impl Client {
    fn poll_accept<T>(
        &self,
        streams: &RefCell<VecDeque<T>>,
        cx: &Context<'_>,
    ) -> Poll<Result<T, Gone>> {
        if self.closed.get() {
            return Poll::Ready(Err(Gone));
        }
        match streams.borrow_mut().pop_front() {
            Some(stream) => Poll::Ready(Ok(stream)),
            None => {
                *self.accepting.borrow_mut() = Some(cx.waker().clone());
                Poll::Pending
            }
        }
    }
}

impl Quic for Client {
    type RecvStream = Recv;
    type SendStream = Send;

    fn poll_accept_bi(&self, cx: &mut Context<'_>) -> Poll<Result<(Send, Recv), Gone>> {
        self.poll_accept(&self.bidi, cx)
    }

    fn poll_accept_uni(&self, cx: &mut Context<'_>) -> Poll<Result<Recv, Gone>> {
        self.poll_accept(&self.uni, cx)
    }

    fn unidirectional_news(&self) -> bool {
        true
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
            self.accepting.take().into_iter().for_each(Waker::wake);
        }
    }

    fn is_closed(&self) -> bool {
        self.closed.get()
    }
}

fn streams(mut data: &[u8], seen: &Rc<Seen>) -> Client {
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
        accepting: RefCell::default(),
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
    let most = MAX_OUTPUT + data.len() as u64;
    assert!(sent <= most, "the server sent {sent} bytes");
}

fn is_response(bytes: &[u8]) -> bool {
    let mut reader = Reader::new();
    reader.feed(Bytes::copy_from_slice(bytes));
    let mut frames = 0;
    loop {
        let judge = |ty| match ty {
            frame::HEADERS if frames < 2 => Ok(Take::Whole { max: usize::MAX }),
            frame::DATA if frames == 1 => Ok(Take::Pieces),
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
            return respond(&mut send, 408, None).await;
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
            return respond(&mut send, status.code(), None).await;
        }
        Verdict::Run { length } => length,
    };
    routable(&ex.req);
    let size: usize = (ex.req.fields.live())
        .map(|(name, value, _)| name.len() + value.len() + 32)
        .sum();
    assert!(
        size <= limits.size,
        "a head of {size} bytes within a limit of {}",
        limits.size
    );
    count(&seen.run);
    let body = async {
        let (mut received, mut trailers) = (0, None);
        if let Some(mut body) = recv.body(length).await.ok()? {
            while let Some(data) = body.next_chunk().await.ok()? {
                received += data.len() as u64;
                seen.body.set(seen.body.get() + data.len() as u64);
            }
            trailers = body.take_trailers();
        }
        Some((received, trailers))
    };
    let received = tokio::time::timeout(SERVER.keep_alive, body).await;
    match received {
        Ok(Some((received, trailers))) => {
            assert!(
                length.is_none_or(|length| length == received),
                "a body of {received} bytes for a content-length of {length:?}"
            );
            respond(&mut send, 200, trailers).await;
        }
        Ok(None) if recv.is_malformed() => {
            recv.stop(Code::MessageError);
            send.reset(Code::MessageError);
        }
        Ok(None) => send.reset(Code::RequestIncomplete),
        Err(_) => {}
    }
}

async fn respond(send: &mut Outgoing<Client>, status: u16, trailers: Option<Box<Fields>>) {
    const BODY: &[u8] = b"body\n";
    let status = Status::new(status).expect("a status code");
    if (send
        .head(status, |_| {}, Some(BODY.len() as u64), &[])
        .await)
        .is_ok()
        && send.data(Bytes::from_static(BODY)).await.is_ok()
    {
        if let Some(trailers) = trailers {
            let _ = send.trailers(&trailers).await;
        }
        let _ = send.finish();
    }
}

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

    fn records(kind: u8, bytes: &[u8]) -> Vec<u8> {
        bytes
            .chunks(255)
            .flat_map(|read| record(kind, read))
            .collect()
    }

    fn frame(kind: u8, payload: &[u8]) -> Vec<u8> {
        [&[kind, payload.len() as u8], payload].concat()
    }

    fn head(method: u8, more: &[u8]) -> Vec<u8> {
        let fields = [
            &[0, 0, method, 0xD7, 0xC1, 0x50, 11][..],
            b"example.com",
            more,
        ];
        frame(0x01, &fields.concat())
    }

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
    const OPEN: u8 = 0x10;
    const RESET: u8 = 0x20;
    const UNI: u8 = 0x80;
    const ENDED: u8 = 0x10;

    fn client(streams: &[Vec<u8>]) -> Vec<u8> {
        [record(UNI, &[0x00, 0x04, 0x00]), streams.concat()].concat()
    }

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

    fn closed(seen: &Seen) -> Option<Code> {
        let did = seen.did.borrow();
        did.iter().find_map(|did| match did {
            Did::Closed(code) => Some(*code),
            _ => None,
        })
    }

    fn closes(streams: &[Vec<u8>]) -> Option<Code> {
        closed(&serve(&client(streams)))
    }

    fn response(stream: Id, status: &[u8]) -> Vec<Did> {
        let section = [&[0, 0][..], status].concat();
        let head = [&frame(0x01, &section)[..], &[0x00, 0x05]].concat();
        vec![
            Did::Wrote(stream, head.into()),
            Did::Wrote(stream, Bytes::from_static(b"body\n")),
            Did::Finished(stream),
        ]
    }

    const OK: &[u8] = &[0xc0 | 25];
    const STATUS_408: &[u8] = &[0x5f, 24 - 15, 3, b'4', b'0', b'8'];
    const STATUS_431: &[u8] = &[0x5f, 24 - 15, 3, b'4', b'3', b'1'];

    #[test]
    fn a_request_reaches_the_driver_with_its_body() {
        let seen = serve(&client(&[
            record(0, &head(GET, &[])),
            record(1, &head(POST, &[0x54, 1, b'5'])),
            record(1, &frame(0x00, b"hel")),
            record(1, &frame(0x00, b"lo")),
        ]));
        assert_eq!((seen.run.get(), seen.refused.get()), (2, 0));
        assert_eq!(seen.body.get(), 5);
    }

    #[test]
    fn a_malformed_head_is_refused_and_a_late_one_times_out() {
        let te = [&[0x22][..], b"te", &[4], b"gzip"].concat();
        let seen = serve(&client(&[
            record(0, &head(GET, &te)),
            record(1 | OPEN, &head(GET, &[])[..9]),
        ]));
        assert_eq!(
            (seen.run.get(), seen.refused.get(), seen.late.get()),
            (0, 1, 1)
        );
        assert_eq!(
            on(&seen, Id::Request(0)),
            [
                Did::Stopped(Id::Request(0), Code::MessageError),
                Did::Reset(Id::Request(0), Code::MessageError),
            ]
        );
        let late = Id::Request(1);
        let answered = [
            vec![Did::Stopped(late, Code::NoError)],
            response(late, STATUS_408),
        ];
        assert_eq!(on(&seen, late), answered.concat());
    }

    #[test]
    fn a_head_with_a_field_name_that_is_no_token_is_refused() {
        let quoted = [&[0x23][..], b"x-\"", &[1], b"b"].concat();
        let seen = serve(&client(&[
            record(0, &head(GET, &quoted)),
            record(1, &head(GET, &[])),
        ]));
        assert_eq!((seen.run.get(), seen.refused.get()), (1, 1));
    }

    #[test]
    fn the_server_opens_its_streams_with_its_settings_and_ends_none() {
        let seen = serve(&client(&[]));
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

    #[test]
    fn a_response_is_a_headers_frame_and_one_data_frame_for_its_body() {
        let seen = serve(&client(&[record(0, &head(GET, &[]))]));
        assert_eq!(on(&seen, Id::Request(0)), response(Id::Request(0), OK));
    }

    #[test]
    fn a_stream_that_ends_short_of_a_request_is_reset_as_incomplete() {
        let seen = serve(&client(&[
            record(0, &[]),
            record(1 | RESET, &head(GET, &[])[..9]),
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

    #[test]
    fn a_head_frame_longer_than_the_limit_is_answered_431_from_its_length() {
        let seen = serve(&client(&[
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

    #[test]
    fn a_head_that_decodes_to_more_than_the_limit_is_answered_431() {
        let field = [&[0x57, 0x7f, 0x99, 0x01][..], &[b'v'; 280]].concat();
        let section = [
            &[0, 0, GET, 0xD7, 0xC1, 0x50, 11][..],
            b"example.com",
            &field.repeat(26),
        ]
        .concat();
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
        let section = &section[..section.len() - field.len()];
        let head = [&[0x01, 0x40 | 0x1b, 0xce][..], section].concat();
        let seen = serve(&client(&[records(0, &head)]));
        assert_eq!((seen.run.get(), seen.refused.get()), (1, 0));
    }

    fn post(trailers: &[u8]) -> Vec<u8> {
        [
            head(POST, &[]),
            frame(0x00, b"hello"),
            frame(0x01, &[&[0, 0][..], trailers].concat()),
        ]
        .concat()
    }

    #[test]
    fn a_trailer_that_no_table_may_hold_stays_one_in_a_response() {
        for first in [0x50 | 7, 0x70 | 7] {
            let line = [first, 2, b'{', b'}'];
            let seen = serve(&client(&[record(0, &post(&line))]));
            let sent = seen.wrote(Id::Request(0));
            let trailers = frame(0x01, &[&[0, 0][..], &line].concat());
            assert!(sent.ends_with(&trailers), "{sent:x?}");
        }
    }

    #[test]
    fn a_request_with_trailers_is_run_and_malformed_trailers_reset_it() {
        let seen = serve(&client(&[
            record(0, &post(&line("content-length", "5"))),
            record(1, &post(&line("X-Checksum", "abc"))),
            record(2, &post(&line("connection", "close"))),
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

    #[test]
    fn a_body_of_another_length_than_declared_resets_the_request() {
        let post = |length: u8, body: &[u8]| {
            let stream = [head(POST, &[0x54, 1, length]), frame(0x00, body)];
            stream.concat()
        };
        let seen = serve(&client(&[
            record(0, &post(b'9', b"short")),
            record(1, &post(b'2', b"too long")),
            record(2, &head(POST, &[0x54, 1, b'3'])),
            record(3, &post(b'5', b"right")),
        ]));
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

    #[test]
    fn what_the_client_sends_of_unknown_types_is_passed_over() {
        let seen = serve(
            &[
                record(
                    UNI,
                    &[0x00, 0x04, 0x00, 0x21, 0x03, 1, 2, 3, 0x0d, 0x01, 0x05],
                ),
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
                    let _ = tokio::time::timeout(Duration::ZERO, conn.accept()).await;
                }));
            });
            let control = on(&seen, Id::ServerUni(0));
            let goaway = Did::Wrote(Id::ServerUni(0), Bytes::copy_from_slice(&[0x07, 0x01, id]));
            assert_eq!(control[1..], [goaway], "after {accepted} requests");
        }
    }
}
