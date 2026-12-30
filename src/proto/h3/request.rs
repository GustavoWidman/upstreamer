use super::conn::Shared;
use super::frame::{self, Frame, Frames, Stop, Take, encode_varint, put_varint};
use super::quic::{Code, Gone, Quic, Receiving, Sending};
use crate::msg::{RequestHead, Status};
use crate::proto::head::{self, HeadBuilder, Limits, Verdict, Wire};
use crate::proto::qpack::{self, Section, Undecodable};
use bytes::{Bytes, BytesMut};
use std::cell::RefCell;
use std::io;
use std::rc::Rc;

pub(super) struct Request<Q: Quic> {
    pub recv: Incoming<Q>,
    pub send: Outgoing<Q>,
}

impl<Q: Quic> Request<Q> {
    pub fn new(send: Q::SendStream, recv: Q::RecvStream, shared: Rc<Shared<Q>>) -> Request<Q> {
        Request {
            recv: Incoming {
                frames: Frames::new(Receiving::new(recv), Bytes::new()),
                phase: Phase::Head,
                max_section: 0,
                malformed: false,
                shared: shared.clone(),
            },
            send: Outgoing {
                send: Sending::new(send),
                data: Data::PerChunk,
                shared,
            },
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Head,
    Body,
    Trailers,
}

impl Phase {
    fn judge(self, ty: u64, max_section: usize) -> Result<Take, Code> {
        match (self, ty) {
            (Phase::Head | Phase::Body, frame::HEADERS) => Ok(Take::Whole { max: max_section }),
            (Phase::Body, frame::DATA) => Ok(Take::Pieces),
            (Phase::Head | Phase::Trailers, frame::DATA) | (Phase::Trailers, frame::HEADERS) => {
                Err(Code::FrameUnexpected)
            }
            (
                _,
                frame::CANCEL_PUSH
                | frame::SETTINGS
                | frame::PUSH_PROMISE
                | frame::GOAWAY
                | frame::MAX_PUSH_ID,
            ) => Err(Code::FrameUnexpected),
            (_, ty) if frame::reserved(ty) => Err(Code::FrameUnexpected),
            _ => Ok(Take::Skip),
        }
    }
}

#[derive(Default)]
struct Scratch {
    strings: Vec<u8>,
    stage: Vec<u8>,
    cookies: Vec<u8>,
}

const SCRATCH_KEEP: usize = 4096;

thread_local! {
    static SCRATCH: RefCell<Scratch> = RefCell::default();
}

fn with_scratch<T>(work: impl FnOnce(&mut Scratch) -> T) -> T {
    SCRATCH.with_borrow_mut(|scratch| {
        let done = work(scratch);
        for buffer in [
            &mut scratch.strings,
            &mut scratch.stage,
            &mut scratch.cookies,
        ] {
            buffer.clear();
            buffer.shrink_to(SCRATCH_KEEP);
        }
        done
    })
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum NoHead {
    Incomplete,
    Closed,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Broken {
    Gone,
    Malformed,
    Closed,
}

pub(crate) struct Incoming<Q: Quic> {
    frames: Frames<Q::RecvStream>,
    phase: Phase,
    max_section: usize,
    malformed: bool,
    shared: Rc<Shared<Q>>,
}

impl<Q: Quic> Incoming<Q> {
    pub async fn head(
        &mut self,
        request: &mut RequestHead,
        limits: Limits,
    ) -> Result<Verdict, NoHead> {
        self.max_section = limits.size;
        let (phase, max) = (self.phase, self.max_section);
        let section = match self.frames.next(|ty| phase.judge(ty, max)).await {
            Ok(Some(Frame::Whole { payload, .. })) => payload,
            Err(Stop::TooLong(_)) => {
                return Ok(Verdict::Respond(Status::HEADER_FIELDS_TOO_LARGE));
            }
            Ok(None) | Err(Stop::Gone) => return Err(NoHead::Incomplete),
            Err(Stop::Truncated) => return Err(fail(&self.shared, Code::FrameError)),
            Err(Stop::Refused(code)) => return Err(fail(&self.shared, code)),
            Ok(Some(Frame::Piece(_))) => return Err(fail(&self.shared, Code::InternalError)),
        };
        let decoded = with_scratch(|scratch| {
            let mut builder = HeadBuilder::new(
                request,
                &mut scratch.stage,
                &mut scratch.cookies,
                Wire::H3,
                limits,
            );
            qpack::decode(section, &mut scratch.strings, |name, value| {
                builder.field(name, value);
            })?;
            Ok::<_, Undecodable>(builder.finish())
        });
        self.phase = Phase::Body;
        match decoded {
            Ok(verdict) => {
                if matches!(verdict, Verdict::Run { .. }) {
                    request.fields.mark_parsed();
                }
                Ok(verdict)
            }
            Err(Undecodable) => Err(fail(&self.shared, Code::QpackDecompressionFailed)),
        }
    }

    pub async fn data(&mut self) -> Result<Option<Bytes>, Broken> {
        loop {
            let (phase, max) = (self.phase, self.max_section);
            match self.frames.next(|ty| phase.judge(ty, max)).await {
                Ok(Some(Frame::Piece(bytes))) => return Ok(Some(bytes)),
                Ok(Some(Frame::Whole { payload, .. })) => {
                    match with_scratch(|scratch| trailers(payload, max, &mut scratch.strings)) {
                        Ok(true) => self.phase = Phase::Trailers,
                        Ok(false) => return Err(self.malformed()),
                        Err(Undecodable) => {
                            self.shared.fail(Code::QpackDecompressionFailed);
                            return Err(Broken::Closed);
                        }
                    }
                }
                Ok(None) => return Ok(None),
                Err(Stop::TooLong(_)) => return Err(self.malformed()),
                Err(Stop::Gone) => return Err(Broken::Gone),
                Err(Stop::Truncated) => {
                    self.shared.fail(Code::FrameError);
                    return Err(Broken::Closed);
                }
                Err(Stop::Refused(code)) => {
                    self.shared.fail(code);
                    return Err(Broken::Closed);
                }
            }
        }
    }

    pub async fn body(&mut self, declared: Option<u64>) -> Result<Option<Body<'_, Q>>, Broken> {
        match self.data().await? {
            None if declared.unwrap_or(0) == 0 => Ok(None),
            None => Err(self.malformed()),
            Some(first) => Ok(Some(Body {
                recv: self,
                first: Some(first),
                declared,
                received: 0,
                ended: false,
            })),
        }
    }

    fn malformed(&mut self) -> Broken {
        self.malformed = true;
        Broken::Malformed
    }

    pub fn is_malformed(&self) -> bool {
        self.malformed
    }

    pub fn stop(&mut self, code: Code) {
        self.frames.recv().stop(code);
    }
}

fn fail<Q: Quic>(shared: &Shared<Q>, code: Code) -> NoHead {
    shared.fail(code);
    NoHead::Closed
}

fn trailers(section: &[u8], max: usize, strings: &mut Vec<u8>) -> Result<bool, Undecodable> {
    let mut size = 0;
    let mut valid = true;
    qpack::decode(section, strings, |name, value| {
        size += name.len() + value.len() + 32;
        valid = valid
            && size <= max
            && head::token(name)
            && head::clean(Wire::H3, value)
            && !head::connection_specific(name, value);
    })?;
    Ok(valid)
}

pub(crate) struct Body<'a, Q: Quic> {
    recv: &'a mut Incoming<Q>,
    first: Option<Bytes>,
    pub declared: Option<u64>,
    received: u64,
    ended: bool,
}

impl<Q: Quic> Body<'_, Q> {
    pub async fn next_chunk(&mut self) -> io::Result<Option<Bytes>> {
        let chunk = match self.first.take() {
            Some(first) => Some(first),
            None if self.ended => None,
            None => match self.recv.data().await {
                Ok(chunk) => chunk,
                Err(broken) => {
                    self.ended = true;
                    return Err(match broken {
                        Broken::Malformed => io::ErrorKind::InvalidData.into(),
                        Broken::Gone | Broken::Closed => io::ErrorKind::ConnectionReset.into(),
                    });
                }
            },
        };
        match chunk {
            Some(chunk) => {
                self.received += chunk.len() as u64;
                if self
                    .declared
                    .is_some_and(|declared| self.received > declared)
                {
                    return Err(self.malformed());
                }
                Ok(Some(chunk))
            }
            None => {
                self.ended = true;
                if self
                    .declared
                    .is_some_and(|declared| self.received != declared)
                {
                    return Err(self.malformed());
                }
                Ok(None)
            }
        }
    }

    fn malformed(&mut self) -> io::Error {
        self.ended = true;
        self.recv.malformed();
        io::ErrorKind::InvalidData.into()
    }
}

impl<Q: Quic> Drop for Body<'_, Q> {
    fn drop(&mut self) {
        if !self.ended {
            self.recv.stop(Code::NoError);
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Unsent {
    Gone,
    HeadTooLarge,
    Length,
}

impl From<Gone> for Unsent {
    fn from(_: Gone) -> Unsent {
        Unsent::Gone
    }
}

impl std::fmt::Display for Unsent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Unsent::Gone => "the client gave up the stream",
            Unsent::HeadTooLarge => "a head larger than the client takes",
            Unsent::Length => "a body of another length than declared",
        })
    }
}

/// The bytes of a frame the stream writes, from blocks of a thread's own. quinn holds them until
/// the client acknowledges them. Each frame is split off the current block. Once that block is
/// full, the next frame goes to the first block of whose frames quinn holds none, so frames
/// allocate nothing while fewer than a few blocks' worth wait for acknowledgement.
fn sent(parts: &[&[u8]]) -> Bytes {
    const BLOCK: usize = 4 << 10;
    const BLOCKS: usize = 4;
    thread_local! {
        static BLOCKS_IN_USE: RefCell<(usize, [BytesMut; BLOCKS])> =
            RefCell::new((0, std::array::from_fn(|_| BytesMut::new())));
    }
    let len: usize = parts.iter().map(|part| part.len()).sum();
    BLOCKS_IN_USE.with_borrow_mut(|(at, blocks)| {
        if blocks[*at].capacity() < len {
            let free = (1..=BLOCKS)
                .map(|step| (*at + step) % BLOCKS)
                .find(|&i| blocks[i].try_reclaim(len.max(BLOCK)));
            match free {
                Some(i) => *at = i,
                None => {
                    *at = (*at + 1) % BLOCKS;
                    blocks[*at] = BytesMut::with_capacity(len.max(BLOCK));
                }
            }
        }
        let block = &mut blocks[*at];
        for part in parts {
            block.extend_from_slice(part);
        }
        block.split().freeze()
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Data {
    PerChunk,
    Declared(u64),
}

pub(crate) struct Outgoing<Q: Quic> {
    send: Sending<Q::SendStream>,
    data: Data,
    shared: Rc<Shared<Q>>,
}

impl<Q: Quic> Outgoing<Q> {
    pub fn given_up(&self) -> impl Future<Output = ()> + use<Q> {
        self.send.given_up()
    }

    pub async fn interim(
        &mut self,
        status: Status,
        fields: impl FnOnce(&mut Section<'_>),
    ) -> Result<(), Unsent> {
        let frame = self.headers(status, fields, None, &[])?;
        Ok(self.send.write(frame).await?)
    }

    pub async fn head(
        &mut self,
        status: Status,
        fields: impl FnOnce(&mut Section<'_>),
        body: Option<u64>,
        buffered: &[u8],
    ) -> Result<Bytes, Unsent> {
        if buffered.len() as u64 > body.unwrap_or(0) {
            return Err(Unsent::Length);
        }
        let frame = self.headers(status, fields, body.filter(|&len| len > 0), buffered)?;
        let rest = self.send.write_head(frame, buffered.len()).await?;
        if let Some(len) = body {
            self.data = Data::Declared(len - (buffered.len() - rest.len()) as u64);
        }
        Ok(rest)
    }

    fn headers(
        &self,
        status: Status,
        fields: impl FnOnce(&mut Section<'_>),
        data: Option<u64>,
        buffered: &[u8],
    ) -> Result<Bytes, Unsent> {
        thread_local! {
            static FRAME: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
        }
        const HEADER: usize = 9;
        FRAME.with_borrow_mut(|out| {
            out.clear();
            out.resize(HEADER, 0);
            let size = qpack::section(out, status, fields);
            if size > self.shared.max_field_section() {
                return Err(Unsent::HeadTooLarge);
            }
            let (len, bytes) = encode_varint((out.len() - HEADER) as u64);
            let start = HEADER - bytes - 1;
            out[start] = frame::HEADERS as u8;
            out[start + 1..HEADER].copy_from_slice(&len[..bytes]);
            if let Some(data) = data {
                put_varint(out, frame::DATA);
                put_varint(out, data);
            }
            Ok(sent(&[&out[start..], buffered]))
        })
    }

    pub async fn data(&mut self, chunk: Bytes) -> Result<(), Unsent> {
        if chunk.is_empty() {
            return Ok(());
        }
        match &mut self.data {
            Data::Declared(left) => {
                *left = left.checked_sub(chunk.len() as u64).ok_or(Unsent::Length)?;
            }
            Data::PerChunk => {
                let (len, bytes) = encode_varint(chunk.len() as u64);
                let mut header = [0u8; 9];
                header[0] = frame::DATA as u8;
                header[1..=bytes].copy_from_slice(&len[..bytes]);
                self.send.write(sent(&[&header[..=bytes]])).await?;
            }
        }
        Ok(self.send.write(chunk).await?)
    }

    pub fn finish(&mut self) -> Result<(), Unsent> {
        if matches!(self.data, Data::Declared(left) if left > 0) {
            return Err(Unsent::Length);
        }
        Ok(self.send.finish()?)
    }

    pub fn reset(&mut self, code: Code) {
        self.send.reset(code);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_keep_their_bytes_while_their_blocks_are_reused() {
        let frame = |i: usize| -> Vec<u8> { vec![i as u8; 700 + i % 300] };
        let mut held: Vec<(usize, Bytes)> = Vec::new();
        for i in 0..400 {
            let bytes = frame(i);
            held.push((i, sent(&[&bytes[..10], &bytes[10..]])));
            if i % 7 == 0 {
                held.retain(|(at, _)| at + 3 > i || at % 2 == 1);
            }
            if i % 23 == 0 {
                held.retain(|(at, _)| at + 3 > i);
            }
            for (at, bytes) in &held {
                assert_eq!(bytes[..], frame(*at)[..]);
            }
        }
        held.clear();
        let first = sent(&[b"x"]);
        let again = sent(&[b"y"]);
        assert_eq!(
            again.as_ptr(),
            first.as_ptr().wrapping_add(1),
            "the same block"
        );
    }

    #[test]
    fn a_request_stream_takes_its_frames_in_the_order_of_a_request() {
        let whole = Ok(Take::Whole { max: 100 });
        let unexpected = Err(Code::FrameUnexpected);
        let judged = |phase: Phase, ty| phase.judge(ty, 100);
        assert_eq!(judged(Phase::Head, frame::HEADERS), whole);
        assert_eq!(judged(Phase::Head, frame::DATA), unexpected);
        assert_eq!(judged(Phase::Body, frame::DATA), Ok(Take::Pieces));
        assert_eq!(judged(Phase::Body, frame::HEADERS), whole);
        assert_eq!(judged(Phase::Trailers, frame::DATA), unexpected);
        assert_eq!(judged(Phase::Trailers, frame::HEADERS), unexpected);
        for phase in [Phase::Head, Phase::Body, Phase::Trailers] {
            for ty in [
                frame::CANCEL_PUSH,
                frame::SETTINGS,
                frame::PUSH_PROMISE,
                frame::GOAWAY,
                frame::MAX_PUSH_ID,
                0x02,
                0x06,
                0x08,
                0x09,
            ] {
                assert_eq!(judged(phase, ty), unexpected, "{ty:#x} in {phase:?}");
            }
            for ty in [0x21, 0x40, 0x0a, (1 << 62) - 1] {
                assert_eq!(judged(phase, ty), Ok(Take::Skip), "{ty:#x} in {phase:?}");
            }
        }
    }

    fn section(fields: &[(&str, &str)]) -> Vec<u8> {
        let mut section = vec![0, 0];
        for (name, value) in fields {
            section.extend_from_slice(&[0x27, name.len() as u8 - 7]);
            section.extend_from_slice(name.as_bytes());
            section.push(value.len() as u8);
            section.extend_from_slice(value.as_bytes());
        }
        section
    }

    #[test]
    fn trailers_are_fields_as_valid_as_a_heads_and_no_pseudo_header() {
        let valid = |fields: &[(&str, &str)], max| trailers(&section(fields), max, &mut Vec::new());
        assert_eq!(valid(&[], 0), Ok(true));
        let checksum = [("x-checksum", "0123456789abcdef"), ("x-trailer", "padded ")];
        assert_eq!(valid(&checksum, 1024), Ok(true));
        assert_eq!(valid(&checksum, 106), Ok(true));
        assert_eq!(valid(&checksum, 105), Ok(false), "larger than a section");
        for (fields, why) in [
            ([(":status!", "200")], "a pseudo-header field"),
            ([("X-Upper-Case", "v")], "an uppercase name"),
            ([("x-space d", "v")], "a name that is no token"),
            ([("x-control", "a\rb")], "a value with a control byte"),
            ([("connection", "close")], "a connection-specific field"),
            (
                [("transfer-encoding", "chunked")],
                "a connection-specific field",
            ),
        ] {
            assert_eq!(valid(&fields, 1024), Ok(false), "{why}");
        }
        assert_eq!(
            trailers(&[0, 0, 0x80], 1024, &mut Vec::new()),
            Err(Undecodable),
            "a section that does not decode"
        );
    }
}
