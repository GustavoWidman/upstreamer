//! A request stream (RFC 9114 section 4.1): the request the client sends on it, as a HEADERS
//! frame, DATA frames and maybe a HEADERS frame of trailers, and the response written back.
//!
//! The two directions are apart: a response may be sent, or the stream reset, while the
//! request is still arriving.

use super::conn::Shared;
use super::frame::{self, Frame, Frames, Stop, Take, encode_varint, put_varint};
use super::quic::{Code, Gone, Quic, Receiving, Sending};
use crate::msg::{Fields, Known, Method, RequestHead, ResponseHead, Status, Version};
use crate::proto::head::{self, HeadBuilder, Limits, Verdict, Wire};
use crate::proto::qpack::{self, Section, Undecodable};
use bytes::Bytes;
use smallvec::SmallVec;
use std::cell::RefCell;
use std::io;
use std::rc::Rc;

/// A request stream the client opened.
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

/// How far the request on a stream has come.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    /// Before the HEADERS frame that is its head.
    Head,
    /// Past its head: DATA frames, then maybe a HEADERS frame of trailers.
    Body,
    /// Past its trailers: nothing more but the end of the stream.
    Trailers,
}

impl Phase {
    /// What to do with a frame of type `ty` here (RFC 9114 sections 4.1 and 7.2), judged
    /// before its length. `max_section` is the longest field section taken.
    fn judge(self, ty: u64, max_section: usize) -> Result<Take, Code> {
        match (self, ty) {
            (Phase::Head | Phase::Body, frame::HEADERS) => Ok(Take::Whole { max: max_section }),
            (Phase::Body, frame::DATA) => Ok(Take::Pieces),
            // A frame out of the order a request has.
            (Phase::Head | Phase::Trailers, frame::DATA) | (Phase::Trailers, frame::HEADERS) => {
                Err(Code::FrameUnexpected)
            }
            // Frames of the control stream, and a PUSH_PROMISE no client sends.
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

/// Space the decoding of a field section works in, kept from one request to the next.
#[derive(Default)]
struct Scratch {
    /// Strings out of the Huffman code.
    strings: Vec<u8>,
    stage: Vec<u8>,
    cookies: Vec<u8>,
}

/// What a thread keeps of each scratch buffer once a section is decoded: one grown for a
/// large head is cut back to this.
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

/// Repeated polling of one resource can send exactly the same field section.
/// With no dynamic table, its bytes and the active header limits determine the
/// verdict. The body and the pipeline still run afresh on every stream.
#[derive(Default)]
pub(super) struct LastGet {
    section: Vec<u8>,
    limits: (u32, usize),
    target: Vec<u8>,
    fields: Fields,
}

impl LastGet {
    fn repeat(&self, section: &[u8], limits: Limits, request: &mut RequestHead) -> bool {
        if self.section.is_empty()
            || self.limits != (limits.fields, limits.size)
            || self.section != section
        {
            return false;
        }
        request.clear();
        request.fields.buf.clone_from(&self.fields.buf);
        request.fields.table.clone_from(&self.fields.table);
        request
            .set_line(b"GET", &self.target, Version::H3)
            .expect("an accepted target");
        request.set_host(self.fields.get(Known::Host).expect("an accepted authority"));
        true
    }

    fn keep(&mut self, section: &[u8], limits: Limits, request: &RequestHead) {
        // Bound what stays on an idle connection. Leave query strings, credentials,
        // cookies and application-specific fields out of the saved request.
        if request.method != Method::Get
            || request.query().is_some()
            || section.len() > 512
            || request.fields.buf.len() > 1024
            || request.fields.table.len() > 16
            || !request.fields.live().all(|(name, _, _)| {
                matches!(
                    name,
                    b"host"
                        | b"user-agent"
                        | b"accept"
                        | b"accept-language"
                        | b"accept-encoding"
                        | b"cache-control"
                )
            })
        {
            return;
        }
        self.section.clear();
        self.section.extend_from_slice(section);
        self.limits = (limits.fields, limits.size);
        self.target.clear();
        self.target.extend_from_slice(request.raw_target());
        self.fields.clear();
        for (name, value, _) in request.fields.live() {
            self.fields.push(name, value);
        }
    }
}

/// How a request stream comes to no head to judge.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum NoHead {
    /// The stream ended, or the client reset it, before its head was whole.
    Incomplete,
    /// A connection error, which the connection is closed for.
    Closed,
}

/// What ends the reading of a request before its end.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Broken {
    /// The client reset the stream, or the connection is over.
    Gone,
    /// The request is malformed (RFC 9114 section 4.1.2): a stream error.
    Malformed,
    /// A connection error, which the connection is closed for.
    Closed,
}

/// The receiving side of a request stream.
pub(crate) struct Incoming<Q: Quic> {
    frames: Frames<Q::RecvStream>,
    phase: Phase,
    /// The longest field section taken, set with the limits the head is read under.
    max_section: usize,
    /// The request turned out malformed after its head.
    malformed: bool,
    shared: Rc<Shared<Q>>,
}

impl<Q: Quic> Incoming<Q> {
    /// Reads the request's head into `request` and judges it. A head larger than
    /// `limits.size` is answered 431, from the length of its frame alone when that says so.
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
            // No frame is taken in pieces before the head.
            Ok(Some(Frame::Piece(_))) => return Err(fail(&self.shared, Code::InternalError)),
        };
        self.phase = Phase::Body;
        let mut last = self.shared.last_get.borrow_mut();
        if last.repeat(section, limits, request) {
            request.fields.mark_parsed();
            return Ok(Verdict::Run { length: None });
        }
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
        match decoded {
            Ok(verdict) => {
                if matches!(verdict, Verdict::Run { length: None }) {
                    last.keep(section, limits, request);
                }
                if matches!(verdict, Verdict::Run { .. }) {
                    // The builder refuses a value with CR, LF or NUL.
                    request.fields.mark_parsed();
                }
                Ok(verdict)
            }
            Err(Undecodable) => Err(fail(&self.shared, Code::QpackDecompressionFailed)),
        }
    }

    /// The next bytes of the request's body; `None` at the end of the request, which is the
    /// end of its stream. Trailers are checked and dropped: an HTTP/1.1 origin is sent none.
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
                // Trailers larger than any field section taken.
                Err(Stop::TooLong(_)) => return Err(self.malformed()),
                Err(Stop::Gone) => return Err(Broken::Gone),
                // RFC 9114 section 7.1: a stream that ends inside a frame.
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

    /// Waits for the first bytes of the request's body or the end of the request, so that a
    /// request without a body is known as one: `None`. `declared` is its Content-Length.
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

    /// Whether the request turned out malformed while its body was read.
    pub fn is_malformed(&self) -> bool {
        self.malformed
    }

    /// Asks the client to send no more of the request. Dropping the stream does so with
    /// H3_NO_ERROR.
    pub fn stop(&mut self, code: Code) {
        self.frames.recv().stop(code);
    }
}

/// Closes the connection for `code`.
fn fail<Q: Quic>(shared: &Shared<Q>, code: Code) -> NoHead {
    shared.fail(code);
    NoHead::Closed
}

/// Whether a trailer section is one a request may end with: fields as valid as a head's,
/// none of them a pseudo-header field, within the size of a field section (RFC 9114
/// sections 4.1.2, 4.2 and 4.3).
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

/// The body of a request, lent to whoever forwards it.
pub(crate) struct Body<'a, Q: Quic> {
    recv: &'a mut Incoming<Q>,
    /// Read before the body was lent, to tell a body from none.
    first: Option<Bytes>,
    /// The request's Content-Length. RFC 9114 section 4.1.2 makes a body of another length
    /// malformed, so the data is checked against it: an origin that was promised `n` bytes
    /// never gets more or fewer.
    pub declared: Option<u64>,
    received: u64,
    /// The request ended, or its reading did: there is nothing to tell the client to stop.
    ended: bool,
}

impl<Q: Quic> Body<'_, Q> {
    /// The next piece of the body; `None` at its end.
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
    /// A response sent before the whole body was read tells the client to stop sending
    /// (RFC 9114 section 4.1).
    fn drop(&mut self) {
        if !self.ended {
            self.recv.stop(Code::NoError);
        }
    }
}

/// Why a part of a response was not sent.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Unsent {
    /// The client stopped the stream, or the connection is over.
    Gone,
    /// The head is larger than the client's SETTINGS_MAX_FIELD_SECTION_SIZE.
    HeadTooLarge,
    /// The body is not of the length its head declared.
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

/// How the body of a response is cut into DATA frames (RFC 9114 section 7.2.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Data {
    /// A frame per chunk, for a body whose length is not known ahead.
    PerChunk,
    /// One frame for the whole body, its header sent with the head: this many bytes of its
    /// payload are yet to be written.
    Declared(u64),
}

/// The parts of a proxied response that determine its HEADERS and DATA frame headers.
/// Only short representation metadata is kept. A response with cookies or an
/// unrecognised field goes through the encoder each time.
#[derive(PartialEq, Eq)]
struct HeadKey {
    status: Status,
    length: Option<u64>,
    fields: SmallVec<[u8; 128]>,
}

impl HeadKey {
    fn new(head: &ResponseHead, length: Option<u64>) -> Option<Self> {
        let mut fields = SmallVec::<[u8; 128]>::new();
        for (_, value, tag) in head.fields.live() {
            match tag {
                Known::ContentLength => continue,
                Known::ContentType
                | Known::Date
                | Known::Server
                | Known::ContentEncoding
                | Known::CacheControl
                | Known::Vary
                | Known::StrictTransportSecurity => {}
                _ => return None,
            }
            if fields.len() + 2 + value.len() > fields.inline_size() {
                return None;
            }
            fields.extend_from_slice(&[tag as u8, value.len() as u8]);
            fields.extend_from_slice(value);
        }
        Some(Self {
            status: head.status,
            length,
            fields,
        })
    }
}

/// A field section uses only the static table, so it is also valid on another
/// connection. That connection's field section limit still applies.
struct LastHead {
    key: HeadKey,
    size: u64,
    frame: Bytes,
}

impl LastHead {
    fn get(&self, key: &HeadKey, limit: u64) -> Option<Result<Bytes, Unsent>> {
        (self.key == *key).then(|| {
            if self.size > limit {
                Err(Unsent::HeadTooLarge)
            } else {
                Ok(self.frame.clone())
            }
        })
    }
}

/// The sending side of a request stream: the response. Dropped before
/// [`finish`](Outgoing::finish), it resets the stream.
pub(crate) struct Outgoing<Q: Quic> {
    send: Sending<Q::SendStream>,
    data: Data,
    shared: Rc<Shared<Q>>,
}

impl<Q: Quic> Outgoing<Q> {
    /// Sends an interim response head: a HEADERS frame ahead of the final response's.
    pub async fn interim(
        &mut self,
        status: Status,
        fields: impl FnOnce(&mut Section<'_>),
    ) -> Result<(), Unsent> {
        let (frame, _) = self.headers(status, fields, None)?;
        Ok(self.send.write(frame).await?)
    }

    /// Sends the head of the final response. `body` is the length of the body that follows,
    /// when it is known: its bytes then go out as the payload of one DATA frame, whose
    /// header is sent here with the head.
    pub async fn head(
        &mut self,
        status: Status,
        fields: impl FnOnce(&mut Section<'_>),
        body: Option<u64>,
    ) -> Result<(), Unsent> {
        let (frame, _) = self.headers(status, fields, body.filter(|&len| len > 0))?;
        self.write_head(frame, body).await
    }

    /// A proxied response whose body length is also the length stated on the wire.
    /// Reuse the last frame when all its fields repeat, including the origin's Date.
    pub fn proxied_frame(
        &self,
        head: &ResponseHead,
        fields: impl FnOnce(&mut Section<'_>),
        body: Option<u64>,
    ) -> Result<Bytes, Unsent> {
        thread_local! {
            static LAST: RefCell<Option<LastHead>> = const { RefCell::new(None) };
        }
        let data = body.filter(|&n| n > 0);
        let Some(key) = HeadKey::new(head, body) else {
            return self
                .headers(head.status, fields, data)
                .map(|(frame, _)| frame);
        };
        LAST.with_borrow_mut(|last| {
            if let Some(found) = last
                .as_ref()
                .and_then(|h| h.get(&key, self.shared.max_field_section()))
            {
                return found;
            }
            let (frame, size) = self.headers(head.status, fields, data)?;
            *last = Some(LastHead {
                key,
                size,
                frame: frame.clone(),
            });
            Ok(frame)
        })
    }

    pub async fn write_head(&mut self, frame: Bytes, body: Option<u64>) -> Result<(), Unsent> {
        if let Some(len) = body {
            self.data = Data::Declared(len);
        }
        Ok(self.send.write(frame).await?)
    }

    /// A HEADERS frame, followed by the header of a DATA frame of `data` bytes.
    fn headers(
        &self,
        status: Status,
        fields: impl FnOnce(&mut Section<'_>),
        data: Option<u64>,
    ) -> Result<(Bytes, u64), Unsent> {
        thread_local! {
            static FRAME: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
        }
        /// Room for a frame's type and the longest form of its length.
        const HEADER: usize = 9;
        FRAME.with_borrow_mut(|out| {
            out.clear();
            out.resize(HEADER, 0);
            let size = qpack::section(out, status, fields);
            if size > self.shared.max_field_section() {
                return Err(Unsent::HeadTooLarge);
            }
            // The header goes right before the section, now that its length is known.
            let (len, bytes) = encode_varint((out.len() - HEADER) as u64);
            let start = HEADER - bytes - 1;
            out[start] = frame::HEADERS as u8;
            out[start + 1..HEADER].copy_from_slice(&len[..bytes]);
            if let Some(data) = data {
                put_varint(out, frame::DATA);
                put_varint(out, data);
            }
            Ok((Bytes::copy_from_slice(&out[start..]), size))
        })
    }

    /// Sends the next bytes of the response's body.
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
                self.send
                    .write(Bytes::copy_from_slice(&header[..=bytes]))
                    .await?;
            }
        }
        Ok(self.send.write(chunk).await?)
    }

    /// Ends the response.
    pub fn finish(&mut self) -> Result<(), Unsent> {
        if matches!(self.data, Data::Declared(left) if left > 0) {
            return Err(Unsent::Length);
        }
        Ok(self.send.finish()?)
    }

    /// Abandons the response with `code`, unless it is finished.
    pub fn reset(&mut self, code: Code) {
        self.send.reset(code);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_repeated_head_requires_the_same_fields_and_checks_the_peers_limit() {
        let mut head = ResponseHead::new(Status::OK);
        head.fields.push(b"content-type", b"text/plain");
        head.fields.push(b"date", b"Thu, 10 Dec 2026 21:00:00 GMT");
        let frame = Bytes::from_static(b"frame");
        let last = LastHead {
            key: HeadKey::new(&head, Some(12)).unwrap(),
            size: 180,
            frame: frame.clone(),
        };
        let lookup = |head: &ResponseHead, length, limit| {
            last.get(&HeadKey::new(head, length).unwrap(), limit)
        };
        assert_eq!(lookup(&head, Some(12), 180), Some(Ok(frame)));
        assert_eq!(
            lookup(&head, Some(12), 179),
            Some(Err(Unsent::HeadTooLarge))
        );
        assert_eq!(lookup(&head, Some(13), 180), None);
        assert_eq!(lookup(&head, None, 180), None);
        head.status = Status::NOT_FOUND;
        assert_eq!(lookup(&head, Some(12), 180), None);
        head.status = Status::OK;
        head.fields.table.swap(0, 1);
        assert_eq!(lookup(&head, Some(12), 180), None);
        head.fields.table.swap(0, 1);
        head.fields
            .set_known(Known::Date, b"Thu, 10 Dec 2026 21:00:01 GMT");
        assert_eq!(lookup(&head, Some(12), 180), None);
        head.fields.push(b"set-cookie", b"a=1");
        assert!(HeadKey::new(&head, Some(12)).is_none());
        head.clear(Status::OK);
        head.fields.push(b"vary", &[b'x'; 128]);
        assert!(HeadKey::new(&head, Some(12)).is_none());
    }

    #[test]
    fn a_repeated_get_has_its_own_fields_and_obeys_reloaded_limits() {
        let limits = Limits {
            fields: 8,
            size: 1024,
        };
        let mut request = RequestHead::new();
        request
            .set_line(b"GET", b"/x/../a%20b", Version::H3)
            .unwrap();
        request.push_field(b"user-agent", b"client");
        request.push_field(b"host", b"Example.COM.:443");
        let mut last = LastGet::default();
        assert!(!last.repeat(&[], limits, &mut request));
        last.keep(b"section", limits, &request);
        assert!(!last.repeat(b"other", limits, &mut request));
        assert!(!last.repeat(
            b"section",
            Limits {
                fields: 1,
                ..limits
            },
            &mut request
        ));
        assert!(!last.repeat(b"section", Limits { size: 64, ..limits }, &mut request));
        for _ in 0..2 {
            request.fields.remove_known(Known::Host);
            assert!(last.repeat(b"section", limits, &mut request));
            assert_eq!(request.method_bytes(), b"GET");
            assert_eq!(request.raw_target(), b"/x/../a%20b");
            assert_eq!(request.path().as_bytes(), b"/a b");
            assert_eq!(request.host(), b"example.com");
            assert_eq!(
                request.fields.get(Known::Host).unwrap(),
                b"Example.COM.:443"
            );
            assert_eq!(request.fields.live().count(), 2);
        }
        request.push_field(b"authorization", b"private");
        last.keep(b"private", limits, &request);
        assert!(!last.repeat(b"private", limits, &mut request));
        request.clear();
        request
            .set_line(b"GET", b"/?key=value", Version::H3)
            .unwrap();
        request.push_field(b"host", b"example.com");
        last.keep(b"query", limits, &request);
        assert!(!last.repeat(b"query", limits, &mut request));
    }

    /// RFC 9114 section 4.1: HEADERS, then DATA, then maybe HEADERS, and frames of unknown
    /// types anywhere. Sections 7.2.3 to 7.2.8: what a request stream never carries.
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

    /// The field section of `fields`, each a literal name and value.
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
        // 10 + 16 + 32 and 9 + 7 + 32.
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
