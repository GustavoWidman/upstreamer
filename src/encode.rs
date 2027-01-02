use crate::body::Body;
use crate::config::EncodingName;
use crate::msg::{Known, RequestHead, ResponseHead, Status};
use bytes::{Bytes, BytesMut};
use flate2::{Compress, Compression, FlushCompress};
use libdeflater::{CompressionLvl, Compressor};
use smallvec::SmallVec;
use std::cell::RefCell;
use std::future::poll_fn;
use std::io;
use std::pin::pin;
use std::task::Poll;
use zstd::zstd_safe::zstd_sys::ZSTD_EndDirective;
use zstd::zstd_safe::{CCtx, InBuffer, OutBuffer, ResetDirective};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Encoding {
    Br = 0,
    Zstd = 1,
    Gzip = 2,
}

impl From<EncodingName> for Encoding {
    fn from(name: EncodingName) -> Encoding {
        match name {
            EncodingName::Br => Encoding::Br,
            EncodingName::Zstd => Encoding::Zstd,
            EncodingName::Gzip => Encoding::Gzip,
        }
    }
}

impl Encoding {
    pub fn token(self) -> &'static [u8] {
        match self {
            Encoding::Br => b"br",
            Encoding::Zstd => b"zstd",
            Encoding::Gzip => b"gzip",
        }
    }
    pub fn sidecar(self) -> &'static [u8] {
        match self {
            Encoding::Br => b".br",
            Encoding::Zstd => b".zst",
            Encoding::Gzip => b".gz",
        }
    }
    fn dynamic(self) -> bool {
        matches!(self, Encoding::Zstd | Encoding::Gzip)
    }
}

/// nginx's default too. The levels are zlib's: from 1, the fastest, to 9, the smallest bodies.
pub(crate) const GZIP_LEVEL: u8 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct EncodingSet {
    order: [Option<Encoding>; 3],
    pub gzip_level: u8,
}

impl Default for EncodingSet {
    fn default() -> EncodingSet {
        EncodingSet {
            order: [None; 3],
            gzip_level: GZIP_LEVEL,
        }
    }
}

impl EncodingSet {
    pub fn new(list: impl IntoIterator<Item = Encoding>) -> EncodingSet {
        let mut set = EncodingSet::default();
        let mut n = 0;
        for e in list {
            if n < set.order.len() && !set.order[..n].contains(&Some(e)) {
                set.order[n] = Some(e);
                n += 1;
            }
        }
        set
    }
    pub fn with_gzip_level(self, gzip_level: u8) -> EncodingSet {
        EncodingSet { gzip_level, ..self }
    }
    pub fn is_empty(&self) -> bool {
        self.order[0].is_none()
    }
    pub fn iter(&self) -> impl Iterator<Item = Encoding> + '_ {
        self.order.iter().map_while(|e| *e)
    }
}

const MIN_LENGTH: u64 = 512;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Decision {
    Unchanged,
    Identity,
    Encode(Encoding),
}

pub(crate) fn decide(
    set: EncodingSet,
    req: &RequestHead,
    head: &ResponseHead,
    len: Option<u64>,
) -> Decision {
    let partial = head.status == Status::PARTIAL_CONTENT;
    if !set.iter().any(Encoding::dynamic)
        || !head.status.has_body()
        || (!partial && len.is_some_and(|n| n < MIN_LENGTH))
        || head.fields.get(Known::ContentEncoding).is_some()
        || head.fields.has_token(Known::CacheControl, b"no-transform")
        || !head
            .fields
            .get(Known::ContentType)
            .is_some_and(compressible)
    {
        return Decision::Unchanged;
    }
    if partial || req.fields.get(Known::IfMatch).is_some() {
        return Decision::Identity;
    }
    match negotiated(set, req) {
        Some(encoding) => Decision::Encode(encoding),
        None => Decision::Identity,
    }
}

fn negotiated(set: EncodingSet, req: &RequestHead) -> Option<Encoding> {
    let offered: SmallVec<Encoding, 3> = set.iter().collect();
    crate::files::negotiate::pick_encoding(
        req.fields.get(Known::AcceptEncoding),
        &offered,
        Encoding::dynamic,
    )
}

pub(crate) fn strip_etag_suffix(set: EncodingSet, req: &mut RequestHead) -> Option<Encoding> {
    let value = req.fields.get(Known::IfNoneMatch)?;
    if value.starts_with(b"W/") || set.is_empty() {
        return None;
    }
    let encoding = negotiated(set, req)?;
    let tag = value
        .strip_suffix(b"\"")
        .and_then(|v| v.strip_suffix(encoding.token()))
        .and_then(|v| v.strip_suffix(b"-"))?;
    let mut stripped: SmallVec<u8, 96> = SmallVec::new();
    stripped.extend_from_slice_copy(tag);
    stripped.push(b'"');
    req.fields.set_known(Known::IfNoneMatch, &stripped);
    Some(encoding)
}

/// Makes a 304 name the compressed representation the client revalidated, as a 200 would
/// have: the handler's ETag with the coding's suffix, and `Vary: Accept-Encoding` (RFC 9110
/// §15.4.5).
pub(crate) fn revalidated(encoding: Encoding, head: &mut ResponseHead) {
    suffix_etag(encoding, head);
    head.vary_accept_encoding = true;
}

fn compressible(content_type: &[u8]) -> bool {
    let essence = content_type
        .split(|&b| b == b';')
        .next()
        .unwrap_or_default()
        .trim_ascii();
    let Some(slash) = essence.iter().position(|&b| b == b'/') else {
        return false;
    };
    let (kind, subtype) = (&essence[..slash], &essence[slash + 1..]);
    let is = |a: &[u8], b: &[u8]| a.eq_ignore_ascii_case(b);
    let ends = |suffix: &[u8]| {
        subtype.len() > suffix.len()
            && subtype[subtype.len() - suffix.len()..].eq_ignore_ascii_case(suffix)
    };
    if is(kind, b"text") {
        return !is(subtype, b"event-stream");
    }
    if ends(b"+json") || ends(b"+xml") {
        return true;
    }
    const APPLICATION: &[&[u8]] = &[
        b"json",
        b"javascript",
        b"x-javascript",
        b"ecmascript",
        b"xml",
        b"wasm",
        b"x-ndjson",
        b"graphql",
        b"vnd.ms-fontobject",
        b"x-font-ttf",
        b"x-font-opentype",
        b"rtf",
        b"x-sh",
        b"x-tar",
        b"x-yaml",
        b"yaml",
        b"toml",
    ];
    const IMAGE: &[&[u8]] = &[b"bmp", b"x-icon", b"vnd.microsoft.icon"];
    const FONT: &[&[u8]] = &[b"ttf", b"otf", b"collection"];
    let table: &[&[u8]] = if is(kind, b"application") {
        APPLICATION
    } else if is(kind, b"image") {
        IMAGE
    } else if is(kind, b"font") {
        FONT
    } else {
        return false;
    };
    table.iter().any(|t| is(subtype, t))
}

pub(crate) fn wrap(
    encoding: Encoding,
    gzip_level: u8,
    body: Body,
    head: &mut ResponseHead,
    head_only: bool,
) -> Body {
    if head_only {
        if !encoding.dynamic() {
            return body;
        }
        encoded_head(encoding, head);
        let encoder = Encoder {
            codec: Codec::Finished,
            out: BytesMut::new(),
            held: false,
            unflushed: 0,
        };
        return Body::Encoded(Box::new(EncodedBody {
            inner: Body::Empty,
            encoder,
        }));
    }
    let held = !matches!(body, Body::Empty | Body::Bytes(_));
    let Some(mut encoder) = Encoder::take(encoding, gzip_level, held) else {
        return body;
    };
    let body = match body {
        Body::Empty => match encoder.whole(&[]) {
            Ok(bytes) => Body::Bytes(bytes),
            Err(_) => return Body::Empty,
        },
        Body::Bytes(identity) => match encoder.whole(&identity) {
            Ok(bytes) => Body::Bytes(bytes),
            Err(_) => return Body::Bytes(identity),
        },
        inner => Body::Encoded(Box::new(EncodedBody { inner, encoder })),
    };
    encoded_head(encoding, head);
    body
}

pub(crate) fn whole(encoding: Encoding, gzip_level: u8, body: &[u8]) -> Option<Bytes> {
    Encoder::take(encoding, gzip_level, false)?.whole(body).ok()
}

pub(crate) fn stream(encoding: Encoding, gzip_level: u8, body: Body) -> Option<Body> {
    let encoder = Encoder::take(encoding, gzip_level, false)?;
    let inner = body;
    Some(Body::Encoded(Box::new(EncodedBody { inner, encoder })))
}

pub(crate) fn encoded_head(encoding: Encoding, head: &mut ResponseHead) {
    head.fields
        .set_known(Known::ContentEncoding, encoding.token());
    head.fields.remove_known(Known::ContentLength);
    suffix_etag(encoding, head);
    // Byte ranges would address the identity representation, not the encoded bytes sent.
    let fields = &mut head.fields;
    for field in fields.table.iter_mut().filter(|f| f.live) {
        if field.tag == Known::Other && field.name.get(&fields.buf) == b"accept-ranges" {
            field.live = false;
        }
    }
    head.vary_accept_encoding = true;
}

fn suffix_etag(encoding: Encoding, head: &mut ResponseHead) {
    if let Some(etag) = head.fields.get(Known::ETag)
        && let Some(tag) = etag.strip_suffix(b"\"")
        && !etag.starts_with(b"W/")
    {
        let mut suffixed: SmallVec<u8, 96> = SmallVec::new();
        suffixed.extend_from_slice_copy(tag);
        suffixed.push(b'-');
        suffixed.extend_from_slice_copy(encoding.token());
        suffixed.push(b'"');
        head.fields.set_known(Known::ETag, &suffixed);
    }
}

const IDLE_PER_CODING: usize = 4;

const LIVE_ZSTD: usize = 32;
const LIVE_GZIP: usize = 256;

thread_local! {
    static IDLE: RefCell<Idle> = const {
        RefCell::new(Idle {
            zstd: Vec::new(),
            gzip: Vec::new(),
            gathered: Vec::new(),
            live_zstd: 0,
            live_gzip: 0,
        })
    };
    static WHOLE: RefCell<Whole> = const {
        RefCell::new(Whole {
            compressors: [const { None }; 9],
            out: Vec::new(),
        })
    };
}

struct Idle {
    zstd: Vec<(CCtx<'static>, BytesMut)>,
    gzip: Vec<Compress>,
    gathered: Vec<u8>,
    live_zstd: usize,
    live_gzip: usize,
}

/// zlib-rs's level 1 leaves bodies a quarter larger than zlib's. Its level 2 matches zlib's 1.
const LEAST_STREAM_LEVEL: u8 = 2;

enum Codec {
    Zstd(CCtx<'static>),
    Gzip(Gzip),
    Finished,
}

/// A body that ends before its client has to get some of it is compressed in one call, by
/// libdeflate. That takes less time than zlib-rs, which can stop for a flush and go on.
struct Gzip {
    level: u8,
    gathered: Vec<u8>,
    stream: Option<Compress>,
}

impl Gzip {
    fn gather(&mut self, input: &[u8]) {
        if self.gathered.capacity() == 0 {
            self.gathered = IDLE.with_borrow_mut(|idle| std::mem::take(&mut idle.gathered));
        }
        self.gathered.extend_from_slice(input);
    }

    fn whole(&mut self, input: &[u8]) -> io::Result<Bytes> {
        let level = self.level;
        let compress = |body: &[u8]| WHOLE.with_borrow_mut(|whole| whole.gzip(level, body));
        if self.gathered.is_empty() {
            return compress(input);
        }
        self.gather(input);
        compress(&self.gathered)
    }

    fn run(&mut self, out: &mut BytesMut, input: &[u8], flush: FlushCompress) -> io::Result<()> {
        if self.stream.is_none() {
            let idle = IDLE.with_borrow_mut(|idle| idle.gzip.pop());
            let level = Compression::new(self.level.max(LEAST_STREAM_LEVEL).into());
            let fresh = || Compress::new_gzip(level, 15);
            let stream = self.stream.insert(idle.unwrap_or_else(fresh));
            stream.reset();
            stream.set_level(level).map_err(io::Error::other)?;
            let gathered = std::mem::take(&mut self.gathered);
            deflate(stream, out, &gathered, FlushCompress::None)?;
            keep(gathered);
        }
        match &mut self.stream {
            Some(stream) => deflate(stream, out, input, flush),
            None => Ok(()),
        }
    }
}

fn deflate(
    stream: &mut Compress,
    out: &mut BytesMut,
    mut rest: &[u8],
    flush: FlushCompress,
) -> io::Result<()> {
    let mut room = enough(rest);
    loop {
        let start = grow(out, room);
        let (read, written) = (stream.total_in(), stream.total_out());
        let status = stream
            .compress(rest, &mut out[start..], flush)
            .map_err(io::Error::other)?;
        let written = (stream.total_out() - written) as usize;
        rest = &rest[(stream.total_in() - read) as usize..];
        out.truncate(start + written);
        let done = match flush {
            FlushCompress::Finish => status == flate2::Status::StreamEnd,
            FlushCompress::None => rest.is_empty(),
            _ => rest.is_empty() && written < room,
        };
        if done {
            return Ok(());
        }
        room *= 2;
    }
}

/// Keeps the buffer of a body for the next one of this core, unless it is unusually large.
fn keep(mut gathered: Vec<u8>) {
    if (1..=2 * GATHERED).contains(&gathered.capacity()) {
        gathered.clear();
        let _ = IDLE.try_with(|idle| idle.borrow_mut().gathered = gathered);
    }
}

struct Whole {
    /// One for each level from 1 to 9 that was used.
    compressors: [Option<Compressor>; 9],
    out: Vec<u8>,
}

impl Whole {
    fn gzip(&mut self, level: u8, body: &[u8]) -> io::Result<Bytes> {
        let compressor = self.compressors[usize::from(level) - 1].get_or_insert_with(|| {
            let level = CompressionLvl::new(level.into());
            Compressor::new(level.expect("libdeflate has levels 0 to 12"))
        });
        let most = compressor.gzip_compress_bound(body.len());
        if self.out.len() < most {
            self.out.resize(most, 0);
        }
        let len = compressor
            .gzip_compress(body, &mut self.out)
            .map_err(io::Error::other)?;
        let bytes = Bytes::copy_from_slice(&self.out[..len]);
        if body.len() > 2 * GATHERED {
            self.out = Vec::new();
        }
        Ok(bytes)
    }
}

pub(crate) struct Encoder {
    codec: Codec,
    out: BytesMut,
    held: bool,
    /// Bytes taken in since the last flush, which the client may not be able to read yet.
    unflushed: usize,
}

impl Encoder {
    fn take(encoding: Encoding, gzip_level: u8, held: bool) -> Option<Encoder> {
        let (codec, out) = IDLE.with_borrow_mut(|idle| {
            let taken = match encoding {
                Encoding::Zstd if !held || idle.live_zstd < LIVE_ZSTD => match idle.zstd.pop() {
                    Some((cctx, out)) => (Codec::Zstd(cctx), out),
                    None => (Codec::Zstd(CCtx::try_create()?), BytesMut::new()),
                },
                Encoding::Gzip if !held || idle.live_gzip < LIVE_GZIP => {
                    let gzip = Gzip {
                        level: gzip_level,
                        gathered: Vec::new(),
                        stream: None,
                    };
                    (Codec::Gzip(gzip), BytesMut::new())
                }
                _ => return None,
            };
            match taken.0 {
                Codec::Zstd(_) => idle.live_zstd += usize::from(held),
                _ => idle.live_gzip += usize::from(held),
            }
            Some(taken)
        })?;
        let mut encoder = Encoder {
            codec,
            out,
            held,
            unflushed: 0,
        };
        if let Codec::Zstd(cctx) = &mut encoder.codec {
            cctx.reset(ResetDirective::SessionOnly).ok()?;
        }
        Some(encoder)
    }

    /// Takes more of the body. What it makes of it may stay inside until the next flush.
    fn take_in(&mut self, input: &[u8]) -> io::Result<()> {
        match &mut self.codec {
            Codec::Gzip(gzip) if gzip.stream.is_none() => gzip.gather(input),
            _ => self.run(input, Flush::No)?,
        }
        self.unflushed += input.len();
        Ok(())
    }

    /// All that the client needs to read what was taken in.
    fn flush(&mut self) -> io::Result<Bytes> {
        self.run(&[], Flush::Block)?;
        self.unflushed = 0;
        Ok(self.out.split().freeze())
    }

    fn finish(&mut self) -> io::Result<Bytes> {
        self.end(&[])
    }

    fn whole(&mut self, input: &[u8]) -> io::Result<Bytes> {
        self.end(input)
    }

    fn end(&mut self, input: &[u8]) -> io::Result<Bytes> {
        let bytes = match &mut self.codec {
            Codec::Gzip(gzip) if gzip.stream.is_none() => gzip.whole(input)?,
            _ => {
                self.run(input, Flush::End)?;
                self.out.split().freeze()
            }
        };
        self.release();
        Ok(bytes)
    }

    fn finished(&self) -> bool {
        matches!(self.codec, Codec::Finished)
    }

    fn run(&mut self, input: &[u8], flush: Flush) -> io::Result<()> {
        match &mut self.codec {
            Codec::Zstd(cctx) => {
                let directive = match flush {
                    Flush::No => ZSTD_EndDirective::ZSTD_e_continue,
                    Flush::Block => ZSTD_EndDirective::ZSTD_e_flush,
                    Flush::End => ZSTD_EndDirective::ZSTD_e_end,
                };
                let mut room = enough(input);
                let whole = input.len();
                let mut input = InBuffer::around(input);
                loop {
                    let start = grow(&mut self.out, room);
                    let mut output = OutBuffer::around(&mut self.out[start..]);
                    let pending = cctx
                        .compress_stream2(&mut output, &mut input, directive)
                        .map_err(zstd_error)?;
                    let written = output.pos();
                    self.out.truncate(start + written);
                    let done = match flush {
                        Flush::No => input.pos() == whole,
                        Flush::Block | Flush::End => pending == 0,
                    };
                    if done {
                        return Ok(());
                    }
                    room *= 2;
                }
            }
            Codec::Gzip(gzip) => {
                let flush = match flush {
                    Flush::No => FlushCompress::None,
                    Flush::Block => FlushCompress::Sync,
                    Flush::End => FlushCompress::Finish,
                };
                gzip.run(&mut self.out, input, flush)
            }
            Codec::Finished => Err(io::Error::other("compressed stream already finished")),
        }
    }

    fn release(&mut self) {
        let mut out = std::mem::take(&mut self.out);
        out.clear();
        let codec = std::mem::replace(&mut self.codec, Codec::Finished);
        let _ = IDLE.try_with(|idle| {
            let mut idle = idle.borrow_mut();
            match codec {
                Codec::Zstd(cctx) => {
                    idle.live_zstd -= usize::from(self.held);
                    if idle.zstd.len() < IDLE_PER_CODING {
                        idle.zstd.push((cctx, out));
                    }
                }
                Codec::Gzip(Gzip {
                    gathered, stream, ..
                }) => {
                    idle.live_gzip -= usize::from(self.held);
                    if let Some(stream) = stream
                        && idle.gzip.len() < IDLE_PER_CODING
                    {
                        idle.gzip.push(stream);
                    }
                    drop(idle);
                    keep(gathered);
                }
                Codec::Finished => {}
            }
        });
    }
}

impl Drop for Encoder {
    fn drop(&mut self) {
        self.release();
    }
}

#[derive(Clone, Copy)]
enum Flush {
    No,
    Block,
    End,
}

/// The room that what comes of `input` will most likely find enough.
fn enough(input: &[u8]) -> usize {
    input.len() + input.len() / 16 + 64
}

fn grow(out: &mut BytesMut, room: usize) -> usize {
    let start = out.len();
    out.resize(start + room, 0);
    start
}

fn zstd_error(code: usize) -> io::Error {
    io::Error::other(zstd::zstd_safe::get_error_name(code))
}

pub(crate) struct EncodedBody {
    pub inner: Body,
    pub encoder: Encoder,
}

/// What is taken in before the client gets to read it, if the body comes that fast.
const GATHERED: usize = 128 * 1024;

/// What makes a chunk worth sending on its own: the most that a TLS record holds.
const WORTH_SENDING: usize = 16 * 1024;

impl EncodedBody {
    /// A page that comes at once is compressed in one go, which takes less time and fewer bytes and
    /// writes than piece by piece. Nothing is held back while the body makes the client wait.
    pub async fn next_chunk(&mut self, core: &crate::runtime::Core) -> io::Result<Option<Bytes>> {
        let EncodedBody { inner, encoder } = self;
        if encoder.finished() {
            return Ok(None);
        }
        // A wait for the next slice of a body may not be cut off: a piece would go with it.
        let most = match inner {
            Body::Sliced(_) => 1,
            _ => GATHERED,
        };
        loop {
            let next = {
                let mut next = pin!(inner.next_chunk(core));
                match poll_fn(|cx| Poll::Ready(next.as_mut().poll(cx))).await {
                    Poll::Ready(next) => next?,
                    Poll::Pending if encoder.unflushed > 0 => return encoder.flush().map(Some),
                    Poll::Pending => next.await?,
                }
            };
            let Some(chunk) = next else {
                return encoder.finish().map(Some);
            };
            encoder.take_in(&chunk)?;
            if encoder.unflushed >= most {
                return encoder.flush().map(Some);
            }
            if encoder.out.len() >= WORTH_SENDING {
                return Ok(Some(encoder.out.split().freeze()));
            }
        }
    }

    pub fn is_over(&self) -> bool {
        // Over HTTP/2 trailers may follow the body.
        self.encoder.finished() && !matches!(self.inner, Body::Http2(_))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::msg::Version;
    use std::io::Read;
    use zstd::zstd_safe::{DCtx, DParameter};

    use Encoding::{Br, Gzip, Zstd};

    fn take(encoding: Encoding) -> Option<Encoder> {
        Encoder::take(encoding, GZIP_LEVEL, true)
    }

    #[test]
    fn encoding_set_keeps_order_and_drops_repeats() {
        let set = EncodingSet::new([Encoding::Zstd, Encoding::Gzip, Encoding::Zstd]);
        assert_eq!(
            set.iter().collect::<Vec<_>>(),
            [Encoding::Zstd, Encoding::Gzip]
        );
        assert!(EncodingSet::new([]).is_empty());
    }

    fn request(method: &str, accept: Option<&str>) -> RequestHead {
        let mut req = RequestHead::new();
        req.set_line(method.as_bytes(), b"/", Version::Http11)
            .unwrap();
        req.push_field(b"Host", b"example.com");
        if let Some(accept) = accept {
            req.push_field(b"Accept-Encoding", accept.as_bytes());
        }
        req.set_host(b"example.com");
        req
    }

    fn response(status: u16, fields: &[(&str, &str)]) -> ResponseHead {
        let mut head = ResponseHead::new(Status::new(status).unwrap());
        for (name, value) in fields {
            head.fields.push(name.as_bytes(), value.as_bytes());
        }
        head
    }

    fn html() -> ResponseHead {
        response(200, &[("Content-Type", "text/html; charset=utf-8")])
    }

    #[test]
    fn negotiation_follows_q_values_then_config_order() {
        let zstd_gzip = EncodingSet::new([Zstd, Gzip]);
        let gzip_zstd = EncodingSet::new([Gzip, Zstd]);
        let cases: &[(EncodingSet, Option<&str>, Option<Encoding>)] = &[
            (zstd_gzip, None, None),
            (zstd_gzip, Some(""), None),
            (zstd_gzip, Some("gzip"), Some(Gzip)),
            (zstd_gzip, Some("zstd"), Some(Zstd)),
            (zstd_gzip, Some("gzip, deflate, br, zstd"), Some(Zstd)),
            (gzip_zstd, Some("gzip, deflate, br, zstd"), Some(Gzip)),
            (zstd_gzip, Some("zstd;q=0.5, gzip"), Some(Gzip)),
            (zstd_gzip, Some("zstd;q=0.9, gzip;q=0.8"), Some(Zstd)),
            (zstd_gzip, Some("zstd;q=0, gzip"), Some(Gzip)),
            (zstd_gzip, Some("zstd;q=0, gzip;q=0"), None),
            (zstd_gzip, Some("*"), Some(Zstd)),
            (zstd_gzip, Some("*;q=0"), None),
            (zstd_gzip, Some("zstd;q=0, *"), Some(Gzip)),
            (zstd_gzip, Some("identity"), None),
            (zstd_gzip, Some("deflate, br"), None),
            (zstd_gzip, Some("x-gzip"), Some(Gzip)),
            (zstd_gzip, Some("GZIP"), Some(Gzip)),
            (zstd_gzip, Some("gzip;Q=1.0"), Some(Gzip)),
            (EncodingSet::new([Gzip]), Some("zstd, gzip"), Some(Gzip)),
            (EncodingSet::new([Br, Gzip]), Some("br, gzip"), Some(Gzip)),
        ];
        for &(set, accept, want) in cases {
            let got = decide(set, &request("GET", accept), &html(), Some(4096));
            let want = want.map_or(Decision::Identity, Decision::Encode);
            assert_eq!(got, want, "set {set:?}, Accept-Encoding {accept:?}");
        }
        for set in [EncodingSet::new([Br]), EncodingSet::new([])] {
            let got = decide(
                set,
                &request("GET", Some("br, zstd, gzip")),
                &html(),
                Some(4096),
            );
            assert_eq!(
                got,
                Decision::Unchanged,
                "{set:?} compresses nothing on the fly, so nothing varies"
            );
        }
    }

    #[test]
    fn eligibility_matrix() {
        let set = EncodingSet::new([Zstd, Gzip]);
        let get = request("GET", Some("zstd, gzip"));
        let head = request("HEAD", Some("zstd, gzip"));
        let ct = |v: &str| response(200, &[("Content-Type", v)]);
        let with = |extra: (&str, &str)| response(200, &[("Content-Type", "text/html"), extra]);
        const ENCODE: Decision = Decision::Encode(Zstd);
        const IDENTITY: Decision = Decision::Identity;
        const UNCHANGED: Decision = Decision::Unchanged;
        let refused = request("GET", Some("identity"));
        let mut if_match = request("GET", Some("zstd, gzip"));
        if_match.push_field(b"If-Match", br#""a""#);
        let cases: &[(&str, &RequestHead, ResponseHead, Option<u64>, Decision)] = &[
            ("html of unknown length", &get, html(), None, ENCODE),
            (
                "html at the minimum length",
                &get,
                html(),
                Some(512),
                ENCODE,
            ),
            (
                "html below the minimum length",
                &get,
                html(),
                Some(511),
                UNCHANGED,
            ),
            ("empty body", &get, html(), Some(0), UNCHANGED),
            ("HEAD", &head, html(), Some(4096), ENCODE),
            (
                "HEAD below the minimum length",
                &head,
                html(),
                Some(511),
                UNCHANGED,
            ),
            (
                "client accepts none",
                &refused,
                html(),
                Some(4096),
                IDENTITY,
            ),
            (
                "404 page",
                &get,
                response(404, &[("Content-Type", "text/html")]),
                None,
                ENCODE,
            ),
            (
                "502 page",
                &get,
                response(502, &[("Content-Type", "text/plain")]),
                None,
                ENCODE,
            ),
            (
                "204",
                &get,
                response(204, &[("Content-Type", "text/html")]),
                None,
                UNCHANGED,
            ),
            (
                "304",
                &get,
                response(304, &[("Content-Type", "text/html")]),
                None,
                UNCHANGED,
            ),
            (
                "206",
                &get,
                response(206, &[("Content-Type", "text/html")]),
                None,
                IDENTITY,
            ),
            ("If-Match", &if_match, html(), Some(4096), IDENTITY),
            (
                "206 of a short range",
                &get,
                response(206, &[("Content-Type", "text/html")]),
                Some(16),
                IDENTITY,
            ),
            (
                "101",
                &get,
                response(101, &[("Content-Type", "text/html")]),
                None,
                UNCHANGED,
            ),
            (
                "already gzip",
                &get,
                with(("Content-Encoding", "gzip")),
                None,
                UNCHANGED,
            ),
            (
                "already br",
                &get,
                with(("Content-Encoding", "br")),
                None,
                UNCHANGED,
            ),
            (
                "no-transform",
                &get,
                with(("Cache-Control", "public, No-Transform")),
                None,
                UNCHANGED,
            ),
            (
                "other cache-control",
                &get,
                with(("Cache-Control", "no-cache, max-age=0")),
                None,
                ENCODE,
            ),
            ("no content type", &get, response(200, &[]), None, UNCHANGED),
            (
                "event stream",
                &get,
                ct("text/event-stream"),
                None,
                UNCHANGED,
            ),
            (
                "event stream with params",
                &get,
                ct("Text/Event-Stream; charset=utf-8"),
                None,
                UNCHANGED,
            ),
            ("css", &get, ct("text/css"), None, ENCODE),
            (
                "json with params",
                &get,
                ct("Application/JSON; charset=utf-8"),
                None,
                ENCODE,
            ),
            (
                "javascript",
                &get,
                ct("application/javascript"),
                None,
                ENCODE,
            ),
            ("ndjson", &get, ct("application/x-ndjson"), None, ENCODE),
            (
                "structured +json",
                &get,
                ct("application/vnd.api+json"),
                None,
                ENCODE,
            ),
            (
                "manifest",
                &get,
                ct("application/manifest+json"),
                None,
                ENCODE,
            ),
            (
                "structured +xml",
                &get,
                ct("application/rss+xml"),
                None,
                ENCODE,
            ),
            ("svg", &get, ct("image/svg+xml"), None, ENCODE),
            ("wasm", &get, ct("application/wasm"), None, ENCODE),
            ("font", &get, ct("font/ttf"), None, ENCODE),
            ("png", &get, ct("image/png"), None, UNCHANGED),
            ("jpeg", &get, ct("image/jpeg"), None, UNCHANGED),
            ("woff2", &get, ct("font/woff2"), None, UNCHANGED),
            ("zip", &get, ct("application/zip"), None, UNCHANGED),
            (
                "octet stream",
                &get,
                ct("application/octet-stream"),
                None,
                UNCHANGED,
            ),
            ("video", &get, ct("video/mp4"), None, UNCHANGED),
            (
                "bare +json suffix",
                &get,
                ct("application/+json"),
                None,
                UNCHANGED,
            ),
            ("malformed type", &get, ct("texthtml"), None, UNCHANGED),
        ];
        for (name, req, resp, len, want) in cases {
            assert_eq!(decide(set, req, resp, *len), *want, "{name}");
        }
    }

    #[test]
    fn wrap_edits_the_head_for_the_encoded_representation() {
        let mut head = response(
            200,
            &[
                ("Content-Type", "text/html"),
                ("Content-Length", "2048"),
                ("ETag", "\"abc\""),
                ("Accept-Ranges", "bytes"),
                ("Cache-Control", "max-age=60"),
            ],
        );
        let body = wrap(
            Gzip,
            GZIP_LEVEL,
            Body::Bytes(Bytes::from(vec![b'a'; 2048])),
            &mut head,
            false,
        );
        let fields: Vec<(&[u8], &[u8])> = head.fields.live().map(|(n, v, _)| (n, v)).collect();
        assert_eq!(
            fields,
            [
                (&b"content-type"[..], &b"text/html"[..]),
                (b"cache-control", b"max-age=60"),
                (b"content-encoding", b"gzip"),
                (b"etag", b"\"abc-gzip\""),
            ]
        );
        assert!(head.vary_accept_encoding);
        let Body::Bytes(encoded) = body else {
            panic!("a body in memory stays in memory")
        };
        assert_eq!(gunzip(&encoded), vec![b'a'; 2048]);
    }

    #[test]
    fn wrap_keeps_a_weak_etag_and_replaces_content_encoding() {
        let mut head = response(200, &[("Content-Type", "text/html"), ("ETag", "W/\"v1\"")]);
        let body = wrap(
            Zstd,
            GZIP_LEVEL,
            Body::Bytes(Bytes::from_static(b"hello")),
            &mut head,
            false,
        );
        assert_eq!(head.fields.get(Known::ETag), Some(&b"W/\"v1\""[..]));
        assert_eq!(head.fields.get(Known::ContentEncoding), Some(&b"zstd"[..]));
        let Body::Bytes(encoded) = body else {
            panic!("a body in memory stays in memory")
        };
        assert_eq!(unzstd(&encoded), b"hello");
    }

    #[test]
    fn wrap_with_brotli_leaves_the_response_untouched() {
        let mut head = response(
            200,
            &[("Content-Type", "text/html"), ("Content-Length", "5")],
        );
        let body = wrap(
            Br,
            GZIP_LEVEL,
            Body::Bytes(Bytes::from_static(b"hello")),
            &mut head,
            false,
        );
        assert_eq!(head.fields.get(Known::ContentLength), Some(&b"5"[..]));
        assert_eq!(head.fields.get(Known::ContentEncoding), None);
        assert!(!head.vary_accept_encoding);
        assert!(matches!(body, Body::Bytes(b) if b == "hello"));
    }

    #[test]
    fn each_coding_gets_its_own_strong_etag() {
        for (encoding, tag) in [(Gzip, "\"v1-gzip\""), (Zstd, "\"v1-zstd\"")] {
            let mut head = response(200, &[("Content-Type", "text/html"), ("ETag", "\"v1\"")]);
            let _ = wrap(
                encoding,
                GZIP_LEVEL,
                Body::Bytes(Bytes::from_static(b"hello")),
                &mut head,
                false,
            );
            assert_eq!(
                head.fields.get(Known::ETag),
                Some(tag.as_bytes()),
                "{encoding:?}"
            );
        }
    }

    #[test]
    fn a_head_shows_the_encoded_fields_without_compressing() {
        let mut head = response(
            200,
            &[
                ("Content-Type", "text/html"),
                ("Content-Length", "2048"),
                ("ETag", "\"abc\""),
                ("Accept-Ranges", "bytes"),
            ],
        );
        let body = wrap(
            Gzip,
            GZIP_LEVEL,
            Body::Bytes(Bytes::from(vec![b'a'; 2048])),
            &mut head,
            true,
        );
        let fields: Vec<(&[u8], &[u8])> = head.fields.live().map(|(n, v, _)| (n, v)).collect();
        assert_eq!(
            fields,
            [
                (&b"content-type"[..], &b"text/html"[..]),
                (b"content-encoding", b"gzip"),
                (b"etag", b"\"abc-gzip\""),
            ]
        );
        assert!(head.vary_accept_encoding);
        assert_eq!(
            body.len(),
            None,
            "no driver may announce the identity length for the gzip representation"
        );
    }

    #[test]
    fn a_revalidation_of_a_compressed_answer_reaches_the_handler_without_the_suffix() {
        let set = EncodingSet::new([Zstd, Gzip]);
        let if_none_match = |accept: &str, tag: &str| {
            let mut req = request("GET", Some(accept));
            req.push_field(b"If-None-Match", tag.as_bytes());
            strip_etag_suffix(set, &mut req);
            let value = req.fields.get(Known::IfNoneMatch).unwrap();
            String::from_utf8(value.to_vec()).unwrap()
        };
        assert_eq!(if_none_match("gzip", "\"v1-gzip\""), "\"v1\"");
        assert_eq!(if_none_match("zstd, gzip", "\"v1-zstd\""), "\"v1\"");
        assert_eq!(
            if_none_match("zstd", "\"v1-gzip\""),
            "\"v1-gzip\"",
            "a gzip tag does not name the zstd representation this request gets"
        );
        assert_eq!(if_none_match("gzip", "W/\"v1-gzip\""), "W/\"v1-gzip\"");
        assert_eq!(if_none_match("gzip", "\"v1\""), "\"v1\"");
        assert_eq!(if_none_match("identity", "\"v1-gzip\""), "\"v1-gzip\"");

        let mut req = request("GET", Some("gzip"));
        req.push_field(b"If-None-Match", b"\"v1-gzip\"");
        strip_etag_suffix(EncodingSet::default(), &mut req);
        assert_eq!(
            req.fields.get(Known::IfNoneMatch),
            Some(&b"\"v1-gzip\""[..]),
            "a route without encode leaves the field alone"
        );
    }

    fn gunzip(data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        flate2::read::GzDecoder::new(data)
            .read_to_end(&mut out)
            .expect("valid gzip, CRC and length included");
        out
    }

    fn unzstd(data: &[u8]) -> Vec<u8> {
        zstd::stream::decode_all(data).expect("valid zstd")
    }

    enum Decoder {
        Zstd(DCtx<'static>, bool),
        Gzip(flate2::Decompress, bool),
    }

    impl Decoder {
        fn new(encoding: Encoding) -> Decoder {
            match encoding {
                Zstd => {
                    let mut dctx = DCtx::create();
                    // RFC 9659: HTTP recipients may refuse windows above 8 MiB.
                    dctx.set_parameter(DParameter::WindowLogMax(23)).unwrap();
                    Decoder::Zstd(dctx, false)
                }
                Gzip => Decoder::Gzip(flate2::Decompress::new_gzip(15), false),
                Br => unreachable!(),
            }
        }

        fn feed(&mut self, chunk: &[u8]) -> Vec<u8> {
            let mut out: Vec<u8> = Vec::with_capacity(chunk.len() * 8 + 1024);
            match self {
                Decoder::Zstd(dctx, ended) => {
                    let mut input = InBuffer::around(chunk);
                    loop {
                        out.reserve(64 * 1024);
                        let mut output = OutBuffer::around(&mut out);
                        let hint = dctx.decompress_stream(&mut output, &mut input).unwrap();
                        let full = output.pos() == output.capacity();
                        *ended = hint == 0;
                        if input.pos() == chunk.len() && !full {
                            return out;
                        }
                    }
                }
                Decoder::Gzip(inflate, ended) => {
                    let mut rest = chunk;
                    loop {
                        out.reserve(64 * 1024);
                        let before = inflate.total_in();
                        let status = inflate
                            .decompress_vec(rest, &mut out, flate2::FlushDecompress::Sync)
                            .unwrap();
                        rest = &rest[(inflate.total_in() - before) as usize..];
                        *ended = status == flate2::Status::StreamEnd;
                        if *ended || (rest.is_empty() && out.len() < out.capacity()) {
                            assert!(rest.is_empty(), "no bytes after the gzip trailer");
                            return out;
                        }
                    }
                }
            }
        }

        fn ended(&self) -> bool {
            match self {
                Decoder::Zstd(_, ended) | Decoder::Gzip(_, ended) => *ended,
            }
        }
    }

    fn event(i: usize) -> Vec<u8> {
        format!("{{\"seq\":{i},\"status\":\"running\",\"host\":\"lab\",\"load\":[0.4,0.3,0.2]}}\n")
            .into_bytes()
    }

    fn flushed(encoder: &mut Encoder, input: &[u8]) -> Bytes {
        encoder.take_in(input).unwrap();
        encoder.flush().unwrap()
    }

    #[test]
    fn every_chunk_of_a_slow_stream_decodes_before_the_next_is_fed() {
        for encoding in [Zstd, Gzip] {
            let mut encoder = take(encoding).unwrap();
            let mut decoder = Decoder::new(encoding);
            let mut wire = Vec::new();
            for i in 0..200 {
                let chunk = flushed(&mut encoder, &event(i));
                assert!(
                    !chunk.is_empty(),
                    "{encoding:?}: event {i} produced no bytes"
                );
                wire.extend_from_slice(&chunk);
                assert_eq!(
                    decoder.feed(&chunk),
                    event(i),
                    "{encoding:?}: event {i} decodes from the bytes sent so far"
                );
            }
            let last = encoder.finish().unwrap();
            assert_eq!(
                decoder.feed(&last),
                b"",
                "{encoding:?}: the end adds no data"
            );
            assert!(
                decoder.ended(),
                "{encoding:?}: the final frame closes the stream"
            );
            wire.extend_from_slice(&last);
            let all: Vec<u8> = (0..200).flat_map(event).collect();
            let decoded = match encoding {
                Zstd => unzstd(&wire),
                _ => gunzip(&wire),
            };
            assert_eq!(decoded, all, "{encoding:?}: the whole stream decodes");
            assert!(
                encoder.take_in(b"late").is_err(),
                "{encoding:?}: a finished stream takes no more input"
            );
        }
    }

    fn text(len: usize, seed: u64) -> Vec<u8> {
        const WORDS: &[&[u8]] = &[
            b"<div class=\"post\">",
            b"</div>",
            b"upstreamer ",
            b"proxy ",
            b"the ",
            b"\n",
            b"<a href=\"/blog/",
            b"\">",
            b"</a>",
            b"nix ",
            b"store ",
            b"0123456789 ",
        ];
        let mut out = Vec::with_capacity(len + 32);
        let mut x = seed;
        while out.len() < len {
            x = x
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            out.extend_from_slice(WORDS[(x >> 33) as usize % WORDS.len()]);
        }
        out.truncate(len);
        out
    }

    #[test]
    fn large_streams_round_trip_through_the_reference_decoders() {
        let input = text(3 << 20, 7);
        for encoding in [Zstd, Gzip] {
            for size in [1, 1000, 16 * 1024, 1 << 20] {
                let source = if size == 1 {
                    &input[..20_000]
                } else {
                    &input[..]
                };
                let mut encoder = take(encoding).unwrap();
                let mut wire = Vec::new();
                for piece in source.chunks(size) {
                    wire.extend_from_slice(&flushed(&mut encoder, piece));
                }
                wire.extend_from_slice(&encoder.finish().unwrap());
                let mut decoder = Decoder::new(encoding);
                assert_eq!(
                    decoder.feed(&wire),
                    source,
                    "{encoding:?}, chunks of {size}"
                );
                assert!(decoder.ended(), "{encoding:?}, chunks of {size}");
                if size >= 16 * 1024 {
                    assert!(
                        wire.len() * 3 < source.len(),
                        "{encoding:?}, chunks of {size}: {} bytes from {}",
                        wire.len(),
                        source.len()
                    );
                }
            }
        }
    }

    #[test]
    fn a_gzip_body_decodes_wherever_its_first_flush_falls() {
        let input = text(300_000, 9);
        for first in [0, 1, 7, 18, usize::MAX] {
            let mut encoder = take(Gzip).unwrap();
            let mut wire = Vec::new();
            for (i, piece) in input.chunks(16 * 1024).enumerate() {
                encoder.take_in(piece).unwrap();
                if i == first {
                    wire.extend_from_slice(&encoder.flush().unwrap());
                    let read = Decoder::new(Gzip).feed(&wire).len();
                    assert_eq!(read, input.len().min((i + 1) * 16 * 1024), "flush {first}");
                }
            }
            wire.extend_from_slice(&encoder.finish().unwrap());
            let mut decoder = Decoder::new(Gzip);
            assert!(decoder.feed(&wire) == input, "flush {first}");
            assert!(decoder.ended(), "flush {first}");
        }
    }

    #[test]
    fn a_higher_gzip_level_makes_a_smaller_body() {
        let input = text(100_000, 3);
        let sizes = |flushed: bool| {
            [1, 5, 9].map(|level| {
                let mut encoder = Encoder::take(Gzip, level, true).unwrap();
                let mut wire = Vec::new();
                encoder.take_in(&input[..50_000]).unwrap();
                if flushed {
                    wire.extend_from_slice(&encoder.flush().unwrap());
                }
                encoder.take_in(&input[50_000..]).unwrap();
                wire.extend_from_slice(&encoder.finish().unwrap());
                let mut decoder = Decoder::new(Gzip);
                assert!(decoder.feed(&wire) == input, "level {level}");
                assert!(decoder.ended(), "level {level}");
                wire.len()
            })
        };
        for flushed in [false, true] {
            let first = sizes(flushed);
            assert!(first[0] > first[1] && first[1] > first[2], "{first:?}");
            assert_eq!(sizes(flushed), first, "a used compressor keeps no level");
        }
    }

    #[tokio::test]
    async fn a_page_that_is_all_there_makes_one_chunk() {
        use crate::runtime::testing;
        let core = testing::core(&testing::generation(1, &[]));
        for encoding in [Zstd, Gzip] {
            let page = text(100_000, 5);
            let encoder = take(encoding).unwrap();
            let mut body = Body::Encoded(Box::new(EncodedBody {
                inner: Body::Cached(Bytes::from(page.clone())),
                encoder,
            }));
            let chunk = body.next_chunk(&core).await.unwrap().unwrap();
            assert!(body.is_over(), "{encoding:?}");
            let mut decoder = Decoder::new(encoding);
            assert!(decoder.feed(&chunk) == page, "{encoding:?}");
            assert!(decoder.ended(), "{encoding:?}");
            assert!(body.next_chunk(&core).await.unwrap().is_none());
        }
    }

    #[test]
    fn zstd_window_fits_the_http_decoder_limit() {
        let input = text(24 << 20, 3);
        let mut encoder = take(Zstd).unwrap();
        let mut decoder = Decoder::new(Zstd);
        let mut decoded = 0;
        for piece in input.chunks(256 * 1024) {
            decoded += decoder.feed(&flushed(&mut encoder, piece)).len();
        }
        decoded += decoder.feed(&encoder.finish().unwrap()).len();
        assert_eq!(decoded, input.len());
        assert!(decoder.ended());
    }

    #[test]
    fn whole_bodies_are_single_complete_streams() {
        for encoding in [Zstd, Gzip] {
            for input in [&b""[..], b"x", &text(100_000, 1)] {
                let encoded = take(encoding).unwrap().whole(input).unwrap();
                let mut decoder = Decoder::new(encoding);
                assert_eq!(
                    decoder.feed(&encoded),
                    input,
                    "{encoding:?}, {} bytes",
                    input.len()
                );
                assert!(decoder.ended(), "{encoding:?}, {} bytes", input.len());
            }
        }
    }

    #[test]
    fn compressors_in_use_are_bounded_per_core() {
        for (encoding, most) in [(Zstd, LIVE_ZSTD), (Gzip, LIVE_GZIP)] {
            let mut live: Vec<Encoder> = (0..most)
                .map(|i| take(encoding).unwrap_or_else(|| panic!("{encoding:?} {i}")))
                .collect();
            assert!(take(encoding).is_none(), "{encoding:?}");
            drop(stream(encoding, GZIP_LEVEL, Body::Empty).expect("a compressor"));
            assert!(take(encoding).is_none(), "{encoding:?}");

            let streamed = || {
                Body::Encoded(Box::new(EncodedBody {
                    inner: Body::Empty,
                    encoder: Encoder {
                        codec: Codec::Finished,
                        out: BytesMut::new(),
                        held: false,
                        unflushed: 0,
                    },
                }))
            };
            let mut head = html();
            let _as_it_was = wrap(encoding, GZIP_LEVEL, streamed(), &mut head, false);
            let names: Vec<&[u8]> = head.fields.live().map(|(name, ..)| name).collect();
            assert_eq!(
                names,
                [b"content-type"],
                "{encoding:?}: the head is as it was"
            );
            let in_memory = Body::Bytes(Bytes::from(text(4096, 1)));
            let _compressed = wrap(encoding, GZIP_LEVEL, in_memory, &mut head, false);
            assert_eq!(
                head.fields.get(Known::ContentEncoding),
                Some(encoding.token()),
                "{encoding:?}"
            );

            live.pop();
            let after_a_drop = take(encoding).expect("a dropped one makes room");
            assert!(take(encoding).is_none(), "{encoding:?}");
            let mut ended = live.pop().unwrap();
            ended.finish().unwrap();
            let after_an_end = take(encoding).expect("a finished one makes room");
            drop((live, ended, after_a_drop, after_an_end));
            let all: Vec<Encoder> = (0..=most).filter_map(|_| take(encoding)).collect();
            assert_eq!(
                all.len(),
                most,
                "{encoding:?}: every compressor was released"
            );
        }
    }

    #[test]
    fn a_reused_compressor_starts_a_fresh_stream() {
        for encoding in [Zstd, Gzip] {
            let mut abandoned = take(encoding).unwrap();
            abandoned.take_in(&text(50_000, 9)).unwrap();
            drop(abandoned);
            let finished = take(encoding).unwrap().whole(&text(5000, 4)).unwrap();
            assert!(!finished.is_empty());
            for round in 0..3 {
                let mut encoder = take(encoding).unwrap();
                let mut decoder = Decoder::new(encoding);
                for i in 0..5 {
                    let chunk = flushed(&mut encoder, &event(i));
                    assert_eq!(
                        decoder.feed(&chunk),
                        event(i),
                        "{encoding:?}, round {round}"
                    );
                }
                decoder.feed(&encoder.finish().unwrap());
                assert!(decoder.ended(), "{encoding:?}, round {round}");
            }
        }
    }

    #[test]
    fn compressible_types() {
        for t in [
            "text/html; charset=utf-8",
            "Text/CSS",
            "application/json",
            "application/rss+xml",
            "application/manifest+json",
            "image/svg+xml",
            "application/wasm",
            "font/ttf",
        ] {
            assert!(compressible(t.as_bytes()), "{t}");
        }
        for t in [
            "text/event-stream",
            "image/png",
            "font/woff2",
            "application/octet-stream",
            "application/zip",
            "",
            "text",
        ] {
            assert!(!compressible(t.as_bytes()), "{t}");
        }
    }
}
