//! Protocol-neutral message heads. h1 parses into them, h2/h3 convert into them, the router and
//! the proxy read and edit them, and the h1 encoder serialises them.
//!
//! A head owns one byte buffer holding everything it refers to (start line pieces, the
//! decoded path, header names and values) plus a small table of spans into it. The buffer is a
//! `Vec<u8>` recycled with its [`crate::exchange::Exchange`], so filling a head allocates
//! nothing once a connection has served its first request, and no refcount is touched.
//!
//! Header lookups the proxy does itself (Host, Connection, Content-Length, ...) go through a
//! [`Known`] tag assigned once when a field is added, never through string comparison.
//!
//! Building a request head, for every producer (h1 codec, h2/h3 adapters, tests):
//! [`RequestHead::clear`], [`RequestHead::set_line`], [`RequestHead::push_field`] per field,
//! then [`RequestHead::set_host`].

use smallvec::SmallVec;
use std::ops::Range;

/// Byte range into the owning head's buffer. Heads are capped well below 4 GiB, so `u32`
/// suffices.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Span {
    pub start: u32,
    pub end: u32,
}

impl Span {
    fn new(start: usize, end: usize) -> Span {
        Span {
            start: start as u32,
            end: end as u32,
        }
    }
    pub fn len(self) -> usize {
        (self.end - self.start) as usize
    }
    pub fn is_empty(self) -> bool {
        self.start == self.end
    }
    pub fn get(self, buf: &[u8]) -> &[u8] {
        &buf[self.start as usize..self.end as usize]
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Method {
    Get,
    Head,
    Post,
    Put,
    Delete,
    Options,
    Patch,
    Connect,
    Trace,
    /// Any other token; its bytes are in the head buffer, see [`RequestHead::method_bytes`].
    Other,
}

impl Method {
    /// Methods are case-sensitive (RFC 9110 §9.1): `get` is an `Other` method.
    pub fn from_bytes(token: &[u8]) -> Method {
        match token {
            b"GET" => Method::Get,
            b"HEAD" => Method::Head,
            b"POST" => Method::Post,
            b"PUT" => Method::Put,
            b"DELETE" => Method::Delete,
            b"OPTIONS" => Method::Options,
            b"PATCH" => Method::Patch,
            b"CONNECT" => Method::Connect,
            b"TRACE" => Method::Trace,
            _ => Method::Other,
        }
    }

    /// Safe to replay on a fresh upstream connection when a pooled one failed before any byte
    /// of the response arrived.
    pub fn idempotent(self) -> bool {
        matches!(
            self,
            Method::Get
                | Method::Head
                | Method::Options
                | Method::Put
                | Method::Delete
                | Method::Trace
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Version {
    Http10,
    Http11,
    H2,
    H3,
}

/// A status code known to be in 100..=999 (validated where it is created).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) struct Status(u16);

impl Status {
    pub const CONTINUE: Status = Status(100);
    pub const SWITCHING_PROTOCOLS: Status = Status(101);
    pub const EARLY_HINTS: Status = Status(103);
    pub const OK: Status = Status(200);
    pub const NO_CONTENT: Status = Status(204);
    pub const PARTIAL_CONTENT: Status = Status(206);
    pub const MOVED_PERMANENTLY: Status = Status(301);
    pub const FOUND: Status = Status(302);
    pub const NOT_MODIFIED: Status = Status(304);
    pub const PERMANENT_REDIRECT: Status = Status(308);
    pub const BAD_REQUEST: Status = Status(400);
    pub const UNAUTHORIZED: Status = Status(401);
    pub const NOT_FOUND: Status = Status(404);
    pub const PRECONDITION_FAILED: Status = Status(412);
    pub const CONTENT_TOO_LARGE: Status = Status(413);
    pub const URI_TOO_LONG: Status = Status(414);
    pub const RANGE_NOT_SATISFIABLE: Status = Status(416);
    pub const EXPECTATION_FAILED: Status = Status(417);
    pub const MISDIRECTED: Status = Status(421);
    pub const TOO_MANY_REQUESTS: Status = Status(429);
    pub const HEADER_FIELDS_TOO_LARGE: Status = Status(431);
    pub const INTERNAL_SERVER_ERROR: Status = Status(500);
    pub const NOT_IMPLEMENTED: Status = Status(501);
    pub const BAD_GATEWAY: Status = Status(502);
    pub const SERVICE_UNAVAILABLE: Status = Status(503);
    pub const GATEWAY_TIMEOUT: Status = Status(504);
    pub const HTTP_VERSION_NOT_SUPPORTED: Status = Status(505);

    pub fn new(code: u16) -> Option<Status> {
        (100..=999).contains(&code).then_some(Status(code))
    }
    pub fn code(self) -> u16 {
        self.0
    }
    /// Reason phrase for `{err.status_text}` and the h1 status line; `""` for unknown codes.
    pub fn text(self) -> &'static str {
        match self.0 {
            100 => "Continue",
            101 => "Switching Protocols",
            103 => "Early Hints",
            200 => "OK",
            201 => "Created",
            202 => "Accepted",
            203 => "Non-Authoritative Information",
            204 => "No Content",
            205 => "Reset Content",
            206 => "Partial Content",
            207 => "Multi-Status",
            300 => "Multiple Choices",
            301 => "Moved Permanently",
            302 => "Found",
            303 => "See Other",
            304 => "Not Modified",
            307 => "Temporary Redirect",
            308 => "Permanent Redirect",
            400 => "Bad Request",
            401 => "Unauthorized",
            402 => "Payment Required",
            403 => "Forbidden",
            404 => "Not Found",
            405 => "Method Not Allowed",
            406 => "Not Acceptable",
            407 => "Proxy Authentication Required",
            408 => "Request Timeout",
            409 => "Conflict",
            410 => "Gone",
            411 => "Length Required",
            412 => "Precondition Failed",
            413 => "Content Too Large",
            414 => "URI Too Long",
            415 => "Unsupported Media Type",
            416 => "Range Not Satisfiable",
            417 => "Expectation Failed",
            421 => "Misdirected Request",
            422 => "Unprocessable Content",
            425 => "Too Early",
            426 => "Upgrade Required",
            428 => "Precondition Required",
            429 => "Too Many Requests",
            431 => "Request Header Fields Too Large",
            451 => "Unavailable For Legal Reasons",
            500 => "Internal Server Error",
            501 => "Not Implemented",
            502 => "Bad Gateway",
            503 => "Service Unavailable",
            504 => "Gateway Timeout",
            505 => "HTTP Version Not Supported",
            _ => "",
        }
    }
    pub fn is_error(self) -> bool {
        self.0 >= 400
    }
    /// 1xx, 204 and 304 never carry a body (RFC 9110 §6.4.1).
    pub fn has_body(self) -> bool {
        !(self.0 < 200 || self.0 == 204 || self.0 == 304)
    }
}

/// Headers the proxy interprets. Assigned when a field is added, from its lowercase name;
/// everything else is `Other`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum Known {
    Host,
    Connection,
    ContentLength,
    TransferEncoding,
    Upgrade,
    Te,
    Trailer,
    KeepAlive,
    ProxyConnection,
    Expect,
    MaxForwards,
    AcceptEncoding,
    IfMatch,
    IfNoneMatch,
    IfModifiedSince,
    IfUnmodifiedSince,
    IfRange,
    Range,
    Authorization,
    Cookie,
    ContentType,
    ContentEncoding,
    CacheControl,
    Vary,
    ETag,
    LastModified,
    Date,
    Server,
    AltSvc,
    StrictTransportSecurity,
    XForwardedFor,
    XForwardedProto,
    XForwardedHost,
    Other,
}

impl Known {
    /// The tag of a lowercase field name.
    pub const fn from_lowercase(name: &[u8]) -> Known {
        match name {
            b"host" => Known::Host,
            b"connection" => Known::Connection,
            b"content-length" => Known::ContentLength,
            b"transfer-encoding" => Known::TransferEncoding,
            b"upgrade" => Known::Upgrade,
            b"te" => Known::Te,
            b"trailer" => Known::Trailer,
            b"keep-alive" => Known::KeepAlive,
            b"proxy-connection" => Known::ProxyConnection,
            b"expect" => Known::Expect,
            b"max-forwards" => Known::MaxForwards,
            b"accept-encoding" => Known::AcceptEncoding,
            b"if-match" => Known::IfMatch,
            b"if-none-match" => Known::IfNoneMatch,
            b"if-modified-since" => Known::IfModifiedSince,
            b"if-unmodified-since" => Known::IfUnmodifiedSince,
            b"if-range" => Known::IfRange,
            b"range" => Known::Range,
            b"authorization" => Known::Authorization,
            b"cookie" => Known::Cookie,
            b"content-type" => Known::ContentType,
            b"content-encoding" => Known::ContentEncoding,
            b"cache-control" => Known::CacheControl,
            b"vary" => Known::Vary,
            b"etag" => Known::ETag,
            b"last-modified" => Known::LastModified,
            b"date" => Known::Date,
            b"server" => Known::Server,
            b"alt-svc" => Known::AltSvc,
            b"strict-transport-security" => Known::StrictTransportSecurity,
            b"x-forwarded-for" => Known::XForwardedFor,
            b"x-forwarded-proto" => Known::XForwardedProto,
            b"x-forwarded-host" => Known::XForwardedHost,
            _ => Known::Other,
        }
    }

    /// The tag of a name in any case. Only for short tokens such as `Connection` options; field
    /// names are lowercased once when the field is added and tagged with [`Known::from_lowercase`].
    fn from_lowercase_ci(name: &[u8]) -> Known {
        let mut lower = [0u8; 24];
        match lower.get_mut(..name.len()) {
            Some(l) => {
                l.copy_from_slice(name);
                l.make_ascii_lowercase();
                Known::from_lowercase(l)
            }
            None => Known::Other,
        }
    }

    /// The lowercase name; empty for `Other`.
    pub fn name(self) -> &'static [u8] {
        match self {
            Known::Host => b"host",
            Known::Connection => b"connection",
            Known::ContentLength => b"content-length",
            Known::TransferEncoding => b"transfer-encoding",
            Known::Upgrade => b"upgrade",
            Known::Te => b"te",
            Known::Trailer => b"trailer",
            Known::KeepAlive => b"keep-alive",
            Known::ProxyConnection => b"proxy-connection",
            Known::Expect => b"expect",
            Known::MaxForwards => b"max-forwards",
            Known::AcceptEncoding => b"accept-encoding",
            Known::IfMatch => b"if-match",
            Known::IfNoneMatch => b"if-none-match",
            Known::IfModifiedSince => b"if-modified-since",
            Known::IfUnmodifiedSince => b"if-unmodified-since",
            Known::IfRange => b"if-range",
            Known::Range => b"range",
            Known::Authorization => b"authorization",
            Known::Cookie => b"cookie",
            Known::ContentType => b"content-type",
            Known::ContentEncoding => b"content-encoding",
            Known::CacheControl => b"cache-control",
            Known::Vary => b"vary",
            Known::ETag => b"etag",
            Known::LastModified => b"last-modified",
            Known::Date => b"date",
            Known::Server => b"server",
            Known::AltSvc => b"alt-svc",
            Known::StrictTransportSecurity => b"strict-transport-security",
            Known::XForwardedFor => b"x-forwarded-for",
            Known::XForwardedProto => b"x-forwarded-proto",
            Known::XForwardedHost => b"x-forwarded-host",
            Known::Other => b"",
        }
    }

    /// Hop-by-hop: never forwarded, whatever the config says. These are the fields RFC 9110
    /// §7.6.1 has an intermediary remove; Trailer is not one of them (§6.6.2).
    pub fn hop_by_hop(self) -> bool {
        matches!(
            self,
            Known::Connection
                | Known::TransferEncoding
                | Known::Upgrade
                | Known::Te
                | Known::KeepAlive
                | Known::ProxyConnection
        )
    }

    /// Framing headers the config may not set (the codec owns them).
    pub fn framing(self) -> bool {
        matches!(
            self,
            Known::ContentLength
                | Known::TransferEncoding
                | Known::Connection
                | Known::ContentEncoding
        )
    }
}

/// Whether `value` is an RFC 3986 authority without userinfo: a host (reg-name or IP literal)
/// and at most a `:` with a number, or with nothing, after it. The host picks the site, and an
/// origin that reads the whole value must find no other host in it.
pub(crate) fn is_authority(value: &[u8]) -> bool {
    let named = |b: &u8| REG_NAME[usize::from(*b)];
    let end = value.iter().position(|b| !named(b)).unwrap_or(value.len());
    match &value[end..] {
        [] => true,
        [b':', port @ ..] => port.iter().all(u8::is_ascii_digit),
        [b'[', ..] if end == 0 => {
            let (host, port) = split_port(value);
            matches!(host, [b'[', ip @ .., b']'] if ip.iter().all(|b| named(b) || *b == b':'))
                && matches!(port, [] | [b':', ..])
                && port.iter().skip(1).all(u8::is_ascii_digit)
        }
        _ => false,
    }
}

/// The host of an authority, IPv6 brackets kept, and what follows it: the port with its `:`.
pub(crate) fn split_port(authority: &[u8]) -> (&[u8], &[u8]) {
    let end = match authority.first() {
        Some(b'[') => authority.iter().position(|&b| b == b']').map(|i| i + 1),
        _ => authority.iter().position(|&b| b == b':'),
    };
    authority.split_at(end.unwrap_or(authority.len()))
}

/// RFC 9110 `tchar`.
pub(crate) fn is_tchar(b: u8) -> bool {
    TCHAR[usize::from(b)]
}

const REG_NAME: [bool; 256] = alphanumeric_and(b"-._~!$&'()*+,;=%");
const TCHAR: [bool; 256] = alphanumeric_and(b"!#$%&'*+-.^_`|~");

/// A byte class as a table: a lookup per byte, where testing membership in `extra` would
/// search it.
const fn alphanumeric_and(extra: &[u8]) -> [bool; 256] {
    let mut table = [false; 256];
    let mut b = 0;
    while b < 256 {
        table[b] = (b as u8).is_ascii_alphanumeric();
        b += 1;
    }
    let mut i = 0;
    while i < extra.len() {
        table[extra[i] as usize] = true;
        i += 1;
    }
    table
}

/// A validated, lowercased header name with its tag. Built by the compiler from config names;
/// `name` is ASCII lowercase tchar only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct HeaderName {
    pub name: Box<[u8]>,
    pub tag: Known,
}

impl HeaderName {
    /// `None` when `name` is empty or holds a byte that is not a token character.
    pub fn new(name: &str) -> Option<HeaderName> {
        let bytes = name.as_bytes();
        if bytes.is_empty() || !bytes.iter().all(|&b| is_tchar(b)) {
            return None;
        }
        let lower: Box<[u8]> = bytes.to_ascii_lowercase().into();
        let tag = Known::from_lowercase(&lower);
        Some(HeaderName { name: lower, tag })
    }

    fn matches(&self, field: &Field, buf: &[u8]) -> bool {
        match self.tag {
            Known::Other => field.tag == Known::Other && field.name.get(buf) == &*self.name,
            tag => field.tag == tag,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Field {
    pub name: Span,
    pub value: Span,
    pub tag: Known,
    /// Cleared instead of shifting the table when a field is removed.
    pub live: bool,
    /// The value holds no CR, LF or NUL: it came from a parser that refuses them, or the proxy
    /// wrote it from bytes of its own. Edits never change a value in place, so such a field
    /// needs no second look before it is written on a field line.
    pub clean: bool,
    /// What the key of a cached step has of it ([`Fields::told`]).
    told: Told,
}

/// Whether a `requestHeaders` op of the config gave a field its value, and what of it is part of
/// the key of a cached step.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Told {
    No,
    Value,
    /// The op's template, whose length and bytes follow the field's line in the buffer.
    Source,
}

impl Field {
    /// The field's line in its buffer, `name: value\r\n`: every field is stored that way.
    pub fn line(&self) -> Range<usize> {
        self.name.start as usize..self.value.end as usize + 2
    }
}

/// The header block of one head: an append-only byte buffer and a field table into it.
/// Edits append (set) or clear `live` (remove); nothing is moved, so spans stay valid.
/// Names are stored lowercase; values with surrounding spaces and tabs trimmed.
///
/// Each field is stored as the HTTP/1.1 field line it is written as, `name: value\r\n`, with
/// its spans on the name and the value, so fields that follow each other in the buffer go out
/// in one copy.
#[derive(Clone, Debug, Default)]
pub(crate) struct Fields {
    pub buf: Vec<u8>,
    pub table: Vec<Field>,
    /// One bit per [`Known`] tag a field of the table has had, live or not: a lookup of a tag
    /// whose bit is clear needs no walk of the table.
    tags: u64,
}

const _: () = assert!(
    (Known::Other as u8) < 64,
    "every tag has a bit of `Fields::tags`"
);

fn bit(tag: Known) -> u64 {
    1 << tag as u8
}

/// What [`Fields::rollback`] restores: the table and buffer lengths, and which fields were
/// live, one bit each.
pub(crate) struct Checkpoint {
    table: usize,
    buf: usize,
    live: SmallVec<u64, 4>,
}

fn trim_ows(v: &[u8]) -> &[u8] {
    let start = v
        .iter()
        .position(|&b| b != b' ' && b != b'\t')
        .unwrap_or(v.len());
    let end = v
        .iter()
        .rposition(|&b| b != b' ' && b != b'\t')
        .map_or(start, |i| i + 1);
    &v[start..end]
}

/// Appends `bytes` after their length.
fn frame(bytes: &[u8], out: &mut Vec<u8>) {
    out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(bytes);
}

/// Whether origins that trust the proxy in front of them read a part of the URL, or the method,
/// from the field `name`, lowercase. No browser sends one, load balancers do, and a client can:
/// the redirect that an origin builds from its `X-Forwarded-Port` is not for the others. Every
/// byte that is no letter or digit counts as a `-`, since CGI, WSGI and PHP fold them into one.
/// The first byte and the length settle nearly all names.
pub(crate) fn steers(name: &[u8]) -> bool {
    const NAMES: [&[u8]; 12] = [
        b"x-forwarded-port",
        b"x-forwarded-prefix",
        b"x-forwarded-scheme",
        b"x-forwarded-ssl",
        b"x-forwarded-server",
        b"x-original-url",
        b"x-rewrite-url",
        b"x-original-host",
        b"x-host",
        b"x-http-method-override",
        // The proxy writes these itself; what is left are other spellings.
        b"x-forwarded-host",
        b"x-forwarded-proto",
    ];
    /// Bit `n` set: some name is `n` bytes long.
    const LENGTHS: u32 = {
        let (mut lengths, mut i) = (0, 0);
        while i < NAMES.len() {
            lengths |= 1 << NAMES[i].len();
            i += 1;
        }
        lengths
    };
    if name.first() != Some(&b'x') || name.len() >= 32 || LENGTHS & 1 << name.len() == 0 {
        return false;
    }
    let same = |a: &u8, b: &u8| a == b || *b == b'-' && !a.is_ascii_alphanumeric();
    NAMES
        .iter()
        .any(|n| n.len() == name.len() && name.iter().zip(*n).all(|(a, b)| same(a, b)))
}

impl Fields {
    pub fn clear(&mut self) {
        self.buf.clear();
        self.table.clear();
        self.tags = 0;
    }

    fn add(&mut self, name: Span, value: Span, tag: Known, clean: bool) {
        self.tags |= bit(tag);
        self.table.push(Field {
            name,
            value,
            tag,
            live: true,
            clean,
            told: Told::No,
        });
    }

    /// Whether a field tagged `tag` may be in the table: `false` means none is.
    fn may_have(&self, tag: Known) -> bool {
        self.tags & bit(tag) != 0
    }

    /// Marks every field so far as parsed: its value holds no CR, LF or NUL.
    pub fn mark_parsed(&mut self) {
        for f in &mut self.table {
            f.clean = true;
        }
    }

    /// Bytes the buffer and the table keep allocated.
    pub fn retained(&self) -> usize {
        self.buf.capacity() + self.table.capacity() * size_of::<Field>()
    }

    fn copy(&mut self, bytes: &[u8]) -> Span {
        let start = self.buf.len();
        self.buf.extend_from_slice(bytes);
        Span::new(start, self.buf.len())
    }

    /// Appends the field line `name: value\r\n`, `name` already lowercase, and its entry.
    fn line(&mut self, name: &[u8], tag: Known, value: &[u8], clean: bool) {
        let (name, value) = write_line(&mut self.buf, name, value);
        self.add(name, value, tag, clean);
    }

    /// Appends a field the proxy writes from bytes of its own, which hold no CR, LF or NUL:
    /// `name` lowercase and tagged `tag`.
    pub fn append_own(&mut self, name: &[u8], tag: Known, value: &[u8]) {
        debug_assert!(
            !value.iter().any(|&b| matches!(b, b'\r' | b'\n' | 0)),
            "a value of the proxy's own fits on a field line"
        );
        self.line(name, tag, value, true);
    }

    /// Appends a field named `name` (lowercase, tagged `tag`) whose value `write` appends to
    /// the buffer, and returns where the value lies. `clean`: the value holds no CR, LF or NUL.
    pub fn append_with(
        &mut self,
        name: &[u8],
        tag: Known,
        clean: bool,
        write: impl FnOnce(&mut Vec<u8>),
    ) -> Span {
        let name = self.copy(name);
        self.buf.extend_from_slice(b": ");
        let start = self.buf.len();
        write(&mut self.buf);
        let value = Span::new(start, self.buf.len());
        self.buf.extend_from_slice(b"\r\n");
        self.add(name, value, tag, clean);
        value
    }

    /// Appends a field named `name` (lowercase, tagged `tag`) whose value is a copy of the
    /// buffer's bytes at `value`, such as another field's value.
    pub fn append_copy(&mut self, name: &[u8], tag: Known, value: Span, clean: bool) {
        self.append_with(name, tag, clean, |buf| {
            buf.extend_from_within(value.start as usize..value.end as usize);
        });
    }

    /// Appends the field lines `lines`, copied out of [`Fields::buf`] once, whose names and
    /// values have these lengths. Their values hold no CR, LF or NUL.
    pub fn append_lines(&mut self, lines: &[u8], lengths: impl Iterator<Item = (u32, u32)>) {
        let mut at = self.buf.len();
        self.buf.extend_from_slice(lines);
        for (name, value) in lengths {
            let name = Span::new(at, at + name as usize);
            let value_at = name.end as usize + 2;
            let value = Span::new(value_at, value_at + value as usize);
            at = value.end as usize + 2;
            self.add(
                name,
                value,
                Known::from_lowercase(name.get(&self.buf)),
                true,
            );
        }
    }

    /// Appends the fields of a received HTTP/1.1 field block: `block` holds their lines, and
    /// `fields` gives each one's name and value as slices of `block`, from a parser that refuses
    /// CR, LF and NUL in values and trims the whitespace around them. The block is copied once
    /// and each name lowercased in place; a field whose line is not `name: value\r\n` exactly
    /// is written again that way after the block.
    pub fn push_block<'b>(
        &mut self,
        block: &'b [u8],
        fields: impl Iterator<Item = (&'b [u8], &'b [u8])>,
    ) {
        let base = self.buf.len();
        self.buf.extend_from_slice(block);
        let at = |part: &[u8]| {
            let offset = (part.as_ptr() as usize).checked_sub(block.as_ptr() as usize)?;
            (offset + part.len() <= block.len()).then_some(base + offset)
        };
        for (name, value) in fields {
            let (Some(n), Some(v)) = (at(name), at(value)) else {
                self.push(name, value);
                self.table.last_mut().expect("just pushed").clean = true;
                continue;
            };
            let name = Span::new(n, n + name.len());
            let value = Span::new(v, v + value.len());
            let lower = &mut self.buf[n..name.end as usize];
            lower.make_ascii_lowercase();
            let tag = Known::from_lowercase(lower);
            let line = name.end as usize + 2 == v
                && self.buf[name.end as usize..v] == *b": "
                && self.buf.get(value.end as usize..value.end as usize + 2) == Some(b"\r\n");
            if line {
                self.add(name, value, tag, true);
            } else {
                self.buf.reserve(name.len() + value.len() + 4);
                let start = self.buf.len();
                self.buf.extend_from_within(n..name.end as usize);
                let name = Span::new(start, self.buf.len());
                self.buf.extend_from_slice(b": ");
                let start = self.buf.len();
                self.buf.extend_from_within(v..value.end as usize);
                let value = Span::new(start, self.buf.len());
                self.buf.extend_from_slice(b"\r\n");
                self.add(name, value, tag, true);
            }
        }
    }

    /// Appends a field whose name is lowercase already, tagged `tag`, as HTTP/2 and HTTP/3
    /// carry them. `clean`: the value holds no CR, LF or NUL.
    pub fn push_lowercase(&mut self, name: &[u8], tag: Known, value: &[u8], clean: bool) {
        debug_assert!(!name.iter().any(u8::is_ascii_uppercase), "a lowercase name");
        debug_assert_eq!(tag, Known::from_lowercase(name), "the name's tag");
        self.line(name, tag, trim_ows(value), clean);
    }

    /// Appends a field with a wire name of any case (lowercased here) and tags it.
    pub fn push(&mut self, name: &[u8], value: &[u8]) {
        let (name, value) = write_line(&mut self.buf, name, trim_ows(value));
        let lower = &mut self.buf[name.start as usize..name.end as usize];
        lower.make_ascii_lowercase();
        let tag = Known::from_lowercase(lower);
        self.add(name, value, tag, false);
    }

    /// First live field with this tag.
    pub fn get(&self, tag: Known) -> Option<&[u8]> {
        debug_assert!(tag != Known::Other, "look up other fields by name");
        if !self.may_have(tag) {
            return None;
        }
        self.table
            .iter()
            .find(|f| f.live && f.tag == tag)
            .map(|f| f.value.get(&self.buf))
    }

    /// Values of every live field with this tag.
    pub fn values_known(&self, tag: Known) -> impl Iterator<Item = &[u8]> + '_ {
        debug_assert!(tag != Known::Other, "look up other fields by name");
        let table = match self.may_have(tag) {
            true => &self.table[..],
            false => &[],
        };
        table
            .iter()
            .filter(move |f| f.live && f.tag == tag)
            .map(|f| f.value.get(&self.buf))
    }

    /// Values of every live field with this name, for `{header.X}` and header matchers.
    pub fn values<'a>(&'a self, name: &'a HeaderName) -> impl Iterator<Item = &'a [u8]> + 'a {
        self.table
            .iter()
            .filter(move |f| f.live && name.matches(f, &self.buf))
            .map(|f| f.value.get(&self.buf))
    }

    /// [`Fields::values`] for a lowercase name that is not a [`HeaderName`].
    pub fn values_named<'a>(&'a self, name: &'a [u8]) -> impl Iterator<Item = &'a [u8]> + 'a {
        let tag = Known::from_lowercase(name);
        self.table
            .iter()
            .filter(move |f| {
                let same = || tag != Known::Other || f.name.get(&self.buf) == name;
                f.live && f.tag == tag && same()
            })
            .map(|f| f.value.get(&self.buf))
    }

    pub fn remove(&mut self, name: &HeaderName) {
        if name.tag != Known::Other && !self.may_have(name.tag) {
            return;
        }
        let buf = &self.buf;
        for f in self
            .table
            .iter_mut()
            .filter(|f| f.live && name.matches(f, buf))
        {
            f.live = false;
        }
    }

    pub fn remove_known(&mut self, tag: Known) {
        debug_assert!(tag != Known::Other, "remove other fields by name");
        if !self.may_have(tag) {
            return;
        }
        for f in self.table.iter_mut().filter(|f| f.live && f.tag == tag) {
            f.live = false;
        }
    }

    /// Replaces every field of this name with one field holding `value`.
    pub fn set(&mut self, name: &HeaderName, value: &[u8]) {
        self.remove(name);
        self.append(name, value);
    }

    /// Notes that the field added last has its value from the config. Other fields of its name
    /// are not marked: whoever adds several calls this after each.
    ///
    /// `source` stands for the value where that is only the client's address and constant text:
    /// a key with the address in it would keep a copy for each client, and one with nothing
    /// would give what an origin says to such a request to those it says something else.
    pub fn mark_told(&mut self, source: Option<&[u8]>) {
        let Some(field) = self.table.last_mut() else {
            return;
        };
        debug_assert_eq!(field.line().end, self.buf.len(), "the field added last");
        field.told = match source {
            None => Told::Value,
            Some(source) => {
                self.buf
                    .extend_from_slice(&(source.len() as u32).to_le_bytes());
                self.buf.extend_from_slice(source);
                Told::Source
            }
        };
    }

    /// Whether a field with this tag is as the client sent it.
    pub fn has_own(&self, tag: Known) -> bool {
        let own = |f: &Field| f.live && f.tag == tag && f.told == Told::No;
        self.tags & bit(tag) != 0 && self.table.iter().any(own)
    }

    /// Appends to `out` the live fields whose value the config gave: how many there are, then for
    /// each whether its value or its template follows, and the name and that after their lengths.
    pub fn told(&self, out: &mut Vec<u8>) {
        let told = || self.table.iter().filter(|f| f.live && f.told != Told::No);
        out.extend_from_slice(&(told().count() as u32).to_le_bytes());
        for f in told() {
            out.push(f.told as u8);
            frame(f.name.get(&self.buf), out);
            match f.told {
                Told::Source => {
                    let rest = &self.buf[f.line().end..];
                    let len = rest
                        .first_chunk()
                        .map_or(0, |&len| u32::from_le_bytes(len) as usize);
                    out.extend_from_slice(&rest[..(4 + len).min(rest.len())]);
                }
                _ => frame(f.value.get(&self.buf), out),
            }
        }
    }

    /// Appends to `out` the name and value of each field that names the URL as a proxy in front
    /// saw it ([`steers`]), each after its length and with a 1 before them, and a 0 at the end.
    pub fn steering(&self, out: &mut Vec<u8>) {
        let other = self
            .table
            .iter()
            .filter(|f| f.live && f.tag == Known::Other);
        for f in other.filter(|f| steers(f.name.get(&self.buf))) {
            out.push(1);
            frame(f.name.get(&self.buf), out);
            frame(f.value.get(&self.buf), out);
        }
        out.push(0);
    }

    pub fn set_known(&mut self, tag: Known, value: &[u8]) {
        self.remove_known(tag);
        self.append_known(tag, value);
    }

    pub fn append(&mut self, name: &HeaderName, value: &[u8]) {
        self.line(&name.name, name.tag, value, false);
    }

    pub fn append_known(&mut self, tag: Known, value: &[u8]) {
        debug_assert!(tag != Known::Other, "append other fields by name");
        self.line(tag.name(), tag, value, false);
    }

    /// Every live field in order: (lowercase name, value, tag).
    pub fn live(&self) -> impl Iterator<Item = (&[u8], &[u8], Known)> + '_ {
        self.table
            .iter()
            .filter(|f| f.live)
            .map(|f| (f.name.get(&self.buf), f.value.get(&self.buf), f.tag))
    }

    /// The lines of the live fields whose value can go on a field line, without CR, LF or
    /// NUL, as ranges of [`Fields::buf`], with their tags.
    pub fn lines(&self) -> impl Iterator<Item = (Range<usize>, Known)> + '_ {
        self.table.iter().filter_map(|f| {
            let fits =
                f.clean || memchr::memchr3(b'\r', b'\n', 0, f.value.get(&self.buf)).is_none();
            (f.live && fits).then(|| (f.line(), f.tag))
        })
    }

    /// The fields as they are now, for [`Fields::rollback`].
    pub fn checkpoint(&self) -> Checkpoint {
        let mut live = SmallVec::new();
        live.resize(self.table.len().div_ceil(64), 0);
        for (i, f) in self.table.iter().enumerate() {
            live[i / 64] |= u64::from(f.live) << (i % 64);
        }
        Checkpoint {
            table: self.table.len(),
            buf: self.buf.len(),
            live,
        }
    }

    /// Undoes every edit made since `checkpoint`: fields added since are gone, and fields
    /// removed since are back. Edits only append and clear `live`, so this restores them all.
    pub fn rollback(&mut self, checkpoint: Checkpoint) {
        self.table.truncate(checkpoint.table);
        self.buf.truncate(checkpoint.buf);
        for (i, f) in self.table.iter_mut().enumerate() {
            f.live = checkpoint.live[i / 64] >> (i % 64) & 1 == 1;
        }
    }

    /// Whether a comma-separated field with this tag lists `token` (ASCII case-insensitive),
    /// as in `Connection: keep-alive, Upgrade`.
    pub fn has_token(&self, tag: Known, token: &[u8]) -> bool {
        self.values_known(tag)
            .flat_map(|v| v.split(|&b| b == b','))
            .any(|t| trim_ows(t).eq_ignore_ascii_case(token))
    }

    /// Removes the fields a received `Connection` names (RFC 9110 §7.6.1), so they never
    /// cross this hop. Hop-by-hop fields stay for the codec to read (the writers never emit
    /// them), and so do Host and the framing fields, which the codec has already interpreted.
    /// `close` is the connection option of RFC 9112 §9.6, never a field name: the writers
    /// send it themselves.
    pub fn drop_connection_named(&mut self) {
        if !self.may_have(Known::Connection) {
            return;
        }
        let Fields { buf, table, .. } = self;
        for c in 0..table.len() {
            if !(table[c].live && table[c].tag == Known::Connection) {
                continue;
            }
            for token in table[c].value.get(buf).split(|&b| b == b',').map(trim_ows) {
                if token.is_empty()
                    || token.eq_ignore_ascii_case(b"close")
                    || Known::from_lowercase_ci(token).hop_by_hop()
                {
                    continue;
                }
                for f in table.iter_mut().filter(|f| {
                    f.live
                        && !f.tag.hop_by_hop()
                        && !matches!(
                            f.tag,
                            Known::Host | Known::ContentLength | Known::TransferEncoding
                        )
                        && f.name.get(buf).eq_ignore_ascii_case(token)
                }) {
                    f.live = false;
                }
            }
        }
    }

    /// Appends one field whose value is `values` joined by `sep`, as h2/h3 cookie crumbs are
    /// joined for HTTP/1.1 (RFC 9113 §8.2.3). Values are copied as given.
    fn push_joined<'v>(&mut self, name: &[u8], values: impl Iterator<Item = &'v [u8]>, sep: &[u8]) {
        let name = self.copy(name);
        let tag = Known::from_lowercase(name.get(&self.buf));
        self.buf.extend_from_slice(b": ");
        let start = self.buf.len();
        for (i, v) in values.enumerate() {
            if i > 0 {
                self.buf.extend_from_slice(sep);
            }
            self.buf.extend_from_slice(v);
        }
        let value = Span::new(start, self.buf.len());
        self.buf.extend_from_slice(b"\r\n");
        self.add(name, value, tag, false);
    }
}

/// Appends `name: value\r\n` to `buf` with one capacity check, and returns where the name and
/// the value lie.
fn write_line(buf: &mut Vec<u8>, name: &[u8], value: &[u8]) -> (Span, Span) {
    let start = buf.len();
    let len = name.len() + value.len() + 4;
    buf.reserve(len);
    // SAFETY: `reserve` made room for `len` more bytes past `start`, and the four writes fill
    // exactly that many: the name, `: `, the value and CRLF, each from a slice that cannot
    // overlap the buffer's spare capacity.
    unsafe {
        let at = buf.as_mut_ptr().add(start);
        std::ptr::copy_nonoverlapping(name.as_ptr(), at, name.len());
        let at = at.add(name.len());
        at.cast::<[u8; 2]>().write_unaligned(*b": ");
        std::ptr::copy_nonoverlapping(value.as_ptr(), at.add(2), value.len());
        at.add(2 + value.len())
            .cast::<[u8; 2]>()
            .write_unaligned(*b"\r\n");
        buf.set_len(start + len);
    }
    let value_start = start + name.len() + 2;
    (
        Span::new(start, start + name.len()),
        Span::new(value_start, value_start + value.len()),
    )
}

/// A path that starts with `/`, is percent-decoded, and has no empty, `.` or `..` segments,
/// except that a trailing `/` is kept (`/blog/` and `/blog` are different paths). Only
/// [`clean_path`] and the head's edits make one, so a file root joined with it cannot escape
/// the root.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct CleanPath<'a>(&'a [u8]);

impl<'a> CleanPath<'a> {
    pub fn as_bytes(&self) -> &'a [u8] {
        self.0
    }
}

fn hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Decodes `%XX`, then resolves dot segments and merges slashes, appending the result to
/// `out`. Decoding comes first, so `%2e%2e` and `%2f` cannot smuggle a segment past the
/// resolution. `None` for a path that does not start with `/`, holds a malformed escape, or
/// climbs above the root with `..`. A decoded `%00` or other control byte is kept and left to
/// matchers. Allocation-free once `out` has capacity (paths with more than 32 segments use a
/// heap stack).
pub(crate) fn clean_path(raw_path: &[u8], out: &mut Vec<u8>) -> Option<Span> {
    let start = out.len();
    let span = decode(raw_path, out).and_then(|()| normalize(out, start));
    if span.is_none() {
        out.truncate(start);
    }
    span
}

/// Appends `raw_path` to `out` with each `%XX` decoded; `None` at a malformed escape.
fn decode(raw_path: &[u8], out: &mut Vec<u8>) -> Option<()> {
    let mut i = 0;
    while i < raw_path.len() {
        let b = raw_path[i];
        if b == b'%' {
            let hi = raw_path.get(i + 1).copied().and_then(hex);
            let lo = raw_path.get(i + 2).copied().and_then(hex);
            match (hi, lo) {
                (Some(hi), Some(lo)) => out.push(hi << 4 | lo),
                _ => return None,
            }
            i += 3;
        } else {
            out.push(b);
            i += 1;
        }
    }
    Some(())
}

/// Turns the decoded path in `out[start..]` into the one an origin acts on, in place, for steps
/// that decide by it who gets through.
///
/// Origins differ in what they make of a path, so what two of them could read as different
/// paths is refused: a `\`, which some take for a `/`; a control byte, where some end the path;
/// a `.` or `..` segment, which some resolve before they decode `%2F`, and some only after,
/// also one that still has a `%2e` in it; and what is no UTF-8, which the `.` of a regex does not
/// match. `how` says what the rest is read as.
fn judge(out: &mut Vec<u8>, start: usize, how: Reading) -> Option<Span> {
    std::str::from_utf8(&out[start..]).ok()?;
    if out[start..]
        .iter()
        .any(|&b| b == b'\\' || b.is_ascii_control())
    {
        return None;
    }
    let ends = |b: &u8| !how.keeps_end && (*b == b'?' || *b == b'#');
    if let Some(end) = out[start..].iter().position(ends) {
        out.truncate(start + end);
    }
    let (mut read, mut write) = (start, start);
    while read < out.len() {
        let end = out[read + 1..]
            .iter()
            .position(|&b| b == b'/')
            .map_or(out.len(), |n| read + 1 + n);
        let name = out[read..end]
            .iter()
            .position(|&b| b == b';' && !how.keeps_parameters)
            .map_or(end, |n| read + n);
        if is_dots(&out[read + 1..name.max(read + 1)]) {
            return None;
        }
        out.copy_within(read..name, write);
        write += name - read;
        read = end;
    }
    out.truncate(write);
    normalize(out, start)
}

/// Whether a decoded segment is `.` or `..`, each dot written as it is or as `%2e`.
fn is_dots(segment: &[u8]) -> bool {
    let mut rest = segment;
    let mut dots = 0;
    while !rest.is_empty() {
        rest = match rest {
            [b'.', rest @ ..] | [b'%', b'2', b'e' | b'E', rest @ ..] => rest,
            _ => return false,
        };
        dots += 1;
    }
    matches!(dots, 1 | 2)
}

/// What an origin makes of the bytes that origins read in two ways. The default is an origin
/// that acts on each of them, which makes the shortest path.
#[derive(Clone, Copy, Default)]
struct Reading {
    /// `%2F` is a byte of a name, and written `%2F` in the path; else it is a slash.
    keeps_slash: bool,
    /// A `;` is a byte of a name; else it ends the name, and a parameter follows.
    keeps_parameters: bool,
    /// `%3F` and `%23` are bytes of a name; else they end the path.
    keeps_end: bool,
}

/// The paths that origins read in the raw path `raw`, each as [`judge`] makes it, the shortest
/// first; and whether an origin that gets `raw` itself reads one of them. It does not when `raw`
/// starts with two slashes, which some read as `//host/path`, or holds a byte outside of ASCII,
/// which some trim off its end.
///
/// Origins make each choice of a [`Reading`] on its own: many decode `%2F` and keep a `;`.
fn readings(raw: &[u8]) -> Option<(Vec<Vec<u8>>, bool)> {
    let split = |at: &[u8]| {
        matches!(
            at,
            [b'%', b'2', b'f' | b'F' | b'3'] | [b'%', b'3', b'b' | b'B' | b'f' | b'F']
        )
    };
    let odd = raw.contains(&b';') || raw.windows(3).any(split);
    let mut paths = Vec::with_capacity(1);
    for n in 0..if odd { 8 } else { 1 } {
        let path = read(
            raw,
            Reading {
                keeps_slash: n & 1 != 0,
                keeps_parameters: n & 2 != 0,
                keeps_end: n & 4 != 0,
            },
        )?;
        if !paths.contains(&path) {
            paths.push(path);
        }
    }
    let two_slashes = matches!(raw, [b'/', b'/', ..] | [b'/', b'%', b'2', b'f' | b'F', ..]);
    Some((paths, !two_slashes && raw.iter().all(u8::is_ascii_graphic)))
}

/// The path that an origin reads in the raw path `raw`. `None` also for a `%2F`, `%3F` or `%23`
/// in a parameter: it ends the parameter, or the path, for an origin that decodes first, and is
/// cut with it by one that does not.
fn read(raw: &[u8], how: Reading) -> Option<Vec<u8>> {
    let mut path = Vec::with_capacity(raw.len());
    for mut segment in raw.split(|&b| b == b'/').skip(1) {
        path.push(b'/');
        let start = path.len();
        let slash = |raw: &[u8]| {
            raw.windows(3)
                .position(|w| w.eq_ignore_ascii_case(b"%2f"))
                .filter(|_| how.keeps_slash)
        };
        while let Some(at) = slash(segment) {
            decode(&segment[..at], &mut path)?;
            path.extend_from_slice(b"%2F");
            segment = &segment[at + 3..];
        }
        decode(segment, &mut path)?;
        let mut parameter = path[start..].iter().skip_while(|&&b| b != b';');
        if parameter.any(|b| b"/?#".contains(b)) {
            return None;
        }
    }
    judge(&mut path, 0, how)?;
    Some(path)
}

/// Whether [`clean_path`] returns `raw_path` unchanged: it starts with `/` and has no escape,
/// no empty segment and no segment that starts with a dot. One pass with no early exit, which
/// the compiler turns into vector compares.
fn is_clean(raw_path: &[u8]) -> bool {
    let odd = raw_path
        .iter()
        .zip(raw_path.get(1..).unwrap_or_default())
        .fold(false, |odd, (&before, &b)| {
            odd | (b == b'%') | ((before == b'/') & ((b == b'/') | (b == b'.')))
        });
    raw_path.first() == Some(&b'/') && !odd
}

/// Resolves dot segments and empty segments of the decoded path in `out[start..]`, in place.
fn normalize(out: &mut Vec<u8>, start: usize) -> Option<Span> {
    let end = out.len();
    if out.get(start) != Some(&b'/') {
        return None;
    }
    let mut stack: SmallVec<(u32, u32), 32> = SmallVec::new();
    let mut trailing = false;
    let mut pos = start;
    while pos < end {
        let seg_start = pos + 1;
        let seg_end = out[seg_start..end]
            .iter()
            .position(|&b| b == b'/')
            .map_or(end, |n| seg_start + n);
        let seg = &out[seg_start..seg_end];
        trailing = seg_end == end && (seg.is_empty() || seg == b"." || seg == b"..");
        match seg {
            b"" | b"." => {}
            b".." => {
                stack.pop()?;
            }
            _ => stack.push((seg_start as u32, seg_end as u32)),
        }
        pos = seg_end;
    }
    for &(s, e) in &stack {
        out.push(b'/');
        out.extend_from_within(s as usize..e as usize);
    }
    if stack.is_empty() || trailing {
        out.push(b'/');
    }
    let len = out.len() - end;
    out.copy_within(end.., start);
    out.truncate(start + len);
    Some(Span::new(start, start + len))
}

/// Whether the target forwarded upstream is the client's bytes or rebuilt from the path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Target {
    /// Forward `raw_target` unchanged (preserves S3 signatures, odd encodings).
    Original,
    /// A rewrite or strip happened: forward the percent-encoded path plus the query.
    Rebuilt,
}

#[derive(Clone, Debug)]
pub(crate) struct RequestHead {
    pub method: Method,
    pub version: Version,
    pub fields: Fields,
    method_span: Span,
    raw_target: Span,
    path: Span,
    /// Raw (still percent-encoded) query without the `?`.
    query: Option<Span>,
    /// Lowercased host without port, from Host (h1) or :authority (h2/h3).
    host: Span,
    target: Target,
    /// Steps decide by the path who gets through ([`RequestHead::judge_path`]).
    judged: bool,
    /// What else than `path` origins read in the target, once it is judged.
    others: Vec<Span>,
}

impl Default for RequestHead {
    fn default() -> Self {
        RequestHead {
            method: Method::Get,
            version: Version::Http11,
            fields: Fields::default(),
            method_span: Span::default(),
            raw_target: Span::default(),
            path: Span::default(),
            query: None,
            host: Span::default(),
            target: Target::Original,
            judged: false,
            others: Vec::new(),
        }
    }
}

impl RequestHead {
    pub fn new() -> Self {
        Self::default()
    }

    /// Resets for the next request, keeping the buffer's capacity.
    pub fn clear(&mut self) {
        self.fields.clear();
        self.method = Method::Get;
        self.version = Version::Http11;
        self.method_span = Span::default();
        self.raw_target = Span::default();
        self.path = Span::default();
        self.query = None;
        self.host = Span::default();
        self.target = Target::Original;
        self.judged = false;
        self.others.clear();
    }

    /// The request line. `target` is origin-form (`/p?q`), absolute-form
    /// (`http://host/p?q`, whose authority becomes the host) or, for OPTIONS only, `*`, whose
    /// path is `/` (RFC 9112 §3.2.4, RFC 9113 §8.3.1). The path is cleaned into the buffer;
    /// the raw target is kept for forwarding. A target with a raw `#` is refused: it would be
    /// routed with the `#` as a path byte and forwarded to an origin that may cut the target
    /// there (RFC 3986 §3.5), so the two would act on different paths.
    pub fn set_line(
        &mut self,
        method: &[u8],
        target: &[u8],
        version: Version,
    ) -> Result<(), BadPath> {
        self.method = Method::from_bytes(method);
        self.version = version;
        self.method_span = self.fields.copy(method);
        self.raw_target = self.fields.copy(target);
        let path_and_query = if target == b"*" {
            if self.method != Method::Options {
                return Err(BadPath);
            }
            &b"/"[..]
        } else if target.first() == Some(&b'/') {
            target
        } else {
            let rest = strip_scheme(target).ok_or(BadPath)?;
            let authority_end = rest
                .iter()
                .position(|&b| matches!(b, b'/' | b'?' | b'#'))
                .unwrap_or(rest.len());
            self.set_host(&rest[..authority_end]);
            match &rest[authority_end..] {
                [] => &b"/"[..],
                [b'?' | b'#', ..] => return Err(BadPath),
                p => p,
            }
        };
        let (path, query) = split_target(path_and_query).ok_or(BadPath)?;
        // The path and the query are spans of the target's copy, unless cleaning changes the
        // path (or it is not the target's, as the `/` of `*`): then the clean path is written
        // after it.
        let raw = self.raw_target.start as usize;
        let within = |part: &[u8]| {
            let at = (part.as_ptr() as usize).checked_sub(target.as_ptr() as usize)?;
            let start = raw + at;
            (at + part.len() <= target.len()).then(|| Span::new(start, start + part.len()))
        };
        self.path = match within(path).filter(|_| is_clean(path)) {
            Some(span) => span,
            None => clean_path(path, &mut self.fields.buf).ok_or(BadPath)?,
        };
        self.query = query.map(|q| within(q).unwrap_or_else(|| self.fields.copy(q)));
        Ok(())
    }

    /// Makes the request one of `method` for `target`, whatever was made of its own. `target` is
    /// one that [`RequestHead::set_line`] takes.
    pub fn retarget(&mut self, method: &[u8], target: &[u8]) {
        let set = self.set_line(method, target, self.version);
        debug_assert!(set.is_ok(), "{target:?} is no target");
        self.target = Target::Original;
    }

    /// Appends a header field (see [`Fields::push`]).
    pub fn push_field(&mut self, name: &[u8], value: &[u8]) {
        self.fields.push(name, value);
    }

    /// Sets the routing host from an authority (`Host` or `:authority`): lowercased, port and
    /// a trailing dot removed, IPv6 brackets kept.
    pub fn set_host(&mut self, authority: &[u8]) {
        let host = host_of(authority);
        let start = self.fields.buf.len();
        self.fields
            .buf
            .extend(host.iter().map(u8::to_ascii_lowercase));
        self.host = Span::new(start, self.fields.buf.len());
    }

    /// [`RequestHead::set_host`] from an authority already in the head's buffer, such as the
    /// value of its Host field. A host with no uppercase letter is the span of the authority
    /// it came from; only one to lowercase is copied.
    pub fn set_host_at(&mut self, authority: Span) {
        let buf = &mut self.fields.buf;
        let host = host_of(authority.get(buf));
        let at = authority.start as usize
            + (host.as_ptr() as usize - authority.get(buf).as_ptr() as usize);
        if !host.iter().any(u8::is_ascii_uppercase) {
            self.host = Span::new(at, at + host.len());
            return;
        }
        let start = buf.len();
        buf.extend_from_within(at..at + host.len());
        buf[start..].make_ascii_lowercase();
        self.host = Span::new(start, buf.len());
    }
}

/// The host of an authority: port and a trailing dot removed, IPv6 brackets kept.
pub(crate) fn host_of(authority: &[u8]) -> &[u8] {
    let (host, _) = split_port(authority);
    host.strip_suffix(b".").unwrap_or(host)
}

impl RequestHead {
    pub fn path(&self) -> CleanPath<'_> {
        CleanPath(self.path.get(&self.fields.buf))
    }
    /// The raw query, without `?`; `None` when the target had no `?`.
    pub fn query(&self) -> Option<&[u8]> {
        self.query.map(|q| q.get(&self.fields.buf))
    }
    pub fn host(&self) -> &[u8] {
        self.host.get(&self.fields.buf)
    }
    /// Writes the host that picked the site, and the port when the client's `Host` has one.
    pub fn write_authority(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(self.host());
        let (_, port) = split_port(self.fields.get(Known::Host).unwrap_or_default());
        if port.len() > 1 {
            out.extend_from_slice(port);
        }
    }
    /// Where [`RequestHead::host`] lies in the fields' buffer.
    pub fn host_span(&self) -> Span {
        self.host
    }
    pub fn method_bytes(&self) -> &[u8] {
        self.method_span.get(&self.fields.buf)
    }
    /// The request-target as the client sent it.
    pub fn raw_target(&self) -> &[u8] {
        self.raw_target.get(&self.fields.buf)
    }
    pub fn target(&self) -> Target {
        self.target
    }

    /// Writes the path and query of the target as the client sent it, whatever steps made of it.
    pub fn write_client_target(&self, out: &mut Vec<u8>) {
        // `set_line` copies the target right behind the method, and `strip_prefix` moves only the
        // start of `raw_target`.
        let whole = Span {
            start: self.method_span.end,
            ..self.raw_target
        };
        out.extend_from_slice(match whole.get(&self.fields.buf) {
            origin_form @ [b'/', ..] => origin_form,
            other => {
                let rest = strip_scheme(other).unwrap_or_default();
                let path = rest.iter().position(|&b| b == b'/');
                path.map_or(b"/", |path| &rest[path..])
            }
        });
    }

    /// The path of the target as the client sent it, which [`RequestHead::set_line`] took.
    fn raw_path(&self) -> &[u8] {
        let raw = self.raw_target();
        let path_and_query = match strip_scheme(raw) {
            Some(rest) => &rest[rest.iter().position(|&b| b == b'/').unwrap_or(rest.len())..],
            None => raw,
        };
        match split_query(path_and_query).0 {
            [] | [b'*'] => b"/",
            path => path,
        }
    }

    /// Makes the path that steps compare the one an origin acts on ([`judge`]), from here to the
    /// end of the request. The origin still gets the client's bytes, unless it could read
    /// another path in them than those of [`RequestHead::readings`]. Comes before any step.
    pub fn judge_path(&mut self) -> Result<(), BadPath> {
        self.judged = true;
        let (paths, as_is) = readings(self.raw_path()).ok_or(BadPath)?;
        self.path = self.fields.copy(&paths[0]);
        // Any other form is sent rebuilt, from the first path.
        match as_is && (paths.len() == 1 || self.raw_target().starts_with(b"/")) {
            true => self.read_as(&paths),
            false => self.target = Target::Rebuilt,
        }
        Ok(())
    }

    /// Keeps the paths past the first, which is `self.path`.
    fn read_as(&mut self, paths: &[Vec<u8>]) {
        self.others.clear();
        for path in &paths[1..] {
            self.others.push(self.fields.copy(path));
        }
    }

    /// Whether origins read more than one path in the target.
    #[inline]
    pub fn is_ambiguous(&self) -> bool {
        !self.others.is_empty()
    }

    /// Every path that an origin could read in the target of a judged request, the first being
    /// [`RequestHead::path`].
    pub fn readings(&self) -> impl Iterator<Item = &[u8]> {
        let others = self.others.iter().map(|path| path.get(&self.fields.buf));
        std::iter::once(self.path().as_bytes()).chain(others)
    }

    /// Writes the target of a judged request for a server that is to judge it too: one path is
    /// written clean, so that it has one spelling; one that is read in several ways is the
    /// client's.
    pub fn write_judged_target(&self, out: &mut Vec<u8>) {
        match self.is_ambiguous() {
            true => out.extend_from_slice(self.raw_target()),
            false => self.write_clean_target(out),
        }
    }

    /// `rewrite`: `new_uri` is an expanded template, `path[?query]`. Its path is taken as
    /// already decoded (it is built from decoded pieces such as `{path}` and `{re.1}`) and only
    /// normalised; a `?` in it replaces the query, otherwise the query is kept. Marks the target
    /// [`Target::Rebuilt`].
    pub fn rewrite(&mut self, new_uri: &[u8]) -> Result<(), BadPath> {
        let (path, query) = split_query(new_uri);
        self.rewrite_parts(path, query)
    }

    /// [`rewrite`](Self::rewrite) with the path and the query apart, for a rewrite whose
    /// template says where its query starts: a `?` in `path` is a byte of the path.
    pub fn rewrite_parts(&mut self, path: &[u8], query: Option<&[u8]>) -> Result<(), BadPath> {
        let start = self.fields.buf.len();
        self.fields.buf.extend_from_slice(path);
        let clean = match self.judged {
            false => normalize(&mut self.fields.buf, start),
            true if path.starts_with(b"/") => {
                judge(&mut self.fields.buf, start, Reading::default())
            }
            true => None,
        };
        match clean {
            Some(span) => self.path = span,
            None => {
                self.fields.buf.truncate(start);
                return Err(BadPath);
            }
        }
        if let Some(q) = query {
            self.query = Some(self.fields.copy(q));
        }
        self.others.clear();
        self.target = Target::Rebuilt;
        Ok(())
    }

    /// `stripPrefix`: cuts a literal prefix at a segment boundary from the clean path (what is
    /// left starts with `/`, or is `/`). The raw target is cut too when its bytes start with the
    /// same prefix at a boundary and what is left of them cleans to the path that is left, so
    /// the forwarded target stays byte-identical past the prefix and names the path the routes
    /// saw; otherwise the target is marked rebuilt. `false` (and no change) when the path does
    /// not start with the prefix.
    pub fn strip_prefix(&mut self, prefix: &[u8]) -> bool {
        let prefix = prefix.strip_suffix(b"/").unwrap_or(prefix);
        if prefix.is_empty() {
            return true;
        }
        match strip_prefix_ignore_case(self.path.get(&self.fields.buf), prefix) {
            Some([]) => self.path = self.fields.copy(b"/"),
            Some([b'/', ..]) => self.path.start += prefix.len() as u32,
            _ => return false,
        }
        if self.target == Target::Original {
            let raw = self.raw_target.get(&self.fields.buf);
            // `/a/../a/x` cleans to `/a/x`, but its bytes past `/a` are `/../a/x`: an origin
            // would read another path than `/x`, or none.
            let path = self.path.get(&self.fields.buf);
            let mut paths = Vec::new();
            let keep = match strip_prefix_ignore_case(raw, prefix) {
                Some(rest @ [b'/', ..]) => match self.judged {
                    false => cleans_to(split_query(rest).0, path),
                    true => readings(split_query(rest).0).is_some_and(|(read, as_is)| {
                        paths = read;
                        as_is && paths[0] == path
                    }),
                },
                _ => false,
            };
            match keep {
                true => self.raw_target.start += prefix.len() as u32,
                false => self.target = Target::Rebuilt,
            }
            match keep && self.judged {
                true => self.read_as(&paths),
                false => self.others.clear(),
            }
        }
        true
    }

    /// Writes the request-target to send upstream: raw bytes if [`Target::Original`], else the
    /// percent-encoded clean path plus `?query`. A server-wide OPTIONS, `*` or an absolute-form
    /// target with an empty path and no query, goes on as `*` (RFC 9112 §3.2.4).
    pub fn write_upstream_target(&self, out: &mut Vec<u8>) {
        let raw = self.raw_target();
        if self.target == Target::Original {
            if raw.first() == Some(&b'/') {
                out.extend_from_slice(raw);
                return;
            }
            let server_wide = raw == b"*"
                || strip_scheme(raw)
                    .is_some_and(|rest| !rest.contains(&b'/') && !rest.contains(&b'?'));
            if self.method == Method::Options && server_wide {
                out.push(b'*');
                return;
            }
        }
        self.write_clean_target(out);
    }

    /// Writes the percent-encoded clean path plus `?query`.
    pub fn write_clean_target(&self, out: &mut Vec<u8>) {
        push_encoded(out, self.path().as_bytes(), b"-._~!$&'()*+,;=:@/");
        if let Some(q) = self.query() {
            out.push(b'?');
            // A rewritten query may hold bytes a template expanded from decoded input; `%`
            // stays, so escapes already in the query are not encoded twice.
            push_encoded(out, q, b"-._~!$&'()*+,;=:@/?%");
        }
    }
}

/// Appends `bytes`, percent-encoding every byte that is not ASCII alphanumeric or in `keep`.
fn push_encoded(out: &mut Vec<u8>, bytes: &[u8], keep: &[u8]) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for &b in bytes {
        if b.is_ascii_alphanumeric() || keep.contains(&b) {
            out.push(b);
        } else {
            out.extend_from_slice(&[b'%', HEX[(b >> 4) as usize], HEX[(b & 15) as usize]]);
        }
    }
}

fn strip_scheme(target: &[u8]) -> Option<&[u8]> {
    let colon = target.iter().position(|&b| b == b':')?;
    let scheme = &target[..colon];
    if !(scheme.eq_ignore_ascii_case(b"http") || scheme.eq_ignore_ascii_case(b"https")) {
        return None;
    }
    target[colon..].strip_prefix(b"://")
}

/// The path and the query of a request-target, which has no fragment: `None` when it holds a
/// raw `#`. The search for the `?` finds a `#` in the path at no further pass over it.
fn split_target(target: &[u8]) -> Option<(&[u8], Option<&[u8]>)> {
    match target.iter().position(|&b| b == b'?' || b == b'#') {
        None => Some((target, None)),
        Some(i) if target[i] == b'?' => {
            let query = &target[i + 1..];
            (!query.contains(&b'#')).then_some((&target[..i], Some(query)))
        }
        Some(_) => None,
    }
}

fn split_query(uri: &[u8]) -> (&[u8], Option<&[u8]>) {
    match uri.iter().position(|&b| b == b'?') {
        Some(i) => (&uri[..i], Some(&uri[i + 1..])),
        None => (uri, None),
    }
}

/// A request-target or rewrite result that cannot be made into a [`CleanPath`]; answered 400.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct BadPath;

#[derive(Debug)]
pub(crate) struct ResponseHead {
    pub status: Status,
    pub fields: Fields,
    /// Tokens the negotiation layers (precompressed sidecars, encode) add to Vary after the
    /// config's header ops ran. The only writer of the `Accept-Encoding` Vary token, so a
    /// config `Vary` set can never drop it.
    pub vary_accept_encoding: bool,
}

impl ResponseHead {
    pub fn new(status: Status) -> Self {
        ResponseHead {
            status,
            fields: Fields::default(),
            vary_accept_encoding: false,
        }
    }
    pub fn clear(&mut self, status: Status) {
        self.status = status;
        self.fields.clear();
        self.vary_accept_encoding = false;
    }
}

/// Path prefixes compare ASCII case-insensitively, like the `path` matcher that selects them.
/// Whether the raw path `raw` cleans to `clean`. Allocation-free once the thread's scratch
/// buffer has grown to the longest path seen.
fn cleans_to(raw: &[u8], clean: &[u8]) -> bool {
    thread_local! {
        static SCRATCH: std::cell::RefCell<Vec<u8>> = const { std::cell::RefCell::new(Vec::new()) };
    }
    SCRATCH.with_borrow_mut(|scratch| {
        scratch.clear();
        clean_path(raw, scratch).is_some_and(|span| span.get(scratch) == clean)
    })
}

fn strip_prefix_ignore_case<'a>(s: &'a [u8], prefix: &[u8]) -> Option<&'a [u8]> {
    (s.len() >= prefix.len() && s[..prefix.len()].eq_ignore_ascii_case(prefix))
        .then(|| &s[prefix.len()..])
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn names_that_origins_read_a_url_from() {
        for name in [
            "x-host",
            "x-original-url",
            "x_forwarded_port",
            "x.forwarded-host",
        ] {
            assert!(steers(name.as_bytes()), "{name}");
        }
        // A client's address would keep a copy for each client.
        for name in [
            "",
            "host",
            "x-ghost",
            "x-real-ip",
            "x-forwarded-for",
            "x-request-id",
        ] {
            assert!(!steers(name.as_bytes()), "{name}");
        }
    }

    fn clean(raw: &str) -> Option<String> {
        let mut out = b"junk".to_vec();
        let span = clean_path(raw.as_bytes(), &mut out)?;
        assert_eq!(
            span.end as usize,
            out.len(),
            "the clean path is appended at the end"
        );
        Some(String::from_utf8(span.get(&out).to_vec()).unwrap())
    }

    #[test]
    fn clean_path_resolves_dot_segments() {
        assert_eq!(clean("/").as_deref(), Some("/"));
        assert_eq!(clean("/a/b").as_deref(), Some("/a/b"));
        assert_eq!(clean("/a/./b").as_deref(), Some("/a/b"));
        assert_eq!(clean("/a/../b").as_deref(), Some("/b"));
        assert_eq!(clean("/a/b/..").as_deref(), Some("/a/"));
        assert_eq!(clean("/a/.").as_deref(), Some("/a/"));
        assert_eq!(clean("/a/..").as_deref(), Some("/"));
    }

    #[test]
    fn clean_path_merges_slashes_and_keeps_a_trailing_one() {
        assert_eq!(clean("//a///b").as_deref(), Some("/a/b"));
        assert_eq!(clean("/blog/").as_deref(), Some("/blog/"));
        assert_eq!(clean("/blog//").as_deref(), Some("/blog/"));
    }

    #[test]
    fn clean_path_decodes_before_resolving() {
        assert_eq!(clean("/a/%2e%2e/b").as_deref(), Some("/b"));
        assert_eq!(clean("/a%2F..%2Fb").as_deref(), Some("/b"));
        assert_eq!(clean("/caf%C3%A9").as_deref(), Some("/café"));
        assert_eq!(clean("/a%20b").as_deref(), Some("/a b"));
    }

    #[test]
    fn clean_path_rejects_escapes_above_the_root_and_bad_input() {
        assert_eq!(clean("/.."), None);
        assert_eq!(clean("/a/../.."), None);
        assert_eq!(clean("/%2e%2e/etc/passwd"), None);
        assert_eq!(clean("/%zz"), None);
        assert_eq!(clean("/%2"), None);
        assert_eq!(clean("a/b"), None);
        assert_eq!(clean(""), None);
    }

    #[test]
    fn clean_path_keeps_control_bytes_for_matchers() {
        assert_eq!(clean("/a%00b").as_deref(), Some("/a\0b"));
    }

    /// A path `is_clean` passes is the path cleaning gives, so the head may keep the raw bytes.
    #[test]
    fn a_path_taken_as_clean_is_its_own_clean_path() {
        let paths = [
            "/",
            "/a",
            "/a/",
            "/a/b",
            "/a.b/c.",
            "/a-b_c~d",
            "//",
            "/a//b",
            "/.",
            "/..",
            "/./a",
            "/a/.",
            "/a/..",
            "/a/.b",
            "/.well-known/x",
            "/%41",
            "/a%2Fb",
            "/a/b/",
            "a",
            "",
            "/a b",
            "/a\0b",
        ];
        for raw in paths {
            if is_clean(raw.as_bytes()) {
                assert_eq!(clean(raw).as_deref(), Some(raw), "{raw:?}");
            }
        }
        assert!(is_clean(b"/1k") && is_clean(b"/a/b/") && is_clean(b"/"));
        assert!(
            !is_clean(b"/a//b") && !is_clean(b"/a/./b") && !is_clean(b"/%61") && !is_clean(b"a")
        );
    }

    #[test]
    fn the_path_and_query_of_a_clean_target_are_its_own_bytes() {
        for (target, path, query) in [
            ("/a/b?x=1", "/a/b", Some("x=1")),
            ("/a//b?x", "/a/b", Some("x")),
            ("http://h.example/p?q", "/p", Some("q")),
            ("http://h.example", "/", None),
            ("/", "/", None),
        ] {
            let h = head("GET", target, "h.example");
            assert_eq!(h.path().as_bytes(), path.as_bytes(), "{target}");
            assert_eq!(h.query(), query.map(str::as_bytes), "{target}");
            assert_eq!(h.raw_target(), target.as_bytes());
        }
        let options = head("OPTIONS", "*", "h.example");
        assert_eq!(options.path().as_bytes(), b"/");
    }

    fn head(method: &str, target: &str, host: &str) -> RequestHead {
        let mut h = RequestHead::new();
        h.set_line(method.as_bytes(), target.as_bytes(), Version::Http11)
            .unwrap();
        h.push_field(b"Host", host.as_bytes());
        h.push_field(b"Accept-Encoding", b" br, gzip ");
        h.push_field(b"X-Custom", b"one");
        h.push_field(b"x-custom", b"two");
        h.set_host(host.as_bytes());
        h
    }

    proptest! {
        #[test]
        fn an_authority_is_a_host_and_at_most_a_port(
            value in "[a-c1.,%]{0,3}[a1:@/ \\[\\]]{0,4}[:\\]]{0,2}[0-9a]{0,2}",
        ) {
            let grammar = r"^([\w.~!$&'()*+,;=%-]*|\[[\w.~!$&'()*+,;=%:-]*\])(:[0-9]*)?$";
            let grammar = regex_automata::meta::Regex::new(grammar).unwrap();
            prop_assert_eq!(is_authority(value.as_bytes()), grammar.is_match(&value));
        }
    }

    #[test]
    fn request_line_and_host() {
        let h = head("GET", "/a/../b%20c?x=1&y", "Example.COM:8443");
        assert_eq!(h.method, Method::Get);
        assert_eq!(h.method_bytes(), b"GET");
        assert_eq!(h.path().as_bytes(), b"/b c");
        assert_eq!(h.query(), Some(&b"x=1&y"[..]));
        assert_eq!(h.host(), b"example.com");
        assert_eq!(h.raw_target(), b"/a/../b%20c?x=1&y");
        assert_eq!(h.target(), Target::Original);

        let h = head("PURGE", "/", "[::1]:80");
        assert_eq!(h.method, Method::Other);
        assert_eq!(h.method_bytes(), b"PURGE");
        assert_eq!(h.host(), b"[::1]");
        assert_eq!(h.query(), None);
    }

    #[test]
    fn absolute_form_sets_the_host() {
        let mut h = RequestHead::new();
        h.set_line(b"GET", b"http://Example.org:80/x?q", Version::Http11)
            .unwrap();
        assert_eq!(h.host(), b"example.org");
        assert_eq!(h.path().as_bytes(), b"/x");
        assert_eq!(h.query(), Some(&b"q"[..]));
        let mut h = RequestHead::new();
        assert_eq!(
            h.set_line(b"GET", b"ftp://x/", Version::Http11),
            Err(BadPath)
        );
    }

    /// RFC 9112 §3.2.4 and RFC 9113 §8.3.1: `*` names the server, for OPTIONS only. Every
    /// version's request line goes through `set_line`.
    #[test]
    fn the_asterisk_is_a_target_for_options_only() {
        for version in [Version::Http11, Version::H2, Version::H3] {
            let mut h = RequestHead::new();
            assert_eq!(h.set_line(b"OPTIONS", b"*", version), Ok(()));
            assert_eq!(h.raw_target(), b"*");
            for method in [&b"GET"[..], b"POST", b"options"] {
                let mut h = RequestHead::new();
                assert_eq!(
                    h.set_line(method, b"*", version),
                    Err(BadPath),
                    "{version:?}"
                );
            }
        }
    }

    #[test]
    fn fields_by_tag_and_name() {
        let mut h = head("GET", "/", "a");
        assert_eq!(h.fields.get(Known::AcceptEncoding), Some(&b"br, gzip"[..]));
        let custom = HeaderName::new("X-Custom").unwrap();
        assert_eq!(
            h.fields.values(&custom).collect::<Vec<_>>(),
            [&b"one"[..], &b"two"[..]]
        );
        h.fields.set(&custom, b"three");
        assert_eq!(
            h.fields.values(&custom).collect::<Vec<_>>(),
            [&b"three"[..]]
        );
        h.fields.remove(&custom);
        assert_eq!(h.fields.values(&custom).count(), 0);
        assert_eq!(h.path().as_bytes(), b"/", "edits leave earlier spans valid");
        h.fields.set_known(Known::Vary, b"Accept-Encoding");
        assert!(
            h.fields
                .live()
                .any(|(n, v, t)| n == b"vary" && v == b"Accept-Encoding" && t == Known::Vary)
        );
    }

    #[test]
    fn a_rollback_restores_the_fields_of_its_checkpoint() {
        let mut fields = Fields::default();
        for i in 0..70 {
            fields.push(format!("x-{i}").as_bytes(), b"v");
        }
        let names = |f: &Fields| -> Vec<String> {
            f.live()
                .map(|(n, v, _)| {
                    format!(
                        "{}={}",
                        String::from_utf8_lossy(n),
                        String::from_utf8_lossy(v)
                    )
                })
                .collect()
        };
        let before = names(&fields);
        let checkpoint = fields.checkpoint();
        for name in ["x-3", "x-65"] {
            fields.remove(&HeaderName::new(name).unwrap());
        }
        fields.set(&HeaderName::new("x-69").unwrap(), b"edited");
        fields.push(b"via", b"1.1 upstreamer");
        assert_ne!(names(&fields), before);
        fields.rollback(checkpoint);
        assert_eq!(names(&fields), before);
    }

    #[test]
    fn header_names_are_validated() {
        assert_eq!(
            HeaderName::new("Cache-Control").unwrap().tag,
            Known::CacheControl
        );
        assert_eq!(&*HeaderName::new("X-Thing").unwrap().name, b"x-thing");
        assert!(HeaderName::new("").is_none());
        assert!(HeaderName::new("bad name").is_none());
        assert!(HeaderName::new("bad:name").is_none());
    }

    #[test]
    fn connection_tokens() {
        let mut f = Fields::default();
        f.push(b"Connection", b"keep-alive, Upgrade");
        assert!(f.has_token(Known::Connection, b"upgrade"));
        assert!(!f.has_token(Known::Connection, b"close"));
    }

    #[test]
    fn rewrite_replaces_path_and_maybe_query() {
        let mut h = head("GET", "/blog/post.mdx?x=1", "a");
        h.rewrite(b"/_md/blog/post.md").unwrap();
        assert_eq!(h.path().as_bytes(), b"/_md/blog/post.md");
        assert_eq!(h.query(), Some(&b"x=1"[..]), "no ? keeps the query");
        assert_eq!(h.target(), Target::Rebuilt);
        h.rewrite(b"/vnc.html?autoconnect=1").unwrap();
        assert_eq!(h.query(), Some(&b"autoconnect=1"[..]));
        h.rewrite(b"/a%20b").unwrap();
        assert_eq!(
            h.path().as_bytes(),
            b"/a%20b",
            "a rewritten path is not decoded again"
        );
        assert_eq!(h.rewrite(b"/../x"), Err(BadPath));
        assert_eq!(
            h.path().as_bytes(),
            b"/a%20b",
            "a failed rewrite changes nothing"
        );
    }

    #[test]
    fn strip_prefix_ignores_ascii_case() {
        let mut h = head("GET", "/DAEMON/x?a=1", "a");
        assert!(h.strip_prefix(b"/daemon"));
        assert_eq!(h.path().as_bytes(), b"/x");
        let mut out = Vec::new();
        h.write_upstream_target(&mut out);
        assert_eq!(out, b"/x?a=1");
        assert!(!head("GET", "/daemonx", "a").strip_prefix(b"/daemon"));
    }

    #[test]
    fn the_client_s_target_outlives_what_steps_make_of_it() {
        for (target, client) in [
            ("/app/b%20c?x=1", "/app/b%20c?x=1"),
            ("/app/../app/b", "/app/../app/b"),
            ("http://a:81/app/b?x", "/app/b?x"),
            ("http://a", "/"),
        ] {
            let mut h = head("GET", target, "a");
            let written = |h: &RequestHead| {
                let mut out = Vec::new();
                h.write_client_target(&mut out);
                String::from_utf8(out).unwrap()
            };
            assert_eq!(written(&h), client);
            h.strip_prefix(b"/app");
            assert_eq!(written(&h), client);
            h.rewrite(b"/other?y").unwrap();
            assert_eq!(written(&h), client);
        }
    }

    #[test]
    fn strip_prefix_keeps_the_raw_target_past_the_prefix() {
        let mut h = head("GET", "/daemon/socket.io/?EIO=4&t=a%2Fb", "a");
        assert!(h.strip_prefix(b"/daemon"));
        assert_eq!(h.path().as_bytes(), b"/socket.io/");
        assert_eq!(h.target(), Target::Original);
        let mut out = Vec::new();
        h.write_upstream_target(&mut out);
        assert_eq!(out, b"/socket.io/?EIO=4&t=a%2Fb");

        let mut h = head("GET", "/daemon", "a");
        assert!(h.strip_prefix(b"/daemon/"));
        assert_eq!(h.path().as_bytes(), b"/");
        assert_eq!(h.target(), Target::Rebuilt);

        let mut h = head("GET", "/daemonx", "a");
        assert!(!h.strip_prefix(b"/daemon"), "only at a segment boundary");
        assert_eq!(h.path().as_bytes(), b"/daemonx");

        let mut h = head("GET", "/%64aemon/x", "a");
        assert!(h.strip_prefix(b"/daemon"));
        assert_eq!(
            h.target(),
            Target::Rebuilt,
            "raw bytes differ from the decoded prefix"
        );
    }

    #[test]
    fn strip_prefix_forwards_the_path_the_routes_saw() {
        for (raw, path, upstream) in [
            ("/dir/../dir/..QQYQlrtat", "/..QQYQlrtat", "/..QQYQlrtat"),
            ("/dir/../dir/x?q=1", "/x", "/x?q=1"),
            ("/dir/%2e%2e/dir/x", "/x", "/x"),
        ] {
            let mut h = head("GET", raw, "a");
            assert!(h.strip_prefix(b"/dir"), "{raw}");
            assert_eq!(h.path().as_bytes(), path.as_bytes(), "{raw}");
            assert_eq!(h.target(), Target::Rebuilt, "{raw}");
            let mut out = Vec::new();
            h.write_upstream_target(&mut out);
            assert_eq!(out, upstream.as_bytes(), "{raw}");
        }
        // Bytes past the prefix that clean to the same path are kept as the client sent them.
        for (raw, upstream) in [
            ("/dir//a%2Bb?sig=x%2F", "//a%2Bb?sig=x%2F"),
            ("/dir/./x", "/./x"),
        ] {
            let mut h = head("GET", raw, "a");
            assert!(h.strip_prefix(b"/dir"));
            assert_eq!(h.target(), Target::Original, "{raw}");
            let mut out = Vec::new();
            h.write_upstream_target(&mut out);
            assert_eq!(out, upstream.as_bytes(), "{raw}");
        }
    }

    #[test]
    fn upstream_target_is_raw_until_rebuilt() {
        let mut h = head("GET", "/nix-cache-1/a%2Bb?X-Amz-Signature=x", "a");
        let mut out = Vec::new();
        h.write_upstream_target(&mut out);
        assert_eq!(out, b"/nix-cache-1/a%2Bb?X-Amz-Signature=x");
        h.rewrite(b"/caf\xc3\xa9 x/").unwrap();
        out.clear();
        h.write_upstream_target(&mut out);
        assert_eq!(out, b"/caf%C3%A9%20x/?X-Amz-Signature=x");
    }

    #[test]
    fn clean_path_traversal_cases() {
        for raw in [
            "/%2E%2E/etc/passwd",
            "/%2e%2E/",
            "/a/%2e%2e/%2e%2e/b",
            "/..%2f",
            "/a/..%2F..%2Fb",
            "/./../x",
            "//..//x",
            "/a/b/../../../c",
            "/.%2e",
        ] {
            assert_eq!(clean(raw), None, "{raw}");
        }
        // Escapes decode once: a double-encoded or overlong dot is a name, not a dot segment.
        assert_eq!(clean("/%252e%252e/x").as_deref(), Some("/%2e%2e/x"));
        let mut out = Vec::new();
        let span = clean_path(b"/%c0%ae%c0%ae/x", &mut out).unwrap();
        assert_eq!(span.get(&out), b"/\xc0\xae\xc0\xae/x");
        assert_eq!(clean("/..;/x").as_deref(), Some("/..;/x"));
        assert_eq!(clean("/...").as_deref(), Some("/..."));
        assert_eq!(
            clean("/a\\..\\b").as_deref(),
            Some("/a\\..\\b"),
            "backslash is a name byte"
        );
        assert_eq!(clean("/a/b/%2e/./c/%2E%2E").as_deref(), Some("/a/b/"));
        let deep = "/a".repeat(40) + &"/..".repeat(40);
        assert_eq!(
            clean(&deep).as_deref(),
            Some("/"),
            "deeper than the inline stack"
        );
        assert_eq!(clean(&(deep + "/..")), None);
    }

    /// The path steps compare on a site that lets requests through by it, and the target sent
    /// to the origin; `None` when the request is refused.
    fn judged(target: &[u8]) -> Option<(String, String)> {
        let mut head = RequestHead::new();
        head.set_line(b"GET", target, Version::Http11).ok()?;
        head.judge_path().ok()?;
        Some(both(&head))
    }

    fn both(head: &RequestHead) -> (String, String) {
        let mut sent = Vec::new();
        head.write_upstream_target(&mut sent);
        let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
        (text(head.path().as_bytes()), text(&sent))
    }

    #[test]
    fn a_judged_path_is_the_one_an_origin_acts_on() {
        let cases = [
            ("/admin/users?a=;b", "/admin/users", "/admin/users?a=;b"),
            (
                "/app;jsessionid=1/x;y?q",
                "/app/x",
                "/app;jsessionid=1/x;y?q",
            ),
            ("/admin%3bx", "/admin", "/admin%3bx"),
            ("/;x/admin", "/admin", "/;x/admin"),
            ("/admin/;x", "/admin/", "/admin/;x"),
            ("//x/admin/users", "/x/admin/users", "/x/admin/users"),
            ("//admin;x?q=%20", "/admin", "/admin?q=%20"),
            ("/%2Fx/admin", "/x/admin", "/x/admin"),
            ("/a//b", "/a/b", "/a//b"),
            ("/group%2Fproject", "/group/project", "/group%2Fproject"),
            ("/a...", "/a...", "/a..."),
            ("/.well-known/x", "/.well-known/x", "/.well-known/x"),
            ("/...", "/...", "/..."),
            ("http://h/admin;x?q", "/admin", "/admin?q"),
            ("http://h", "/", "/"),
        ];
        for (target, path, sent) in cases {
            let want = Some((path.to_owned(), sent.to_owned()));
            assert_eq!(judged(target.as_bytes()), want, "{target}");
        }
        let (path, sent) = judged("/caf\u{e9}".as_bytes()).unwrap();
        assert_eq!((&*path, &*sent), ("/caf\u{e9}", "/caf%C3%A9"));
    }

    #[test]
    fn a_path_that_origins_read_differently_is_refused() {
        for target in [
            "/x/..\\admin/users",
            "/x/..%5cadmin/users",
            "/x/..;/admin/users",
            "/x/..;a=b/admin/users",
            "/x/..%3b/admin/users",
            "/admin/..%2fpublic/x",
            "/x/%2e%2e/admin",
            "/x/%252e%252E/admin",
            "/x/.%252e;y/admin",
            "/;%2fx/admin",
            "/x%3by%2Fadmin",
            "/;%3F/admin%3Fx",
            "/admin;%23",
            "/x/../admin",
            "/./admin",
            "/admin/.",
            "/admin%00",
            "/admin%0a",
            "/admin%7f",
            // What is no text is no match for the `.` of a regex.
            "/admin/%FF",
            "/admin/%c3",
            "/caf%C3%A9/%e9",
        ] {
            assert_eq!(judged(target.as_bytes()), None, "{target}");
        }
        assert_eq!(judged(b"/admin\xa0"), None);
    }

    #[test]
    fn a_judged_path_stays_one_through_the_steps_that_change_it() {
        let mut head = RequestHead::new();
        head.set_line(b"GET", b"/api/x;a=1/y", Version::Http11)
            .unwrap();
        head.judge_path().unwrap();
        assert!(head.strip_prefix(b"/api"));
        assert_eq!(both(&head), ("/x/y".into(), "/x;a=1/y".into()));

        head.clear();
        head.set_line(b"GET", b"/api//x/admin", Version::Http11)
            .unwrap();
        head.judge_path().unwrap();
        assert!(head.strip_prefix(b"/api"));
        assert_eq!(both(&head), ("/x/admin".into(), "/x/admin".into()));

        head.rewrite_parts(b"/admin;x", None).unwrap();
        assert_eq!(both(&head), ("/admin".into(), "/admin".into()));
        assert_eq!(head.rewrite_parts(b"/x/..;/admin", None), Err(BadPath));
        assert_eq!(head.rewrite_parts(b"admin", None), Err(BadPath));
        head.clear();
        head.set_line(b"GET", b"/", Version::Http11).unwrap();
        head.rewrite_parts(b"/admin;x", None).unwrap();
        assert_eq!(both(&head).0, "/admin;x");
    }

    /// What an origin makes of a request-target.
    #[derive(Clone, Debug)]
    struct Origin {
        /// Decodes the path before it splits it into segments, not each segment after.
        decodes_first: bool,
        /// Resolves dot segments of the encoded path, before anything else.
        resolves_first: bool,
        merges_slashes: bool,
        /// Cuts `;` and what follows off a segment.
        cuts_parameters: bool,
        /// Reads `//host/path` as a URL.
        reads_a_host: bool,
        /// Ends the path at a NUL, and trims other bytes that are no letters.
        trims: bool,
        /// Ends the path at a decoded `?` or `#`, before it splits it.
        ends: bool,
    }

    impl Origin {
        fn segments(&self, target: &[u8]) -> Vec<Vec<u8>> {
            let mut path = split_query(target).0.to_vec();
            if self.trims {
                while path.last().is_some_and(|b| !b.is_ascii_graphic()) {
                    path.pop();
                }
            }
            if self.reads_a_host && path.starts_with(b"//") {
                let host = path[2..].iter().position(|&b| b == b'/');
                path.drain(..host.map_or(path.len(), |n| n + 2));
            }
            let split = |path: &[u8]| -> Vec<Vec<u8>> {
                path.split(|&b| b == b'/' || b == b'\\')
                    .skip(1)
                    .map(<[u8]>::to_vec)
                    .collect()
            };
            let decoded = |raw: &[u8]| {
                let mut out = Vec::new();
                decode(raw, &mut out).expect("a target that was taken has valid escapes");
                out
            };
            let mut segments = split(&path);
            if self.resolves_first {
                segments = self.resolved(segments);
            }
            if self.decodes_first {
                let mut path = Vec::new();
                for segment in &segments {
                    path.push(b'/');
                    path.extend(decoded(segment));
                }
                segments = split(&path);
            } else {
                segments = segments.iter().map(|s| decoded(s)).collect();
            }
            if self.ends {
                let end = |b: &u8| *b == b'?' || *b == b'#';
                if let Some(last) = segments.iter().position(|s| s.iter().any(end)) {
                    segments.truncate(last + 1);
                    let at = segments[last].iter().position(end);
                    segments[last].truncate(at.unwrap_or_default());
                }
            }
            if self.trims {
                for segment in &mut segments {
                    let end = segment.iter().position(|b| b.is_ascii_control());
                    segment.truncate(end.unwrap_or(segment.len()));
                }
            }
            self.resolved(segments)
        }

        fn resolved(&self, segments: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
            let mut out: Vec<Vec<u8>> = Vec::new();
            for mut segment in segments {
                if self.cuts_parameters {
                    let end = segment.iter().position(|&b| b == b';');
                    segment.truncate(end.unwrap_or(segment.len()));
                }
                match &segment[..] {
                    b"." => {}
                    b".." => drop(out.pop()),
                    b"" if self.merges_slashes => {}
                    _ => out.push(segment),
                }
            }
            out
        }
    }

    fn origin() -> impl Strategy<Value = Origin> {
        any::<[bool; 7]>().prop_map(|on| Origin {
            decodes_first: on[0],
            resolves_first: on[1],
            merges_slashes: on[2],
            cuts_parameters: on[3],
            reads_a_host: on[4],
            trims: on[5],
            ends: on[6],
        })
    }

    /// Paths made of the pieces that origins read differently.
    pub(crate) fn odd_path() -> impl Strategy<Value = Vec<u8>> {
        let piece = proptest::sample::select(vec![
            &b"/"[..],
            b"/",
            b"/",
            b"\\",
            b"%2f",
            b"%5C",
            b".",
            b"..",
            b"%2e",
            b"%252e",
            b";",
            b"%3b",
            b"%2F",
            b"%3F",
            b"%23",
            b"x",
            b"y=1",
            b"admin",
            b"Admin",
            b"%61dmin",
            b"%00",
            b"%0a",
            b"\xa0",
            b"%a0",
            b"%ff",
            b"%c3",
            b"%C3%a9",
        ]);
        proptest::collection::vec(piece, 0..9)
            .prop_map(|pieces| [b"/".to_vec(), pieces.concat()].concat())
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(100_000))]

        /// What an origin finds in a request is one of the paths that steps compare: no page is
        /// guarded for it and open for them, and none is open for it and guarded for them.
        #[test]
        fn every_origin_reads_one_of_the_paths_that_steps_compare(
            path in odd_path(),
            origin in origin(),
            change in 0..3,
        ) {
            let mut head = RequestHead::new();
            let target = match change {
                0 => path.clone(),
                1 => [&b"/api"[..], &path].concat(),
                _ => b"/".to_vec(),
            };
            if head.set_line(b"GET", &target, Version::Http11).is_err() || head.judge_path().is_err() {
                return Ok(());
            }
            match change {
                0 => {}
                1 => prop_assert!(head.strip_prefix(b"/api")),
                _ if head.rewrite_parts(&path, None).is_err() => return Ok(()),
                _ => {}
            }
            let mut sent = Vec::new();
            head.write_upstream_target(&mut sent);
            // A slash that is no slash to it is `%2F` to the steps.
            let text = |name: Vec<u8>| {
                name.split(|&b| b == b'/').collect::<Vec<_>>().join(&b"%2F"[..])
            };
            let names = |path: Vec<Vec<u8>>| -> Vec<Vec<u8>> {
                path.into_iter().filter(|name| !name.is_empty()).map(text).collect()
            };
            let found = names(origin.segments(&sent));
            let compared: Vec<_> = head
                .readings()
                .map(|path| names(path.split(|&b| b == b'/').map(<[u8]>::to_vec).collect()))
                .collect();
            prop_assert!(compared.contains(&found), "{:?} is sent as {:?}, read as {:?}",
                String::from_utf8_lossy(&path), String::from_utf8_lossy(&sent),
                found.iter().map(|name| String::from_utf8_lossy(name)).collect::<Vec<_>>());
        }
    }

    #[test]
    fn a_path_has_every_reading_that_origins_make_of_it() {
        let cases: [(&str, &[&str]); 10] = [
            ("/a/b%20c", &["/a/b c"]),
            ("/public%2Fadmin", &["/public/admin", "/public%2Fadmin"]),
            ("/public;x/admin", &["/public/admin", "/public;x/admin"]),
            ("/;x/public/a", &["/public/a", "/;x/public/a"]),
            ("/admin%3Fx", &["/admin", "/admin?x"]),
            ("/admin%23/x", &["/admin", "/admin#/x"]),
            ("/a%252Fb", &["/a%2Fb"]),
            (
                "/a%2Fb;.php",
                &["/a/b", "/a%2Fb", "/a/b;.php", "/a%2Fb;.php"],
            ),
            // Sent as the one path it is compared as.
            ("//public%2Fadmin", &["/public/admin"]),
            ("http://h/public%2Fadmin", &["/public/admin"]),
        ];
        let read = |head: &RequestHead| -> Vec<String> {
            let text = |path: &[u8]| String::from_utf8_lossy(path).into_owned();
            head.readings().map(text).collect()
        };
        let mut head = RequestHead::new();
        for (target, want) in cases {
            head.clear();
            head.set_line(b"GET", target.as_bytes(), Version::Http11)
                .unwrap();
            head.judge_path().unwrap();
            assert_eq!(read(&head), want, "{target}");
        }
        head.clear();
        head.set_line(b"GET", b"/app/a%2Fb", Version::Http11)
            .unwrap();
        head.judge_path().unwrap();
        assert!(head.strip_prefix(b"/app"));
        assert_eq!(read(&head), ["/a/b", "/a%2Fb"]);
        assert_eq!(both(&head).1, "/a%2Fb");
        head.clear();
        head.set_line(b"GET", b"/app%2Fa%2Fb", Version::Http11)
            .unwrap();
        head.judge_path().unwrap();
        assert!(head.strip_prefix(b"/app"));
        assert_eq!(
            (read(&head), both(&head).1),
            (vec!["/a/b".into()], "/a/b".into())
        );
        head.clear();
        head.set_line(b"GET", b"/a%2Fb", Version::Http11).unwrap();
        head.judge_path().unwrap();
        head.rewrite_parts(b"/x/a?b", None).unwrap();
        assert_eq!(read(&head), ["/x/a"]);
    }

    #[test]
    fn status_text_and_bounds() {
        assert_eq!(Status::NOT_FOUND.text(), "Not Found");
        assert_eq!(Status::new(599).unwrap().text(), "");
        assert!(Status::new(99).is_none());
        assert!(Status::new(1000).is_none());
        assert!(!Status::NOT_MODIFIED.has_body());
    }
}
