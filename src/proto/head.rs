//! Request heads of HTTP/2 and HTTP/3. Both carry a request as pseudo-header fields followed
//! by fields with lowercase names (RFC 9113 section 8, RFC 9114 section 4), so one builder
//! judges the fields of either as they are decoded and writes them into a [`RequestHead`].

use crate::msg::{RequestHead, Status, Version, is_authority};

/// The protocol a head arrived over. The two differ in what a field section may decode to,
/// and in what they make of a few faults.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Wire {
    H2,
    H3,
}

/// What a listener and its protocol let a request head hold.
#[derive(Clone, Copy)]
pub(super) struct Limits {
    /// Fields, the pseudo-header fields aside.
    pub fields: u32,
    /// Names and values plus 32 bytes per field (RFC 9113 section 6.5.2, RFC 9114 section
    /// 4.2.2).
    pub size: usize,
}

/// Bytes a field name may hold: token characters (RFC 9110 5.6.2) without the uppercase
/// letters, which HTTP/2 and HTTP/3 forbid in names (RFC 9113 8.2.1, RFC 9114 4.2).
static NAME_BYTE: [bool; 256] = {
    let mut table = [false; 256];
    let mut b = 0;
    while b < 256 {
        let c = b as u8;
        table[b] = c.is_ascii_lowercase()
            || c.is_ascii_digit()
            || matches!(
                c,
                b'!' | b'#'
                    | b'$'
                    | b'%'
                    | b'&'
                    | b'\''
                    | b'*'
                    | b'+'
                    | b'-'
                    | b'.'
                    | b'^'
                    | b'_'
                    | b'`'
                    | b'|'
                    | b'~'
            );
        b += 1;
    }
    table
};

/// Whether `name` is a field name a request may carry: a token without uppercase letters.
pub(super) fn token(name: &[u8]) -> bool {
    !name.is_empty() && name.iter().all(|&b| NAME_BYTE[usize::from(b)])
}

/// Whether a field value is one `wire` allows: no NUL, CR or LF, nor any other control byte
/// but a tab, which the HTTP/1.1 parser refuses, since the request is forwarded as HTTP/1.1.
/// HTTP/2 also forbids a space or a tab at either end (RFC 9113 8.2.1). HTTP/3 has no such
/// rule, and an HTTP/1.1 origin reads that padding as optional whitespace.
pub(super) fn clean(wire: Wire, value: &[u8]) -> bool {
    let padded = |end: Option<&u8>| wire == Wire::H2 && matches!(end, Some(b' ' | b'\t'));
    !padded(value.first())
        && !padded(value.last())
        && !value.iter().fold(false, |bad, &b| {
            bad | ((b < 0x20 && b != b'\t') | (b == 0x7f))
        })
}

/// Whether a field is one neither protocol's messages may carry: connection-specific, or TE
/// with another value than "trailers" (RFC 9113 8.2.2, RFC 9114 4.2).
pub(super) fn connection_specific(name: &[u8], value: &[u8]) -> bool {
    match name {
        b"connection" | b"keep-alive" | b"proxy-connection" | b"transfer-encoding" | b"upgrade" => {
            true
        }
        b"te" => !value.eq_ignore_ascii_case(b"trailers"),
        _ => false,
    }
}

/// What a request's field section amounts to.
pub(super) enum Verdict {
    /// A request for the pipeline, with its declared content-length.
    Run { length: Option<u64> },
    /// A request answered with this status without being routed.
    Respond(Status),
    /// Malformed (RFC 9113 8.1.1, RFC 9114 4.1.2): a stream error.
    Malformed,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Fate {
    Accept,
    Reject(Status),
    Malformed,
}

/// Builds a request head from the fields of a section, in the order they are decoded.
pub(super) struct HeadBuilder<'a> {
    request: &'a mut RequestHead,
    /// Pseudo-header values and the first Host, until the block ends.
    stage: &'a mut Vec<u8>,
    /// Cookie fields joined with `; ` into one, as HTTP/1.1 carries them (RFC 9113 8.2.3).
    cookies: &'a mut Vec<u8>,
    method: Option<(usize, usize)>,
    path: Option<(usize, usize)>,
    authority: Option<(usize, usize)>,
    host: Option<(usize, usize)>,
    scheme: bool,
    /// The request line is set: every pseudo-header has been seen.
    line: bool,
    regular: bool,
    count: u32,
    size: usize,
    wire: Wire,
    limits: Limits,
    length: Option<u64>,
    fate: Fate,
}

impl<'a> HeadBuilder<'a> {
    /// A builder that fills `request`. `stage` and `cookies` are scratch space, cleared here.
    pub fn new(
        request: &'a mut RequestHead,
        stage: &'a mut Vec<u8>,
        cookies: &'a mut Vec<u8>,
        wire: Wire,
        limits: Limits,
    ) -> HeadBuilder<'a> {
        request.clear();
        stage.clear();
        cookies.clear();
        HeadBuilder {
            request,
            stage,
            cookies,
            method: None,
            path: None,
            authority: None,
            host: None,
            scheme: false,
            line: false,
            regular: false,
            count: 0,
            size: 0,
            wire,
            limits,
            length: None,
            fate: Fate::Accept,
        }
    }

    fn reject(&mut self, status: Status) {
        if self.fate == Fate::Accept {
            self.fate = Fate::Reject(status);
        }
    }

    fn staged(&mut self, value: &[u8]) -> (usize, usize) {
        let start = self.stage.len();
        self.stage.extend_from_slice(value);
        (start, self.stage.len())
    }

    /// The fault of a request that does not name one authority. HTTP/3 calls the request
    /// malformed (RFC 9114 4.3.1); on HTTP/2 it is answered 400, as on HTTP/1.1.
    fn unnamed(&self) -> Fate {
        match self.wire {
            Wire::H2 => Fate::Reject(Status::BAD_REQUEST),
            Wire::H3 => Fate::Malformed,
        }
    }

    /// Takes the next field of the section.
    pub fn field(&mut self, name: &[u8], value: &[u8]) {
        // Once the request is refused, the rest of its section is decoded for the decoder's
        // sake only: a field costs nothing more, however large the entry it refers to.
        if self.fate != Fate::Accept {
            return;
        }
        self.size += name.len() + value.len() + 32;
        if self.size > self.limits.size {
            return self.reject(Status::HEADER_FIELDS_TOO_LARGE);
        }
        if !clean(self.wire, value) {
            self.fate = Fate::Malformed;
            return;
        }
        if name.first() == Some(&b':') {
            return self.pseudo(name, value);
        }
        self.regular = true;
        self.count += 1;
        if self.count > self.limits.fields {
            return self.reject(Status::HEADER_FIELDS_TOO_LARGE);
        }
        if !token(name) {
            self.fate = Fate::Malformed;
            return;
        }
        if connection_specific(name, value) {
            self.fate = Fate::Malformed;
            return;
        }
        match name {
            b"content-length" => {
                let Some(length) = crate::proto::parse_length(value) else {
                    self.fate = Fate::Malformed;
                    return;
                };
                match self.length.replace(length) {
                    None => {}
                    Some(first) if first == length => return,
                    Some(_) => {
                        self.fate = Fate::Malformed;
                        return;
                    }
                }
            }
            b"cookie" => {
                if !self.cookies.is_empty() {
                    self.cookies.extend_from_slice(b"; ");
                }
                self.cookies.extend_from_slice(value);
                return;
            }
            // One Host, naming an authority, as on HTTP/1.1 (RFC 9112 3.2).
            b"host" if self.host.is_some() || (value.is_empty() && self.wire == Wire::H3) => {
                self.fate = self.unnamed();
                return;
            }
            b"host" if !is_authority(value) => return self.reject(Status::BAD_REQUEST),
            b"host" => self.host = Some(self.staged(value)),
            _ => {}
        }
        if !self.line {
            self.set_line();
        }
        if self.fate == Fate::Accept {
            self.request.push_field(name, value);
        }
    }

    fn pseudo(&mut self, name: &[u8], value: &[u8]) {
        // Pseudo-headers come before the other fields, each at most once, and a request
        // has only these four (RFC 9113 8.3, RFC 9114 4.3).
        let seen = match name {
            b":method" => self.method.is_some(),
            b":path" => self.path.is_some(),
            b":authority" => self.authority.is_some(),
            b":scheme" => self.scheme,
            _ => true,
        };
        if self.regular || seen {
            self.fate = Fate::Malformed;
            return;
        }
        let staged = self.staged(value);
        match name {
            b":method" => self.method = Some(staged),
            b":path" => self.path = Some(staged),
            b":authority" => self.authority = Some(staged),
            _ => self.scheme = true,
        }
    }

    /// Sets the request line once the pseudo-headers are complete.
    fn set_line(&mut self) {
        self.line = true;
        if self.fate != Fate::Accept {
            return;
        }
        let Some((start, end)) = self.method else {
            self.fate = Fate::Malformed;
            return;
        };
        let method = &self.stage[start..end];
        // The method and the path become the request line an HTTP/1.1 origin reads: a
        // token and a target without a space, like the ones the HTTP/1.1 parser accepts.
        if method.is_empty() || !method.iter().all(|&b| crate::msg::is_tchar(b)) {
            self.fate = Fate::Malformed;
            return;
        }
        // CONNECT names the host and port in :authority and has neither scheme nor path
        // (RFC 9113 8.5, RFC 9114 4.4). No tunnel is offered: a method not implemented
        // (RFC 9110 9.1).
        if method == b"CONNECT" {
            let target = self.authority.is_some_and(|(start, end)| start < end);
            if !target || self.scheme || self.path.is_some() {
                self.fate = Fate::Malformed;
                return;
            }
            return self.reject(Status::NOT_IMPLEMENTED);
        }
        let path = match self.path {
            Some((start, end)) if start < end && self.scheme => &self.stage[start..end],
            _ => {
                self.fate = Fate::Malformed;
                return;
            }
        };
        let origin_form = path.first() == Some(&b'/') || path == b"*";
        let visible = path.iter().all(|b| b.is_ascii_graphic());
        let version = match self.wire {
            Wire::H2 => Version::H2,
            Wire::H3 => Version::H3,
        };
        if !origin_form || !visible || self.request.set_line(method, path, version).is_err() {
            self.reject(Status::BAD_REQUEST);
        }
    }

    /// The verdict on the section, once its last field is in. A request to run has its head
    /// in `request`.
    pub fn finish(mut self) -> Verdict {
        if !self.line {
            self.set_line();
        }
        if self.fate == Fate::Accept {
            self.name_authority();
        }
        match self.fate {
            Fate::Malformed => Verdict::Malformed,
            Fate::Reject(status) => Verdict::Respond(status),
            Fate::Accept => Verdict::Run {
                length: self.length,
            },
        }
    }

    /// Sets the routing host: `:authority`, else Host. A request with neither, or whose Host
    /// names another authority, is refused; without a Host field one is added, so an
    /// HTTP/1.1 origin gets it.
    fn name_authority(&mut self) {
        if !self.cookies.is_empty() {
            self.request.push_field(b"cookie", self.cookies);
        }
        // An empty `:authority` counts as none on HTTP/2; HTTP/3 forbids it (RFC 9114 4.3.1).
        let authority = match self.authority {
            Some((start, end)) if start == end && self.wire == Wire::H3 => {
                self.fate = self.unnamed();
                return;
            }
            Some((start, end)) if start < end => Some(&self.stage[start..end]),
            _ => None,
        };
        if authority.is_some_and(|authority| !is_authority(authority)) {
            return self.reject(Status::BAD_REQUEST);
        }
        let host = self.host.map(|(start, end)| &self.stage[start..end]);
        match (authority, host) {
            (Some(authority), Some(host)) if !authority.eq_ignore_ascii_case(host) => {
                self.fate = self.unnamed();
                return;
            }
            (Some(authority), None) => self.request.push_field(b"host", authority),
            (None, None) => {
                self.fate = self.unnamed();
                return;
            }
            _ => {}
        }
        self.request
            .set_host(authority.or(host).unwrap_or_default());
    }
}
