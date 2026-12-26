//! Request heads of HTTP/2 and HTTP/3. Both carry a request as pseudo-header fields followed
//! by fields with lowercase names (RFC 9113 section 8, RFC 9114 section 4), so one builder
//! judges the fields of either as they are decoded and writes them into a [`RequestHead`].

use crate::msg::{Known, RequestHead, Status, Version, is_authority};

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

/// What [`HeadBuilder`] makes of an HTTP/2 field from its bytes alone: whether the name is a
/// lowercase token, its tag, and whether the value is one HTTP/2 allows. An HPACK table entry
/// keeps it, so a field sent by index is not judged again on every request that names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Judged {
    tag: Known,
    token: bool,
    clean: bool,
}

impl Judged {
    pub fn of(name: &[u8], value: &[u8]) -> Judged {
        let token = token(name);
        Judged {
            tag: match token {
                true => Known::from_lowercase(name),
                false => Known::Other,
            },
            token,
            clean: clean(Wire::H2, value),
        }
    }

    /// [`Judged::of`] for an entry of the HPACK static table (RFC 7541 Appendix A), at
    /// compile time: its names are lowercase tokens but for the pseudo-header ones, and its
    /// values are all clean.
    pub const fn of_static(name: &[u8]) -> Judged {
        let pseudo = name[0] == b':';
        Judged {
            tag: match pseudo {
                true => Known::Other,
                false => Known::from_lowercase(name),
            },
            token: !pseudo,
            clean: true,
        }
    }
}

/// [`connection_specific`] for a field by its tag.
fn connection_specific_tag(tag: Known, value: &[u8]) -> bool {
    match tag {
        Known::Connection
        | Known::KeepAlive
        | Known::ProxyConnection
        | Known::TransferEncoding
        | Known::Upgrade => true,
        Known::Te => !value.eq_ignore_ascii_case(b"trailers"),
        _ => false,
    }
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
#[derive(Debug, PartialEq, Eq)]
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
        self.take(name, value, None);
    }

    /// Takes the next field of an HTTP/2 section, with what [`Judged::of`] made of it.
    pub fn judged_field(&mut self, name: &[u8], value: &[u8], judged: Judged) {
        debug_assert!(self.wire == Wire::H2, "judged as HTTP/2 allows");
        self.take(name, value, Some(judged));
    }

    fn take(&mut self, name: &[u8], value: &[u8], judged: Option<Judged>) {
        // Once the request is refused, the rest of its section is decoded for the decoder's
        // sake only: a field costs nothing more, however large the entry it refers to.
        if self.fate != Fate::Accept {
            return;
        }
        self.size += name.len() + value.len() + 32;
        if self.size > self.limits.size {
            return self.reject(Status::HEADER_FIELDS_TOO_LARGE);
        }
        if !judged.map_or_else(|| clean(self.wire, value), |j| j.clean) {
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
        if !judged.map_or_else(|| token(name), |j| j.token) {
            self.fate = Fate::Malformed;
            return;
        }
        // The name is a lowercase token, so its tag is the one the head would give it.
        let tag = judged.map_or_else(|| Known::from_lowercase(name), |j| j.tag);
        if connection_specific_tag(tag, value) {
            self.fate = Fate::Malformed;
            return;
        }
        match tag {
            Known::ContentLength => {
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
            Known::Cookie => {
                if !self.cookies.is_empty() {
                    self.cookies.extend_from_slice(b"; ");
                }
                self.cookies.extend_from_slice(value);
                return;
            }
            // One Host, naming an authority, as on HTTP/1.1 (RFC 9112 3.2).
            Known::Host if self.host.is_some() || (value.is_empty() && self.wire == Wire::H3) => {
                self.fate = self.unnamed();
                return;
            }
            Known::Host if !is_authority(value) => return self.reject(Status::BAD_REQUEST),
            Known::Host => self.host = Some(self.staged(value)),
            _ => {}
        }
        if !self.line {
            self.set_line();
        }
        if self.fate == Fate::Accept {
            // `clean` refused CR, LF and NUL in the value.
            self.request.fields.push_lowercase(name, tag, value, true);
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
            self.request
                .fields
                .push_lowercase(b"cookie", Known::Cookie, self.cookies, true);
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
            (Some(authority), None) => {
                self.request
                    .fields
                    .push_lowercase(b"host", Known::Host, authority, true)
            }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::msg::Method;

    const LIMITS: Limits = Limits {
        fields: 8,
        size: 1024,
    };

    /// The verdict on a head of `fields`, and the head they filled.
    fn built(wire: Wire, fields: &[(&str, &str)]) -> (Verdict, RequestHead) {
        let mut request = RequestHead::new();
        let (mut stage, mut cookies) = (Vec::new(), Vec::new());
        let mut builder = HeadBuilder::new(&mut request, &mut stage, &mut cookies, wire, LIMITS);
        for (name, value) in fields {
            builder.field(name.as_bytes(), value.as_bytes());
        }
        (builder.finish(), request)
    }

    fn verdict(wire: Wire, fields: &[(&str, &str)]) -> Verdict {
        built(wire, fields).0
    }

    const RUN: Verdict = Verdict::Run { length: None };
    const BAD_REQUEST: Verdict = Verdict::Respond(Status::BAD_REQUEST);
    const TOO_LARGE: Verdict = Verdict::Respond(Status::HEADER_FIELDS_TOO_LARGE);

    /// A GET of `/` over https, with `rest` after its pseudo-header fields.
    fn get<'a>(authority: Option<&'a str>, rest: &[(&'a str, &'a str)]) -> Vec<(&'a str, &'a str)> {
        let mut fields = vec![(":method", "GET"), (":scheme", "https"), (":path", "/")];
        fields.extend(authority.map(|authority| (":authority", authority)));
        fields.extend_from_slice(rest);
        fields
    }

    #[test]
    fn a_head_is_filled_from_its_pseudo_headers_and_fields() {
        let fields = [
            (":method", "POST"),
            (":scheme", "https"),
            (":authority", "Files.Example:8443"),
            (":path", "/a/../b%20c?x=1"),
            ("cookie", "a=1"),
            ("accept", "*/*"),
            ("content-length", "12"),
            ("cookie", "b=2"),
        ];
        for (wire, version) in [(Wire::H2, Version::H2), (Wire::H3, Version::H3)] {
            let (verdict, head) = built(wire, &fields);
            assert_eq!(verdict, Verdict::Run { length: Some(12) });
            assert_eq!(head.method, Method::Post);
            assert_eq!(head.version, version);
            assert_eq!(head.path().as_bytes(), b"/b c");
            assert_eq!(head.query(), Some(&b"x=1"[..]));
            assert_eq!(head.raw_target(), b"/a/../b%20c?x=1");
            assert_eq!(head.host(), b"files.example");
            let fields: Vec<_> = (head.fields.live())
                .map(|(name, value, _)| (name.to_vec(), value.to_vec()))
                .collect();
            assert_eq!(
                fields,
                [
                    (b"accept".to_vec(), b"*/*".to_vec()),
                    (b"content-length".to_vec(), b"12".to_vec()),
                    (b"cookie".to_vec(), b"a=1; b=2".to_vec()),
                    (b"host".to_vec(), b"Files.Example:8443".to_vec()),
                ],
                "cookie crumbs are joined and Host comes from :authority"
            );
        }
    }

    #[test]
    fn a_host_field_names_the_authority_when_no_pseudo_header_does() {
        for wire in [Wire::H2, Wire::H3] {
            let (ran, head) = built(wire, &get(None, &[("host", "B.example")]));
            assert_eq!(ran, RUN);
            assert_eq!(head.host(), b"b.example");
            assert_eq!(head.fields.get(Known::Host), Some(&b"B.example"[..]));
            let same = get(Some("b.example"), &[("host", "B.Example")]);
            assert_eq!(verdict(wire, &same), RUN, "the same authority twice");
        }
    }

    /// RFC 9114 section 4.3.1 calls a request without one authority malformed; on HTTP/2 it
    /// is answered 400, as on HTTP/1.1.
    #[test]
    fn a_request_that_names_no_single_authority_is_refused_by_its_protocols_rule() {
        let cases: &[(Vec<(&str, &str)>, &str)] = &[
            (get(None, &[]), "neither :authority nor Host"),
            (
                get(Some("a.example"), &[("host", "b.example")]),
                "a Host that names another authority",
            ),
            (
                get(None, &[("host", "a.example"), ("host", "a.example")]),
                "two Host fields",
            ),
        ];
        for (fields, why) in cases {
            assert_eq!(verdict(Wire::H2, fields), BAD_REQUEST, "{why}");
            assert_eq!(verdict(Wire::H3, fields), Verdict::Malformed, "{why}");
        }
        // An empty :authority counts as none on HTTP/2 and is forbidden on HTTP/3, as is an
        // empty Host.
        let empty = get(Some(""), &[("host", "a.example")]);
        assert_eq!(verdict(Wire::H2, &empty), RUN);
        assert_eq!(verdict(Wire::H3, &empty), Verdict::Malformed);
        assert_eq!(verdict(Wire::H2, &get(Some(""), &[])), BAD_REQUEST);
        assert_eq!(verdict(Wire::H3, &get(Some(""), &[])), Verdict::Malformed);
        let empty_host = get(None, &[("host", "")]);
        assert_eq!(verdict(Wire::H3, &empty_host), Verdict::Malformed);
    }

    /// What neither protocol routes: an authority that names more than a host and a port, whose
    /// site would be picked by a part of it, and a path that climbs out of the root.
    #[test]
    fn an_authority_or_a_path_that_cannot_be_routed_is_answered_400() {
        for wire in [Wire::H2, Wire::H3] {
            for authority in [
                "a.example:x@b.example",
                "a.example:abc",
                "a.example:1,b.example",
                "[::1]b.example",
                "[::1",
            ] {
                let given = get(Some(authority), &[]);
                assert_eq!(verdict(wire, &given), BAD_REQUEST, "{authority}");
                let host = get(None, &[("host", authority)]);
                assert_eq!(verdict(wire, &host), BAD_REQUEST, "{authority}");
            }
            for path in ["/../x", "x", "/a b", "/a#b"] {
                let fields = [
                    (":method", "GET"),
                    (":scheme", "https"),
                    (":authority", "a.example"),
                    (":path", path),
                ];
                assert_eq!(verdict(wire, &fields), BAD_REQUEST, "{path}");
            }
        }
    }

    /// RFC 9113 section 8.2.1 forbids a value that starts or ends with a space or a tab.
    /// RFC 9114 has no such rule.
    #[test]
    fn a_padded_value_is_malformed_on_http2_alone() {
        for padded in [" v", "v ", "\tv", "v\t"] {
            let fields = get(Some("a.example"), &[("x-padded", padded)]);
            assert_eq!(verdict(Wire::H2, &fields), Verdict::Malformed, "{padded:?}");
            assert_eq!(verdict(Wire::H3, &fields), RUN, "{padded:?}");
        }
        for wire in [Wire::H2, Wire::H3] {
            for control in ["a\rb", "a\nb", "a\0b", "a\x7fb", "a\x01b"] {
                let fields = get(Some("a.example"), &[("x-control", control)]);
                assert_eq!(verdict(wire, &fields), Verdict::Malformed, "{control:?}");
            }
            let tab = get(Some("a.example"), &[("x-tab", "a\tb")]);
            assert_eq!(verdict(wire, &tab), RUN);
        }
    }

    /// RFC 9113 section 8.3 and RFC 9114 section 4.3: the pseudo-header fields of a request,
    /// each once, ahead of every other field.
    #[test]
    fn pseudo_headers_out_of_their_rules_are_malformed() {
        let authority = (":authority", "a.example");
        let cases: &[(&[(&str, &str)], &str)] = &[
            (
                &[(":scheme", "https"), (":path", "/"), authority],
                "no :method",
            ),
            (
                &[(":method", "GET"), (":path", "/"), authority],
                "no :scheme",
            ),
            (
                &[(":method", "GET"), (":scheme", "https"), authority],
                "no :path",
            ),
            (
                &[
                    (":method", "GET"),
                    (":scheme", "https"),
                    (":path", ""),
                    authority,
                ],
                "an empty :path",
            ),
            (
                &[
                    (":method", "GET"),
                    (":scheme", "https"),
                    (":path", "/"),
                    (":path", "/"),
                    authority,
                ],
                "a repeated :path",
            ),
            (
                &[
                    (":method", "GET"),
                    (":scheme", "https"),
                    authority,
                    ("age", "0"),
                    (":path", "/"),
                ],
                "a :path after a field",
            ),
            (
                &[
                    (":method", "GET"),
                    (":scheme", "https"),
                    (":path", "/"),
                    authority,
                    (":status", "200"),
                ],
                "a pseudo-header of responses",
            ),
            (
                &[
                    (":method", "GET"),
                    (":scheme", "https"),
                    (":path", "/"),
                    authority,
                    (":foo", "bar"),
                ],
                "a pseudo-header no one defined",
            ),
            (
                &[
                    (":method", "G ET"),
                    (":scheme", "https"),
                    (":path", "/"),
                    authority,
                ],
                "a method that is no token",
            ),
            (
                &[
                    (":method", "CONNECT"),
                    (":scheme", "https"),
                    (":path", "/"),
                    authority,
                ],
                "CONNECT with a scheme and a path",
            ),
            (&[(":method", "CONNECT")], "CONNECT without an authority"),
        ];
        for wire in [Wire::H2, Wire::H3] {
            for (fields, why) in cases {
                assert_eq!(verdict(wire, fields), Verdict::Malformed, "{why}");
            }
            // No tunnel is offered.
            let connect = [(":method", "CONNECT"), authority];
            assert_eq!(
                verdict(wire, &connect),
                Verdict::Respond(Status::NOT_IMPLEMENTED)
            );
        }
    }

    #[test]
    fn fields_out_of_their_rules_are_malformed() {
        let cases: &[(&[(&str, &str)], &str)] = &[
            (&[("X-Upper", "v")], "an uppercase name"),
            (&[("x-\"", "v")], "a name that is no token"),
            (&[("", "v")], "an empty name"),
            (&[("connection", "close")], "connection"),
            (&[("keep-alive", "timeout=5")], "keep-alive"),
            (&[("proxy-connection", "keep-alive")], "proxy-connection"),
            (&[("transfer-encoding", "chunked")], "transfer-encoding"),
            (&[("upgrade", "websocket")], "upgrade"),
            (&[("te", "gzip")], "te other than trailers"),
            (&[("content-length", "5x")], "a length that is no number"),
            (&[("content-length", "+5")], "a signed length"),
            (
                &[("content-length", "5"), ("content-length", "6")],
                "two lengths",
            ),
        ];
        for wire in [Wire::H2, Wire::H3] {
            for (fields, why) in cases {
                let fields = get(Some("a.example"), fields);
                assert_eq!(verdict(wire, &fields), Verdict::Malformed, "{why}");
            }
            let fine = get(
                Some("a.example"),
                &[
                    ("te", "trailers"),
                    ("content-length", "5"),
                    ("content-length", "5"),
                    ("x-!#$%&'*+.^_`|~0", "v"),
                ],
            );
            assert_eq!(verdict(wire, &fine), Verdict::Run { length: Some(5) });
        }
    }

    /// A head of more fields or more bytes than its limits is answered 431, and nothing
    /// past the limit is stored.
    #[test]
    fn a_head_past_its_limits_is_answered_431() {
        for wire in [Wire::H2, Wire::H3] {
            let ages = vec![("age", "0"); LIMITS.fields as usize];
            assert_eq!(verdict(wire, &get(Some("a.example"), &ages)), RUN);
            let ages = vec![("age", "0"); LIMITS.fields as usize + 1];
            let (refused, head) = built(wire, &get(Some("a.example"), &ages));
            assert_eq!(refused, TOO_LARGE);
            assert!(head.fields.live().count() <= LIMITS.fields as usize);

            // The pseudo-header fields count 7 + 3, 7 + 5, 5 + 1 and 10 + 9, each with 32
            // more; the last field brings the head to the limit, or one byte past it.
            let fixed = (10 + 12 + 6 + 19) + 4 * 32;
            let fits = "v".repeat(LIMITS.size - fixed - "x-long".len() - 32);
            let fields = get(Some("a.example"), &[("x-long", &fits)]);
            assert_eq!(verdict(wire, &fields), RUN);
            let over = format!("{fits}v");
            let fields = get(Some("a.example"), &[("x-long", &over)]);
            assert_eq!(verdict(wire, &fields), TOO_LARGE);
        }
    }
}
