//! QPACK (RFC 9204) field sections as the HTTP/3 driver writes them.
//!
//! A section here refers to the static table and carries every other name and value as a
//! literal, never to the dynamic table: it is whole in its HEADERS frame, the client decodes
//! it without waiting on the encoder stream, and one stream cannot block another (section
//! 2.1.2). Literals take the Huffman code of HPACK (section 4.1.2) where that is shorter.

use super::h2::huffman;
use crate::msg::Status;
use bytes::Bytes;
use std::cell::RefCell;

/// What a field costs against SETTINGS_MAX_FIELD_SECTION_SIZE beyond its name and value
/// (RFC 9114 section 4.2.2).
const FIELD_OVERHEAD: u64 = 32;

/// A response's field section while it is written.
pub(crate) struct Section<'a> {
    out: &'a mut Vec<u8>,
    size: u64,
}

/// Writes the field section of a response with `status`; `fields` adds its fields. Returns
/// the section and its size as SETTINGS_MAX_FIELD_SECTION_SIZE counts it.
pub(crate) fn response(status: Status, fields: impl FnOnce(&mut Section<'_>)) -> (Bytes, u64) {
    thread_local! {
        static SCRATCH: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
    }
    SCRATCH.with_borrow_mut(|out| {
        out.clear();
        // Required Insert Count 0 and Base 0 (section 4.5.1): no dynamic table entry is used.
        out.extend_from_slice(&[0, 0]);
        let mut section = Section { out, size: 0 };
        section.status(status.code());
        fields(&mut section);
        (Bytes::copy_from_slice(section.out), section.size)
    })
}

impl Section<'_> {
    fn status(&mut self, code: u16) {
        self.size += (b":status".len() + 3) as u64 + FIELD_OVERHEAD;
        let index = match code {
            103 => 24,
            200 => 25,
            304 => 26,
            404 => 27,
            503 => 28,
            100 => 63,
            204 => 64,
            206 => 65,
            302 => 66,
            400 => 67,
            403 => 68,
            421 => 69,
            425 => 70,
            500 => 71,
            _ => {
                let digits = [
                    b'0' + (code / 100 % 10) as u8,
                    b'0' + (code / 10 % 10) as u8,
                    b'0' + (code % 10) as u8,
                ];
                integer(self.out, 4, NAME_REFERENCE, STATUS);
                return string(self.out, 7, 0, &digits);
            }
        };
        integer(self.out, 6, INDEXED, index);
    }

    /// Appends a field. A field that may not be sent is left out: a name that is not a
    /// lowercase token (RFC 9114 section 4.2) or a value with a control byte but a tab.
    pub fn field(&mut self, name: &[u8], value: &[u8]) {
        if !token(name) || !sendable(value) {
            return;
        }
        self.size += (name.len() + value.len()) as u64 + FIELD_OVERHEAD;
        let Some(entries) = entries(name) else {
            string(self.out, 3, LITERAL_NAME, name);
            return string(self.out, 7, 0, value);
        };
        let exact = entries
            .iter()
            .find(|&&index| STATIC[usize::from(index)].1 == value);
        match exact {
            Some(&index) => integer(self.out, 6, INDEXED, index.into()),
            None => {
                integer(self.out, 4, NAME_REFERENCE, entries[0].into());
                string(self.out, 7, 0, value);
            }
        }
    }
}

/// Indexed field line, static table (section 4.5.2): `1`, `T` = 1, a 6-bit index.
const INDEXED: u8 = 0b1100_0000;
/// Literal field line with name reference, static table (section 4.5.4): `01`, `N` = 0,
/// `T` = 1, a 4-bit index, then the value.
const NAME_REFERENCE: u8 = 0b0101_0000;
/// Literal field line with literal name (section 4.5.6): `001`, `N` = 0, then the name with
/// a 3-bit length and the value.
const LITERAL_NAME: u8 = 0b0010_0000;
/// The first static entry named `:status`.
const STATUS: usize = 24;

/// A prefixed integer (RFC 7541 section 5.1) under `flags`.
fn integer(out: &mut Vec<u8>, prefix: u32, flags: u8, value: usize) {
    let mask = (1usize << prefix) - 1;
    if value < mask {
        return out.push(flags | value as u8);
    }
    out.push(flags | mask as u8);
    let mut rest = value - mask;
    while rest >= 0x80 {
        out.push(rest as u8 | 0x80);
        rest >>= 7;
    }
    out.push(rest as u8);
}

/// A string literal (section 4.1.2) under `flags`: the `H` bit above a length of `prefix`
/// bits, then the string, in the Huffman code when that is shorter.
fn string(out: &mut Vec<u8>, prefix: u32, flags: u8, plain: &[u8]) {
    let coded = huffman::coded_len(plain);
    if coded < plain.len() {
        integer(out, prefix, flags | 1 << prefix, coded);
        huffman::encode(plain, out);
    } else {
        integer(out, prefix, flags, plain.len());
        out.extend_from_slice(plain);
    }
}

/// Whether `name` is a field name HTTP/3 may carry: a token without uppercase letters.
fn token(name: &[u8]) -> bool {
    let valid =
        |&b: &u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b"!#$%&'*+-.^_`|~".contains(&b);
    !name.is_empty() && name.iter().all(valid)
}

/// Whether a field value may be sent: no control byte but a tab. NUL, CR and LF would let a
/// value end the field for a peer that forwards it as HTTP/1.1.
fn sendable(value: &[u8]) -> bool {
    !value.iter().any(|&b| (b < 0x20 && b != b'\t') || b == 0x7f)
}

/// The static table (RFC 9204 Appendix A): a name and a value per index.
const STATIC: [(&[u8], &[u8]); 99] = [
    (b":authority", b""),
    (b":path", b"/"),
    (b"age", b"0"),
    (b"content-disposition", b""),
    (b"content-length", b"0"),
    (b"cookie", b""),
    (b"date", b""),
    (b"etag", b""),
    (b"if-modified-since", b""),
    (b"if-none-match", b""),
    (b"last-modified", b""),
    (b"link", b""),
    (b"location", b""),
    (b"referer", b""),
    (b"set-cookie", b""),
    (b":method", b"CONNECT"),
    (b":method", b"DELETE"),
    (b":method", b"GET"),
    (b":method", b"HEAD"),
    (b":method", b"OPTIONS"),
    (b":method", b"POST"),
    (b":method", b"PUT"),
    (b":scheme", b"http"),
    (b":scheme", b"https"),
    (b":status", b"103"),
    (b":status", b"200"),
    (b":status", b"304"),
    (b":status", b"404"),
    (b":status", b"503"),
    (b"accept", b"*/*"),
    (b"accept", b"application/dns-message"),
    (b"accept-encoding", b"gzip, deflate, br"),
    (b"accept-ranges", b"bytes"),
    (b"access-control-allow-headers", b"cache-control"),
    (b"access-control-allow-headers", b"content-type"),
    (b"access-control-allow-origin", b"*"),
    (b"cache-control", b"max-age=0"),
    (b"cache-control", b"max-age=2592000"),
    (b"cache-control", b"max-age=604800"),
    (b"cache-control", b"no-cache"),
    (b"cache-control", b"no-store"),
    (b"cache-control", b"public, max-age=31536000"),
    (b"content-encoding", b"br"),
    (b"content-encoding", b"gzip"),
    (b"content-type", b"application/dns-message"),
    (b"content-type", b"application/javascript"),
    (b"content-type", b"application/json"),
    (b"content-type", b"application/x-www-form-urlencoded"),
    (b"content-type", b"image/gif"),
    (b"content-type", b"image/jpeg"),
    (b"content-type", b"image/png"),
    (b"content-type", b"text/css"),
    (b"content-type", b"text/html; charset=utf-8"),
    (b"content-type", b"text/plain"),
    (b"content-type", b"text/plain;charset=utf-8"),
    (b"range", b"bytes=0-"),
    (b"strict-transport-security", b"max-age=31536000"),
    (
        b"strict-transport-security",
        b"max-age=31536000; includesubdomains",
    ),
    (
        b"strict-transport-security",
        b"max-age=31536000; includesubdomains; preload",
    ),
    (b"vary", b"accept-encoding"),
    (b"vary", b"origin"),
    (b"x-content-type-options", b"nosniff"),
    (b"x-xss-protection", b"1; mode=block"),
    (b":status", b"100"),
    (b":status", b"204"),
    (b":status", b"206"),
    (b":status", b"302"),
    (b":status", b"400"),
    (b":status", b"403"),
    (b":status", b"421"),
    (b":status", b"425"),
    (b":status", b"500"),
    (b"accept-language", b""),
    (b"access-control-allow-credentials", b"FALSE"),
    (b"access-control-allow-credentials", b"TRUE"),
    (b"access-control-allow-headers", b"*"),
    (b"access-control-allow-methods", b"get"),
    (b"access-control-allow-methods", b"get, post, options"),
    (b"access-control-allow-methods", b"options"),
    (b"access-control-expose-headers", b"content-length"),
    (b"access-control-request-headers", b"content-type"),
    (b"access-control-request-method", b"get"),
    (b"access-control-request-method", b"post"),
    (b"alt-svc", b"clear"),
    (b"authorization", b""),
    (
        b"content-security-policy",
        b"script-src 'none'; object-src 'none'; base-uri 'none'",
    ),
    (b"early-data", b"1"),
    (b"expect-ct", b""),
    (b"forwarded", b""),
    (b"if-range", b""),
    (b"origin", b""),
    (b"purpose", b"prefetch"),
    (b"server", b""),
    (b"timing-allow-origin", b"*"),
    (b"upgrade-insecure-requests", b"1"),
    (b"user-agent", b""),
    (b"x-forwarded-for", b""),
    (b"x-frame-options", b"deny"),
    (b"x-frame-options", b"sameorigin"),
];

/// The static table's entries of a field name, lowest index first. Pseudo-header names are
/// left out: `:status` is written apart, and a response head holds no other.
fn entries(name: &[u8]) -> Option<&'static [u8]> {
    Some(match name {
        b"age" => &[2],
        b"content-disposition" => &[3],
        b"content-length" => &[4],
        b"cookie" => &[5],
        b"date" => &[6],
        b"etag" => &[7],
        b"if-modified-since" => &[8],
        b"if-none-match" => &[9],
        b"last-modified" => &[10],
        b"link" => &[11],
        b"location" => &[12],
        b"referer" => &[13],
        b"set-cookie" => &[14],
        b"accept" => &[29, 30],
        b"accept-encoding" => &[31],
        b"accept-ranges" => &[32],
        b"access-control-allow-headers" => &[33, 34, 75],
        b"access-control-allow-origin" => &[35],
        b"cache-control" => &[36, 37, 38, 39, 40, 41],
        b"content-encoding" => &[42, 43],
        b"content-type" => &[44, 45, 46, 47, 48, 49, 50, 51, 52, 53, 54],
        b"range" => &[55],
        b"strict-transport-security" => &[56, 57, 58],
        b"vary" => &[59, 60],
        b"x-content-type-options" => &[61],
        b"x-xss-protection" => &[62],
        b"accept-language" => &[72],
        b"access-control-allow-credentials" => &[73, 74],
        b"access-control-allow-methods" => &[76, 77, 78],
        b"access-control-expose-headers" => &[79],
        b"access-control-request-headers" => &[80],
        b"access-control-request-method" => &[81, 82],
        b"alt-svc" => &[83],
        b"authorization" => &[84],
        b"content-security-policy" => &[85],
        b"early-data" => &[86],
        b"expect-ct" => &[87],
        b"forwarded" => &[88],
        b"if-range" => &[89],
        b"origin" => &[90],
        b"purpose" => &[91],
        b"server" => &[92],
        b"timing-allow-origin" => &[93],
        b"upgrade-insecure-requests" => &[94],
        b"user-agent" => &[95],
        b"x-forwarded-for" => &[96],
        b"x-frame-options" => &[97, 98],
        _ => return None,
    })
}

/// Decodes a section written without the dynamic table, by the letter of RFC 9204
/// section 4.5 and with the table of its Appendix A as [`STATIC`] has it.
#[cfg(test)]
pub(super) fn decode(mut section: &[u8]) -> Vec<(Vec<u8>, Vec<u8>)> {
    fn integer(section: &mut &[u8], prefix: u32) -> usize {
        let mask = (1usize << prefix) - 1;
        let mut value = usize::from(section[0]) & mask;
        *section = &section[1..];
        if value == mask {
            let mut shift = 0;
            loop {
                let byte = section[0];
                *section = &section[1..];
                value += usize::from(byte & 0x7f) << shift;
                shift += 7;
                if byte & 0x80 == 0 {
                    break;
                }
            }
        }
        value
    }
    fn string(section: &mut &[u8], prefix: u32) -> Vec<u8> {
        let coded = section[0] & 1 << prefix != 0;
        let len = integer(section, prefix);
        let (raw, rest) = section.split_at(len);
        *section = rest;
        if !coded {
            return raw.to_vec();
        }
        let mut plain = Vec::new();
        huffman::decode(raw, &mut plain).expect("a valid Huffman string");
        plain
    }
    assert_eq!(&section[..2], [0, 0], "no dynamic table entry is required");
    section = &section[2..];
    let mut fields = Vec::new();
    while let Some(&first) = section.first() {
        if first & 0b1100_0000 == INDEXED {
            let (name, value) = STATIC[integer(&mut section, 6)];
            fields.push((name.to_vec(), value.to_vec()));
        } else if first & 0b1111_0000 == NAME_REFERENCE {
            let name = STATIC[integer(&mut section, 4)].0.to_vec();
            fields.push((name, string(&mut section, 7)));
        } else if first & 0b1111_0000 == LITERAL_NAME {
            let name = string(&mut section, 3);
            fields.push((name, string(&mut section, 7)));
        } else {
            panic!("a field line that refers to the dynamic table: {first:#010b}");
        }
    }
    fields
}

#[cfg(test)]
mod tests {
    use super::*;

    fn section(status: u16, fields: &[(&str, &str)]) -> (Vec<u8>, u64) {
        let status = Status::new(status).unwrap();
        let (section, size) = response(status, |section| {
            for (name, value) in fields {
                section.field(name.as_bytes(), value.as_bytes());
            }
        });
        (section.to_vec(), size)
    }

    fn pairs(fields: &[(&str, &str)]) -> Vec<(Vec<u8>, Vec<u8>)> {
        fields
            .iter()
            .map(|(name, value)| (name.as_bytes().to_vec(), value.as_bytes().to_vec()))
            .collect()
    }

    /// Entries of the static table, checked against RFC 9204 Appendix A by hand.
    #[test]
    fn the_static_table_is_the_rfcs() {
        for (index, name, value) in [
            (0, ":authority", ""),
            (1, ":path", "/"),
            (4, "content-length", "0"),
            (6, "date", ""),
            (14, "set-cookie", ""),
            (17, ":method", "GET"),
            (23, ":scheme", "https"),
            (24, ":status", "103"),
            (25, ":status", "200"),
            (28, ":status", "503"),
            (31, "accept-encoding", "gzip, deflate, br"),
            (32, "accept-ranges", "bytes"),
            (39, "cache-control", "no-cache"),
            (43, "content-encoding", "gzip"),
            (46, "content-type", "application/json"),
            (52, "content-type", "text/html; charset=utf-8"),
            (54, "content-type", "text/plain;charset=utf-8"),
            (59, "vary", "accept-encoding"),
            (61, "x-content-type-options", "nosniff"),
            (63, ":status", "100"),
            (71, ":status", "500"),
            (72, "accept-language", ""),
            (83, "alt-svc", "clear"),
            (92, "server", ""),
            (95, "user-agent", ""),
            (98, "x-frame-options", "sameorigin"),
        ] {
            assert_eq!(
                STATIC[index],
                (name.as_bytes(), value.as_bytes()),
                "{index}"
            );
        }
    }

    /// Every name [`entries`] knows leads to the static entries of that name and to all of
    /// them, and every entry that is not a pseudo-header is reached.
    #[test]
    fn a_name_finds_its_static_entries() {
        for (index, (name, _)) in STATIC.iter().enumerate() {
            let found = entries(name).map(|found| found.contains(&(index as u8)));
            assert_eq!(found, (!name.starts_with(b":")).then_some(true), "{index}");
        }
        assert_eq!(entries(b"x-unknown"), None);
    }

    /// The wire form of each kind of field line (RFC 9204 sections 4.5.2, 4.5.4, 4.5.6).
    #[test]
    fn field_lines_are_encoded_by_the_rfc() {
        // Indexed, below and above the 6-bit prefix.
        assert_eq!(section(200, &[]).0, [0, 0, 0xc0 | 25]);
        assert_eq!(section(500, &[]).0, [0, 0, 0xff, 71 - 63]);
        assert_eq!(
            section(200, &[("content-type", "application/json")]).0,
            [0, 0, 0xc0 | 25, 0xc0 | 46]
        );
        // A status the table lacks: the name of entry 24, past the 4-bit prefix, and digits,
        // which the Huffman code shortens when two of them are below 3.
        assert_eq!(
            section(418, &[]).0,
            [0, 0, 0x5f, 24 - 15, 3, b'4', b'1', b'8']
        );
        assert_eq!(section(501, &[]).0, [0, 0, 0x5f, 24 - 15, 0x82, 0x6c, 0x01]);
        // A name reference with a Huffman-coded value: "no-store" would be entry 40, "private"
        // is not in the table (RFC 7541 Appendix C.6.2 has its code).
        assert_eq!(
            section(200, &[("cache-control", "private")]).0,
            [
                0,
                0,
                0xc0 | 25,
                0x5f,
                36 - 15,
                0x85,
                0xae,
                0xc3,
                0x77,
                0x1a,
                0x4b
            ]
        );
        // A literal name and value, both Huffman-coded (RFC 7541 Appendix C.4.3).
        assert_eq!(
            section(200, &[("custom-key", "custom-value")]).0[3..],
            [
                0x2f, 0x01, 0x25, 0xa8, 0x49, 0xe9, 0x5b, 0xa9, 0x7d, 0x7f, 0x89, 0x25, 0xa8, 0x49,
                0xe9, 0x5b, 0xb8, 0xe8, 0xb4, 0xbf
            ]
        );
        // A value the Huffman code would lengthen goes as it is.
        assert_eq!(
            section(200, &[("etag", "\"{}\"")]).0[3..],
            [0x50 | 7, 4, b'"', b'{', b'}', b'"']
        );
    }

    #[test]
    fn a_section_decodes_to_its_fields_in_order() {
        let long = "v".repeat(300);
        let fields = [
            ("content-type", "text/html; charset=utf-8"),
            ("content-type", "text/x-other"),
            ("date", "Thu, 10 Dec 2026 21:00:00 GMT"),
            ("server", "origin/1.0"),
            ("set-cookie", "a=1; Path=/"),
            ("set-cookie", "b=2"),
            ("x-request-id", "0123456789abcdef"),
            ("x-empty", ""),
            ("etag", ""),
            ("x-long", long.as_str()),
            ("x-bytes", "\u{e9}\t\u{fc}"),
            ("content-length", "1024"),
            ("content-length", "0"),
        ];
        for status in [200, 204, 299, 301, 404, 418, 503, 599] {
            let (section, size) = section(status, &fields);
            let code = status.to_string();
            let mut expected = pairs(&[(":status", code.as_str())]);
            expected.extend(pairs(&fields));
            assert_eq!(decode(&section), expected);
            let counted: usize = expected.iter().map(|(n, v)| n.len() + v.len() + 32).sum();
            assert_eq!(size, counted as u64);
        }
    }

    /// RFC 9114 section 4.2: names are lowercase tokens, and a value holds no control byte
    /// that could end it elsewhere.
    #[test]
    fn a_field_that_may_not_be_sent_is_left_out() {
        let fields = [
            ("Upper", "v"),
            ("sp ace", "v"),
            (":status", "500"),
            ("", "v"),
            ("x-crlf", "a\r\nb: c"),
            ("x-nul", "a\0b"),
            ("x-del", "a\x7fb"),
            ("x-kept", "a\tb"),
        ];
        let (section, size) = section(200, &fields);
        assert_eq!(
            decode(&section),
            pairs(&[(":status", "200"), ("x-kept", "a\tb")])
        );
        assert_eq!(size, (7 + 3 + 32) + (6 + 3 + 32));
    }
}
