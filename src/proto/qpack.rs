use super::head::{self, Wire};
use super::huffman;
use crate::msg::Status;

const FIELD_OVERHEAD: u64 = 32;

pub(crate) struct Section<'a> {
    out: &'a mut Vec<u8>,
    size: u64,
}

pub(crate) fn section(
    out: &mut Vec<u8>,
    status: Option<Status>,
    fields: impl FnOnce(&mut Section<'_>),
) -> u64 {
    // Required Insert Count 0 and Base 0 (section 4.5.1): no dynamic table entry is used.
    out.extend_from_slice(&[0, 0]);
    let mut section = Section { out, size: 0 };
    if let Some(status) = status {
        section.status(status.code());
    }
    fields(&mut section);
    section.size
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

    pub fn field(&mut self, name: &[u8], value: &[u8], guarded: bool) {
        let entries = entries(name);
        if (entries.is_none() && !head::token(name)) || !head::clean(Wire::H3, value) {
            return;
        }
        self.size += (name.len() + value.len()) as u64 + FIELD_OVERHEAD;
        let (by_reference, by_name) = match guarded {
            true => (NEVER_INDEXED_REFERENCE, NEVER_INDEXED_NAME),
            false => (NAME_REFERENCE, LITERAL_NAME),
        };
        let Some(entries) = entries else {
            string(self.out, 3, by_name, name);
            return string(self.out, 7, 0, value);
        };
        let exact = entries
            .iter()
            .find(|&&index| STATIC[usize::from(index)].1 == value);
        match exact {
            Some(&index) if !guarded => integer(self.out, 6, INDEXED, index.into()),
            _ => {
                integer(self.out, 4, by_reference, entries[0].into());
                string(self.out, 7, 0, value);
            }
        }
    }
}

const INDEXED: u8 = 0b1100_0000;
const NAME_REFERENCE: u8 = 0b0101_0000;
const LITERAL_NAME: u8 = 0b0010_0000;
const NEVER_INDEXED_REFERENCE: u8 = 0b0111_0000;
const NEVER_INDEXED_NAME: u8 = 0b0011_0000;
const STATUS: usize = 24;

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

fn string(out: &mut Vec<u8>, prefix: u32, flags: u8, plain: &[u8]) {
    let huffman = flags | 1 << prefix;
    if plain.len() < (1 << prefix) - 1 {
        let start = out.len();
        out.push(huffman);
        huffman::encode(plain, out);
        let coded = out.len() - start - 1;
        if coded < plain.len() {
            out[start] |= coded as u8;
            return;
        }
        out.truncate(start);
    } else {
        let coded = huffman::coded_len(plain);
        if coded < plain.len() {
            integer(out, prefix, huffman, coded);
            return huffman::encode(plain, out);
        }
    }
    integer(out, prefix, flags, plain.len());
    out.extend_from_slice(plain);
}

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

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Undecodable;

pub(crate) fn decode(
    section: &[u8],
    scratch: &mut Vec<u8>,
    mut emit: impl FnMut(&[u8], &[u8], bool),
) -> Result<(), Undecodable> {
    let mut pos = 0;
    // Section 4.5.1: the Required Insert Count, then a sign and the Delta Base. With no
    // insertion the Base is the Delta Base, and a sign would make it negative.
    if take_integer(section, &mut pos, 8)? != 0 {
        return Err(Undecodable);
    }
    let negative = section.get(pos).ok_or(Undecodable)? & 0x80 != 0;
    take_integer(section, &mut pos, 7)?;
    if negative {
        return Err(Undecodable);
    }
    while let Some(&first) = section.get(pos) {
        scratch.clear();
        if first & 0b1100_0000 == INDEXED {
            let index = take_integer(section, &mut pos, 6)?;
            let (name, value) = *STATIC.get(index).ok_or(Undecodable)?;
            emit(name, value, false);
        } else if first & 0b1101_0000 == NAME_REFERENCE {
            let index = take_integer(section, &mut pos, 4)?;
            let (name, _) = *STATIC.get(index).ok_or(Undecodable)?;
            let value = take_string(section, &mut pos, 7, scratch)?;
            emit(name, value.bytes(section, scratch), first & 0b10_0000 != 0);
        } else if first & 0b1110_0000 == LITERAL_NAME {
            let name = take_string(section, &mut pos, 3, scratch)?;
            let value = take_string(section, &mut pos, 7, scratch)?;
            let (name, value) = (name.bytes(section, scratch), value.bytes(section, scratch));
            emit(name, value, first & 0b1_0000 != 0);
        } else {
            return Err(Undecodable);
        }
    }
    Ok(())
}

fn take_integer(section: &[u8], pos: &mut usize, prefix: u32) -> Result<usize, Undecodable> {
    let mask = (1u32 << prefix) - 1;
    let first = u32::from(*section.get(*pos).ok_or(Undecodable)?) & mask;
    *pos += 1;
    if first < mask {
        return Ok(first as usize);
    }
    let mut value = u64::from(first);
    let mut shift = 0;
    loop {
        let byte = *section.get(*pos).ok_or(Undecodable)?;
        *pos += 1;
        value += u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            break;
        }
        shift += 7;
        if shift > 28 {
            return Err(Undecodable);
        }
    }
    u32::try_from(value)
        .map(|value| value as usize)
        .map_err(|_| Undecodable)
}

#[derive(Clone, Copy)]
enum Text {
    Section(usize, usize),
    Scratch(usize, usize),
}

impl Text {
    fn bytes<'a>(self, section: &'a [u8], scratch: &'a [u8]) -> &'a [u8] {
        match self {
            Text::Section(start, end) => &section[start..end],
            Text::Scratch(start, end) => &scratch[start..end],
        }
    }
}

fn take_string(
    section: &[u8],
    pos: &mut usize,
    prefix: u32,
    scratch: &mut Vec<u8>,
) -> Result<Text, Undecodable> {
    let coded = section.get(*pos).ok_or(Undecodable)? & 1 << prefix != 0;
    let len = take_integer(section, pos, prefix)?;
    let start = *pos;
    let end = start
        .checked_add(len)
        .filter(|&end| end <= section.len())
        .ok_or(Undecodable)?;
    *pos = end;
    if !coded {
        return Ok(Text::Section(start, end));
    }
    let from = scratch.len();
    huffman::decode(&section[start..end], scratch).map_err(|_| Undecodable)?;
    Ok(Text::Scratch(from, scratch.len()))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Role {
    Encoder,
    Decoder,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Refused;

pub(crate) struct Instructions {
    role: Role,
    partial: Option<(u64, u32)>,
}

impl Instructions {
    pub fn new(role: Role) -> Instructions {
        Instructions {
            role,
            partial: None,
        }
    }

    pub fn role(&self) -> Role {
        self.role
    }

    pub fn take(&mut self, bytes: &[u8]) -> Result<(), Refused> {
        for &byte in bytes {
            let (value, more) = match self.partial.take() {
                None => {
                    let mask = match self.role {
                        Role::Encoder if byte & 0b1110_0000 == 0b0010_0000 => 0b0001_1111,
                        Role::Decoder if byte & 0b1100_0000 == 0b0100_0000 => 0b0011_1111,
                        _ => return Err(Refused),
                    };
                    let value = byte & mask;
                    (u64::from(value), (value == mask).then_some(0))
                }
                Some((_, shift)) if shift > 56 => return Err(Refused),
                Some((value, shift)) => (
                    value + (u64::from(byte & 0x7f) << shift),
                    (byte & 0x80 != 0).then_some(shift + 7),
                ),
            };
            match more {
                Some(shift) => self.partial = Some((value, shift)),
                None if self.role == Role::Encoder && value != 0 => return Err(Refused),
                None => {}
            }
        }
        Ok(())
    }
}

#[cfg(test)]
pub(super) fn decoded(section: &[u8]) -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut fields = Vec::new();
    decode(section, &mut Vec::new(), |name, value, _| {
        fields.push((name.to_vec(), value.to_vec()));
    })
    .expect("a section that decodes");
    fields
}

#[cfg(test)]
mod tests {
    use super::*;

    fn section(status: u16, fields: &[(&str, &str)]) -> (Vec<u8>, u64) {
        let status = Status::new(status).unwrap();
        let mut out = Vec::new();
        let size = super::section(&mut out, Some(status), |section| {
            for (name, value) in fields {
                section.field(name.as_bytes(), value.as_bytes(), false);
            }
        });
        (out, size)
    }

    fn pairs(fields: &[(&str, &str)]) -> Vec<(Vec<u8>, Vec<u8>)> {
        fields
            .iter()
            .map(|(name, value)| (name.as_bytes().to_vec(), value.as_bytes().to_vec()))
            .collect()
    }

    #[test]
    fn a_literal_tells_whether_a_table_may_hold_it() {
        let lines: [(&[u8], bool); 5] = [
            (&[0xd1], false),
            (&[0x5f, 0x00, 0x01, b'x'], false),
            (&[0x7f, 0x00, 0x01, b'x'], true),
            (&[0x21, b'a', 0x01, b'x'], false),
            (&[0x31, b'a', 0x01, b'x'], true),
        ];
        for (line, guarded) in lines {
            let mut told = Vec::new();
            let section = [&[0, 0], line].concat();
            decode(&section, &mut Vec::new(), |_, _, guarded| {
                told.push(guarded)
            })
            .unwrap();
            assert_eq!(told, [guarded], "{line:x?}");
        }
    }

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

    #[test]
    fn a_name_finds_its_static_entries() {
        for (index, (name, _)) in STATIC.iter().enumerate() {
            let found = entries(name).map(|found| found.contains(&(index as u8)));
            assert_eq!(found, (!name.starts_with(b":")).then_some(true), "{index}");
        }
        assert_eq!(entries(b"x-unknown"), None);
    }

    #[test]
    fn field_lines_are_encoded_by_the_rfc() {
        assert_eq!(section(200, &[]).0, [0, 0, 0xc0 | 25]);
        assert_eq!(section(500, &[]).0, [0, 0, 0xff, 71 - 63]);
        assert_eq!(
            section(200, &[("content-type", "application/json")]).0,
            [0, 0, 0xc0 | 25, 0xc0 | 46]
        );
        assert_eq!(
            section(418, &[]).0,
            [0, 0, 0x5f, 24 - 15, 3, b'4', b'1', b'8']
        );
        assert_eq!(section(501, &[]).0, [0, 0, 0x5f, 24 - 15, 0x82, 0x6c, 0x01]);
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
        assert_eq!(
            section(200, &[("custom-key", "custom-value")]).0[3..],
            [
                0x2f, 0x01, 0x25, 0xa8, 0x49, 0xe9, 0x5b, 0xa9, 0x7d, 0x7f, 0x89, 0x25, 0xa8, 0x49,
                0xe9, 0x5b, 0xb8, 0xe8, 0xb4, 0xbf
            ]
        );
        assert_eq!(
            section(200, &[("etag", "\"{}\"")]).0[3..],
            [0x50 | 7, 4, b'"', b'{', b'}', b'"']
        );
    }

    #[test]
    fn a_field_that_no_table_may_hold_is_a_literal_that_says_so() {
        for (name, value, line) in [
            (
                "x-key",
                "{}",
                &[0x3c, 0xf2, 0xb7, 0x52, 0xfa, 2, b'{', b'}'][..],
            ),
            ("etag", "{}", &[0x70 | 7, 2, b'{', b'}'][..]),
            ("content-length", "0", &[0x70 | 4, 1, b'0'][..]),
        ] {
            let mut out = Vec::new();
            super::section(&mut out, None, |section| {
                section.field(name.as_bytes(), value.as_bytes(), true);
            });
            assert_eq!(out[2..], *line, "{name}");
            let mut told = Vec::new();
            decode(&out, &mut Vec::new(), |name, value, guarded| {
                told.push((name.to_vec(), value.to_vec(), guarded));
            })
            .unwrap();
            assert_eq!(told, [(name.into(), value.into(), true)]);
        }
    }

    #[test]
    fn strings_use_the_shorter_form_across_prefix_boundaries() {
        for (prefix, flags) in [(3, LITERAL_NAME), (7, 0)] {
            for len in [0, 1, 6, 7, 8, 126, 127, 128, 256] {
                for byte in [b'a', b'Z', 0xff] {
                    let bytes = vec![byte; len];
                    let mut out = vec![42];
                    string(&mut out, prefix, flags, &bytes);
                    assert_eq!(out[0], 42);
                    let coded = huffman::coded_len(&bytes);
                    assert_eq!(out[1] & (1 << prefix) != 0, coded < len);
                    let mut scratch = Vec::new();
                    let mut at = 1;
                    let value = take_string(&out, &mut at, prefix, &mut scratch).unwrap();
                    assert_eq!(value.bytes(&out, &scratch), bytes);
                    assert_eq!(at, out.len());
                }
            }
        }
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
            assert_eq!(decoded(&section), expected);
            let counted: usize = expected.iter().map(|(n, v)| n.len() + v.len() + 32).sum();
            assert_eq!(size, counted as u64);
        }
    }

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
            ("date", "a\rb"),
            ("content-type", "a\x7fb"),
            ("x-kept", "a\tb"),
        ];
        let (section, size) = section(200, &fields);
        assert_eq!(
            decoded(&section),
            pairs(&[(":status", "200"), ("x-kept", "a\tb")])
        );
        assert_eq!(size, (7 + 3 + 32) + (6 + 3 + 32));
    }

    #[test]
    fn a_section_from_a_client_decodes_by_the_rfc() {
        let section = [
            &[0, 5][..],
            &[0xc0 | 17, 0xff, 98 - 63],
            &[0x71, 2, b'/', b'b'],
            &[0x51, 0x82, 0x60, 0x7f],
            &[0x33, b'x', b'-', b'a', 1, b'b'],
            &[
                0x2f, 0x01, 0x25, 0xa8, 0x49, 0xe9, 0x5b, 0xa9, 0x7d, 0x7f, 0x89, 0x25, 0xa8, 0x49,
                0xe9, 0x5b, 0xb8, 0xe8, 0xb4, 0xbf,
            ],
            &[0x50 | 5, 0],
        ]
        .concat();
        assert_eq!(
            decoded(&section),
            pairs(&[
                (":method", "GET"),
                ("x-frame-options", "sameorigin"),
                (":path", "/b"),
                (":path", "/a"),
                ("x-a", "b"),
                ("custom-key", "custom-value"),
                ("cookie", ""),
            ])
        );
        assert_eq!(decoded(&[0, 0]), pairs(&[]), "a section of no field");
    }

    #[test]
    fn a_section_that_needs_the_dynamic_table_or_breaks_the_format_is_refused() {
        let cases: &[(&[u8], &str)] = &[
            (&[], "no prefix"),
            (&[0], "a prefix cut after the Required Insert Count"),
            (&[1, 0, 0xc0 | 17], "a Required Insert Count of 1"),
            (&[0, 0x80, 0xc0 | 17], "a negative Base"),
            (
                &[0, 0, 0xff, 99 - 63],
                "static index 99, one past the table",
            ),
            (&[0, 0, 0x80], "an indexed line of the dynamic table"),
            (&[0, 0, 0x10], "an indexed line past the Base"),
            (&[0, 0, 0x40, 1, b'v'], "a name of the dynamic table"),
            (&[0, 0, 0x5f, 99 - 15, 1, b'v'], "a name past the table"),
            (&[0, 0, 0x00, 1, b'v'], "a name past the Base"),
            (&[0, 0, 0xff], "an index cut short"),
            (&[0, 0, 0x50], "a name reference without its value"),
            (&[0, 0, 0x50, 5, b'a'], "a value longer than the section"),
            (&[0, 0, 0x23, b'x'], "a name longer than the section"),
            (&[0, 0, 0x21, b'x'], "a literal name without its value"),
            (
                &[0, 0, 0x50, 0x81, 0xff],
                "a value with bad Huffman padding",
            ),
            (&[0, 0, 0x29, 0xff, 0, 0], "a name with bad Huffman padding"),
            (
                &[0, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f],
                "an index past 32 bits",
            ),
            (
                &[0, 0, 0xff, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01],
                "more continuation bytes than 32 bits need",
            ),
        ];
        for (section, why) in cases {
            let outcome = decode(section, &mut Vec::new(), |_, _, _| {});
            assert_eq!(outcome, Err(Undecodable), "{why}");
        }
    }

    #[test]
    fn what_is_written_decodes_whatever_its_bytes() {
        let values = (0u8..=255)
            .filter(|&b| b == b'\t' || (b >= 0x20 && b != 0x7f))
            .map(|b| vec![b, b'a', b, b]);
        for value in values {
            let mut section = Vec::new();
            super::section(&mut section, Some(Status::OK), |section| {
                section.field(b"x-any", &value, false);
                section.field(b"etag", &value, false);
            });
            assert_eq!(
                decoded(&section)[1..],
                [
                    (b"x-any".to_vec(), value.clone()),
                    (b"etag".to_vec(), value.clone())
                ]
            );
        }
    }

    fn taken(role: Role, reads: &[&[u8]]) -> Result<(), Refused> {
        let mut instructions = Instructions::new(role);
        reads.iter().try_for_each(|read| instructions.take(read))
    }

    #[test]
    fn an_encoder_stream_may_set_a_capacity_of_zero_and_nothing_else() {
        assert_eq!(taken(Role::Encoder, &[]), Ok(()));
        assert_eq!(taken(Role::Encoder, &[&[0x20, 0x20], &[0x20]]), Ok(()));
        let refused: &[(&[u8], &str)] = &[
            (&[0x21], "a capacity of 1"),
            (&[0x3f, 0x00], "a capacity of 31"),
            (
                &[0x3f, 0xe1, 0xc7, 0xaf, 0xa0, 0x25],
                "a capacity of 10,000,000,000",
            ),
            (&[0xc0 | 17, 1, b'v'], "an insertion with a static name"),
            (&[0x41, b'n', 1, b'v'], "an insertion with a literal name"),
            (&[0x00], "a duplicate"),
            (&[0x20, 0x00], "a duplicate after a capacity"),
        ];
        for (bytes, why) in refused {
            assert_eq!(taken(Role::Encoder, &[bytes]), Err(Refused), "{why}");
        }
    }

    #[test]
    fn a_decoder_stream_may_cancel_streams_and_nothing_else() {
        assert_eq!(taken(Role::Decoder, &[&[0x41, 0x40, 0x7e]]), Ok(()));
        let largest = [
            0x7f, 0xc0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x3f, 0x44,
        ];
        assert_eq!(taken(Role::Decoder, &[&largest]), Ok(()));
        let refused: &[(&[u8], &str)] = &[
            (&[0x80], "a Section Acknowledgment"),
            (&[0x00], "an Insert Count Increment of 0"),
            (&[0x01], "an Insert Count Increment of 1"),
            (&[0x44, 0x81], "an acknowledgement after a cancellation"),
            (
                &[
                    0x7f, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80,
                ],
                "a stream ID of more bytes than any has",
            ),
        ];
        for (bytes, why) in refused {
            assert_eq!(taken(Role::Decoder, &[bytes]), Err(Refused), "{why}");
        }
    }

    #[test]
    fn an_instruction_in_pieces_is_judged_once_whole() {
        let capacity: &[u8] = &[0x3f, 0xe1, 0xc7, 0xaf, 0xa0, 0x25];
        for cut in 1..capacity.len() {
            let (head, tail) = capacity.split_at(cut);
            let mut instructions = Instructions::new(Role::Encoder);
            assert_eq!(instructions.take(head), Ok(()), "cut at {cut}");
            assert_eq!(instructions.take(tail), Err(Refused), "cut at {cut}");
        }
        let cancel: &[u8] = &[0x7f, 0x81, 0x01, 0x41];
        for cut in 1..cancel.len() {
            let (head, tail) = cancel.split_at(cut);
            assert_eq!(taken(Role::Decoder, &[head, tail]), Ok(()), "cut at {cut}");
        }
    }
}
