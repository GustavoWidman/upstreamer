//! QPACK (RFC 9204) as the HTTP/3 layer uses it: field sections written and decoded with the
//! static table alone, and the peer's encoder and decoder streams held to that.
//!
//! A section written here refers to the static table and carries every other name and value
//! as a literal, never to the dynamic table: it is whole in its HEADERS frame, the client
//! decodes it without waiting on the encoder stream, and one stream cannot block another
//! (section 2.1.2). Literals take the Huffman code of HPACK (section 4.1.2) where that is
//! shorter. The client's sections are held to the same: its table has capacity 0.

use super::head::{self, Wire};
use super::huffman;
use crate::msg::Status;

/// What a field costs against SETTINGS_MAX_FIELD_SECTION_SIZE beyond its name and value
/// (RFC 9114 section 4.2.2).
const FIELD_OVERHEAD: u64 = 32;

/// A response's field section while it is written.
pub(crate) struct Section<'a> {
    out: &'a mut Vec<u8>,
    size: u64,
}

/// Appends the field section of a response with `status` to `out`; `fields` adds its fields.
/// Returns the section's size as SETTINGS_MAX_FIELD_SECTION_SIZE counts it.
pub(crate) fn section(
    out: &mut Vec<u8>,
    status: Status,
    fields: impl FnOnce(&mut Section<'_>),
) -> u64 {
    // Required Insert Count 0 and Base 0 (section 4.5.1): no dynamic table entry is used.
    out.extend_from_slice(&[0, 0]);
    let mut section = Section { out, size: 0 };
    section.status(status.code());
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

    /// Appends a field. A field that may not be sent is left out: a name that is not a
    /// lowercase token (RFC 9114 section 4.2) or a value with a control byte but a tab.
    pub fn field(&mut self, name: &[u8], value: &[u8]) {
        // The static table contains only lowercase tokens here. Only a literal
        // name needs a separate check, but either form can carry a literal value.
        let entries = entries(name);
        if (entries.is_none() && !head::token(name)) || !head::clean(Wire::H3, value) {
            return;
        }
        self.size += (name.len() + value.len()) as u64 + FIELD_OVERHEAD;
        let Some(entries) = entries else {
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
    let huffman = flags | 1 << prefix;
    if plain.len() < (1 << prefix) - 1 {
        // Either representation fits a one-byte length if we choose it. Fill
        // the length after encoding so the common case reads the input once.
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

/// A field section that cannot be decoded: a connection error of type
/// QPACK_DECOMPRESSION_FAILED (RFC 9204 section 6).
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Undecodable;

/// Decodes a field section and hands its fields to `emit` in order. `scratch` holds the
/// strings that came in the Huffman code, at most 8/5 of the section.
///
/// The peer's encoder is given a dynamic table of capacity 0, the default of
/// SETTINGS_QPACK_MAX_TABLE_CAPACITY (RFC 9204 section 5), so a section has the static table
/// and literals to draw on. One that claims an insertion (a Required Insert Count other than
/// 0) or refers to the dynamic table refers to an entry that cannot exist.
pub(crate) fn decode(
    section: &[u8],
    scratch: &mut Vec<u8>,
    mut emit: impl FnMut(&[u8], &[u8]),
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
        // The `N` bit of a literal says an intermediary may not index it, and none is here.
        if first & 0b1100_0000 == INDEXED {
            let index = take_integer(section, &mut pos, 6)?;
            let (name, value) = *STATIC.get(index).ok_or(Undecodable)?;
            emit(name, value);
        } else if first & 0b1101_0000 == NAME_REFERENCE {
            let index = take_integer(section, &mut pos, 4)?;
            let (name, _) = *STATIC.get(index).ok_or(Undecodable)?;
            let value = take_string(section, &mut pos, 7, scratch)?;
            emit(name, value.bytes(section, scratch));
        } else if first & 0b1110_0000 == LITERAL_NAME {
            let name = take_string(section, &mut pos, 3, scratch)?;
            let value = take_string(section, &mut pos, 7, scratch)?;
            emit(name.bytes(section, scratch), value.bytes(section, scratch));
        } else {
            // A dynamic table entry, by its index or relative to the Base (sections 4.5.2 to
            // 4.5.5).
            return Err(Undecodable);
        }
    }
    Ok(())
}

/// A prefixed integer (RFC 7541 section 5.1) from `section[*pos..]`, within 32 bits.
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

/// Where a decoded string lies: in the section as it came, or in the scratch space once
/// taken out of the Huffman code.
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

/// A string literal (section 4.1.2) from `section[*pos..]`: the `H` bit above a length of
/// `prefix` bits, then the string.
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

/// One of the peer's two QPACK streams (RFC 9204 section 4.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Role {
    /// Carries the peer's encoder instructions, which change its dynamic table.
    Encoder,
    /// Carries the peer's decoder instructions, which acknowledge this side's table.
    Decoder,
}

/// An instruction the dynamic table cannot take: a connection error of type
/// QPACK_ENCODER_STREAM_ERROR or QPACK_DECODER_STREAM_ERROR, by the stream (RFC 9204
/// section 6).
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Refused;

/// The instructions on one of the peer's QPACK streams, checked as their bytes arrive.
///
/// Both dynamic tables have capacity 0: the peer's because that is what it is allowed, this
/// side's because [`Section`] never inserts. So the peer's encoder may say one thing, that
/// its table has capacity 0 (section 4.3.1), and every insertion is an entry the table cannot
/// hold. Its decoder may cancel a stream (section 4.4.2); an acknowledgement or an Insert
/// Count Increment answers an insertion that was never made (sections 4.4.1 and 4.4.3).
pub(crate) struct Instructions {
    role: Role,
    /// Inside the integer of an instruction the table allows: its value so far, and the
    /// shift of the next byte.
    partial: Option<(u64, u32)>,
}

impl Instructions {
    pub fn new(role: Role) -> Instructions {
        Instructions {
            role,
            partial: None,
        }
    }

    /// Takes the next bytes of the stream. An instruction cut short by their end is judged
    /// once the rest arrives.
    pub fn take(&mut self, bytes: &[u8]) -> Result<(), Refused> {
        for &byte in bytes {
            let (value, more) = match self.partial.take() {
                None => {
                    let mask = match self.role {
                        // Set Dynamic Table Capacity: `001`, a 5-bit capacity.
                        Role::Encoder if byte & 0b1110_0000 == 0b0010_0000 => 0b0001_1111,
                        // Stream Cancellation: `01`, a 6-bit stream ID.
                        Role::Decoder if byte & 0b1100_0000 == 0b0100_0000 => 0b0011_1111,
                        _ => return Err(Refused),
                    };
                    let value = byte & mask;
                    (u64::from(value), (value == mask).then_some(0))
                }
                // Nine more bytes hold any 62-bit stream ID; a tenth is past every value an
                // instruction can mean.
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

/// The fields of `section`, which decodes.
#[cfg(test)]
pub(super) fn decoded(section: &[u8]) -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut fields = Vec::new();
    decode(section, &mut Vec::new(), |name, value| {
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
        let size = super::section(&mut out, status, |section| {
            for (name, value) in fields {
                section.field(name.as_bytes(), value.as_bytes());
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

    /// What a client may send that this side's sections never hold: the `N` bit, a Delta
    /// Base, names and values in either form.
    #[test]
    fn a_section_from_a_client_decodes_by_the_rfc() {
        let section = [
            &[0, 5][..],
            // Indexed: `:method GET`, and past the 6-bit prefix `x-frame-options sameorigin`.
            &[0xc0 | 17, 0xff, 98 - 63],
            // A name reference with `N` set: `:path`, then a plain and a Huffman value.
            &[0x71, 2, b'/', b'b'],
            &[0x51, 0x82, 0x60, 0x7f],
            // A literal name with `N` set, plain; then Huffman-coded name and value (RFC
            // 7541 Appendix C.4.3).
            &[0x33, b'x', b'-', b'a', 1, b'b'],
            &[
                0x2f, 0x01, 0x25, 0xa8, 0x49, 0xe9, 0x5b, 0xa9, 0x7d, 0x7f, 0x89, 0x25, 0xa8, 0x49,
                0xe9, 0x5b, 0xb8, 0xe8, 0xb4, 0xbf,
            ],
            // An empty value.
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

    /// RFC 9204 section 2.2: what a section cannot be decoded for. Each is a section a
    /// decoder with an empty dynamic table cannot make fields of.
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
            let outcome = decode(section, &mut Vec::new(), |_, _| {});
            assert_eq!(outcome, Err(Undecodable), "{why}");
        }
    }

    /// Every section this side writes is one it decodes, whatever the bytes of its values.
    #[test]
    fn what_is_written_decodes_whatever_its_bytes() {
        let values = (0u8..=255)
            .filter(|&b| b == b'\t' || (b >= 0x20 && b != 0x7f))
            .map(|b| vec![b, b'a', b, b]);
        for value in values {
            let mut section = Vec::new();
            super::section(&mut section, Status::OK, |section| {
                section.field(b"x-any", &value);
                section.field(b"etag", &value);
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

    /// RFC 9204 section 4.3: with a table of capacity 0, an encoder says that its capacity
    /// is 0 and nothing else.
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

    /// Section 4.4: a decoder may cancel a stream. It has no section to acknowledge and no
    /// insertion to count.
    #[test]
    fn a_decoder_stream_may_cancel_streams_and_nothing_else() {
        assert_eq!(taken(Role::Decoder, &[&[0x41, 0x40, 0x7e]]), Ok(()));
        // Stream 4,611,686,018,427,387,903, the largest: 63, then nine bytes.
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

    /// An instruction cut by the end of a read is judged with the next one, wherever the
    /// cut falls.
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
