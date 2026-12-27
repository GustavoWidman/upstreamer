//! The HPACK Huffman code (RFC 7541 Appendix B) and its decoder.
//!
//! Decoding looks the next 8 bits up in a table built at compile time from the code: the
//! symbol they start with and the length of its code, so a symbol costs one lookup and no
//! branch that depends on it. The symbols with longer codes, which header fields rarely have,
//! are found by their length: the code is canonical, so all of one length are consecutive
//! numbers, above those of every shorter one.

/// `(code, bits)` per symbol, the code right-aligned; entry 256 is EOS.
const CODES: [(u32, u8); 257] = [
    (0x1ff8, 13),
    (0x7fffd8, 23),
    (0xfffffe2, 28),
    (0xfffffe3, 28),
    (0xfffffe4, 28),
    (0xfffffe5, 28),
    (0xfffffe6, 28),
    (0xfffffe7, 28),
    (0xfffffe8, 28),
    (0xffffea, 24),
    (0x3ffffffc, 30),
    (0xfffffe9, 28),
    (0xfffffea, 28),
    (0x3ffffffd, 30),
    (0xfffffeb, 28),
    (0xfffffec, 28),
    (0xfffffed, 28),
    (0xfffffee, 28),
    (0xfffffef, 28),
    (0xffffff0, 28),
    (0xffffff1, 28),
    (0xffffff2, 28),
    (0x3ffffffe, 30),
    (0xffffff3, 28),
    (0xffffff4, 28),
    (0xffffff5, 28),
    (0xffffff6, 28),
    (0xffffff7, 28),
    (0xffffff8, 28),
    (0xffffff9, 28),
    (0xffffffa, 28),
    (0xffffffb, 28),
    (0x14, 6),
    (0x3f8, 10),
    (0x3f9, 10),
    (0xffa, 12),
    (0x1ff9, 13),
    (0x15, 6),
    (0xf8, 8),
    (0x7fa, 11),
    (0x3fa, 10),
    (0x3fb, 10),
    (0xf9, 8),
    (0x7fb, 11),
    (0xfa, 8),
    (0x16, 6),
    (0x17, 6),
    (0x18, 6),
    (0x0, 5),
    (0x1, 5),
    (0x2, 5),
    (0x19, 6),
    (0x1a, 6),
    (0x1b, 6),
    (0x1c, 6),
    (0x1d, 6),
    (0x1e, 6),
    (0x1f, 6),
    (0x5c, 7),
    (0xfb, 8),
    (0x7ffc, 15),
    (0x20, 6),
    (0xffb, 12),
    (0x3fc, 10),
    (0x1ffa, 13),
    (0x21, 6),
    (0x5d, 7),
    (0x5e, 7),
    (0x5f, 7),
    (0x60, 7),
    (0x61, 7),
    (0x62, 7),
    (0x63, 7),
    (0x64, 7),
    (0x65, 7),
    (0x66, 7),
    (0x67, 7),
    (0x68, 7),
    (0x69, 7),
    (0x6a, 7),
    (0x6b, 7),
    (0x6c, 7),
    (0x6d, 7),
    (0x6e, 7),
    (0x6f, 7),
    (0x70, 7),
    (0x71, 7),
    (0x72, 7),
    (0xfc, 8),
    (0x73, 7),
    (0xfd, 8),
    (0x1ffb, 13),
    (0x7fff0, 19),
    (0x1ffc, 13),
    (0x3ffc, 14),
    (0x22, 6),
    (0x7ffd, 15),
    (0x3, 5),
    (0x23, 6),
    (0x4, 5),
    (0x24, 6),
    (0x5, 5),
    (0x25, 6),
    (0x26, 6),
    (0x27, 6),
    (0x6, 5),
    (0x74, 7),
    (0x75, 7),
    (0x28, 6),
    (0x29, 6),
    (0x2a, 6),
    (0x7, 5),
    (0x2b, 6),
    (0x76, 7),
    (0x2c, 6),
    (0x8, 5),
    (0x9, 5),
    (0x2d, 6),
    (0x77, 7),
    (0x78, 7),
    (0x79, 7),
    (0x7a, 7),
    (0x7b, 7),
    (0x7ffe, 15),
    (0x7fc, 11),
    (0x3ffd, 14),
    (0x1ffd, 13),
    (0xffffffc, 28),
    (0xfffe6, 20),
    (0x3fffd2, 22),
    (0xfffe7, 20),
    (0xfffe8, 20),
    (0x3fffd3, 22),
    (0x3fffd4, 22),
    (0x3fffd5, 22),
    (0x7fffd9, 23),
    (0x3fffd6, 22),
    (0x7fffda, 23),
    (0x7fffdb, 23),
    (0x7fffdc, 23),
    (0x7fffdd, 23),
    (0x7fffde, 23),
    (0xffffeb, 24),
    (0x7fffdf, 23),
    (0xffffec, 24),
    (0xffffed, 24),
    (0x3fffd7, 22),
    (0x7fffe0, 23),
    (0xffffee, 24),
    (0x7fffe1, 23),
    (0x7fffe2, 23),
    (0x7fffe3, 23),
    (0x7fffe4, 23),
    (0x1fffdc, 21),
    (0x3fffd8, 22),
    (0x7fffe5, 23),
    (0x3fffd9, 22),
    (0x7fffe6, 23),
    (0x7fffe7, 23),
    (0xffffef, 24),
    (0x3fffda, 22),
    (0x1fffdd, 21),
    (0xfffe9, 20),
    (0x3fffdb, 22),
    (0x3fffdc, 22),
    (0x7fffe8, 23),
    (0x7fffe9, 23),
    (0x1fffde, 21),
    (0x7fffea, 23),
    (0x3fffdd, 22),
    (0x3fffde, 22),
    (0xfffff0, 24),
    (0x1fffdf, 21),
    (0x3fffdf, 22),
    (0x7fffeb, 23),
    (0x7fffec, 23),
    (0x1fffe0, 21),
    (0x1fffe1, 21),
    (0x3fffe0, 22),
    (0x1fffe2, 21),
    (0x7fffed, 23),
    (0x3fffe1, 22),
    (0x7fffee, 23),
    (0x7fffef, 23),
    (0xfffea, 20),
    (0x3fffe2, 22),
    (0x3fffe3, 22),
    (0x3fffe4, 22),
    (0x7ffff0, 23),
    (0x3fffe5, 22),
    (0x3fffe6, 22),
    (0x7ffff1, 23),
    (0x3ffffe0, 26),
    (0x3ffffe1, 26),
    (0xfffeb, 20),
    (0x7fff1, 19),
    (0x3fffe7, 22),
    (0x7ffff2, 23),
    (0x3fffe8, 22),
    (0x1ffffec, 25),
    (0x3ffffe2, 26),
    (0x3ffffe3, 26),
    (0x3ffffe4, 26),
    (0x7ffffde, 27),
    (0x7ffffdf, 27),
    (0x3ffffe5, 26),
    (0xfffff1, 24),
    (0x1ffffed, 25),
    (0x7fff2, 19),
    (0x1fffe3, 21),
    (0x3ffffe6, 26),
    (0x7ffffe0, 27),
    (0x7ffffe1, 27),
    (0x3ffffe7, 26),
    (0x7ffffe2, 27),
    (0xfffff2, 24),
    (0x1fffe4, 21),
    (0x1fffe5, 21),
    (0x3ffffe8, 26),
    (0x3ffffe9, 26),
    (0xffffffd, 28),
    (0x7ffffe3, 27),
    (0x7ffffe4, 27),
    (0x7ffffe5, 27),
    (0xfffec, 20),
    (0xfffff3, 24),
    (0xfffed, 20),
    (0x1fffe6, 21),
    (0x3fffe9, 22),
    (0x1fffe7, 21),
    (0x1fffe8, 21),
    (0x7ffff3, 23),
    (0x3fffea, 22),
    (0x3fffeb, 22),
    (0x1ffffee, 25),
    (0x1ffffef, 25),
    (0xfffff4, 24),
    (0xfffff5, 24),
    (0x3ffffea, 26),
    (0x7ffff4, 23),
    (0x3ffffeb, 26),
    (0x7ffffe6, 27),
    (0x3ffffec, 26),
    (0x3ffffed, 26),
    (0x7ffffe7, 27),
    (0x7ffffe8, 27),
    (0x7ffffe9, 27),
    (0x7ffffea, 27),
    (0x7ffffeb, 27),
    (0xffffffe, 28),
    (0x7ffffec, 27),
    (0x7ffffed, 27),
    (0x7ffffee, 27),
    (0x7ffffef, 27),
    (0x7fffff0, 27),
    (0x3ffffee, 26),
    (0x3fffffff, 30),
];

const EOS: usize = 256;
/// The bits of the longest code.
const LONGEST: usize = 30;

/// What 8 bits start with, when it is a whole code.
struct Short {
    symbol: [u8; 256],
    /// The length of the code, or 0 when it is longer than 8 bits.
    bits: [u8; 256],
}

impl Short {
    const fn new() -> Short {
        let mut short = Short {
            symbol: [0; 256],
            bits: [0; 256],
        };
        let mut symbol = 0;
        while symbol < EOS {
            let (code, bits) = CODES[symbol];
            if bits <= 8 {
                let first = (code as usize) << (8 - bits);
                let mut rest = 0;
                while rest < 1 << (8 - bits) {
                    short.symbol[first + rest] = symbol as u8;
                    short.bits[first + rest] = bits;
                    rest += 1;
                }
            }
            symbol += 1;
        }
        short
    }

    /// The symbol whose code `next` starts with and the length of the code, 0 for a long one.
    #[inline(always)]
    fn at(&self, next: u64) -> (u8, usize) {
        let top = (next >> 56) as usize;
        (self.symbol[top], usize::from(self.bits[top]))
    }
}

/// The codes of one length.
#[derive(Clone, Copy)]
struct Length {
    /// The first of them.
    first: u32,
    /// How many there are.
    count: u32,
    /// Where their symbols start in [`BY_LENGTH`].
    from: u32,
}

/// The symbols in the order of their codes, and where those of each length are.
const fn by_length() -> ([u16; CODES.len()], [Length; LONGEST + 1]) {
    let mut symbols = [0; CODES.len()];
    let mut lengths = [Length {
        first: 0,
        count: 0,
        from: 0,
    }; LONGEST + 1];
    let mut placed = 0;
    let mut bits = 1;
    while bits <= LONGEST {
        lengths[bits].from = placed;
        let mut symbol = 0;
        while symbol < CODES.len() {
            let (code, length) = CODES[symbol];
            if length as usize == bits {
                let of = &mut lengths[bits];
                if of.count == 0 {
                    of.first = code;
                }
                assert!(code == of.first + of.count, "a canonical code");
                of.count += 1;
                symbols[placed as usize] = symbol as u16;
                placed += 1;
            }
            symbol += 1;
        }
        bits += 1;
    }
    (symbols, lengths)
}

static SHORT: Short = Short::new();
static BY_LENGTH: ([u16; CODES.len()], [Length; LONGEST + 1]) = by_length();

/// The symbol, or [`EOS`], whose code of more than 8 bits `next` starts with, and its bits.
#[cold]
fn long(next: u64) -> (usize, usize) {
    let (symbols, lengths) = &BY_LENGTH;
    for (bits, of) in lengths.iter().enumerate().skip(9) {
        let code = (next >> (64 - bits)) as u32;
        if let Some(at) = code.checked_sub(of.first)
            && at < of.count
        {
            return (usize::from(symbols[(of.from + at) as usize]), bits);
        }
    }
    unreachable!("30 bits start with a code")
}

/// A string that is not a sequence of whole symbols followed by valid padding.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct BadCode;

/// Symbols decoded from one 8-byte read: it holds at least 57 bits past those of a byte that
/// were decoded before, and a short code has up to 8.
const PER_READ: usize = 7;

/// Appends the bytes `coded` stands for to `out`. On an error `out` keeps what was decoded
/// up to it. The output is at most 8/5 of the input.
pub(super) fn decode(coded: &[u8], out: &mut Vec<u8>) -> Result<(), BadCode> {
    let start = out.len();
    out.resize(start + coded.len() * 8 / 5 + PER_READ, 0);
    let mut len = start;
    let decoded = decode_into(coded, out, &mut len);
    out.truncate(len);
    decoded
}

/// Writes the bytes `coded` stands for to `out` from `len` on, which moves past them.
fn decode_into(coded: &[u8], out: &mut [u8], len: &mut usize) -> Result<(), BadCode> {
    let mut at = 0;
    while let Some(word) = coded.get(at / 8..).and_then(<[u8]>::first_chunk) {
        let mut next = u64::from_be_bytes(*word) << (at % 8);
        let Some(symbols) = out[*len..].first_chunk_mut::<PER_READ>() else {
            unreachable!("room for the symbols of the longest string and a read more")
        };
        let mut short = 0;
        for to in symbols {
            let (symbol, bits) = SHORT.at(next);
            if bits == 0 {
                break;
            }
            *to = symbol;
            short += 1;
            next <<= bits;
            at += bits;
        }
        *len += short;
        if short == 0 {
            let (symbol, bits) = long(next);
            if symbol == EOS {
                return Err(BadCode);
            }
            out[*len] = symbol as u8;
            *len += 1;
            at += bits;
        }
    }
    // The last bits, fewer than 64. The end of a string is padded with the first bits of EOS,
    // which is all ones, fewer than 8 of them (RFC 7541 5.2). With ones after it, padding
    // looks like EOS, and a code cut short like one longer than what is left.
    let mut left = coded.len() * 8 - at;
    let last = match coded.last_chunk() {
        Some(word) => u64::from_be_bytes(*word),
        None => coded
            .iter()
            .fold(0, |word, &byte| word << 8 | u64::from(byte)),
    };
    let mut next = !(!last).unbounded_shl(64 - left as u32);
    loop {
        let (symbol, bits) = match SHORT.at(next) {
            (_, 0) if left < 8 && next == u64::MAX => return Ok(()),
            (_, 0) => long(next),
            (symbol, bits) => (usize::from(symbol), bits),
        };
        if symbol == EOS || bits > left {
            return Err(BadCode);
        }
        out[*len] = symbol as u8;
        *len += 1;
        next = !(!next << bits);
        left -= bits;
    }
}

/// The length in bytes of the code of `plain`.
pub(super) fn coded_len(plain: &[u8]) -> usize {
    let bits: usize = plain
        .iter()
        .map(|&byte| usize::from(CODES[usize::from(byte)].1))
        .sum();
    bits.div_ceil(8)
}

/// Appends the code of `plain` to `out`, padded with ones to a whole byte.
pub(super) fn encode(plain: &[u8], out: &mut Vec<u8>) {
    let mut acc = 0u64;
    let mut held = 0u32;
    for &byte in plain {
        let (code, bits) = CODES[usize::from(byte)];
        acc = acc << bits | u64::from(code);
        held += u32::from(bits);
        // At most 31 bits were pending and a code adds at most 30, so the
        // accumulator always has room and one word suffices to drain it.
        if held >= 32 {
            held -= 32;
            out.extend_from_slice(&((acc >> held) as u32).to_be_bytes());
        }
    }
    while held >= 8 {
        held -= 8;
        out.push((acc >> held) as u8);
    }
    if held > 0 {
        let pad = 8 - held;
        out.push(((acc << pad) | ((1 << pad) - 1)) as u8);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn hex(s: &str) -> Vec<u8> {
        let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn decoded(coded: &[u8]) -> Result<Vec<u8>, BadCode> {
        let mut out = Vec::new();
        decode(coded, &mut out).map(|()| out)
    }

    /// RFC 7541 Appendix C.4 and C.6: the strings of the Huffman-coded examples.
    const RFC: &[(&str, &str)] = &[
        ("f1e3 c2e5 f23a 6ba0 ab90 f4ff", "www.example.com"),
        ("a8eb 1064 9cbf", "no-cache"),
        ("25a8 49e9 5ba9 7d7f", "custom-key"),
        ("25a8 49e9 5bb8 e8b4 bf", "custom-value"),
        ("6402", "302"),
        ("aec3 771a 4b", "private"),
        (
            "d07a be94 1054 d444 a820 0595 040b 8166 e082 a62d 1bff",
            "Mon, 21 Oct 2013 20:13:21 GMT",
        ),
        (
            "9d29 ad17 1863 c78f 0b97 c8e9 ae82 ae43 d3",
            "https://www.example.com",
        ),
        ("640e ff", "307"),
        ("9bd9 ab", "gzip"),
        (
            "94e7 821d d7f2 e6c7 b335 dfdf cd5b 3960 d5af 2708 7f36 72c1 ab27 0fb5 291f 9587 \
             3160 65c0 03ed 4ee5 b106 3d50 07",
            "foo=ASDJKHQKBZXOQWEOPIUAXQWEOIU; max-age=3600; version=1",
        ),
    ];

    #[test]
    fn rfc_examples_decode_and_encode() {
        for (coded, plain) in RFC {
            assert_eq!(decoded(&hex(coded)).unwrap(), plain.as_bytes(), "{plain}");
            let mut out = Vec::new();
            encode(plain.as_bytes(), &mut out);
            assert_eq!(out, hex(coded), "{plain}");
        }
    }

    #[test]
    fn every_byte_survives_a_round_trip() {
        let all: Vec<u8> = (0..=255).collect();
        for chunk in [&all[..], &all[..1], &all[200..], b""] {
            let mut coded = Vec::new();
            encode(chunk, &mut coded);
            assert_eq!(decoded(&coded).unwrap(), chunk);
        }
        for byte in 0..=255u8 {
            let mut coded = Vec::new();
            encode(&[byte], &mut coded);
            assert_eq!(decoded(&coded).unwrap(), [byte]);
        }
    }

    /// Decodes a bit at a time, as RFC 7541 5.2 says it, by the symbol of each code.
    fn bitwise(coded: &[u8], symbols: &HashMap<(u32, u8), usize>) -> (Vec<u8>, bool) {
        let mut out = Vec::new();
        let (mut code, mut bits) = (0u32, 0u8);
        for at in 0..coded.len() * 8 {
            code = code << 1 | u32::from(coded[at / 8] >> (7 - at % 8) & 1);
            bits += 1;
            match symbols.get(&(code, bits)) {
                Some(&EOS) => return (out, false),
                Some(&symbol) => {
                    out.push(symbol as u8);
                    (code, bits) = (0, 0);
                }
                None => {}
            }
        }
        (out, bits < 8 && code == (1 << bits) - 1)
    }

    #[test]
    fn any_input_decodes_as_it_does_bit_by_bit() {
        let symbols = CODES.iter().copied().zip(0..).collect();
        let check = |coded: &[u8]| {
            let mut out = b"kept".to_vec();
            let valid = decode(coded, &mut out).is_ok();
            let (plain, valid_bitwise) = bitwise(coded, &symbols);
            assert_eq!(out.strip_prefix(b"kept").unwrap(), plain, "{coded:02x?}");
            assert_eq!(valid, valid_bitwise, "{coded:02x?}");
        };
        check(b"");
        (0..=u16::MAX).for_each(|two| check(&two.to_be_bytes()));
        let mut random = 1u64;
        let mut next = |below: u64| {
            random = random.wrapping_mul(6_364_136_223_846_793_005) + 1;
            (random >> 33) % below
        };
        for round in 0..20_000 {
            let bytes: Vec<u8> = (0..next(40)).map(|_| next(256) as u8).collect();
            // Of any bytes, and of the codes of any bytes and of text, some of them damaged.
            let mut coded = Vec::new();
            match round % 4 {
                0 => coded = bytes,
                1 => encode(&bytes, &mut coded),
                _ => {
                    let text: Vec<u8> = bytes.iter().map(|byte| b' ' + byte % 95).collect();
                    encode(&text, &mut coded);
                }
            }
            if round % 4 == 3 && !coded.is_empty() {
                let at = next(coded.len() as u64) as usize;
                coded[at] ^= 1 << next(8);
            }
            check(&coded);
        }
    }

    #[test]
    fn padding_must_be_short_and_all_ones() {
        // 'a' is 00011 (5 bits).
        assert_eq!(decoded(&[0b0001_1111]).unwrap(), b"a");
        assert_eq!(
            decoded(&[0b0001_1000]),
            Err(BadCode),
            "padding with a zero bit"
        );
        assert_eq!(
            decoded(&[0b0001_1111, 0xff]),
            Err(BadCode),
            "more than 7 bits of padding"
        );
        assert_eq!(decoded(&[0xff]), Err(BadCode), "a byte of padding alone");
    }

    #[test]
    fn eos_inside_a_string_is_an_error() {
        assert_eq!(decoded(&[0xff, 0xff, 0xff, 0xff]), Err(BadCode));
        assert_eq!(decoded(&[0x1f, 0xff, 0xff, 0xff, 0xff]), Err(BadCode));
    }
}
