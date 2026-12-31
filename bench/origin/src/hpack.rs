//! Decodes the header blocks of requests (RFC 7541), as far as the origin reads them: the path,
//! and whether the method is GET. Every other field is only measured, for the dynamic table.

use std::collections::VecDeque;
use std::sync::OnceLock;

/// SETTINGS_HEADER_TABLE_SIZE at its default, which the origin leaves as it is.
const TABLE_SIZE: usize = 4096;
const ENTRY_OVERHEAD: usize = 32;

#[derive(Debug, PartialEq)]
pub struct Broken;

/// What a request's fields said.
#[derive(Debug, Default, PartialEq)]
pub struct Fields {
    pub path: Vec<u8>,
    pub get: bool,
}

#[derive(Clone, Copy, PartialEq)]
enum Name {
    Path,
    Method,
    Other,
}

impl Name {
    fn of(name: &[u8]) -> Name {
        match name {
            b":path" => Name::Path,
            b":method" => Name::Method,
            _ => Name::Other,
        }
    }
}

struct Entry {
    name: Name,
    name_len: usize,
    value_len: usize,
    /// Empty for a field the origin does not read.
    value: Box<[u8]>,
}

impl Entry {
    fn size(&self) -> usize {
        self.name_len + self.value_len + ENTRY_OVERHEAD
    }
}

pub struct Decoder {
    entries: VecDeque<Entry>,
    size: usize,
    max: usize,
    scratch: Vec<u8>,
}

impl Decoder {
    pub fn new() -> Decoder {
        Decoder { entries: VecDeque::new(), size: 0, max: TABLE_SIZE, scratch: Vec::new() }
    }

    pub fn decode(&mut self, block: &[u8], fields: &mut Fields) -> Result<(), Broken> {
        fields.path.clear();
        fields.get = false;
        let mut at = 0;
        while let Some(&first) = block.get(at) {
            if first & 0x80 != 0 {
                let index = integer(block, &mut at, 7)?;
                self.indexed(index, fields)?;
            } else if first & 0x40 != 0 {
                self.literal(block, &mut at, 6, fields)?;
            } else if first & 0x20 != 0 {
                let max = integer(block, &mut at, 5)?;
                if max > TABLE_SIZE {
                    return Err(Broken);
                }
                self.max = max;
                self.evict(max);
            } else {
                self.literal(block, &mut at, 4, fields)?;
            }
        }
        Ok(())
    }

    fn indexed(&self, index: usize, fields: &mut Fields) -> Result<(), Broken> {
        if let Some((name, value)) = index.checked_sub(1).and_then(|i| STATIC.get(i)) {
            read(Name::of(name), value, fields);
        } else {
            let entry = self.entry(index)?;
            read(entry.name, &entry.value, fields);
        }
        Ok(())
    }

    fn entry(&self, index: usize) -> Result<&Entry, Broken> {
        index.checked_sub(STATIC.len() + 1).and_then(|i| self.entries.get(i)).ok_or(Broken)
    }

    /// A literal field, which joins the table when its index has a prefix of 6 bits.
    fn literal(&mut self, block: &[u8], at: &mut usize, prefix: u32, fields: &mut Fields) -> Result<(), Broken> {
        let joins = prefix == 6;
        let index = integer(block, at, prefix)?;
        let (name, name_len) = match index.checked_sub(1).map(|i| STATIC.get(i)) {
            None => {
                self.scratch.clear();
                string(block, at)?.append_to(&mut self.scratch)?;
                (Name::of(&self.scratch), self.scratch.len())
            }
            Some(Some((name, _))) => (Name::of(name), name.len()),
            Some(None) => {
                let entry = self.entry(index)?;
                (entry.name, entry.name_len)
            }
        };
        let value = string(block, at)?;
        if name == Name::Other && !joins {
            return Ok(());
        }
        self.scratch.clear();
        value.append_to(&mut self.scratch)?;
        read(name, &self.scratch, fields);
        if joins {
            let kept = if name == Name::Other { &[] } else { &self.scratch[..] };
            let entry = Entry { name, name_len, value_len: self.scratch.len(), value: kept.into() };
            let size = entry.size();
            self.evict(self.max.saturating_sub(size));
            if size <= self.max {
                self.size += size;
                self.entries.push_front(entry);
            }
        }
        Ok(())
    }

    fn evict(&mut self, size: usize) {
        while self.size > size {
            let Some(oldest) = self.entries.pop_back() else { return };
            self.size -= oldest.size();
        }
    }
}

fn read(name: Name, value: &[u8], fields: &mut Fields) {
    match name {
        Name::Path => {
            fields.path.clear();
            fields.path.extend_from_slice(value);
        }
        Name::Method => fields.get = value == b"GET",
        Name::Other => {}
    }
}

fn integer(block: &[u8], at: &mut usize, prefix: u32) -> Result<usize, Broken> {
    let mask = (1usize << prefix) - 1;
    let mut value = *block.get(*at).ok_or(Broken)? as usize & mask;
    *at += 1;
    if value < mask {
        return Ok(value);
    }
    for shift in (0..28).step_by(7) {
        let byte = *block.get(*at).ok_or(Broken)? as usize;
        *at += 1;
        value += (byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Ok(value);
        }
    }
    Err(Broken)
}

struct Text<'a> {
    bytes: &'a [u8],
    huffman: bool,
}

impl Text<'_> {
    fn append_to(&self, out: &mut Vec<u8>) -> Result<(), Broken> {
        if self.huffman {
            return huffman().decode(self.bytes, out);
        }
        out.extend_from_slice(self.bytes);
        Ok(())
    }
}

fn string<'a>(block: &'a [u8], at: &mut usize) -> Result<Text<'a>, Broken> {
    let huffman = block.get(*at).ok_or(Broken)? & 0x80 != 0;
    let len = integer(block, at, 7)?;
    let bytes = block.get(*at..).and_then(|rest| rest.get(..len)).ok_or(Broken)?;
    *at += len;
    Ok(Text { bytes, huffman })
}

const EOS: usize = 256;

/// The length in bits of each symbol's code (RFC 7541, Appendix B). The code is canonical: codes
/// of one length follow the order of their symbols, and longer codes follow shorter ones.
#[rustfmt::skip]
const CODE_BITS: [u8; 257] = [
    13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28,
    28, 28, 28, 28, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 28,
     6, 10, 10, 12, 13,  6,  8, 11, 10, 10,  8, 11,  8,  6,  6,  6,
     5,  5,  5,  6,  6,  6,  6,  6,  6,  6,  7,  8, 15,  6, 12, 10,
    13,  6,  7,  7,  7,  7,  7,  7,  7,  7,  7,  7,  7,  7,  7,  7,
     7,  7,  7,  7,  7,  7,  7,  7,  8,  7,  8, 13, 19, 13, 14,  6,
    15,  5,  6,  5,  6,  5,  6,  6,  6,  5,  7,  7,  6,  6,  6,  5,
     6,  7,  6,  5,  5,  6,  7,  7,  7,  7,  7, 15, 11, 14, 13, 28,
    20, 22, 20, 20, 22, 22, 22, 23, 22, 23, 23, 23, 23, 23, 24, 23,
    24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22, 23, 22, 23, 23, 24,
    22, 21, 20, 22, 22, 23, 23, 21, 23, 22, 22, 24, 21, 22, 23, 23,
    21, 21, 22, 21, 23, 22, 23, 23, 20, 22, 22, 22, 23, 22, 22, 23,
    26, 26, 20, 19, 22, 23, 22, 25, 26, 26, 26, 27, 27, 26, 24, 25,
    19, 21, 26, 27, 27, 26, 27, 24, 21, 21, 26, 26, 28, 27, 27, 27,
    20, 24, 20, 21, 22, 21, 21, 23, 22, 22, 25, 25, 24, 24, 26, 23,
    26, 27, 26, 26, 27, 27, 27, 27, 27, 28, 27, 27, 27, 27, 27, 26,
    30,
];

#[derive(Clone, Copy)]
struct Step {
    next: u8,
    symbol: u16,
}

const NO_SYMBOL: u16 = u16::MAX;
const EOS_SEEN: u16 = EOS as u16;

/// Reads the code four bits at a time. A state is an inner node of the code's tree, the bits of a
/// symbol read so far; no code is shorter than five bits, so a step ends at most one symbol.
struct Huffman {
    steps: Vec<[Step; 16]>,
    /// The states a string may end in: fewer than eight bits, all ones.
    ends: Vec<bool>,
}

fn huffman() -> &'static Huffman {
    static TABLE: OnceLock<Huffman> = OnceLock::new();
    TABLE.get_or_init(Huffman::new)
}

impl Huffman {
    fn new() -> Huffman {
        #[derive(Clone, Copy)]
        enum Child {
            None,
            Inner(usize),
            Symbol(u16),
        }
        let mut tree = vec![[Child::None; 2]];
        let mut symbols: Vec<usize> = (0..CODE_BITS.len()).collect();
        symbols.sort_by_key(|&s| (CODE_BITS[s], s));
        let (mut code, mut bits) = (0u32, CODE_BITS[symbols[0]]);
        for symbol in symbols {
            code <<= CODE_BITS[symbol] - bits;
            bits = CODE_BITS[symbol];
            let mut node = 0;
            for bit in (1..bits).rev() {
                let side = (code >> bit & 1) as usize;
                node = match tree[node][side] {
                    Child::Inner(next) => next,
                    _ => {
                        tree.push([Child::None; 2]);
                        let next = tree.len() - 1;
                        tree[node][side] = Child::Inner(next);
                        next
                    }
                };
            }
            tree[node][(code & 1) as usize] = Child::Symbol(symbol as u16);
            code += 1;
        }
        let steps = (0..tree.len())
            .map(|state| {
                std::array::from_fn(|nibble| {
                    let (mut node, mut symbol) = (state, NO_SYMBOL);
                    for bit in (0..4).rev() {
                        node = match tree[node][nibble >> bit & 1] {
                            Child::Inner(next) => next,
                            Child::Symbol(s) => {
                                symbol = s;
                                0
                            }
                            Child::None => unreachable!("the code is complete"),
                        };
                    }
                    Step { next: node as u8, symbol }
                })
            })
            .collect();
        let mut ends = vec![false; tree.len()];
        let mut node = 0;
        for _ in 0..8 {
            ends[node] = true;
            let Child::Inner(next) = tree[node][1] else { unreachable!("no code of ones is this short") };
            node = next;
        }
        Huffman { steps, ends }
    }

    fn decode(&self, bytes: &[u8], out: &mut Vec<u8>) -> Result<(), Broken> {
        let mut state = 0u8;
        for &byte in bytes {
            for nibble in [byte >> 4, byte & 15] {
                let step = self.steps[state as usize][nibble as usize];
                match step.symbol {
                    NO_SYMBOL => {}
                    EOS_SEEN => return Err(Broken),
                    symbol => out.push(symbol as u8),
                }
                state = step.next;
            }
        }
        if self.ends[state as usize] { Ok(()) } else { Err(Broken) }
    }
}

const STATIC: [(&[u8], &[u8]); 61] = [
    (b":authority", b""),
    (b":method", b"GET"),
    (b":method", b"POST"),
    (b":path", b"/"),
    (b":path", b"/index.html"),
    (b":scheme", b"http"),
    (b":scheme", b"https"),
    (b":status", b"200"),
    (b":status", b"204"),
    (b":status", b"206"),
    (b":status", b"304"),
    (b":status", b"400"),
    (b":status", b"404"),
    (b":status", b"500"),
    (b"accept-charset", b""),
    (b"accept-encoding", b"gzip, deflate"),
    (b"accept-language", b""),
    (b"accept-ranges", b""),
    (b"accept", b""),
    (b"access-control-allow-origin", b""),
    (b"age", b""),
    (b"allow", b""),
    (b"authorization", b""),
    (b"cache-control", b""),
    (b"content-disposition", b""),
    (b"content-encoding", b""),
    (b"content-language", b""),
    (b"content-length", b""),
    (b"content-location", b""),
    (b"content-range", b""),
    (b"content-type", b""),
    (b"cookie", b""),
    (b"date", b""),
    (b"etag", b""),
    (b"expect", b""),
    (b"expires", b""),
    (b"from", b""),
    (b"host", b""),
    (b"if-match", b""),
    (b"if-modified-since", b""),
    (b"if-none-match", b""),
    (b"if-range", b""),
    (b"if-unmodified-since", b""),
    (b"last-modified", b""),
    (b"link", b""),
    (b"location", b""),
    (b"max-forwards", b""),
    (b"proxy-authenticate", b""),
    (b"proxy-authorization", b""),
    (b"range", b""),
    (b"referer", b""),
    (b"refresh", b""),
    (b"retry-after", b""),
    (b"server", b""),
    (b"set-cookie", b""),
    (b"strict-transport-security", b""),
    (b"transfer-encoding", b""),
    (b"user-agent", b""),
    (b"vary", b""),
    (b"via", b""),
    (b"www-authenticate", b""),
];

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(text: &str) -> Vec<u8> {
        let digits: Vec<u8> = text.bytes().filter(u8::is_ascii_hexdigit).collect();
        digits.chunks(2).map(|d| u8::from_str_radix(std::str::from_utf8(d).unwrap(), 16).unwrap()).collect()
    }

    fn decode(decoder: &mut Decoder, block: &[u8]) -> Result<(String, bool), Broken> {
        let mut fields = Fields::default();
        decoder.decode(block, &mut fields)?;
        Ok((String::from_utf8(fields.path).unwrap(), fields.get))
    }

    /// RFC 7541, C.3 and C.4: three requests on one connection, without and with Huffman coding.
    #[test]
    fn the_rfcs_requests_leave_its_table() {
        let plain = [
            "8286 8441 0f77 7777 2e65 7861 6d70 6c65 2e63 6f6d",
            "8286 84be 5808 6e6f 2d63 6163 6865",
            "8287 85bf 400a 6375 7374 6f6d 2d6b 6579 0c63 7573 746f 6d2d 7661 6c75 65",
        ];
        let huffman = [
            "8286 8441 8cf1 e3c2 e5f2 3a6b a0ab 90f4 ff",
            "8286 84be 5886 a8eb 1064 9cbf",
            "8287 85bf 4088 25a8 49e9 5ba9 7d7f 8925 a849 e95b b8e8 b4bf",
        ];
        for blocks in [plain, huffman] {
            let mut decoder = Decoder::new();
            for (block, path, size) in [(blocks[0], "/", 57), (blocks[1], "/", 110), (blocks[2], "/index.html", 164)] {
                assert_eq!(decode(&mut decoder, &hex(block)), Ok((path.into(), true)));
                assert_eq!(decoder.size, size);
            }
        }
    }

    #[test]
    fn a_path_is_read_from_every_form_of_field() {
        let mut decoder = Decoder::new();
        // With an entry in the table, without one, and never to be one at any hop.
        for form in [0x44, 0x04, 0x14] {
            let mut block = vec![0x82, form, 11];
            block.extend_from_slice(b"/bytes/1024");
            assert_eq!(decode(&mut decoder, &block), Ok(("/bytes/1024".into(), true)));
            assert_eq!(decoder.entries.len(), 1);
        }
        assert_eq!(decode(&mut decoder, &[0x83, 0x80 | 62]), Ok(("/bytes/1024".into(), false)));
        let mut named = vec![0x82, 0x00, 5];
        named.extend_from_slice(b":path");
        named.extend_from_slice(&[2, b'/', b'a']);
        assert_eq!(decode(&mut decoder, &named), Ok(("/a".into(), true)));
        let mut by_entry = vec![0x82, 0x0f, 62 - 15, 2];
        by_entry.extend_from_slice(b"/b");
        assert_eq!(decode(&mut decoder, &by_entry), Ok(("/b".into(), true)));
    }

    #[test]
    fn the_table_holds_no_more_than_its_size() {
        let mut decoder = Decoder::new();
        for i in 0..200 {
            let mut block = vec![0x82, 0x44, 0x7f, 200 - 127];
            block.extend_from_slice(format!("/{i:0>199}").as_bytes());
            assert_eq!(decode(&mut decoder, &block).unwrap().0.len(), 200);
            assert!(decoder.size <= TABLE_SIZE);
        }
        assert_eq!(decoder.entries.len(), TABLE_SIZE / (5 + 200 + 32));
        assert_eq!(decode(&mut decoder, &[0x20]), Ok((String::new(), false)));
        assert_eq!((decoder.entries.len(), decoder.size), (0, 0));
        assert_eq!(decode(&mut decoder, &[0x80 | 62]), Err(Broken));
    }

    #[test]
    fn a_block_that_breaks_the_format_is_refused() {
        for block in [&[0x80][..], &[0xbe], &[0x44], &[0x44, 5, b'/'], &[0x3f, 0xe2, 0x1f], &[0xff, 0xff, 0xff, 0xff, 0xff, 0xff]] {
            assert_eq!(decode(&mut Decoder::new(), block), Err(Broken), "{block:x?}");
        }
        // A string that ends in a whole byte of padding, and one that holds the end-of-string code.
        for coded in [&[0x44, 0x81, 0xff][..], &[0x44, 0x84, 0xff, 0xff, 0xff, 0xff]] {
            assert_eq!(decode(&mut Decoder::new(), coded), Err(Broken), "{coded:x?}");
        }
    }
}
