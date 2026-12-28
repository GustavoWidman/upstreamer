//! The index file: what a store on disk had when it ended, for the next one to go on with.
//!
//! ```text
//! magic: 16 bytes | format: u32 | handed over: u8 | token: 16 bytes
//! segments: u32 | (id: u64, length: u64) for each, oldest first
//! objects: u64 | for each, oldest first:
//!     segment: u32, start: u32, length: u32 | version: u64
//!     url: u32, key: u32, record: u32 | meta | the record's bytes
//! SHA-256 of all of it
//! ```
//!
//! Numbers are little-endian. A segment is named by its place in the list; an object with an empty
//! body has none. `url` is where the URL starts in the key, `key` the length of the key, with
//! which the record begins.
//!
//! The file is written and read in one pass, so that its length, which is that of all keys and
//! heads, is never in memory.

use super::super::Meta;
use super::super::index::Used;
use aws_lc_rs::digest::{Context, SHA256, SHA256_OUTPUT_LEN};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::io::{self, BufReader, BufWriter, Read, Seek, SeekFrom, Take, Write};

/// Another number for each change of what is stored: of this file, of what a process sends its
/// successor (`handover::wire`), of a record (`cache::record`), of `policy::Freshness`, of a key
/// (`cache::answer`) or of the digest of a step in it. And for each change that makes stricter what
/// may be stored or whom it may answer: a response that an earlier version stored would be served
/// against the new rule.
pub(crate) const FORMAT: u32 = 2;
const MAGIC: &[u8; 16] = b"upstreamer cache";
/// The place of the segment of an empty body.
const NOWHERE: u32 = u32::MAX;

/// Names one handover. The index that a process leaves to its successor has it, and is worth
/// nothing to any other process, which could not know what was invalidated since.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub(crate) struct Token(pub(super) [u8; 16]);

impl Token {
    pub fn new() -> Token {
        let mut bytes = [0; 16];
        aws_lc_rs::rand::fill(&mut bytes).expect("the system gives random bytes");
        Token(bytes)
    }
}

impl fmt::Display for Token {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:032x}", u128::from_be_bytes(self.0))
    }
}

impl From<Token> for String {
    fn from(token: Token) -> String {
        token.to_string()
    }
}

impl TryFrom<String> for Token {
    type Error = std::num::ParseIntError;
    fn try_from(text: String) -> Result<Token, Self::Error> {
        u128::from_str_radix(&text, 16).map(|token| Token(token.to_be_bytes()))
    }
}

/// An object of the index, without its record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Entry<M> {
    /// The place of the segment in the list, the start there and the length. None for an empty
    /// body.
    pub body: Option<(usize, usize, usize)>,
    pub version: u64,
    pub url: usize,
    pub key: usize,
    pub meta: M,
}

/// Writes an index. `segments` are names and lengths.
pub(super) fn write<'a, M: Meta>(
    to: impl Write,
    token: Option<Token>,
    segments: &[(u64, usize)],
    objects: impl ExactSizeIterator<Item = (Entry<M>, &'a [u8])>,
) -> io::Result<()> {
    let mut to = Summed {
        to: BufWriter::with_capacity(64 * 1024, to),
        sum: Context::new(&SHA256),
    };
    to.write_all(MAGIC)?;
    to.write_all(&FORMAT.to_le_bytes())?;
    to.write_all(&[u8::from(token.is_some())])?;
    to.write_all(&token.map_or([0; 16], |token| token.0))?;
    to.write_all(&(segments.len() as u32).to_le_bytes())?;
    for (id, len) in segments {
        to.write_all(&id.to_le_bytes())?;
        to.write_all(&(*len as u64).to_le_bytes())?;
    }
    to.write_all(&(objects.len() as u64).to_le_bytes())?;
    let mut fixed = Vec::new();
    for (entry, record) in objects {
        fixed.clear();
        let place = entry.body.map_or([NOWHERE, 0, 0], |(segment, start, len)| {
            [segment as u32, start as u32, len as u32]
        });
        for number in place {
            fixed.extend_from_slice(&number.to_le_bytes());
        }
        fixed.extend_from_slice(&entry.version.to_le_bytes());
        for number in [entry.url, entry.key, record.len()] {
            fixed.extend_from_slice(&(number as u32).to_le_bytes());
        }
        entry.meta.write(&mut fixed);
        to.write_all(&fixed)?;
        to.write_all(record)?;
    }
    let sum = to.sum.finish();
    to.to.write_all(sum.as_ref())?;
    to.to.flush()
}

struct Summed<W> {
    to: W,
    sum: Context,
}

impl<W: Write> Write for Summed<W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let written = self.to.write(bytes)?;
        self.sum.update(&bytes[..written]);
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.to.flush()
    }
}

/// An index being read.
pub(super) struct Saved<R> {
    from: Take<BufReader<R>>,
    /// The handover it was written at; without one, it is that of a stop.
    pub token: Option<Token>,
    pub segments: Vec<(u64, usize)>,
    /// How many objects are left to be read.
    objects: u64,
}

impl<R: Read + Seek> Saved<R> {
    /// Begins to read an index, once all of it is known to be as it was written, by this version
    /// of the format, and at the handover with `token`, or at a stop without one: whoever has a
    /// token would not hear of what was invalidated since a stop.
    pub fn open(mut file: R, token: Option<Token>) -> io::Result<Saved<R>> {
        let len = file.seek(SeekFrom::End(0))?;
        file.rewind()?;
        let mut from = BufReader::with_capacity(64 * 1024, file);
        if array(&mut from).ok() != Some(*MAGIC) {
            return Err(refused("is none"));
        }
        if number(&mut from).ok() != Some(FORMAT) {
            return Err(refused("is of another version"));
        }
        let Some(summed) = len.checked_sub(SHA256_OUTPUT_LEN as u64) else {
            return Err(refused("is damaged"));
        };
        from.rewind()?;
        let mut sum = Context::new(&SHA256);
        let mut all = from.take(summed);
        let mut buf = [0; 16 * 1024];
        loop {
            match all.read(&mut buf)? {
                0 => break,
                read => sum.update(&buf[..read]),
            }
        }
        let mut from = all.into_inner();
        if array::<SHA256_OUTPUT_LEN>(&mut from)? != sum.finish().as_ref() {
            return Err(refused("is damaged"));
        }
        from.rewind()?;
        let mut from = from.take(summed);
        array::<{ MAGIC.len() + 4 }>(&mut from)?;
        let [handed] = array(&mut from)?;
        let meant_for = Token(array(&mut from)?);
        let meant_for = (handed != 0).then_some(meant_for);
        if meant_for != token {
            return Err(refused("is for another process"));
        }
        let mut segments = Vec::new();
        for _ in 0..number(&mut from)? {
            let id = u64::from_le_bytes(array(&mut from)?);
            let len = u64::from_le_bytes(array(&mut from)?);
            segments.push((id, u32::try_from(len).map_err(io::Error::other)? as usize));
        }
        let objects = u64::from_le_bytes(array(&mut from)?);
        Ok(Saved {
            from,
            token: meant_for,
            segments,
            objects,
        })
    }

    /// The next object and its record.
    pub fn next<M: Meta>(&mut self) -> io::Result<Option<(Entry<M>, Vec<u8>)>> {
        if self.objects == 0 {
            return Ok(None);
        }
        self.objects -= 1;
        let from = &mut self.from;
        let [segment, start, len] = [number(from)?, number(from)?, number(from)?];
        let version = u64::from_le_bytes(array(from)?);
        let [url, key, record_len] = [number(from)?, number(from)?, number(from)?];
        // No longer than what there is, whatever the length says.
        let mut bytes = |len: usize| {
            let mut bytes = Vec::new();
            let read = from.by_ref().take(len as u64).read_to_end(&mut bytes)?;
            match read == len {
                true => Ok(bytes),
                false => Err(io::Error::from(io::ErrorKind::UnexpectedEof)),
            }
        };
        let meta = M::read(&bytes(M::LEN)?).ok_or_else(|| refused("is damaged"))?;
        let record = bytes(record_len as usize)?;
        let [start, len] = [start as usize, len as usize];
        let body = (segment != NOWHERE).then_some((segment as usize, start, len));
        let inside = body.is_none_or(|(segment, start, len)| {
            let there = self.segments.get(segment);
            there.is_some_and(|(_, all)| start <= *all && len <= *all - start)
        });
        let entry = Entry {
            body,
            version,
            url: url as usize,
            key: key as usize,
            meta,
        };
        let ordered = entry.url <= entry.key && entry.key <= record.len();
        if !inside || !ordered || entry.key > Used::MAX_KEY {
            return Err(refused("is damaged"));
        }
        Ok(Some((entry, record)))
    }
}

fn array<const N: usize>(from: &mut impl Read) -> io::Result<[u8; N]> {
    let mut bytes = [0; N];
    from.read_exact(&mut bytes)?;
    Ok(bytes)
}

fn number(from: &mut impl Read) -> io::Result<u32> {
    array(from).map(u32::from_le_bytes)
}

fn refused(why: &str) -> io::Error {
    io::Error::other(format!("the index there {why}"))
}

/// For the fuzz target.
#[cfg(any(test, feature = "internals"))]
pub mod harness {
    use super::*;
    use crate::cache::policy::Freshness;
    use std::io::Cursor;

    /// Reads `data` as an index and, with the checksum it lacks, as one that is as it was written.
    pub fn input(data: &[u8]) {
        let sum = aws_lc_rs::digest::digest(&SHA256, data);
        let whole = [data, sum.as_ref()].concat();
        let token = data.get(21..37).and_then(|bytes| bytes.try_into().ok());
        for token in [None, token.map(Token)] {
            read(data, token);
            read(&whole, token);
        }
    }

    /// How many objects there are, up to the first that cannot be.
    pub(super) fn read(index: &[u8], token: Option<Token>) -> Option<usize> {
        let mut saved = Saved::open(Cursor::new(index), token).ok()?;
        let mut count = 0;
        while let Ok(Some((entry, record))) = saved.next::<Freshness>() {
            assert!(entry.url <= entry.key && entry.key <= record.len());
            if let Some((segment, start, len)) = entry.body {
                assert!(start + len <= saved.segments[segment].1);
            }
            count += 1;
        }
        Some(count)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cache::policy::Freshness;
    use proptest::prelude::*;
    use std::io::Cursor;

    const TOKEN: Option<Token> = Some(Token([5; 16]));

    fn meta(n: u32) -> Freshness {
        Freshness {
            date: -1,
            received: i64::MAX - i64::from(n),
            initial_age: n,
            lifetime: n + 1,
            stale_while_revalidate: n + 2,
            stale_if_error: u32::MAX,
            validate: n & 1 != 0,
            stated: n & 2 != 0,
            authorized: n & 4 != 0,
        }
    }

    type Objects = Vec<(Entry<Freshness>, Vec<u8>)>;

    fn index(token: Option<Token>) -> (Vec<u8>, Objects) {
        let objects: Vec<_> = (0..8u32)
            .map(|n| {
                let entry = Entry {
                    body: (n > 0).then_some((n as usize % 2, n as usize * 10, 30)),
                    version: u64::from(n) << 40,
                    url: n as usize,
                    key: 2 * n as usize,
                    meta: meta(n),
                };
                (entry, vec![n as u8; 3 * n as usize])
            })
            .collect();
        let segments = [(u64::MAX, 100), (7, 200)];
        let borrowed = objects.iter().map(|(entry, record)| (*entry, &**record));
        let mut bytes = Vec::new();
        write(&mut bytes, token, &segments, borrowed).unwrap();
        (bytes, objects)
    }

    #[test]
    fn an_index_comes_back_as_it_was_written_for_whom_it_was() {
        for token in [None, TOKEN] {
            let (bytes, objects) = index(token);
            let mut saved = Saved::open(Cursor::new(&bytes), token).unwrap();
            assert_eq!(saved.segments, [(u64::MAX, 100), (7, 200)]);
            for object in objects {
                assert_eq!(saved.next().unwrap(), Some(object));
            }
            assert_eq!(saved.next::<Freshness>().unwrap(), None);
            for other in [None, TOKEN, Some(Token([0; 16]))] {
                let opened = Saved::open(Cursor::new(&bytes), other).ok();
                let expected = (other == token).then_some(token);
                assert_eq!(opened.map(|saved| saved.token), expected, "{other:?}");
            }
        }
    }

    #[test]
    fn a_token_is_another_each_time_and_survives_being_written() {
        let (token, other) = (Token::new(), Token::new());
        assert_ne!(token, other);
        for token in [token, Token([0; 16])] {
            let text = serde_json::to_string(&token).unwrap();
            assert_eq!(text.len(), 34, "{text}");
            assert_eq!(serde_json::from_str::<Token>(&text).unwrap(), token);
        }
        assert!(serde_json::from_str::<Token>("\"../x\"").is_err());
    }

    #[test]
    fn an_index_that_is_cut_gives_nothing() {
        let (bytes, _) = index(None);
        for len in 0..bytes.len() {
            assert_eq!(harness::read(&bytes[..len], None), None, "{len}");
        }
    }

    #[test]
    fn an_index_of_another_version_says_so() {
        let (mut bytes, _) = index(None);
        bytes[16] += 1;
        let refused = Saved::open(Cursor::new(&bytes), None).err().unwrap();
        assert!(refused.to_string().contains("another version"), "{refused}");
    }

    proptest! {
        #[test]
        fn an_index_that_was_changed_gives_nothing(
            changes in prop::collection::vec((any::<prop::sample::Index>(), 1..=255u8), 1..4),
        ) {
            let (whole, _) = index(None);
            let mut bytes = whole.clone();
            for (at, change) in changes {
                bytes[at.index(whole.len())] ^= change;
            }
            prop_assume!(bytes != whole);
            prop_assert_eq!(harness::read(&bytes, None), None);
        }

        /// Even one whose checksum holds names nothing outside its segments and records.
        #[test]
        fn what_an_index_says_is_checked(
            changes in prop::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 0..6),
            len in any::<prop::sample::Index>(),
        ) {
            let (mut bytes, _) = index(TOKEN);
            bytes.truncate(bytes.len() - SHA256_OUTPUT_LEN);
            for (at, change) in changes {
                let at = at.index(bytes.len());
                bytes[at] = change;
            }
            harness::input(&bytes);
            harness::input(&bytes[..len.index(bytes.len())]);
        }
    }
}
