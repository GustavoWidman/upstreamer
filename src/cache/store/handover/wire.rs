use super::super::Meta;
use super::super::index::{ARRIVED, Slot, Used};
use super::FORMAT;
use std::io::{self, BufRead, Read, Write};

const MAGIC: &[u8; 16] = b"upstreamer moves";

const OBJECT: u8 = b'o';
const CHANGED: u8 = b'c';
const ALL: u8 = b'a';
const SENT: u8 = b's';
const END: u8 = b'e';

pub(super) const MAX_URL: usize = 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Entry<M> {
    pub version: u64,
    pub used: bool,
    pub url: usize,
    pub key: usize,
    pub record: usize,
    pub body: usize,
    pub meta: M,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Message<M> {
    Object(Entry<M>),
    Changed(Vec<u8>),
    All,
    Sent,
    End,
}

pub(super) fn begin(to: &mut impl Write, objects: usize) -> io::Result<()> {
    to.write_all(MAGIC)?;
    to.write_all(&FORMAT.to_le_bytes())?;
    to.write_all(&(objects as u64).to_le_bytes())
}

pub(super) fn object<M: Meta>(
    to: &mut impl Write,
    slot: &Slot<M>,
    fixed: &mut Vec<u8>,
) -> io::Result<()> {
    let (record, body) = (slot.record.bytes(), slot.body.bytes());
    fixed.clear();
    fixed.push(OBJECT);
    fixed.extend_from_slice(&slot.version.to_le_bytes());
    fixed.push(u8::from(slot.used.since(&slot.body.segment)));
    let lengths = [
        slot.used.url() as u32,
        slot.key_len,
        record.len() as u32,
        body.len() as u32,
    ];
    for number in lengths {
        fixed.extend_from_slice(&number.to_le_bytes());
    }
    slot.meta.write(fixed);
    to.write_all(fixed)?;
    to.write_all(record)?;
    to.write_all(body)
}

pub(super) fn changed(to: &mut impl Write, url: &[u8]) -> io::Result<()> {
    if url.len() > MAX_URL {
        return all(to);
    }
    to.write_all(&[CHANGED])?;
    to.write_all(&(url.len() as u32).to_le_bytes())?;
    to.write_all(url)
}

pub(super) fn all(to: &mut impl Write) -> io::Result<()> {
    to.write_all(&[ALL])
}

pub(super) fn sent(to: &mut impl Write) -> io::Result<()> {
    to.write_all(&[SENT])
}

pub(super) fn end(to: &mut impl Write) -> io::Result<()> {
    to.write_all(&[END])
}

pub(super) fn first(from: &mut impl Read) -> io::Result<Option<u64>> {
    if array(from)? != *MAGIC {
        return Err(damaged());
    }
    let format = number(from)?;
    let objects = u64::from_le_bytes(array(from)?);
    Ok((format == FORMAT).then_some(objects))
}

pub(super) fn next<M: Meta>(from: &mut impl Read) -> io::Result<Message<M>> {
    let [kind] = array(from)?;
    Ok(match kind {
        OBJECT => Message::Object(entry(from)?),
        CHANGED => {
            let len = number(from)? as usize;
            if len > MAX_URL {
                return Err(damaged());
            }
            let mut url = Vec::new();
            bytes(from, len, &mut url)?;
            Message::Changed(url)
        }
        ALL => Message::All,
        SENT => Message::Sent,
        END => Message::End,
        _ => return Err(damaged()),
    })
}

fn entry<M: Meta>(from: &mut impl Read) -> io::Result<Entry<M>> {
    let version = u64::from_le_bytes(array(from)?);
    let [used] = array(from)?;
    let mut lengths = [0; 4];
    for length in &mut lengths {
        *length = number(from)? as usize;
    }
    let [url, key, record, body] = lengths;
    let mut meta = Vec::new();
    bytes(from, M::LEN, &mut meta)?;
    let entry = Entry {
        version,
        used: used != 0,
        url,
        key,
        record,
        body,
        meta: M::read(&meta).ok_or_else(damaged)?,
    };
    let ordered = url <= key && key <= record && key <= Used::MAX_KEY;
    match ordered && ARRIVED.contains(&version) {
        true => Ok(entry),
        false => Err(damaged()),
    }
}

pub(super) fn bytes(from: &mut impl Read, len: usize, into: &mut Vec<u8>) -> io::Result<()> {
    into.clear();
    match from.take(len as u64).read_to_end(into)? == len {
        true => Ok(()),
        false => Err(io::ErrorKind::UnexpectedEof.into()),
    }
}

pub(super) fn pieces(
    from: &mut impl BufRead,
    len: usize,
    mut each: impl FnMut(&[u8]),
) -> io::Result<()> {
    let mut left = len;
    while left > 0 {
        let piece = match from.fill_buf() {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            piece => piece?,
        };
        if piece.is_empty() {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        let read = piece.len().min(left);
        each(&piece[..read]);
        from.consume(read);
        left -= read;
    }
    Ok(())
}

fn array<const N: usize>(from: &mut impl Read) -> io::Result<[u8; N]> {
    let mut bytes = [0; N];
    from.read_exact(&mut bytes)?;
    Ok(bytes)
}

fn number(from: &mut impl Read) -> io::Result<u32> {
    array(from).map(u32::from_le_bytes)
}

pub(super) fn damaged() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "it says what none would")
}
