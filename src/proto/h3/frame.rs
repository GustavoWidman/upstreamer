use super::quic::{Gone, Receiving, RecvStream};
use bytes::{Buf, Bytes};

pub(super) const DATA: u64 = 0x00;
pub(super) const HEADERS: u64 = 0x01;
pub(super) const CANCEL_PUSH: u64 = 0x03;
pub(super) const SETTINGS: u64 = 0x04;
pub(super) const PUSH_PROMISE: u64 = 0x05;
pub(super) const GOAWAY: u64 = 0x07;
pub(super) const MAX_PUSH_ID: u64 = 0x0d;

/// Whether `ty` is a frame type of HTTP/2 with no counterpart here: PRIORITY, PING,
/// WINDOW_UPDATE, CONTINUATION. HTTP/3 reserves them, and receiving one is an error (RFC
/// 9114 section 7.2.8).
pub(super) fn reserved(ty: u64) -> bool {
    matches!(ty, 0x02 | 0x06 | 0x08 | 0x09)
}

pub(super) fn varint(bytes: &[u8]) -> Option<(u64, usize)> {
    let first = *bytes.first()?;
    let len = 1usize << (first >> 6);
    let rest = bytes.get(1..len)?;
    let value = rest.iter().fold(u64::from(first & 0x3f), |value, &b| {
        value << 8 | u64::from(b)
    });
    Some((value, len))
}

pub(super) fn encode_varint(value: u64) -> ([u8; 8], usize) {
    let (bytes, len) = match value {
        0..0x40 => (value << 56, 1),
        0x40..0x4000 => ((value | 0x4000) << 48, 2),
        0x4000..0x4000_0000 => ((value | 0x8000_0000) << 32, 4),
        _ => (value | 0xc000_0000_0000_0000, 8),
    };
    (bytes.to_be_bytes(), len)
}

pub(super) fn put_varint(out: &mut Vec<u8>, value: u64) {
    let (bytes, len) = encode_varint(value);
    out.extend_from_slice(&bytes[..len]);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Take {
    Whole { max: usize },
    Pieces,
    Skip,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Stop<E> {
    Refused(E),
    TooLong(u64),
    Truncated,
    Gone,
}

enum At {
    Type,
    Length { ty: u64, take: Take },
    Hold { ty: u64, len: usize },
    Pieces { left: u64 },
    Skip { left: u64 },
}

enum Payload {
    None,
    Fed(usize, usize),
    Held,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Step {
    Whole(u64),
    Piece(Bytes),
    More,
}

pub(super) struct Reader {
    at: At,
    fed: Bytes,
    read: usize,
    integer: [u8; 8],
    integer_len: usize,
    held: Vec<u8>,
    payload: Payload,
}

impl Reader {
    pub fn new() -> Reader {
        Reader {
            at: At::Type,
            fed: Bytes::new(),
            read: 0,
            integer: [0; 8],
            integer_len: 0,
            held: Vec::new(),
            payload: Payload::None,
        }
    }

    pub fn feed(&mut self, bytes: Bytes) {
        debug_assert_eq!(
            self.read,
            self.fed.len(),
            "fed before the last read was taken"
        );
        self.payload = Payload::None;
        self.fed = bytes;
        self.read = 0;
    }

    pub fn between_frames(&self) -> bool {
        matches!(self.at, At::Type) && self.integer_len == 0 && self.read == self.fed.len()
    }

    pub fn payload(&self) -> &[u8] {
        match self.payload {
            Payload::None => &[],
            Payload::Fed(start, end) => &self.fed[start..end],
            Payload::Held => &self.held,
        }
    }

    pub fn step<E>(
        &mut self,
        mut judge: impl FnMut(u64) -> Result<Take, E>,
    ) -> Result<Step, Stop<E>> {
        if matches!(
            std::mem::replace(&mut self.payload, Payload::None),
            Payload::Held
        ) {
            self.held = Vec::new();
        }
        loop {
            let unread = self.fed.len() - self.read;
            match self.at {
                At::Type => {
                    let Some(ty) = self.integer() else {
                        return Ok(self.more());
                    };
                    let take = judge(ty).map_err(Stop::Refused)?;
                    self.at = At::Length { ty, take };
                }
                At::Length { ty, take } => {
                    let Some(len) = self.integer() else {
                        return Ok(self.more());
                    };
                    self.at = match take {
                        Take::Whole { max } => match usize::try_from(len) {
                            Ok(len) if len <= max => At::Hold { ty, len },
                            _ => return Err(Stop::TooLong(ty)),
                        },
                        Take::Pieces => At::Pieces { left: len },
                        Take::Skip => At::Skip { left: len },
                    };
                }
                At::Hold { ty, len } if self.held.is_empty() && unread >= len => {
                    self.payload = Payload::Fed(self.read, self.read + len);
                    self.read += len;
                    self.at = At::Type;
                    return Ok(Step::Whole(ty));
                }
                At::Hold { ty, len } => {
                    let take = unread.min(len - self.held.len());
                    if self.held.capacity() - self.held.len() < take {
                        let room = (self.held.len() + take).max(self.held.len() * 2).min(len);
                        self.held.reserve_exact(room - self.held.len());
                    }
                    self.held
                        .extend_from_slice(&self.fed[self.read..self.read + take]);
                    self.read += take;
                    if self.held.len() < len {
                        return Ok(self.more());
                    }
                    self.payload = Payload::Held;
                    self.at = At::Type;
                    return Ok(Step::Whole(ty));
                }
                At::Pieces { left: 0 } | At::Skip { left: 0 } => self.at = At::Type,
                At::Pieces { .. } | At::Skip { .. } if unread == 0 => return Ok(self.more()),
                At::Pieces { left } => {
                    let take = usize::try_from(left).map_or(unread, |left| left.min(unread));
                    let mut piece = std::mem::take(&mut self.fed);
                    piece.advance(self.read);
                    self.read = 0;
                    if take < piece.len() {
                        self.fed = piece.split_off(take);
                    }
                    self.at = At::Pieces {
                        left: left - take as u64,
                    };
                    return Ok(Step::Piece(piece));
                }
                At::Skip { left } => {
                    let take = usize::try_from(left).map_or(unread, |left| left.min(unread));
                    self.read += take;
                    self.at = At::Skip {
                        left: left - take as u64,
                    };
                }
            }
        }
    }

    fn more(&mut self) -> Step {
        debug_assert_eq!(self.read, self.fed.len(), "more awaited with bytes unread");
        self.fed = Bytes::new();
        self.read = 0;
        Step::More
    }

    fn integer(&mut self) -> Option<u64> {
        let unread = &self.fed[self.read..];
        if self.integer_len == 0
            && let Some((value, size)) = varint(unread)
        {
            self.read += size;
            return Some(value);
        }
        for &byte in unread {
            self.integer[self.integer_len] = byte;
            self.integer_len += 1;
            self.read += 1;
            if let Some((value, _)) = varint(&self.integer[..self.integer_len]) {
                self.integer_len = 0;
                return Some(value);
            }
        }
        None
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Frame<'a> {
    Whole { ty: u64, payload: &'a [u8] },
    Piece(Bytes),
}

pub(super) struct Frames<R: RecvStream> {
    recv: Receiving<R>,
    reader: Reader,
}

impl<R: RecvStream> Frames<R> {
    pub fn new(recv: Receiving<R>, first: Bytes) -> Frames<R> {
        let mut reader = Reader::new();
        reader.feed(first);
        Frames { recv, reader }
    }

    pub async fn next<E>(
        &mut self,
        mut judge: impl FnMut(u64) -> Result<Take, E>,
    ) -> Result<Option<Frame<'_>>, Stop<E>> {
        loop {
            match self.reader.step(&mut judge)? {
                Step::Whole(ty) => {
                    let payload = self.reader.payload();
                    return Ok(Some(Frame::Whole { ty, payload }));
                }
                Step::Piece(bytes) => return Ok(Some(Frame::Piece(bytes))),
                Step::More => {}
            }
            match self.recv.read().await {
                Ok(Some(bytes)) => self.reader.feed(bytes),
                Ok(None) if self.reader.between_frames() => return Ok(None),
                Ok(None) => return Err(Stop::Truncated),
                Err(Gone) => return Err(Stop::Gone),
            }
        }
    }

    pub fn recv(&mut self) -> &mut Receiving<R> {
        &mut self.recv
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(ty: u64, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        put_varint(&mut out, ty);
        put_varint(&mut out, payload.len() as u64);
        out.extend_from_slice(payload);
        out
    }

    fn judge(ty: u64) -> Result<Take, &'static str> {
        match ty {
            HEADERS => Ok(Take::Whole { max: 64 }),
            DATA => Ok(Take::Pieces),
            SETTINGS => Err("SETTINGS"),
            _ => Ok(Take::Skip),
        }
    }

    type Read = (u64, Vec<u8>);

    fn read(reads: &[&[u8]]) -> Result<(Vec<Read>, bool), Stop<&'static str>> {
        let mut reader = Reader::new();
        let mut frames: Vec<Read> = Vec::new();
        let mut in_data = false;
        for bytes in reads {
            reader.feed(Bytes::copy_from_slice(bytes));
            loop {
                match reader.step(judge)? {
                    Step::Whole(ty) => {
                        frames.push((ty, reader.payload().to_vec()));
                        in_data = false;
                    }
                    Step::Piece(piece) => {
                        assert!(!piece.is_empty(), "a piece of no bytes");
                        match frames.last_mut() {
                            Some((DATA, data)) if in_data => data.extend_from_slice(&piece),
                            _ => frames.push((DATA, piece.to_vec())),
                        }
                        in_data = true;
                    }
                    Step::More => break,
                }
            }
        }
        Ok((frames, reader.between_frames()))
    }

    #[test]
    fn integers_take_their_shortest_form_and_decode_from_any() {
        for (value, bytes) in [
            (0u64, &[0x00][..]),
            (37, &[0x25]),
            (63, &[0x3f]),
            (64, &[0x40, 0x40]),
            (15_293, &[0x7b, 0xbd]),
            (16_383, &[0x7f, 0xff]),
            (16_384, &[0x80, 0x00, 0x40, 0x00]),
            (494_878_333, &[0x9d, 0x7f, 0x3e, 0x7d]),
            (1_073_741_824, &[0xc0, 0, 0, 0, 0x40, 0, 0, 0]),
            (
                151_288_809_941_952_652,
                &[0xc2, 0x19, 0x7c, 0x5e, 0xff, 0x14, 0xe8, 0x8c],
            ),
            ((1 << 62) - 1, &[0xff; 8]),
        ] {
            let mut out = Vec::new();
            put_varint(&mut out, value);
            assert_eq!(out, bytes, "{value}");
            assert_eq!(varint(bytes), Some((value, bytes.len())), "{value}");
            for cut in 0..bytes.len() {
                assert_eq!(varint(&bytes[..cut]), None, "{value} cut at {cut}");
            }
        }
        assert_eq!(varint(&[0x40, 0x25, 0xff]), Some((37, 2)));
    }

    #[test]
    fn frames_come_out_the_same_whatever_reads_they_arrive_in() {
        let stream = [
            frame(0x21, b"ignored"),
            frame(HEADERS, b"a field section"),
            frame(DATA, b"hello "),
            frame(DATA, b""),
            [
                &[0xc0, 0, 0, 0, 0, 0, 0, 0x21][..],
                &[0xc0, 0, 0, 0, 0, 0, 0, 3],
                b"abc",
            ]
            .concat(),
            frame(DATA, b"world"),
            frame(HEADERS, b""),
            frame(0x40, &[7; 300]),
            frame(HEADERS, &[9; 64]),
        ]
        .concat();
        let expected = vec![
            (HEADERS, b"a field section".to_vec()),
            (DATA, b"hello world".to_vec()),
            (HEADERS, Vec::new()),
            (HEADERS, vec![9; 64]),
        ];
        assert_eq!(read(&[&stream]), Ok((expected.clone(), true)), "one read");
        let bytes: Vec<&[u8]> = stream.chunks(1).collect();
        assert_eq!(read(&bytes), Ok((expected.clone(), true)), "a byte a read");
        for cut in 1..stream.len() {
            let (head, tail) = stream.split_at(cut);
            assert_eq!(
                read(&[head, tail]),
                Ok((expected.clone(), true)),
                "cut at {cut}"
            );
        }
    }

    #[test]
    fn a_stream_cut_inside_a_frame_is_not_between_frames() {
        for whole in [
            frame(HEADERS, b"fields"),
            frame(DATA, b"data"),
            frame(0x21, b"skipped"),
        ] {
            for cut in 1..whole.len() {
                let (_, between) = read(&[&whole[..cut]]).unwrap();
                assert!(!between, "{:02x?} cut at {cut}", whole);
            }
            assert!(read(&[&whole]).unwrap().1);
        }
        assert!(read(&[]).unwrap().1, "a stream of no frame");
    }

    #[test]
    fn a_frame_is_refused_by_its_type_and_then_by_its_length() {
        let mut long = Vec::new();
        put_varint(&mut long, HEADERS);
        put_varint(&mut long, 65);
        assert_eq!(read(&[&long]), Err(Stop::TooLong(HEADERS)));
        let mut longest = Vec::new();
        put_varint(&mut longest, HEADERS);
        put_varint(&mut longest, (1 << 62) - 1);
        assert_eq!(read(&[&longest]), Err(Stop::TooLong(HEADERS)));
        let mut refused = Vec::new();
        put_varint(&mut refused, SETTINGS);
        put_varint(&mut refused, (1 << 62) - 1);
        assert_eq!(read(&[&refused]), Err(Stop::Refused("SETTINGS")));
        assert_eq!(read(&[&refused[..1]]), Err(Stop::Refused("SETTINGS")));
        let wide = [0x40, SETTINGS as u8];
        assert_eq!(read(&[&wide[..1]]), Ok((Vec::new(), false)));
        assert_eq!(
            read(&[&wide[..1], &wide[1..]]),
            Err(Stop::Refused("SETTINGS"))
        );
        let after = [frame(HEADERS, b"ok"), refused].concat();
        let mut reader = Reader::new();
        reader.feed(Bytes::from(after));
        assert_eq!(reader.step(judge), Ok(Step::Whole(HEADERS)));
        assert_eq!(reader.payload(), b"ok");
        assert_eq!(reader.step(judge), Err(Stop::Refused("SETTINGS")));
    }

    #[test]
    fn a_payload_of_any_length_is_skipped_or_passed_on_without_being_held() {
        for ty in [0x21, DATA] {
            let mut reader = Reader::new();
            let mut header = Vec::new();
            put_varint(&mut header, ty);
            put_varint(&mut header, (1 << 62) - 1);
            reader.feed(Bytes::from(header));
            assert_eq!(reader.step(judge), Ok(Step::More));
            for _ in 0..64 {
                reader.feed(Bytes::from_static(&[0; 4096]));
                match reader.step(judge) {
                    Ok(Step::Piece(piece)) if ty == DATA => {
                        assert_eq!(piece.len(), 4096);
                        assert_eq!(reader.step(judge), Ok(Step::More));
                    }
                    Ok(Step::More) if ty != DATA => {}
                    other => panic!("{other:?}"),
                }
                assert!(!reader.between_frames());
                assert_eq!(reader.held.capacity(), 0);
            }
        }
    }

    #[test]
    fn what_is_read_is_let_go_while_the_rest_is_awaited() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        struct Packet(Vec<u8>, Arc<AtomicBool>);
        impl AsRef<[u8]> for Packet {
            fn as_ref(&self) -> &[u8] {
                &self.0
            }
        }
        impl Drop for Packet {
            fn drop(&mut self) {
                self.1.store(true, Ordering::Relaxed);
            }
        }
        let rules = |ty| {
            Ok::<_, ()>(match ty {
                HEADERS => Take::Whole { max: 100 },
                DATA => Take::Pieces,
                _ => Take::Skip,
            })
        };
        let begun = |ty| frame(ty, &[1; 10])[..5].to_vec();
        for (what, bytes) in [
            ("the first byte of a two-byte type", vec![0x40]),
            ("a type and a length", begun(HEADERS)[..2].to_vec()),
            ("a head begun", begun(HEADERS)),
            ("a frame skipped", begun(0x21)),
            ("a body begun", begun(DATA)),
        ] {
            let gone = Arc::new(AtomicBool::new(false));
            let mut reader = Reader::new();
            reader.feed(Bytes::from_owner(Packet(bytes, gone.clone())));
            loop {
                match reader.step(rules) {
                    Ok(Step::More) => break,
                    Ok(Step::Piece(_)) => {}
                    other => panic!("{what}: {other:?}"),
                }
            }
            assert!(gone.load(Ordering::Relaxed), "{what}: its packet is kept");
        }
    }

    #[test]
    fn a_payload_in_pieces_is_held_in_space_that_grows_with_what_arrived() {
        const LEN: usize = 1000;
        let rules = |_| Ok::<_, ()>(Take::Whole { max: LEN });
        let mut reader = Reader::new();
        let mut header = Vec::new();
        put_varint(&mut header, HEADERS);
        put_varint(&mut header, LEN as u64);
        reader.feed(Bytes::from(header));
        assert_eq!(reader.step(rules), Ok(Step::More));
        assert_eq!(reader.held.capacity(), 0, "nothing held for a length alone");
        for arrived in 1..LEN {
            reader.feed(Bytes::from_static(&[1]));
            assert_eq!(reader.step(rules), Ok(Step::More));
            let held = reader.held.capacity();
            assert!(
                held <= (arrived * 2).min(LEN),
                "{held} bytes held for {arrived} that arrived"
            );
        }
        reader.feed(Bytes::from_static(&[1]));
        assert_eq!(reader.step(rules), Ok(Step::Whole(HEADERS)));
        assert_eq!(reader.payload(), [1; LEN]);
        assert_eq!(reader.step(rules), Ok(Step::More));
        assert_eq!(reader.held.capacity(), 0);
    }

    #[test]
    fn a_read_that_ends_with_its_payload_is_passed_on_whole() {
        let mut reader = Reader::new();
        let read = Bytes::from(frame(DATA, b"the body"));
        let end = read.as_ptr() as usize + read.len();
        reader.feed(read);
        let Ok(Step::Piece(piece)) = reader.step(judge) else {
            panic!("a piece");
        };
        assert_eq!(&piece[..], b"the body");
        assert_eq!(piece.as_ptr() as usize + piece.len(), end);
        assert_eq!(reader.step(judge), Ok(Step::More));
        assert!(reader.between_frames());
    }
}
