//! HTTP/3 frames (RFC 9114 section 7) off a stream of bytes.
//!
//! A frame is a type, a length and that many bytes of payload. The length is the peer's word,
//! up to 2^62, so nothing is done for it: the stream's rules judge the frame by its type
//! first, and a payload is then held whole within a bound, handed on in the pieces it arrives
//! in, or let go by unread. A frame that declares more than its bound is refused before a
//! byte of its payload is read.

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

/// A variable-length integer (RFC 9000 section 16) off the front of `bytes`, and its length;
/// `None` when `bytes` ends inside it.
pub(super) fn varint(bytes: &[u8]) -> Option<(u64, usize)> {
    let first = *bytes.first()?;
    let len = 1usize << (first >> 6);
    let rest = bytes.get(1..len)?;
    let value = rest.iter().fold(u64::from(first & 0x3f), |value, &b| {
        value << 8 | u64::from(b)
    });
    Some((value, len))
}

/// `value` as a variable-length integer in its shortest form: the bytes, and how many of
/// them it takes. Values are below 2^62.
pub(super) fn encode_varint(value: u64) -> ([u8; 8], usize) {
    let (bytes, len) = match value {
        0..0x40 => (value << 56, 1),
        0x40..0x4000 => ((value | 0x4000) << 48, 2),
        0x4000..0x4000_0000 => ((value | 0x8000_0000) << 32, 4),
        _ => (value | 0xc000_0000_0000_0000, 8),
    };
    (bytes.to_be_bytes(), len)
}

/// Appends `value` as a variable-length integer in its shortest form.
pub(super) fn put_varint(out: &mut Vec<u8>, value: u64) {
    let (bytes, len) = encode_varint(value);
    out.extend_from_slice(&bytes[..len]);
}

/// What a stream does with a frame, decided from its type before its length is looked at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Take {
    /// Its payload is needed whole, and is no longer than `max`.
    Whole { max: usize },
    /// Its payload is handed on as it arrives.
    Pieces,
    /// A type this side does not know: its payload goes by unread (RFC 9114 section 9).
    Skip,
}

/// Why no further frame comes off a stream.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Stop<E> {
    /// The stream's rules refuse a frame of this type here.
    Refused(E),
    /// A frame of this type declares more than the stream holds of one.
    TooLong(u64),
    /// The stream ended inside a frame.
    Truncated,
    /// The peer reset the stream, or the connection is over.
    Gone,
}

/// Where a [`Reader`] stands in its stream.
enum At {
    /// Between frames, or inside the type of one.
    Type,
    /// Inside the length of a frame of type `ty`, which its stream takes as `take`.
    Length { ty: u64, take: Take },
    /// Inside a payload of `len` bytes that is kept whole.
    Hold { ty: u64, len: usize },
    /// Inside a payload handed on in pieces, `left` bytes from its end.
    Pieces { left: u64 },
    /// Inside a payload that is let go by, `left` bytes from its end.
    Skip { left: u64 },
}

/// Where the payload of the frame a [`Reader`] last returned whole lies.
enum Payload {
    None,
    /// In the bytes last fed, between these offsets: the frame arrived in one read.
    Fed(usize, usize),
    /// In `held`: the frame arrived over several reads.
    Held,
}

/// What a [`Reader`] made of the bytes it has.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Step {
    /// A frame of this type, whole: [`Reader::payload`] has its payload until the next step.
    Whole(u64),
    /// The next bytes of a payload taken in pieces, never none.
    Piece(Bytes),
    /// Everything fed is read: the next frame, or the rest of this one, is yet to come.
    More,
}

/// Cuts a stream's bytes into frames, whatever reads they arrive in.
///
/// A payload kept whole is read where it lies when one read brought all of it. One that
/// came in pieces is copied into a buffer that grows with what arrived, not with what the
/// frame declares, so the bytes a peer sent are what it costs, and the packets they came in
/// are free to go.
pub(super) struct Reader {
    at: At,
    /// The bytes last fed, and how many of them are read.
    fed: Bytes,
    read: usize,
    /// A frame's type or length, when a read ended inside it.
    integer: [u8; 8],
    integer_len: usize,
    /// The payload of a frame kept whole that came over several reads.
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

    /// Gives the reader the stream's next bytes, once [`step`](Reader::step) said it has
    /// read the ones before.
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

    /// Whether the stream may end here: between two frames.
    pub fn between_frames(&self) -> bool {
        matches!(self.at, At::Type) && self.integer_len == 0 && self.read == self.fed.len()
    }

    /// The payload of the frame the last step returned whole.
    pub fn payload(&self) -> &[u8] {
        match self.payload {
            Payload::None => &[],
            Payload::Fed(start, end) => &self.fed[start..end],
            Payload::Held => &self.held,
        }
    }

    /// Reads on. `judge` is asked once per frame, with its type, as soon as the type is in:
    /// a frame refused for it is refused whether or not its length follows.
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
                        // Doubles, up to the frame's length and no further.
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
                    // The rest of the read goes on as it is; only a read that holds more
                    // than this payload is split.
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

    /// Everything fed is read. The bytes go, and with them the packet they came in, while
    /// the rest of the stream is awaited.
    fn more(&mut self) -> Step {
        debug_assert_eq!(self.read, self.fed.len(), "more awaited with bytes unread");
        self.fed = Bytes::new();
        self.read = 0;
        Step::More
    }

    /// The next variable-length integer, once all of it has arrived.
    fn integer(&mut self) -> Option<u64> {
        let unread = &self.fed[self.read..];
        if self.integer_len == 0
            && let Some((value, size)) = varint(unread)
        {
            self.read += size;
            return Some(value);
        }
        // An integer takes eight bytes at most: `integer` holds any.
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

/// A frame off a stream.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Frame<'a> {
    /// A frame taken whole.
    Whole { ty: u64, payload: &'a [u8] },
    /// The next bytes of a payload taken in pieces.
    Piece(Bytes),
}

/// The frames of a stream as it is received.
pub(super) struct Frames<R: RecvStream> {
    recv: Receiving<R>,
    reader: Reader,
}

impl<R: RecvStream> Frames<R> {
    /// The frames of `recv`, whose next bytes are `first` and then what it reads.
    pub fn new(recv: Receiving<R>, first: Bytes) -> Frames<R> {
        let mut reader = Reader::new();
        reader.feed(first);
        Frames { recv, reader }
    }

    /// The next frame that is not skipped, `None` at the end of the stream. `judge` says
    /// what to do with a frame of a type.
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

    /// The stream underneath, to stop it.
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

    /// The test stream's rules: HEADERS whole within 64 bytes, DATA in pieces, SETTINGS
    /// refused, anything else skipped.
    fn judge(ty: u64) -> Result<Take, &'static str> {
        match ty {
            HEADERS => Ok(Take::Whole { max: 64 }),
            DATA => Ok(Take::Pieces),
            SETTINGS => Err("SETTINGS"),
            _ => Ok(Take::Skip),
        }
    }

    /// A frame's type and the payload read of it.
    type Read = (u64, Vec<u8>);

    /// What a reader makes of a stream that arrives in `reads`, and whether it ends between
    /// two frames: the frames taken whole, and between them the bytes taken in pieces, joined
    /// into one entry. Where one DATA frame ends and the next begins is not told apart.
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
        // RFC 9000 section 16: 37 in two bytes, a form longer than it needs.
        assert_eq!(varint(&[0x40, 0x25, 0xff]), Some((37, 2)));
    }

    /// A stream of every kind of frame comes out the same however its bytes are cut into
    /// reads: one read, a byte per read, and every split in two.
    #[test]
    fn frames_come_out_the_same_whatever_reads_they_arrive_in() {
        let stream = [
            frame(0x21, b"ignored"),
            frame(HEADERS, b"a field section"),
            frame(DATA, b"hello "),
            frame(DATA, b""),
            // A type and a length in the longest form of each.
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

    /// RFC 9114 section 7.1: a stream that ends inside a frame is an error, so the reader
    /// says whether it stands between two. It does at no cut inside a frame.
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

    /// A frame is refused for its type before its length is looked at, and for its length
    /// before a byte of its payload is read.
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
        // The type alone is enough: a peer that sends no length after it is refused all the
        // same, and does not hold the stream open waiting for one.
        assert_eq!(read(&[&refused[..1]]), Err(Stop::Refused("SETTINGS")));
        // In a longer form, over two reads, the type is judged once its last byte is in.
        let wide = [0x40, SETTINGS as u8];
        assert_eq!(read(&[&wide[..1]]), Ok((Vec::new(), false)));
        assert_eq!(
            read(&[&wide[..1], &wide[1..]]),
            Err(Stop::Refused("SETTINGS"))
        );
        // The frames before it are read all the same.
        let after = [frame(HEADERS, b"ok"), refused].concat();
        let mut reader = Reader::new();
        reader.feed(Bytes::from(after));
        assert_eq!(reader.step(judge), Ok(Step::Whole(HEADERS)));
        assert_eq!(reader.payload(), b"ok");
        assert_eq!(reader.step(judge), Err(Stop::Refused("SETTINGS")));
    }

    /// A frame of 2^62 - 1 bytes that is skipped or taken in pieces costs nothing but the
    /// count of what is left of it.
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

    /// Once the reader has read all it was fed, it keeps none of it: a frame that arrives
    /// over several reads keeps none of the packets it came in while the rest is awaited.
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

    /// A payload kept whole that arrives a byte at a time is held in space that follows
    /// what arrived, at most twice it, and never more than the frame declares.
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
        // The space goes with the frame.
        assert_eq!(reader.step(rules), Ok(Step::More));
        assert_eq!(reader.held.capacity(), 0);
    }

    /// A read that holds a whole DATA payload and nothing after it is passed on as it is,
    /// not as a part of itself.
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
