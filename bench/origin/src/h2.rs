//! HTTP/2 without TLS for a client that knows the origin speaks it (RFC 9113, section 3.3).
//!
//! A proxy that multiplexes sends a whole run's load over a few connections, and each is served
//! by one thread. So a turn reads what arrived, answers every request in it and writes all the
//! answers at once, and the bytes of a long body go from the payload to the socket uncopied.
//!
//! The windows a client gets are larger than the bodies it sends, so the origin never holds an
//! upload back. What it sends stays within the client's own windows, a frame per stream in turn.

use std::collections::{HashMap, VecDeque};
use std::future::poll_fn;
use std::io::{Error, ErrorKind, IoSlice, Result};
use std::pin::Pin;
use std::task::Poll;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

use crate::hpack::{Decoder, Fields};
use crate::{Answer, Over, count};

pub const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
/// What nginx, Go and Envoy servers allow is 128, 250 and unlimited; proxies open another
/// connection for the requests beyond it.
const MAX_STREAMS: u32 = 128;
const STREAM_WINDOW: u32 = 16 << 20;
const LOW_31_BITS: u32 = u32::MAX >> 1;
const MAX_WINDOW: i64 = LOW_31_BITS as i64;
const DEFAULT_WINDOW: i64 = 65_535;
/// The largest frame every client takes.
const FRAME: usize = 16 << 10;
const HEAD: usize = 9;
const INPUT: usize = 128 << 10;
/// Bodies up to this size are copied beside their frame's head.
const COPIED: usize = 4 << 10;
/// Body frames wait for their turn while this much is on its way to the socket.
const QUEUED: usize = 256 << 10;
const SLICES: usize = 64;

const DATA: u8 = 0;
const HEADERS: u8 = 1;
const RST_STREAM: u8 = 3;
const SETTINGS: u8 = 4;
const PUSH_PROMISE: u8 = 5;
const PING: u8 = 6;
const WINDOW_UPDATE: u8 = 8;
const CONTINUATION: u8 = 9;

const END_STREAM: u8 = 1;
const ACK: u8 = 1;
const END_HEADERS: u8 = 4;
const PADDED: u8 = 8;
const PRIORITIZED: u8 = 32;

const INITIAL_WINDOW_SIZE: u16 = 4;
const MAX_CONCURRENT_STREAMS: u16 = 3;

/// Serves a connection whose first bytes, the preface included, are in `early`.
pub async fn serve(mut stream: TcpStream, early: &[u8], listener: usize) -> Result<()> {
    let mut input = vec![0; INPUT.max(early.len())];
    input[..early.len()].copy_from_slice(early);
    let mut filled = early.len();
    let mut conn = Connection::new(listener);
    let mut at = PREFACE.len();
    loop {
        at += conn.read(&input[at..filled])?;
        input.copy_within(at..filled, 0);
        filled -= at;
        at = 0;
        conn.queue_bodies();
        let read = poll_fn(|cx| {
            let mut wrote = false;
            if !conn.out.is_empty() {
                let mut slices = [IoSlice::new(&[]); SLICES];
                let n = conn.out.slices(&mut slices);
                if let Poll::Ready(written) = Pin::new(&mut stream).poll_write_vectored(cx, &slices[..n]) {
                    conn.out.advance(written?);
                    wrote = true;
                }
            }
            let mut buf = ReadBuf::new(&mut input[filled..]);
            match Pin::new(&mut stream).poll_read(cx, &mut buf) {
                Poll::Ready(read) => Poll::Ready(read.map(|()| Some(buf.filled().len()))),
                Poll::Pending if wrote => Poll::Ready(Ok(None)),
                Poll::Pending => Poll::Pending,
            }
        })
        .await?;
        match read {
            Some(0) => return Ok(()),
            Some(n) => filled += n,
            None => {}
        }
    }
}

/// What is on its way to the socket: `bytes` in order, with uncopied parts of bodies between.
#[derive(Default)]
struct Output {
    bytes: Vec<u8>,
    start: usize,
    parts: VecDeque<Part>,
    len: usize,
}

enum Part {
    Copied(usize),
    Payload(&'static [u8]),
}

impl Output {
    fn is_empty(&self) -> bool {
        self.len == 0
    }

    fn copy(&mut self, bytes: &[u8]) {
        self.bytes.extend_from_slice(bytes);
        self.len += bytes.len();
        match self.parts.back_mut() {
            Some(Part::Copied(n)) => *n += bytes.len(),
            _ => self.parts.push_back(Part::Copied(bytes.len())),
        }
    }

    fn payload(&mut self, bytes: &'static [u8]) {
        if bytes.len() <= COPIED {
            return self.copy(bytes);
        }
        self.len += bytes.len();
        self.parts.push_back(Part::Payload(bytes));
    }

    fn frame(&mut self, kind: u8, flags: u8, stream: u32, payload: usize) {
        let [_, a, b, c] = (payload as u32).to_be_bytes();
        let [d, e, f, g] = stream.to_be_bytes();
        self.copy(&[a, b, c, kind, flags, d, e, f, g]);
    }

    fn window_update(&mut self, stream: u32, more: u32) {
        self.frame(WINDOW_UPDATE, 0, stream, 4);
        self.copy(&more.to_be_bytes());
    }

    fn slices<'a>(&'a self, slices: &mut [IoSlice<'a>]) -> usize {
        let mut at = self.start;
        let mut n = 0;
        for (slice, part) in slices.iter_mut().zip(&self.parts) {
            *slice = IoSlice::new(match *part {
                Part::Copied(len) => {
                    at += len;
                    &self.bytes[at - len..at]
                }
                Part::Payload(bytes) => bytes,
            });
            n += 1;
        }
        n
    }

    fn advance(&mut self, mut n: usize) {
        self.len -= n;
        while n > 0 {
            let part = self.parts.front_mut().expect("no more is written than was queued");
            let len = match part {
                Part::Copied(len) => *len,
                Part::Payload(bytes) => bytes.len(),
            };
            let taken = len.min(n);
            n -= taken;
            match part {
                Part::Copied(len) => {
                    *len -= taken;
                    self.start += taken;
                }
                Part::Payload(bytes) => *bytes = &bytes[taken..],
            }
            if taken == len {
                self.parts.pop_front();
            }
        }
        if self.len == 0 {
            self.bytes.clear();
            self.start = 0;
        }
    }
}

struct Stream {
    /// What the client's window for the stream still allows.
    window: i64,
    state: State,
}

enum State {
    /// The request's body is still arriving.
    Request { answer: Answer, body_in: usize, unacknowledged: u32 },
    /// The rest of the answer's body waits for its turn or for the window.
    Body { left: &'static [u8], queued: bool },
}

struct Connection {
    listener: usize,
    hpack: Decoder,
    fields: Fields,
    /// The stream whose header block goes on in CONTINUATION frames, with END_STREAM of its
    /// first frame, and the block so far.
    unfinished: Option<(u32, bool)>,
    block: Vec<u8>,
    streams: HashMap<u32, Stream>,
    /// Streams with a body to send and an open window, in turn.
    ready: VecDeque<u32>,
    window: i64,
    stream_window: i64,
    unacknowledged: u32,
    out: Output,
}

impl Connection {
    fn new(listener: usize) -> Connection {
        let mut out = Output::default();
        out.frame(SETTINGS, 0, 0, 12);
        for (setting, value) in [(MAX_CONCURRENT_STREAMS, MAX_STREAMS), (INITIAL_WINDOW_SIZE, STREAM_WINDOW)] {
            out.copy(&setting.to_be_bytes());
            out.copy(&value.to_be_bytes());
        }
        out.window_update(0, (MAX_WINDOW - DEFAULT_WINDOW) as u32);
        Connection {
            listener,
            hpack: Decoder::new(),
            fields: Fields::default(),
            unfinished: None,
            block: Vec::new(),
            streams: HashMap::new(),
            ready: VecDeque::new(),
            window: DEFAULT_WINDOW,
            stream_window: DEFAULT_WINDOW,
            unacknowledged: 0,
            out,
        }
    }

    /// Takes every whole frame of `input` and returns how many bytes they were.
    fn read(&mut self, input: &[u8]) -> Result<usize> {
        let mut at = 0;
        while let Some(head) = input.get(at..at + HEAD) {
            let len = u32::from_be_bytes([0, head[0], head[1], head[2]]) as usize;
            let stream = u32::from_be_bytes([head[5], head[6], head[7], head[8]]) & LOW_31_BITS;
            if len > FRAME {
                return Err(broken("a frame larger than 16 KiB"));
            }
            let Some(payload) = input.get(at + HEAD..at + HEAD + len) else { break };
            self.frame(head[3], head[4], stream, payload)?;
            at += HEAD + len;
        }
        Ok(at)
    }

    fn frame(&mut self, kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Result<()> {
        if self.unfinished.is_some() && kind != CONTINUATION {
            return Err(broken("another frame inside a header block"));
        }
        match kind {
            DATA => self.data(flags, stream, payload),
            HEADERS => {
                let mut block = unpadded(flags, payload)?;
                if flags & PRIORITIZED != 0 {
                    block = block.get(5..).ok_or_else(|| broken("HEADERS too short for its priority"))?;
                }
                let ends = flags & END_STREAM != 0;
                if flags & END_HEADERS != 0 {
                    return self.headers(stream, ends, block);
                }
                self.block.clear();
                self.block.extend_from_slice(block);
                self.unfinished = Some((stream, ends));
                Ok(())
            }
            CONTINUATION => {
                let Some((of, ends)) = self.unfinished.filter(|&(of, _)| of == stream) else {
                    return Err(broken("CONTINUATION of no header block"));
                };
                self.block.extend_from_slice(payload);
                if self.block.len() > crate::MAX_HEAD {
                    return Err(broken("a header block over 64 KiB"));
                }
                if flags & END_HEADERS == 0 {
                    return Ok(());
                }
                self.unfinished = None;
                let block = std::mem::take(&mut self.block);
                let done = self.headers(of, ends, &block);
                self.block = block;
                done
            }
            SETTINGS if flags & ACK == 0 => self.settings(payload),
            PING if flags & ACK == 0 => {
                self.out.frame(PING, ACK, 0, payload.len());
                self.out.copy(payload);
                Ok(())
            }
            WINDOW_UPDATE => {
                let more = payload.try_into().map_err(|_| broken("WINDOW_UPDATE of a wrong size"))?;
                self.window_update(stream, (u32::from_be_bytes(more) & LOW_31_BITS) as i64)
            }
            RST_STREAM => {
                self.streams.remove(&stream);
                Ok(())
            }
            PUSH_PROMISE => Err(broken("PUSH_PROMISE from a client")),
            _ => Ok(()),
        }
    }

    fn headers(&mut self, id: u32, ends: bool, block: &[u8]) -> Result<()> {
        self.hpack.decode(block, &mut self.fields).map_err(|_| broken("a malformed header block"))?;
        if let Some(stream) = self.streams.get(&id) {
            // Trailers.
            return match stream.state {
                State::Request { .. } if ends => self.request_done(id),
                _ => Err(broken("HEADERS on an open stream")),
            };
        }
        if id % 2 == 0 {
            return Err(broken("HEADERS on a stream no client opens"));
        }
        let target = std::str::from_utf8(&self.fields.path).map_err(|_| broken("a path that is not text"))?;
        let answer = Answer::to(target, self.fields.get);
        if ends {
            self.answer(id, answer, 0, self.stream_window);
        } else {
            let state = State::Request { answer, body_in: 0, unacknowledged: 0 };
            self.streams.insert(id, Stream { window: self.stream_window, state });
        }
        Ok(())
    }

    fn data(&mut self, flags: u8, id: u32, payload: &[u8]) -> Result<()> {
        let body = unpadded(flags, payload)?.len();
        let len = payload.len() as u32;
        self.unacknowledged += len;
        if self.unacknowledged > 1 << 30 {
            self.out.window_update(0, self.unacknowledged);
            self.unacknowledged = 0;
        }
        // A stream the client reset, whose last frames were on their way.
        let Some(stream) = self.streams.get_mut(&id) else { return Ok(()) };
        let State::Request { body_in, unacknowledged, .. } = &mut stream.state else {
            return Err(broken("DATA after the request's end"));
        };
        *body_in += body;
        *unacknowledged += len;
        if flags & END_STREAM != 0 {
            return self.request_done(id);
        }
        if *unacknowledged > STREAM_WINDOW / 2 {
            self.out.window_update(id, *unacknowledged);
            *unacknowledged = 0;
        }
        Ok(())
    }

    fn request_done(&mut self, id: u32) -> Result<()> {
        if let Some(Stream { window, state: State::Request { answer, body_in, .. } }) = self.streams.remove(&id) {
            self.answer(id, answer, body_in, window);
        }
        Ok(())
    }

    fn answer(&mut self, id: u32, answer: Answer, body_in: usize, window: i64) {
        let body = answer.body();
        count(self.listener, body_in, body.len(), Over::Http2);
        // :status 200 from the static table, and the rest as literals that join no table.
        let mut block = Vec::with_capacity(128);
        block.push(0x88);
        answer.fields(|name, value| {
            block.extend_from_slice(&[0, name.len() as u8]);
            block.extend_from_slice(name.as_bytes());
            block.push(value.len() as u8);
            block.extend_from_slice(value.as_bytes());
        });
        let flags = END_HEADERS | if body.is_empty() { END_STREAM } else { 0 };
        self.out.frame(HEADERS, flags, id, block.len());
        self.out.copy(&block);
        if body.is_empty() {
            return;
        }
        if self.ready.is_empty() && body.len() <= FRAME && body.len() as i64 <= window.min(self.window) {
            self.window -= body.len() as i64;
            self.out.frame(DATA, END_STREAM, id, body.len());
            return self.out.payload(body);
        }
        let queued = window > 0;
        self.streams.insert(id, Stream { window, state: State::Body { left: body, queued } });
        if queued {
            self.ready.push_back(id);
        }
    }

    /// Queues a frame of each ready stream in turn, while the connection's window is open and the
    /// socket has not enough to do.
    fn queue_bodies(&mut self) {
        while self.window > 0 && self.out.len < QUEUED {
            let Some(id) = self.ready.pop_front() else { return };
            let Some(Stream { window, state: State::Body { left, queued } }) = self.streams.get_mut(&id) else {
                continue;
            };
            let n = left.len().min(FRAME).min(self.window.min(*window).max(0) as usize);
            let (now, rest) = left.split_at(n);
            self.window -= n as i64;
            *window -= n as i64;
            *left = rest;
            *queued = !rest.is_empty() && *window > 0;
            if *queued {
                self.ready.push_back(id);
            }
            if n > 0 {
                self.out.frame(DATA, if rest.is_empty() { END_STREAM } else { 0 }, id, n);
                self.out.payload(now);
            }
            if rest.is_empty() {
                self.streams.remove(&id);
            }
        }
    }

    fn window_update(&mut self, id: u32, more: i64) -> Result<()> {
        if id == 0 {
            self.window += more;
            return if self.window > MAX_WINDOW { Err(broken("a window over 2 GiB")) } else { Ok(()) };
        }
        if let Some(stream) = self.streams.get_mut(&id) {
            stream.window += more;
            if stream.window > MAX_WINDOW {
                return Err(broken("a window over 2 GiB"));
            }
            self.ready.extend(stream.wake().then_some(id));
        }
        Ok(())
    }

    fn settings(&mut self, payload: &[u8]) -> Result<()> {
        if !payload.len().is_multiple_of(6) {
            return Err(broken("SETTINGS of a wrong size"));
        }
        for &[a, b, value @ ..] in payload.as_chunks::<6>().0 {
            let value = u32::from_be_bytes(value) as i64;
            if u16::from_be_bytes([a, b]) == INITIAL_WINDOW_SIZE {
                if value > MAX_WINDOW {
                    return Err(broken("a window over 2 GiB"));
                }
                let more = value - self.stream_window;
                self.stream_window = value;
                for (&id, stream) in &mut self.streams {
                    stream.window += more;
                    self.ready.extend(stream.wake().then_some(id));
                }
            }
        }
        self.out.frame(SETTINGS, ACK, 0, 0);
        Ok(())
    }
}

impl Stream {
    /// Whether the stream has to join the ready ones: it has a body to send, its window is open
    /// and it is not among them.
    fn wake(&mut self) -> bool {
        match &mut self.state {
            State::Body { queued, .. } if !*queued && self.window > 0 => {
                *queued = true;
                true
            }
            _ => false,
        }
    }
}

fn unpadded(flags: u8, payload: &[u8]) -> Result<&[u8]> {
    if flags & PADDED == 0 {
        return Ok(payload);
    }
    let (&pad, rest) = payload.split_first().ok_or_else(|| broken("a padded frame without its length"))?;
    rest.len().checked_sub(pad as usize).map(|n| &rest[..n]).ok_or_else(|| broken("padding longer than its frame"))
}

fn broken(what: &'static str) -> Error {
    Error::new(ErrorKind::InvalidData, what)
}

#[cfg(test)]
mod tests {
    use super::*;

    const GET: u8 = 0x82;

    fn frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
        let mut out = Output::default();
        out.frame(kind, flags, stream, payload.len());
        out.copy(payload);
        out.bytes
    }

    fn request(stream: u32, flags: u8, method: u8, path: &str) -> Vec<u8> {
        let mut block = vec![method, 0x04, path.len() as u8];
        block.extend_from_slice(path.as_bytes());
        frame(HEADERS, END_HEADERS | flags, stream, &block)
    }

    fn window(value: u32) -> Vec<u8> {
        let mut payload = INITIAL_WINDOW_SIZE.to_be_bytes().to_vec();
        payload.extend_from_slice(&value.to_be_bytes());
        frame(SETTINGS, 0, 0, &payload)
    }

    struct Client(Connection);

    impl Client {
        fn new() -> Client {
            let mut client = Client(Connection::new(0));
            assert_eq!(client.send(&[]), [(SETTINGS, 0, 0, 12), (WINDOW_UPDATE, 0, 0, 4)]);
            client
        }

        /// What the origin answers, a tuple of type, flags, stream and payload length per frame,
        /// written in pieces of a size no frame has.
        fn send(&mut self, input: &[u8]) -> Vec<(u8, u8, u32, usize)> {
            assert_eq!(self.0.read(input).unwrap(), input.len());
            let mut wire = Vec::new();
            self.0.queue_bodies();
            while !self.0.out.is_empty() {
                let mut slices = [IoSlice::new(&[]); SLICES];
                let n = self.0.out.slices(&mut slices);
                let piece: Vec<u8> = slices[..n].iter().flat_map(|s| s.iter().copied()).take(7001).collect();
                self.0.out.advance(piece.len());
                wire.extend(piece);
                self.0.queue_bodies();
            }
            let mut frames = Vec::new();
            let mut at = 0;
            while at < wire.len() {
                let head = &wire[at..at + HEAD];
                let len = u32::from_be_bytes([0, head[0], head[1], head[2]]) as usize;
                let payload = &wire[at + HEAD..][..len];
                assert!(head[3] != DATA || payload.iter().all(|&b| b == b'x'));
                frames.push((head[3], head[4], u32::from_be_bytes([head[5], head[6], head[7], head[8]]), len));
                at += HEAD + len;
            }
            frames
        }
    }

    fn data(frames: &[(u8, u8, u32, usize)], stream: u32) -> (usize, bool) {
        let of: Vec<_> = frames.iter().filter(|f| f.0 == DATA && f.2 == stream).collect();
        (of.iter().map(|f| f.3).sum(), of.last().is_some_and(|f| f.1 == END_STREAM))
    }

    #[test]
    fn requests_that_came_together_are_answered_together() {
        let mut client = Client::new();
        let requests = [request(1, END_STREAM, GET, "/bytes/1024"), request(3, END_STREAM, GET, "/bytes/0")].concat();
        let answers = client.send(&requests);
        let kinds: Vec<_> = answers.iter().map(|f| (f.0, f.1, f.2)).collect();
        assert_eq!(
            kinds,
            [(HEADERS, END_HEADERS, 1), (DATA, END_STREAM, 1), (HEADERS, END_HEADERS | END_STREAM, 3)]
        );
        assert_eq!(answers[1].3, 1024);
        assert!(client.0.streams.is_empty());
        // Half a frame waits for its other half.
        assert_eq!(client.0.read(&requests[..20]).unwrap(), 0);
    }

    #[test]
    fn a_body_stays_within_the_streams_window_and_the_connections() {
        let mut client = Client::new();
        client.send(&window(40_000));
        let both = [request(1, END_STREAM, GET, "/bytes/50000"), request(3, END_STREAM, GET, "/bytes/50000")].concat();
        let answers = client.send(&both);
        assert_eq!(data(&answers, 1).0 + data(&answers, 3).0, DEFAULT_WINDOW as usize);
        assert!(data(&answers, 3).0 >= FRAME, "the streams take turns");
        let more = client.send(&frame(WINDOW_UPDATE, 0, 0, &1_000_000u32.to_be_bytes()));
        for stream in [1, 3] {
            assert_eq!(data(&answers, stream).0 + data(&more, stream).0, 40_000);
        }
        assert_eq!(data(&client.send(&frame(WINDOW_UPDATE, 0, 1, &5000u32.to_be_bytes())), 1), (5000, false));
        let last = client.send(&window(50_000));
        assert_eq!((data(&last, 1), data(&last, 3)), ((5000, true), (10_000, true)));
        assert!(client.0.streams.is_empty() && client.0.ready.is_empty());
    }

    #[test]
    fn a_window_that_shrinks_below_what_was_sent_holds_the_body() {
        let mut client = Client::new();
        client.send(&window(20_000));
        assert_eq!(data(&client.send(&request(1, END_STREAM, GET, "/bytes/30000")), 1), (20_000, false));
        assert_eq!(data(&client.send(&window(5000)), 1).0, 0);
        assert_eq!(data(&client.send(&frame(WINDOW_UPDATE, 0, 1, &15_000u32.to_be_bytes())), 1).0, 0);
        assert_eq!(data(&client.send(&frame(WINDOW_UPDATE, 0, 1, &10_000u32.to_be_bytes())), 1), (10_000, true));
    }

    #[test]
    fn an_upload_is_answered_once_it_ends() {
        const POST: u8 = 0x83;
        let mut client = Client::new();
        assert_eq!(client.send(&request(1, 0, POST, "/bytes/2")), []);
        let piece = frame(DATA, 0, 1, &[0; FRAME]);
        let updates: Vec<_> = (0..1024).flat_map(|_| client.send(&piece)).collect();
        assert_eq!(updates, [(WINDOW_UPDATE, 0, 1, 4)], "16 MiB take half the window twice, less one frame");
        assert_eq!(data(&client.send(&frame(DATA, END_STREAM, 1, b"end")), 1), (2, true));
        // The end may be trailers.
        client.send(&request(3, 0, POST, "/bytes/2"));
        assert_eq!(data(&client.send(&request(3, END_STREAM, POST, "/")), 3), (2, true));
    }

    #[test]
    fn a_header_block_may_be_padded_and_come_in_pieces() {
        let mut client = Client::new();
        let mut first = vec![3, 0, 0, 0, 0, 9, GET, 0x04, 8];
        first.extend_from_slice(b"/byt\0\0\0");
        let pieces = [
            frame(HEADERS, END_STREAM | PADDED | PRIORITIZED, 1, &first),
            frame(CONTINUATION, 0, 1, b"es"),
            frame(CONTINUATION, END_HEADERS, 1, b"/7"),
        ];
        assert_eq!(data(&client.send(&pieces.concat()), 1), (7, true));
        client.0.read(&pieces[0]).unwrap();
        assert!(client.0.read(&frame(PING, 0, 0, &[0; 8])).is_err());
    }

    #[test]
    fn a_reset_stream_is_forgotten() {
        let mut client = Client::new();
        client.send(&window(100));
        client.send(&request(1, END_STREAM, GET, "/bytes/1000"));
        assert_eq!(client.send(&frame(RST_STREAM, 0, 1, &[0; 4])), []);
        assert_eq!(client.send(&frame(WINDOW_UPDATE, 0, 1, &1000u32.to_be_bytes())), []);
        assert_eq!(client.send(&frame(DATA, END_STREAM, 1, b"late")), []);
        assert_eq!(client.send(&frame(PING, 0, 0, &[1; 8])), [(PING, ACK, 0, 8)]);
    }
}
