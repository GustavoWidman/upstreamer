use super::frame::{self, Head, Reason};
use super::hpack::{Decoder, Encoder, Form};
use super::inbox::Inbox;
use super::wake::Ready;
use crate::msg::{Field, Fields, Known, RequestHead, Status};
use crate::proto::head::{HeadBuilder, Limits, Verdict, Wire};
use crate::proto::trailers::Trailers;
use bytes::Bytes;
use smallvec::SmallVec;
use std::collections::VecDeque;
use std::io::IoSlice;
use std::sync::Arc;
use std::task::Poll;

pub(super) const STREAM_WINDOW: u32 = 1 << 20;
pub(super) const CONNECTION_WINDOW: u32 = 4 << 20;
pub(super) const MAX_HEADER_LIST: usize = 64 * 1024;
pub(super) const OUT_HIGH: usize = 64 * 1024;
pub(super) const MAX_SLOTS: u32 = 4096;
pub(super) const BUDGET_BURST: u32 = 1000;
pub(super) const BUDGET_PER_SECOND: u32 = 33;

pub(super) const DEFAULT_WINDOW: i64 = 65_535;
pub(super) const MAX_WINDOW: i64 = (1 << 31) - 1;
const INLINE_DATA: usize = 2048;
pub(super) const SHARE_MIN: usize = 8192;
/// How many frames may go out ahead of the stream that has waited longest.
const AHEAD: u8 = 16;
const LINGER: usize = 8;
const MAX_DRAIN: usize = 64 * 1024;
const RECENT: usize = 16;
pub(super) const SCRATCH_KEEP: usize = 4096;
const SHUTDOWN_PING: [u8; 8] = *b"shutdown";

#[derive(Default)]
pub(super) struct Outbox {
    pub(super) buf: Vec<u8>,
    buf_done: usize,
    cuts: VecDeque<(usize, Bytes)>,
    cut_bytes: usize,
    cut_done: usize,
}

impl Outbox {
    pub fn len(&self) -> usize {
        self.buf.len() - self.buf_done + self.cut_bytes - self.cut_done
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn data(&mut self, stream: u32, payload: Bytes, end_stream: bool) {
        let flags = if end_stream { frame::END_STREAM } else { 0 };
        frame::put_head(&mut self.buf, payload.len(), frame::DATA, flags, stream);
        if payload.len() <= INLINE_DATA {
            self.buf.extend_from_slice(&payload);
        } else {
            self.cut_bytes += payload.len();
            self.cuts.push_back((self.buf.len(), payload));
        }
    }

    pub fn slices<'a>(&'a self, slices: &mut SmallVec<IoSlice<'a>, 16>) {
        let mut push = |piece: &'a [u8]| {
            if !piece.is_empty() && slices.len() < SmallVec::<IoSlice<'a>, 16>::inline_size() {
                slices.push(IoSlice::new(piece));
            }
        };
        let mut at = self.buf_done;
        let mut skip = self.cut_done;
        for (cut, payload) in &self.cuts {
            push(&self.buf[at..*cut]);
            push(&payload[std::mem::take(&mut skip)..]);
            at = *cut;
        }
        push(&self.buf[at..]);
    }

    pub fn advance(&mut self, mut n: usize) {
        while n > 0 {
            let Some((cut, payload)) = self.cuts.front() else {
                self.buf_done += n;
                break;
            };
            let before = cut - self.buf_done;
            if n < before {
                self.buf_done += n;
                break;
            }
            self.buf_done = *cut;
            n -= before;
            let left = payload.len() - self.cut_done;
            if n < left {
                self.cut_done += n;
                break;
            }
            n -= left;
            self.cut_bytes -= payload.len();
            self.cut_done = 0;
            self.cuts.pop_front();
        }
        debug_assert!(self.buf_done <= self.buf.len());
        if self.buf_done == self.buf.len() && self.cuts.is_empty() {
            self.buf.clear();
            self.buf_done = 0;
        } else if self.buf_done >= OUT_HIGH {
            self.buf.drain(..self.buf_done);
            for (cut, _) in &mut self.cuts {
                *cut -= self.buf_done;
            }
            self.buf_done = 0;
        }
    }

    #[cfg(any(test, feature = "internals"))]
    pub fn held(&self) -> usize {
        self.buf.len() + self.cut_bytes
    }

    pub fn shrink(&mut self) {
        if self.is_empty() && self.buf.capacity() > OUT_HIGH / 4 {
            self.buf = Vec::new();
            self.cuts = VecDeque::new();
        }
    }
}

struct Budget {
    tokens: u32,
    at: i64,
}

impl Budget {
    fn spend(&mut self, now: i64) -> Result<(), Reason> {
        if now > self.at {
            let refill = u32::try_from(now - self.at)
                .unwrap_or(u32::MAX)
                .saturating_mul(BUDGET_PER_SECOND);
            self.tokens = self.tokens.saturating_add(refill).min(BUDGET_BURST);
            self.at = now;
        }
        self.tokens = self.tokens.checked_sub(1).ok_or(Reason::EnhanceYourCalm)?;
        Ok(())
    }
}

#[derive(Default)]
struct LastHead {
    status: u16,
    length: Option<u64>,
    date: Option<[u8; 29]>,
    bytes: Vec<u8>,
    fields: Vec<Field>,
    block: Vec<u8>,
    changes: u64,
}

const LAST_HEAD_MAX: usize = 2048;

impl LastHead {
    fn is(
        &self,
        status: Status,
        fields: &Fields,
        length: Option<u64>,
        date: Option<&[u8; 29]>,
    ) -> bool {
        self.status == status.code()
            && self.length == length
            && self.date.as_ref() == date
            && self.bytes == fields.buf
            && self.fields.len() == fields.table.len()
            && self.fields.iter().zip(&fields.table).all(|(a, b)| {
                (a.name, a.value, a.tag, a.live, a.guarded)
                    == (b.name, b.value, b.tag, b.live, b.guarded)
            })
    }

    fn keep(
        &mut self,
        status: Status,
        fields: &Fields,
        length: Option<u64>,
        date: Option<&[u8; 29]>,
        block: &[u8],
        changes: u64,
    ) {
        self.status = status.code();
        self.length = length;
        self.date = date.copied();
        self.bytes.clear();
        self.bytes.extend_from_slice(&fields.buf);
        self.fields.clear();
        self.fields.extend_from_slice(&fields.table);
        self.block.clear();
        self.block.extend_from_slice(block);
        self.changes = changes;
    }
}

struct Stream {
    id: u32,
    send_window: i64,
    recv_window: i64,
    recv_unacked: u32,
    recv: Inbox,
    trailers: Option<Box<Fields>>,
    remaining: Option<u64>,
    recv_end: bool,
    send_end: bool,
    queued: bool,
    /// What is left of its body. One of unknown length counts as a frame at first, and as
    /// endless after that.
    left: u64,
    stalled_at: Option<i64>,
    answered: bool,
    drained: usize,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct Begin {
    pub preset: Option<Status>,
    pub length: Option<u64>,
    pub end_stream: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Event {
    None,
    Cancel { slot: u32 },
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Opened {
    Request { slot: u32, begin: Begin },
    Not(Event),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Block {
    stream: u32,
    end_stream: bool,
    self_dependent: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Step {
    More,
    Done {
        len: usize,
        event: Event,
    },
    Block {
        len: usize,
        block: Block,
        fragment: Option<(usize, usize)>,
    },
    Data {
        len: usize,
        slot: u32,
        start: usize,
        end: usize,
    },
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Shutdown {
    No,
    Holding,
    Announced,
    Final,
}

pub(super) struct Engine {
    pub out: Outbox,
    ready: Arc<Ready>,
    max_streams: u32,
    max_fields: u32,
    preface: bool,
    settings_seen: bool,

    streams: Vec<Stream>,
    free: Vec<u32>,
    open: Vec<(u32, u32)>,
    active: usize,
    lingering: VecDeque<u32>,
    last_id: u32,
    recent: [(u32, bool); RECENT],
    recent_next: usize,

    decoder: Decoder,
    encoder: Encoder,
    last_head: LastHead,
    continued: Option<Block>,
    block: Vec<u8>,
    stage: Vec<u8>,
    cookies: Vec<u8>,

    send_window: i64,
    peer_window: i64,
    recv_window: i64,
    recv_unacked: u32,
    turns: Turns,
    stalled: u32,

    shutdown: Shutdown,
    peer_left: bool,
    budget: Budget,
    now: i64,
}

/// The streams with a body that waits to go out, a frame at a time: the one with the least left
/// goes first, so that no short body waits for the long ones. So that these keep moving too, the
/// stream that has waited longest goes after `AHEAD` others.
#[derive(Default)]
struct Turns {
    /// Slots and what they have left, in the order they came.
    waiting: VecDeque<(u32, u64)>,
    /// The frames that went out since the first of `waiting` waits.
    ahead: u8,
}

impl Turns {
    #[inline]
    fn next(&self) -> Option<(u32, u64)> {
        // Most streams never wait for another.
        match self.waiting.is_empty() {
            true => None,
            false => self.pick(),
        }
    }

    #[inline(never)]
    fn pick(&self) -> Option<(u32, u64)> {
        match self.ahead < AHEAD {
            true => self.waiting.iter().min_by_key(|&&(_, left)| left),
            false => self.waiting.front(),
        }
        .copied()
    }

    fn is_next(&self, slot: u32, left: u64) -> bool {
        self.next()
            .is_none_or(|(next, least)| next == slot || (self.ahead < AHEAD && left < least))
    }

    fn sent(&mut self, slot: u32) {
        self.ahead = match self.waiting.front() {
            Some(&(first, _)) if first != slot => self.ahead + 1,
            _ => 0,
        };
    }

    fn remove(&mut self, slot: u32) {
        self.waiting.retain(|&(waiting, _)| waiting != slot);
    }
}

impl Engine {
    pub fn new(ready: Arc<Ready>, max_streams: u32, max_fields: u16, now: i64) -> Engine {
        let max_streams = max_streams.min(MAX_SLOTS);
        let mut out = Outbox::default();
        frame::put_settings(
            &mut out.buf,
            &[
                (frame::SETTINGS_MAX_CONCURRENT_STREAMS, max_streams),
                (frame::SETTINGS_INITIAL_WINDOW_SIZE, STREAM_WINDOW),
                (frame::SETTINGS_MAX_HEADER_LIST_SIZE, MAX_HEADER_LIST as u32),
                (frame::SETTINGS_NO_RFC7540_PRIORITIES, 1),
            ],
        );
        frame::put_window_update(&mut out.buf, 0, CONNECTION_WINDOW - DEFAULT_WINDOW as u32);
        Engine {
            out,
            ready,
            max_streams,
            max_fields: max_fields.into(),
            preface: true,
            settings_seen: false,
            streams: Vec::new(),
            free: Vec::new(),
            open: Vec::new(),
            active: 0,
            lingering: VecDeque::new(),
            last_id: 0,
            recent: [(0, false); RECENT],
            recent_next: 0,
            decoder: Decoder::new(),
            encoder: Encoder::new(),
            last_head: LastHead::default(),
            continued: None,
            block: Vec::new(),
            stage: Vec::new(),
            cookies: Vec::new(),
            send_window: DEFAULT_WINDOW,
            peer_window: DEFAULT_WINDOW,
            recv_window: CONNECTION_WINDOW.into(),
            recv_unacked: 0,
            turns: Turns::default(),
            stalled: 0,
            shutdown: Shutdown::No,
            peer_left: false,
            budget: Budget {
                tokens: BUDGET_BURST,
                at: now,
            },
            now,
        }
    }

    pub fn set_now(&mut self, now: i64) {
        self.now = now;
    }

    #[cfg(any(test, feature = "internals"))]
    pub fn encoder_table(&self) -> (usize, usize, usize) {
        self.encoder.table_state()
    }

    #[cfg(any(test, feature = "internals"))]
    pub fn check_windows(&self) {
        let window = 0..=MAX_WINDOW;
        assert!(self.send_window <= MAX_WINDOW, "{}", self.send_window);
        assert!(window.contains(&self.peer_window), "{}", self.peer_window);
        assert!((0..=i64::from(CONNECTION_WINDOW)).contains(&self.recv_window));
        let mut held = 0;
        for stream in self.streams.iter().filter(|s| s.id != 0) {
            assert!(stream.send_window <= MAX_WINDOW, "{}", stream.send_window);
            assert!(stream.recv_window <= i64::from(STREAM_WINDOW));
            let bytes = stream.recv.len();
            assert!(
                bytes <= STREAM_WINDOW as usize,
                "{bytes} bytes held for a stream"
            );
            held += bytes;
        }
        assert!(held <= CONNECTION_WINDOW as usize, "{held} bytes held");
    }

    pub fn slots(max_streams: u32) -> u32 {
        max_streams.min(MAX_SLOTS) + LINGER as u32 + 1
    }

    pub fn streams(&self) -> usize {
        self.active
    }

    pub fn starting(&self) -> bool {
        !self.settings_seen
    }

    pub fn in_block(&self) -> bool {
        self.continued.is_some()
    }

    pub fn finished(&self) -> bool {
        (self.shutdown == Shutdown::Final || self.peer_left) && self.active == 0
    }

    pub fn congested(&self) -> bool {
        self.out.len() >= OUT_HIGH
    }

    pub fn step(&mut self, rx: &[u8]) -> Result<Step, Reason> {
        if self.preface {
            let have = rx.len().min(frame::PREFACE.len());
            if rx[..have] != frame::PREFACE[..have] {
                return Err(Reason::Protocol);
            }
            if have < frame::PREFACE.len() {
                return Ok(Step::More);
            }
            self.preface = false;
            return Ok(Step::Done {
                len: have,
                event: Event::None,
            });
        }
        let Some(head) = Head::parse(rx) else {
            return Ok(Step::More);
        };
        if head.len > frame::MAX_FRAME {
            return Err(Reason::FrameSize);
        }
        if !self.settings_seen && (head.kind != frame::SETTINGS || head.has(frame::ACK)) {
            return Err(Reason::Protocol);
        }
        if let Some(block) = self.continued
            && (head.kind != frame::CONTINUATION || head.stream != block.stream)
        {
            return Err(Reason::Protocol);
        }
        let len = frame::HEADER_LEN + head.len;
        let Some(payload) = rx.get(frame::HEADER_LEN..len) else {
            return Ok(Step::More);
        };
        let event = match head.kind {
            frame::DATA => return self.data(head, payload),
            frame::HEADERS => return self.headers(head, payload),
            frame::CONTINUATION => return self.continuation(head, payload),
            frame::PRIORITY => self.priority(head, payload)?,
            frame::RST_STREAM => self.rst_stream(head, payload)?,
            frame::SETTINGS => self.settings(head, payload)?,
            frame::PING => self.ping(head, payload)?,
            frame::GOAWAY => self.goaway(head, payload)?,
            frame::WINDOW_UPDATE => self.window_update(head, payload)?,
            frame::PUSH_PROMISE => return Err(Reason::Protocol),
            _ => {
                self.budget.spend(self.now)?;
                Event::None
            }
        };
        Ok(Step::Done { len, event })
    }

    fn slot_of(&self, id: u32) -> Option<u32> {
        let at = self.open.binary_search_by_key(&id, |&(id, _)| id).ok()?;
        Some(self.open[at].1)
    }

    fn idle(&self, id: u32) -> bool {
        id.is_multiple_of(2) || id > self.last_id
    }

    fn after_goaway(&self, id: u32) -> bool {
        self.shutdown == Shutdown::Final && id % 2 == 1 && id > self.last_id
    }

    fn recent(&self, id: u32) -> Option<bool> {
        self.recent
            .iter()
            .find(|&&(recent, _)| recent == id)
            .map(|&(_, expected)| expected)
    }

    fn remember(&mut self, id: u32, frames_expected: bool) {
        self.recent[self.recent_next] = (id, frames_expected);
        self.recent_next = (self.recent_next + 1) % RECENT;
    }

    fn close(&mut self, slot: u32, frames_expected: bool) -> bool {
        let stream = &mut self.streams[slot as usize];
        let id = std::mem::take(&mut stream.id);
        let in_progress = !std::mem::take(&mut stream.answered);
        let unread = stream.recv.clear();
        stream.trailers = None;
        if stream.stalled_at.take().is_some() {
            self.stalled -= 1;
        }
        if std::mem::take(&mut stream.queued) {
            self.turns.remove(slot);
        }
        if let Ok(at) = self.open.binary_search_by_key(&id, |&(id, _)| id) {
            self.open.remove(at);
        }
        if in_progress {
            self.active -= 1;
        } else {
            self.lingering.retain(|&lingering| lingering != slot);
            self.free.push(slot);
        }
        self.remember(id, frames_expected);
        self.credit(unread);
        self.grant();
        self.release_hold();
        in_progress
    }

    fn forget(&mut self, slot: u32) {
        let stream = &self.streams[slot as usize];
        let open = !stream.recv_end;
        if open {
            frame::put_rst_stream(&mut self.out.buf, stream.id, Reason::NoError);
        }
        self.close(slot, open);
    }

    fn credit(&mut self, n: usize) {
        self.recv_unacked += n as u32;
        if self.recv_unacked >= CONNECTION_WINDOW / 2 {
            frame::put_window_update(&mut self.out.buf, 0, self.recv_unacked);
            self.recv_window += i64::from(self.recv_unacked);
            self.recv_unacked = 0;
        }
    }

    fn stream_error(&mut self, id: u32, reason: Reason) -> Result<Event, Reason> {
        self.budget.spend(self.now)?;
        frame::put_rst_stream(&mut self.out.buf, id, reason);
        match self.slot_of(id) {
            Some(slot) if self.close(slot, true) => Ok(Event::Cancel { slot }),
            Some(_) => Ok(Event::None),
            None => {
                self.remember(id, true);
                Ok(Event::None)
            }
        }
    }

    fn data(&mut self, head: Head, payload: &[u8]) -> Result<Step, Reason> {
        if head.stream == 0 {
            return Err(Reason::Protocol);
        }
        let (start, end) = frame::unpad(head, payload)?;
        let len = frame::HEADER_LEN + head.len;
        // The whole payload counts against the windows, padding included (RFC 9113 6.1).
        self.recv_window -= head.len as i64;
        if self.recv_window < 0 {
            return Err(Reason::FlowControl);
        }
        let done = |event| -> Result<Step, Reason> { Ok(Step::Done { len, event }) };
        let Some(slot) = self.slot_of(head.stream) else {
            self.credit(head.len);
            if self.after_goaway(head.stream) {
                return done(Event::None);
            }
            if self.idle(head.stream) {
                return Err(Reason::Protocol);
            }
            if self.recent(head.stream) == Some(true) {
                return done(Event::None);
            }
            return done(self.stream_error(head.stream, Reason::StreamClosed)?);
        };
        let data = end - start;
        let end_stream = head.has(frame::END_STREAM);
        let stream = &mut self.streams[slot as usize];
        if !stream.answered {
            stream.recv_window -= head.len as i64;
        }
        let fault = if stream.recv_end {
            Some(Reason::StreamClosed)
        } else if stream.recv_window < 0 {
            Some(Reason::FlowControl)
        } else {
            match &mut stream.remaining {
                Some(left) if data as u64 > *left => Some(Reason::Protocol),
                Some(left) => {
                    *left -= data as u64;
                    (end_stream && *left != 0).then_some(Reason::Protocol)
                }
                None => None,
            }
        };
        if let Some(reason) = fault {
            self.credit(head.len);
            return done(self.stream_error(head.stream, reason)?);
        }
        stream.recv_end = end_stream;
        if stream.answered {
            stream.drained += head.len;
            let over = stream.drained > MAX_DRAIN;
            self.credit(head.len);
            if over {
                self.forget(slot);
            }
            return done(Event::None);
        }
        stream.recv_unacked += (head.len - data) as u32;
        self.credit(head.len - data);
        if data == 0 {
            if end_stream {
                self.ready.mark(slot);
            } else {
                self.budget.spend(self.now)?;
            }
            return done(Event::None);
        }
        Ok(Step::Data {
            len,
            slot,
            start: frame::HEADER_LEN + start,
            end: frame::HEADER_LEN + end,
        })
    }

    pub fn deliver(&mut self, slot: u32, data: Bytes) {
        self.streams[slot as usize].recv.push(data);
        self.ready.mark(slot);
    }

    pub fn deliver_copy(&mut self, slot: u32, data: &[u8]) {
        self.streams[slot as usize].recv.copy(data);
        self.ready.mark(slot);
    }

    fn headers(&mut self, head: Head, payload: &[u8]) -> Result<Step, Reason> {
        if head.stream == 0 {
            return Err(Reason::Protocol);
        }
        let (mut start, end) = frame::unpad(head, payload)?;
        let mut self_dependent = false;
        if head.has(frame::PRIORITY_FLAG) {
            let fields = payload.get(start..start + 5).ok_or(Reason::FrameSize)?;
            if start + 5 > end {
                return Err(Reason::FrameSize);
            }
            self_dependent = frame::u32_at(fields) & frame::MAX_STREAM_ID == head.stream;
            start += 5;
        }
        let block = Block {
            stream: head.stream,
            end_stream: head.has(frame::END_STREAM),
            self_dependent,
        };
        let len = frame::HEADER_LEN + head.len;
        if head.has(frame::END_HEADERS) {
            return Ok(Step::Block {
                len,
                block,
                fragment: Some((frame::HEADER_LEN + start, frame::HEADER_LEN + end)),
            });
        }
        self.block.clear();
        self.block.extend_from_slice(&payload[start..end]);
        self.continued = Some(block);
        Ok(Step::Done {
            len,
            event: Event::None,
        })
    }

    fn continuation(&mut self, head: Head, payload: &[u8]) -> Result<Step, Reason> {
        let Some(block) = self.continued else {
            return Err(Reason::Protocol);
        };
        self.budget.spend(self.now)?;
        if self.block.len() + payload.len() > MAX_HEADER_LIST {
            return Err(Reason::EnhanceYourCalm);
        }
        self.block.extend_from_slice(payload);
        let len = frame::HEADER_LEN + head.len;
        if !head.has(frame::END_HEADERS) {
            return Ok(Step::Done {
                len,
                event: Event::None,
            });
        }
        self.continued = None;
        Ok(Step::Block {
            len,
            block,
            fragment: None,
        })
    }

    pub fn open(
        &mut self,
        block: Block,
        fragment: Option<&[u8]>,
        request: &mut RequestHead,
    ) -> Result<Opened, Reason> {
        let held = std::mem::take(&mut self.block);
        let opened = self.open_block(block, fragment.unwrap_or(&held), request);
        self.decoder.trim(SCRATCH_KEEP);
        for scratch in [&mut self.stage, &mut self.cookies] {
            if scratch.capacity() > SCRATCH_KEEP {
                drop(std::mem::take(scratch));
            }
        }
        opened
    }

    fn open_block(
        &mut self,
        block: Block,
        bytes: &[u8],
        request: &mut RequestHead,
    ) -> Result<Opened, Reason> {
        let id = block.stream;
        if let Some(slot) = self.slot_of(id) {
            return self.trailers(slot, block, bytes).map(Opened::Not);
        }
        if id.is_multiple_of(2) {
            return Err(Reason::Protocol);
        }
        // The block is decoded whatever becomes of the stream: the compression state of
        // every later block depends on it.
        if self.after_goaway(id) {
            return self.discard(bytes).map(|()| Opened::Not(Event::None));
        }
        if id <= self.last_id {
            return match self.recent(id) {
                Some(true) => self.discard(bytes).map(|()| Opened::Not(Event::None)),
                Some(false) => Err(Reason::StreamClosed),
                None => Err(Reason::Protocol),
            };
        }
        self.last_id = id;
        if block.self_dependent {
            self.discard(bytes)?;
            return self.stream_error(id, Reason::Protocol).map(Opened::Not);
        }
        if self.active >= self.max_streams as usize {
            self.discard(bytes)?;
            return self
                .stream_error(id, Reason::RefusedStream)
                .map(Opened::Not);
        }
        let limits = self.limits();
        let mut builder = HeadBuilder::new(
            request,
            &mut self.stage,
            &mut self.cookies,
            Wire::H2,
            limits,
        );
        self.decoder
            .decode_forms(bytes, |name, value, form| match form {
                Form::Judged(judged) => builder.judged_field(name, value, judged),
                Form::Literal => builder.field(name, value),
                Form::NeverIndexed => builder.guarded_field(name, value),
            })
            .map_err(|_| Reason::Compression)?;
        let (preset, length) = match builder.finish() {
            Verdict::Malformed => {
                return self.stream_error(id, Reason::Protocol).map(Opened::Not);
            }
            Verdict::Respond(status) => (Some(status), None),
            Verdict::Run { length } => (None, length),
        };
        request.fields.mark_parsed();
        if block.end_stream && length.is_some_and(|length| length != 0) {
            return self.stream_error(id, Reason::Protocol).map(Opened::Not);
        }
        let slot = self.free.pop().unwrap_or_else(|| {
            self.streams.push(Stream {
                id: 0,
                send_window: 0,
                recv_window: 0,
                recv_unacked: 0,
                recv: Inbox::default(),
                trailers: None,
                remaining: None,
                recv_end: false,
                send_end: false,
                queued: false,
                left: 0,
                stalled_at: None,
                answered: false,
                drained: 0,
            });
            self.streams.len() as u32 - 1
        });
        let stream = &mut self.streams[slot as usize];
        stream.id = id;
        stream.send_window = self.peer_window;
        stream.recv_window = STREAM_WINDOW.into();
        stream.recv_unacked = 0;
        stream.remaining = length;
        stream.recv_end = block.end_stream;
        stream.send_end = false;
        stream.drained = 0;
        self.open.push((id, slot));
        self.active += 1;
        Ok(Opened::Request {
            slot,
            begin: Begin {
                preset,
                length,
                end_stream: block.end_stream,
            },
        })
    }

    fn limits(&self) -> Limits {
        Limits {
            fields: self.max_fields,
            size: MAX_HEADER_LIST,
        }
    }

    fn discard(&mut self, block: &[u8]) -> Result<(), Reason> {
        self.decoder
            .decode(block, |_, _| {})
            .map_err(|_| Reason::Compression)
    }

    fn trailers(&mut self, slot: u32, block: Block, bytes: &[u8]) -> Result<Event, Reason> {
        let mut trailers = Trailers::new(Wire::H2, self.limits());
        self.decoder
            .decode_forms(bytes, |name, value, form| {
                trailers.field(name, value, matches!(form, Form::NeverIndexed));
            })
            .map_err(|_| Reason::Compression)?;
        let stream = &mut self.streams[slot as usize];
        if stream.recv_end {
            // After the client's END_STREAM: a stream error while the answer is under way
            // (half-closed), a connection error once the stream is closed (RFC 9113 5.1).
            return match stream.answered {
                true => Err(Reason::StreamClosed),
                false => self.stream_error(block.stream, Reason::StreamClosed),
            };
        }
        let short = stream.remaining.is_some_and(|left| left != 0);
        let (false, true, Some(fields)) = (short, block.end_stream, trailers.finish()) else {
            return self.stream_error(block.stream, Reason::Protocol);
        };
        stream.trailers = fields;
        stream.recv_end = true;
        self.ready.mark(slot);
        Ok(Event::None)
    }

    fn priority(&mut self, head: Head, payload: &[u8]) -> Result<Event, Reason> {
        if head.stream == 0 {
            return Err(Reason::Protocol);
        }
        self.budget.spend(self.now)?;
        let fault = if payload.len() != 5 {
            Reason::FrameSize
        } else if frame::u32_at(payload) & frame::MAX_STREAM_ID == head.stream {
            Reason::Protocol
        } else {
            return Ok(Event::None);
        };
        // An idle stream cannot be reset (RFC 9113 5.1), so there the error is the connection's. On
        // a closed stream the frame is ignored.
        match self.slot_of(head.stream) {
            Some(_) => self.stream_error(head.stream, fault),
            None if self.idle(head.stream) && !self.after_goaway(head.stream) => Err(fault),
            None => Ok(Event::None),
        }
    }

    fn rst_stream(&mut self, head: Head, payload: &[u8]) -> Result<Event, Reason> {
        if payload.len() != 4 {
            return Err(Reason::FrameSize);
        }
        if self.after_goaway(head.stream) {
            return Ok(Event::None);
        }
        if head.stream == 0 || self.idle(head.stream) {
            return Err(Reason::Protocol);
        }
        let Some(slot) = self.slot_of(head.stream) else {
            return Ok(Event::None);
        };
        if !self.streams[slot as usize].send_end {
            self.budget.spend(self.now)?;
        }
        match self.close(slot, false) {
            true => Ok(Event::Cancel { slot }),
            false => Ok(Event::None),
        }
    }

    fn settings(&mut self, head: Head, payload: &[u8]) -> Result<Event, Reason> {
        if head.stream != 0 {
            return Err(Reason::Protocol);
        }
        if head.has(frame::ACK) {
            return match payload.len() {
                0 => Ok(Event::None),
                _ => Err(Reason::FrameSize),
            };
        }
        if !payload.len().is_multiple_of(6) {
            return Err(Reason::FrameSize);
        }
        if std::mem::replace(&mut self.settings_seen, true) {
            self.budget.spend(self.now)?;
        }
        // Only the last and the largest SETTINGS_INITIAL_WINDOW_SIZE are kept. A frame may repeat
        // it 2,730 times, and moving every stream's window for each would cost their product.
        let mut window: Option<(i64, i64)> = None;
        for setting in payload.as_chunks::<6>().0 {
            let id = u16::from_be_bytes([setting[0], setting[1]]);
            let value = frame::u32_at(&setting[2..]);
            match id {
                frame::SETTINGS_HEADER_TABLE_SIZE => self.encoder.set_limit(value),
                frame::SETTINGS_ENABLE_PUSH if value > 1 => return Err(Reason::Protocol),
                frame::SETTINGS_INITIAL_WINDOW_SIZE => {
                    let value = i64::from(value);
                    if value > MAX_WINDOW {
                        return Err(Reason::FlowControl);
                    }
                    let largest = window.map_or(value, |(_, largest)| largest.max(value));
                    window = Some((value, largest));
                }
                frame::SETTINGS_MAX_FRAME_SIZE
                    if !(frame::MAX_FRAME as u32..1 << 24).contains(&value) =>
                {
                    return Err(Reason::Protocol);
                }
                frame::SETTINGS_NO_RFC7540_PRIORITIES if value > 1 => {
                    return Err(Reason::Protocol);
                }
                _ => {}
            }
        }
        if let Some((value, largest)) = window {
            self.set_peer_window(value, largest)?;
        }
        frame::put_settings_ack(&mut self.out.buf);
        Ok(Event::None)
    }

    fn set_peer_window(&mut self, value: i64, largest: i64) -> Result<(), Reason> {
        let delta = value - self.peer_window;
        let widest = largest - self.peer_window;
        self.peer_window = value;
        for &(_, slot) in &self.open {
            let stream = &mut self.streams[slot as usize];
            if stream.send_window + widest > MAX_WINDOW {
                return Err(Reason::FlowControl);
            }
            let was = stream.send_window;
            stream.send_window += delta;
            if was <= 0 && stream.send_window > 0 {
                self.ready.mark(slot);
            }
        }
        Ok(())
    }

    fn ping(&mut self, head: Head, payload: &[u8]) -> Result<Event, Reason> {
        if head.stream != 0 {
            return Err(Reason::Protocol);
        }
        let opaque: &[u8; 8] = payload.try_into().map_err(|_| Reason::FrameSize)?;
        if !head.has(frame::ACK) {
            self.budget.spend(self.now)?;
            frame::put_ping(&mut self.out.buf, frame::ACK, opaque);
        } else if *opaque == SHUTDOWN_PING && self.shutdown == Shutdown::Announced {
            self.finish_shutdown();
        }
        Ok(Event::None)
    }

    fn goaway(&mut self, head: Head, payload: &[u8]) -> Result<Event, Reason> {
        if head.stream != 0 {
            return Err(Reason::Protocol);
        }
        if payload.len() < 8 {
            return Err(Reason::FrameSize);
        }
        self.peer_left = true;
        Ok(Event::None)
    }

    fn window_update(&mut self, head: Head, payload: &[u8]) -> Result<Event, Reason> {
        if payload.len() != 4 {
            return Err(Reason::FrameSize);
        }
        let increment = i64::from(frame::u32_at(payload) & frame::MAX_STREAM_ID);
        if head.stream == 0 {
            if increment == 0 {
                return Err(Reason::Protocol);
            }
            self.send_window += increment;
            if self.send_window > MAX_WINDOW {
                return Err(Reason::FlowControl);
            }
            self.grant();
            return Ok(Event::None);
        }
        let Some(slot) = self.slot_of(head.stream) else {
            return match self.idle(head.stream) && !self.after_goaway(head.stream) {
                true => Err(Reason::Protocol),
                false => Ok(Event::None),
            };
        };
        if increment == 0 {
            return self.stream_error(head.stream, Reason::Protocol);
        }
        let stream = &mut self.streams[slot as usize];
        let was = stream.send_window;
        stream.send_window += increment;
        if stream.send_window > MAX_WINDOW {
            return self.stream_error(head.stream, Reason::FlowControl);
        }
        if was <= 0 && stream.send_window > 0 {
            self.ready.mark(slot);
        }
        Ok(Event::None)
    }

    fn has_capacity(&self) -> bool {
        self.send_window > 0 && self.out.len() < OUT_HIGH
    }

    /// Whether streams wait for their turn to send.
    pub fn in_turn(&self) -> bool {
        !self.turns.waiting.is_empty()
    }

    /// Whether a stream that waited has its turn and can send.
    pub fn granted(&self) -> bool {
        self.has_capacity() && self.turns.next().is_some()
    }

    fn grant(&mut self) {
        if self.has_capacity()
            && let Some((slot, _)) = self.turns.next()
        {
            self.ready.mark(slot);
        }
    }

    pub fn written(&mut self) {
        self.grant();
        self.out.shrink();
    }

    pub fn send_head(
        &mut self,
        slot: u32,
        status: Status,
        fields: &Fields,
        length: Option<u64>,
        date: Option<&[u8; 29]>,
        end_stream: bool,
    ) {
        let stream = &mut self.streams[slot as usize];
        if stream.id == 0 {
            return;
        }
        stream.send_end = end_stream;
        stream.left = length.unwrap_or(frame::MAX_FRAME as u64 - 1);
        let out = &mut self.out.buf;
        let start = out.len();
        out.extend_from_slice(&[0; frame::HEADER_LEN]);
        let changes = self.encoder.changes();
        if self.last_head.changes == changes
            && !self.last_head.block.is_empty()
            && self.last_head.is(status, fields, length, date)
        {
            out.extend_from_slice(&self.last_head.block);
            return frame::finish_headers(out, start, stream.id, end_stream);
        }
        self.encoder.begin(out);
        self.encoder.status(out, status.code());
        put_fields(&mut self.encoder, out, fields, date.is_some());
        if let Some(length) = length {
            let mut digits = [0u8; 20];
            let mut at = digits.len();
            let mut left = length;
            loop {
                at -= 1;
                digits[at] = b'0' + (left % 10) as u8;
                left /= 10;
                if left == 0 {
                    break;
                }
            }
            self.encoder.field(out, b"content-length", &digits[at..]);
        }
        if let Some(date) = date {
            self.encoder.field(out, b"date", date);
        }
        if self.encoder.changes() == changes && fields.buf.len() <= LAST_HEAD_MAX {
            let block = &out[start + frame::HEADER_LEN..];
            self.last_head
                .keep(status, fields, length, date, block, changes);
        }
        frame::finish_headers(out, start, stream.id, end_stream);
    }

    pub fn send_interim(&mut self, slot: u32, status: Status, fields: &Fields) -> bool {
        let id = self.streams[slot as usize].id;
        if id == 0 {
            return false;
        }
        let out = &mut self.out.buf;
        let start = out.len();
        out.extend_from_slice(&[0; frame::HEADER_LEN]);
        self.encoder.begin(out);
        self.encoder.status(out, status.code());
        put_fields(&mut self.encoder, out, fields, false);
        frame::finish_headers(out, start, id, false);
        true
    }

    /// Queues what may go out of `data` now, and says whether that was all of it. Beside other
    /// streams it is a frame at a time.
    pub fn send_data(&mut self, slot: u32, data: &mut Bytes, end_stream: bool) -> bool {
        let stream = &mut self.streams[slot as usize];
        if stream.id == 0 {
            data.clear();
            return true;
        }
        let mut turn = self.turns.is_next(slot, stream.left);
        let mut sent = false;
        let done = loop {
            if data.is_empty() {
                if end_stream && !stream.send_end {
                    self.out.data(stream.id, Bytes::new(), true);
                    stream.send_end = true;
                }
                break true;
            }
            let room = stream.send_window.min(self.send_window);
            if room <= 0 || self.out.len() >= OUT_HIGH || !turn {
                break false;
            }
            self.turns.sent(slot);
            if std::mem::take(&mut stream.queued) {
                self.turns.remove(slot);
            }
            let n = data.len().min(frame::MAX_FRAME).min(room as usize);
            let piece = data.split_to(n);
            let last = end_stream && data.is_empty();
            self.out.data(stream.id, piece, last);
            stream.send_window -= n as i64;
            self.send_window -= n as i64;
            stream.left = stream.left.checked_sub(n as u64).unwrap_or(u64::MAX);
            sent = true;
            turn = self.active == 1;
            if last {
                stream.send_end = true;
                break true;
            }
        };
        if (sent || done) && stream.stalled_at.take().is_some() {
            self.stalled -= 1;
        }
        if !done {
            let no_window = stream.send_window <= 0 || self.send_window <= 0;
            if no_window && stream.stalled_at.is_none() {
                stream.stalled_at = Some(self.now);
                self.stalled += 1;
            }
            let waits = stream.send_window > 0;
            match (std::mem::replace(&mut stream.queued, waits), waits) {
                (false, true) => self.turns.waiting.push_back((slot, stream.left)),
                (true, false) => self.turns.remove(slot),
                _ => {}
            }
        }
        self.grant();
        done
    }

    pub fn read(&mut self, slot: u32) -> Poll<Option<Bytes>> {
        let stream = &mut self.streams[slot as usize];
        let Some(piece) = stream.recv.pop() else {
            return match stream.recv_end || stream.id == 0 {
                true => Poll::Ready(None),
                false => Poll::Pending,
            };
        };
        stream.recv_unacked += piece.len() as u32;
        if !stream.recv_end && stream.recv_unacked >= STREAM_WINDOW / 2 {
            frame::put_window_update(&mut self.out.buf, stream.id, stream.recv_unacked);
            stream.recv_window += i64::from(stream.recv_unacked);
            stream.recv_unacked = 0;
        }
        self.credit(piece.len());
        Poll::Ready(Some(piece))
    }

    pub fn take_trailers(&mut self, slot: u32) -> Option<Box<Fields>> {
        self.streams[slot as usize].trailers.take()
    }

    pub fn send_trailers(&mut self, slot: u32, trailers: &Fields) {
        let stream = &mut self.streams[slot as usize];
        if stream.id == 0 {
            return;
        }
        stream.send_end = true;
        put_trailers(&mut self.encoder, &mut self.out, stream.id, trailers);
    }

    pub fn reset(&mut self, slot: u32, reason: Reason) {
        let id = self.streams[slot as usize].id;
        if id != 0 {
            frame::put_rst_stream(&mut self.out.buf, id, reason);
            self.close(slot, true);
        }
    }

    pub fn finish(&mut self, slot: u32) {
        let stream = &mut self.streams[slot as usize];
        if stream.id == 0 {
            return self.free.push(slot);
        }
        if !stream.send_end {
            frame::put_rst_stream(&mut self.out.buf, stream.id, Reason::Internal);
            self.close(slot, true);
            return self.free.push(slot);
        }
        stream.answered = true;
        let unread = stream.recv.clear();
        stream.trailers = None;
        stream.drained = unread;
        self.active -= 1;
        self.credit(unread);
        self.lingering.push_back(slot);
        let over = unread > MAX_DRAIN;
        if over {
            self.forget(slot);
        } else if self.lingering.len() > LINGER
            && let Some(&oldest) = self.lingering.front()
        {
            self.forget(oldest);
        }
        self.release_hold();
    }

    pub fn release(&mut self, slot: u32) {
        debug_assert_eq!(self.streams[slot as usize].id, 0);
        self.free.push(slot);
    }

    pub fn stalled_since(&self) -> Option<i64> {
        if self.stalled == 0 {
            return None;
        }
        self.open
            .iter()
            .filter_map(|&(_, slot)| self.streams[slot as usize].stalled_at)
            .min()
    }

    pub fn reset_stalled(&mut self, before: i64, cancelled: &mut Vec<u32>) {
        if self.stalled == 0 {
            return;
        }
        for at in (0..self.open.len()).rev() {
            let (id, slot) = self.open[at];
            if self.streams[slot as usize]
                .stalled_at
                .is_some_and(|since| since <= before)
            {
                frame::put_rst_stream(&mut self.out.buf, id, Reason::Cancel);
                self.close(slot, true);
                cancelled.push(slot);
            }
        }
    }

    /// Starts a graceful shutdown (RFC 9113 6.8). The GOAWAY waits until no stream is in progress,
    /// and then names the last stream served. Clients built on Python's `h2` fail every stream a
    /// GOAWAY leaves open, reject any frame but another GOAWAY after one, and retry a request only
    /// when the GOAWAY's last stream id is below its stream.
    pub fn start_shutdown(&mut self) {
        if self.shutdown == Shutdown::No {
            self.shutdown = Shutdown::Holding;
            self.release_hold();
        }
    }

    fn release_hold(&mut self) {
        if self.shutdown == Shutdown::Holding && self.active == 0 {
            self.finish_shutdown();
        }
    }

    /// Announces the shutdown to streams still in progress after the hold, as 6.8 has it. The
    /// GOAWAY still admits every stream, so the client opens no more, and a PING goes just ahead of
    /// it in the same write. The PING's ACK comes back a round trip after the GOAWAY left. That is
    /// the time 6.8 asks to leave for streams the client opened before it read the GOAWAY, and
    /// [`Engine::finish_shutdown`] follows it. The PING goes first because Python's `h2` takes the
    /// connection as closed once it has read a GOAWAY and rejects a PING after it. A client that
    /// has not answered by the end of the next wait gets the final GOAWAY all the same.
    pub fn shutdown_waited(&mut self) -> bool {
        match self.shutdown {
            Shutdown::Holding => {
                frame::put_ping(&mut self.out.buf, 0, &SHUTDOWN_PING);
                frame::put_goaway(&mut self.out.buf, frame::MAX_STREAM_ID, Reason::NoError);
                self.shutdown = Shutdown::Announced;
                true
            }
            Shutdown::Announced => {
                self.finish_shutdown();
                false
            }
            Shutdown::No | Shutdown::Final => false,
        }
    }

    pub fn finish_shutdown(&mut self) {
        if self.shutdown != Shutdown::Final {
            frame::put_goaway(&mut self.out.buf, self.last_id, Reason::NoError);
            self.shutdown = Shutdown::Final;
        }
    }

    pub fn fail(&mut self, reason: Reason) {
        frame::put_goaway(&mut self.out.buf, self.last_id, reason);
        self.shutdown = Shutdown::Final;
    }
}

fn put_fields(encoder: &mut Encoder, out: &mut Vec<u8>, fields: &Fields, date: bool) {
    for (name, value, tag, guarded) in fields.live_guarded() {
        match tag {
            Known::ContentLength => {}
            Known::Date if date => {}
            tag if tag.hop_by_hop() => {}
            // A cookie is for one client: no table holds it (RFC 7541 7.1.3).
            Known::Other if name == b"set-cookie" => encoder.sensitive(out, name, value),
            _ => put_field(encoder, out, name, value, guarded),
        }
    }
}

fn put_field(encoder: &mut Encoder, out: &mut Vec<u8>, name: &[u8], value: &[u8], guarded: bool) {
    match guarded {
        true => encoder.sensitive(out, name, value),
        false => encoder.field(out, name, value),
    }
}

pub(super) fn put_trailers(encoder: &mut Encoder, out: &mut Outbox, id: u32, trailers: &Fields) {
    let start = out.buf.len();
    out.buf.extend_from_slice(&[0; frame::HEADER_LEN]);
    encoder.begin(&mut out.buf);
    for (name, value, _, guarded) in trailers.live_guarded() {
        put_field(encoder, &mut out.buf, name, value, guarded);
    }
    frame::finish_headers(&mut out.buf, start, id, true);
}
