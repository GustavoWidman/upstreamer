use super::engine::{
    DEFAULT_WINDOW, MAX_HEADER_LIST, MAX_WINDOW, OUT_HIGH, Outbox, SCRATCH_KEEP, put_trailers,
};
use super::frame::{self, Head, Reason};
use super::hpack::{Decoder, Encoder, Form};
use super::inbox::Inbox;
use crate::interim;
use crate::msg::{Fields, Known, ResponseHead, Status};
use crate::proto::head::{self, Limits, Wire};
use crate::proto::trailers::Trailers;
use crate::proto::{framing_alias, parse_length};
use bytes::Bytes;
use std::cell::Cell;
use std::collections::VecDeque;
use std::rc::Rc;
use std::task::{Poll, Waker};
use tokio::sync::Notify;

const STREAM_WINDOW: u32 = 256 * 1024;
const LEAN_WINDOW: u32 = 64 * 1024;
const CROWD: usize = 128;
// The heads of requests and the replies to an origin that reads none of them stop here. Bodies stop
// at `OUT_HIGH`: an origin that waits for its own output to be read must not find this side waiting
// for the same.
const OUT_FULL: usize = 4 * OUT_HIGH;

/// The exchanges that a core has open with HTTP/2 origins. Past `CROWD` of them, each origin may
/// send less of a response ahead of the client.
#[derive(Default)]
pub(crate) struct Crowd {
    open: Cell<usize>,
    most: Cell<usize>,
    lean: Cell<bool>,
}

impl Crowd {
    fn enter(&self) {
        let open = self.open.get() + 1;
        self.open.set(open);
        self.most.set(self.most.get().max(open));
        self.lean.set(self.lean.get() || open > CROWD);
    }

    fn leave(&self) {
        self.open.set(self.open.get() - 1);
    }

    /// Called once a second, so that a load near the limit does not change the windows all the time.
    pub fn tick(&self) {
        if self.most.replace(self.open.get()) <= CROWD / 2 {
            self.lean.set(false);
        }
    }

    fn window(&self) -> u32 {
        match self.lean.get() {
            true => LEAN_WINDOW,
            false => STREAM_WINDOW,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Starting,
    Open,
    Leaving,
    Closed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Broken {
    /// RFC 9113 section 8.7: no origin looked at the request.
    Unprocessed,
    Reset(u32),
    Malformed,
    Lost,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Receiving {
    Head,
    Body,
    Ended,
    Broken(Broken),
}

#[derive(Debug)]
pub(crate) enum Answer {
    EarlyHints(ResponseHead),
    Final {
        head: ResponseHead,
        length: Option<u64>,
    },
}

#[derive(Clone, Copy)]
pub(crate) struct Expect {
    pub max_head: usize,
    pub max_fields: u32,
    pub early_hints: bool,
    pub head_only: bool,
}

struct Stream {
    id: u32,
    waker: Option<Waker>,
    expect: Expect,
    receiving: Receiving,
    head: ResponseHead,
    hints: VecDeque<ResponseHead>,
    length: Option<u64>,
    remaining: Option<u64>,
    recv: Inbox,
    /// What is left of `STREAM_WINDOW`, also where the origin was told of a smaller one.
    recv_window: i64,
    recv_unacked: u32,
    /// The length of the piece that the client is being sent.
    lent: u32,
    trailers: Option<Box<Fields>>,
    send_window: i64,
    send_end: bool,
    queued: bool,
}

impl Stream {
    fn wake(&mut self) {
        if let Some(waker) = self.waker.take() {
            waker.wake();
        }
    }

    fn park(&mut self, waker: &Waker) {
        match &mut self.waker {
            Some(parked) => parked.clone_from(waker),
            none => *none = Some(waker.clone()),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Step {
    More,
    Done(usize),
    Data {
        len: usize,
        slot: u32,
        start: usize,
        end: usize,
    },
}

pub(super) struct Client {
    pub out: Outbox,
    phase: Phase,
    changed: Rc<Notify>,
    starter: Option<Waker>,
    streams: Vec<Stream>,
    free: Vec<u32>,
    open: Vec<(u32, u32)>,
    next_id: u32,
    max_streams: usize,
    decoder: Decoder,
    encoder: Encoder,
    continued: Option<(u32, bool)>,
    block: Vec<u8>,
    max_block: usize,
    send_window: i64,
    peer_window: i64,
    recv_unacked: u32,
    crowd: Rc<Crowd>,
    window: u32,
    waiting: VecDeque<u32>,
    heard: u64,
}

impl Client {
    pub fn new(max_head: usize, changed: Rc<Notify>, crowd: Rc<Crowd>) -> Client {
        let mut out = Outbox::default();
        out.buf.extend_from_slice(frame::PREFACE);
        frame::put_settings(
            &mut out.buf,
            &[
                (frame::SETTINGS_ENABLE_PUSH, 0),
                (frame::SETTINGS_INITIAL_WINDOW_SIZE, STREAM_WINDOW),
                (
                    frame::SETTINGS_MAX_HEADER_LIST_SIZE,
                    max_head.try_into().unwrap_or(u32::MAX),
                ),
            ],
        );
        frame::put_window_update(&mut out.buf, 0, (MAX_WINDOW - DEFAULT_WINDOW) as u32);
        Client {
            out,
            phase: Phase::Starting,
            changed,
            starter: None,
            streams: Vec::new(),
            free: Vec::new(),
            open: Vec::new(),
            next_id: 1,
            max_streams: usize::MAX,
            decoder: Decoder::new(),
            encoder: Encoder::new(),
            continued: None,
            block: Vec::new(),
            max_block: max_head.max(MAX_HEADER_LIST),
            send_window: DEFAULT_WINDOW,
            peer_window: DEFAULT_WINDOW,
            recv_unacked: 0,
            crowd,
            window: STREAM_WINDOW,
            waiting: VecDeque::new(),
            heard: 0,
        }
    }

    pub fn poll_started(&mut self, waker: &Waker) -> Poll<bool> {
        match self.phase {
            Phase::Starting => {
                self.starter = Some(waker.clone());
                Poll::Pending
            }
            phase => Poll::Ready(phase != Phase::Closed),
        }
    }

    pub fn has_room(&self) -> bool {
        self.phase == Phase::Open && self.open.len() < self.max_streams && !self.congested()
    }

    pub fn is_open(&self) -> bool {
        self.phase == Phase::Open
    }

    pub fn takes_none(&self) -> bool {
        self.max_streams == 0
    }

    pub fn streams(&self) -> usize {
        self.open.len()
    }

    pub fn heard(&self) -> u64 {
        self.heard
    }

    pub fn congested(&self) -> bool {
        self.out.len() >= OUT_FULL
    }

    /// Whether the origin leaves unread only what nobody waits for any more.
    pub fn abandoned(&self) -> bool {
        self.open.is_empty() && self.out.len() >= OUT_HIGH
    }

    pub fn finished(&self) -> bool {
        self.phase == Phase::Leaving && self.open.is_empty()
    }

    pub fn leave(&mut self) {
        if matches!(self.phase, Phase::Starting | Phase::Open) {
            self.phase = Phase::Leaving;
            self.changed.notify_waiters();
        }
    }

    pub fn close(&mut self) {
        self.phase = Phase::Closed;
        while let Some(&(_, slot)) = self.open.last() {
            self.break_off(slot, Broken::Lost);
        }
        if let Some(starter) = self.starter.take() {
            starter.wake();
        }
        self.changed.notify_waiters();
    }

    pub fn say_goodbye(&mut self, reason: Reason) {
        frame::put_goaway(&mut self.out.buf, 0, reason);
    }

    pub fn written(&mut self) {
        self.grant();
        self.out.shrink();
    }

    pub fn step(&mut self, rx: &[u8]) -> Result<Step, Reason> {
        let Some(head) = Head::parse(rx) else {
            return Ok(Step::More);
        };
        if head.len > frame::MAX_FRAME {
            return Err(Reason::FrameSize);
        }
        if self.phase == Phase::Starting && (head.kind != frame::SETTINGS || head.has(frame::ACK)) {
            return Err(Reason::Protocol);
        }
        if let Some((stream, _)) = self.continued
            && (head.kind != frame::CONTINUATION || head.stream != stream)
        {
            return Err(Reason::Protocol);
        }
        let len = frame::HEADER_LEN + head.len;
        let Some(payload) = rx.get(frame::HEADER_LEN..len) else {
            return Ok(Step::More);
        };
        self.heard += 1;
        match head.kind {
            frame::DATA => return self.data(head, payload),
            frame::HEADERS => self.headers(head, payload)?,
            frame::CONTINUATION => self.continuation(head, payload)?,
            frame::RST_STREAM => self.rst_stream(head, payload)?,
            frame::SETTINGS => self.settings(head, payload)?,
            frame::PING => self.ping(head, payload)?,
            frame::GOAWAY => self.goaway(head, payload)?,
            frame::WINDOW_UPDATE => self.window_update(head, payload)?,
            frame::PUSH_PROMISE => return Err(Reason::Protocol),
            _ => {}
        }
        Ok(Step::Done(len))
    }

    fn slot_of(&self, id: u32) -> Option<u32> {
        let at = self.open.binary_search_by_key(&id, |&(id, _)| id).ok()?;
        Some(self.open[at].1)
    }

    // A stream that is over has no slot: what the origin sent before it knew is ignored. A frame of
    // one that never began is a connection error.
    fn addressed(&self, id: u32) -> Result<Option<u32>, Reason> {
        match id.is_multiple_of(2) || id >= self.next_id {
            true => Err(Reason::Protocol),
            false => Ok(self.slot_of(id)),
        }
    }

    fn data(&mut self, head: Head, payload: &[u8]) -> Result<Step, Reason> {
        let slot = self.addressed(head.stream)?;
        let (start, end) = frame::unpad(head, payload)?;
        let len = frame::HEADER_LEN + head.len;
        // Given back whether or not a request reads it: one that reads slowly must not hold up the
        // others of the connection.
        self.recv_unacked += head.len as u32;
        if i64::from(self.recv_unacked) >= MAX_WINDOW / 2 {
            frame::put_window_update(&mut self.out.buf, 0, self.recv_unacked);
            self.recv_unacked = 0;
        }
        let Some(slot) = slot else {
            return Ok(Step::Done(len));
        };
        let stream = &mut self.streams[slot as usize];
        let data = end - start;
        stream.recv_window -= head.len as i64;
        // The data has to add up to the declared content-length (RFC 9113 section 8.1.1).
        let short = match &mut stream.remaining {
            None => Some(false),
            Some(left) => left.checked_sub(data as u64).map(|rest| {
                *left = rest;
                rest > 0
            }),
        };
        let ends = head.has(frame::END_STREAM);
        let fault = match (stream.receiving, short) {
            (Receiving::Head, _) | (_, None) => Some(Reason::Protocol),
            (Receiving::Ended, _) => Some(Reason::StreamClosed),
            _ if stream.recv_window < 0 => Some(Reason::FlowControl),
            (_, Some(true)) if ends => Some(Reason::Protocol),
            _ => None,
        };
        if let Some(reason) = fault {
            self.stream_error(slot, reason);
            return Ok(Step::Done(len));
        }
        stream.recv_unacked += (head.len - data) as u32;
        if ends {
            self.end(slot);
        }
        Ok(match data {
            0 => Step::Done(len),
            _ => Step::Data {
                len,
                slot,
                start: frame::HEADER_LEN + start,
                end: frame::HEADER_LEN + end,
            },
        })
    }

    pub fn deliver(&mut self, slot: u32, data: Bytes) {
        let stream = &mut self.streams[slot as usize];
        stream.recv.push(data);
        stream.wake();
    }

    pub fn deliver_copy(&mut self, slot: u32, data: &[u8]) {
        let stream = &mut self.streams[slot as usize];
        stream.recv.copy(data);
        stream.wake();
    }

    fn headers(&mut self, head: Head, payload: &[u8]) -> Result<(), Reason> {
        self.addressed(head.stream)?;
        let (mut start, end) = frame::unpad(head, payload)?;
        if head.has(frame::PRIORITY_FLAG) {
            start += 5;
        }
        let fragment = payload.get(start..end).ok_or(Reason::FrameSize)?;
        let ends = head.has(frame::END_STREAM);
        if head.has(frame::END_HEADERS) {
            return self.field_block(head.stream, ends, fragment);
        }
        self.block.extend_from_slice(fragment);
        self.continued = Some((head.stream, ends));
        Ok(())
    }

    fn continuation(&mut self, head: Head, payload: &[u8]) -> Result<(), Reason> {
        let (id, ends) = self.continued.ok_or(Reason::Protocol)?;
        if self.block.len() + payload.len() > self.max_block {
            return Err(Reason::EnhanceYourCalm);
        }
        self.block.extend_from_slice(payload);
        if !head.has(frame::END_HEADERS) {
            return Ok(());
        }
        self.continued = None;
        let block = std::mem::take(&mut self.block);
        self.field_block(id, ends, &block)
    }

    // Decoded whatever becomes of its stream: the compression state of later blocks depends on it.
    fn field_block(&mut self, id: u32, ends: bool, block: &[u8]) -> Result<(), Reason> {
        let slot = self.slot_of(id);
        let receiving = slot.map(|slot| self.streams[slot as usize].receiving);
        match (slot, receiving) {
            (Some(slot), Some(Receiving::Head)) => self.response(slot, ends, block)?,
            (Some(slot), Some(Receiving::Body)) => self.trailers(slot, ends, block)?,
            (slot, _) => {
                self.decoder
                    .decode(block, |_, _| {})
                    .map_err(|_| Reason::Compression)?;
                if let Some(slot) = slot {
                    self.stream_error(slot, Reason::StreamClosed);
                }
            }
        }
        self.decoder.trim(SCRATCH_KEEP);
        Ok(())
    }

    fn response(&mut self, slot: u32, ends: bool, block: &[u8]) -> Result<(), Reason> {
        let stream = &mut self.streams[slot as usize];
        let expect = stream.expect;
        let head = &mut stream.head;
        head.clear(Status::OK);
        let mut status = None;
        let mut length = None;
        let (mut size, mut count) = (0, 0);
        let mut malformed = false;
        self.decoder
            .decode_forms(block, |name, value, form| {
                if malformed {
                    return;
                }
                size += name.len() + value.len() + 32;
                malformed = size > expect.max_head;
                if name.first() == Some(&b':') {
                    malformed |= name != b":status" || status.is_some() || count > 0;
                    status = parse_status(value);
                    malformed |= status.is_none();
                    return;
                }
                count += 1;
                malformed |= count > expect.max_fields
                    || !head::token(name)
                    || !head::clean(Wire::H2, value)
                    || head::connection_specific(name, value);
                if malformed {
                    return;
                }
                let tag = Known::from_lowercase(name);
                if tag == Known::ContentLength {
                    let stated = parse_length(value);
                    malformed = stated.is_none() || length.is_some_and(|n| Some(n) != stated);
                    length = stated;
                } else {
                    malformed = framing_alias(name);
                }
                head.fields.push_lowercase(name, tag, value, true);
                if matches!(form, Form::NeverIndexed) {
                    head.fields.guard_last();
                }
            })
            .map_err(|_| Reason::Compression)?;
        let status = status.filter(|&status| !malformed && status != Status::SWITCHING_PROTOCOLS);
        let interim = status.is_some_and(|status| status.code() < 200);
        let Some(status) = status.filter(|_| !(interim && ends)) else {
            self.stream_error(slot, Reason::Protocol);
            return Ok(());
        };
        head.status = status;
        if interim {
            if expect.early_hints
                && status == Status::EARLY_HINTS
                && stream.hints.len() <= usize::from(interim::MAX)
            {
                let hint = std::mem::replace(head, ResponseHead::new(Status::OK));
                stream.hints.push_back(hint);
                stream.wake();
            }
            return Ok(());
        }
        let length = length.filter(|_| !expect.head_only && status.has_body());
        if ends && length.is_some_and(|length| length > 0) {
            self.stream_error(slot, Reason::Protocol);
            return Ok(());
        }
        stream.length = length;
        stream.remaining = length;
        stream.receiving = Receiving::Body;
        stream.wake();
        if ends {
            self.end(slot);
        }
        Ok(())
    }

    fn trailers(&mut self, slot: u32, ends: bool, block: &[u8]) -> Result<(), Reason> {
        let stream = &mut self.streams[slot as usize];
        let limits = Limits {
            fields: stream.expect.max_fields,
            size: stream.expect.max_head,
        };
        let mut trailers = Trailers::new(Wire::H2, limits);
        self.decoder
            .decode_forms(block, |name, value, form| {
                trailers.field(name, value, matches!(form, Form::NeverIndexed));
            })
            .map_err(|_| Reason::Compression)?;
        let whole = stream.remaining.unwrap_or(0) == 0;
        match trailers.finish().filter(|_| ends && whole) {
            Some(fields) => {
                stream.trailers = fields;
                self.end(slot);
            }
            None => self.stream_error(slot, Reason::Protocol),
        }
        Ok(())
    }

    fn rst_stream(&mut self, head: Head, payload: &[u8]) -> Result<(), Reason> {
        let slot = self.addressed(head.stream)?;
        if payload.len() != 4 {
            return Err(Reason::FrameSize);
        }
        if let Some(slot) = slot {
            let code = frame::u32_at(payload);
            let before = self.streams[slot as usize].receiving == Receiving::Head;
            self.break_off(
                slot,
                match before && code == Reason::RefusedStream as u32 {
                    true => Broken::Unprocessed,
                    false => Broken::Reset(code),
                },
            );
        }
        Ok(())
    }

    fn settings(&mut self, head: Head, payload: &[u8]) -> Result<(), Reason> {
        if head.stream != 0 {
            return Err(Reason::Protocol);
        }
        if head.has(frame::ACK) {
            return match payload.len() {
                0 => Ok(()),
                _ => Err(Reason::FrameSize),
            };
        }
        if !payload.len().is_multiple_of(6) {
            return Err(Reason::FrameSize);
        }
        for setting in payload.as_chunks::<6>().0 {
            let id = u16::from_be_bytes([setting[0], setting[1]]);
            let value = frame::u32_at(&setting[2..]);
            match id {
                frame::SETTINGS_HEADER_TABLE_SIZE => self.encoder.set_limit(value),
                frame::SETTINGS_ENABLE_PUSH if value != 0 => return Err(Reason::Protocol),
                frame::SETTINGS_MAX_CONCURRENT_STREAMS => self.max_streams = value as usize,
                frame::SETTINGS_INITIAL_WINDOW_SIZE => self.set_peer_window(value.into())?,
                frame::SETTINGS_MAX_FRAME_SIZE
                    if !(frame::MAX_FRAME as u32..1 << 24).contains(&value) =>
                {
                    return Err(Reason::Protocol);
                }
                _ => {}
            }
        }
        frame::put_settings_ack(&mut self.out.buf);
        if self.phase == Phase::Starting {
            self.phase = Phase::Open;
            if let Some(starter) = self.starter.take() {
                starter.wake();
            }
        }
        self.changed.notify_waiters();
        Ok(())
    }

    fn resize(&mut self) {
        let window = self.crowd.window();
        if window == self.window {
            return;
        }
        let setting = (frame::SETTINGS_INITIAL_WINDOW_SIZE, window);
        frame::put_settings(&mut self.out.buf, &[setting]);
        self.window = window;
        // What was too little to give back of a large window can be all of a small one.
        for at in 0..self.open.len() {
            self.give_back(self.open[at].1);
        }
    }

    fn give_back(&mut self, slot: u32) {
        let stream = &mut self.streams[slot as usize];
        if stream.receiving == Receiving::Body && stream.recv_unacked >= self.window / 2 {
            frame::put_window_update(&mut self.out.buf, stream.id, stream.recv_unacked);
            stream.recv_window += i64::from(stream.recv_unacked);
            stream.recv_unacked = 0;
        }
    }

    fn set_peer_window(&mut self, value: i64) -> Result<(), Reason> {
        if value > MAX_WINDOW {
            return Err(Reason::FlowControl);
        }
        let delta = value - self.peer_window;
        self.peer_window = value;
        for &(_, slot) in &self.open {
            let stream = &mut self.streams[slot as usize];
            stream.send_window += delta;
            if stream.send_window > MAX_WINDOW {
                return Err(Reason::FlowControl);
            }
            if delta > 0 {
                stream.wake();
            }
        }
        Ok(())
    }

    fn ping(&mut self, head: Head, payload: &[u8]) -> Result<(), Reason> {
        if head.stream != 0 {
            return Err(Reason::Protocol);
        }
        let opaque: &[u8; 8] = payload.try_into().map_err(|_| Reason::FrameSize)?;
        if !head.has(frame::ACK) {
            frame::put_ping(&mut self.out.buf, frame::ACK, opaque);
        }
        Ok(())
    }

    fn goaway(&mut self, head: Head, payload: &[u8]) -> Result<(), Reason> {
        if head.stream != 0 {
            return Err(Reason::Protocol);
        }
        if payload.len() < 8 {
            return Err(Reason::FrameSize);
        }
        let last = frame::u32_at(payload) & frame::MAX_STREAM_ID;
        while let Some(&(id, slot)) = self.open.last()
            && id > last
        {
            self.break_off(slot, Broken::Unprocessed);
        }
        self.leave();
        Ok(())
    }

    fn window_update(&mut self, head: Head, payload: &[u8]) -> Result<(), Reason> {
        if payload.len() != 4 {
            return Err(Reason::FrameSize);
        }
        let increment = i64::from(frame::u32_at(payload) & frame::MAX_STREAM_ID);
        if head.stream == 0 {
            self.send_window += increment;
            if increment == 0 {
                return Err(Reason::Protocol);
            }
            if self.send_window > MAX_WINDOW {
                return Err(Reason::FlowControl);
            }
            self.grant();
            return Ok(());
        }
        let Some(slot) = self.addressed(head.stream)? else {
            return Ok(());
        };
        let stream = &mut self.streams[slot as usize];
        stream.send_window += increment;
        if increment == 0 {
            self.stream_error(slot, Reason::Protocol);
        } else if stream.send_window > MAX_WINDOW {
            self.stream_error(slot, Reason::FlowControl);
        } else {
            stream.wake();
        }
        Ok(())
    }

    fn end(&mut self, slot: u32) {
        let stream = &mut self.streams[slot as usize];
        stream.receiving = Receiving::Ended;
        stream.wake();
        if stream.send_end {
            self.forget(slot);
        }
    }

    // A reset after the whole response only stops the request (RFC 9113 section 8.1).
    fn break_off(&mut self, slot: u32, broken: Broken) {
        let stream = &mut self.streams[slot as usize];
        if stream.receiving != Receiving::Ended {
            stream.receiving = Receiving::Broken(broken);
        }
        stream.wake();
        self.forget(slot);
    }

    fn stream_error(&mut self, slot: u32, reason: Reason) {
        let id = self.streams[slot as usize].id;
        frame::put_rst_stream(&mut self.out.buf, id, reason);
        self.break_off(slot, Broken::Malformed);
    }

    fn forget(&mut self, slot: u32) {
        let stream = &mut self.streams[slot as usize];
        let id = std::mem::take(&mut stream.id);
        if std::mem::take(&mut stream.queued) {
            self.waiting.retain(|&waiting| waiting != slot);
        }
        if let Ok(at) = self.open.binary_search_by_key(&id, |&(id, _)| id) {
            self.open.remove(at);
        }
        self.grant();
        self.changed.notify_one();
    }

    pub fn open(
        &mut self,
        https: bool,
        lines: &[u8],
        ends: bool,
        expect: Expect,
        blank: ResponseHead,
    ) -> u32 {
        let id = self.next_id;
        self.next_id += 2;
        if self.next_id > frame::MAX_STREAM_ID {
            self.leave();
        }
        self.crowd.enter();
        self.resize();
        let out = &mut self.out.buf;
        let start = out.len();
        out.extend_from_slice(&[0; frame::HEADER_LEN]);
        self.encoder.begin(out);
        out.push(0x80 | if https { 7 } else { 6 });
        for (name, value, guarded) in self::lines(lines) {
            match (name, value) {
                _ if guarded => self.encoder.sensitive(out, name, value),
                (b":method", b"GET") => out.push(0x82),
                (b":method", b"POST") => out.push(0x83),
                // Credentials are for one client: no table holds them (RFC 7541 section 7.1.3).
                (b"authorization" | b"cookie" | b"proxy-authorization", _) => {
                    self.encoder.sensitive(out, name, value)
                }
                _ => self.encoder.field(out, name, value),
            }
        }
        frame::finish_headers(out, start, id, ends);
        let stream = Stream {
            id,
            waker: None,
            expect,
            receiving: Receiving::Head,
            head: blank,
            hints: VecDeque::new(),
            length: None,
            remaining: None,
            recv: Inbox::default(),
            recv_window: STREAM_WINDOW.into(),
            recv_unacked: 0,
            lent: 0,
            trailers: None,
            send_window: self.peer_window,
            send_end: ends,
            queued: false,
        };
        let slot = match self.free.pop() {
            Some(slot) => {
                self.streams[slot as usize] = stream;
                slot
            }
            None => {
                self.streams.push(stream);
                self.streams.len() as u32 - 1
            }
        };
        self.open.push((id, slot));
        slot
    }

    pub fn poll_head(&mut self, slot: u32, waker: &Waker) -> Poll<Result<Answer, Broken>> {
        let stream = &mut self.streams[slot as usize];
        if let Some(head) = stream.hints.pop_front() {
            return Poll::Ready(Ok(Answer::EarlyHints(head)));
        }
        match stream.receiving {
            Receiving::Head => {
                stream.park(waker);
                Poll::Pending
            }
            Receiving::Broken(broken) => Poll::Ready(Err(broken)),
            Receiving::Body | Receiving::Ended => {
                let head = std::mem::replace(&mut stream.head, ResponseHead::new(Status::OK));
                let length = stream.length;
                Poll::Ready(Ok(Answer::Final { head, length }))
            }
        }
    }

    pub fn poll_data(&mut self, slot: u32, waker: &Waker) -> Poll<Result<Option<Bytes>, Broken>> {
        let stream = &mut self.streams[slot as usize];
        // The client has taken the piece before this one.
        stream.recv_unacked += std::mem::take(&mut stream.lent);
        self.give_back(slot);
        let stream = &mut self.streams[slot as usize];
        let Some(piece) = stream.recv.pop() else {
            return match stream.receiving {
                Receiving::Ended => Poll::Ready(Ok(None)),
                Receiving::Broken(broken) => Poll::Ready(Err(broken)),
                Receiving::Head | Receiving::Body => {
                    stream.park(waker);
                    Poll::Pending
                }
            };
        };
        stream.lent = piece.len() as u32;
        Poll::Ready(Ok(Some(piece)))
    }

    pub fn at_end(&self, slot: u32) -> bool {
        let stream = &self.streams[slot as usize];
        stream.receiving == Receiving::Ended && stream.recv.is_empty() && stream.trailers.is_none()
    }

    pub fn take_trailers(&mut self, slot: u32) -> Option<Box<Fields>> {
        self.streams[slot as usize].trailers.take()
    }

    fn has_capacity(&self) -> bool {
        self.send_window > 0 && self.out.len() < OUT_HIGH
    }

    fn grant(&mut self) {
        if self.has_capacity()
            && let Some(slot) = self.waiting.pop_front()
        {
            let stream = &mut self.streams[slot as usize];
            stream.queued = false;
            stream.wake();
        }
    }

    pub fn poll_send(&mut self, slot: u32, data: &mut Bytes, waker: &Waker) -> Poll<bool> {
        let stream = &mut self.streams[slot as usize];
        if stream.id == 0 {
            return Poll::Ready(false);
        }
        if std::mem::take(&mut stream.queued) {
            self.waiting.retain(|&waiting| waiting != slot);
        }
        while !data.is_empty() {
            let room = stream.send_window.min(self.send_window);
            if room <= 0 || self.out.len() >= OUT_HIGH {
                break;
            }
            let n = data.len().min(frame::MAX_FRAME).min(room as usize);
            self.out.data(stream.id, data.split_to(n), false);
            stream.send_window -= n as i64;
            self.send_window -= n as i64;
        }
        let done = data.is_empty();
        if !done {
            stream.park(waker);
            if stream.send_window > 0 {
                stream.queued = true;
                self.waiting.push_back(slot);
            }
        }
        self.grant();
        match done {
            true => Poll::Ready(true),
            false => Poll::Pending,
        }
    }

    pub fn finish(&mut self, slot: u32, trailers: Option<&Fields>) {
        let stream = &mut self.streams[slot as usize];
        if stream.id == 0 {
            return;
        }
        stream.send_end = true;
        let (id, ended) = (stream.id, stream.receiving == Receiving::Ended);
        match trailers {
            Some(trailers) => put_trailers(&mut self.encoder, &mut self.out, id, trailers),
            None => self.out.data(id, Bytes::new(), true),
        }
        if ended {
            self.forget(slot);
        }
    }

    pub fn cancel(&mut self, slot: u32) {
        let id = self.streams[slot as usize].id;
        if id != 0 {
            frame::put_rst_stream(&mut self.out.buf, id, Reason::Cancel);
            self.streams[slot as usize].receiving = Receiving::Broken(Broken::Lost);
            self.break_off(slot, Broken::Lost);
        }
    }

    pub fn release(&mut self, slot: u32) {
        self.cancel(slot);
        let stream = &mut self.streams[slot as usize];
        stream.waker = None;
        stream.recv.clear();
        stream.hints = VecDeque::new();
        stream.head = ResponseHead::new(Status::OK);
        stream.trailers = None;
        self.crowd.leave();
        self.free.push(slot);
    }
}

fn parse_status(value: &[u8]) -> Option<Status> {
    let digits: &[u8; 3] = value.try_into().ok()?;
    let digit = |b: u8| b.is_ascii_digit().then(|| u16::from(b - b'0'));
    let [a, b, c] = *digits;
    Status::new(digit(a)? * 100 + digit(b)? * 10 + digit(c)?)
}

const LINE_HEAD: usize = 9;

pub(crate) fn put_line(
    out: &mut Vec<u8>,
    name: &[u8],
    guarded: bool,
    write: impl FnOnce(&mut Vec<u8>),
) {
    let start = out.len();
    out.extend_from_slice(&[0; LINE_HEAD]);
    out[start + 8] = guarded.into();
    out.extend_from_slice(name);
    let value = out.len();
    write(out);
    let len = (out.len() - value) as u32;
    out[start..start + 4].copy_from_slice(&(name.len() as u32).to_le_bytes());
    out[start + 4..start + 8].copy_from_slice(&len.to_le_bytes());
}

pub(crate) fn lines(mut lines: &[u8]) -> impl Iterator<Item = (&[u8], &[u8], bool)> {
    std::iter::from_fn(move || {
        let (lens, rest) = lines.split_first_chunk::<LINE_HEAD>()?;
        let len = |at: usize| {
            let bytes = [lens[at], lens[at + 1], lens[at + 2], lens[at + 3]];
            u32::from_le_bytes(bytes) as usize
        };
        let (name, rest) = rest.split_at(len(0));
        let (value, rest) = rest.split_at(len(4));
        lines = rest;
        Some((name, value, lens[8] != 0))
    })
}

#[cfg(any(test, feature = "internals"))]
pub(super) mod harness;

#[cfg(test)]
mod tests;
