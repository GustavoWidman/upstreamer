use super::{Calls, Gone, Shared, Turn};
use bytes::{Buf, Bytes};
use quinn_proto::{
    ConnectionError, ConnectionHandle, ConnectionStats, Dir, Event, FinishError, ReadError,
    StreamEvent, StreamId, VarInt, WriteError,
};
use rustc_hash::FxHashMap;
use std::cell::{Cell, RefCell};
use std::future::poll_fn;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker, ready};
use std::time::{Duration, Instant};

pub(super) struct Conn {
    calls: Rc<Calls>,
    pub handle: ConnectionHandle,
    pub queued: Cell<bool>,
    holders: Cell<usize>,
    pub state: RefCell<State>,
}

pub(super) struct State {
    pub proto: quinn_proto::Connection,
    pub timeout: Option<Instant>,
    error: Option<ConnectionError>,
    connected: bool,
    handshake: Option<Waker>,
    accept_bi: Option<Waker>,
    /// The one task that reads the client's unidirectional streams, and whether one of them opened
    /// or has more to read since that task last asked.
    unidirectional: Option<Waker>,
    unidirectional_news: bool,
    open_uni: Option<Waker>,
    delivered: Option<Waker>,
    own_streams: usize,
    /// The bytes that may still pass a longer answer.
    by_length: u64,
    readers: Waiting,
    writers: Waiting,
    /// The bytes of answers that quinn has until the client acknowledges them.
    held: Arc<AtomicUsize>,
    /// The answers that wait for room to hand quinn more, in the order they get it.
    line: Vec<InLine>,
}

/// What quinn may hold of the longest answers past the congestion window, so that it has
/// something to send whenever the window opens. Each shorter length may take as much again, and
/// so finds room however much the longer ones have taken.
pub(super) const ROOM: usize = 128 << 10;
/// An answer that got room hands over this much, and then the next one in line has its turn.
pub(super) const PIECE: usize = 64 << 10;
/// What quinn may hold for all connections of a core. The less of it is left, the less each of
/// them gets past one piece for each length, so few clients fill their windows, and many share.
pub(super) const SHARED: usize = 48 << 20;

thread_local! {
    /// The bytes of answers that quinn has for the connections of this core.
    pub(super) static HELD: Cell<usize> = const { Cell::new(0) };
}

struct InLine {
    place: i32,
    id: StreamId,
    waker: Waker,
}

/// What quinn took of an answer at once. It counts as held until the client has acknowledged it.
struct Piece {
    bytes: Bytes,
    taken: Arc<AtomicUsize>,
    held: Arc<AtomicUsize>,
}

impl AsRef<[u8]> for Piece {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

impl Drop for Piece {
    fn drop(&mut self) {
        let taken = self.taken.load(Ordering::Relaxed);
        self.held.fetch_sub(taken, Ordering::Relaxed);
        let _ = HELD.try_with(|all| all.set(all.get() - taken));
    }
}

/// quinn sends a packet of each stream in turn, and the streams of a higher priority before all
/// others. Answers go by their length, so that no short one waits for the long ones. So that
/// these keep moving too, at most this many bytes pass them before the connection has no answer
/// left to send. Past it all go in turn.
const BY_LENGTH: u64 = 16 << 20;
/// The priority of an answer of 1 MiB and more.
const LONGEST: i32 = -11;
/// An answer of unknown length counts as one this long at first, and as one of the longest once
/// it has sent as much.
const UNKNOWN: usize = 16 << 10;

/// One priority for each power of two, from 1 KiB.
fn priority(length: u64) -> i32 {
    let doublings = (length >> 10).checked_ilog2();
    doublings.map_or(0, |n| -(n as i32) - 1).max(LONGEST)
}

/// The tasks that wait for a stream. Most connections have one stream at a time, which needs no
/// table.
#[derive(Default)]
struct Waiting {
    first: Option<(StreamId, Waker)>,
    others: FxHashMap<StreamId, Waker>,
}

impl Waiting {
    fn insert(&mut self, id: StreamId, waker: &Waker) {
        match &mut self.first {
            Some((first, waiting)) if *first == id => waiting.clone_from(waker),
            None if !self.others.contains_key(&id) => self.first = Some((id, waker.clone())),
            _ => {
                let waiting = self.others.entry(id);
                let waiting = waiting.or_insert_with(|| waker.clone());
                waiting.clone_from(waker);
            }
        }
    }

    fn remove(&mut self, id: StreamId) -> Option<Waker> {
        match self.first.take_if(|(first, _)| *first == id) {
            Some((_, waker)) => Some(waker),
            None => self.others.remove(&id),
        }
    }

    fn drain(&mut self) -> impl Iterator<Item = Waker> {
        let first = self.first.take().map(|(_, waker)| waker);
        first
            .into_iter()
            .chain(self.others.drain().map(|(_, waker)| waker))
    }
}

impl State {
    fn end(&mut self, error: ConnectionError) -> Vec<Waker> {
        self.error.get_or_insert(error);
        let waiting = [
            &mut self.handshake,
            &mut self.accept_bi,
            &mut self.unidirectional,
            &mut self.open_uni,
            &mut self.delivered,
        ];
        let line = self.line.drain(..).map(|next| next.waker);
        let streams = self.readers.drain().chain(self.writers.drain()).chain(line);
        waiting
            .into_iter()
            .filter_map(Option::take)
            .chain(streams)
            .collect()
    }

    fn news(&mut self) -> Option<Waker> {
        self.unidirectional_news = true;
        self.unidirectional.take()
    }

    fn has_room(&self, place: i32) -> bool {
        let lengths = (place - LONGEST + 1) as usize;
        let window = self.proto.congestion_state().window() as usize;
        let share = 4 * SHARED.saturating_sub(HELD.get());
        let held = self.held.load(Ordering::Relaxed);
        held < (window + lengths * ROOM).min(share + lengths * PIECE)
    }

    fn undelivered(&mut self) -> bool {
        self.error.is_none() && self.proto.streams().send_streams() > self.own_streams
    }
}

fn wait<T>(slot: &mut Option<Waker>, cx: &Context) -> Poll<T> {
    match slot {
        Some(waker) => waker.clone_from(cx.waker()),
        None => *slot = Some(cx.waker().clone()),
    }
    Poll::Pending
}

impl Conn {
    pub fn queue(&self) {
        if !self.queued.replace(true) {
            let turn = Turn::Connection(self.handle);
            self.calls.queue.borrow_mut().push_back(turn);
        }
    }

    pub fn queue_first(&self) {
        if !self.queued.replace(true) {
            let turn = Turn::Connection(self.handle);
            self.calls.queue.borrow_mut().push_front(turn);
        }
    }

    fn wake(&self) {
        self.queue();
        self.calls.wake();
    }

    pub fn close(&self, code: VarInt, reason: Bytes) {
        let waiting = {
            let mut state = self.state.borrow_mut();
            state.proto.close(Instant::now(), code, reason);
            state.end(ConnectionError::LocallyClosed)
        };
        waiting.into_iter().for_each(Waker::wake);
        self.wake();
    }

    pub fn abandon(&self) {
        let waiting = self.state.borrow_mut().end(ConnectionError::LocallyClosed);
        waiting.into_iter().for_each(Waker::wake);
    }

    pub fn dispatch(&self) -> bool {
        let mut woken = false;
        let mut state = self.state.borrow_mut();
        let state = &mut *state;
        while let Some(event) = state.proto.poll() {
            let waiting = match event {
                Event::Connected => {
                    state.connected = true;
                    state.handshake.take()
                }
                Event::ConnectionLost { reason } => {
                    let waiting = state.end(reason);
                    woken |= !waiting.is_empty();
                    waiting.into_iter().for_each(Waker::wake);
                    None
                }
                Event::Stream(StreamEvent::Opened { dir: Dir::Bi }) => state.accept_bi.take(),
                Event::Stream(StreamEvent::Opened { dir: Dir::Uni }) => state.news(),
                Event::Stream(StreamEvent::Available { dir: Dir::Uni }) => state.open_uni.take(),
                Event::Stream(StreamEvent::Readable { id }) => match id.dir() {
                    Dir::Uni => state.news(),
                    Dir::Bi => state.readers.remove(id),
                },
                Event::Stream(StreamEvent::Writable { id } | StreamEvent::Stopped { id, .. }) => {
                    state.writers.remove(id)
                }
                Event::Stream(StreamEvent::Available { dir: Dir::Bi })
                | Event::Stream(StreamEvent::Finished { .. })
                | Event::HandshakeDataReady
                | Event::DatagramReceived
                | Event::DatagramsUnblocked => None,
            };
            if let Some(waker) = waiting {
                woken = true;
                waker.wake();
            }
        }
        if let Some(next) = state.line.first()
            && state.has_room(next.place)
        {
            woken = true;
            next.waker.wake_by_ref();
        }
        if state.delivered.is_some() && !state.undelivered() {
            woken = true;
            state.delivered.take().into_iter().for_each(Waker::wake);
        }
        woken
    }
}

pub(crate) struct Connection(Rc<Conn>);

impl Clone for Connection {
    fn clone(&self) -> Self {
        self.0.holders.set(self.0.holders.get() + 1);
        Connection(self.0.clone())
    }
}

impl Drop for Connection {
    fn drop(&mut self) {
        let left = self.0.holders.get() - 1;
        self.0.holders.set(left);
        if left == 0 && !self.is_closed() {
            self.0.close(VarInt::from_u32(0), Bytes::new());
        }
    }
}

impl Connection {
    pub(super) fn new(
        endpoint: &Shared,
        handle: ConnectionHandle,
        proto: quinn_proto::Connection,
    ) -> Connection {
        let conn = Rc::new(Conn {
            calls: endpoint.calls.clone(),
            handle,
            queued: Cell::new(false),
            holders: Cell::new(1),
            state: RefCell::new(State {
                proto,
                timeout: None,
                error: None,
                connected: false,
                handshake: None,
                accept_bi: None,
                unidirectional: None,
                unidirectional_news: true,
                open_uni: None,
                delivered: None,
                own_streams: 0,
                by_length: BY_LENGTH,
                readers: Waiting::default(),
                writers: Waiting::default(),
                held: Arc::default(),
                line: Vec::new(),
            }),
        });
        endpoint.state.borrow_mut().conns.insert(&conn);
        conn.wake();
        Connection(conn)
    }

    pub(super) async fn connected(&self) -> Result<(), ConnectionError> {
        poll_fn(|cx| {
            let mut state = self.0.state.borrow_mut();
            if let Some(error) = &state.error {
                return Poll::Ready(Err(error.clone()));
            }
            if state.connected {
                return Poll::Ready(Ok(()));
            }
            wait(&mut state.handshake, cx)
        })
        .await
    }

    #[cfg(test)]
    pub(super) fn held(&self) -> usize {
        self.0.state.borrow().held.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    pub(super) fn handle(&self) -> ConnectionHandle {
        self.0.handle
    }

    pub(crate) fn rtt(&self) -> Duration {
        self.0.state.borrow().proto.rtt()
    }

    pub(crate) fn stats(&self) -> ConnectionStats {
        self.0.state.borrow().proto.stats()
    }

    pub(crate) async fn delivered(&self) {
        poll_fn(|cx| {
            let mut state = self.0.state.borrow_mut();
            if !state.undelivered() {
                return Poll::Ready(());
            }
            wait(&mut state.delivered, cx)
        })
        .await
    }

    pub(crate) fn close(&self, code: VarInt, reason: &[u8]) {
        self.0.close(code, Bytes::copy_from_slice(reason));
    }

    pub(crate) fn is_closed(&self) -> bool {
        let state = self.0.state.borrow();
        state.error.is_some() || state.proto.is_closed()
    }

    pub(crate) async fn open_uni(&self) -> Result<SendStream, Gone> {
        poll_fn(|cx| {
            let mut state = self.0.state.borrow_mut();
            if state.error.is_some() {
                return Poll::Ready(Err(Gone));
            }
            match state.proto.streams().open(Dir::Uni) {
                Some(id) => {
                    state.own_streams += 1;
                    Poll::Ready(Ok(SendStream::new(self, id)))
                }
                None => wait(&mut state.open_uni, cx),
            }
        })
        .await
    }

    /// Lets the client have `count` requests open at once.
    pub(crate) fn allow_requests(&self, count: u32) {
        let mut state = self.0.state.borrow_mut();
        state
            .proto
            .set_max_concurrent_streams(Dir::Bi, count.into());
        drop(state);
        self.0.wake();
    }

    #[cfg(test)]
    pub(super) async fn accept_bi(&self) -> Result<(SendStream, RecvStream), Gone> {
        poll_fn(|cx| self.poll_accept_bi(cx)).await
    }

    #[cfg(test)]
    pub(super) async fn accept_uni(&self) -> Result<RecvStream, Gone> {
        poll_fn(|cx| self.poll_accept_uni(cx)).await
    }

    pub(crate) fn poll_accept_bi(
        &self,
        cx: &Context,
    ) -> Poll<Result<(SendStream, RecvStream), Gone>> {
        let id = ready!(self.poll_accept(Dir::Bi, |state| &mut state.accept_bi, cx))?;
        Poll::Ready(Ok((SendStream::new(self, id), RecvStream::new(self, id))))
    }

    pub(crate) fn poll_accept_uni(&self, cx: &Context) -> Poll<Result<RecvStream, Gone>> {
        let id = ready!(self.poll_accept(Dir::Uni, |state| &mut state.unidirectional, cx))?;
        Poll::Ready(Ok(RecvStream::new(self, id)))
    }

    /// Whether the client opened a unidirectional stream, or one has more to read, since the last
    /// call.
    pub(crate) fn unidirectional_news(&self) -> bool {
        std::mem::take(&mut self.0.state.borrow_mut().unidirectional_news)
    }

    fn poll_accept(
        &self,
        dir: Dir,
        waiting: impl Fn(&mut State) -> &mut Option<Waker>,
        cx: &Context,
    ) -> Poll<Result<StreamId, Gone>> {
        let mut state = self.0.state.borrow_mut();
        if let Some(id) = state.proto.streams().accept(dir) {
            drop(state);
            // The connection may tell the client that it can open another stream.
            self.0.wake();
            return Poll::Ready(Ok(id));
        }
        if state.error.is_some() {
            return Poll::Ready(Err(Gone));
        }
        wait(waiting(&mut state), cx)
    }
}

pub(crate) struct SendStream {
    conn: Connection,
    id: StreamId,
    ended: bool,
    /// What an answer of unknown length may send before it counts as long.
    unknown: usize,
}

impl SendStream {
    fn new(conn: &Connection, id: StreamId) -> SendStream {
        SendStream {
            conn: conn.clone(),
            id,
            ended: false,
            unknown: 0,
        }
    }

    /// Puts an answer with a body of `length` bytes in line with the others.
    pub(crate) fn line_up(&mut self, length: Option<u64>) {
        let mut state = self.conn.0.state.borrow_mut();
        if state.error.is_some() {
            return;
        }
        if state.proto.streams().send_streams() <= state.own_streams + 1 {
            state.by_length = BY_LENGTH;
        }
        let expected = length.unwrap_or(UNKNOWN as u64);
        let mut place = LONGEST;
        if let Some(left) = state.by_length.checked_sub(expected) {
            place = priority(expected);
            if place > LONGEST {
                state.by_length = left;
            }
        }
        // The stream is gone if it was reset, and has no line to stand in.
        let _ = state.proto.send_stream(self.id).set_priority(place);
        if length.is_none() {
            self.unknown = UNKNOWN;
        }
    }

    #[cfg(test)]
    pub(crate) fn place(&self) -> i32 {
        let mut state = self.conn.0.state.borrow_mut();
        state.proto.send_stream(self.id).priority().unwrap()
    }

    pub(crate) fn given_up(&self) -> impl Future<Output = ()> + use<> {
        let (conn, id) = (self.conn.clone(), self.id);
        poll_fn(move |cx| {
            let mut state = conn.0.state.borrow_mut();
            if state.error.is_some() || !matches!(state.proto.send_stream(id).stopped(), Ok(None)) {
                return Poll::Ready(());
            }
            state.writers.insert(id, cx.waker());
            Poll::Pending
        })
    }

    async fn write_some(&mut self, bytes: &mut Bytes) -> Result<(), Gone> {
        let conn = &self.conn.0;
        poll_fn(|cx| {
            let mut state = conn.state.borrow_mut();
            if state.error.is_some() {
                return Poll::Ready(Err(Gone));
            }
            let chunks = std::slice::from_mut(bytes);
            let mut stream = state.proto.send_stream(self.id);
            match stream.write_chunks(chunks) {
                Ok(written) => {
                    if self.unknown > 0 {
                        self.unknown = self.unknown.saturating_sub(written.bytes);
                        if self.unknown == 0 {
                            let _ = stream.set_priority(LONGEST);
                        }
                    }
                    Poll::Ready(Ok(()))
                }
                Err(WriteError::Blocked) => {
                    state.writers.insert(self.id, cx.waker());
                    Poll::Pending
                }
                Err(WriteError::Stopped(_) | WriteError::ClosedStream) => Poll::Ready(Err(Gone)),
            }
        })
        .await?;
        conn.wake();
        Ok(())
    }

    async fn room(&mut self) -> Result<(), Gone> {
        poll_fn(|cx| {
            let mut state = self.conn.0.state.borrow_mut();
            if state.error.is_some() {
                return Poll::Ready(Err(Gone));
            }
            let Ok(place) = state.proto.send_stream(self.id).priority() else {
                return Poll::Ready(Err(Gone));
            };
            let at = state.line.iter().position(|next| next.id == self.id);
            let first = state.line.first();
            if first.is_none_or(|next| next.id == self.id || next.place < place)
                && state.has_room(place)
            {
                at.map(|at| state.line.remove(at));
                return Poll::Ready(Ok(()));
            }
            match at {
                Some(at) => state.line[at].waker.clone_from(cx.waker()),
                None => {
                    let at = state.line.partition_point(|next| next.place >= place);
                    let (id, waker) = (self.id, cx.waker().clone());
                    state.line.insert(at, InLine { place, id, waker });
                }
            }
            Poll::Pending
        })
        .await
    }

    /// Hands over the next bytes of an answer as the client takes those before them.
    pub(crate) async fn write(&mut self, mut bytes: Bytes) -> Result<(), Gone> {
        while !bytes.is_empty() {
            self.room().await?;
            let len = bytes.len().min(PIECE);
            let held = self.conn.0.state.borrow().held.clone();
            let taken = Arc::new(AtomicUsize::new(0));
            // The client may allow the stream less than all of it. Only what quinn took counts, so
            // that a stream which its client leaves there takes no room from the others.
            let mut rest = Bytes::from_owner(Piece {
                bytes: bytes.slice(..len),
                taken: taken.clone(),
                held: held.clone(),
            });
            self.write_some(&mut rest).await?;
            let took = len - rest.len();
            taken.store(took, Ordering::Relaxed);
            held.fetch_add(took, Ordering::Relaxed);
            HELD.set(HELD.get() + took);
            bytes.advance(took);
        }
        Ok(())
    }

    /// Hands over all but the last `left` bytes at once, whatever the connection has under way.
    pub(crate) async fn write_until(
        &mut self,
        mut bytes: Bytes,
        left: usize,
    ) -> Result<Bytes, Gone> {
        while bytes.len() > left {
            self.write_some(&mut bytes).await?;
        }
        Ok(bytes)
    }

    pub(crate) fn finish(&mut self) -> Result<(), Gone> {
        let mut state = self.conn.0.state.borrow_mut();
        if state.error.is_some() {
            return Err(Gone);
        }
        let mut stream = state.proto.send_stream(self.id);
        let finished = match stream.finish() {
            Ok(()) => Ok(()),
            // Until it is reset, the stream counts against what the client may open.
            Err(FinishError::Stopped(code)) => stream.reset(code).map_err(|_| Gone),
            Err(FinishError::ClosedStream) => Err(Gone),
        };
        drop(state);
        self.end();
        finished?;
        self.conn.0.wake();
        Ok(())
    }

    pub(crate) fn reset(&mut self, code: VarInt) {
        self.end();
        let mut state = self.conn.0.state.borrow_mut();
        // An error says the stream is finished or reset already.
        let reset = state.proto.send_stream(self.id).reset(code);
        drop(state);
        if reset.is_ok() {
            self.conn.0.wake();
        }
    }

    fn end(&mut self) {
        if !std::mem::replace(&mut self.ended, true) && self.id.dir() == Dir::Uni {
            self.conn.0.state.borrow_mut().own_streams -= 1;
        }
    }
}

impl Drop for SendStream {
    fn drop(&mut self) {
        let mut state = self.conn.0.state.borrow_mut();
        state.writers.remove(self.id);
        let at = state.line.iter().position(|next| next.id == self.id);
        let left = at.map(|at| state.line.remove(at));
        drop(state);
        if left.is_some() {
            self.conn.0.wake();
        }
        if !self.ended {
            let _ = self.finish();
        }
    }
}

pub(crate) struct RecvStream {
    conn: Connection,
    id: StreamId,
    end: Option<End>,
}

#[derive(Clone, Copy)]
enum End {
    Finished,
    Broken,
}

impl RecvStream {
    fn new(conn: &Connection, id: StreamId) -> RecvStream {
        RecvStream {
            conn: conn.clone(),
            id,
            end: None,
        }
    }

    #[cfg(test)]
    pub(super) async fn read(&mut self) -> Result<Option<[Bytes; 2]>, Gone> {
        poll_fn(|cx| self.poll_read(cx)).await
    }

    /// With room past the first chunk the read sees the end of the stream, too, so a message
    /// in one chunk takes one read.
    pub(crate) fn poll_read(&mut self, cx: &Context) -> Poll<Result<Option<[Bytes; 2]>, Gone>> {
        let mut read = [Bytes::new(), Bytes::new()];
        let mut filled = 0;
        let mut state = self.conn.0.state.borrow_mut();
        if self.end.is_none() {
            match state.proto.recv_stream(self.id).read(true) {
                Ok(mut chunks) => {
                    while filled < read.len() && self.end.is_none() {
                        match chunks.next(usize::MAX) {
                            Ok(Some(chunk)) => {
                                read[filled] = chunk.bytes;
                                filled += 1;
                            }
                            Ok(None) => self.end = Some(End::Finished),
                            Err(ReadError::Reset(_)) => self.end = Some(End::Broken),
                            Err(ReadError::Blocked) => break,
                        }
                    }
                    if chunks.finalize().should_transmit() {
                        self.conn.0.wake();
                    }
                }
                Err(_) => self.end = Some(End::Broken),
            }
        }
        match self.end {
            _ if filled > 0 => Poll::Ready(Ok(Some(read))),
            Some(End::Finished) => Poll::Ready(Ok(None)),
            Some(End::Broken) => Poll::Ready(Err(Gone)),
            None if state.error.is_some() => Poll::Ready(Err(Gone)),
            None if self.id.dir() == Dir::Uni => wait(&mut state.unidirectional, cx),
            None => {
                state.readers.insert(self.id, cx.waker());
                Poll::Pending
            }
        }
    }

    pub(crate) fn stop(&mut self, code: VarInt) {
        if self.end.replace(End::Broken).is_some() {
            return;
        }
        let mut state = self.conn.0.state.borrow_mut();
        if state.error.is_some() {
            return;
        }
        // An error says the stream is over already.
        let stopped = state.proto.recv_stream(self.id).stop(code);
        drop(state);
        if stopped.is_ok() {
            self.conn.0.wake();
        }
    }
}

impl Drop for RecvStream {
    fn drop(&mut self) {
        self.conn.0.state.borrow_mut().readers.remove(self.id);
        self.stop(VarInt::from_u32(0));
    }
}
