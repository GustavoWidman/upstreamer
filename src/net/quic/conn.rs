//! A QUIC connection as its tasks hold it, and the connection's streams.
//!
//! Each call works on quinn-proto's connection directly and wakes the endpoint's driver only
//! when it left something to send.

use super::{Calls, Gone, Shared, Turn};
use bytes::Bytes;
use quinn_proto::{
    ConnectionError, ConnectionHandle, ConnectionStats, Dir, Event, FinishError, ReadError,
    StreamEvent, StreamId, VarInt, WriteError,
};
use rustc_hash::FxHashMap;
use std::cell::{Cell, RefCell};
use std::future::poll_fn;
use std::rc::Rc;
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

/// What the driver and the tasks of one connection share.
pub(super) struct Conn {
    calls: Rc<Calls>,
    pub handle: ConnectionHandle,
    /// Whether the driver's queue holds the connection.
    pub queued: Cell<bool>,
    /// How many [`Connection`]s there are. The driver's own hold is not one.
    holders: Cell<usize>,
    pub state: RefCell<State>,
}

pub(super) struct State {
    pub proto: quinn_proto::Connection,
    /// The timeout the driver has the connection down for.
    pub timeout: Option<Instant>,
    /// Why the connection is over.
    error: Option<ConnectionError>,
    connected: bool,
    // One task at a time waits for each of these.
    handshake: Option<Waker>,
    accept_bi: Option<Waker>,
    accept_uni: Option<Waker>,
    open_uni: Option<Waker>,
    delivered: Option<Waker>,
    /// How many streams this side opened and has not ended.
    own_streams: usize,
    readers: FxHashMap<StreamId, Waker>,
    writers: FxHashMap<StreamId, Waker>,
}

impl State {
    /// Leaves the connection over for `error`, unless it is already. Returns the tasks that
    /// wait on it, all of which are to find out.
    fn end(&mut self, error: ConnectionError) -> Vec<Waker> {
        self.error.get_or_insert(error);
        let waiting = [
            &mut self.handshake,
            &mut self.accept_bi,
            &mut self.accept_uni,
            &mut self.open_uni,
            &mut self.delivered,
        ];
        let streams = self.readers.drain().chain(self.writers.drain());
        waiting
            .into_iter()
            .filter_map(Option::take)
            .chain(streams.map(|(_, waker)| waker))
            .collect()
    }

    /// Whether the client has yet to acknowledge some stream up to its end or its reset. One that
    /// this side opened counts only once it has ended.
    fn undelivered(&mut self) -> bool {
        self.error.is_none() && self.proto.streams().send_streams() > self.own_streams
    }
}

/// Keeps the waker of the one task that waits at `slot`.
fn wait<T>(slot: &mut Option<Waker>, cx: &Context) -> Poll<T> {
    match slot {
        Some(waker) => waker.clone_from(cx.waker()),
        None => *slot = Some(cx.waker().clone()),
    }
    Poll::Pending
}

impl Conn {
    /// Puts the connection in the driver's queue.
    pub fn queue(&self) {
        if !self.queued.replace(true) {
            let turn = Turn::Connection(self.handle);
            self.calls.queue.borrow_mut().push_back(turn);
        }
    }

    /// Puts the connection at the head of the driver's queue, unless the queue holds it.
    pub fn queue_first(&self) {
        if !self.queued.replace(true) {
            let turn = Turn::Connection(self.handle);
            self.calls.queue.borrow_mut().push_front(turn);
        }
    }

    /// Has the driver look at the connection, after a task did something to it.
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

    /// Ends the connection for its tasks alone: nothing is sent.
    pub fn abandon(&self) {
        let waiting = self.state.borrow_mut().end(ConnectionError::LocallyClosed);
        waiting.into_iter().for_each(Waker::wake);
    }

    /// Wakes the tasks that wait for what happened on the connection. Returns whether there
    /// were any.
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
                Event::Stream(StreamEvent::Opened { dir: Dir::Uni }) => state.accept_uni.take(),
                Event::Stream(StreamEvent::Available { dir: Dir::Uni }) => state.open_uni.take(),
                Event::Stream(StreamEvent::Readable { id }) => state.readers.remove(&id),
                Event::Stream(StreamEvent::Writable { id } | StreamEvent::Stopped { id, .. }) => {
                    state.writers.remove(&id)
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
        if state.delivered.is_some() && !state.undelivered() {
            woken = true;
            state.delivered.take().into_iter().for_each(Waker::wake);
        }
        woken
    }
}

/// A handle on a connection. Dropping the last one closes the connection, with error code 0
/// and without waiting for what is still to be delivered.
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
    /// The connection quinn-proto accepted under `handle`.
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
                accept_uni: None,
                open_uni: None,
                delivered: None,
                own_streams: 0,
                readers: FxHashMap::default(),
                writers: FxHashMap::default(),
            }),
        });
        endpoint.state.borrow_mut().conns.insert(&conn);
        conn.wake();
        Connection(conn)
    }

    /// Waits for the handshake to complete.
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
    pub(super) fn handle(&self) -> ConnectionHandle {
        self.0.handle
    }

    pub(crate) fn rtt(&self) -> Duration {
        self.0.state.borrow().proto.rtt()
    }

    pub(crate) fn stats(&self) -> ConnectionStats {
        self.0.state.borrow().proto.stats()
    }

    /// Resolves once the client has acknowledged every stream up to its end, or the connection is
    /// over. For one task at a time.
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

    /// Whether the connection is closed: by either side, or by its idle timeout.
    pub(crate) fn is_closed(&self) -> bool {
        let state = self.0.state.borrow();
        state.error.is_some() || state.proto.is_closed()
    }

    /// Opens a unidirectional stream, once the client's limit lets it.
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

    /// The next bidirectional stream the client opens.
    pub(crate) async fn accept_bi(&self) -> Result<(SendStream, RecvStream), Gone> {
        let id = poll_fn(|cx| self.poll_accept(Dir::Bi, |state| &mut state.accept_bi, cx)).await?;
        Ok((SendStream::new(self, id), RecvStream::new(self, id)))
    }

    /// The next unidirectional stream the client opens.
    pub(crate) async fn accept_uni(&self) -> Result<RecvStream, Gone> {
        let id =
            poll_fn(|cx| self.poll_accept(Dir::Uni, |state| &mut state.accept_uni, cx)).await?;
        Ok(RecvStream::new(self, id))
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
            // The client may be told that it can open another stream.
            self.0.wake();
            return Poll::Ready(Ok(id));
        }
        if state.error.is_some() {
            return Poll::Ready(Err(Gone));
        }
        wait(waiting(&mut state), cx)
    }
}

/// The sending side of a stream. Dropping it finishes the stream.
pub(crate) struct SendStream {
    conn: Connection,
    id: StreamId,
    /// Whether the stream is finished or reset, so that its drop has nothing to do.
    ended: bool,
}

impl SendStream {
    fn new(conn: &Connection, id: StreamId) -> SendStream {
        SendStream {
            conn: conn.clone(),
            id,
            ended: false,
        }
    }

    /// Resolves once the client takes no more of the stream (STOP_SENDING), or the connection is
    /// over. For the task that writes the stream: a stream wakes one.
    pub(crate) fn given_up(&self) -> impl Future<Output = ()> + use<> {
        let (conn, id) = (self.conn.clone(), self.id);
        poll_fn(move |cx| {
            let mut state = conn.0.state.borrow_mut();
            if state.error.is_some() || !matches!(state.proto.send_stream(id).stopped(), Ok(None)) {
                return Poll::Ready(());
            }
            let waiting = state.writers.get(&id);
            if !waiting.is_some_and(|waker| waker.will_wake(cx.waker())) {
                state.writers.insert(id, cx.waker().clone());
            }
            Poll::Pending
        })
    }

    /// Writes at least one byte off the front of `bytes`, once flow control lets it.
    async fn write_some(&mut self, bytes: &mut Bytes) -> Result<(), Gone> {
        let conn = &self.conn.0;
        poll_fn(|cx| {
            let mut state = conn.state.borrow_mut();
            if state.error.is_some() {
                return Poll::Ready(Err(Gone));
            }
            let chunks = std::slice::from_mut(bytes);
            match state.proto.send_stream(self.id).write_chunks(chunks) {
                Ok(_) => Poll::Ready(Ok(())),
                Err(WriteError::Blocked) => {
                    state.writers.insert(self.id, cx.waker().clone());
                    Poll::Pending
                }
                Err(WriteError::Stopped(_) | WriteError::ClosedStream) => Poll::Ready(Err(Gone)),
            }
        })
        .await?;
        conn.wake();
        Ok(())
    }

    /// Writes `bytes` until at most `left` of them remain, which are returned.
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

    /// Ends the stream after what was written. A stream the client stopped is reset with the
    /// client's code instead, which is no error.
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

    /// Abandons the stream and what of it is not delivered.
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
        self.conn.0.state.borrow_mut().writers.remove(&self.id);
        if !self.ended {
            // An error says the stream or its connection is over.
            let _ = self.finish();
        }
    }
}

/// The receiving side of a stream. Dropping it before its end stops the stream.
pub(crate) struct RecvStream {
    conn: Connection,
    id: StreamId,
    end: Option<End>,
}

/// How a stream ended for its reader.
#[derive(Clone, Copy)]
enum End {
    /// All of it was read.
    Finished,
    /// The client reset it, or this side stopped it.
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

    /// Up to two chunks in order, once any arrive. The second may be empty. Returns `None` at
    /// the end of the stream.
    ///
    /// With room past the first chunk the read sees the end of the stream, too, so a message
    /// in one chunk takes one read.
    pub(crate) async fn read(&mut self) -> Result<Option<[Bytes; 2]>, Gone> {
        poll_fn(|cx| self.poll_read(cx)).await
    }

    fn poll_read(&mut self, cx: &Context) -> Poll<Result<Option<[Bytes; 2]>, Gone>> {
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
            None => {
                state.readers.insert(self.id, cx.waker().clone());
                Poll::Pending
            }
        }
    }

    /// Asks the client to send no more and gives up what has arrived unread.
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
        self.conn.0.state.borrow_mut().readers.remove(&self.id);
        self.stop(VarInt::from_u32(0));
    }
}
