mod client;
mod engine;
mod frame;
mod hpack;
mod inbox;
mod origin;
mod task;
mod wake;

#[cfg(test)]
pub(crate) use client::lines;
pub(crate) use client::{Answer, Broken, Crowd, Expect, put_line};
pub(crate) use origin::{Connection, OriginStream};
pub(crate) use task::trim as trim_tasks;

#[cfg(test)]
mod tests;

use super::InProgress;
use crate::body::{Body, RequestBody};
use crate::exchange::{ConnInfo, Exchange};
use crate::interim::Interim;
use crate::log::debug;
use crate::msg::{Fields, Known, Method, ResponseHead, Status};
use crate::net::Transport;
use crate::net::buf::SMALL;
use crate::pipeline::{self, Response};
use crate::proxy::http2::alongside;
use crate::proxy::timer::Deadline;
use crate::runtime::{Core, CoreSnapshot};
use bytes::{Buf, Bytes, BytesMut};
use engine::{Begin, Engine, Event, OUT_HIGH, Opened, SHARE_MIN, Step};
use frame::{MAX_FRAME, Reason};
use smallvec::SmallVec;
use std::cell::RefCell;
use std::future::{Future, poll_fn};
use std::io;
use std::pin::{Pin, pin};
use std::rc::Rc;
use std::sync::Arc;
use std::task::{Context, Poll, Waker, ready};
use std::time::Duration;
use task::Task;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::Instant;
use wake::Ready;

const MIN_READ: usize = 4096;
const READS: usize = 16;
const TURNS: usize = 16;
/// The requests a connection starts before the others on its core have a turn.
const STARTS: usize = 16;
const SHUTDOWN_WAIT: Duration = Duration::from_secs(1);
/// How long a closing connection waits for the client to close its side, and how much it
/// reads meanwhile. Closing with input unread resets the connection, which can discard the
/// last frames on their way to the client.
const LINGER: Duration = Duration::from_secs(1);
const LINGER_BYTES: usize = 64 * 1024;

pub(crate) struct Conn {
    engine: RefCell<Engine>,
    ready: Arc<Ready>,
}

pub(crate) async fn serve(core: Rc<Core>, io: Transport, info: ConnInfo) {
    let server = core.snapshot().plan.server.clone();
    let ready = Ready::new(Engine::slots(server.max_streams));
    let conn = Conn {
        engine: RefCell::new(Engine::new(
            ready.clone(),
            server.max_streams,
            server.max_header_fields,
            core.clock.unix.get(),
        )),
        ready,
    };
    let mut driver = Driver {
        core: &core,
        conn: &conn,
        info,
        io,
        rx: None,
        arrived: Vec::new(),
        tasks: Vec::new(),
        wakers: Vec::new(),
        cancelled: Vec::new(),
        watch: Deadline::default(),
        header_timeout: server.header_timeout,
        keep_alive: server.keep_alive,
        started: Instant::now(),
        block_since: None,
        idle_since: None,
        unwritten_since: None,
        shutdown_at: None,
        shutting_down: false,
        served: false,
        wrote: false,
        unsent_bound: false,
    };
    let mut drain = pin!(core.until_drain());
    let end = poll_fn(|cx| driver.poll(cx, drain.as_mut())).await;
    driver.close(end).await;
}

enum End {
    Done,
    Failed(Reason),
    Gone,
}

struct Driver<'a> {
    core: &'a Core,
    conn: &'a Conn,
    info: ConnInfo,
    io: Transport,
    rx: Option<BytesMut>,
    arrived: Vec<Arrived>,
    tasks: Vec<Option<Task<'a>>>,
    wakers: Vec<Waker>,
    cancelled: Vec<u32>,
    watch: Deadline,
    header_timeout: Duration,
    keep_alive: Duration,
    started: Instant,
    block_since: Option<Instant>,
    idle_since: Option<Instant>,
    unwritten_since: Option<Instant>,
    shutdown_at: Option<Instant>,
    shutting_down: bool,
    served: bool,
    wrote: bool,
    unsent_bound: bool,
}

struct Arrived {
    slot: u32,
    begin: Begin,
    snap: Rc<CoreSnapshot>,
    ex: Box<Exchange>,
}

impl<'a> Driver<'a> {
    fn poll(
        &mut self,
        cx: &mut Context<'_>,
        mut drain: Pin<&mut impl Future<Output = ()>>,
    ) -> Poll<End> {
        let conn = self.conn;
        conn.ready.listen(cx.waker());
        conn.engine.borrow_mut().set_now(self.core.clock.unix.get());
        for _ in 0..TURNS {
            let mut reads = 0;
            let congested = loop {
                if let Err(reason) = self.frames() {
                    return Poll::Ready(End::Failed(reason));
                }
                if conn.engine.borrow().congested() {
                    break true;
                }
                if reads == READS {
                    break false;
                }
                match self.read(cx) {
                    Poll::Ready(Ok(0)) | Poll::Ready(Err(_)) => return Poll::Ready(End::Gone),
                    Poll::Ready(Ok(_)) => reads += 1,
                    Poll::Pending => break false,
                }
            };
            self.start_arrived();
            conn.ready.take(|slot| self.resume(slot));
            if conn.engine.borrow().in_turn() {
                self.take_turns();
            }
            match self.flush(cx) {
                Poll::Ready(Ok(())) => self.unwritten_since = None,
                Poll::Ready(Err(_)) => return Poll::Ready(End::Gone),
                Poll::Pending if self.wrote || self.unwritten_since.is_none() => {
                    self.unwritten_since = Some(Instant::now());
                }
                Poll::Pending => {}
            }
            if std::mem::take(&mut self.wrote) {
                conn.engine.borrow_mut().written();
            }
            if !self.arrived.is_empty() {
                let _ = pin!(tokio::task::yield_now()).poll(cx);
                return Poll::Pending;
            }
            let room = congested && !conn.engine.borrow().congested();
            if reads == READS || room || conn.ready.any() {
                continue;
            }
            self.settle();
            if conn.engine.borrow().finished() && self.unwritten_since.is_none() {
                return Poll::Ready(End::Done);
            }
            if !self.shutting_down && drain.as_mut().poll(cx).is_ready() {
                self.shut_down(Instant::now());
                continue;
            }
            self.watch.set_at(self.deadline());
            if self.watch.poll_expired(cx).is_pending() {
                return Poll::Pending;
            }
            if let Some(end) = self.expired() {
                return Poll::Ready(end);
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }

    /// Fills the output with a frame of each stream that waits, as far as there is room.
    #[inline(never)]
    fn take_turns(&mut self) {
        // What the kernel holds already goes out ahead of a shorter answer that comes next.
        if !std::mem::replace(&mut self.unsent_bound, true) {
            self.io.bound_unsent();
        }
        for _ in 1..OUT_HIGH / MAX_FRAME {
            if !self.conn.engine.borrow().granted() {
                break;
            }
            let conn = self.conn;
            conn.ready.take(|slot| self.resume(slot));
        }
    }

    fn read(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        let rx = self.rx.get_or_insert_with(|| self.core.bufs.take());
        if rx.capacity() - rx.len() < MIN_READ {
            rx.reserve(SMALL);
        }
        let mut spare = ReadBuf::uninit(rx.spare_capacity_mut());
        let polled = Pin::new(&mut self.io).poll_read(cx, &mut spare);
        let n = spare.filled().len();
        // SAFETY: the transport initialised the `n` bytes it filled of the spare capacity.
        unsafe { rx.set_len(rx.len() + n) };
        if rx.is_empty()
            && let Some(rx) = self.rx.take()
        {
            self.core.bufs.put(rx);
        }
        ready!(polled)?;
        Poll::Ready(Ok(n))
    }

    fn frames(&mut self) -> Result<(), Reason> {
        let conn = self.conn;
        loop {
            let Some(rx) = self.rx.as_mut() else {
                return Ok(());
            };
            let mut engine = conn.engine.borrow_mut();
            if engine.congested() {
                return Ok(());
            }
            match engine.step(rx)? {
                Step::More => break,
                Step::Done { len, event } => {
                    rx.advance(len);
                    drop(engine);
                    self.follow(event);
                }
                Step::Data {
                    len,
                    slot,
                    start,
                    end,
                } if end - start >= SHARE_MIN.max(rx.capacity() / 2) => {
                    rx.advance(start);
                    let data = rx.split_to(end - start).freeze();
                    rx.advance(len - end);
                    engine.deliver(slot, data);
                }
                Step::Data {
                    len,
                    slot,
                    start,
                    end,
                } => {
                    engine.deliver_copy(slot, &rx[start..end]);
                    rx.advance(len);
                }
                Step::Block {
                    len,
                    block,
                    fragment,
                } => {
                    let snap = self.core.snapshot();
                    let mut ex = self.core.exchanges.take(self.info, snap.plan.var_count);
                    let fragment = fragment.map(|(start, end)| &rx[start..end]);
                    let opened = engine.open(block, fragment, &mut ex.req);
                    rx.advance(len);
                    drop(engine);
                    match opened? {
                        Opened::Request { slot, begin } => self.arrived.push(Arrived {
                            slot,
                            begin,
                            snap,
                            ex,
                        }),
                        Opened::Not(event) => {
                            self.core.exchanges.put(ex);
                            self.follow(event);
                        }
                    }
                }
            }
        }
        if conn.engine.borrow().in_block() {
            self.block_since.get_or_insert_with(Instant::now);
        } else {
            self.block_since = None;
        }
        Ok(())
    }

    fn follow(&mut self, event: Event) {
        match event {
            Event::None => {}
            Event::Cancel { slot } => self.cancel(slot),
        }
    }

    fn cancel(&mut self, slot: u32) {
        if let Some(at) = self.arrived.iter().position(|a| a.slot == slot) {
            self.core.exchanges.put(self.arrived.remove(at).ex);
        } else if let Some(task) = self.tasks.get_mut(slot as usize) {
            *task = None;
        }
        self.conn.engine.borrow_mut().release(slot);
    }

    fn start_arrived(&mut self) {
        if self.arrived.is_empty() {
            return;
        }
        self.served = true;
        let mut arrived = std::mem::take(&mut self.arrived);
        for Arrived {
            slot,
            begin,
            snap,
            ex,
        } in arrived.drain(..arrived.len().min(STARTS))
        {
            self.start(slot, begin, snap, ex);
        }
        self.arrived = arrived;
    }

    fn start(&mut self, slot: u32, begin: Begin, snap: Rc<CoreSnapshot>, ex: Box<Exchange>) {
        let index = slot as usize;
        while self.wakers.len() <= index {
            let next = self.wakers.len() as u32;
            self.wakers.push(self.conn.ready.waker(next));
            self.tasks.push(None);
        }
        let mut task = Task::new(stream(self.conn, self.core, snap, ex, slot, begin));
        match task.poll(&mut Context::from_waker(&self.wakers[index])) {
            Poll::Ready(()) => {
                drop(task);
                self.conn.engine.borrow_mut().finish(slot);
            }
            Poll::Pending => self.tasks[index] = Some(task),
        }
    }

    fn resume(&mut self, slot: u32) {
        let index = slot as usize;
        let Some(task) = self.tasks.get_mut(index).and_then(Option::as_mut) else {
            return;
        };
        if task
            .poll(&mut Context::from_waker(&self.wakers[index]))
            .is_ready()
        {
            self.tasks[index] = None;
            self.conn.engine.borrow_mut().finish(slot);
        }
    }

    fn flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            let mut engine = self.conn.engine.borrow_mut();
            if engine.out.is_empty() {
                break;
            }
            let mut slices = SmallVec::new();
            engine.out.slices(&mut slices);
            let n = ready!(Pin::new(&mut self.io).poll_write_vectored(cx, &slices))?;
            drop(slices);
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            engine.out.advance(n);
            self.wrote = true;
        }
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn settle(&mut self) {
        if self.conn.engine.borrow().streams() > 0 {
            self.idle_since = None;
            self.served = false;
        } else if self.idle_since.is_none() || std::mem::take(&mut self.served) {
            self.idle_since = Some(Instant::now());
        }
    }

    fn shut_down(&mut self, now: Instant) {
        self.shutting_down = true;
        self.shutdown_at = Some(now + SHUTDOWN_WAIT);
        self.conn.engine.borrow_mut().start_shutdown();
    }

    fn deadline(&self) -> Option<Instant> {
        let engine = self.conn.engine.borrow();
        let stalled = engine.stalled_since().map(|since| {
            let waited = (self.core.clock.unix.get() - since).max(0) as u64;
            let due = self.keep_alive + Duration::from_secs(1);
            Instant::now() + due.saturating_sub(Duration::from_secs(waited))
        });
        [
            engine
                .starting()
                .then_some(self.started + self.header_timeout),
            self.block_since.map(|since| since + self.header_timeout),
            self.idle_since
                .filter(|_| !self.shutting_down)
                .map(|since| since + self.keep_alive),
            self.unwritten_since.map(|since| since + self.keep_alive),
            stalled,
            self.shutdown_at,
        ]
        .into_iter()
        .flatten()
        .min()
    }

    fn expired(&mut self) -> Option<End> {
        let now = Instant::now();
        let past = |at: Instant| at <= now;
        let conn = self.conn;
        if conn.engine.borrow().starting() && past(self.started + self.header_timeout) {
            return Some(End::Done);
        }
        if self
            .block_since
            .is_some_and(|since| past(since + self.header_timeout))
        {
            return Some(End::Failed(Reason::EnhanceYourCalm));
        }
        if self
            .unwritten_since
            .is_some_and(|since| past(since + self.keep_alive))
        {
            return Some(End::Gone);
        }
        if self.shutdown_at.is_some_and(past) {
            let more = conn.engine.borrow_mut().shutdown_waited();
            self.shutdown_at = more.then_some(now + SHUTDOWN_WAIT);
        }
        if !self.shutting_down
            && self
                .idle_since
                .is_some_and(|since| past(since + self.keep_alive))
        {
            self.shut_down(now);
        }
        let before = self.core.clock.unix.get() - self.keep_alive.as_secs() as i64;
        conn.engine
            .borrow_mut()
            .reset_stalled(before, &mut self.cancelled);
        while let Some(slot) = self.cancelled.pop() {
            self.cancel(slot);
        }
        None
    }

    async fn close(mut self, end: End) {
        self.arrived.clear();
        self.tasks.clear();
        if let Some(rx) = self.rx.take() {
            self.core.bufs.put(rx);
        }
        match end {
            End::Gone => return,
            End::Done => self.conn.engine.borrow_mut().finish_shutdown(),
            End::Failed(reason) => {
                debug!(
                    "core {}: h2 from {}: {reason:?}",
                    self.core.index, self.info.remote
                );
                self.conn.engine.borrow_mut().fail(reason);
            }
        }
        let core = self.core;
        let _ = tokio::time::timeout(LINGER, async {
            poll_fn(|cx| self.flush(cx)).await?;
            poll_fn(|cx| Pin::new(&mut self.io).poll_shutdown(cx)).await?;
            let mut unread = core.bufs.take();
            let mut left = LINGER_BYTES;
            while left > 0 {
                unread.clear();
                match self.io.read(&mut unread).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => left = left.saturating_sub(n),
                }
            }
            core.bufs.put(unread);
            io::Result::Ok(())
        })
        .await;
    }
}

async fn stream<'a>(
    conn: &'a Conn,
    core: &'a Core,
    snap: Rc<CoreSnapshot>,
    ex: Box<Exchange>,
    slot: u32,
    begin: Begin,
) {
    let mut request = InProgress {
        core,
        snap: &snap,
        ex: Some(ex),
        answered: None,
        sent: 0,
    };
    let Some(ex) = request.ex.as_deref_mut() else {
        return;
    };
    let mut resp = Response::slot();
    let log = match begin.preset {
        Some(status) => {
            resp = pipeline::bare(ex, status);
            None
        }
        None => {
            let body = match begin.end_stream {
                true => RequestBody::Empty,
                false => RequestBody::H2(H2Body {
                    conn,
                    slot,
                    len: begin.length,
                }),
            };
            let interim = Interim::h2(H2Interim { conn, slot });
            pipeline::handle(core, &snap, ex, body, interim, &mut resp).await
        }
    };
    #[cfg(test)]
    crate::runtime::testing::observe(core, &ex.conn);

    let Response {
        head,
        mut body,
        local,
        ..
    } = resp;
    let status = head.status;
    let head_only = ex.req.method == Method::Head || !status.has_body();
    let length = if head_only {
        head_only_length(local, &head, &body)
    } else {
        body.len()
    };
    let empty = head_only || length == Some(0);
    {
        let date = local.then(|| *core.clock.http_date.borrow());
        let mut engine = conn.engine.borrow_mut();
        engine.send_head(slot, status, &head.fields, length, date.as_ref(), empty);
    }
    ex.recycle(head);
    request.answered = Some((log, status));

    if empty {
        discard(core, body);
    } else if let Some(upload) = body.take_upload() {
        let rest = RequestBody::H2(H2Body {
            conn,
            slot,
            len: None,
        });
        let respond = send_body(conn, core, slot, body, &mut request.sent);
        Box::pin(alongside(upload, rest, respond)).await;
    } else {
        send_body(conn, core, slot, body, &mut request.sent).await;
    }
}

fn head_only_length(local: bool, head: &ResponseHead, body: &Body) -> Option<u64> {
    let status = head.status;
    if status.code() < 200 || status == Status::NO_CONTENT {
        return None;
    }
    if !local {
        return head
            .fields
            .get(Known::ContentLength)
            .and_then(|v| std::str::from_utf8(v).ok()?.parse().ok());
    }
    if status == Status::NOT_MODIFIED {
        return None;
    }
    body.len()
}

async fn send_body(conn: &Conn, core: &Core, slot: u32, mut body: Body, sent: &mut u64) {
    loop {
        let (chunk, last) = match body.next_chunk(core).await {
            Ok(Some(chunk)) => (chunk, body.len() == Some(0) || body.is_over()),
            Ok(None) => {
                if let Some(trailers) = body.take_trailers() {
                    conn.engine.borrow_mut().send_trailers(slot, &trailers);
                    return;
                }
                (Bytes::new(), true)
            }
            Err(e) => {
                debug!("core {}: h2 response body: {e}", core.index);
                conn.engine.borrow_mut().reset(slot, Reason::Internal);
                return;
            }
        };
        let mut data = chunk;
        poll_fn(|_| {
            let before = data.len();
            let done = conn.engine.borrow_mut().send_data(slot, &mut data, last);
            *sent += (before - data.len()) as u64;
            if done { Poll::Ready(()) } else { Poll::Pending }
        })
        .await;
        if last {
            discard(core, body);
            return;
        }
    }
}

fn discard(core: &Core, body: Body) {
    if let Body::Upstream(upstream) = body {
        upstream.finish(core);
    }
}

pub(crate) struct H2Interim<'a> {
    conn: &'a Conn,
    slot: u32,
}

impl H2Interim<'_> {
    pub fn send(&self, head: &ResponseHead) -> bool {
        self.conn
            .engine
            .borrow_mut()
            .send_interim(self.slot, head.status, &head.fields)
    }
}

pub(crate) struct H2Body<'a> {
    conn: &'a Conn,
    slot: u32,
    len: Option<u64>,
}

impl H2Body<'_> {
    pub fn len(&self) -> Option<u64> {
        self.len
    }

    pub async fn next_chunk(&mut self) -> io::Result<Option<Bytes>> {
        Ok(poll_fn(|_| self.conn.engine.borrow_mut().read(self.slot)).await)
    }

    pub fn take_trailers(&mut self) -> Option<Box<Fields>> {
        self.conn.engine.borrow_mut().take_trailers(self.slot)
    }
}

#[cfg(any(test, feature = "internals"))]
pub mod harness;
