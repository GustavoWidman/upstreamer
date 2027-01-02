use super::client::{Answer, Broken, Client, Expect, Step};
use super::engine::SHARE_MIN;
use super::frame::Reason;
use super::{MIN_READ, READS, TURNS};
use crate::log::debug;
use crate::msg::{Fields, ResponseHead};
use crate::net::buf::{LARGE, SMALL};
use crate::runtime::Core;
use bytes::{Buf, Bytes, BytesMut};
use smallvec::SmallVec;
use std::cell::{Cell, RefCell};
use std::future::poll_fn;
use std::io;
use std::pin::Pin;
use std::rc::Rc;
use std::task::{Context, Poll, Waker, ready};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::Notify;

const GOODBYE: Duration = Duration::from_secs(1);

pub(crate) struct Connection {
    engine: RefCell<Client>,
    driver: Cell<Option<Waker>>,
    used: Cell<bool>,
    idle_since: Cell<Instant>,
}

impl Connection {
    pub fn start<IO, T>(
        core: Rc<Core>,
        io: IO,
        max_head: usize,
        changed: Rc<Notify>,
        held: T,
    ) -> Rc<Connection>
    where
        IO: AsyncRead + AsyncWrite + Unpin + 'static,
        T: 'static,
    {
        let conn = Rc::new(Connection {
            engine: RefCell::new(Client::new(max_head, changed, core.crowd.clone())),
            driver: Cell::new(None),
            used: Cell::new(false),
            idle_since: Cell::new(Instant::now()),
        });
        let shared = conn.clone();
        tokio::task::spawn_local(async move {
            Driver {
                core: &core,
                conn: &shared,
                io,
                rx: None,
                filled: false,
            }
            .run()
            .await;
            drop(held);
        });
        conn
    }

    fn with<T>(&self, work: impl FnOnce(&mut Client) -> T) -> T {
        let mut engine = self.engine.borrow_mut();
        let done = work(&mut engine);
        if !engine.out.is_empty() || engine.finished() {
            self.wake();
        }
        done
    }

    fn wake(&self) {
        if let Some(driver) = self.driver.take() {
            driver.wake();
        }
    }

    pub async fn started(&self) -> bool {
        poll_fn(|cx| self.engine.borrow_mut().poll_started(cx.waker())).await
    }

    pub fn has_room(&self) -> bool {
        self.engine.borrow().has_room()
    }

    pub fn is_open(&self) -> bool {
        self.engine.borrow().is_open()
    }

    pub fn takes_none(&self) -> bool {
        self.engine.borrow().takes_none()
    }

    pub fn is_used(&self) -> bool {
        self.used.get()
    }

    pub fn heard(&self) -> u64 {
        self.engine.borrow().heard()
    }

    pub fn idle_since(&self) -> Option<Instant> {
        (self.engine.borrow().streams() == 0).then(|| self.idle_since.get())
    }

    pub fn retire(&self) {
        self.with(Client::leave);
    }

    pub fn open(
        self: &Rc<Self>,
        https: bool,
        lines: &[u8],
        ends: bool,
        expect: Expect,
        blank: ResponseHead,
    ) -> OriginStream {
        self.used.set(true);
        OriginStream {
            slot: self.with(|engine| engine.open(https, lines, ends, expect, blank)),
            conn: self.clone(),
        }
    }
}

pub(crate) struct OriginStream {
    conn: Rc<Connection>,
    slot: u32,
}

impl OriginStream {
    pub async fn head(&self) -> Result<Answer, Broken> {
        poll_fn(|cx| {
            self.conn
                .with(|engine| engine.poll_head(self.slot, cx.waker()))
        })
        .await
    }

    pub async fn data(&self) -> Result<Option<Bytes>, Broken> {
        poll_fn(|cx| {
            self.conn
                .with(|engine| engine.poll_data(self.slot, cx.waker()))
        })
        .await
    }

    pub fn at_end(&self) -> bool {
        self.conn.engine.borrow().at_end(self.slot)
    }

    pub fn take_trailers(&self) -> Option<Box<Fields>> {
        self.conn.engine.borrow_mut().take_trailers(self.slot)
    }

    pub fn poll_send(&self, cx: &mut Context<'_>, data: &mut Bytes) -> Poll<bool> {
        self.conn
            .with(|engine| engine.poll_send(self.slot, data, cx.waker()))
    }

    pub fn finish(&self, trailers: Option<&Fields>) {
        self.conn.with(|engine| engine.finish(self.slot, trailers));
    }

    pub fn cancel(&self) {
        self.conn.with(|engine| engine.cancel(self.slot));
    }
}

impl Drop for OriginStream {
    fn drop(&mut self) {
        self.conn.idle_since.set(Instant::now());
        self.conn.with(|engine| engine.release(self.slot));
    }
}

enum End {
    Done,
    Failed(Reason),
    Gone,
}

struct Driver<'a, IO> {
    core: &'a Core,
    conn: &'a Connection,
    io: IO,
    rx: Option<BytesMut>,
    /// The last read filled its buffer: more is there to read.
    filled: bool,
}

impl<IO: AsyncRead + AsyncWrite + Unpin> Driver<'_, IO> {
    async fn run(mut self) {
        let end = poll_fn(|cx| self.poll(cx)).await;
        if let Some(rx) = self.rx.take() {
            self.core.bufs.put(rx);
        }
        let reason = match end {
            End::Gone => None,
            End::Done => Some(Reason::NoError),
            End::Failed(reason) => {
                debug!("core {}: h2 to an origin: {reason:?}", self.core.index);
                Some(reason)
            }
        };
        self.conn.engine.borrow_mut().close();
        if let Some(reason) = reason {
            self.conn.engine.borrow_mut().say_goodbye(reason);
            let _ = tokio::time::timeout(GOODBYE, async {
                poll_fn(|cx| self.flush(cx)).await?;
                poll_fn(|cx| Pin::new(&mut self.io).poll_shutdown(cx)).await
            })
            .await;
        }
    }

    fn poll(&mut self, cx: &mut Context<'_>) -> Poll<End> {
        self.conn.driver.set(Some(cx.waker().clone()));
        for _ in 0..TURNS {
            let mut reads = 0;
            let more = loop {
                if let Err(reason) = self.frames() {
                    return Poll::Ready(End::Failed(reason));
                }
                if reads == READS || self.conn.engine.borrow().congested() {
                    break true;
                }
                match self.read(cx) {
                    Poll::Ready(Ok(0) | Err(_)) => return Poll::Ready(End::Gone),
                    Poll::Ready(Ok(_)) => reads += 1,
                    Poll::Pending => break false,
                }
            };
            let queued = self.conn.engine.borrow().out.len();
            let flushed = match self.flush(cx) {
                Poll::Ready(Ok(())) => true,
                Poll::Ready(Err(_)) => return Poll::Ready(End::Gone),
                Poll::Pending => false,
            };
            {
                let mut engine = self.conn.engine.borrow_mut();
                if engine.out.len() < queued {
                    engine.written();
                }
                if flushed && engine.finished() {
                    return Poll::Ready(End::Done);
                }
                if engine.abandoned() {
                    return Poll::Ready(End::Gone);
                }
                if !more || engine.congested() {
                    return Poll::Pending;
                }
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }

    fn read(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        let filled = std::mem::take(&mut self.filled);
        let rx = self.rx.get_or_insert_with(|| match filled {
            true => self.core.bufs.take_large(),
            false => self.core.bufs.take(),
        });
        if rx.capacity() - rx.len() < MIN_READ {
            rx.reserve(if filled { LARGE } else { SMALL });
        }
        let mut spare = ReadBuf::uninit(rx.spare_capacity_mut());
        let polled = Pin::new(&mut self.io).poll_read(cx, &mut spare);
        let n = spare.filled().len();
        self.filled = spare.remaining() == 0;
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
        let Some(rx) = self.rx.as_mut() else {
            return Ok(());
        };
        let share = SHARE_MIN.max(rx.capacity() / 2);
        let mut engine = self.conn.engine.borrow_mut();
        while !engine.congested() {
            match engine.step(rx)? {
                Step::More => break,
                Step::Done(len) => rx.advance(len),
                Step::Data {
                    len,
                    slot,
                    start,
                    end,
                } if end - start >= share => {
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
            }
        }
        Ok(())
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
        }
        Pin::new(&mut self.io).poll_flush(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::super::client::put_line;
    use super::super::engine::OUT_HIGH;
    use super::super::frame::{DATA, END_STREAM};
    use super::super::tests::{frame, headers, settings};
    use super::*;
    use crate::msg::Status;
    use crate::runtime::testing;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn run(test: impl Future<Output = ()>) {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        tokio::task::LocalSet::new().block_on(&rt, test);
    }

    async fn connected(pipe: usize) -> (Rc<Connection>, tokio::io::DuplexStream) {
        let core = testing::core(&testing::generation(1, &[testing::free_addr()]));
        let (io, mut origin) = tokio::io::duplex(pipe);
        let conn = Connection::start(core, io, 16 * 1024, Rc::default(), ());
        origin.write_all(&settings(&[])).await.unwrap();
        assert!(conn.started().await);
        (conn, origin)
    }

    fn get(conn: &Rc<Connection>, cookie: usize) -> OriginStream {
        let mut lines = Vec::new();
        put_line(&mut lines, b"cookie", false, |out| {
            out.extend(vec![b'c'; cookie])
        });
        let expect = Expect {
            max_head: 16 * 1024,
            max_fields: 100,
            early_hints: false,
            head_only: false,
        };
        conn.open(true, &lines, true, expect, ResponseHead::new(Status::OK))
    }

    #[test]
    fn a_connection_full_of_requests_nobody_waits_for_is_closed() {
        run(async {
            let (conn, mut origin) = connected(1024).await;
            let mut waiting = Vec::new();
            while conn.has_room() {
                waiting.push(get(&conn, 4096));
            }
            let last = waiting.pop();
            drop(waiting);
            let answer = last.as_ref().unwrap().head();
            let waited = tokio::time::timeout(Duration::from_millis(50), answer).await;
            assert!(waited.is_err() && conn.is_open());

            drop(last);
            let mut taken = Vec::new();
            let closed = origin.read_to_end(&mut taken);
            tokio::time::timeout(Duration::from_secs(10), closed)
                .await
                .expect("the connection closes")
                .unwrap();
            assert!(taken.len() < OUT_HIGH && !conn.is_open());
        });
    }

    #[test]
    fn a_long_body_is_read_in_pieces_of_several_frames() {
        run(async {
            let (conn, mut origin) = connected(1 << 20).await;
            let stream = get(&conn, 1);
            let mut response = headers(1, &[(":status", "200")], false);
            for n in 0..15 {
                let ends = if n == 14 { END_STREAM } else { 0 };
                response.extend(frame(DATA, ends, 1, &[n; 16 * 1024]));
            }
            origin.write_all(&response).await.unwrap();
            stream.head().await.unwrap();
            let (mut body, mut pieces) = (Vec::new(), 0);
            while let Some(piece) = stream.data().await.unwrap() {
                body.extend_from_slice(&piece);
                pieces += 1;
            }
            let sent: Vec<u8> = (0..15).flat_map(|n| [n; 16 * 1024]).collect();
            assert!(body == sent && pieces <= 6, "{pieces} pieces");
        });
    }
}
