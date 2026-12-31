use crate::net::Socket;
use crate::net::buf::LARGE;
use crate::net::splice::{self, Pipe};
use crate::proxy::timer::Deadline;
use crate::runtime::Core;
use crate::runtime::handover::wire::Idle;
use bytes::{Buf, BytesMut};
use std::cell::Cell;
use std::future::poll_fn;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use std::time::Duration;

/// How much one direction of a connection moves before the core's other connections have a turn.
const TURN: usize = 1024 * 1024;

/// A pipe that takes less than this at a time costs more than reading and writing the bytes.
const WORTH_A_PIPE: usize = 8 * 1024;

/// How often a connection that one end has finished with is asked whether that end still exists.
/// Nothing is read from it any more, so nothing else would tell.
const CHECK: Duration = Duration::from_secs(60);

/// How old a connection is when TCP keepalive is turned on for its origin, which could vanish and
/// leave it open for good. Most connections end before, and are spared the calls that takes.
const LASTS: Duration = Duration::from_secs(5);

/// One direction of a connection. It holds bytes, in a buffer or in a pipe, only while the socket
/// it writes to has no room for them.
#[derive(Default)]
pub(crate) struct Flow {
    held: BytesMut,
    pipe: Option<Pipe>,
    bulk: bool,
    stage: Stage,
    moved: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Stage {
    #[default]
    Open,
    /// The sender has finished. What is held is still to be written.
    Ended,
    /// The receiver has everything and knows that no more comes.
    Closed,
    /// The receiver takes no more. It had finished sending when it closed its connection.
    Refused,
    /// The receiver's connection has failed, maybe before it had sent everything.
    Lost,
}

enum Fault {
    Sender,
    Receiver,
}

impl Flow {
    pub fn holding(held: BytesMut, stage: Stage) -> Flow {
        Flow {
            held,
            stage,
            ..Flow::default()
        }
    }

    /// `back` is how far the other direction is. Once a write has met the failure of the sender's
    /// connection, a read only says that its stream has ended.
    fn poll(
        &mut self,
        cx: &mut Context<'_>,
        from: &Socket,
        to: &Socket,
        core: &Core,
        taken: &Cell<u64>,
        back: Stage,
    ) -> Poll<Result<(), Fault>> {
        let mut left = TURN;
        loop {
            if let Err(error) = ready!(self.poll_deliver(cx, to, core)) {
                self.give_up(&error);
            }
            match self.stage {
                Stage::Open => {}
                Stage::Ended => {
                    // With both directions at their end, closing the connections tells as much.
                    if back != Stage::Closed {
                        to.finish();
                    }
                    self.stage = Stage::Closed;
                    return Poll::Ready(Ok(()));
                }
                Stage::Closed => return Poll::Ready(Ok(())),
                Stage::Refused | Stage::Lost => return Poll::Ready(Err(Fault::Receiver)),
            }
            if left == 0 {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            let Ok(n) = ready!(self.poll_take(cx, from, to, core)) else {
                return Poll::Ready(Err(Fault::Sender));
            };
            if n == 0 {
                if back == Stage::Lost {
                    return Poll::Ready(Err(Fault::Sender));
                }
                self.stage = Stage::Ended;
                continue;
            }
            self.moved = true;
            taken.set(taken.get().wrapping_add(n as u64));
            left = left.saturating_sub(n);
        }
    }

    fn poll_deliver(
        &mut self,
        cx: &mut Context<'_>,
        to: &Socket,
        core: &Core,
    ) -> Poll<io::Result<()>> {
        if let Some(pipe) = &mut self.pipe {
            let before = pipe.held();
            let sent = to.poll_empty(cx, pipe);
            self.moved |= pipe.held() < before;
            ready!(sent)?;
            if let Some(pipe) = self.pipe.take() {
                core.pipes.put(pipe);
            }
        }
        if self.held.is_empty() {
            return Poll::Ready(Ok(()));
        }
        while !self.held.is_empty() {
            match ready!(to.poll_send(cx, &self.held))? {
                0 => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                n => self.held.advance(n),
            }
            self.moved = true;
        }
        core.bufs.put(std::mem::take(&mut self.held));
        Poll::Ready(Ok(()))
    }

    /// Ends the direction on the first error of a write. That is `EPIPE` when the receiver had
    /// finished sending before it closed, and otherwise what went wrong.
    fn give_up(&mut self, error: &io::Error) {
        self.stage = match error.kind() {
            io::ErrorKind::BrokenPipe => Stage::Refused,
            _ => Stage::Lost,
        };
        self.held = BytesMut::new();
        self.pipe = None;
    }

    /// Takes bytes from the sender while nothing is held. Those read into a buffer are written at
    /// once, without asking whether there is room: there nearly always is.
    fn poll_take(
        &mut self,
        cx: &mut Context<'_>,
        from: &Socket,
        to: &Socket,
        core: &Core,
    ) -> Poll<io::Result<usize>> {
        #[cfg(target_os = "epitaph")]
        if let (Some(from), Some(to)) = (from.queued(), to.queued()) {
            let (n, sent) = ready!(to.poll_pass_on(cx, from))?;
            if let Err(error) = sent {
                self.give_up(&error);
            }
            return Poll::Ready(Ok(n));
        }
        let finished = ready!(from.poll_received(cx))?;
        if self.bulk
            && let Some(mut pipe) = core.pipes.take()
        {
            match from.fill(&mut pipe) {
                Ok(n @ 1..) => {
                    self.bulk = n >= WORTH_A_PIPE;
                    self.pipe = Some(pipe);
                    return Poll::Ready(Ok(n));
                }
                Ok(_) => core.pipes.put(pipe),
                Err(e) if splice::unsupported(&e) => core.pipes.refuse(),
                Err(e) => return Poll::Ready(Err(e)),
            }
        }
        let mut buf = core.bufs.take_large();
        let read = from.poll_recv(cx, &mut buf);
        if let Poll::Ready(Ok(n @ 1..)) = read {
            self.bulk = n >= LARGE;
            let sent = match to.try_send(&buf, finished) {
                Ok(sent) => sent,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => 0,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => 0,
                Err(e) => {
                    self.give_up(&e);
                    n
                }
            };
            if sent < n {
                buf.advance(sent);
                self.held = buf;
                return read;
            }
        }
        core.bufs.put(buf);
        read
    }

    pub fn stage(&self) -> Stage {
        self.stage
    }

    pub fn bytes(&mut self) -> io::Result<&[u8]> {
        if let Some(mut pipe) = self.pipe.take() {
            pipe.empty_into(&mut self.held)?;
        }
        Ok(&self.held)
    }
}

/// A client's connection and the origin's, with what is on its way between them.
pub(crate) struct Link {
    pub client: Socket,
    pub origin: Socket,
    pub to_origin: Flow,
    pub to_client: Flow,
    /// Whether the origin knows that the connection is open.
    greeted: bool,
    idle: Option<Duration>,
    watch: Deadline,
}

#[derive(Default)]
pub(crate) struct Bytes {
    pub to_origin: Cell<u64>,
    pub to_client: Cell<u64>,
}

pub(crate) enum End<P> {
    Closed,
    Broken,
    Idle,
    Paused(P),
}

impl Link {
    pub fn new(client: Socket, origin: Socket, to_origin: Flow, idle: Option<Idle>) -> Link {
        let mut watch = Deadline::default();
        watch.set(idle.map(|idle| idle.left));
        Link {
            client,
            origin,
            to_origin,
            to_client: Flow::default(),
            greeted: false,
            idle: idle.map(|idle| idle.after),
            watch,
        }
    }

    pub fn idle(&self) -> Option<Idle> {
        self.idle.map(|after| Idle {
            after,
            left: self.watch.left().unwrap_or(after).min(after),
        })
    }

    /// Passes bytes on both ways until both ends have finished, one has failed, the idle time is
    /// over, or `pause` is ready while neither direction can go on.
    pub async fn run<P>(
        &mut self,
        core: &Core,
        bytes: &Bytes,
        mut pause: Pin<&mut Option<impl Future<Output = P>>>,
    ) -> End<P> {
        let Link {
            client,
            origin,
            to_origin,
            to_client,
            greeted,
            idle,
            watch,
        } = self;
        let mut check = Deadline::default();
        check.set(Some(LASTS));
        let mut lasts = false;
        poll_fn(|cx| {
            let (sent, sent_back) = (&bytes.to_origin, &bytes.to_client);
            let up = to_origin.poll(cx, client, origin, core, sent, to_client.stage);
            if !std::mem::replace(greeted, true) && !to_origin.moved {
                origin.acknowledge();
            }
            let down = to_client.poll(cx, origin, client, core, sent_back, to_origin.stage);
            let moved = std::mem::take(&mut to_origin.moved) | std::mem::take(&mut to_client.moved);
            if moved && idle.is_some() {
                watch.set(*idle);
            }
            let (finished, whole) = match (up, down) {
                (Poll::Ready(Err(Fault::Sender)), _) | (_, Poll::Ready(Err(Fault::Sender))) => {
                    return Poll::Ready(End::Broken);
                }
                (Poll::Ready(up), Poll::Ready(down)) => {
                    return Poll::Ready(match up.and(down) {
                        Ok(()) => End::Closed,
                        Err(_) => End::Broken,
                    });
                }
                // What the end that takes no more had sent before is still passed on.
                (Poll::Ready(Err(_)), _) | (_, Poll::Ready(Err(_))) => (None, false),
                (Poll::Ready(Ok(())), Poll::Pending) => (Some(&*client), true),
                (Poll::Pending, Poll::Ready(Ok(()))) => (Some(&*origin), true),
                (Poll::Pending, Poll::Pending) => (None, true),
            };
            if !whole {
                // It may stand in a queue, where it would hold up those behind it.
                pause.set(None);
            }
            if let Some(pause) = pause.as_mut().as_pin_mut()
                && let Poll::Ready(paused) = pause.poll(cx)
            {
                return Poll::Ready(End::Paused(paused));
            }
            if watch.poll_expired(cx).is_ready() {
                return Poll::Ready(End::Idle);
            }
            if lasts && finished.is_some() && check.left().is_none() {
                check.set(Some(CHECK));
            }
            while check.poll_expired(cx).is_ready() {
                if !std::mem::replace(&mut lasts, true) {
                    origin.keep_alive();
                } else if finished.is_some_and(Socket::is_gone) {
                    return Poll::Ready(End::Broken);
                }
                check.set(finished.map(|_| CHECK));
            }
            Poll::Pending
        })
        .await
    }

    /// Takes both connections off the core's queue. What had arrived is held.
    #[cfg(target_os = "epitaph")]
    pub fn leave_queue(&mut self) -> io::Result<()> {
        self.client.leave_queue(&mut self.to_origin.held)?;
        self.origin.leave_queue(&mut self.to_client.held)
    }

    /// Closes both connections after a failure, once each end has what was sent to it. An end that
    /// was not told that nothing more comes is reset, as a direct connection would have been.
    pub async fn abort(self) {
        let close = async |sock: Socket, flow: Flow| {
            sock.delivered().await;
            if flow.stage != Stage::Closed {
                sock.reset();
            }
        };
        tokio::join!(
            close(self.client, self.to_client),
            close(self.origin, self.to_origin)
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::testing;
    use std::future::Pending;
    use std::pin::pin;
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::sync::Mutex;
    use tokio::time::Instant;

    async fn pair() -> (Socket, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer = TcpStream::connect(listener.local_addr().unwrap());
        let (ours, peer) = tokio::join!(listener.accept(), peer);
        let ours = ours.unwrap().0.into_std().unwrap();
        (Socket::from_fd(ours.into()).unwrap(), peer.unwrap())
    }

    #[tokio::test(start_paused = true)]
    async fn the_kernel_watches_an_origin_whose_connection_lasts() {
        let core = testing::core(&testing::generation(1, &[]));
        let (client, _client_peer) = pair().await;
        let (origin, _origin_peer) = pair().await;
        let mut link = Link::new(client, origin, Flow::default(), None);
        for (after, watched) in [(LASTS / 2, false), (LASTS * 2, true)] {
            let bytes = Bytes::default();
            let never = pin!(None::<Pending<()>>);
            let running = link.run(&core, &bytes, never);
            assert!(tokio::time::timeout(after, running).await.is_err());
            let origin = link.origin.fd();
            let keepalive = socket2::SockRef::from(&origin).keepalive().unwrap();
            assert_eq!(keepalive, watched, "after {after:?}");
        }
    }

    #[tokio::test]
    async fn an_origin_hears_of_a_connection_whose_client_says_nothing() {
        let core = testing::core(&testing::generation(1, &[]));
        let mut soonest = Duration::MAX;
        for _ in 0..5 {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let (client, _client_peer) = pair().await;
            let started = Instant::now();
            let origin = Socket::connect(listener.local_addr().unwrap());
            let mut link = Link::new(client, origin.await.unwrap(), Flow::default(), None);
            let bytes = Bytes::default();
            let never = pin!(None::<Pending<()>>);
            tokio::select! {
                _ = link.run(&core, &bytes, never) => panic!("nobody has closed"),
                accepted = listener.accept() => drop(accepted.unwrap()),
            };
            soonest = soonest.min(started.elapsed());
        }
        // Linux would tell it by itself after 200 ms.
        assert!(soonest < Duration::from_millis(100), "{soonest:?}");
    }

    #[tokio::test]
    async fn bytes_behind_an_urgent_one_do_not_wait_for_more() {
        let core = testing::core(&testing::generation(1, &[]));
        let (client, mut client_peer) = pair().await;
        let (origin, mut origin_peer) = pair().await;
        client_peer.write_all(b"abc").await.unwrap();
        let urgent = socket2::SockRef::from(&client_peer).send_out_of_band(b"!");
        assert_eq!(urgent.unwrap(), 1);
        client_peer.write_all(b"def").await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;

        let mut link = Link::new(client, origin, Flow::default(), None);
        let bytes = Bytes::default();
        let never = pin!(None::<Pending<()>>);
        let mut got = [0; 6];
        let reading =
            tokio::time::timeout(Duration::from_secs(5), origin_peer.read_exact(&mut got));
        tokio::select! {
            _ = link.run(&core, &bytes, never) => panic!("nobody has closed"),
            read = reading => read.expect("all of it arrives").unwrap(),
        };
        assert_eq!(&got, b"abcdef");
    }

    #[tokio::test]
    async fn a_connection_that_lost_an_end_leaves_the_queue_of_those_that_move() {
        let core = testing::core(&testing::generation(1, &[]));
        let (client, mut client_peer) = pair().await;
        let (origin, origin_peer) = pair().await;
        let mut link = Link::new(client, origin, Flow::default(), None);
        let bytes = Bytes::default();
        let queue = Arc::new(Mutex::new(()));
        let ahead = queue.clone().lock_owned().await;
        let turn = pin!(Some(queue.clone().lock_owned()));
        let running = link.run(&core, &bytes, turn);
        let script = async {
            let full = Duration::from_millis(200);
            while tokio::time::timeout(full, origin_peer.writable())
                .await
                .is_ok()
            {
                let _ = origin_peer.try_write(&[7; 64 * 1024]);
            }
            origin_peer.set_zero_linger().unwrap();
            drop(origin_peer);
            client_peer.write_all(b"more").await.unwrap();
            tokio::time::sleep(full).await;
            drop(ahead);
            let next = tokio::time::timeout(Duration::from_secs(5), queue.lock()).await;
            assert!(next.is_ok(), "those behind it still have their turn");
        };
        tokio::select! {
            _ = running => panic!("the client has not read what the origin sent"),
            () = script => {}
        }
    }
}
