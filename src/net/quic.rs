//! quinn on a core: where its tasks run and how it reads its socket.
//!
//! quinn drives every endpoint and every connection from a task of its own, which it starts
//! through its [`quinn::Runtime`]. Its tokio runtime puts them on the runtime's queue, while a
//! core's own tasks, the request streams among them, run in the core's `LocalSet`. Each time a
//! task of one queue wakes a task of the other, tokio's current-thread scheduler asks the
//! reactor for events before it switches: a system call that seldom finds anything, for every
//! HTTP/3 request. [`CoreRuntime`] starts quinn's tasks in the `LocalSet`, next to the tasks
//! they wake.
//!
//! [`CoreSocket`] is the UDP socket it gives quinn. quinn reads a socket until a receive finds
//! nothing, one system call per wake-up spent on the `EAGAIN`. Where a batch that comes back
//! short already says the queue is empty, [`CoreSocket`] gives up the socket's readiness
//! there, and the receive after it waits on the reactor.

use quinn::udp::{BATCH_SIZE, RecvMeta, Transmit, UdpSocketState};
use quinn::{AsyncTimer, AsyncUdpSocket, Runtime, TokioRuntime, UdpPoller};
use std::fmt;
use std::future::Future;
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::Instant;
use tokio::io::Interest;

/// Whether a receive that returns fewer datagrams than it had room for has emptied the
/// socket's queue. True of `recvmmsg`, which quinn-udp calls on Linux; on other systems its
/// receive may read one datagram however much room it has.
const SHORT_BATCH_EMPTIES_QUEUE: bool = cfg!(target_os = "linux");

/// quinn's tokio runtime, with quinn's tasks started in the calling core's `LocalSet` and
/// [`CoreSocket`] for a socket.
#[derive(Debug)]
pub(crate) struct CoreRuntime;

impl Runtime for CoreRuntime {
    fn new_timer(&self, at: Instant) -> Pin<Box<dyn AsyncTimer>> {
        TokioRuntime.new_timer(at)
    }

    /// quinn starts a task where an endpoint is built and where a connection is accepted, both
    /// of which a core does from a task of its `LocalSet`.
    fn spawn(&self, future: Pin<Box<dyn Future<Output = ()> + Send>>) {
        tokio::task::spawn_local(future);
    }

    fn wrap_udp_socket(&self, socket: std::net::UdpSocket) -> io::Result<Arc<dyn AsyncUdpSocket>> {
        Ok(Arc::new(CoreSocket::new(socket)?))
    }

    fn now(&self) -> Instant {
        TokioRuntime.now()
    }
}

/// A core's UDP socket, as quinn uses it. Only for a current-thread runtime: [`drained`]
/// relies on the reactor reporting no event while a task runs.
///
/// [`drained`]: CoreSocket::drained
#[derive(Debug)]
struct CoreSocket {
    io: tokio::net::UdpSocket,
    state: UdpSocketState,
}

impl CoreSocket {
    fn new(socket: std::net::UdpSocket) -> io::Result<Self> {
        Ok(Self {
            state: UdpSocketState::new((&socket).into())?,
            io: tokio::net::UdpSocket::from_std(socket)?,
        })
    }

    /// Gives up the socket's read readiness after a receive that emptied its queue. The
    /// reactor is edge-triggered and turns only between tasks, so the readiness given up is
    /// the one this receive used, and a datagram that arrives from here on raises it again.
    ///
    /// An error also ends a batch short: the kernel keeps it for the next receive, which the
    /// next datagram brings about.
    fn drained(&self) {
        let _ = self.io.try_io(Interest::READABLE, || {
            Err::<(), _>(io::ErrorKind::WouldBlock.into())
        });
    }
}

impl AsyncUdpSocket for CoreSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(Writable {
            socket: self,
            wait: None,
        })
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        self.io.try_io(Interest::WRITABLE, || {
            self.state.send((&self.io).into(), transmit)
        })
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        loop {
            ready!(self.io.poll_recv_ready(cx))?;
            let received = self.io.try_io(Interest::READABLE, || {
                self.state.recv((&self.io).into(), bufs, meta)
            });
            if let Ok(received) = received {
                if SHORT_BATCH_EMPTIES_QUEUE && received < bufs.len().min(BATCH_SIZE) {
                    self.drained();
                }
                return Poll::Ready(Ok(received));
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.io.local_addr()
    }

    fn may_fragment(&self) -> bool {
        self.state.may_fragment()
    }

    fn max_transmit_segments(&self) -> usize {
        self.state.max_gso_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.state.gro_segments()
    }
}

/// One connection's wait for its core's socket to take a datagram again. quinn asks before
/// every datagram it sends, so the answer for a writable socket builds no future.
struct Writable {
    socket: Arc<CoreSocket>,
    wait: Option<Pin<Box<dyn Future<Output = io::Result<()>> + Send + Sync>>>,
}

impl UdpPoller for Writable {
    fn poll_writable(mut self: Pin<&mut Self>, cx: &mut Context) -> Poll<io::Result<()>> {
        let this = &mut *self;
        let wait = match &mut this.wait {
            Some(wait) => wait,
            None => {
                let writable = this.socket.io.try_io(Interest::WRITABLE, || Ok(()));
                if writable.is_ok() {
                    return Poll::Ready(Ok(()));
                }
                let socket = this.socket.clone();
                this.wait
                    .insert(Box::pin(async move { socket.io.writable().await }))
            }
        };
        let writable = ready!(wait.as_mut().poll(cx));
        this.wait = None;
        Poll::Ready(writable)
    }
}

impl fmt::Debug for Writable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Writable").finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::UdpSocket;
    use std::time::Duration;

    /// Room for one datagram, or for the run of them a kernel may coalesce into one buffer.
    const ROOM: usize = 2048;

    /// A [`CoreSocket`] on loopback and a plain socket that sends to it.
    fn pair() -> (Arc<CoreSocket>, UdpSocket) {
        let receiver = UdpSocket::bind("127.0.0.1:0").unwrap();
        receiver.set_nonblocking(true).unwrap();
        let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
        sender.connect(receiver.local_addr().unwrap()).unwrap();
        (Arc::new(CoreSocket::new(receiver).unwrap()), sender)
    }

    /// One receive of up to a batch: how many buffers it filled, and the datagrams in them.
    fn batch(socket: &CoreSocket, cx: &mut Context) -> Poll<(usize, Vec<Vec<u8>>)> {
        let mut space = vec![0u8; BATCH_SIZE * ROOM];
        let mut meta = [RecvMeta::default(); BATCH_SIZE];
        let mut bufs: Vec<IoSliceMut<'_>> = space.chunks_mut(ROOM).map(IoSliceMut::new).collect();
        let received = ready!(socket.poll_recv(cx, &mut bufs, &mut meta)).expect("receive");
        let datagrams = bufs
            .iter()
            .zip(&meta)
            .take(received)
            .flat_map(|(buf, meta)| buf[..meta.len].chunks(meta.stride))
            .map(<[u8]>::to_vec)
            .collect();
        Poll::Ready((received, datagrams))
    }

    /// Reads the socket as quinn does, batch after batch until a receive finds nothing, and
    /// resolves once `want` datagrams have come.
    async fn receive(socket: &CoreSocket, want: usize) -> Vec<Vec<u8>> {
        let mut datagrams = Vec::new();
        let read = std::future::poll_fn(|cx| {
            loop {
                match batch(socket, cx) {
                    Poll::Ready((_, more)) => datagrams.extend(more),
                    Poll::Pending if datagrams.len() < want => return Poll::Pending,
                    Poll::Pending => return Poll::Ready(()),
                }
            }
        });
        tokio::time::timeout(Duration::from_secs(10), read)
            .await
            .expect("every datagram sent arrives");
        datagrams
    }

    /// Every datagram arrives, whatever the receive before it did to the socket's readiness:
    /// one alone, a short batch, a full one and more than one batch holds, sent to a socket
    /// nobody reads at the time and to one whose reader already waits.
    #[tokio::test]
    async fn datagrams_arrive_after_the_queue_was_emptied() {
        let (socket, sender) = pair();
        let mut sent = 0u32;
        let bursts = [
            1,
            1,
            3,
            BATCH_SIZE,
            1,
            2 * BATCH_SIZE + 1,
            1,
            BATCH_SIZE - 1,
            2,
        ];
        for (round, burst) in bursts.into_iter().enumerate() {
            let first = sent;
            let mut send = || {
                for _ in 0..burst {
                    sender.send(&sent.to_be_bytes()).unwrap();
                    sent += 1;
                }
            };
            let got = if round % 2 == 0 {
                send();
                receive(&socket, burst).await
            } else {
                let (got, ()) = tokio::join!(biased; receive(&socket, burst), async { send() });
                got
            };
            let expected: Vec<Vec<u8>> = (first..sent).map(|n| n.to_be_bytes().to_vec()).collect();
            assert_eq!(got, expected, "a burst of {burst}");
        }
    }

    /// A batch that comes back short leaves the socket unreadable without a receive to find
    /// that out, and a full batch leaves it readable, since more may wait.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_short_batch_gives_up_the_readiness() {
        let (socket, sender) = pair();
        let mut cx = Context::from_waker(std::task::Waker::noop());
        for burst in [1, BATCH_SIZE - 1, BATCH_SIZE, 2 * BATCH_SIZE + 3] {
            for _ in 0..burst {
                sender.send(b"datagram").unwrap();
            }
            let mut received = 0;
            while received < burst {
                socket.io.readable().await.unwrap();
                let Poll::Ready((filled, datagrams)) = batch(&socket, &mut cx) else {
                    continue;
                };
                received += datagrams.len();
                let readable = socket.io.try_io(Interest::READABLE, || Ok(())).is_ok();
                assert_eq!(readable, filled == BATCH_SIZE, "a burst of {burst}");
            }
            if socket.io.try_io(Interest::READABLE, || Ok(())).is_ok() {
                assert!(batch(&socket, &mut cx).is_pending(), "the queue is empty");
            }
        }
    }

    /// A socket that takes datagrams is writable without a wait, for any number of pollers.
    #[tokio::test]
    async fn a_socket_with_room_is_writable_at_once() {
        let (socket, _sender) = pair();
        let mut pollers = [socket.clone().create_io_poller(), socket.create_io_poller()];
        for poller in &mut pollers {
            let writable = std::future::poll_fn(|cx| poller.as_mut().poll_writable(cx));
            tokio::time::timeout(Duration::from_secs(10), writable)
                .await
                .expect("the socket is writable")
                .unwrap();
        }
    }
}
