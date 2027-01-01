//! Datagrams on a queue. The kernel lends what arrives in runs, and a run goes on to another socket
//! from where it lies.

use super::{CORE, Core, Lent, Piece, Served, keep};
use crate::log::{info, warning};
use crate::net::total_len;
use crate::net::udp::{self, BATCH, Peer, Sent};
use epitaph::{CLOSE, GIVES, LABELED, Label, Names, Op, SEND};
use smallvec::SmallVec;
use std::cell::{Cell, RefCell};
use std::io::{self, IoSlice};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::ops::Range;
use std::os::fd::{AsRawFd, BorrowedFd, OwnedFd};
use std::sync::Once;
use std::task::{Context, Poll, ready};

/// How many messages a socket to an origin carries before the queue serves it. To take a socket on
/// costs the kernel what the queue saves on some five messages, and many a client asks only once.
const WORTH: u32 = 8;

pub(crate) struct Datagrams {
    way: RefCell<Way>,
    /// How many messages are left until the queue takes the socket on, if it is going to.
    left: Cell<Option<u32>>,
}

enum Way {
    Served {
        served: Served,
        /// The socket, if it is one that hears from every client.
        listens: Option<OwnedFd>,
    },
    Plain(udp::Datagrams),
}

impl Datagrams {
    /// Takes a bound socket that hears from every client. The queue serves it once somebody
    /// receives from it.
    pub fn listening(fd: OwnedFd) -> io::Result<Datagrams> {
        Ok(Datagrams {
            way: RefCell::new(Way::Plain(udp::Datagrams::listening(fd)?)),
            left: Cell::new(None),
        })
    }

    /// Opens a socket that sends to `addr` and hears from it alone.
    pub fn connected(addr: SocketAddr, buffer: usize) -> io::Result<Datagrams> {
        let takes = CORE.with_borrow(|core| core.as_ref().is_some_and(|core| core.takes_datagrams));
        let fd = udp::connect(addr, buffer)?;
        Ok(Datagrams {
            way: RefCell::new(Way::Plain(udp::Datagrams::new(fd, false)?)),
            left: Cell::new(takes.then_some(WORTH)),
        })
    }

    /// Fills `batch` with what has arrived, and says how many messages that is.
    pub fn poll_recv(&self, cx: &mut Context<'_>, batch: &mut Batch) -> Poll<io::Result<usize>> {
        batch.clear();
        self.attach()?;
        match &*self.way.borrow() {
            Way::Plain(socket) => {
                let received = ready!(socket.poll_recv(cx, &mut batch.plain));
                if let Ok(n) = received {
                    self.carried(n);
                }
                Poll::Ready(received)
            }
            Way::Served { served, listens } => match served.take(batch, listens.is_some()) {
                0 => served.with(|core, handle| {
                    let slot = core.slot(handle);
                    if let Some(code) = slot.error.take() {
                        return Poll::Ready(Err(io::Error::from_raw_os_error(code)));
                    }
                    keep(&mut slot.reader, cx);
                    Poll::Pending
                }),
                n => Poll::Ready(Ok(n)),
            },
        }
    }

    /// Fills `batch` with what is there now, past an error. Says how many messages that is.
    pub fn recv_rest(&self, batch: &mut Batch) -> usize {
        batch.clear();
        match &*self.way.borrow() {
            Way::Plain(socket) => socket.recv_rest(&mut batch.plain),
            Way::Served { served, listens } => served.take(batch, listens.is_some()),
        }
    }

    /// Lets go of a socket that listens, so that another process can read it. `last` gets what was
    /// already taken out of it.
    pub fn rest(&self, batch: &mut Batch, mut last: impl FnMut(&mut Batch, usize)) {
        let plain = match &*self.way.borrow() {
            Way::Served {
                served,
                listens: Some(fd),
            } => {
                served.end();
                while let n @ 1.. = self.recv_rest(batch) {
                    last(batch, n);
                }
                fd.try_clone().and_then(udp::Datagrams::listening)
            }
            _ => return,
        };
        match plain {
            Ok(socket) => drop(self.way.replace(Way::Plain(socket))),
            Err(e) => warning!("late answers to UDP clients are lost: {e}"),
        }
    }

    /// Has the queue serve a socket that listens, or that has carried enough. The first fails while
    /// another process has the socket.
    fn attach(&self) -> io::Result<()> {
        let served = match &*self.way.borrow() {
            Way::Plain(socket) if socket.listens() => Served::datagrams(socket.fd())
                .map(|served| (served, Some(socket.fd().try_clone_to_owned()))),
            Way::Plain(socket) if self.left.get() == Some(0) => {
                self.left.set(None);
                Served::datagrams(socket.fd()).map(|served| (served, None))
            }
            _ => None,
        };
        if let Some((served, fd)) = served {
            let listens = fd.transpose()?;
            self.way.replace(Way::Served { served, listens });
        }
        Ok(())
    }

    /// Counts messages of a plain socket, and says whether that makes them enough.
    fn carried(&self, messages: usize) -> bool {
        let Some(left @ 1..) = self.left.get() else {
            return false;
        };
        let left = left.saturating_sub(messages as u32);
        self.left.set(Some(left));
        left == 0
    }

    /// Sends messages, `to` a peer if the socket is one that listens. Each has the size of its
    /// datagrams.
    pub fn send<'a>(
        &self,
        messages: impl Iterator<Item = (&'a [u8], usize)>,
        to: Option<&Address>,
    ) -> Sent {
        match &*self.way.borrow() {
            Way::Plain(socket) => {
                let sent = socket.send(messages, to.map(Address::plain).as_ref());
                Sent {
                    enough: self.carried(1),
                    ..sent
                }
            }
            Way::Served { served, .. } => {
                for (bytes, size) in messages {
                    let label = label(to, bytes.len(), size);
                    served.with(|core, handle| core.send_run(handle, label, bytes));
                }
                served.sent()
            }
        }
    }
}

impl Served {
    fn datagrams(fd: BorrowedFd<'_>) -> Option<Served> {
        CORE.with_borrow_mut(|core| {
            let core = core.as_mut().filter(|core| core.takes_datagrams)?;
            match core.queue.attach_datagrams(fd.as_raw_fd()) {
                Ok(handle) => Some(core.serve(handle, Some(0))),
                Err(error) => {
                    if error.0 == libc::EINVAL {
                        static SAID: Once = Once::new();
                        core.takes_datagrams = false;
                        SAID.call_once(|| {
                            info!("this kernel's queues take no datagrams: UDP forwards use epoll");
                        });
                    }
                    None
                }
            }
        })
    }

    fn take(&self, batch: &mut Batch, listens: bool) -> usize {
        self.with(|core, handle| {
            while batch.runs.len() < BATCH
                && let Some(piece) = core.next_piece(handle)
            {
                batch.runs.push(Run::new(piece, handle, listens));
            }
            batch.runs.len()
        })
    }

    /// Nothing arrives after this. What did is still there.
    fn end(&self) {
        self.with(|core, handle| {
            core.push(Op {
                code: CLOSE,
                handle,
                ..Op::default()
            });
            core.turn();
        });
    }

    fn pass_on(&self, lent: Lent, size: usize, to: Option<&Address>) {
        let label = label(to, lent.len(), size);
        if lent.is_empty() || lent.piece.moved.is_some() {
            return self.with(|core, handle| core.send_run(handle, label, &lent));
        }
        self.with(|core, handle| {
            let (data, data_len) = match &label {
                Some(label) => (core.gather(&[IoSlice::new(bytes_of(label))], LABEL), LABEL),
                None => (0, 0),
            };
            let code = if label.is_some() {
                SEND | LABELED
            } else {
                SEND
            };
            core.push(Op {
                code: code | GIVES,
                handle,
                data,
                data_len: data_len as u32,
                lent: lent.as_ptr() as u64,
                lent_len: lent.len() as u32,
                from: lent.from,
                credit: lent.piece.len,
            });
            std::mem::forget(lent);
        });
    }

    /// The queue tells of a loss in a later turn, so this is of what was sent before.
    fn sent(&self) -> Sent {
        let lost = self.with(|core, handle| core.slot(handle).datagrams.replace(0));
        Sent {
            lost: lost.unwrap_or(0).into(),
            ..Sent::default()
        }
    }
}

impl Core {
    fn send_run(&mut self, handle: u32, label: Option<Label>, bytes: &[u8]) {
        let bufs = [
            IoSlice::new(label.as_ref().map_or(&[], bytes_of)),
            IoSlice::new(bytes),
        ];
        let total = total_len(&bufs);
        let data = self.gather(&bufs, total);
        self.push(Op {
            code: if label.is_some() {
                SEND | LABELED
            } else {
                SEND
            },
            handle,
            data,
            data_len: total as u32,
            ..Op::default()
        });
    }
}

const LABEL: usize = size_of::<Label>();

fn bytes_of(label: &Label) -> &[u8] {
    // SAFETY: a label is integers without padding.
    unsafe { std::slice::from_raw_parts((&raw const *label).cast(), LABEL) }
}

/// What a message of `len` bytes needs in front of it. A connected socket takes a single datagram
/// without.
fn label(to: Option<&Address>, len: usize, size: usize) -> Option<Label> {
    let is_run = len > size;
    (to.is_some() || is_run || len == 0).then(|| Label {
        names: to.map_or_else(Names::default, |to| to.0),
        each: if is_run { size as u32 } else { 0 },
        ..Label::default()
    })
}

/// A peer in the form that a send takes. Every session holds one.
pub(crate) struct Address(Names);

impl Address {
    pub fn of(peer: &Peer) -> Address {
        let any = match peer.remote {
            SocketAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            SocketAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        };
        let local = SocketAddr::new(peer.local.unwrap_or(any), 0);
        Address(Names::new(peer.remote, local))
    }

    fn plain(&self) -> udp::Address {
        udp::Address::of(&peer(&self.0).expect("it was made of one"))
    }
}

fn peer(names: &Names) -> Option<Peer> {
    let (remote, local) = names.ends()?;
    // What a multicast or a broadcast was sent to is no address to answer from.
    let answers = |ip: &IpAddr| match ip {
        IpAddr::V4(v4) if v4.is_broadcast() => false,
        ip => !ip.is_unspecified() && !ip.is_multicast(),
    };
    let local = Some(local.ip()).filter(answers);
    Some(Peer { remote, local })
}

/// Messages that were received at once.
#[derive(Default)]
pub(crate) struct Batch {
    /// What the queue lent, or else nothing, and then the messages are the plain ones.
    runs: SmallVec<Run, BATCH>,
    plain: udp::Batch,
}

struct Run {
    /// Who sent it, on a socket that listens.
    peer: Option<Peer>,
    len: usize,
    /// The size of its datagrams. Only the last can be shorter.
    size: usize,
    /// Its bytes, until they are passed on.
    lent: Option<Lent>,
}

impl Run {
    fn new(piece: Piece, from: u32, listens: bool) -> Run {
        // SAFETY: the kernel put a label in front of the bytes, and it is there for as long as
        // they are.
        let label = unsafe { (piece.at as *const Label).read_unaligned() };
        let len = piece.bytes().len();
        Run {
            peer: listens.then(|| peer(&label.names)).flatten(),
            len,
            size: match label.each {
                0 => len,
                each => each as usize,
            },
            lent: Some(Lent { piece, len, from }),
        }
    }
}

impl Batch {
    /// Gives back what was not passed on.
    pub fn clear(&mut self) {
        self.runs.clear();
        self.plain.clear();
    }

    pub fn peer(&self, message: usize) -> Option<Peer> {
        match self.runs.is_empty() {
            true => self.plain.peer(message),
            false => self.runs[message].peer,
        }
    }

    /// How many bytes the messages have.
    pub fn len(&self, messages: Range<usize>) -> u64 {
        match self.runs.is_empty() {
            true => self.plain.len(messages),
            false => self.runs[messages].iter().map(|run| run.len as u64).sum(),
        }
    }

    /// How many datagrams the messages are.
    pub fn count(&self, messages: Range<usize>) -> u64 {
        match self.runs.is_empty() {
            true => self.plain.count(messages),
            false => {
                let runs = self.runs[messages].iter();
                runs.map(|run| run.len.div_ceil(run.size.max(1)).max(1) as u64)
                    .sum()
            }
        }
    }

    fn message(&self, message: usize) -> (&[u8], usize) {
        match self.runs.is_empty() {
            true => self.plain.message(message),
            false => {
                let run = &self.runs[message];
                (run.lent.as_deref().unwrap_or_default(), run.size)
            }
        }
    }

    pub fn datagrams(&self, message: usize) -> impl ExactSizeIterator<Item = &[u8]> {
        let (bytes, size) = self.message(message);
        udp::datagrams(bytes, size)
    }

    /// Sends the messages on through `socket`, `to` a peer if it is one that listens.
    pub fn pass_on(
        &mut self,
        messages: Range<usize>,
        socket: &Datagrams,
        to: Option<&Address>,
    ) -> Sent {
        match &*socket.way.borrow() {
            Way::Served { served, .. } if !self.runs.is_empty() => {
                for run in &mut self.runs[messages] {
                    if let Some(lent) = run.lent.take() {
                        served.pass_on(lent, run.size, to);
                    }
                }
                served.sent()
            }
            Way::Plain(plain) if self.runs.is_empty() => {
                let to = to.map(Address::plain);
                let sent = self.plain.pass_on(messages, plain, to.as_ref());
                Sent {
                    enough: socket.carried(1),
                    ..sent
                }
            }
            _ => socket.send(messages.map(|i| self.message(i)), to),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{on_a_core, on_a_core_with, pattern};
    use super::super::{CORE, MOVED};
    use super::*;
    use std::future::poll_fn;
    use std::net::UdpSocket;
    use std::time::Duration;

    const LIMIT: Duration = Duration::from_secs(5);

    fn bound(addr: &str) -> (UdpSocket, SocketAddr) {
        let sock = UdpSocket::bind(addr).unwrap();
        sock.set_read_timeout(Some(LIMIT)).unwrap();
        let at = sock.local_addr().unwrap();
        (sock, at)
    }

    fn listening(addr: &str) -> (Datagrams, SocketAddr) {
        let (sock, at) = bound(addr);
        sock.set_nonblocking(true).unwrap();
        (Datagrams::listening(sock.into()).unwrap(), at)
    }

    async fn take(socket: &Datagrams, batch: &mut Batch) -> io::Result<usize> {
        let taken = poll_fn(|cx| socket.poll_recv(cx, batch));
        tokio::time::timeout(LIMIT, taken).await.expect("a message")
    }

    async fn settle() {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    /// A socket that has carried enough for the queue.
    fn busy(to: SocketAddr, buffer: usize) -> Datagrams {
        let socket = Datagrams::connected(to, buffer).unwrap();
        socket.left.set(Some(0));
        socket.attach().unwrap();
        socket
    }

    fn is_served(socket: &Datagrams) -> bool {
        matches!(&*socket.way.borrow(), Way::Served { .. })
    }

    fn takes_datagrams() -> bool {
        let takes = CORE.with_borrow(|core| core.as_ref().is_some_and(|core| core.takes_datagrams));
        if !takes {
            eprintln!("skipped: this kernel's queues take no datagrams");
        }
        takes
    }

    #[test]
    fn datagrams_go_through_with_their_bounds_and_answers_come_from_where_the_client_sent_to() {
        for any in ["0.0.0.0:0", "[::]:0"] {
            on_a_core(async {
                let (ours, at) = listening(any);
                let near = if at.is_ipv4() { "127.0.0.1" } else { "::1" };
                let to = SocketAddr::new(near.parse().unwrap(), at.port());
                let (client, _) = bound(&SocketAddr::new(to.ip(), 0).to_string());
                let (origin, there) = bound(&SocketAddr::new(to.ip(), 0).to_string());
                let to_origin = busy(there, 1 << 20);
                if !takes_datagrams() {
                    return;
                }
                let sizes = [1200, 1200, 1200, 1200, 700, 1, 0, 1472, 9000, 65_000];
                let sent: Vec<Vec<u8>> = sizes.iter().map(|&size| pattern(size)).collect();
                for datagram in &sent {
                    client.send_to(datagram, to).unwrap();
                }
                let (mut batch, mut seen, mut from) = (Batch::default(), Vec::new(), None);
                while seen.len() < sizes.len() {
                    let n = take(&ours, &mut batch).await.unwrap();
                    assert!(is_served(&ours) && is_served(&to_origin));
                    from = batch.peer(n - 1);
                    let datagrams = (0..n).flat_map(|i| batch.datagrams(i));
                    seen.extend(datagrams.map(<[u8]>::to_vec));
                    assert_eq!(batch.count(0..n) as usize, batch_len(&batch, n));
                    batch.pass_on(0..n, &to_origin, None);
                }
                assert!(seen == sent);
                settle().await;
                let mut room = vec![0; 1 << 16];
                let mut session = None;
                for datagram in &sent {
                    let (len, addr) = origin.recv_from(&mut room).unwrap();
                    assert!(room[..len] == datagram[..], "{len} of {}", datagram.len());
                    session = Some(addr);
                }

                let from = from.unwrap();
                assert_eq!(from.remote, client.local_addr().unwrap());
                assert_eq!(from.local, Some(to.ip()));
                for datagram in &sent {
                    origin.send_to(datagram, session.unwrap()).unwrap();
                }
                let (client_at, mut passed) = (Address::of(&from), 0);
                while passed < sizes.len() {
                    let n = take(&to_origin, &mut batch).await.unwrap();
                    passed += batch.count(0..n) as usize;
                    batch.pass_on(0..n, &ours, Some(&client_at));
                }
                settle().await;
                for datagram in &sent {
                    let (len, addr) = client.recv_from(&mut room).unwrap();
                    assert!(room[..len] == datagram[..] && addr == to);
                }
            });
        }
    }

    fn batch_len(batch: &Batch, messages: usize) -> usize {
        (0..messages).map(|i| batch.datagrams(i).len()).sum()
    }

    #[test]
    fn what_came_before_a_socket_goes_to_another_process_is_told_and_the_rest_stays() {
        on_a_core(async {
            let (ours, at) = listening("127.0.0.1:0");
            let (client, _) = bound("127.0.0.1:0");
            let mut batch = Batch::default();
            client.send_to(b"first", at).unwrap();
            assert_eq!(take(&ours, &mut batch).await.unwrap(), 1);
            if !takes_datagrams() {
                return;
            }
            let from = Address::of(&batch.peer(0).unwrap());
            for i in 0..100 {
                client.send_to(&[i], at).unwrap();
            }
            settle().await;
            let mut told = Vec::new();
            ours.rest(&mut batch, |batch, n| {
                let datagrams = (0..n).flat_map(|i| batch.datagrams(i));
                told.extend(datagrams.map(|datagram| datagram[0]));
            });
            assert!(told.iter().copied().eq(0..100), "{told:?}");
            assert!(!is_served(&ours));

            client.send_to(b"later", at).unwrap();
            settle().await;
            assert_eq!(
                ours.send([(&b"late"[..], 4)].into_iter(), Some(&from)).lost,
                0
            );
            let mut room = [0; 16];
            assert_eq!(client.recv_from(&mut room).unwrap(), (4, at));

            assert_eq!(take(&ours, &mut batch).await.unwrap(), 1);
            assert_eq!(batch.datagrams(0).next(), Some(&b"later"[..]));
            assert!(is_served(&ours), "it is served again");
        });
    }

    #[test]
    fn a_socket_goes_to_the_queue_once_it_has_carried_enough_and_loses_nothing() {
        on_a_core(async {
            let (origin, there) = bound("127.0.0.1:0");
            let socket = Datagrams::connected(there, 1 << 20).unwrap();
            if !takes_datagrams() {
                return;
            }
            let one = || [(&b"question"[..], 8)].into_iter();
            assert!(!socket.send(one(), None).enough);
            let (_, session) = origin.recv_from(&mut [0; 16]).unwrap();
            let mut batch = Batch::default();
            for i in 0..50 {
                origin.send_to(&[i], session).unwrap();
                if i % 10 != 9 {
                    continue;
                }
                settle().await;
                assert_eq!(is_served(&socket), i > 19);
                let mut answers = Vec::new();
                while answers.len() < 10 {
                    let n = take(&socket, &mut batch).await.unwrap();
                    let datagrams = (0..n).flat_map(|i| batch.datagrams(i));
                    answers.extend(datagrams.map(|datagram| datagram[0]));
                }
                assert!(answers.iter().copied().eq(i - 9..=i), "{answers:?}");
            }
        });
    }

    #[test]
    fn a_socket_that_only_sends_says_when_it_has_carried_enough() {
        on_a_core(async {
            let (origin, there) = bound("127.0.0.1:0");
            let socket = Datagrams::connected(there, 1 << 20).unwrap();
            if !takes_datagrams() {
                return;
            }
            let one = || [(&b"news"[..], 4)].into_iter();
            let enough = (0..WORTH).position(|_| socket.send(one(), None).enough);
            assert_eq!(enough, Some(WORTH as usize - 1));
            socket.send(one(), None);
            let waits = poll_fn(|cx| Poll::Ready(socket.poll_recv(cx, &mut Batch::default())));
            assert!(waits.await.is_pending() && is_served(&socket));
            assert!(!socket.send(one(), None).enough);
            settle().await;
            for _ in 0..WORTH + 2 {
                assert_eq!(origin.recv_from(&mut [0; 16]).unwrap().0, 4);
            }
        });
    }

    #[test]
    fn a_refusal_comes_after_what_the_origin_sent_before_it_stopped() {
        on_a_core(async {
            let (origin, there) = bound("127.0.0.1:0");
            let socket = busy(there, 1 << 20);
            if !takes_datagrams() {
                return;
            }
            socket.send([(&b"question"[..], 8)].into_iter(), None);
            settle().await;
            let (_, session) = origin.recv_from(&mut [0; 16]).unwrap();
            origin.send_to(b"answer", session).unwrap();
            drop(origin);
            socket.send([(&b"another"[..], 7)].into_iter(), None);
            settle().await;
            let mut batch = Batch::default();
            assert_eq!(take(&socket, &mut batch).await.unwrap(), 1);
            assert_eq!(batch.datagrams(0).next(), Some(&b"answer"[..]));
            let refused = take(&socket, &mut batch).await.unwrap_err();
            assert_eq!(refused.kind(), io::ErrorKind::ConnectionRefused);
            assert_eq!(socket.recv_rest(&mut batch), 0);
        });
    }

    #[test]
    fn what_no_address_can_send_is_counted_as_lost() {
        on_a_core(async {
            let (ours, at) = listening("127.0.0.1:0");
            let (client, client_at) = bound("127.0.0.1:0");
            let mut batch = Batch::default();
            client.send_to(b"hello", at).unwrap();
            take(&ours, &mut batch).await.unwrap();
            if !takes_datagrams() {
                return;
            }
            let to = Address::of(&Peer {
                remote: client_at,
                local: Some("192.0.2.1".parse().unwrap()),
            });
            let one = || [(&b"answer"[..], 6)].into_iter();
            assert_eq!(ours.send(one(), Some(&to)).lost, 0);
            settle().await;
            assert_eq!(ours.send(one(), Some(&to)).lost, 1);
        });
    }

    #[test]
    fn unread_datagrams_do_not_keep_the_memory_from_others() {
        on_a_core_with(1 << 20, async {
            let (sender, _) = bound("127.0.0.1:0");
            let to = sender.local_addr().unwrap();
            let sockets: Vec<Datagrams> = (0..8).map(|_| busy(to, 4 << 20)).collect();
            for socket in &sockets {
                socket.send([(&b"here"[..], 4)].into_iter(), None);
            }
            if !takes_datagrams() {
                return;
            }
            settle().await;
            let datagram = pattern(60_000);
            let mut addresses = Vec::new();
            for _ in &sockets {
                addresses.push(sender.recv_from(&mut [0; 8]).unwrap().1);
            }
            for _ in 0..4 {
                for &address in &addresses {
                    sender.send_to(&datagram, address).unwrap();
                }
                settle().await;
            }
            const { assert!(8 * 4 * 60_000 < MOVED) };
            let mut batch = Batch::default();
            for socket in &sockets {
                let mut got = 0;
                while got < 4 {
                    let n = take(socket, &mut batch).await.unwrap();
                    for i in 0..n {
                        assert!(batch.datagrams(i).all(|one| one == datagram));
                    }
                    got += batch.count(0..n);
                }
            }
        });
    }
}
