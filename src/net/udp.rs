//! Sockets whose datagrams go on to another socket, many with one system call.

use super::cvt;
#[cfg(target_os = "linux")]
use crate::spare::Spare;
use smallvec::SmallVec;
use std::cell::Cell;
#[cfg(target_os = "linux")]
use std::cell::RefCell;
use std::io;
use std::mem::MaybeUninit;
use std::net::{IpAddr, SocketAddr};
use std::ops::Range;
#[cfg(target_os = "epitaph")]
use std::os::fd::{AsFd, BorrowedFd};
use std::os::fd::{AsRawFd, OwnedFd};
use std::ptr::NonNull;
use std::task::{Context, Poll, ready};
use tokio::io::Interest;
use tokio::io::unix::AsyncFd;

/// How many messages one call takes.
pub(crate) const BATCH: usize = 32;

/// The largest message. On Linux one can be a run: datagrams of one size that the kernel has put
/// together (GRO). It takes a run back to send, and splits it (GSO).
const ROOM: usize = 64 * 1024;

/// A client, and the address of this machine that it sends to. Its answers come from there.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct Peer {
    pub remote: SocketAddr,
    pub local: Option<IpAddr>,
}

pub(crate) struct Datagrams {
    fd: AsyncFd<OwnedFd>,
    /// Whether the socket is one that hears from every client.
    listens: bool,
    /// Whether the device behind it takes runs.
    runs: Cell<bool>,
    #[cfg(target_os = "linux")]
    v6: bool,
}

/// What became of messages that were passed on.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Sent {
    /// Datagrams that did not fit into the socket's buffer or met an error.
    pub lost: u64,
    /// The machine at the other end has said that nothing listens there.
    pub refused: bool,
    /// The socket has carried enough for the queue of Epitaph's kernel, which takes it on when it
    /// is next received from.
    pub enough: bool,
}

impl Datagrams {
    /// Takes a bound socket that hears from every client.
    pub fn listening(fd: OwnedFd) -> io::Result<Datagrams> {
        let bound = socket2::SockRef::from(&fd).local_addr()?.as_socket();
        let v6 = bound.is_some_and(|addr| addr.is_ipv6());
        // A socket bound to one address sends from it, and is spared the word on each datagram.
        let any = bound.is_none_or(|addr| addr.ip().is_unspecified()).into();
        match v6 {
            true => set(&fd, libc::IPPROTO_IPV6, libc::IPV6_RECVPKTINFO, any)?,
            false => set(&fd, libc::IPPROTO_IP, libc::IP_PKTINFO, any)?,
        }
        #[cfg(target_os = "linux")]
        allow_fragments(&fd, v6);
        Datagrams::new(fd, true)
    }

    /// Opens a socket that sends to `addr` and hears from it alone.
    #[cfg(any(test, not(target_os = "epitaph")))]
    pub fn connected(addr: SocketAddr, buffer: usize) -> io::Result<Datagrams> {
        Ok(Datagrams {
            #[cfg(target_os = "linux")]
            v6: addr.is_ipv6(),
            ..Datagrams::new(connect(addr, buffer)?, false)?
        })
    }

    #[cfg(target_os = "epitaph")]
    pub(super) fn listens(&self) -> bool {
        self.listens
    }

    #[cfg(target_os = "epitaph")]
    pub(super) fn fd(&self) -> BorrowedFd<'_> {
        self.fd.get_ref().as_fd()
    }

    pub(super) fn new(fd: OwnedFd, listens: bool) -> io::Result<Datagrams> {
        #[cfg(target_os = "linux")]
        let runs = set(&fd, libc::SOL_UDP, libc::UDP_GRO, 1).is_ok();
        #[cfg(not(target_os = "linux"))]
        let runs = false;
        // SAFETY: the `AsyncFd` owns `fd`, which stays open and the same until it is dropped.
        let fd = unsafe { AsyncFd::register_with_interest(fd, Interest::READABLE) }?;
        Ok(Datagrams {
            fd,
            listens,
            runs: Cell::new(runs),
            #[cfg(target_os = "linux")]
            v6: false,
        })
    }

    /// Parts the socket from its origin. It gives up its port with that, so nothing reaches it.
    #[cfg(target_os = "linux")]
    fn part(&self) -> io::Result<()> {
        // SAFETY: an address is plain data, and the kernel reads no more of this one than its
        // family.
        unsafe {
            let mut nobody: libc::sockaddr = std::mem::zeroed();
            nobody.sa_family = libc::AF_UNSPEC as libc::sa_family_t;
            let len = size_of::<libc::sockaddr>() as libc::socklen_t;
            cvt(libc::connect(self.fd.get_ref().as_raw_fd(), &raw const nobody, len) as isize)?;
        }
        Ok(())
    }

    /// Connects a parted socket to `addr`, from another port. Says whether it is as good as new.
    #[cfg(target_os = "linux")]
    fn connect_again(&self, addr: SocketAddr) -> bool {
        if socket2::SockRef::from(&self.fd)
            .connect(&addr.into())
            .is_err()
        {
            return false;
        }
        // Nothing was sent to `addr` yet, so what is there came before the socket was parted.
        let (fd, mut byte) = (self.fd.get_ref().as_raw_fd(), 0u8);
        // SAFETY: `byte` has room for the one byte asked for.
        while unsafe { libc::recv(fd, (&raw mut byte).cast(), 1, libc::MSG_DONTWAIT) } >= 0
            || io::Error::last_os_error().kind() != io::ErrorKind::WouldBlock
        {}
        // Tokio keeps in mind that an origin has refused.
        let mut cx = Context::from_waker(std::task::Waker::noop());
        self.poll_refused(&mut cx).is_pending()
    }

    /// Fills `batch` with what has arrived, and says how many messages that is.
    pub fn poll_recv(&self, cx: &mut Context<'_>, batch: &mut Batch) -> Poll<io::Result<usize>> {
        loop {
            let mut guard = match self.fd.poll_read_ready(cx) {
                Poll::Ready(guard) => guard?,
                Poll::Pending => return self.poll_refused(cx).map(Err),
            };
            match batch.receive(self) {
                Ok(n) => {
                    // The queue is empty: the next wait is on epoll, not on an EAGAIN receive.
                    if MANY && n < BATCH {
                        guard.clear_ready();
                    }
                    return Poll::Ready(Ok(n));
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => guard.clear_ready(),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Poll::Ready(Err(e)),
            }
        }
    }

    /// Fills `batch` with what is there now, past an error, which the kernel tells first. Says how
    /// many messages that is.
    pub fn recv_rest(&self, batch: &mut Batch) -> usize {
        let mut calls = (0..2).map(|_| batch.receive(self));
        calls.find_map(Result::ok).unwrap_or(0)
    }

    /// Lets another process read the socket. A receive takes no more out of it than it returns.
    #[cfg(not(target_os = "epitaph"))]
    pub fn rest(&self, _: &mut Batch, _: impl FnMut(&mut Batch, usize)) {}

    /// Without a datagram, a refusal is an error alone to epoll. `mio` reads that as a closed
    /// write side, which only waiting to write notices.
    fn poll_refused(&self, cx: &mut Context<'_>) -> Poll<io::Error> {
        if self.listens {
            return Poll::Pending;
        }
        let refused = io::ErrorKind::ConnectionRefused.into();
        Poll::Ready(
            ready!(self.fd.poll_write_ready(cx))
                .err()
                .unwrap_or(refused),
        )
    }

    /// Sends messages, `to` a peer if the socket is one that listens. Each has the size of its
    /// datagrams.
    pub fn send<'a>(
        &self,
        mut messages: impl Iterator<Item = (&'a [u8], usize)>,
        to: Option<&Address>,
    ) -> Sent {
        let single = match messages.size_hint() {
            (1, Some(1)) => messages.next(),
            _ => None,
        };
        let mut sent = Sent::default();
        if let Some((datagram, size)) = single
            && datagram.len() == size
        {
            match self.send_one(datagram, to) {
                Ok(()) => return sent,
                Err(e) => sent.refused = e.kind() == io::ErrorKind::ConnectionRefused,
            }
        }
        let mut out = Runs::default();
        for (bytes, size) in single.into_iter().chain(messages) {
            if self.runs.get() {
                out.push(bytes, size, true);
            } else {
                for datagram in datagrams(bytes, size) {
                    out.push(datagram, datagram.len(), false);
                }
            }
        }
        self.send_all(&out, to, &mut sent);
        sent
    }

    /// Sends one datagram, unless that takes more than a plain call.
    fn send_one(&self, datagram: &[u8], to: Option<&Address>) -> io::Result<()> {
        let (name, len) = match to {
            Some(to) if to.source.is_some() => return Err(io::ErrorKind::Unsupported.into()),
            Some(to) => ((&raw const to.name).cast(), to.len),
            None => (std::ptr::null(), 0),
        };
        // SAFETY: the datagram and the address are valid for their lengths.
        let sent = unsafe {
            libc::sendto(
                self.fd.get_ref().as_raw_fd(),
                datagram.as_ptr().cast(),
                datagram.len(),
                SEND,
                name,
                len,
            )
        };
        match sent {
            0.. => Ok(()),
            _ => Err(io::Error::last_os_error()),
        }
    }

    fn send_all(&self, out: &Runs, to: Option<&Address>, sent: &mut Sent) {
        let mut runs = &out.runs[..];
        while let [first, rest @ ..] = runs {
            match self.send_first(out, runs, to) {
                Ok(n) => runs = &runs[n..],
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    sent.lost += runs.iter().map(Run::datagrams).sum::<u64>();
                    return;
                }
                // An earlier datagram met this. None of those at hand has been sent.
                Err(e) if e.kind() == io::ErrorKind::ConnectionRefused && !sent.refused => {
                    sent.refused = true;
                }
                Err(e) if first.datagrams() > 1 => {
                    // The device takes no runs, or the datagrams of this one have to go in
                    // fragments, which a run cannot.
                    if e.raw_os_error() == Some(libc::EIO) {
                        self.runs.set(false);
                    }
                    let mut apart = Runs::default();
                    for part in &out.parts[first.parts.clone()] {
                        for datagram in part.chunks(first.size) {
                            apart.push(datagram, datagram.len(), false);
                        }
                    }
                    self.send_all(&apart, to, sent);
                    runs = rest;
                }
                Err(_) => {
                    sent.lost += 1;
                    runs = rest;
                }
            }
        }
    }

    /// Sends each run as one message, and says how many went before one that did not.
    fn send_first(&self, out: &Runs, runs: &[Run], to: Option<&Address>) -> io::Result<usize> {
        let mut parts: SmallVec<libc::iovec, BATCH> = SmallVec::new();
        parts.extend(out.parts.iter().map(|part| libc::iovec {
            iov_base: part.as_ptr().cast_mut().cast(),
            iov_len: part.len(),
        }));
        let mut controls: SmallVec<Control, BATCH> = SmallVec::new();
        controls.extend(runs.iter().map(|run| {
            let source = to.and_then(|to| to.source);
            let mut control = source.map_or(Control::EMPTY, Control::from_address);
            if run.datagrams() > 1 {
                control.run_of(run.size);
            }
            control
        }));
        let mut headers: SmallVec<Header, BATCH> = SmallVec::new();
        for (run, control) in runs.iter().zip(&mut controls) {
            let mut header = Header::of(&mut parts[run.parts.clone()]);
            if let Some(to) = to {
                header.message.msg_name = (&raw const to.name).cast_mut().cast();
                header.message.msg_namelen = to.len;
            }
            if control.len > 0 {
                header.message.msg_control = control.bytes.as_mut_ptr().cast();
                header.message.msg_controllen = control.len as _;
            }
            headers.push(header);
        }
        // SAFETY: every header points at a name, at parts and at a control message that outlive
        // the call, and the kernel only reads through them.
        unsafe { send(self.fd.get_ref(), &mut headers) }
    }
}

/// Sockets whose sessions are over, for the next ones. To open and to close one takes the kernel
/// longer than all else that it does for a client with one question, and what it does after a close
/// holds up the clients that come then.
#[cfg(target_os = "linux")]
#[derive(Default)]
pub(crate) struct Parted {
    v4: RefCell<Spare<Datagrams>>,
    v6: RefCell<Spare<Datagrams>>,
}

#[cfg(target_os = "linux")]
impl Parted {
    const MOST: usize = 64;

    fn of(&self, v6: bool) -> &RefCell<Spare<Datagrams>> {
        if v6 { &self.v6 } else { &self.v4 }
    }

    pub fn keep(&self, socket: Datagrams) {
        let mut spare = self.of(socket.v6).borrow_mut();
        if spare.len() < Self::MOST && socket.part().is_ok() {
            spare.push(socket);
        }
    }

    pub fn connected(&self, addr: SocketAddr) -> Option<Datagrams> {
        let socket = self.of(addr.is_ipv6()).borrow_mut().pop()?;
        socket.connect_again(addr).then_some(socket)
    }

    pub fn trim(&self) -> usize {
        self.v4.borrow_mut().trim_with(drop) + self.v6.borrow_mut().trim_with(drop)
    }
}

/// Opens a socket that is connected to `addr`.
pub(super) fn connect(addr: SocketAddr, buffer: usize) -> io::Result<OwnedFd> {
    let sock = super::nonblocking(addr, socket2::Type::DGRAM)?;
    // Best effort: the kernel caps the sizes at net.core.rmem_max and wmem_max.
    let _ = sock.set_recv_buffer_size(buffer);
    let _ = sock.set_send_buffer_size(buffer);
    sock.connect(&addr.into())?;
    let fd = sock.into();
    #[cfg(target_os = "linux")]
    allow_fragments(&fd, addr.is_ipv6());
    Ok(fd)
}

/// The datagrams of `size` that a message has. An empty one is one too.
pub(super) fn datagrams(bytes: &[u8], size: usize) -> impl ExactSizeIterator<Item = &[u8]> {
    let size = size.max(1);
    (0..bytes.len().div_ceil(size).max(1))
        .map(move |i| &bytes[i * size..bytes.len().min((i + 1) * size)])
}

/// What goes out with one call.
#[derive(Default)]
struct Runs<'a> {
    parts: SmallVec<&'a [u8], BATCH>,
    runs: SmallVec<Run, BATCH>,
}

/// What goes out as one message: datagrams of `size`, of which the last can be shorter.
struct Run {
    parts: Range<usize>,
    size: usize,
    len: usize,
}

/// The most datagrams that every kernel takes in a run.
const RUN: usize = 64;

/// The largest datagram that single ones are put into a run for. Larger ones go in fragments on
/// most links, which a run cannot.
const JOINED: usize = 1472;

impl Run {
    fn datagrams(&self) -> u64 {
        self.len.div_ceil(self.size.max(1)).max(1) as u64
    }

    fn takes(&self, bytes: &[u8], size: usize) -> bool {
        let len = self.len + bytes.len();
        let fits = size == self.size || (size == bytes.len() && size < self.size);
        fits && (1..=JOINED).contains(&self.size)
            && !bytes.is_empty()
            && self.len.is_multiple_of(self.size)
            && len <= self.size * RUN
            && len <= ROOM - 1024
    }
}

impl<'a> Runs<'a> {
    /// Adds datagrams of `size`, to the last run if they can `join` it.
    fn push(&mut self, bytes: &'a [u8], size: usize, join: bool) {
        self.parts.push(bytes);
        let end = self.parts.len();
        match self.runs.last_mut() {
            Some(run) if join && run.takes(bytes, size) => {
                run.parts.end = end;
                run.len += bytes.len();
            }
            _ => self.runs.push(Run {
                parts: end - 1..end,
                size,
                len: bytes.len(),
            }),
        }
    }
}

/// A peer in the form that a send takes. Every session holds one.
pub(crate) struct Address {
    name: Name,
    len: libc::socklen_t,
    source: Option<IpAddr>,
}

impl Address {
    pub fn of(peer: &Peer) -> Address {
        let remote = socket2::SockAddr::from(peer.remote);
        let len = remote.len();
        assert!(len as usize <= size_of::<Name>());
        // SAFETY: all zeros is a valid value for each of its members.
        let mut name: Name = unsafe { std::mem::zeroed() };
        // SAFETY: both are valid for `len` bytes, and any bytes make a name.
        unsafe {
            let to = (&raw mut name).cast::<u8>();
            to.copy_from_nonoverlapping(remote.as_ptr().cast(), len as usize);
        }
        Address {
            name,
            len,
            source: peer.local,
        }
    }
}

/// Messages that were received with one call.
#[derive(Default)]
pub(crate) struct Batch {
    /// Comes with the first call: a core without a UDP forward needs none.
    room: Option<Room>,
    messages: SmallVec<Received, BATCH>,
}

#[derive(Clone, Copy)]
struct Received {
    /// Who sent it, on a socket that listens.
    peer: Option<Peer>,
    len: usize,
    /// The size of its datagrams. Only the last can be shorter.
    size: usize,
}

/// Where the kernel puts messages. The headers stay as they are from call to call, so that one
/// message costs nothing for the others that could have come.
struct Slots {
    /// Those for a connected socket, which leave the sender out, and those for one that listens.
    headers: [[Header; BATCH]; 2],
    parts: [libc::iovec; BATCH],
    names: [Name; BATCH],
    controls: [Control; BATCH],
    bytes: [[u8; ROOM]; BATCH],
}

/// The slots are reached through this pointer alone, as the headers point into them.
struct Room(NonNull<Slots>);

impl Room {
    fn new() -> Room {
        let slots = Box::into_raw(Box::<Slots>::new_uninit()).cast::<Slots>();
        for i in 0..BATCH {
            // SAFETY: every place is part of the allocation, and what a header points at lives
            // as long as the header.
            unsafe {
                let part = &raw mut (*slots).parts[i];
                part.write(libc::iovec {
                    iov_base: (&raw mut (*slots).bytes[i]).cast(),
                    iov_len: ROOM,
                });
                for listens in [false, true] {
                    let mut header = Header::of(std::ptr::slice_from_raw_parts_mut(part, 1));
                    if listens {
                        header.message.msg_name = (&raw mut (*slots).names[i]).cast();
                    }
                    header.message.msg_control = (&raw mut (*slots).controls[i].bytes).cast();
                    (&raw mut (*slots).headers[usize::from(listens)][i]).write(header);
                }
            }
        }
        // SAFETY: a box is never null.
        let room = Room(unsafe { NonNull::new_unchecked(slots) });
        room.reset(false, BATCH);
        room.reset(true, BATCH);
        room
    }

    /// Says again how much room the first `messages` have, over what the kernel has written.
    fn reset(&self, listens: bool, messages: usize) {
        for i in 0..messages {
            // SAFETY: `new` has written the header.
            unsafe {
                let message = &raw mut (*self.0.as_ptr()).headers[usize::from(listens)][i].message;
                (*message).msg_namelen = if listens { size_of::<Name>() as _ } else { 0 };
                (*message).msg_controllen = CONTROL as _;
            }
        }
    }
}

impl Drop for Room {
    fn drop(&mut self) {
        // SAFETY: `new` took it from a box of this type.
        drop(unsafe { Box::from_raw(self.0.as_ptr().cast::<MaybeUninit<Slots>>()) });
    }
}

impl Batch {
    fn receive(&mut self, socket: &Datagrams) -> io::Result<usize> {
        let room = self.room.get_or_insert_with(Room::new);
        self.messages.clear();
        let slots = room.0.as_ptr();
        let kind = usize::from(socket.listens);
        // SAFETY: every header points at a name, a part and a control message of its own.
        let received = unsafe {
            let headers = &raw mut (*slots).headers[kind];
            receive(socket.fd.get_ref(), headers.cast())
        };
        let count = received?;
        for i in 0..count {
            // SAFETY: the kernel has filled in the first `count` headers and what they point at.
            // A socket that listens hears the sender's address, of a family that fits.
            let received = unsafe {
                let header = &(*slots).headers[kind][i];
                let (local, run) = read_control(&header.message);
                let remote = match socket.listens {
                    true => read_name(&raw const (*slots).names[i]),
                    false => None,
                };
                let len = header.len as usize;
                Received {
                    peer: remote.map(|remote| Peer { remote, local }),
                    len,
                    size: run.filter(|&size| size > 0).unwrap_or(len),
                }
            };
            self.messages.push(received);
        }
        room.reset(socket.listens, count);
        Ok(count)
    }

    pub fn peer(&self, message: usize) -> Option<Peer> {
        self.messages[message].peer
    }

    /// How many bytes the messages have.
    pub fn len(&self, messages: Range<usize>) -> u64 {
        self.messages[messages].iter().map(|m| m.len as u64).sum()
    }

    /// How many datagrams the messages are.
    pub fn count(&self, messages: Range<usize>) -> u64 {
        messages.map(|i| self.datagrams(i).len() as u64).sum()
    }

    pub fn clear(&mut self) {
        self.messages.clear();
    }

    pub(super) fn bytes(&self, message: usize) -> &[u8] {
        let len = self.messages[message].len.min(ROOM);
        let slots = self.room.as_ref().expect("a message has room").0.as_ptr();
        // SAFETY: the kernel wrote the message's `len` bytes, and writes others only through
        // `receive`, which takes the batch for itself.
        unsafe { std::slice::from_raw_parts((&raw const (*slots).bytes[message]).cast(), len) }
    }

    pub(super) fn message(&self, message: usize) -> (&[u8], usize) {
        (self.bytes(message), self.messages[message].size)
    }

    pub fn datagrams(&self, message: usize) -> impl ExactSizeIterator<Item = &[u8]> {
        let (bytes, size) = self.message(message);
        datagrams(bytes, size)
    }

    /// Sends the messages on through `socket`, `to` a peer if it is one that listens.
    pub fn pass_on(
        &mut self,
        messages: Range<usize>,
        socket: &Datagrams,
        to: Option<&Address>,
    ) -> Sent {
        socket.send(messages.map(|i| self.message(i)), to)
    }
}

/// The kernel's `mmsghdr`, which not every system's `libc` has.
#[repr(C)]
struct Header {
    message: libc::msghdr,
    len: libc::c_uint,
}

impl Header {
    fn of(parts: *mut [libc::iovec]) -> Header {
        // SAFETY: all zeros is a header without anything.
        let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
        message.msg_iov = parts.cast();
        message.msg_iovlen = parts.len() as _;
        Header { message, len: 0 }
    }
}

const MANY: bool = cfg!(any(target_os = "linux", target_os = "epitaph"));

#[cfg(any(target_os = "linux", target_os = "epitaph"))]
const SEND: libc::c_int = libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL;
#[cfg(not(any(target_os = "linux", target_os = "epitaph")))]
const SEND: libc::c_int = 0;

/// # Safety
///
/// `headers` has to point at `BATCH` of them, which point at memory that the kernel may write to.
#[cfg(any(target_os = "linux", target_os = "epitaph"))]
unsafe fn receive(fd: &OwnedFd, headers: *mut Header) -> io::Result<usize> {
    const { assert!(size_of::<Header>() == size_of::<libc::mmsghdr>()) };
    // SAFETY: the caller's headers, laid out as `mmsghdr`, and no time limit.
    cvt(unsafe {
        libc::recvmmsg(
            fd.as_raw_fd(),
            headers.cast(),
            BATCH as _,
            libc::MSG_DONTWAIT as _,
            std::ptr::null_mut(),
        )
    } as isize)
}

/// # Safety
///
/// The headers have to point at memory that the kernel may read.
#[cfg(any(target_os = "linux", target_os = "epitaph"))]
unsafe fn send(fd: &OwnedFd, headers: &mut [Header]) -> io::Result<usize> {
    // SAFETY: the caller's headers, laid out as `mmsghdr`.
    unsafe {
        if let [one] = headers {
            return cvt(libc::sendmsg(fd.as_raw_fd(), &one.message, SEND)).map(|_| 1);
        }
        cvt(libc::sendmmsg(
            fd.as_raw_fd(),
            headers.as_mut_ptr().cast(),
            headers.len() as _,
            SEND as _,
        ) as isize)
    }
}

/// # Safety
///
/// `headers` has to point at one that points at memory that the kernel may write to.
#[cfg(not(any(target_os = "linux", target_os = "epitaph")))]
unsafe fn receive(fd: &OwnedFd, headers: *mut Header) -> io::Result<usize> {
    // SAFETY: the caller's header.
    unsafe {
        let n = cvt(libc::recvmsg(
            fd.as_raw_fd(),
            &raw mut (*headers).message,
            0,
        ))?;
        (*headers).len = n as libc::c_uint;
    }
    Ok(1)
}

/// # Safety
///
/// The headers have to point at memory that the kernel may read.
#[cfg(not(any(target_os = "linux", target_os = "epitaph")))]
unsafe fn send(fd: &OwnedFd, headers: &mut [Header]) -> io::Result<usize> {
    // SAFETY: the caller's header.
    cvt(unsafe { libc::sendmsg(fd.as_raw_fd(), &headers[0].message, SEND) }).map(|_| 1)
}

const fn space(len: usize) -> usize {
    // SAFETY: arithmetic only.
    unsafe { libc::CMSG_SPACE(len as libc::c_uint) as usize }
}

/// Room for the address of this machine and the size of a run.
const CONTROL: usize = space(size_of::<libc::in6_pktinfo>()) + space(size_of::<libc::c_int>());

#[derive(Clone, Copy)]
#[repr(C, align(8))]
struct Control {
    bytes: [u8; CONTROL],
    len: usize,
}

impl Control {
    const EMPTY: Control = Control {
        bytes: [0; CONTROL],
        len: 0,
    };

    fn from_address(local: IpAddr) -> Control {
        let mut control = Control::EMPTY;
        match local {
            IpAddr::V4(ip) => {
                // SAFETY: all zeros is a valid value, and names no interface.
                let mut info: libc::in_pktinfo = unsafe { std::mem::zeroed() };
                info.ipi_spec_dst.s_addr = u32::from_ne_bytes(ip.octets());
                control.push(libc::IPPROTO_IP, libc::IP_PKTINFO, info);
            }
            IpAddr::V6(ip) => {
                // SAFETY: as above.
                let mut info: libc::in6_pktinfo = unsafe { std::mem::zeroed() };
                info.ipi6_addr.s6_addr = ip.octets();
                control.push(libc::IPPROTO_IPV6, libc::IPV6_PKTINFO, info);
            }
        }
        control
    }

    /// Tells the kernel to split the message into datagrams of `size`.
    fn run_of(&mut self, size: usize) {
        #[cfg(target_os = "linux")]
        self.push(libc::SOL_UDP, libc::UDP_SEGMENT, size as u16);
        #[cfg(not(target_os = "linux"))]
        unreachable!("no run of {size} is received here");
    }

    fn push<T: Copy>(&mut self, level: libc::c_int, kind: libc::c_int, value: T) {
        assert!(self.len + space(size_of::<T>()) <= CONTROL);
        // SAFETY: the control message fits behind the earlier ones, at an offset that is aligned
        // for its header.
        unsafe {
            let at = self.bytes.as_mut_ptr().add(self.len);
            let mut header: libc::cmsghdr = std::mem::zeroed();
            header.cmsg_len = libc::CMSG_LEN(size_of::<T>() as libc::c_uint) as _;
            header.cmsg_level = level;
            header.cmsg_type = kind;
            at.cast::<libc::cmsghdr>().write(header);
            libc::CMSG_DATA(at.cast())
                .cast::<T>()
                .write_unaligned(value);
        }
        self.len += space(size_of::<T>());
    }
}

/// The address of this machine that a message was sent to, and the size of the datagrams in it.
///
/// # Safety
///
/// `message` has to be one that the kernel has filled in.
unsafe fn read_control(message: &libc::msghdr) -> (Option<IpAddr>, Option<usize>) {
    let (mut local, mut run) = (None, None);
    // SAFETY: the kernel wrote well-formed control messages, each with the value of its kind.
    unsafe {
        let mut at = libc::CMSG_FIRSTHDR(message);
        while let Some(header) = at.as_ref() {
            let data = libc::CMSG_DATA(at);
            match (header.cmsg_level, header.cmsg_type) {
                (libc::IPPROTO_IP, libc::IP_PKTINFO) => {
                    let info = data.cast::<libc::in_pktinfo>().read_unaligned();
                    // What a broadcast was sent to is no address to answer from.
                    #[cfg(not(target_vendor = "apple"))]
                    let addr = info.ipi_spec_dst;
                    #[cfg(target_vendor = "apple")]
                    let addr = info.ipi_addr;
                    local = Some(IpAddr::from(addr.s_addr.to_ne_bytes()));
                }
                (libc::IPPROTO_IPV6, libc::IPV6_PKTINFO) => {
                    let info = data.cast::<libc::in6_pktinfo>().read_unaligned();
                    local = Some(IpAddr::from(info.ipi6_addr.s6_addr))
                        .filter(|addr| !addr.is_multicast());
                }
                #[cfg(target_os = "linux")]
                (libc::SOL_UDP, libc::UDP_GRO) => {
                    let size = data.cast::<libc::c_int>().read_unaligned();
                    run = usize::try_from(size).ok();
                }
                _ => {}
            }
            at = libc::CMSG_NXTHDR(message, at);
        }
    }
    let _ = &mut run;
    (local, run)
}

#[repr(C)]
union Name {
    any: libc::sockaddr,
    v4: libc::sockaddr_in,
    v6: libc::sockaddr_in6,
}

/// # Safety
///
/// `name` has to hold an address that the kernel wrote.
unsafe fn read_name(name: *const Name) -> Option<SocketAddr> {
    use std::net::{SocketAddrV4, SocketAddrV6};
    // SAFETY: the family says which member the kernel wrote.
    unsafe {
        match libc::c_int::from((&raw const (*name).any.sa_family).read()) {
            libc::AF_INET => {
                let v4 = (&raw const (*name).v4).read();
                let ip = v4.sin_addr.s_addr.to_ne_bytes().into();
                Some(SocketAddrV4::new(ip, u16::from_be(v4.sin_port)).into())
            }
            libc::AF_INET6 => {
                let v6 = (&raw const (*name).v6).read();
                let ip = v6.sin6_addr.s6_addr.into();
                let port = u16::from_be(v6.sin6_port);
                Some(SocketAddrV6::new(ip, port, v6.sin6_flowinfo, v6.sin6_scope_id).into())
            }
            _ => None,
        }
    }
}

/// Lets a datagram that is too large for its path go in fragments, as it would without a proxy in
/// between. HTTP/3 forbids that on its sockets, and one of those may be inherited. The kernel's
/// default forbids it to the routers on the way, whose answer is an error on the socket.
#[cfg(target_os = "linux")]
fn allow_fragments(fd: &OwnedFd, v6: bool) {
    let dont = libc::IP_PMTUDISC_DONT;
    let _ = set(fd, libc::IPPROTO_IP, libc::IP_MTU_DISCOVER, dont);
    if v6 {
        let dont = libc::IPV6_PMTUDISC_DONT;
        let _ = set(fd, libc::IPPROTO_IPV6, libc::IPV6_MTU_DISCOVER, dont);
        let _ = set(fd, libc::IPPROTO_IPV6, libc::IPV6_DONTFRAG, 0);
    }
}

fn set(fd: &OwnedFd, level: libc::c_int, name: libc::c_int, value: libc::c_int) -> io::Result<()> {
    // SAFETY: `value` outlives the call and its size is passed.
    cvt(unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            level,
            name,
            (&raw const value).cast(),
            size_of::<libc::c_int>() as libc::socklen_t,
        )
    } as isize)
    .map(drop)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::poll_fn;
    use std::net::UdpSocket;
    use std::time::Duration;

    fn listening(addr: &str) -> (Datagrams, SocketAddr) {
        let sock = UdpSocket::bind(addr).unwrap();
        sock.set_nonblocking(true).unwrap();
        let at = sock.local_addr().unwrap();
        (Datagrams::listening(sock.into()).unwrap(), at)
    }

    async fn take(socket: &Datagrams, batch: &mut Batch) -> io::Result<usize> {
        let taken = poll_fn(|cx| socket.poll_recv(cx, batch));
        let limit = Duration::from_secs(5);
        tokio::time::timeout(limit, taken).await.expect("a message")
    }

    fn all(batch: &Batch, messages: usize) -> Vec<Vec<u8>> {
        let datagrams = (0..messages).flat_map(|i| batch.datagrams(i));
        datagrams.map(<[u8]>::to_vec).collect()
    }

    #[tokio::test]
    async fn datagrams_keep_their_bounds_and_their_order_on_the_way_through() {
        for any in ["127.0.0.1:0", "[::1]:0"] {
            let (ours, at) = listening(any);
            let client = UdpSocket::bind(any).unwrap();
            let (origin, there) = listening(any);
            let to_origin = Datagrams::connected(there, 1 << 20).unwrap();
            // A run on Linux: equal sizes, then a shorter one, then others.
            let sizes = [1200, 1200, 1200, 1200, 700, 1, 0, 1472, 9000];
            for (i, &size) in sizes.iter().enumerate() {
                client.send_to(&vec![i as u8; size], at).unwrap();
            }
            let (mut batch, mut seen, mut arrived) = (Batch::default(), Vec::new(), Vec::new());
            while seen.len() < sizes.len() {
                let n = take(&ours, &mut batch).await.unwrap();
                for i in 0..n {
                    let peer = batch.peer(i).unwrap();
                    assert_eq!(peer.remote, client.local_addr().unwrap());
                    assert_eq!(peer.local, None, "the socket has one address only");
                }
                seen.extend(all(&batch, n));
                assert_eq!(batch.pass_on(0..n, &to_origin, None), Sent::default());
            }
            while arrived.len() < sizes.len() {
                let n = take(&origin, &mut batch).await.unwrap();
                arrived.extend(all(&batch, n));
            }
            let sent: Vec<Vec<u8>> = sizes
                .iter()
                .enumerate()
                .map(|(i, &n)| vec![i as u8; n])
                .collect();
            assert!(seen == sent && arrived == sent, "{any}");
        }
    }

    #[tokio::test]
    async fn an_answer_comes_from_the_address_the_client_sent_to() {
        let (ours, at) = listening("0.0.0.0:0");
        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        for local in ["127.0.0.1", "127.0.0.2"] {
            if cfg!(target_vendor = "apple") && local != "127.0.0.1" {
                continue;
            }
            let to = SocketAddr::new(local.parse().unwrap(), at.port());
            client.send_to(b"hello", to).unwrap();
            let mut batch = Batch::default();
            assert_eq!(take(&ours, &mut batch).await.unwrap(), 1);
            let peer = batch.peer(0).unwrap();
            assert_eq!(peer.local, Some(to.ip()));
            let client_at = Address::of(&peer);
            assert_eq!(
                batch.pass_on(0..1, &ours, Some(&client_at)),
                Sent::default()
            );
            let mut answer = [0; 16];
            assert_eq!(client.recv_from(&mut answer).unwrap(), (5, to));
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_run_that_the_device_does_not_take_goes_as_single_datagrams() {
        let (ours, at) = listening("127.0.0.1:0");
        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        let (origin, there) = listening("127.0.0.1:0");
        let to_origin = Datagrams::connected(there, 1 << 20).unwrap();
        let mut run = Batch::of_run(&[5; 2500], 1000);
        assert_eq!(
            run.pass_on(0..1, &Datagrams::connected(at, 1 << 20).unwrap(), None),
            Sent::default()
        );
        let mut batch = Batch::default();
        let n = take(&ours, &mut batch).await.unwrap();
        assert_eq!(
            all(&batch, n).iter().map(Vec::len).collect::<Vec<_>>(),
            [1000, 1000, 500]
        );
        to_origin.runs.set(false);
        assert_eq!(batch.pass_on(0..n, &to_origin, None), Sent::default());
        let mut arrived = Vec::new();
        while arrived.len() < 3 {
            let n = take(&origin, &mut batch).await.unwrap();
            arrived.extend(all(&batch, n));
        }
        assert_eq!(
            arrived.iter().map(Vec::len).collect::<Vec<_>>(),
            [1000, 1000, 500]
        );
        drop(client);
    }

    #[test]
    fn single_datagrams_of_one_size_are_put_into_runs() {
        let shape = |sizes: &[usize]| {
            let datagrams: Vec<Vec<u8>> = sizes.iter().map(|&n| vec![0; n]).collect();
            let mut runs = Runs::default();
            for datagram in &datagrams {
                runs.push(datagram, datagram.len(), true);
            }
            let runs = runs.runs.iter().map(|run| (run.datagrams(), run.len));
            runs.collect::<Vec<_>>()
        };
        assert_eq!(shape(&[9, 9, 9, 4, 9, 9]), [(4, 31), (2, 18)]);
        assert_eq!(shape(&[4, 9, 9, 0, 9]), [(1, 4), (2, 18), (1, 0), (1, 9)]);
        assert_eq!(
            shape(&[0, 0, 1473, 1473]),
            [(1, 0), (1, 0), (1, 1473), (1, 1473)]
        );
        assert_eq!(shape(&[1; 130]), [(64, 64), (64, 64), (2, 2)]);
        assert_eq!(shape(&[1472; 60]), [(43, 63_296), (17, 25_024)]);
    }

    #[tokio::test]
    async fn a_port_nobody_listens_on_is_told_once_and_the_next_datagram_is_still_sent() {
        let gone = UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let socket = Datagrams::connected(gone, 1 << 20).unwrap();
        assert_eq!(
            socket.send([(&b"one"[..], 3)].into_iter(), None),
            Sent::default()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
        let there = UdpSocket::bind(gone).unwrap();
        assert_eq!(
            socket.send([(&b"two"[..], 3)].into_iter(), None),
            Sent {
                lost: 0,
                refused: true,
                enough: false,
            }
        );
        there
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut got = [0; 8];
        assert_eq!(there.recv(&mut got).unwrap(), 3);
        assert_eq!(&got[..3], b"two");
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_parted_socket_hears_nothing_of_its_last_origin() {
        for ip in ["127.0.0.1:0", "[::1]:0"] {
            let origin = || {
                let origin = UdpSocket::bind(ip).unwrap();
                origin
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let at = origin.local_addr().unwrap();
                (origin, at)
            };
            let ((first, at_first), (second, at_second)) = (origin(), origin());
            let asks = |socket: &Datagrams, origin: &UdpSocket| {
                let sent = socket.send([(&b"question"[..], 8)].into_iter(), None);
                assert_eq!(sent, Sent::default());
                origin.recv_from(&mut [0; 16]).unwrap().1
            };
            let parted = Parted::default();
            assert!(parted.connected(at_first).is_none());
            let socket = Datagrams::connected(at_first, 1 << 20).unwrap();
            let fd = socket.fd.get_ref().as_raw_fd();
            let from = asks(&socket, &first);
            first.send_to(b"in the queue", from).unwrap();
            parted.keep(socket);
            first.send_to(b"too late", from).unwrap();

            let socket = parted.connected(at_second).unwrap();
            assert_eq!(socket.fd.get_ref().as_raw_fd(), fd);
            let from = asks(&socket, &second);
            first.send_to(b"much too late", from).unwrap();
            second.send_to(b"answer", from).unwrap();
            let mut batch = Batch::default();
            let receive = poll_fn(|cx| socket.poll_recv(cx, &mut batch));
            let received = tokio::time::timeout(Duration::from_secs(5), receive).await;
            assert_eq!(received.unwrap().unwrap(), 1);
            assert_eq!(batch.len(0..1), 6, "the answer of the second alone");
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_socket_that_was_refused_is_not_used_again() {
        let gone = UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let origin = UdpSocket::bind("127.0.0.1:0").unwrap();
        let socket = Datagrams::connected(gone, 1 << 20).unwrap();
        socket.send([(&b"question"[..], 8)].into_iter(), None);
        let mut batch = Batch::default();
        let refused = poll_fn(|cx| socket.poll_recv(cx, &mut batch)).await;
        assert_eq!(
            refused.unwrap_err().kind(),
            io::ErrorKind::ConnectionRefused
        );
        let parted = Parted::default();
        parted.keep(socket);
        assert!(parted.connected(origin.local_addr().unwrap()).is_none());
    }

    #[tokio::test]
    async fn what_an_origin_sent_before_it_stopped_is_there_after_its_refusal() {
        let origin = UdpSocket::bind("127.0.0.1:0").unwrap();
        let socket = Datagrams::connected(origin.local_addr().unwrap(), 1 << 20).unwrap();
        socket.send([(&b"question"[..], 8)].into_iter(), None);
        let (_, session) = origin.recv_from(&mut [0; 16]).unwrap();
        origin.send_to(b"answer", session).unwrap();
        drop(origin);
        socket.send([(&b"another"[..], 7)].into_iter(), None);
        let mut batch = Batch::default();
        assert_eq!(socket.recv_rest(&mut batch), 1);
        assert_eq!(all(&batch, 1), [b"answer"]);
        assert_eq!(socket.recv_rest(&mut batch), 0);
    }

    #[cfg(target_os = "linux")]
    impl Batch {
        fn of_run(bytes: &[u8], size: usize) -> Batch {
            let mut batch = Batch::default();
            let slots = batch.room.get_or_insert_with(Room::new).0.as_ptr();
            // SAFETY: the batch is the only one with this room.
            let room = unsafe { &mut (*slots).bytes[0] };
            room[..bytes.len()].copy_from_slice(bytes);
            batch.messages.push(Received {
                peer: None,
                len: bytes.len(),
                size,
            });
            batch
        }
    }
}
