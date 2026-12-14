//! Sockets and transports. Our own socket type over `AsyncFd` instead of tokio's `TcpStream`,
//! for two reasons the hot path depends on:
//! - readiness is cleared by us after a short read or write (the edge-triggered rule nginx
//!   uses), so the read after a drained socket waits on epoll instead of costing an EAGAIN
//!   syscall;
//! - the raw fd is reachable for sendfile, splice and kTLS setsockopt, and an io_uring
//!   backend can replace the internals behind the same methods.

pub(crate) mod buf;
pub(crate) mod listen;
pub(crate) mod quic;
#[cfg(target_os = "linux")]
pub(crate) mod splice;

use crate::proxy::timer::Deadline;
use crate::tls::ktls::{self, Kernel};
use crate::tls::record::{self, MAX_PLAINTEXT, MAX_RECORD, Opened, Session, record_len};
use buf::BufPool;
use bytes::{Buf, BytesMut};
use smallvec::SmallVec;
use std::future::poll_fn;
use std::io::{self, IoSlice, IoSliceMut};
use std::net::SocketAddr;
use std::ops::Range;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd, RawFd};
use std::pin::Pin;
use std::task::{Context, Poll, Waker, ready};
use std::time::Duration;
use tokio::io::unix::{AsyncFd, AsyncFdReadyGuard};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Spare capacity [`Socket::read`] guarantees before reading.
const MIN_SPARE: usize = 4096;
/// Free space in a TLS reader's buffer from which records are read into it and opened there,
/// instead of read into the stream's own buffer and copied out: room for two of the largest
/// records, so a read takes more than the one record a partial one leaves room for.
const DIRECT_READ: usize = 2 * MAX_RECORD;

/// A nonblocking TCP socket registered with the core's reactor (edge-triggered).
pub(crate) struct Socket {
    fd: AsyncFd<Fd>,
}

/// A socket's descriptor and the limit on a wait for room to write. The limit sits beside the
/// descriptor inside the registration, in the bytes the registration leaves after it, so a
/// `Socket` is no larger than its registration: every connection to an origin, and every
/// future that holds one, moves as few bytes as it can.
struct Fd {
    fd: OwnedFd,
    /// How long [`Socket::write_all_vectored`] and [`Socket::sendfile`] wait on a peer that
    /// takes nothing, in milliseconds; 0 waits without bound.
    stall: u32,
}

impl AsRawFd for Fd {
    fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }
}

impl AsFd for Fd {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }
}

impl Socket {
    /// Registers an already nonblocking socket with the current core's reactor.
    pub fn from_fd(fd: OwnedFd) -> io::Result<Socket> {
        Ok(Socket {
            fd: register(Fd { fd, stall: 0 })?,
        })
    }
    /// Bounds the wait of [`Socket::write_all_vectored`] and [`Socket::sendfile`] on a peer
    /// that takes nothing: they fail with `TimedOut` once a wait for room has lasted `limit`
    /// and the peer took no byte in the second half of it. A peer that stops reading would
    /// otherwise hold the task that writes to it, and all that task holds, for as long as it
    /// keeps the connection. Poll-based writes are not bounded here: their callers hold
    /// deadlines of their own.
    pub fn set_write_stall(&mut self, limit: Duration) {
        let millis = u32::try_from(limit.as_millis()).unwrap_or(u32::MAX);
        self.fd.get_mut().stall = millis.max(1);
    }
    /// Nonblocking connect to an origin, TCP_NODELAY set; resolves when the connection is
    /// established (the caller bounds it with the dial timeout).
    pub async fn connect(addr: SocketAddr) -> io::Result<Socket> {
        use socket2::{Domain, Protocol, Type};
        let sock =
            socket2::Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
        sock.set_nonblocking(true)?;
        sock.set_tcp_nodelay(true)?;
        match sock.connect(&addr.into()) {
            Ok(()) => {}
            Err(e) if e.raw_os_error() == Some(libc::EINPROGRESS) => {}
            Err(e) => return Err(e),
        }
        let sock = Socket::from_fd(sock.into())?;
        // Writability (or an error/hang-up event) marks the end of the handshake; SO_ERROR
        // says which.
        let _ready = sock.fd.writable().await?;
        match socket2::SockRef::from(sock.fd.get_ref()).take_error()? {
            Some(e) => Err(e),
            None => Ok(sock),
        }
    }
    /// Reads into the spare capacity of `buf` (growing it to at least 4 KiB spare). `Ok(0)` is
    /// EOF. A read shorter than the spare capacity clears read readiness.
    ///
    /// The waits here and in the writes poll tokio's one waker per direction rather than
    /// await its waiter-list futures, whose locking and linking cost more per wait: a socket
    /// is only ever waited on by the task that owns it.
    pub async fn read(&mut self, buf: &mut BytesMut) -> io::Result<usize> {
        if buf.capacity() - buf.len() < MIN_SPARE {
            buf.reserve(MIN_SPARE);
        }
        loop {
            let mut guard = poll_fn(|cx| self.fd.poll_read_ready(cx)).await?;
            let spare = buf.spare_capacity_mut();
            let want = spare.len();
            match sys_read(
                guard.get_inner().as_raw_fd(),
                spare.as_mut_ptr().cast(),
                want,
            ) {
                Ok(n) => {
                    // The socket is drained: the next wait is on epoll, not on an EAGAIN read.
                    // An edge that arrived meanwhile has a newer tick and survives the clear.
                    if n < want {
                        guard.clear_ready();
                    }
                    // SAFETY: the kernel initialised `n` bytes of the spare capacity.
                    unsafe { buf.set_len(buf.len() + n) };
                    return Ok(n);
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => guard.clear_ready(),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
    }
    /// Writes all of `bufs` (writev), waiting on writability as needed.
    pub async fn write_all_vectored(&mut self, mut bufs: &mut [IoSlice<'_>]) -> io::Result<()> {
        IoSlice::advance_slices(&mut bufs, 0);
        while !bufs.is_empty() {
            let mut guard = match room(&self.fd).await {
                Some(ready) => ready?,
                None => Box::pin(drained(&self.fd)).await?,
            };
            match sys_writev(guard.get_inner().as_raw_fd(), bufs) {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(n) => {
                    // A short write means the send buffer is full; the next attempt waits for
                    // the kernel to report space.
                    if n < total_len(bufs) {
                        guard.clear_ready();
                    }
                    IoSlice::advance_slices(&mut bufs, n);
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => guard.clear_ready(),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }
    /// Reads into `bufs`, one after the other (readv). `Ok(0)` is EOF. A read shorter than
    /// `bufs` clears read readiness.
    pub async fn read_vectored(&mut self, bufs: &mut [IoSliceMut<'_>]) -> io::Result<usize> {
        let want = bufs.iter().map(|b| b.len()).sum::<usize>();
        loop {
            let mut guard = poll_fn(|cx| self.fd.poll_read_ready(cx)).await?;
            match sys_readv(guard.get_inner().as_raw_fd(), bufs) {
                Ok(n) => {
                    if n < want {
                        guard.clear_ready();
                    }
                    return Ok(n);
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => guard.clear_ready(),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
    }
    /// Waits for readability without reading (idle keep-alive connections hold no buffer).
    pub async fn readable(&self) -> io::Result<()> {
        poll_fn(|cx| self.fd.poll_read_ready(cx)).await.map(drop)
    }
    /// Whether bytes wait to be read, asked of the kernel. Readiness can lag behind them: bytes
    /// that arrived before the socket was registered, or since the reactor last ran, show only
    /// once it runs again.
    pub fn input_pending(&self) -> bool {
        let mut byte = 0u8;
        // SAFETY: one byte into a local, from a socket this owns; MSG_PEEK leaves it queued.
        let peeked = unsafe {
            libc::recv(
                self.fd.get_ref().as_raw_fd(),
                (&raw mut byte).cast(),
                1,
                libc::MSG_PEEK | libc::MSG_DONTWAIT,
            )
        };
        peeked > 0
    }
    /// Readiness says the peer closed or sent bytes (pooled upstream liveness check): no
    /// syscall.
    pub fn hung_up_or_readable(&self) -> bool {
        let mut cx = Context::from_waker(Waker::noop());
        self.fd.poll_read_ready(&mut cx).is_ready()
    }
    /// Sends `len` bytes of `file` from `offset`. Returns the bytes sent, which is less than
    /// `len` only when the file ended first.
    pub async fn sendfile(
        &mut self,
        file: BorrowedFd<'_>,
        offset: u64,
        len: u64,
    ) -> io::Result<u64> {
        let mut sent = 0;
        while sent < len {
            let mut guard = match room(&self.fd).await {
                Some(ready) => ready?,
                None => Box::pin(drained(&self.fd)).await?,
            };
            let chunk = (len - sent).min(1 << 30) as usize;
            match sys_sendfile(
                guard.get_inner().as_raw_fd(),
                file.as_raw_fd(),
                offset + sent,
                chunk,
            ) {
                Ok(0) => break,
                // A short count means either a full send buffer or the end of the file; the
                // next call tells them apart (EAGAIN or 0), so readiness is left alone.
                Ok(n) => sent += n as u64,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => guard.clear_ready(),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        Ok(sent)
    }
    /// One nonblocking write that never waits: for a last record (close_notify, an alert) to a
    /// peer that may have stopped reading.
    pub fn try_write(&self, buf: &[u8]) -> io::Result<usize> {
        sys_writev(self.fd.get_ref().as_raw_fd(), &[IoSlice::new(buf)])
    }
    pub fn fd(&self) -> BorrowedFd<'_> {
        self.fd.get_ref().as_fd()
    }
    fn poll_read_buf(&self, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        loop {
            let mut guard = ready!(self.fd.poll_read_ready(cx))?;
            // SAFETY: the kernel only writes into the slice; `assume_init` covers what it wrote.
            let unfilled = unsafe { buf.unfilled_mut() };
            let want = unfilled.len();
            match sys_read(
                guard.get_inner().as_raw_fd(),
                unfilled.as_mut_ptr().cast(),
                want,
            ) {
                Ok(n) => {
                    if n < want {
                        guard.clear_ready();
                    }
                    // SAFETY: `n` bytes were written by `read`.
                    unsafe { buf.assume_init(n) };
                    buf.advance(n);
                    return Poll::Ready(Ok(()));
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => guard.clear_ready(),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Poll::Ready(Err(e)),
            }
        }
    }
    fn poll_writev(&self, cx: &mut Context<'_>, bufs: &[IoSlice<'_>]) -> Poll<io::Result<usize>> {
        loop {
            let mut guard = ready!(self.fd.poll_write_ready(cx))?;
            match sys_writev(guard.get_inner().as_raw_fd(), bufs) {
                Ok(n) => {
                    if n < total_len(bufs) {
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
    fn shutdown_write(&self) -> io::Result<()> {
        match socket2::SockRef::from(self.fd.get_ref()).shutdown(std::net::Shutdown::Write) {
            Err(e) if e.raw_os_error() == Some(libc::ENOTCONN) => Ok(()),
            other => other,
        }
    }
}

/// Registers `fd` with the current core's reactor (edge-triggered, read and write interest).
pub(crate) fn register<T: AsRawFd>(fd: T) -> io::Result<AsyncFd<T>> {
    // SAFETY: the `OwnedFd` moves into the `AsyncFd`, so nothing else can close or replace the
    // descriptor while it is registered.
    Ok(unsafe { AsyncFd::register(fd) }?)
}

/// Waits until the kernel reports room to write, on a socket without a stall limit. On one
/// with a limit, a wait that would block is `None`: the caller watches it for a stall
/// ([`drained`]) behind a box, so a write's own future holds a pointer, not that wait's
/// state, and a write the kernel takes at once reads no clock.
fn room(fd: &AsyncFd<Fd>) -> impl Future<Output = Option<io::Result<AsyncFdReadyGuard<'_, Fd>>>> {
    poll_fn(move |cx| match fd.poll_write_ready(cx) {
        Poll::Pending if fd.get_ref().stall != 0 => Poll::Ready(None),
        ready => ready.map(Some),
    })
}

/// Waits until the kernel reports room on a socket whose send buffer is full, for as long as
/// the peer keeps taking bytes within the socket's stall limit.
///
/// The kernel reports room only once a good part of the send buffer has drained (a third of
/// it on Linux), which a peer that reads slowly may not do within the limit. So the wait is
/// watched in halves of the limit: it fails with `TimedOut` at the end of a half in which the
/// bytes queued on the socket did not go down, and goes on while they do.
///
/// The queue goes down when the peer acknowledges bytes, which a peer whose receive buffer is
/// full does as its reads open its window: one with a large buffer may read for a moment
/// before the sender is told. A half is far longer than that at any limit near the default.
async fn drained(fd: &AsyncFd<Fd>) -> io::Result<AsyncFdReadyGuard<'_, Fd>> {
    let half = Duration::from_millis(u64::from(fd.get_ref().stall)) / 2;
    let mut stalled = Deadline::default();
    stalled.set(Some(half));
    // The bytes queued when the last half ended; `None` in the first half.
    let mut queued: Option<Option<usize>> = None;
    poll_fn(|cx| {
        loop {
            if let Poll::Ready(ready) = fd.poll_write_ready(cx) {
                return Poll::Ready(ready);
            }
            ready!(stalled.poll_expired(cx));
            let now = unsent(fd.get_ref().as_fd());
            let taken = match (queued, now) {
                (None, _) => true,
                (Some(Some(before)), Some(now)) => now < before,
                // The platform does not say: the limit stands for the whole wait.
                (Some(_), _) => false,
            };
            if !taken {
                return Poll::Ready(Err(io::ErrorKind::TimedOut.into()));
            }
            queued = Some(now);
            stalled.set(Some(half));
        }
    })
    .await
}

/// The bytes the socket holds that its peer has not acknowledged, sent or not; `None` where
/// the platform has no such count.
fn unsent(fd: BorrowedFd<'_>) -> Option<usize> {
    let mut count: libc::c_int = 0;
    #[cfg(target_os = "linux")]
    // SAFETY: TIOCOUTQ (SIOCOUTQ for a socket) writes one int through the pointer.
    let r = unsafe { libc::ioctl(fd.as_raw_fd(), libc::TIOCOUTQ, &raw mut count) };
    #[cfg(target_vendor = "apple")]
    let r = {
        let mut len = size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: `count` and `len` are valid out pointers of the sizes passed.
        unsafe {
            libc::getsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_NWRITE,
                (&raw mut count).cast(),
                &raw mut len,
            )
        }
    };
    #[cfg(not(any(target_os = "linux", target_vendor = "apple")))]
    let r = {
        let _ = fd;
        -1
    };
    (r == 0).then(|| usize::try_from(count).unwrap_or(0))
}

fn total_len(bufs: &[IoSlice<'_>]) -> usize {
    bufs.iter().map(|b| b.len()).sum()
}

fn cvt(r: isize) -> io::Result<usize> {
    if r < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(r as usize)
    }
}

fn sys_read(fd: RawFd, ptr: *mut u8, len: usize) -> io::Result<usize> {
    // SAFETY: `ptr` is valid for `len` writable bytes.
    cvt(unsafe { libc::read(fd, ptr.cast(), len) })
}

fn sys_readv(fd: RawFd, bufs: &mut [IoSliceMut<'_>]) -> io::Result<usize> {
    // IoSliceMut is ABI-compatible with iovec; the kernel caps a call at IOV_MAX entries.
    let count = bufs.len().min(1024) as libc::c_int;
    // SAFETY: `bufs` points at `count` iovecs of writable memory.
    cvt(unsafe { libc::readv(fd, bufs.as_mut_ptr().cast(), count) })
}

fn sys_writev(fd: RawFd, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
    // IoSlice is ABI-compatible with iovec; the kernel caps a call at IOV_MAX entries.
    let count = bufs.len().min(1024) as libc::c_int;
    // SAFETY: `bufs` points at `count` initialised iovecs.
    cvt(unsafe { libc::writev(fd, bufs.as_ptr().cast(), count) })
}

#[cfg(target_os = "linux")]
fn sys_sendfile(sock: RawFd, file: RawFd, offset: u64, len: usize) -> io::Result<usize> {
    let mut off = offset as libc::off_t;
    // SAFETY: plain syscall on two open descriptors.
    cvt(unsafe { libc::sendfile(sock, file, &mut off, len) })
}

/// Portable stand-in for development hosts: one pread and one write per call.
#[cfg(not(target_os = "linux"))]
fn sys_sendfile(sock: RawFd, file: RawFd, offset: u64, len: usize) -> io::Result<usize> {
    let mut chunk = [0u8; 16 * 1024];
    let len = len.min(chunk.len());
    // SAFETY: `chunk` is valid for `len` bytes.
    let n =
        cvt(unsafe { libc::pread(file, chunk.as_mut_ptr().cast(), len, offset as libc::off_t) })?;
    // SAFETY: the first `n` bytes of `chunk` are initialised.
    cvt(unsafe { libc::write(sock, chunk.as_ptr().cast(), n) })
}

/// A byte stream to a peer. Closed set, so drivers match instead of going through a trait
/// object, and the kernel-plaintext variants expose their fd for zero-copy paths.
pub(crate) enum Transport {
    Plain(Socket),
    /// TLS records handled by the kernel after the handshake; plaintext to us.
    Ktls(Socket, Kernel),
    /// Userspace TLS over TCP (QUIC is separate), after the handshake.
    Tls(Box<TlsStream>),
}

thread_local! {
    /// Ciphertext buffers of this core's TLS connections, lent while records are in flight.
    static CIPHERTEXT: BufPool = BufPool::default();
}

/// Frees the buffers of this core's ciphertext and lending pools that nothing took since the
/// last trim. Returns how many.
pub(crate) fn trim_pools() -> usize {
    CIPHERTEXT.try_with(BufPool::trim).unwrap_or(0)
        + buf::trim_lending()
        + crate::tls::record::trim_blocks()
}

/// A 64 KiB ciphertext buffer from this core's pool: room for three records of the largest
/// size a peer may send.
pub(crate) fn take_ciphertext() -> BytesMut {
    CIPHERTEXT.with(BufPool::take_large)
}

pub(crate) fn put_ciphertext(buf: BytesMut) {
    let _ = CIPHERTEXT.try_with(|pool| pool.put(buf));
}

/// A ciphertext buffer of 64 KiB initialised bytes, for sealing records out of place: aws-lc
/// encrypts into a `&mut [u8]`. It stays initialised in the pool while lent this way, so a
/// write does not zero it first. Give it back with [`put_sealing`].
fn take_sealing() -> BytesMut {
    CIPHERTEXT.with(BufPool::take_filled)
}

fn put_sealing(buf: BytesMut) {
    let _ = CIPHERTEXT.try_with(|pool| pool.put_filled(buf));
}

/// A sealing buffer laid out as records of the largest size, for plaintext that is read
/// straight into the records' places ([`Records::slots`]) and sealed where it lies
/// ([`Transport::write_records`]): nothing is copied between the read and the encryption.
pub(crate) struct Records {
    buf: BytesMut,
    prefix: usize,
    suffix: usize,
}

impl Records {
    /// Bytes from the start of one record to the start of the next.
    fn stride(&self) -> usize {
        self.prefix + MAX_PLAINTEXT + self.suffix
    }

    /// Where the records' plaintext goes, in order, `limit` bytes of it at most: each record
    /// full before the next begins.
    fn places(&self, limit: usize) -> impl Iterator<Item = Range<usize>> + use<> {
        let (stride, prefix) = (self.stride(), self.prefix);
        let room = self.buf.len() - self.suffix;
        let mut left = limit;
        (0..)
            .map(move |i| i * stride + prefix)
            .take_while(move |&start| start < room)
            .map_while(move |start| {
                let len = MAX_PLAINTEXT.min(room - start).min(left);
                left -= len;
                (len > 0).then_some(start..start + len)
            })
    }

    /// The places of at most `limit` bytes of plaintext, to read into in order.
    pub fn slots(&mut self, limit: usize) -> SmallVec<[IoSliceMut<'_>; 4]> {
        let places: SmallVec<[Range<usize>; 4]> = self.places(limit).collect();
        let mut slots = SmallVec::new();
        let (mut rest, mut at) = (&mut self.buf[..], 0);
        for place in places {
            let (_, tail) = rest.split_at_mut(place.start - at);
            let (slot, tail) = tail.split_at_mut(place.len());
            slots.push(IoSliceMut::new(slot));
            (rest, at) = (tail, place.end);
        }
        slots
    }

    /// The first `n` bytes read into the slots, slot by slot.
    pub fn filled(&self, n: usize) -> impl Iterator<Item = &[u8]> {
        self.places(n).map(|place| &self.buf[place])
    }
}

impl Drop for Records {
    fn drop(&mut self) {
        if self.buf.capacity() > 0 {
            put_sealing(std::mem::take(&mut self.buf));
        }
    }
}

/// Userspace TLS: records sealed and opened in place in pooled buffers by [`Session`]. An idle
/// connection holds no buffer, only its keys.
pub(crate) struct TlsStream {
    pub sock: Socket,
    session: Session,
    /// Received bytes: `plain` opened bytes the reader has not taken, the `trailer` of the
    /// record they came from, then sealed records (the last one possibly partial). `None` once
    /// all of it is taken.
    rx: Option<BytesMut>,
    plain: usize,
    trailer: usize,
    /// close_notify received: reads report the end of the stream.
    peer_closed: bool,
    /// Records not yet written, from the poll-based writer, which writes them on flush.
    tx: Option<BytesMut>,
    /// Offset in `tx` of the record the poll-based writer is filling, not sealed yet: the
    /// writes between two flushes share records.
    filling: Option<usize>,
    /// close_notify sealed.
    closing: bool,
}

/// A [`TlsStream`] without its socket, as plain data: its session and the records in flight.
#[derive(Debug)]
pub(crate) struct TlsState<'a> {
    pub session: record::State,
    /// Sealed records received and not opened, the last one possibly partial.
    pub rx: &'a [u8],
    /// Sealed records not written, the first one possibly from its middle.
    pub tx: &'a [u8],
}

/// A connection's TLS as plain data, for another process that takes its socket.
#[derive(Debug)]
pub(crate) enum ClientTls<'a> {
    /// The user-space record layer's stream.
    User(TlsState<'a>),
    /// Kernel TLS: what user space keeps of it; the rest stays with the socket.
    Kernel(ktls::Handoff),
}

impl TlsStream {
    /// The stream as plain data, for whoever goes on with the connection on this socket, once
    /// the bytes already opened are appended to `opened`: they were read. `None` for a stream
    /// that is ending. The state describes the stream until its next read or write.
    pub fn export(&mut self, opened: &mut BytesMut) -> Option<TlsState<'_>> {
        self.settle(opened).then(|| self.state())
    }

    /// Leaves the stream with nothing but its session and whole sealed bytes: the record
    /// being filled is sealed and the bytes already opened go to `opened`. False for a stream
    /// that is ending.
    fn settle(&mut self, opened: &mut BytesMut) -> bool {
        if self.closing || self.peer_closed || self.seal_filling().is_err() {
            return false;
        }
        if self.plain > 0 {
            let rx = self.rx.as_mut().expect("opened bytes live in rx");
            opened.extend_from_slice(&rx[..self.plain]);
            rx.advance(self.plain + self.trailer);
            (self.plain, self.trailer) = (0, 0);
            self.release_rx();
        }
        true
    }

    fn state(&self) -> TlsState<'_> {
        TlsState {
            session: self.session.export(),
            rx: self.rx.as_deref().unwrap_or_default(),
            tx: self.tx.as_deref().unwrap_or_default(),
        }
    }

    /// The stream `state` describes, on `sock`: the socket it was exported on.
    pub fn import(sock: Socket, state: &TlsState<'_>) -> Result<TlsStream, rustls::Error> {
        let session = Session::import(&state.session)?;
        let held = |bytes: &[u8]| {
            (!bytes.is_empty()).then(|| {
                let mut buf = take_ciphertext();
                buf.extend_from_slice(bytes);
                buf
            })
        };
        Ok(TlsStream {
            sock,
            session,
            rx: held(state.rx),
            plain: 0,
            trailer: 0,
            peer_closed: false,
            tx: held(state.tx),
            filling: None,
            closing: false,
        })
    }

    /// Drops the session's expanded keys while nothing is in flight; the next record opened or
    /// sealed rebuilds them ([`Session::rest`]).
    pub fn rest(&mut self) {
        if self.rx.is_none() && self.tx.is_none() && self.filling.is_none() && !self.closing {
            self.session.rest();
        }
    }

    /// `rx` holds whatever arrived after the handshake's last record, `tx` the records the
    /// handshake left to send, which go out with the first write.
    pub fn new(sock: Socket, session: Session, rx: BytesMut, tx: BytesMut) -> TlsStream {
        let mut stream = TlsStream {
            sock,
            session,
            rx: Some(rx),
            plain: 0,
            trailer: 0,
            peer_closed: false,
            tx: Some(tx),
            filling: None,
            closing: false,
        };
        stream.release_rx();
        if stream.tx.as_ref().is_some_and(|tx| tx.is_empty()) {
            put_ciphertext(stream.tx.take().expect("checked"));
        }
        stream
    }

    async fn read(&mut self, buf: &mut BytesMut) -> io::Result<usize> {
        if buf.capacity() - buf.len() < MIN_SPARE {
            buf.reserve(MIN_SPARE);
        }
        let n = std::future::poll_fn(|cx| {
            let mut out = ReadBuf::uninit(buf.spare_capacity_mut());
            ready!(self.poll_read_plain(cx, &mut out))?;
            Poll::Ready(Ok::<_, io::Error>(out.filled().len()))
        })
        .await?;
        // SAFETY: `poll_read_plain` initialised the first `n` bytes of the spare capacity.
        unsafe { buf.set_len(buf.len() + n) };
        Ok(n)
    }

    /// Fills `out` with plaintext: what is already opened, then every complete buffered record
    /// that fits, reading the socket only when nothing was delivered. Delivers nothing at the
    /// end of the stream (close_notify, or a TCP close between records).
    fn poll_read_plain(
        &mut self,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = out.filled().len();
        loop {
            if self.plain > 0 {
                let rx = self.rx.as_mut().expect("opened bytes live in rx");
                let n = self.plain.min(out.remaining());
                out.put_slice(&rx[..n]);
                rx.advance(n);
                self.plain -= n;
                if self.plain > 0 {
                    return Poll::Ready(Ok(()));
                }
                rx.advance(self.trailer);
                self.trailer = 0;
            }
            if out.remaining() == 0 || self.peer_closed {
                self.release_rx();
                return Poll::Ready(Ok(()));
            }
            if self.open_next()? {
                continue;
            }
            if out.filled().len() > before {
                self.release_rx();
                return Poll::Ready(Ok(()));
            }
            if out.remaining() >= DIRECT_READ {
                let more = ready!(self.poll_read_direct(cx, out))?;
                if !more || out.filled().len() > before || self.peer_closed {
                    return Poll::Ready(Ok(()));
                }
                continue;
            }
            let rx = self.rx.get_or_insert_with(take_ciphertext);
            // Room for the largest record behind a partial one; with a pool buffer this moves
            // the partial record to the front instead of growing.
            if rx.capacity() - rx.len() < MAX_RECORD {
                rx.reserve(MAX_RECORD);
            }
            let mut spare = ReadBuf::uninit(rx.spare_capacity_mut());
            let polled = self.sock.poll_read_buf(cx, &mut spare);
            let n = spare.filled().len();
            // SAFETY: the kernel initialised `n` bytes of the spare capacity.
            unsafe { rx.set_len(rx.len() + n) };
            match polled {
                Poll::Ready(result) => result?,
                Poll::Pending => {
                    // A reader parked on an idle connection (the h2 driver) holds no buffer.
                    self.release_rx();
                    return Poll::Pending;
                }
            }
            if n == 0 {
                if rx.is_empty() {
                    self.release_rx();
                    return Poll::Ready(Ok(()));
                }
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "TCP closed inside a TLS record",
                )));
            }
        }
    }

    /// Reads straight into the free space of `out`, behind a copy of the partial record `rx`
    /// holds, and opens the records there: each one's plaintext is decrypted down to follow
    /// the last one's, so plaintext is never copied. A record the read cut off goes back to
    /// `rx`. False at the end of the stream.
    fn poll_read_direct(
        &mut self,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<bool>> {
        // A reader parked on an idle connection holds no buffer.
        self.release_rx();
        let partial = self.rx.as_deref().map_or(0, <[u8]>::len);
        // SAFETY: bytes are only reported filled once they are initialised, below.
        let free = unsafe { out.unfilled_mut() };
        let mut read = ReadBuf::uninit(&mut free[partial..]);
        ready!(self.sock.poll_read_buf(cx, &mut read))?;
        let n = read.filled().len();
        if n == 0 {
            if partial == 0 {
                return Poll::Ready(Ok(false));
            }
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "TCP closed inside a TLS record",
            )));
        }
        if let Some(rx) = self.rx.take() {
            // SAFETY: `free` has room for the partial record, which is shorter than the
            // `DIRECT_READ` bytes it holds; the two buffers are distinct.
            unsafe {
                std::ptr::copy_nonoverlapping(rx.as_ptr(), free.as_mut_ptr().cast(), partial)
            };
            put_ciphertext(rx);
        }
        let end = partial + n;
        // SAFETY: the first `end` bytes are initialised: the partial record copied, then the
        // `n` bytes the kernel read behind it.
        let buf = unsafe { std::slice::from_raw_parts_mut(free.as_mut_ptr().cast::<u8>(), end) };
        let (mut plain, mut at) = (0, 0);
        while at < end {
            let len = match record_len(&buf[at..]) {
                Ok(Some(len)) => len,
                Ok(None) => break,
                Err(e) => return Poll::Ready(Err(self.fail(e))),
            };
            match self.session.open(&mut buf[plain..at + len], at - plain) {
                Ok(Opened::Data(range)) => plain += range.len(),
                Ok(Opened::Nothing) => {}
                Ok(Opened::Closed) => {
                    self.peer_closed = true;
                    at = end;
                    break;
                }
                Err(e) => return Poll::Ready(Err(self.fail(e))),
            }
            at += len;
        }
        if at < end {
            let mut rx = take_ciphertext();
            rx.extend_from_slice(&buf[at..end]);
            self.rx = Some(rx);
        }
        // SAFETY: the first `plain` bytes hold opened plaintext.
        unsafe { out.assume_init(plain) };
        out.advance(plain);
        Poll::Ready(Ok(true))
    }

    /// Opens the record at the front of `rx` if all of it is there. False when there is none.
    fn open_next(&mut self) -> io::Result<bool> {
        let Some(rx) = self.rx.as_mut() else {
            return Ok(false);
        };
        let opened = match record_len(rx) {
            Ok(None) => return Ok(false),
            Ok(Some(len)) => self
                .session
                .open(&mut rx[..len], 0)
                .map(|opened| (opened, len)),
            Err(e) => Err(e),
        };
        let (opened, len) = opened.map_err(|e| self.fail(e))?;
        let rx = self.rx.as_mut().expect("checked");
        match opened {
            Opened::Data(range) => {
                self.plain = range.len();
                self.trailer = len - range.len();
            }
            Opened::Nothing => rx.advance(len),
            Opened::Closed => {
                rx.clear();
                self.peer_closed = true;
            }
        }
        Ok(true)
    }

    /// Answers a record-layer error with its fatal alert, in one write that never waits, and
    /// ends the stream: nothing is sealed after it.
    fn fail(&mut self, e: rustls::Error) -> io::Error {
        if !self.closing {
            self.closing = true;
            let _ = self.seal_filling();
            let mut tx = self.tx.take().unwrap_or_else(take_ciphertext);
            if self.session.seal_fatal_alert(&mut tx, &e) {
                let _ = self.sock.try_write(&tx);
            }
            put_ciphertext(tx);
        }
        invalid(e)
    }

    /// The session as plain data, when the stream sits at a record boundary both ways: nothing
    /// received and not taken, nothing sealed and not written, no record being filled, and
    /// neither side closing. What kernel TLS takes over from.
    fn quiescent(&self) -> Option<record::State> {
        let idle = self.plain == 0
            && self.rx.is_none()
            && self.tx.is_none()
            && self.filling.is_none()
            && !self.closing
            && !self.peer_closed;
        idle.then(|| self.session.export())
    }

    /// The socket, the stream's session dropped. Holds no buffer when [`TlsStream::quiescent`].
    fn into_socket(self: Box<Self>) -> Socket {
        let mut this = std::mem::ManuallyDrop::new(*self);
        if let Some(rx) = this.rx.take() {
            put_ciphertext(rx);
        }
        if let Some(tx) = this.tx.take() {
            put_ciphertext(tx);
        }
        // SAFETY: `this` is never dropped: its session is dropped here and its socket read out
        // once; every other field is plain data or an empty `Option`.
        unsafe {
            std::ptr::drop_in_place(&raw mut this.session);
            std::ptr::read(&raw const this.sock)
        }
    }

    /// True when a read returns without waiting for the socket.
    fn has_buffered(&self) -> bool {
        self.plain > 0
            || self.peer_closed
            || self
                .rx
                .as_deref()
                .is_some_and(|rx| !matches!(record_len(rx), Ok(None)))
    }

    fn release_rx(&mut self) {
        if self.plain == 0 && self.rx.as_ref().is_some_and(|rx| rx.is_empty()) {
            put_ciphertext(self.rx.take().expect("checked"));
        }
    }

    /// Seals and writes all of `bufs` after the records already queued, a pool buffer of
    /// records per writev. With `last`, close_notify follows them in the last writev and
    /// nothing can be written after. Not cancel-safe: records sealed and then dropped unsent
    /// leave the peer unable to read what follows.
    async fn write_all_vectored(&mut self, bufs: &[IoSlice<'_>], last: bool) -> io::Result<()> {
        if self.closing {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        self.seal_filling()?;
        let total = total_len(bufs);
        let mut prev = self.tx.take();
        let mut out = take_sealing();
        let mut closing = None;
        let mut sealed = 0;
        let result = async {
            loop {
                let (n, written) = self
                    .session
                    .seal_into(&mut out, bufs, sealed)
                    .map_err(invalid)?;
                sealed += n;
                if last && sealed == total {
                    let mut alert = take_ciphertext();
                    self.closing = true;
                    self.session
                        .seal_close_notify(&mut alert)
                        .map_err(invalid)?;
                    closing = Some(alert);
                }
                let head = prev.as_deref().unwrap_or(&[]);
                let tail = closing.as_deref().unwrap_or(&[]);
                self.sock
                    .write_all_vectored(&mut [
                        IoSlice::new(head),
                        IoSlice::new(&out[..written]),
                        IoSlice::new(tail),
                    ])
                    .await?;
                if let Some(p) = prev.take() {
                    put_ciphertext(p);
                }
                if sealed == total {
                    return Ok(());
                }
            }
        }
        .await;
        if let Some(p) = prev {
            put_ciphertext(p);
        }
        if let Some(alert) = closing {
            put_ciphertext(alert);
        }
        put_sealing(out);
        result
    }

    /// A sealing buffer laid out as records, for [`TlsStream::write_records`]. `None` once the
    /// stream is closing.
    fn records(&mut self) -> Option<Records> {
        if self.closing {
            return None;
        }
        let (prefix, suffix) = self.session.record_overhead();
        Some(Records {
            buf: take_sealing(),
            prefix,
            suffix,
        })
    }

    /// Seals the first `n` bytes of plaintext in `records` where they lie and writes the
    /// records after those already queued, in one writev. With `last`, close_notify follows
    /// them in it and nothing can be written after. Not cancel-safe, as
    /// [`TlsStream::write_all_vectored`].
    async fn write_records(
        &mut self,
        mut records: Records,
        n: usize,
        last: bool,
    ) -> io::Result<()> {
        if self.closing {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        self.seal_filling()?;
        let places: SmallVec<[Range<usize>; 4]> = records.places(n).collect();
        let mut tx = self.tx.take().unwrap_or_else(take_ciphertext);
        let ready = self.session.ready_to_place(&mut tx, places.len() as u64);
        let ready = match ready {
            Ok(ready) => ready,
            Err(e) => {
                put_ciphertext(tx);
                return Err(invalid(e));
            }
        };
        if !ready {
            // TLS 1.2 at the end of its key's life: record by record, as any other write.
            self.tx = (!tx.is_empty()).then_some(tx);
            let filled: SmallVec<[IoSlice<'_>; 4]> = records.filled(n).map(IoSlice::new).collect();
            return self.write_all_vectored(&filled, last).await;
        }
        let stride = records.stride();
        let mut end = 0;
        for (i, place) in places.iter().enumerate() {
            let start = i * stride;
            let sealed = self
                .session
                .seal_placed(&mut records.buf[start..], place.len());
            match sealed {
                Ok(len) => end = start + len,
                Err(e) => {
                    put_ciphertext(tx);
                    return Err(invalid(e));
                }
            }
        }
        // Queued records, then these, then close_notify: `tx` holds the first and the last.
        let queued = tx.len();
        if last {
            self.closing = true;
            if let Err(e) = self.session.seal_close_notify(&mut tx) {
                put_ciphertext(tx);
                return Err(invalid(e));
            }
        }
        let result = self
            .sock
            .write_all_vectored(&mut [
                IoSlice::new(&tx[..queued]),
                IoSlice::new(&records.buf[..end]),
                IoSlice::new(&tx[queued..]),
            ])
            .await;
        put_ciphertext(tx);
        result
    }

    /// Adds what fits to the record being filled, writing nothing: a flush seals it and writes
    /// the records, so the frames of several writes leave in few records and one writev. A
    /// full buffer is written first.
    fn poll_write_plain(
        &mut self,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        if self.closing {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if total_len(bufs) == 0 {
            return Poll::Ready(Ok(0));
        }
        loop {
            let tx = self.tx.get_or_insert_with(take_ciphertext);
            if self.filling.is_none() {
                self.filling = self.session.begin(tx).map_err(invalid)?;
            }
            if let Some(start) = self.filling {
                let (n, full) = self.session.fill(tx, start, bufs);
                if full {
                    self.seal_filling()?;
                }
                if n > 0 {
                    return Poll::Ready(Ok(n));
                }
            }
            ready!(self.poll_flush_tx(cx))?;
        }
    }

    fn seal_filling(&mut self) -> io::Result<()> {
        if let Some(start) = self.filling.take() {
            let tx = self.tx.as_mut().expect("a record being filled lives in tx");
            self.session.finish(tx, start).map_err(invalid)?;
        }
        Ok(())
    }

    fn poll_flush_tx(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.seal_filling()?;
        let Some(tx) = self.tx.as_mut() else {
            return Poll::Ready(Ok(()));
        };
        while !tx.is_empty() {
            match ready!(self.sock.poll_writev(cx, &[IoSlice::new(tx)]))? {
                0 => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                n => tx.advance(n),
            }
        }
        put_ciphertext(self.tx.take().expect("checked"));
        Poll::Ready(Ok(()))
    }

    /// Queues close_notify once, unless a fatal alert ended the stream.
    fn seal_close_notify(&mut self) -> io::Result<()> {
        if !self.closing {
            self.closing = true;
            self.seal_filling()?;
            let tx = self.tx.get_or_insert_with(take_ciphertext);
            self.session.seal_close_notify(tx).map_err(invalid)?;
        }
        Ok(())
    }

    fn poll_shutdown(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.seal_close_notify()?;
        ready!(self.poll_flush_tx(cx))?;
        Poll::Ready(self.sock.shutdown_write())
    }

    /// close_notify and FIN in one attempt that never waits: a peer that stopped reading must
    /// not hold the connection open.
    fn close(&mut self) {
        if self.seal_close_notify().is_ok()
            && let Some(tx) = self.tx.as_ref()
        {
            let _ = self.sock.try_write(tx);
        }
        let _ = self.sock.shutdown_write();
    }
}

impl Drop for TlsStream {
    fn drop(&mut self) {
        if let Some(rx) = self.rx.take() {
            put_ciphertext(rx);
        }
        if let Some(tx) = self.tx.take() {
            put_ciphertext(tx);
        }
    }
}

fn invalid(e: rustls::Error) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, e)
}

impl Transport {
    pub async fn read(&mut self, buf: &mut BytesMut) -> io::Result<usize> {
        match self {
            Transport::Plain(sock) => sock.read(buf).await,
            Transport::Ktls(sock, kernel) => loop {
                if kernel.peer_closed() {
                    return Ok(0);
                }
                match sock.read(buf).await {
                    Err(e) if e.raw_os_error() == Some(libc::EIO) => {
                        kernel.take_control(sock)?;
                    }
                    read => return read,
                }
            },
            Transport::Tls(tls) => tls.read(buf).await,
        }
    }
    pub async fn write_all_vectored(&mut self, bufs: &mut [IoSlice<'_>]) -> io::Result<()> {
        match self {
            Transport::Plain(sock) | Transport::Ktls(sock, _) => {
                sock.write_all_vectored(bufs).await
            }
            Transport::Tls(tls) => tls.write_all_vectored(bufs, false).await,
        }
    }
    /// Writes all of `bufs` as the last bytes of the stream. Over TLS, close_notify leaves in
    /// the same write, so [`Transport::close`] then only half-closes the socket.
    pub async fn write_last(&mut self, bufs: &mut [IoSlice<'_>]) -> io::Result<()> {
        match self {
            Transport::Plain(sock) => sock.write_all_vectored(bufs).await,
            Transport::Ktls(sock, kernel) => {
                sock.write_all_vectored(bufs).await?;
                kernel.close_notify(sock);
                Ok(())
            }
            Transport::Tls(tls) => tls.write_all_vectored(bufs, true).await,
        }
    }
    /// A buffer laid out as TLS records, for plaintext the caller reads straight into their
    /// places ([`Records::slots`]) and hands to [`Transport::write_records`]. `None` unless
    /// the stream is userspace TLS that is not closing.
    pub fn records(&mut self) -> Option<Records> {
        match self {
            Transport::Tls(tls) => tls.records(),
            Transport::Plain(_) | Transport::Ktls(..) => None,
        }
    }
    /// Seals the first `n` bytes read into `records`' slots where they lie and writes them.
    /// With `last`, they are the last bytes of the stream, as [`Transport::write_last`].
    pub async fn write_records(
        &mut self,
        records: Records,
        n: usize,
        last: bool,
    ) -> io::Result<()> {
        match self {
            Transport::Tls(tls) => tls.write_records(records, n, last).await,
            Transport::Plain(_) | Transport::Ktls(..) => {
                unreachable!("records come from a TLS stream")
            }
        }
    }
    /// Waits until a read would not wait. Holds no buffer while waiting.
    pub async fn readable(&self) -> io::Result<()> {
        match self {
            Transport::Tls(tls) if tls.has_buffered() => Ok(()),
            _ => self.socket().readable().await,
        }
    }
    /// Whether a read would return bytes now, asked of the kernel when nothing is buffered
    /// (see [`Socket::input_pending`]).
    pub fn input_pending(&self) -> bool {
        match self {
            Transport::Tls(tls) if tls.has_buffered() => true,
            _ => self.socket().input_pending(),
        }
    }
    /// `Some` when bytes on the fd are the application's plaintext (cleartext or kTLS), i.e.
    /// sendfile/splice may target or source it.
    pub fn plaintext_fd(&self) -> Option<BorrowedFd<'_>> {
        match self {
            Transport::Plain(sock) | Transport::Ktls(sock, _) => Some(sock.fd()),
            Transport::Tls(_) => None,
        }
    }
    pub fn socket(&self) -> &Socket {
        match self {
            Transport::Plain(sock) | Transport::Ktls(sock, _) => sock,
            Transport::Tls(tls) => &tls.sock,
        }
    }
    /// See [`Socket::set_write_stall`].
    pub fn set_write_stall(&mut self, limit: Duration) {
        match self {
            Transport::Plain(sock) | Transport::Ktls(sock, _) => sock.set_write_stall(limit),
            Transport::Tls(tls) => tls.sock.set_write_stall(limit),
        }
    }
    /// The connection for another process to go on with: its socket and, under TLS, the
    /// stream as plain data ([`TlsStream::export`], which says what `opened` is given, or
    /// [`Kernel::export`]). `None` for a connection that is ending.
    pub fn export(
        &mut self,
        opened: &mut BytesMut,
    ) -> Option<(BorrowedFd<'_>, Option<ClientTls<'_>>)> {
        match self {
            Transport::Plain(sock) => Some((sock.fd(), None)),
            Transport::Ktls(sock, kernel) => {
                let handoff = kernel.export()?;
                Some((sock.fd(), Some(ClientTls::Kernel(handoff))))
            }
            Transport::Tls(tls) => {
                if !tls.settle(opened) {
                    return None;
                }
                let tls = &**tls;
                Some((tls.sock.fd(), Some(ClientTls::User(tls.state()))))
            }
        }
    }
    /// Gives up what the transport holds only to go on, for a connection that waits for its
    /// peer: under TLS, the record layer's expanded keys ([`TlsStream::rest`]).
    pub fn rest(&mut self) {
        if let Transport::Tls(tls) = self {
            tls.rest();
        }
    }
    /// Moves a user-space TLS stream to kernel TLS ([`ktls`]) once the records it has queued
    /// are written (after a handshake, a TLS 1.3 session ticket waits for the first write). `Ok`
    /// whether or not it moved: a stream that is not at a record boundary, or that the kernel
    /// does not take, goes on in user space. An error when a queued record cannot be written,
    /// or the kernel took the stream half-way and it can go on neither way.
    pub async fn offload(&mut self) -> io::Result<()> {
        let Transport::Tls(tls) = self else {
            return Ok(());
        };
        if !ktls::available() {
            return Ok(());
        }
        std::future::poll_fn(|cx| tls.poll_flush_tx(cx)).await?;
        let Some(state) = tls.quiescent() else {
            return Ok(());
        };
        let kernel = match ktls::offload(&tls.sock, &state) {
            Ok(kernel) => kernel,
            Err(ktls::OffloadError::Broken(e)) => return Err(e),
            Err(_) => return Ok(()),
        };
        drop(state);
        // SAFETY: `self` is read out and written back with nothing in between that can panic or
        // observe it: `into_socket` returns buffers to the pool and frees the stream.
        unsafe {
            let Transport::Tls(tls) = std::ptr::read(self) else {
                std::hint::unreachable_unchecked()
            };
            let sock = tls.into_socket();
            std::ptr::write(self, Transport::Ktls(sock, kernel));
        }
        Ok(())
    }
    /// Whether the stream's records are the kernel's.
    pub fn is_kernel_tls(&self) -> bool {
        matches!(self, Transport::Ktls(..))
    }
    /// Graceful close: TLS close_notify where applicable, then shutdown(WR).
    pub async fn close(self) {
        match self {
            Transport::Plain(sock) => {
                let _ = sock.shutdown_write();
            }
            Transport::Ktls(sock, mut kernel) => {
                kernel.close_notify(&sock);
                let _ = sock.shutdown_write();
            }
            Transport::Tls(mut tls) => tls.close(),
        }
    }
}

// Poll-based IO for the HTTP/2 driver, whose one task polls the transport and its streams.
impl AsyncRead for Transport {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Transport::Plain(sock) => sock.poll_read_buf(cx, buf),
            Transport::Ktls(sock, kernel) => loop {
                if kernel.peer_closed() {
                    return Poll::Ready(Ok(()));
                }
                match ready!(sock.poll_read_buf(cx, buf)) {
                    Err(e) if e.raw_os_error() == Some(libc::EIO) => {
                        kernel.take_control(sock)?;
                    }
                    read => return Poll::Ready(read),
                }
            },
            Transport::Tls(tls) => tls.poll_read_plain(cx, buf),
        }
    }
}

impl AsyncWrite for Transport {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.poll_write_vectored(cx, &[IoSlice::new(buf)])
    }
    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Transport::Plain(sock) | Transport::Ktls(sock, _) => sock.poll_writev(cx, bufs),
            Transport::Tls(tls) => tls.poll_write_plain(cx, bufs),
        }
    }
    fn is_write_vectored(&self) -> bool {
        true
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Transport::Plain(_) | Transport::Ktls(..) => Poll::Ready(Ok(())),
            Transport::Tls(tls) => tls.poll_flush_tx(cx),
        }
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Transport::Plain(sock) => Poll::Ready(sock.shutdown_write()),
            Transport::Ktls(sock, kernel) => {
                kernel.close_notify(sock);
                Poll::Ready(sock.shutdown_write())
            }
            Transport::Tls(tls) => tls.poll_shutdown(cx),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::time::Duration;

    fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
    }

    #[test]
    fn connect_write_and_read_round_trip() {
        let peer = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = peer.local_addr().unwrap();
        runtime().block_on(async {
            let mut sock = Socket::connect(addr).await.unwrap();
            let (mut remote, _) = peer.accept().unwrap();
            assert!(socket2::SockRef::from(&sock.fd()).tcp_nodelay().unwrap());

            sock.write_all_vectored(&mut [
                IoSlice::new(b"GET / HTTP/1.1\r\n"),
                IoSlice::new(b""),
                IoSlice::new(b"Host: a\r\n\r\n"),
            ])
            .await
            .unwrap();
            let mut got = [0u8; 27];
            remote.read_exact(&mut got).unwrap();
            assert_eq!(&got, b"GET / HTTP/1.1\r\nHost: a\r\n\r\n");

            remote
                .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
                .unwrap();
            let mut buf = BytesMut::new();
            while buf.len() < 27 {
                assert!(sock.read(&mut buf).await.unwrap() > 0);
            }
            assert_eq!(&buf[..], b"HTTP/1.1 204 No Content\r\n\r\n");
            assert!(buf.capacity() >= MIN_SPARE, "read grows an empty buffer");

            drop(remote);
            assert_eq!(sock.read(&mut buf).await.unwrap(), 0, "EOF");
        });
    }

    #[test]
    fn connect_refused_is_an_error() {
        let addr = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let err = runtime()
            .block_on(Socket::connect(addr))
            .err()
            .expect("nothing listens there");
        assert_eq!(err.kind(), io::ErrorKind::ConnectionRefused);
    }

    /// A write bounded by `set_write_stall` fails once the peer has taken nothing for the
    /// limit, and goes on for a peer that keeps taking bytes, however few: less than the
    /// kernel waits for before it reports room again. The peer's receive buffer is small, so
    /// that each of its reads opens its window: with a large one a peer can read for a while
    /// before the sender is told.
    #[test]
    fn a_write_gives_up_on_a_peer_that_takes_nothing_for_the_stall_limit() {
        use std::sync::atomic::{AtomicBool, Ordering};
        const LIMIT: Duration = Duration::from_millis(600);
        let payload = vec![7u8; 64 << 20];
        let peer = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        socket2::SockRef::from(&peer)
            .set_recv_buffer_size(32 << 10)
            .unwrap();
        let addr = peer.local_addr().unwrap();
        runtime().block_on(async {
            let mut sock = Socket::connect(addr).await.unwrap();
            let (_silent, _) = peer.accept().unwrap();
            sock.set_write_stall(LIMIT);
            let started = std::time::Instant::now();
            let err = sock
                .write_all_vectored(&mut [IoSlice::new(&payload)])
                .await
                .expect_err("the peer takes nothing");
            assert_eq!(err.kind(), io::ErrorKind::TimedOut);
            assert!(started.elapsed() >= LIMIT, "{:?}", started.elapsed());

            let mut sock = Socket::connect(addr).await.unwrap();
            let (mut slow, _) = peer.accept().unwrap();
            sock.set_write_stall(LIMIT);
            let done = std::sync::Arc::new(AtomicBool::new(false));
            let reader = std::thread::spawn({
                let done = done.clone();
                move || {
                    let mut chunk = vec![0u8; 256 << 10];
                    while !done.load(Ordering::Relaxed) {
                        std::thread::sleep(LIMIT / 6);
                        assert!(slow.read(&mut chunk).unwrap() > 0);
                    }
                }
            });
            let mut bufs = [IoSlice::new(&payload)];
            let write = sock.write_all_vectored(&mut bufs);
            let outcome = tokio::time::timeout(LIMIT * 4, write).await;
            done.store(true, Ordering::Relaxed);
            reader.join().unwrap();
            assert!(
                outcome.is_err(),
                "the write to a peer that keeps taking bytes ended: {outcome:?}"
            );
        });
    }

    #[test]
    fn large_write_waits_for_a_slow_reader() {
        let peer = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = peer.local_addr().unwrap();
        let payload: Vec<u8> = (0..8 << 20).map(|i: u32| i as u8).collect();
        let expected = payload.clone();
        let reader = std::thread::spawn(move || {
            let (mut remote, _) = peer.accept().unwrap();
            std::thread::sleep(Duration::from_millis(100));
            let mut got = Vec::new();
            remote.read_to_end(&mut got).unwrap();
            got
        });
        runtime().block_on(async {
            let mut sock = Socket::connect(addr).await.unwrap();
            let (a, b) = payload.split_at(3 << 20);
            sock.write_all_vectored(&mut [IoSlice::new(a), IoSlice::new(b)])
                .await
                .unwrap();
            Transport::Plain(sock).close().await;
        });
        assert!(reader.join().unwrap() == expected, "every byte, in order");
    }

    #[test]
    fn hung_up_or_readable_reports_peer_activity_without_reading() {
        let peer = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = peer.local_addr().unwrap();
        runtime().block_on(async {
            let sock = Socket::connect(addr).await.unwrap();
            let (remote, _) = peer.accept().unwrap();
            tokio::time::sleep(Duration::from_millis(20)).await;
            assert!(!sock.hung_up_or_readable(), "a quiet idle connection");
            drop(remote);
            tokio::time::sleep(Duration::from_millis(20)).await;
            assert!(sock.hung_up_or_readable(), "the peer closed");
        });
    }

    #[test]
    fn sendfile_sends_the_range_and_stops_at_end_of_file() {
        let mut file = tempfile::tempfile().unwrap();
        file.write_all(b"0123456789abcdefghij").unwrap();
        let peer = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = peer.local_addr().unwrap();
        runtime().block_on(async {
            let mut sock = Socket::connect(addr).await.unwrap();
            let (mut remote, _) = peer.accept().unwrap();
            assert_eq!(sock.sendfile(file.as_fd(), 3, 10).await.unwrap(), 10);
            let mut got = [0u8; 10];
            remote.read_exact(&mut got).unwrap();
            assert_eq!(&got, b"3456789abc");
            assert_eq!(
                sock.sendfile(file.as_fd(), 15, 100).await.unwrap(),
                5,
                "a range past the end sends what exists"
            );
            let mut got = [0u8; 5];
            remote.read_exact(&mut got).unwrap();
            assert_eq!(&got, b"fghij");
        });
    }

    #[test]
    fn transport_poll_io_round_trip() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let peer = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = peer.local_addr().unwrap();
        runtime().block_on(async {
            let mut io = Transport::Plain(Socket::connect(addr).await.unwrap());
            let (mut remote, _) = peer.accept().unwrap();
            io.write_all(b"ping").await.unwrap();
            let mut got = [0u8; 4];
            remote.read_exact(&mut got).unwrap();
            assert_eq!(&got, b"ping");
            remote.write_all(b"pong").unwrap();
            let mut got = [0u8; 4];
            io.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"pong");
            io.shutdown().await.unwrap();
            let mut rest = Vec::new();
            remote.read_to_end(&mut rest).unwrap();
            assert!(rest.is_empty(), "shutdown sends FIN");
        });
    }
}
