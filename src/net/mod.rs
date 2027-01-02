pub(crate) mod buf;
pub(crate) mod listen;
#[cfg(target_os = "epitaph")]
pub(crate) mod queue;
pub(crate) mod quic;
pub(crate) mod splice;
pub(crate) mod udp;

use crate::proxy::timer::Deadline;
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
use tokio::io::{AsyncRead, AsyncWrite, Interest, ReadBuf};

const MIN_SPARE: usize = 4096;
const DIRECT_READ: usize = 2 * MAX_RECORD;

#[cfg(not(target_os = "epitaph"))]
pub(crate) type Socket = Polled;
#[cfg(target_os = "epitaph")]
pub(crate) use queue::{Address, Batch, Datagrams, Socket};
#[cfg(not(target_os = "epitaph"))]
pub(crate) use udp::{Address, Batch, Datagrams};

pub(crate) struct Polled {
    fd: AsyncFd<Fd>,
}

struct Fd {
    fd: OwnedFd,
    stall: u32,
}

impl Fd {
    fn set_stall(&mut self, limit: Duration) {
        let millis = u32::try_from(limit.as_millis()).unwrap_or(u32::MAX);
        self.stall = millis.max(1);
    }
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

impl Polled {
    pub fn from_fd(fd: OwnedFd) -> io::Result<Polled> {
        let interest = Interest::READABLE | Interest::WRITABLE;
        #[cfg(target_os = "linux")]
        let interest = interest | Interest::PRIORITY;
        // SAFETY: as in `register`.
        let fd = unsafe { AsyncFd::register_with_interest(Fd { fd, stall: 0 }, interest) }?;
        Ok(Polled { fd })
    }
    pub fn set_write_stall(&mut self, limit: Duration) {
        self.fd.get_mut().set_stall(limit);
    }
    /// The first bytes sent also tell the origin that the handshake is over, which spares a packet.
    /// Without any at hand, `acknowledge` tells it at once and not only 200 ms later.
    pub async fn connect(addr: SocketAddr) -> io::Result<Polled> {
        let sock = nonblocking(addr, socket2::Type::STREAM)?;
        sock.set_tcp_nodelay(true)?;
        #[cfg(any(target_os = "linux", target_os = "epitaph"))]
        {
            search_every_port(&sock);
            quick_ack(&sock, false);
        }
        // macOS cuts the urgent pointer that it sends to 16 bits. With over 64 KiB queued ahead of
        // an urgent byte, a receiver that takes that byte out of the stream takes others too.
        #[cfg(target_vendor = "apple")]
        sock.set_out_of_band_inline(true)?;
        match sock.connect(&addr.into()) {
            Ok(()) => {}
            Err(e) if e.raw_os_error() == Some(libc::EINPROGRESS) => {}
            Err(e) => return Err(e),
        }
        let sock = Polled::from_fd(sock.into())?;
        // Writability marks the end of the handshake. One that failed closes the socket as well,
        // and SO_ERROR says why.
        let ready = sock.fd.writable().await?.ready();
        if !ready.is_write_closed() {
            return Ok(sock);
        }
        match socket2::SockRef::from(sock.fd.get_ref()).take_error()? {
            Some(e) => Err(e),
            None => Ok(sock),
        }
    }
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
    pub async fn write_all_vectored(&mut self, mut bufs: &mut [IoSlice<'_>]) -> io::Result<()> {
        IoSlice::advance_slices(&mut bufs, 0);
        while !bufs.is_empty() {
            let mut guard = match room(&self.fd).await {
                Some(ready) => ready?,
                None => Box::pin(drained_polled(&self.fd)).await?,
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
    #[cfg(not(target_os = "epitaph"))]
    pub async fn readable(&self) -> io::Result<()> {
        poll_fn(|cx| self.fd.poll_read_ready(cx)).await.map(drop)
    }
    /// Asks the kernel whether bytes wait to be read. Readiness can lag behind them: bytes that
    /// arrived before the socket was registered, or since the reactor last ran, show only once it
    /// runs again.
    pub fn input_pending(&self) -> bool {
        peek(self.fd())
    }
    pub fn hung_up_or_readable(&self) -> bool {
        let mut cx = Context::from_waker(Waker::noop());
        self.fd.poll_read_ready(&mut cx).is_ready()
    }
    pub async fn sendfile(
        &mut self,
        file: BorrowedFd<'_>,
        offset: u64,
        len: u64,
        sent: &mut u64,
    ) -> io::Result<()> {
        while *sent < len {
            let mut guard = match room(&self.fd).await {
                Some(ready) => ready?,
                None => Box::pin(drained_polled(&self.fd)).await?,
            };
            let chunk = (len - *sent).min(1 << 30) as usize;
            match sys_sendfile(
                guard.get_inner().as_raw_fd(),
                file.as_raw_fd(),
                offset + *sent,
                chunk,
            ) {
                Ok(0) => break,
                // A short count means either a full send buffer or the end of the file; the
                // next call tells them apart (EAGAIN or 0), so readiness is left alone.
                Ok(n) => *sent += n as u64,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => guard.clear_ready(),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }
    pub fn try_write(&self, buf: &[u8]) -> io::Result<usize> {
        sys_writev(self.fd.get_ref().as_raw_fd(), &[IoSlice::new(buf)])
    }
    /// Writes what there is room for. When `more` follows at once, be it only the end of the
    /// stream, Linux keeps a last packet that is not full for it.
    pub fn try_send(&self, buf: &[u8], more: bool) -> io::Result<usize> {
        #[cfg(target_os = "linux")]
        let flags = if more { libc::MSG_MORE } else { 0 };
        #[cfg(not(target_os = "linux"))]
        let (flags, _) = (0, more);
        let fd = self.fd.get_ref().as_raw_fd();
        // SAFETY: `buf` is valid for its length.
        cvt(unsafe { libc::send(fd, buf.as_ptr().cast(), buf.len(), flags) })
    }
    pub fn fd(&self) -> BorrowedFd<'_> {
        self.fd.get_ref().as_fd()
    }
    /// Ready once there is something to read, the end of the stream included. It says whether the
    /// peer has finished sending, so that all there is up to the end can be read at once.
    pub fn poll_received(&self, cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        let ready = self.fd.poll_read_ready(cx);
        ready.map_ok(|guard| guard.ready().is_read_closed())
    }
    /// Reads what there is, up to an urgent byte at most. The next call goes on behind that.
    pub fn poll_recv(&self, cx: &mut Context<'_>, buf: &mut BytesMut) -> Poll<io::Result<usize>> {
        let mut spare = ReadBuf::uninit(buf.spare_capacity_mut());
        ready!(self.poll_read_until(cx, &mut spare, || !self.met_urgent()))?;
        let n = spare.filled().len();
        // SAFETY: the kernel initialised `n` bytes of the spare capacity.
        unsafe { buf.set_len(buf.len() + n) };
        Poll::Ready(Ok(n))
    }
    /// Whether a read may have stopped short at an urgent byte. Linux tells of one along with what
    /// is readable, so asking takes no system call. Elsewhere only another read can tell.
    #[cfg(target_os = "linux")]
    fn met_urgent(&self) -> bool {
        let ready = std::pin::pin!(self.fd.ready(Interest::READABLE | Interest::PRIORITY));
        let mut cx = Context::from_waker(Waker::noop());
        let Poll::Ready(Ok(mut guard)) = ready.poll(&mut cx) else {
            return false;
        };
        let urgent = guard.ready().is_priority();
        if urgent {
            guard.clear_ready_matching(tokio::io::Ready::PRIORITY);
        }
        urgent
    }
    #[cfg(not(target_os = "linux"))]
    fn met_urgent(&self) -> bool {
        true
    }
    fn poll_read_buf(&self, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        self.poll_read_until(cx, buf, || true)
    }
    /// `drained` says whether a read that did not fill `buf` has left nothing behind.
    fn poll_read_until(
        &self,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
        drained: impl Fn() -> bool,
    ) -> Poll<io::Result<()>> {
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
                    if n < want && drained() {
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

/// What a connection is told and asked in the same way whether or not a queue serves it.
impl Socket {
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        socket2::SockRef::from(&self.fd())
            .local_addr()?
            .as_socket()
            .ok_or_else(|| io::ErrorKind::Unsupported.into())
    }

    pub fn poll_send(&self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        self.poll_writev(cx, &[IoSlice::new(buf)])
    }

    /// Ends the handshake of a connection that has nothing to send yet.
    pub fn acknowledge(&self) {
        #[cfg(any(target_os = "linux", target_os = "epitaph"))]
        quick_ack(&socket2::SockRef::from(&self.fd()), true);
    }

    /// Tells the peer that nothing more is sent. It fails only once the connection is gone, which
    /// reading finds out too.
    pub fn finish(&self) {
        let _ = self.shutdown_write();
    }

    /// Whether the connection has failed, or ended both ways.
    pub fn is_gone(&self) -> bool {
        socket2::SockRef::from(&self.fd()).peer_addr().is_err()
    }

    /// Lets the kernel find out that the peer has vanished while the connection is quiet.
    pub fn keep_alive(&self) {
        let _ = socket2::SockRef::from(&self.fd()).set_tcp_keepalive(&listen::keepalive());
    }

    /// Waits until the peer has received what was sent to it. It gives up on a connection that is
    /// gone, and on a peer that has taken nothing for 10 seconds.
    pub async fn delivered(&self) {
        const PATIENCE: Duration = Duration::from_secs(10);
        const LONGEST: Duration = Duration::from_millis(100);
        #[cfg(target_os = "epitaph")]
        self.send_now();
        let mut left = unsent(self.fd()).unwrap_or(0);
        let (mut wait, mut stalled) = (Duration::from_millis(1), Duration::ZERO);
        while left > 0 && stalled < PATIENCE && !self.is_gone() {
            tokio::time::sleep(wait).await;
            stalled += wait;
            wait = LONGEST.min(wait * 2);
            let now = unsent(self.fd()).unwrap_or(0);
            if now < left {
                stalled = Duration::ZERO;
            }
            left = now;
        }
    }

    /// Closes the connection with a reset, which loses what the peer has not received yet.
    pub fn reset(self) {
        let _ = socket2::SockRef::from(&self.fd()).set_linger(Some(Duration::ZERO));
    }
}

pub(crate) fn register<T: AsRawFd>(fd: T) -> io::Result<AsyncFd<T>> {
    // SAFETY: the `OwnedFd` moves into the `AsyncFd`, so nothing else can close or replace the
    // descriptor while it is registered.
    Ok(unsafe { AsyncFd::register(fd) }?)
}

fn room(fd: &AsyncFd<Fd>) -> impl Future<Output = Option<io::Result<AsyncFdReadyGuard<'_, Fd>>>> {
    poll_fn(move |cx| match fd.poll_write_ready(cx) {
        Poll::Pending if fd.get_ref().stall != 0 => Poll::Ready(None),
        ready => ready.map(Some),
    })
}

fn drained_polled(fd: &AsyncFd<Fd>) -> impl Future<Output = io::Result<AsyncFdReadyGuard<'_, Fd>>> {
    drained(fd.get_ref(), |cx| fd.poll_write_ready(cx))
}

/// The kernel reports room only once a good part of the send buffer has drained (a third of it on
/// Linux), which can take a slow reader longer than the limit. So the wait is watched in halves of
/// the limit. It goes on while the bytes queued on the socket go down, and fails with `TimedOut` at
/// the end of a half in which they did not.
///
/// The queue goes down when the peer acknowledges bytes. A peer whose receive buffer is full does
/// that as its reads open its window, and one with a large buffer may read for a moment before the
/// sender is told. A half is far longer than that at any limit near the default.
async fn drained<T>(
    fd: &Fd,
    mut poll_room: impl FnMut(&mut Context<'_>) -> Poll<io::Result<T>>,
) -> io::Result<T> {
    let half = Duration::from_millis(u64::from(fd.stall)) / 2;
    let mut stalled = Deadline::default();
    stalled.set(Some(half));
    let mut queued: Option<Option<usize>> = None;
    poll_fn(|cx| {
        loop {
            if let Poll::Ready(ready) = poll_room(cx) {
                return Poll::Ready(ready);
            }
            ready!(stalled.poll_expired(cx));
            let now = unsent(fd.as_fd());
            let taken = match (queued, now) {
                (None, _) => true,
                (Some(Some(before)), Some(now)) => now < before,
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

fn unsent(fd: BorrowedFd<'_>) -> Option<usize> {
    let mut count: libc::c_int = 0;
    #[cfg(any(target_os = "linux", target_os = "epitaph"))]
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
    #[cfg(not(any(target_os = "linux", target_os = "epitaph", target_vendor = "apple")))]
    let r = {
        let _ = fd;
        -1
    };
    (r == 0).then(|| usize::try_from(count).unwrap_or(0))
}

fn peek(fd: BorrowedFd<'_>) -> bool {
    let mut byte = 0u8;
    // SAFETY: one byte into a local; MSG_PEEK leaves it queued.
    let peeked = unsafe {
        libc::recv(
            fd.as_raw_fd(),
            (&raw mut byte).cast(),
            1,
            libc::MSG_PEEK | libc::MSG_DONTWAIT,
        )
    };
    peeked > 0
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

#[cfg(any(target_os = "linux", target_os = "epitaph"))]
fn sys_sendfile(sock: RawFd, file: RawFd, offset: u64, len: usize) -> io::Result<usize> {
    let mut off = offset as libc::off_t;
    // SAFETY: plain syscall on two open descriptors.
    cvt(unsafe { libc::sendfile(sock, file, &mut off, len) })
}

#[cfg(not(any(target_os = "linux", target_os = "epitaph")))]
fn sys_sendfile(sock: RawFd, file: RawFd, offset: u64, len: usize) -> io::Result<usize> {
    let mut chunk = [0u8; 16 * 1024];
    let len = len.min(chunk.len());
    // SAFETY: `chunk` is valid for `len` bytes.
    let n =
        cvt(unsafe { libc::pread(file, chunk.as_mut_ptr().cast(), len, offset as libc::off_t) })?;
    // SAFETY: the first `n` bytes of `chunk` are initialised.
    cvt(unsafe { libc::write(sock, chunk.as_ptr().cast(), n) })
}

pub(crate) enum Transport {
    Plain(Socket),
    Tls(Box<TlsStream>),
}

thread_local! {
    static CIPHERTEXT: BufPool = BufPool::default();
}

pub(crate) fn trim_pools() -> usize {
    CIPHERTEXT.try_with(BufPool::trim).unwrap_or(0)
        + buf::trim_lending()
        + crate::tls::record::trim_blocks()
}

pub(crate) fn take_ciphertext() -> BytesMut {
    CIPHERTEXT.with(BufPool::take_large)
}

pub(crate) fn put_ciphertext(buf: BytesMut) {
    let _ = CIPHERTEXT.try_with(|pool| pool.put(buf));
}

#[cfg(test)]
pub(crate) fn spare_ciphertext() -> usize {
    CIPHERTEXT.with(BufPool::spare_large)
}

fn take_sealing() -> BytesMut {
    CIPHERTEXT.with(BufPool::take_filled)
}

fn put_sealing(buf: BytesMut) {
    let _ = CIPHERTEXT.try_with(|pool| pool.put_filled(buf));
}

pub(crate) struct Records {
    buf: BytesMut,
    prefix: usize,
    suffix: usize,
}

impl Records {
    fn stride(&self) -> usize {
        self.prefix + MAX_PLAINTEXT + self.suffix
    }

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

    pub fn slots(&mut self, limit: usize) -> SmallVec<IoSliceMut<'_>, 4> {
        let places: SmallVec<Range<usize>, 4> = self.places(limit).collect();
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

pub(crate) struct TlsStream {
    pub sock: Socket,
    session: Session,
    rx: Option<BytesMut>,
    plain: usize,
    trailer: usize,
    peer_closed: bool,
    tx: Option<BytesMut>,
    filling: Option<usize>,
    closing: bool,
}

#[derive(Debug)]
pub(crate) struct TlsState<'a> {
    pub session: record::State,
    pub rx: &'a [u8],
    pub tx: &'a [u8],
}

impl TlsStream {
    #[cfg(test)]
    pub fn export(&mut self, opened: &mut BytesMut) -> Option<TlsState<'_>> {
        self.settle(opened).then(|| self.state())
    }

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

    pub fn rest(&mut self) {
        if self.rx.is_none() && self.tx.is_none() && self.filling.is_none() && !self.closing {
            self.session.rest();
        }
    }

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

    fn poll_read_direct(
        &mut self,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<bool>> {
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
        let places: SmallVec<Range<usize>, 4> = records.places(n).collect();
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
            self.tx = (!tx.is_empty()).then_some(tx);
            let filled: SmallVec<IoSlice<'_>, 4> = records.filled(n).map(IoSlice::new).collect();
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
            Transport::Tls(tls) => tls.read(buf).await,
        }
    }
    pub async fn write_all_vectored(&mut self, bufs: &mut [IoSlice<'_>]) -> io::Result<()> {
        match self {
            Transport::Plain(sock) => sock.write_all_vectored(bufs).await,
            Transport::Tls(tls) => tls.write_all_vectored(bufs, false).await,
        }
    }
    pub async fn write_last(&mut self, bufs: &mut [IoSlice<'_>]) -> io::Result<()> {
        match self {
            Transport::Plain(sock) => sock.write_all_vectored(bufs).await,
            Transport::Tls(tls) => tls.write_all_vectored(bufs, true).await,
        }
    }
    /// Bounds what the kernel takes ahead of what it can send, so that what is written next goes
    /// out next.
    pub fn bound_unsent(&self) {
        bound_unsent(self.socket().fd());
    }
    pub fn records(&mut self) -> Option<Records> {
        match self {
            Transport::Tls(tls) => tls.records(),
            Transport::Plain(_) => None,
        }
    }
    pub async fn write_records(
        &mut self,
        records: Records,
        n: usize,
        last: bool,
    ) -> io::Result<()> {
        match self {
            Transport::Tls(tls) => tls.write_records(records, n, last).await,
            Transport::Plain(_) => {
                unreachable!("records come from a TLS stream")
            }
        }
    }
    pub async fn readable(&self) -> io::Result<()> {
        match self {
            Transport::Tls(tls) if tls.has_buffered() => Ok(()),
            _ => self.socket().readable().await,
        }
    }
    pub fn input_pending(&self) -> bool {
        match self {
            Transport::Tls(tls) if tls.has_buffered() => true,
            _ => self.socket().input_pending(),
        }
    }
    pub fn socket(&self) -> &Socket {
        match self {
            Transport::Plain(sock) => sock,
            Transport::Tls(tls) => &tls.sock,
        }
    }
    pub fn plain_socket(&mut self) -> Option<&mut Socket> {
        match self {
            Transport::Plain(sock) => Some(sock),
            Transport::Tls(_) => None,
        }
    }
    /// Whether an idle connection has an end or bytes, the start of a record among them, that
    /// its next exchange would take for its own.
    pub fn hung_up_or_readable(&self) -> bool {
        let held = matches!(self, Transport::Tls(tls) if tls.peer_closed || tls.rx.is_some());
        held || self.socket().hung_up_or_readable()
    }
    #[cfg(target_os = "epitaph")]
    pub async fn read_head(&mut self, buf: &mut BytesMut) -> io::Result<usize> {
        match self {
            Transport::Plain(sock) => sock.read_head(buf).await,
            Transport::Tls(tls) => tls.read(buf).await,
        }
    }
    pub fn set_write_stall(&mut self, limit: Duration) {
        match self {
            Transport::Plain(sock) => sock.set_write_stall(limit),
            Transport::Tls(tls) => tls.sock.set_write_stall(limit),
        }
    }
    pub fn export(
        &mut self,
        opened: &mut BytesMut,
    ) -> Option<(BorrowedFd<'_>, Option<TlsState<'_>>)> {
        match self {
            Transport::Plain(sock) => Some((sock.fd(), None)),
            Transport::Tls(tls) => {
                if !tls.settle(opened) {
                    return None;
                }
                let tls = &**tls;
                Some((tls.sock.fd(), Some(tls.state())))
            }
        }
    }
    pub fn rest(&mut self) {
        if let Transport::Tls(tls) = self {
            tls.rest();
        }
    }
    pub async fn close(self) {
        match self {
            Transport::Plain(sock) => {
                let _ = sock.shutdown_write();
            }
            Transport::Tls(mut tls) => tls.close(),
        }
    }
}

impl AsyncRead for Transport {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Transport::Plain(sock) => sock.poll_read_buf(cx, buf),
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
            Transport::Plain(sock) => sock.poll_writev(cx, bufs),
            Transport::Tls(tls) => tls.poll_write_plain(cx, bufs),
        }
    }
    fn is_write_vectored(&self) -> bool {
        true
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Transport::Plain(_) => Poll::Ready(Ok(())),
            Transport::Tls(tls) => tls.poll_flush_tx(cx),
        }
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Transport::Plain(sock) => Poll::Ready(sock.shutdown_write()),
            Transport::Tls(tls) => tls.poll_shutdown(cx),
        }
    }
}

/// Opens a socket to reach `addr` with, whose calls do not wait.
pub(crate) fn nonblocking(addr: SocketAddr, kind: socket2::Type) -> io::Result<socket2::Socket> {
    let domain = socket2::Domain::for_address(addr);
    #[cfg(target_os = "linux")]
    return socket2::Socket::new(domain, kind.nonblocking(), None);
    #[cfg(not(target_os = "linux"))]
    {
        let sock = socket2::Socket::new(domain, kind, None)?;
        sock.set_nonblocking(true)?;
        Ok(sock)
    }
}

/// Lets `connect` take any free local port. By default Linux tries the ports of one parity
/// first, so past 14,116 connections to one address every further one searches that half in
/// vain, for half a millisecond of CPU instead of 20 microseconds. A socket with a port range of
/// its own has both halves searched at once (Linux 6.8), and the range from port 1 is cut to
/// the system's. An older kernel refuses the option or searches as before.
#[cfg(any(target_os = "linux", target_os = "epitaph"))]
fn search_every_port(sock: &socket2::Socket) {
    /// From `linux/in.h`: the lowest port in the low half of a `u32`, the highest in the
    /// other, zero for none.
    const IP_LOCAL_PORT_RANGE: libc::c_int = 51;
    let _ = listen::setsockopt_int(sock, libc::IPPROTO_IP, IP_LOCAL_PORT_RANGE, 1);
}

#[cfg(any(target_os = "linux", target_os = "epitaph"))]
fn quick_ack(sock: &socket2::Socket, on: bool) {
    let _ = listen::setsockopt_int(sock, libc::IPPROTO_TCP, libc::TCP_QUICKACK, on.into());
}

#[cfg(any(target_os = "linux", target_os = "epitaph"))]
fn bound_unsent(sock: BorrowedFd<'_>) {
    const UNSENT: libc::c_int = 32 * 1024;
    let sock = socket2::SockRef::from(&sock);
    let _ = listen::setsockopt_int(&sock, libc::IPPROTO_TCP, libc::TCP_NOTSENT_LOWAT, UNSENT);
}

#[cfg(not(any(target_os = "linux", target_os = "epitaph")))]
fn bound_unsent(_: BorrowedFd<'_>) {}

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

    #[cfg(any(target_os = "linux", target_os = "epitaph"))]
    fn leaves_from_every_port(connect: impl Fn(SocketAddr) -> u16) -> bool {
        let peer = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = peer.local_addr().unwrap();
        let odd = (0..64).filter(|_| connect(addr) % 2 == 1).count();
        (1..64).contains(&odd)
    }

    #[cfg(any(target_os = "linux", target_os = "epitaph"))]
    #[test]
    fn a_connection_to_an_origin_leaves_from_an_odd_or_an_even_port() {
        if !leaves_from_every_port(|addr| {
            let sock = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None);
            let sock = sock.unwrap();
            search_every_port(&sock);
            sock.connect(&addr.into()).unwrap();
            sock.local_addr().unwrap().as_socket().unwrap().port()
        }) {
            eprintln!("skipped: the kernel keeps to one parity whatever the socket asks for");
            return;
        }
        let runtime = runtime();
        assert!(leaves_from_every_port(|addr| {
            let sock = runtime.block_on(Socket::connect(addr)).unwrap();
            let local = socket2::SockRef::from(&sock.fd()).local_addr().unwrap();
            local.as_socket().unwrap().port()
        }));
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
            let closed = async {
                while !sock.hung_up_or_readable() {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            };
            let told = tokio::time::timeout(Duration::from_secs(5), closed).await;
            told.expect("the peer closed");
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
            let mut sent = 0;
            sock.sendfile(file.as_fd(), 3, 10, &mut sent).await.unwrap();
            assert_eq!(sent, 10);
            let mut got = [0u8; 10];
            remote.read_exact(&mut got).unwrap();
            assert_eq!(&got, b"3456789abc");
            sent = 0;
            let done = sock.sendfile(file.as_fd(), 15, 100, &mut sent).await;
            done.unwrap();
            assert_eq!(sent, 5, "a range past the end sends what exists");
            let mut got = [0u8; 5];
            remote.read_exact(&mut got).unwrap();
            assert_eq!(&got, b"fghij");
        });
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_transport_bounds_what_the_kernel_holds_unsent() {
        let peer = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = peer.local_addr().unwrap();
        runtime().block_on(async {
            let io = Transport::Plain(Socket::connect(addr).await.unwrap());
            io.bound_unsent();
            let sock = io.socket().fd();
            let sock = socket2::SockRef::from(&sock);
            let unsent = listen::getsockopt_int(&sock, libc::IPPROTO_TCP, libc::TCP_NOTSENT_LOWAT);
            assert_eq!(unsent.unwrap(), 32 * 1024);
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
