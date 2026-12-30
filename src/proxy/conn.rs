use super::timer::Deadline;
use super::tls::ClientStream;
use crate::net::Transport;
use crate::plan::OriginId;
use bytes::BytesMut;
use std::future::poll_fn;
use std::io::{self, IoSlice};
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use std::time::Instant;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

const MIN_SPARE: usize = 4096;

pub(crate) struct UpstreamConn {
    pub io: UpstreamIo,
    pub buf: BytesMut,
    pub origin: OriginId,
    pub epoch: crate::upstream::Epoch,
    pub busy: Option<super::pool::Busy>,
    pub idle_since: Instant,
    pub reused: bool,
    pub _open: Option<super::pool::Open>,
    pub watch: Deadline,
}

pub(crate) enum UpstreamIo {
    Plain(Transport),
    Tls(Box<ClientStream>),
}

impl UpstreamIo {
    pub async fn read(&mut self, buf: &mut BytesMut) -> io::Result<usize> {
        match self {
            UpstreamIo::Plain(io) => io.read(buf).await,
            UpstreamIo::Tls(tls) => poll_fn(|cx| poll_read_buf(&mut **tls, cx, buf)).await,
        }
    }

    #[cfg(target_os = "epitaph")]
    pub async fn read_head(&mut self, buf: &mut BytesMut) -> io::Result<usize> {
        match self.plain_socket() {
            Some(sock) => sock.read_head(buf).await,
            None => self.read(buf).await,
        }
    }

    pub async fn write_all_vectored(&mut self, bufs: &mut [IoSlice<'_>]) -> io::Result<()> {
        match self {
            UpstreamIo::Plain(io) => io.write_all_vectored(bufs).await,
            UpstreamIo::Tls(tls) => {
                for buf in bufs.iter() {
                    let mut rest: &[u8] = buf;
                    while !rest.is_empty() {
                        let n = poll_fn(|cx| Pin::new(&mut **tls).poll_write(cx, rest)).await?;
                        rest = &rest[n..];
                    }
                }
                poll_fn(|cx| Pin::new(&mut **tls).poll_flush(cx)).await
            }
        }
    }

    pub fn plain_socket(&mut self) -> Option<&mut crate::net::Socket> {
        match self {
            UpstreamIo::Plain(Transport::Plain(sock)) => Some(sock),
            UpstreamIo::Plain(Transport::Tls(_)) | UpstreamIo::Tls(_) => None,
        }
    }

    pub fn socket(&self) -> &crate::net::Socket {
        match self {
            UpstreamIo::Plain(io) => io.socket(),
            UpstreamIo::Tls(tls) => tls.socket(),
        }
    }

    pub fn hung_up_or_readable(&self) -> bool {
        match self {
            UpstreamIo::Plain(io) => io.socket().hung_up_or_readable(),
            UpstreamIo::Tls(tls) => tls.hung_up_or_readable(),
        }
    }
}

impl AsyncRead for UpstreamIo {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            UpstreamIo::Plain(io) => Pin::new(io).poll_read(cx, buf),
            UpstreamIo::Tls(tls) => Pin::new(&mut **tls).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for UpstreamIo {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            UpstreamIo::Plain(io) => Pin::new(io).poll_write(cx, buf),
            UpstreamIo::Tls(tls) => Pin::new(&mut **tls).poll_write(cx, buf),
        }
    }
    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            UpstreamIo::Plain(io) => Pin::new(io).poll_write_vectored(cx, bufs),
            UpstreamIo::Tls(tls) => Pin::new(&mut **tls).poll_write_vectored(cx, bufs),
        }
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            UpstreamIo::Plain(io) => Pin::new(io).poll_flush(cx),
            UpstreamIo::Tls(tls) => Pin::new(&mut **tls).poll_flush(cx),
        }
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            UpstreamIo::Plain(io) => Pin::new(io).poll_shutdown(cx),
            UpstreamIo::Tls(tls) => Pin::new(&mut **tls).poll_shutdown(cx),
        }
    }
}

pub(crate) fn poll_read_buf<R: AsyncRead + Unpin + ?Sized>(
    io: &mut R,
    cx: &mut Context<'_>,
    buf: &mut BytesMut,
) -> Poll<io::Result<usize>> {
    if buf.capacity() - buf.len() < MIN_SPARE {
        buf.reserve(MIN_SPARE);
    }
    let mut dst = ReadBuf::uninit(buf.spare_capacity_mut());
    ready!(Pin::new(io).poll_read(cx, &mut dst))?;
    let n = dst.filled().len();
    // SAFETY: the reader initialised the `n` bytes it reports as filled.
    unsafe { buf.set_len(buf.len() + n) };
    Poll::Ready(Ok(n))
}
