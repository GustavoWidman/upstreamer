use super::timer::Deadline;
use crate::net::Transport;
use crate::plan::OriginId;
use bytes::BytesMut;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use std::time::Instant;
use tokio::io::{AsyncRead, ReadBuf};

const MIN_SPARE: usize = 4096;

pub(crate) struct UpstreamConn {
    pub io: Transport,
    pub buf: BytesMut,
    pub origin: OriginId,
    pub epoch: crate::upstream::Epoch,
    pub busy: Option<super::pool::Busy>,
    pub idle_since: Instant,
    pub reused: bool,
    pub _open: Option<super::pool::Open>,
    pub watch: Deadline,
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
