// One poll drives both directions: a client may stop reading until its request is taken, and an
// origin may stop taking it until its response is read.

use super::server::H1Body;
use crate::body::{Body, TooLarge};
use crate::proxy::conn::poll_read_buf;
use crate::proxy::http2::Upload;
use crate::proxy::relay;
use crate::proxy::timer::Deadline;
use crate::runtime::Core;
use bytes::{Buf, Bytes, BytesMut};
use std::future::poll_fn;
use std::io;
use std::pin::{Pin, pin};
use std::task::{Context, Poll, ready};
use std::time::Duration;
use tokio::io::AsyncWrite;

pub(super) enum End {
    Written,
    Sent,
}

#[expect(
    clippy::too_many_arguments,
    reason = "the exchange's pieces are borrowed separately"
)]
pub(super) async fn run(
    core: &Core,
    client: &mut H1Body<'_>,
    head: &[u8],
    body: &mut Body,
    chunked: bool,
    mut upload: Box<Upload>,
    stall: Duration,
    sent: &mut u64,
) -> io::Result<End> {
    let mut out = BytesMut::from(head);
    let mut ended = false;
    let mut stalled = Deadline::default();
    poll_fn(|cx| {
        if let Poll::Ready(Err(e)) = poll_upload(client, &mut upload, cx) {
            upload.cancel();
            return Poll::Ready(Err(e));
        }
        loop {
            while !out.is_empty() {
                let Poll::Ready(n) = Pin::new(&mut *client.io).poll_write(cx, &out)? else {
                    if stalled.left().is_none() {
                        stalled.set(Some(stall));
                    }
                    ready!(stalled.poll_expired(cx));
                    return Poll::Ready(Err(io::ErrorKind::TimedOut.into()));
                };
                out.advance(n);
                stalled.set(None);
            }
            ready!(Pin::new(&mut *client.io).poll_flush(cx))?;
            if ended {
                return Poll::Ready(Ok(End::Written));
            }
            if upload.is_over() {
                return Poll::Ready(Ok(End::Sent));
            }
            let chunk = ready!(pin!(body.next_chunk(core)).poll(cx))?;
            ended = chunk.is_none();
            let data = chunk.as_deref().unwrap_or_default();
            for slice in relay::framed(&[], data, chunked, ended, &mut [0; 18]) {
                out.extend_from_slice(&slice);
            }
            *sent += out.len() as u64;
        }
    })
    .await
}

fn poll_upload(
    client: &mut H1Body<'_>,
    upload: &mut Upload,
    cx: &mut Context<'_>,
) -> Poll<io::Result<()>> {
    loop {
        ready!(upload.poll_flush(cx));
        if upload.is_over() {
            return Poll::Ready(Ok(()));
        }
        match ready!(poll_next(client, cx))? {
            Some(chunk) => upload
                .take(chunk)
                .map_err(|TooLarge| io::Error::from(io::ErrorKind::InvalidData))?,
            None => upload.end(None),
        }
    }
}

fn poll_next(client: &mut H1Body<'_>, cx: &mut Context<'_>) -> Poll<io::Result<Option<Bytes>>> {
    let H1Body { io, buf, state } = client;
    loop {
        let data = relay::take_data(&mut state.track, buf)
            .map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?;
        if data.is_some() || state.track.ended() {
            return Poll::Ready(Ok(data));
        }
        if ready!(poll_read_buf(&mut **io, cx, buf))? == 0 {
            return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
        }
    }
}
