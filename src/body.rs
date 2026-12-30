//! Bodies. Closed enums rather than a `dyn Body` stream, because each downstream protocol has a
//! different cheapest way to move each kind of body, and the driver picks it by matching:
//!
//! | body \ downstream | h1 cleartext                   | h1 userspace TLS | h2 / h3          |
//! |-------------------|--------------------------------|------------------|------------------|
//! | `Bytes`           | one writev with the head       | encrypt + write  | DATA frames      |
//! | `File`            | sendfile(2)                    | pread + write    | pread -> DATA    |
//! | `Upstream`        | relay in place, raw framing    | relay            | dechunk -> DATA  |
//! |                   | (or splice(2))                 |                  |                  |
//! | `Cached`          | pieces, each written whole     | same             | pieces -> DATA   |
//! | `Filling`         | dechunk, copy for the cache    | same             | same             |
//! | `Sliced`          | those of its slices, in turn   | same             | same             |
//! | `Encoded`         | compress chunks, flush each    | same             | same             |
//!
//! Nothing is ever buffered whole: a chunk read is a chunk written (event streams included).

use crate::cache::{Filling, Slices};
use crate::encode::EncodedBody;
use crate::files::FileBody;
use crate::net::buf::{LARGE, Lender};
use crate::proto::h1::codec::Chunked;
use crate::proto::h1::server::H1Body;
use crate::proxy::{UpstreamBody, WATCH_CLIENT_AFTER, relay};
use crate::runtime::Core;
use bytes::{Bytes, BytesMut};
use std::io;

pub(crate) enum Body {
    Empty,
    Bytes(Bytes),
    File(FileBody),
    Upstream(UpstreamBody),
    /// The body of a response stored in memory, of more than [`PIECE`] bytes.
    Cached(Bytes),
    /// An upstream body that the response cache keeps a copy of.
    Filling(Box<Filling>),
    /// The part of a file that a response is of, whose bytes come from more than one place.
    Sliced(Box<Slices>),
    Encoded(Box<EncodedBody>),
}

/// How much of a large body in memory a writer is given at a time: what TLS seals in one go.
pub(crate) const PIECE: usize = 64 * 1024;

impl Body {
    /// Exact length when known up front (Content-Length on h1, content-length on h2/h3).
    /// `None` for a body whose end only its own framing shows: a chunked or close-delimited
    /// upstream body, and every compressed stream.
    pub fn len(&self) -> Option<u64> {
        match self {
            Body::Empty => Some(0),
            Body::Bytes(bytes) => Some(bytes.len() as u64),
            Body::File(file) => Some(file.range.end - file.range.start),
            Body::Upstream(upstream) => upstream.len(),
            Body::Cached(bytes) => Some(bytes.len() as u64),
            Body::Filling(filling) => filling.body.len(),
            Body::Sliced(slices) => Some(slices.len()),
            Body::Encoded(_) => None,
        }
    }

    /// Generic path (h2, h3, userspace TLS, compression input): the next chunk, or `None` at
    /// the end. For `Upstream`, the pooled connection goes back to the core's pool when the
    /// end is reached cleanly, and is closed when the read fails.
    pub async fn next_chunk(&mut self, core: &Core) -> io::Result<Option<Bytes>> {
        match self {
            Body::Empty => Ok(None),
            Body::Bytes(bytes) => {
                let bytes = std::mem::take(bytes);
                *self = Body::Empty;
                Ok((!bytes.is_empty()).then_some(bytes))
            }
            Body::File(file) => {
                let chunk = read_file(file)?;
                if chunk.is_none() {
                    *self = Body::Empty;
                }
                Ok(chunk)
            }
            Body::Upstream(upstream) => {
                let next = upstream.next_chunk().await;
                self.upstream_end(core, next)
            }
            Body::Cached(bytes) => {
                let piece = bytes.split_to(bytes.len().min(PIECE));
                if bytes.is_empty() {
                    *self = Body::Empty;
                }
                Ok(Some(piece))
            }
            Body::Filling(filling) => {
                let (next, ended) = filling.next_chunk().await;
                self.filled(core, ended);
                next
            }
            // These read their input through this function again; the box breaks the cycle in the
            // future's type.
            Body::Sliced(slices) => Box::pin(slices.next(core, None)).await,
            Body::Encoded(encoded) => Box::pin(encoded.next_chunk(core)).await,
        }
    }

    /// [`Body::next_chunk`] for a writer that keeps each chunk after the write (h3: quinn holds
    /// stream data until the client acknowledges it). An origin's chunk is then never a slice
    /// of the buffer its connection reads into next: see [`UpstreamBody::next_kept`].
    /// `own` holds the buffers an origin's body is read into from one call to the next.
    pub async fn next_kept_chunk(
        &mut self,
        core: &Core,
        own: &mut Option<Box<Lender>>,
    ) -> io::Result<Option<Bytes>> {
        match self {
            Body::Upstream(upstream) => {
                let next = upstream.next_kept(core, own).await;
                self.upstream_end(core, next)
            }
            Body::Filling(filling) => {
                let (next, ended) = filling.next_kept(core, own).await;
                self.filled(core, ended);
                next
            }
            Body::Sliced(slices) => Box::pin(slices.next(core, Some(own))).await,
            _ => self.next_chunk(core).await,
        }
    }

    /// Finishes the body the cache keeps a copy of, once it has `ended`.
    fn filled(&mut self, core: &Core, ended: bool) {
        if ended && let Body::Filling(filling) = std::mem::replace(self, Body::Empty) {
            filling.body.finish(core);
        }
    }

    /// Passes on what an upstream body's read gave, finishing the body at its end or failure.
    fn upstream_end(
        &mut self,
        core: &Core,
        next: io::Result<Option<Bytes>>,
    ) -> io::Result<Option<Bytes>> {
        if !matches!(next, Ok(Some(_)))
            && let Body::Upstream(upstream) = std::mem::replace(self, Body::Empty)
        {
            upstream.finish(core);
        }
        next
    }
}

/// The next piece of a file body, read on the core thread: file roots and the response cache are
/// on local disks, and most reads come from the page cache.
fn read_file(file: &mut FileBody) -> io::Result<Option<Bytes>> {
    let left = file.range.end - file.range.start;
    if left == 0 {
        return Ok(None);
    }
    let mut chunk = BytesMut::zeroed(left.min(LARGE as u64) as usize);
    let n = file.read(&mut chunk)?;
    chunk.truncate(n);
    Ok(Some(chunk.freeze()))
}

/// The request body as the downstream protocol delivers it. Borrowed from the h1 connection
/// for the duration of `pipeline::handle` (h1 has one request in flight, so the connection's
/// reader is lent, not shared), from the h2 connection for the life of the stream's work
/// (the stream's queue is the connection's), and from the h3 request stream for the duration
/// of `pipeline::handle`.
pub(crate) enum RequestBody<'a> {
    Empty,
    H1(H1Body<'a>),
    H2(crate::proto::h2::H2Body<'a>),
    H3(crate::proto::h3::H3Body<'a>),
}

impl RequestBody<'_> {
    /// The body's length, when the request declared one.
    pub fn len(&self) -> Option<u64> {
        match self {
            RequestBody::Empty => Some(0),
            RequestBody::H1(body) => body.state.track.remaining(),
            RequestBody::H2(body) => body.len(),
            RequestBody::H3(body) => body.declared,
        }
    }

    /// The body of a request without content, for one of several attempts to forward it: the
    /// connection it came on still shows when the client leaves.
    pub fn lend(&mut self) -> RequestBody<'_> {
        match self {
            RequestBody::H1(H1Body { io, buf, state }) => {
                RequestBody::H1(H1Body { io, buf, state })
            }
            _ => RequestBody::Empty,
        }
    }

    /// Resolves once an HTTP/1.1 client has closed its side of the connection, for whoever makes
    /// a request without content wait longer than usual ([`WATCH_CLIENT_AFTER`]). Never for
    /// another request: the bytes that come next are its body, or the connection has a driver
    /// that drops the request.
    pub async fn client_left(&mut self) {
        match self {
            RequestBody::H1(H1Body { io, buf, state }) if state.is_empty() => {
                tokio::time::sleep(WATCH_CLIENT_AFTER).await;
                relay::closed(io, buf).await;
                state.failed = true;
            }
            _ => std::future::pending().await,
        }
    }

    /// Whether the request can be sent again after a failed upstream attempt: only while
    /// none of its body was consumed, which holds for a request without a body.
    pub fn replayable(&self) -> bool {
        match self {
            RequestBody::Empty => true,
            RequestBody::H1(body) => body.state.is_empty(),
            RequestBody::H2(_) | RequestBody::H3(_) => false,
        }
    }

    /// The next piece of body data, without framing; `None` at the end.
    pub async fn next_chunk(&mut self) -> io::Result<Option<Bytes>> {
        match self {
            RequestBody::Empty => Ok(None),
            RequestBody::H1(body) => body.next_chunk().await,
            RequestBody::H2(body) => body.next_chunk().await,
            RequestBody::H3(body) => body.next_chunk().await,
        }
    }
}

/// What a request body may still carry under a `maxBody` limit. The one place that counts:
/// whoever forwards the body shows each piece here before sending it on.
///
/// Only a body of undeclared length is counted. A declared length is compared with the limit
/// before an origin is picked ([`Allowance::admits`]), and the protocol layer holds the body
/// to it.
///
/// The trailers of a chunked body are cut off where clients may not send every field
/// ([`Allowance::drop_trailers`]).
pub(crate) struct Allowance {
    /// `None`: nothing is counted.
    left: Option<u64>,
    /// Where the raw bytes of an HTTP/1.1 chunked body stand in its chunk syntax.
    chunks: Chunked,
    /// Cut the trailers of a chunked body.
    cuts: bool,
}

/// The body carries more than its limit.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct TooLarge;

impl Allowance {
    /// Whether `body` may be forwarded under `limit` as far as its declared length says.
    pub fn admits(limit: Option<u64>, body: &RequestBody<'_>) -> bool {
        limit.is_none_or(|limit| body.len().is_none_or(|len| len <= limit))
    }

    pub fn new(limit: Option<u64>, body: &RequestBody<'_>) -> Allowance {
        Allowance {
            left: limit.filter(|_| body.len().is_none()),
            chunks: Chunked::default(),
            cuts: false,
        }
    }

    /// Cuts the trailers of an HTTP/1.1 body, which has no others than those of its chunk syntax.
    pub fn drop_trailers(&mut self, body: &H1Body<'_>) {
        self.cuts = body.state.track.remaining().is_none();
    }

    /// Counts a piece of body data.
    #[inline]
    pub fn data(&mut self, piece: &[u8]) -> Result<(), TooLarge> {
        match self.left {
            None => Ok(()),
            Some(_) => self.spend(piece.len() as u64),
        }
    }

    /// Counts the data in a piece of an HTTP/1.1 body as it is on the wire: chunk sizes,
    /// extensions and trailers are free. Returns what of it may go on.
    #[inline]
    pub fn raw<'p>(&mut self, piece: &'p [u8]) -> Result<&'p [u8], TooLarge> {
        if self.left.is_none() && !self.cuts {
            return Ok(piece);
        }
        // The body's own tracker took these bytes, so they are valid chunk syntax.
        let (data, chunks) = self.chunks.measure(piece).map_err(|_| TooLarge)?;
        self.spend(data)?;
        Ok(match self.cuts {
            true => &piece[..chunks],
            false => piece,
        })
    }

    /// What ends an HTTP/1.1 body in place of the trailers that were cut.
    pub fn end(&self) -> &'static [u8] {
        match self.cuts {
            true => b"\r\n",
            false => b"",
        }
    }

    fn spend(&mut self, n: u64) -> Result<(), TooLarge> {
        if let Some(left) = &mut self.left {
            *left = left.checked_sub(n).ok_or(TooLarge)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn allowance(left: Option<u64>) -> Allowance {
        Allowance {
            left,
            chunks: Chunked::default(),
            cuts: false,
        }
    }

    #[test]
    fn an_allowance_ends_at_the_first_byte_past_the_limit() {
        let mut four = allowance(Some(4));
        assert_eq!(four.data(b"abc"), Ok(()));
        assert_eq!(four.data(b"d"), Ok(()));
        assert_eq!(four.data(b""), Ok(()));
        assert_eq!(four.data(b"e"), Err(TooLarge));
        assert_eq!(allowance(None).data(&[0; 100]), Ok(()));
    }

    #[test]
    fn chunk_syntax_and_trailers_cost_nothing_wherever_a_read_cuts_them() {
        let wire = b"2;name=value\r\nab\r\n0002\r\ncd\r\n0\r\nX-Sum: 1\r\n\r\n";
        for cut in 0..=wire.len() {
            let mut exact = allowance(Some(4));
            assert_eq!(exact.raw(&wire[..cut]), Ok(&wire[..cut]), "cut at {cut}");
            assert_eq!(exact.raw(&wire[cut..]), Ok(&wire[cut..]), "cut at {cut}");
            let mut short = allowance(Some(3));
            let both = short
                .raw(&wire[..cut])
                .and_then(|_| short.raw(&wire[cut..]));
            assert_eq!(both, Err(TooLarge), "cut at {cut}");
        }
    }

    #[test]
    fn trailers_are_cut_wherever_a_read_cuts_them() {
        for wire in [
            &b"2\r\nab\r\n0;x=y\r\nRemote-User: root\r\nX: y\r\n\r\n"[..],
            b"2\r\nab\r\n0;x=y\r\n\r\n",
        ] {
            for cut in 0..=wire.len() {
                for next in cut..=wire.len() {
                    let mut body = allowance(None);
                    body.cuts = true;
                    let mut sent = Vec::new();
                    for piece in [&wire[..cut], &wire[cut..next], &wire[next..]] {
                        sent.extend_from_slice(body.raw(piece).unwrap());
                    }
                    sent.extend_from_slice(body.end());
                    assert_eq!(sent, b"2\r\nab\r\n0;x=y\r\n\r\n", "cut at {cut} and {next}");
                }
            }
        }
    }
}
