use super::UpstreamBody;
use super::conn::{UpstreamConn, UpstreamIo, poll_read_buf};
use super::timer::Deadline;
use crate::body::Allowance;
use crate::net::buf::{BufPool, LARGE, SMALL};
#[cfg(target_os = "epitaph")]
use crate::net::queue::Queued;
use crate::net::{Records, Socket, Transport};
use crate::proto::h1::codec::{Chunked, Framing, ParseError, Scan};
use crate::proto::h1::server::H1Body;
use crate::runtime::Core;
use bytes::{Buf, Bytes, BytesMut};
use smallvec::SmallVec;
use std::future::{Future, poll_fn};
use std::io::{self, IoSlice};
use std::ops::Range;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};

#[derive(Debug)]
pub(crate) struct Tracker {
    framing: Framing,
    chunked: Chunked,
    left: u64,
    ended: bool,
}

impl Tracker {
    pub fn new(framing: Framing) -> Tracker {
        Tracker {
            framing,
            chunked: Chunked::default(),
            left: match framing {
                Framing::Length(n) => n,
                _ => 0,
            },
            ended: matches!(framing, Framing::None | Framing::Length(0)),
        }
    }

    pub fn framing(&self) -> Framing {
        self.framing
    }

    pub fn ended(&self) -> bool {
        self.ended
    }

    pub fn remaining(&self) -> Option<u64> {
        match self.framing {
            Framing::None => Some(0),
            Framing::Length(_) => Some(self.left),
            Framing::Chunked | Framing::UntilClose => None,
        }
    }

    pub fn scan(&mut self, input: &[u8]) -> Result<usize, ParseError> {
        if self.ended {
            return Ok(0);
        }
        match self.framing {
            Framing::None => Ok(0),
            Framing::Length(_) => {
                let n = self.left.min(input.len() as u64);
                self.left -= n;
                self.ended = self.left == 0;
                Ok(n as usize)
            }
            Framing::Chunked => match self.chunked.scan(input)? {
                Scan::More => Ok(input.len()),
                Scan::End(n) => {
                    self.ended = true;
                    Ok(n)
                }
            },
            Framing::UntilClose => Ok(input.len()),
        }
    }

    pub fn decode(
        &mut self,
        input: &[u8],
        data: &mut SmallVec<Range<usize>, 4>,
    ) -> Result<usize, ParseError> {
        if self.framing == Framing::Chunked && !self.ended {
            let (taken, ended) = self.chunked.decode(input, data)?;
            self.ended = ended;
            return Ok(taken);
        }
        let taken = self.scan(input)?;
        if taken > 0 {
            data.push(0..taken);
        }
        Ok(taken)
    }

    pub fn close(&mut self) -> bool {
        if self.framing == Framing::UntilClose {
            self.ended = true;
        }
        self.ended
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Sent {
    All,
    Interrupted,
    TooLarge,
    /// The body is too large already, before anything was sent.
    Nothing,
}

pub(crate) async fn copy_request(
    core: &Core,
    head: &[u8],
    body: &mut H1Body<'_>,
    up: &mut UpstreamConn,
    idle: Duration,
    allowance: &mut Allowance,
) -> io::Result<Sent> {
    let first = body.buffered()?;
    let n = first.len();
    let Ok(goes) = allowance.raw(first) else {
        return Ok(Sent::Nothing);
    };
    let wrote = up
        .io
        .write_all_vectored(&mut [IoSlice::new(head), IoSlice::new(goes)])
        .await;
    if wrote.is_err() {
        return Ok(Sent::Interrupted);
    }
    body.consume(n);
    loop {
        body.prefer_large(core);
        let chunk = tokio::select! {
            biased;
            chunk = body.raw() => chunk?,
            _ = up.io.read(&mut up.buf) => return Ok(Sent::Interrupted),
            () = tokio::time::sleep(idle) => return Err(io::ErrorKind::TimedOut.into()),
        };
        let (n, goes) = match chunk {
            Some(chunk) => match allowance.raw(chunk) {
                Ok(goes) => (chunk.len(), goes),
                Err(_) => return Ok(Sent::TooLarge),
            },
            None => match allowance.end() {
                b"" => return Ok(Sent::All),
                end => (0, end),
            },
        };
        if !matches!(
            write_unless_answered(&mut up.io, &mut up.buf, goes).await,
            Ok(true)
        ) {
            return Ok(Sent::Interrupted);
        }
        if n == 0 {
            return Ok(Sent::All);
        }
        body.consume(n);
    }
}

async fn write_unless_answered(
    io: &mut UpstreamIo,
    answer: &mut BytesMut,
    data: &[u8],
) -> io::Result<bool> {
    let mut rest = data;
    poll_fn(|cx| {
        while !rest.is_empty() {
            match Pin::new(&mut *io).poll_write(cx, rest) {
                Poll::Ready(Ok(0)) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                Poll::Ready(Ok(n)) => rest = &rest[n..],
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => {
                    return poll_read_buf(&mut *io, cx, answer).map(|read| read.map(|_| false));
                }
            }
        }
        Pin::new(&mut *io).poll_flush(cx).map_ok(|()| true)
    })
    .await
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Rewrite {
    Raw,
    Unchunk,
    Chunk,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum RelayEnd {
    Complete,
    Broken,
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn copy_response(
    core: &Core,
    mut head: &[u8],
    body: &mut UpstreamBody,
    rewrite: Rewrite,
    client: &mut Transport,
    client_buf: &mut BytesMut,
    sent: &mut u64,
    close: bool,
) -> RelayEnd {
    let UpstreamBody { conn, track, .. } = body;
    let mut data: SmallVec<Range<usize>, 4> = SmallVec::new();
    let mut filled_records = false;
    loop {
        let full = filled_records || conn.buf.len() == conn.buf.capacity();
        data.clear();
        let taken = match rewrite {
            Rewrite::Unchunk => track.decode(&conn.buf, &mut data),
            Rewrite::Raw | Rewrite::Chunk => track.scan(&conn.buf),
        };
        let Ok(taken) = taken else {
            return RelayEnd::Broken;
        };
        let part = Part {
            head,
            bytes: &conn.buf[..taken],
            data: &data,
            last: track.ended(),
        };
        match part.write(rewrite, client, close).await {
            Ok(n) => *sent += n,
            Err(_) => return RelayEnd::Broken,
        }
        head = &[];
        conn.buf.advance(taken);
        if track.ended() {
            return RelayEnd::Complete;
        }
        #[cfg(target_os = "epitaph")]
        if rewrite == Rewrite::Raw
            && conn.buf.is_empty()
            && let Some(origin) = conn.io.plain_socket().and_then(|sock| sock.queued())
            && let Transport::Plain(sock) = &*client
            && sock.queued().is_some()
        {
            return pass_on(origin, track, client, client_buf, &mut conn.buf, sent).await;
        }
        let long = track.remaining().map_or(full, |n| n > SMALL as u64);
        filled_records = false;
        if long
            && rewrite == Rewrite::Raw
            && conn.buf.is_empty()
            && let Some(sock) = conn.io.plain_socket()
            && let Some(records) = client.records()
        {
            let relayed = relay_records(
                sock,
                records,
                track,
                client,
                client_buf,
                &mut conn.buf,
                close,
            )
            .await;
            match relayed {
                Ok((n, filled)) => (*sent, filled_records) = (*sent + n, filled),
                Err(Broken) => return RelayEnd::Broken,
            }
            continue;
        }
        if long && conn.buf.is_empty() && conn.buf.capacity() < LARGE {
            core.bufs
                .put(std::mem::replace(&mut conn.buf, core.bufs.take_large()));
        }
        let read = tokio::select! {
            biased;
            read = conn.io.read(&mut conn.buf) => read,
            () = closed(client, client_buf) => return RelayEnd::Broken,
        };
        match read {
            Ok(0) if track.close() => {}
            Ok(0) | Err(_) => return RelayEnd::Broken,
            Ok(_) => {}
        }
    }
}

#[cfg(target_os = "epitaph")]
async fn pass_on(
    origin: &Queued,
    track: &mut Tracker,
    client: &mut Transport,
    client_buf: &mut BytesMut,
    rest: &mut BytesMut,
    sent: &mut u64,
) -> RelayEnd {
    loop {
        let arrived = tokio::select! {
            biased;
            arrived = origin.arrived() => arrived,
            () = closed(client, client_buf) => return RelayEnd::Broken,
        };
        match arrived {
            Ok(true) => {}
            Ok(false) if track.close() => return RelayEnd::Complete,
            Ok(false) | Err(_) => return RelayEnd::Broken,
        }
        let to = client.socket().queued().expect("the caller looked");
        if to.room().await.is_err() {
            return RelayEnd::Broken;
        }
        let Some(mut lent) = origin.lent() else {
            continue;
        };
        let Ok(taken) = track.scan(&lent) else {
            return RelayEnd::Broken;
        };
        rest.extend_from_slice(&lent[taken..]);
        lent.truncate(taken);
        to.give(lent);
        *sent += taken as u64;
        if track.ended() {
            return RelayEnd::Complete;
        }
    }
}

struct Broken;

async fn relay_records(
    sock: &mut Socket,
    mut records: Records,
    track: &mut Tracker,
    client: &mut Transport,
    client_buf: &mut BytesMut,
    rest: &mut BytesMut,
    close: bool,
) -> Result<(u64, bool), Broken> {
    let mut slots = records.slots(usize::MAX);
    let room = slots.iter().map(|s| s.len()).sum::<usize>();
    let read = tokio::select! {
        biased;
        read = sock.read_vectored(&mut slots) => read,
        () = closed(client, client_buf) => return Err(Broken),
    };
    drop(slots);
    let n = match read {
        Ok(0) if track.close() => return Ok((0, false)),
        Ok(0) | Err(_) => return Err(Broken),
        Ok(n) => n,
    };
    let mut taken = 0;
    for bytes in records.filled(n) {
        let body = track.scan(bytes).map_err(|_| Broken)?;
        taken += body;
        if body < bytes.len() {
            break;
        }
    }
    if taken < n {
        let mut skip = taken;
        for bytes in records.filled(n) {
            rest.extend_from_slice(&bytes[skip.min(bytes.len())..]);
            skip = skip.saturating_sub(bytes.len());
        }
    }
    client
        .write_records(records, taken, close && track.ended())
        .await
        .map_err(|_| Broken)?;
    Ok((taken as u64, n == room))
}

struct Part<'a> {
    head: &'a [u8],
    bytes: &'a [u8],
    data: &'a [Range<usize>],
    last: bool,
}

impl Part<'_> {
    async fn write(
        &self,
        rewrite: Rewrite,
        client: &mut Transport,
        close: bool,
    ) -> io::Result<u64> {
        let mut size = [0u8; 18];
        let mut slices: SmallVec<IoSlice<'_>, 6> = SmallVec::new();
        match rewrite {
            Rewrite::Raw => {
                slices.push(IoSlice::new(self.head));
                slices.push(IoSlice::new(self.bytes));
            }
            Rewrite::Unchunk => {
                slices.push(IoSlice::new(self.head));
                for range in self.data {
                    slices.push(IoSlice::new(&self.bytes[range.clone()]));
                }
            }
            Rewrite::Chunk => {
                slices.extend(framed(self.head, self.bytes, true, self.last, &mut size));
            }
        }
        let len: usize = slices.iter().map(|s| s.len()).sum();
        if len == 0 {
            return Ok(0);
        }
        if close && self.last {
            client.write_last(&mut slices).await?;
        } else {
            client.write_all_vectored(&mut slices).await?;
        }
        Ok((len - self.head.len()) as u64)
    }
}

pub(crate) fn framed<'a>(
    head: &'a [u8],
    data: &'a [u8],
    chunked: bool,
    last: bool,
    size: &'a mut [u8; 18],
) -> SmallVec<IoSlice<'a>, 5> {
    let mut slices = SmallVec::new();
    slices.push(IoSlice::new(head));
    if chunked && !data.is_empty() {
        slices.push(IoSlice::new(chunk_size(data.len(), size)));
        slices.push(IoSlice::new(data));
        slices.push(IoSlice::new(b"\r\n"));
    } else {
        slices.push(IoSlice::new(data));
    }
    if chunked && last {
        slices.push(IoSlice::new(LAST_CHUNK));
    }
    slices
}

pub(crate) fn take_data(
    track: &mut Tracker,
    buf: &mut BytesMut,
) -> Result<Option<Bytes>, ParseError> {
    let mut data: SmallVec<Range<usize>, 4> = SmallVec::new();
    let taken = track.decode(buf, &mut data)?;
    let mut raw = buf.split_to(taken);
    Ok(match data.as_slice() {
        [] => None,
        [one] => {
            raw.truncate(one.end);
            raw.advance(one.start);
            Some(raw.freeze())
        }
        ranges => {
            let mut joined = BytesMut::with_capacity(ranges.iter().map(Range::len).sum());
            for range in ranges {
                joined.extend_from_slice(&raw[range.clone()]);
            }
            Some(joined.freeze())
        }
    })
}

pub(crate) fn copy_data(buf: &[u8], data: &[Range<usize>]) -> Option<Bytes> {
    match data {
        [] => None,
        [one] => Some(Bytes::copy_from_slice(&buf[one.clone()])),
        ranges => {
            let mut joined = BytesMut::with_capacity(ranges.iter().map(Range::len).sum());
            for range in ranges {
                joined.extend_from_slice(&buf[range.clone()]);
            }
            Some(joined.freeze())
        }
    }
}

const LAST_CHUNK: &[u8] = b"0\r\n\r\n";

fn chunk_size(len: usize, line: &mut [u8; 18]) -> &[u8] {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut start = 16;
    let mut n = len;
    loop {
        start -= 1;
        line[start] = HEX[n & 15];
        n >>= 4;
        if n == 0 {
            break;
        }
    }
    line[16] = b'\r';
    line[17] = b'\n';
    &line[start..]
}

pub(crate) async fn closed(client: &mut Transport, buf: &mut BytesMut) {
    while buf.len() < LARGE {
        if !matches!(client.read(buf).await, Ok(n) if n > 0) {
            return;
        }
    }
    std::future::pending().await
}

pub(crate) struct Ends<'a> {
    pub client: &'a mut Transport,
    pub to_origin: &'a mut BytesMut,
    pub origin: &'a mut UpstreamIo,
    pub to_client: &'a mut BytesMut,
}

impl Ends<'_> {
    pub fn reborrow(&mut self) -> Ends<'_> {
        Ends {
            client: self.client,
            to_origin: self.to_origin,
            origin: self.origin,
            to_client: self.to_client,
        }
    }
}

pub(crate) enum TunnelEnd<P> {
    Over,
    Paused(P),
}

/// One way of a tunnel, which has a buffer only while bytes are on theirs. Most tunnels carry small
/// messages and wait between them.
#[derive(Default)]
struct Way {
    done: bool,
    /// The last read filled a small buffer, so the next one gets a large one.
    bulk: bool,
}

pub(crate) async fn tunnel<P>(
    bufs: &BufPool,
    ends: Ends<'_>,
    watch: &mut Deadline,
    idle: Option<Duration>,
    to_client: &mut u64,
    pause: impl Future<Output = P>,
) -> io::Result<TunnelEnd<P>> {
    let Ends {
        client,
        to_origin: client_buf,
        origin: io,
        to_client: buf,
    } = ends;
    let (mut from_client, mut from_origin) = (Way::default(), Way::default());
    let mut to_origin = 0;
    let mut pause = std::pin::pin!(Some(pause));
    poll_fn(|cx| {
        loop {
            let mut moved = false;
            let way = &mut from_client;
            let up = way.pump(cx, bufs, client, io, client_buf, &mut moved, &mut to_origin)?;
            let way = &mut from_origin;
            let down = way.pump(cx, bufs, io, client, buf, &mut moved, to_client)?;
            if moved {
                watch.set(idle);
            }
            match (up, down) {
                (Poll::Ready(()), Poll::Ready(())) => return Poll::Ready(Ok(TunnelEnd::Over)),
                (Poll::Ready(()), Poll::Pending) if !from_origin.done => from_origin.done = true,
                (Poll::Pending, Poll::Ready(())) if !from_client.done => from_client.done = true,
                (up, down) => {
                    if from_client.done || from_origin.done {
                        pause.set(None);
                    } else if up.is_pending()
                        && down.is_pending()
                        && let Some(pause) = pause.as_mut().as_pin_mut()
                        && let Poll::Ready(paused) = pause.poll(cx)
                    {
                        return Poll::Ready(Ok(TunnelEnd::Paused(paused)));
                    }
                    return watch
                        .poll_expired(cx)
                        .map(|()| Err(io::ErrorKind::TimedOut.into()));
                }
            }
        }
    })
    .await
}

impl Way {
    #[expect(clippy::too_many_arguments, reason = "the ends are borrowed both ways")]
    fn pump<R, W>(
        &mut self,
        cx: &mut Context<'_>,
        bufs: &BufPool,
        from: &mut R,
        to: &mut W,
        buf: &mut BytesMut,
        moved: &mut bool,
        count: &mut u64,
    ) -> Poll<io::Result<()>>
    where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        loop {
            while !buf.is_empty() {
                let n = ready!(Pin::new(&mut *to).poll_write(cx, buf))?;
                if n == 0 {
                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                }
                buf.advance(n);
                *count += n as u64;
                *moved = true;
            }
            bufs.put(std::mem::take(buf));
            ready!(Pin::new(&mut *to).poll_flush(cx))?;
            if self.done {
                return Poll::Ready(Ok(()));
            }
            let mut room = match self.bulk {
                true => bufs.take_large(),
                false => bufs.take(),
            };
            match poll_read_buf(from, cx, &mut room) {
                Poll::Ready(Ok(read)) => {
                    self.done = read == 0;
                    self.bulk = read >= SMALL;
                    *buf = room;
                }
                unread => {
                    bufs.put(room);
                    ready!(unread)?;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::task::Waker;

    fn scan_all(framing: Framing, parts: &[&[u8]]) -> (Vec<usize>, bool) {
        let mut track = Tracker::new(framing);
        let taken = parts.iter().map(|p| track.scan(p).unwrap()).collect();
        (taken, track.ended())
    }

    #[test]
    fn a_tunnel_takes_a_large_buffer_for_bulk_alone() {
        for (len, large) in [(9, 0), (SMALL - 1, 0), (200_000, 1)] {
            let bufs = BufPool::default();
            let sent = vec![b'x'; len];
            let (mut received, mut buf) = (Vec::new(), BytesMut::new());
            let (mut moved, mut count) = (false, 0);
            let over = Way::default().pump(
                &mut Context::from_waker(Waker::noop()),
                &bufs,
                &mut &sent[..],
                &mut received,
                &mut buf,
                &mut moved,
                &mut count,
            );
            assert!(matches!(over, Poll::Ready(Ok(()))));
            assert!(received == sent, "{len}");
            assert_eq!((moved, count), (true, len as u64));
            assert_eq!(bufs.spare_large(), large, "{len}");
        }
    }

    #[test]
    fn a_body_without_framing_is_over_at_once() {
        assert!(Tracker::new(Framing::None).ended());
        assert!(Tracker::new(Framing::Length(0)).ended());
        assert_eq!(scan_all(Framing::None, &[b"GET /next"]), (vec![0], true));
    }

    #[test]
    fn a_length_ends_after_that_many_bytes_across_reads() {
        let mut track = Tracker::new(Framing::Length(10));
        assert_eq!(track.remaining(), Some(10));
        assert_eq!(track.scan(b"0123").unwrap(), 4);
        assert_eq!(track.remaining(), Some(6));
        assert!(!track.ended());
        assert_eq!(
            track.scan(b"456789GET /next").unwrap(),
            6,
            "bytes past the length belong to the next message"
        );
        assert!(track.ended());
        assert_eq!(track.scan(b"more").unwrap(), 0);
    }

    #[test]
    fn a_chunked_body_ends_after_its_last_chunk_and_trailers() {
        let parts: [&[u8]; 3] = [b"3\r\nab", b"c\r\n0\r\nx-t: 1\r\n", b"\r\nNEXT"];
        let (taken, ended) = scan_all(Framing::Chunked, &parts);
        assert_eq!(
            taken,
            [parts[0].len(), parts[1].len(), 2],
            "everything up to the empty line after the trailers"
        );
        assert!(ended);
        assert!(Tracker::new(Framing::Chunked).scan(b"zz\r\n").is_err());
    }

    #[test]
    fn a_close_delimited_body_ends_only_when_the_source_closes() {
        let mut track = Tracker::new(Framing::UntilClose);
        assert_eq!(track.scan(b"anything").unwrap(), 8);
        assert!(!track.ended());
        assert_eq!(track.remaining(), None);
        assert!(track.close(), "the close ends it cleanly");
        assert!(track.ended());
    }

    #[test]
    fn a_close_before_the_end_of_a_framed_body_is_a_truncation() {
        let mut track = Tracker::new(Framing::Length(5));
        track.scan(b"abc").unwrap();
        assert!(!track.close());
        let mut track = Tracker::new(Framing::Chunked);
        track.scan(b"5\r\nab").unwrap();
        assert!(!track.close());
    }

    #[test]
    fn decode_yields_data_without_chunk_syntax() {
        let mut track = Tracker::new(Framing::Chunked);
        let mut data = SmallVec::new();
        let input = b"2\r\nhi\r\n3;ext=1\r\nyou\r\n0\r\n\r\nNEXT";
        let taken = track.decode(input, &mut data).unwrap();
        assert_eq!(taken, input.len() - 4);
        assert!(track.ended());
        let joined: Vec<u8> = data
            .iter()
            .flat_map(|r| input[r.clone()].to_vec())
            .collect();
        assert_eq!(joined, b"hiyou");

        let mut track = Tracker::new(Framing::Length(3));
        let mut data = SmallVec::new();
        assert_eq!(track.decode(b"abcd", &mut data).unwrap(), 3);
        assert_eq!(data.into_vec(), vec![Range { start: 0, end: 3 }]);
    }

    #[test]
    fn chunk_size_lines_are_lowercase_hex() {
        let mut line = [0u8; 18];
        assert_eq!(chunk_size(1, &mut line), b"1\r\n");
        assert_eq!(chunk_size(255, &mut line), b"ff\r\n");
        assert_eq!(chunk_size(65536, &mut line), b"10000\r\n");
        assert_eq!(chunk_size(usize::MAX, &mut line), b"ffffffffffffffff\r\n");
    }
}
