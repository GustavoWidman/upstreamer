use crate::body::{Body, RequestBody};
use crate::exchange::{ConnInfo, Exchange};
use crate::files::FileBody;
use crate::interim::Interim;
use crate::msg::{Known, Method, ResponseHead, Status, Version};
use crate::net::Transport;
use crate::net::buf::{LARGE, SMALL};
use crate::observe;
use crate::pipeline;
use crate::pipeline::Response;
use crate::proto::h1::codec::{self, Framing, Limits, OutFraming, ParseError, Parsed};
use crate::proto::h1::duplex;
use crate::proxy::Upgrade;
use crate::proxy::relay::{self, RelayEnd, Rewrite, Tracker};
use crate::proxy::timer::Deadline;
use crate::runtime::handover::moving;
use crate::runtime::{Accepted, Core, CoreSnapshot};
use crate::tls::record::MAX_PLAINTEXT;
use bytes::{Buf, Bytes, BytesMut};
use std::future::{Future, poll_fn};
use std::io::{self, IoSlice};
use std::pin::{Pin, pin};
use std::task::{Context, Poll, ready};
use std::time::Duration;

const MAX_DRAIN: u64 = 64 * 1024;
/// At least the core's tick, so the deadline a new connection sets is never the core's earliest
/// timer. Setting an earliest timer makes the runtime wake its own driver with a write to the
/// driver's eventfd and a spare `epoll_wait`, two syscalls for each connection that reaches an
/// otherwise quiet core.
const REST: Duration = crate::runtime::TICK;
const LINGER: Duration = Duration::from_secs(2);

#[expect(
    clippy::manual_async_fn,
    reason = "an async fn keeps a second copy of its arguments in its state"
)]
pub(crate) fn serve(conn: Accepted, mut io: Transport) -> impl Future<Output = ()> {
    async move {
        let mut carry: Option<BytesMut> = None;
        let mut watch = Deadline::default();
        let drain = conn.core.until_idle_close();
        tokio::pin!(drain);
        let mut waits = Waits::default();
        let close = loop {
            if carry.is_none() {
                watch.set(Some(conn.core.snapshot().plan.server.keep_alive.min(REST)));
                waits.clear(Waits::RESTED);
                let woken = loop {
                    let woken = {
                        let readable = io.readable();
                        tokio::pin!(readable);
                        poll_fn(|cx| {
                            poll_idle(
                                cx,
                                &conn.core,
                                &io,
                                readable.as_mut(),
                                &mut watch,
                                drain.as_mut(),
                                &mut waits,
                            )
                        })
                        .await
                    };
                    match woken {
                        Ok(Woken::Rest(left)) => {
                            io.rest();
                            conn.core.rested();
                            watch.set(Some(left));
                        }
                        woken => break woken,
                    }
                };
                if let Err(close) = woken {
                    break close;
                }
            }
            let request = request(&conn.core, &mut io, conn.info, carry.take(), &mut watch);
            match conn.core.requests.run(request).await {
                Ok(next) => {
                    waits.set(Waits::SERVED);
                    carry = next;
                }
                Err(close) => break close,
            }
        };
        match close {
            Close::Bad(_) | Close::SlowHead | Close::Unread => {
                Box::pin(linger(&conn.core, io)).await
            }
            Close::Moved => drop(io),
            _ => io.close().await,
        }
    }
}

async fn request(
    core: &Core,
    io: &mut Transport,
    info: ConnInfo,
    carry: Option<BytesMut>,
    watch: &mut Deadline,
) -> Result<Option<BytesMut>, Close> {
    let snap = core.snapshot();
    io.set_write_stall(snap.plan.server.keep_alive);
    let mut ex = core.exchanges.take(info, snap.plan.var_count);
    let mut buf = carry.unwrap_or_else(|| core.bufs.take());

    let head = match read_head(&snap, io, &mut buf, &mut ex, watch).await {
        Ok(head) => head,
        Err(close) => {
            answer_bad(core, io, &mut ex, &close).await;
            core.exchanges.put(ex);
            core.bufs.put(buf);
            return Err(close);
        }
    };

    let mut state = BodyState::new(head.framing, head.expect_continue);
    let mut resp = Response::slot();
    let mut log = pipeline::handle(
        core,
        &snap,
        &mut ex,
        RequestBody::H1(H1Body {
            io: &mut *io,
            buf: &mut buf,
            state: &mut state,
        }),
        Interim::none(),
        &mut resp,
    )
    .await;
    #[cfg(test)]
    crate::runtime::testing::observe(core, &info);

    let status = match state.malformed {
        true => Status::BAD_REQUEST,
        false => resp.head.status,
    };
    let mut sent = 0;
    let written = write_response(
        core, &snap, io, &mut buf, &mut state, &mut ex, &mut resp, &head, watch, &mut log,
        &mut sent,
    )
    .await;
    if let Some(log) = log {
        observe::finish(core, &snap, &ex, log, status, sent);
    }
    core.exchanges.put(ex);
    match written {
        Ok(()) if !buf.is_empty() => Ok(Some(buf)),
        Ok(()) => {
            core.bufs.put(buf);
            Ok(None)
        }
        Err(close) => {
            core.bufs.put(buf);
            Err(close)
        }
    }
}

#[derive(Default)]
struct Waits(u8);

impl Waits {
    const DRAIN_WATCHED: u8 = 1;
    const SERVED: u8 = 2;
    const RESTED: u8 = 4;

    fn has(&self, flag: u8) -> bool {
        self.0 & flag != 0
    }

    fn set(&mut self, flag: u8) {
        self.0 |= flag;
    }

    fn clear(&mut self, flag: u8) {
        self.0 &= !flag;
    }
}

enum Woken {
    Readable,
    Rest(Duration),
}

fn poll_idle(
    cx: &mut Context<'_>,
    core: &Core,
    io: &Transport,
    readable: Pin<&mut impl Future<Output = io::Result<()>>>,
    watch: &mut Deadline,
    drain: Pin<&mut impl Future<Output = ()>>,
    waits: &mut Waits,
) -> Poll<Result<Woken, Close>> {
    // A request that has arrived is answered even while draining, with `Connection: close`:
    // its client sent it before it could know, and it may be the first request of a
    // connection, which clients do not retry.
    if let Poll::Ready(ready) = readable.poll(cx) {
        return Poll::Ready(ready.map(|()| Woken::Readable).map_err(|_| Close::Io));
    }
    let closing = core.closing_idle.get()
        || (!waits.has(Waits::DRAIN_WATCHED) && {
            waits.set(Waits::DRAIN_WATCHED);
            drain.poll(cx).is_ready()
        });
    if closing {
        // Readiness can lag behind a request that has arrived: one already queued when the
        // connection was accepted (listeners accept only once the client sent something), or
        // one that came since the reactor last ran. So a shutdown asks the kernel before it
        // closes.
        if io.input_pending() {
            return Poll::Ready(Ok(Woken::Readable));
        }
        if waits.has(Waits::SERVED) {
            return Poll::Ready(Err(Close::Shutdown));
        }
        if !waits.has(Waits::RESTED) {
            waits.set(Waits::RESTED);
            let keep_alive = core.snapshot().plan.server.keep_alive;
            let left = keep_alive.saturating_sub(REST) + watch.left().unwrap_or_default();
            watch.set(Some(left));
        }
        // A connection that has carried no request is not idle. Its client opened it to send one,
        // which over TLS leaves right behind the handshake and can arrive a moment after it.
        // Closing before then would leave the request without an answer, so the wait goes on for a
        // while. A client that sends nothing in that time is closed like an idle one.
        if watch.left().is_none_or(|left| left > LINGER) {
            watch.set(Some(LINGER));
        }
    }
    ready!(watch.poll_expired(cx));
    if !waits.has(Waits::RESTED) {
        waits.set(Waits::RESTED);
        let keep_alive = core.snapshot().plan.server.keep_alive;
        if let Some(left) = keep_alive.checked_sub(REST).filter(|left| !left.is_zero()) {
            return Poll::Ready(Ok(Woken::Rest(left)));
        }
    }
    Poll::Ready(Err(Close::Timeout))
}

async fn read_some(
    io: &mut Transport,
    buf: &mut BytesMut,
    watch: &mut Deadline,
) -> Result<usize, Close> {
    let read = io.read(buf);
    tokio::pin!(read);
    poll_fn(|cx| match read.as_mut().poll(cx) {
        Poll::Ready(read) => Poll::Ready(read.map_err(|_| Close::Io)),
        Poll::Pending => watch.poll_expired(cx).map(|()| Err(Close::Timeout)),
    })
    .await
}

async fn read_head(
    snap: &CoreSnapshot,
    io: &mut Transport,
    buf: &mut BytesMut,
    ex: &mut Exchange,
    watch: &mut Deadline,
) -> Result<HeadInfo, Close> {
    let server = &snap.plan.server;
    let limits = Limits {
        max_head_bytes: server.max_head_bytes,
        max_header_fields: server.max_header_fields,
    };
    let mut started = false;
    loop {
        if !buf.is_empty() {
            match codec::parse_request(buf, &limits, &mut ex.req) {
                Ok(Parsed::Complete {
                    head_len,
                    framing,
                    extra,
                }) => {
                    buf.advance(head_len);
                    return Ok(HeadInfo {
                        framing,
                        keep_alive: extra.keep_alive,
                        expect_continue: extra.expect_continue,
                    });
                }
                Ok(Parsed::Partial) => {}
                Err(e) => return Err(Close::Bad(e)),
            }
            if !started {
                started = true;
                watch.set(Some(server.header_timeout));
            }
        }
        match read_some(io, buf, watch).await {
            Ok(0) => return Err(Close::Eof),
            Ok(_) => {}
            Err(Close::Timeout) if started => return Err(Close::SlowHead),
            Err(close) => return Err(close),
        }
    }
}

async fn answer_bad(core: &Core, io: &mut Transport, ex: &mut Exchange, close: &Close) {
    let status = match close {
        Close::Bad(e) => e.status(),
        Close::SlowHead => Status::new(408).expect("408 is a status code"),
        _ => return,
    };
    let head = ex.response_head(status);
    let date = *core.clock.http_date.borrow();
    ex.out.clear();
    codec::write_response_head(
        &head,
        Version::Http11,
        OutFraming::Length(0),
        false,
        Some(&date),
        &mut ex.out,
    );
    ex.recycle(head);
    let _ = io.write_all_vectored(&mut [IoSlice::new(&ex.out)]).await;
}

#[expect(
    clippy::too_many_arguments,
    reason = "the connection's pieces are borrowed separately"
)]
async fn tunnel(
    core: &Core,
    snap: &CoreSnapshot,
    io: &mut Transport,
    buf: &mut BytesMut,
    ex: &mut Exchange,
    head: ResponseHead,
    mut upgrade: Upgrade,
    started: &mut Option<observe::Started>,
    sent: &mut u64,
) -> bool {
    ex.out.clear();
    codec::write_response_head(
        &head,
        Version::Http11,
        OutFraming::None,
        true,
        None,
        &mut ex.out,
    );
    let status = head.status;
    ex.recycle(head);
    let mut moved = false;
    if io
        .write_all_vectored(&mut [IoSlice::new(&ex.out)])
        .await
        .is_ok()
    {
        let pooled = upgrade.conn.busy.is_some();
        let ends = relay::Ends {
            client: io,
            to_origin: buf,
            origin: &mut upgrade.conn.io,
            to_client: &mut upgrade.conn.buf,
        };
        let account = |sent| {
            let mut account = observe::account(started.as_ref(), snap, ex, status, sent)?;
            account.origin.pooled = pooled;
            Some(account)
        };
        let watch = &mut upgrade.conn.watch;
        watch.set(upgrade.idle);
        moved = moving::run(core, ends, watch, upgrade.idle, sent, account).await;
    }
    core.bufs.put(std::mem::take(&mut upgrade.conn.buf));
    if moved {
        *started = None;
    }
    moved
}

#[expect(
    clippy::too_many_arguments,
    reason = "the connection's pieces are borrowed separately"
)]
async fn write_response(
    core: &Core,
    snap: &CoreSnapshot,
    io: &mut Transport,
    buf: &mut BytesMut,
    state: &mut BodyState,
    ex: &mut Exchange,
    resp: &mut Response,
    request: &HeadInfo,
    watch: &mut Deadline,
    started: &mut Option<observe::Started>,
    sent: &mut u64,
) -> Result<(), Close> {
    let local = resp.local;
    let mut body = std::mem::replace(&mut resp.body, Body::Empty);
    if state.failed {
        ex.recycle(resp.take_head());
        if state.malformed {
            let close = Close::Bad(ParseError::Malformed);
            answer_bad(core, io, ex, &close).await;
            return Err(close);
        }
        return Err(Close::Eof);
    }
    if let Some(upgrade) = resp.upgrade.take() {
        let head = resp.take_head();
        let moved = Box::pin(tunnel(
            core, snap, io, buf, ex, head, upgrade, started, sent,
        ))
        .await;
        return Err(match moved {
            true => Close::Moved,
            false => Close::Done,
        });
    }

    let version = ex.req.version;
    let head = &resp.head;
    let head_only = ex.req.method == Method::Head || !head.status.has_body();
    let upload = body.take_upload().filter(|_| !head_only);
    let body_left = match upload {
        Some(_) => Unread::Long,
        None => state.discard(buf),
    };
    let framing = if head_only {
        head_only_framing(local, head, &body)
    } else {
        match &body {
            Body::Upstream(upstream) => match upstream.track.framing() {
                Framing::Chunked => OutFraming::ChunkedPassthrough,
                Framing::UntilClose => OutFraming::Chunked,
                Framing::None | Framing::Length(_) => {
                    OutFraming::Length(upstream.len().unwrap_or(0))
                }
            },
            body => body.len().map_or(OutFraming::Chunked, OutFraming::Length),
        }
    };
    let chunked = matches!(
        framing,
        OutFraming::Chunked | OutFraming::ChunkedPassthrough
    );
    let keep = request.keep_alive
        && ex.site.is_some()
        && core.keep_alive.get()
        && !(chunked && version == Version::Http10)
        && matches!(body_left, Unread::None | Unread::Short);
    let date = local.then(|| *core.clock.http_date.borrow());
    ex.out.clear();
    codec::write_response_head(
        head,
        version,
        framing,
        keep,
        date.as_ref().map(|d| &d[..]),
        &mut ex.out,
    );
    ex.recycle(resp.take_head());

    let out = &ex.out[..];
    let wrote = match body {
        body if head_only => {
            if let Body::Upstream(upstream) = body {
                upstream.finish(core);
            }
            write(io, &mut [IoSlice::new(out)], !keep).await
        }
        Body::Empty => write(io, &mut [IoSlice::new(out)], !keep).await,
        Body::Bytes(bytes) => {
            let written = write(io, &mut [IoSlice::new(out), IoSlice::new(&bytes)], !keep).await;
            if written.is_ok() {
                *sent = bytes.len() as u64;
            }
            written
        }
        Body::File(file) => send_file(io, out, file, sent).await,
        Body::Upstream(mut upstream) => {
            let rewrite = match (upstream.track.framing(), version) {
                (Framing::Chunked, Version::Http10) => Rewrite::Unchunk,
                (Framing::UntilClose, Version::Http11) => Rewrite::Chunk,
                _ => Rewrite::Raw,
            };
            let end =
                relay::copy_response(core, out, &mut upstream, rewrite, io, buf, sent, !keep).await;
            upstream.finish(core);
            match end {
                RelayEnd::Complete => Ok(()),
                RelayEnd::Broken => Err(io::ErrorKind::BrokenPipe.into()),
            }
        }
        mut stream @ (Body::Encoded(_)
        | Body::Cached(_)
        | Body::Filling(_)
        | Body::Sliced(_)
        | Body::Http2(_)) => {
            let chunked = framing == OutFraming::Chunked && version != Version::Http10;
            if let Some(upload) = upload {
                let stall = snap.plan.server.keep_alive;
                let mut client = H1Body { io, buf, state };
                let both = duplex::run(
                    core,
                    &mut client,
                    out,
                    &mut stream,
                    chunked,
                    upload,
                    stall,
                    sent,
                );
                match Box::pin(both).await.map_err(|_| Close::Io)? {
                    duplex::End::Written => return Err(Close::Unread),
                    duplex::End::Sent => {
                        send_stream(core, client.io, client.buf, &[], &mut stream, chunked, sent)
                            .await
                    }
                }
            } else {
                send_stream(core, io, buf, out, &mut stream, chunked, sent).await
            }
        }
    };
    wrote.map_err(|_| Close::Io)?;

    if !keep {
        // A client that may still be sending needs its bytes read, or the reset that
        // answers them can destroy the response on its way.
        let quiet = buf.is_empty() && body_left == Unread::None;
        return Err(if quiet { Close::Done } else { Close::Unread });
    }
    if body_left == Unread::Short {
        watch.set(Some(snap.plan.server.header_timeout));
        loop {
            match state.discard(buf) {
                Unread::None => break,
                Unread::Short if read_some(io, buf, watch).await? > 0 => {}
                Unread::Short => return Err(Close::Eof),
                Unread::Long => return Err(Close::Unread),
            }
        }
    }
    Ok(())
}

fn head_only_framing(local: bool, head: &ResponseHead, body: &Body) -> OutFraming {
    if local {
        return body.len().map_or(OutFraming::Chunked, OutFraming::Length);
    }
    let fields = &head.fields;
    let declared = fields
        .get(Known::ContentLength)
        .and_then(|v| std::str::from_utf8(v).ok()?.parse().ok());
    match declared {
        Some(n) => OutFraming::Length(n),
        None if fields.has_token(Known::TransferEncoding, b"chunked") => OutFraming::Chunked,
        None => OutFraming::None,
    }
}

async fn send_file(
    io: &mut Transport,
    head: &[u8],
    file: FileBody,
    sent: &mut u64,
) -> io::Result<()> {
    let sock = match io {
        Transport::Plain(sock) => sock,
        Transport::Tls(_) => return send_sealed(io, head, file, sent).await,
    };
    sock.write_all_vectored(&mut [IoSlice::new(head)]).await?;
    let len = file.left();
    let done = sock.sendfile(file.fd(), file.range.start, len, sent).await;
    if *sent == len {
        return Ok(());
    }
    file.blame(file.range.start + *sent);
    done.and(Err(io::ErrorKind::UnexpectedEof.into()))
}

/// Sends a file over TLS. It is read to where its records are sealed, so one buffer is enough.
async fn send_sealed(
    io: &mut Transport,
    mut head: &[u8],
    mut file: FileBody,
    sent: &mut u64,
) -> io::Result<()> {
    // It goes along with the first bytes of the file if those fit into its record.
    if file.left() == 0 || head.len() >= MAX_PLAINTEXT {
        io.write_all_vectored(&mut [IoSlice::new(head)]).await?;
        head = &[];
    }
    while file.left() > 0 {
        let Some(mut records) = io.records() else {
            return Err(io::ErrorKind::BrokenPipe.into());
        };
        let want = usize::try_from(file.left()).unwrap_or(usize::MAX);
        let mut slots = records.slots(want.saturating_add(head.len()));
        slots[0][..head.len()].copy_from_slice(head);
        slots[0].advance(head.len());
        let read = file.read(&mut slots)?;
        drop(slots);
        io.write_records(records, head.len() + read, false).await?;
        *sent += read as u64;
        head = &[];
    }
    Ok(())
}

async fn write(io: &mut Transport, bufs: &mut [IoSlice<'_>], last: bool) -> io::Result<()> {
    match last {
        true => io.write_last(bufs).await,
        false => io.write_all_vectored(bufs).await,
    }
}

async fn send_stream(
    core: &Core,
    io: &mut Transport,
    buf: &mut BytesMut,
    mut head: &[u8],
    body: &mut Body,
    chunked: bool,
    sent: &mut u64,
) -> io::Result<()> {
    let mut size = [0u8; 18];
    loop {
        let chunk = {
            let mut next = pin!(body.next_chunk(core));
            match poll_fn(|cx| Poll::Ready(next.as_mut().poll(cx))).await {
                Poll::Ready(chunk) => chunk?,
                Poll::Pending => {
                    if !head.is_empty() {
                        io.write_all_vectored(&mut [IoSlice::new(head)]).await?;
                        head = &[];
                    }
                    tokio::select! {
                        biased;
                        chunk = next => chunk?,
                        () = relay::closed(io, buf) => {
                            return Err(io::ErrorKind::BrokenPipe.into());
                        }
                    }
                }
            }
        };
        let last = chunk.is_none() || body.is_over();
        let data = chunk.as_deref().unwrap_or_default();
        let mut slices = relay::framed(head, data, chunked, last, &mut size);
        let len: usize = slices.iter().map(|s| s.len()).sum();
        if len > 0 {
            io.write_all_vectored(&mut slices).await?;
            *sent += (len - head.len()) as u64;
        }
        head = &[];
        if last {
            return Ok(());
        }
    }
}

async fn linger(core: &Core, mut io: Transport) {
    use tokio::io::AsyncWriteExt;
    if io.shutdown().await.is_err() {
        return;
    }
    let mut buf = core.bufs.take();
    let _ = tokio::time::timeout(LINGER, async {
        while matches!(io.read(&mut buf).await, Ok(n) if n > 0) {
            buf.clear();
        }
    })
    .await;
    core.bufs.put(buf);
}

#[derive(Debug)]
pub(crate) enum Close {
    Eof,
    Timeout,
    SlowHead,
    Shutdown,
    Io,
    Bad(ParseError),
    Done,
    Moved,
    Unread,
}

pub(crate) struct HeadInfo {
    pub framing: Framing,
    pub keep_alive: bool,
    pub expect_continue: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Unread {
    None,
    Short,
    Long,
}

pub(crate) struct BodyState {
    pub track: Tracker,
    pending: usize,
    pub expect_continue: bool,
    pub failed: bool,
    /// The body failed for its chunk framing, so the request is answered 400 before the close (RFC
    /// 9112 §2.2).
    malformed: bool,
}

impl BodyState {
    pub fn new(framing: Framing, expect_continue: bool) -> Self {
        BodyState {
            track: Tracker::new(framing),
            pending: 0,
            expect_continue,
            failed: false,
            malformed: false,
        }
    }

    pub fn is_empty(&self) -> bool {
        matches!(self.track.framing(), Framing::None | Framing::Length(0))
    }

    #[cfg(test)]
    pub fn is_done(&self) -> bool {
        self.track.ended() && self.pending == 0
    }

    fn absorb(&mut self, buf: &BytesMut) -> io::Result<()> {
        if self.track.ended() || buf.len() == self.pending {
            return Ok(());
        }
        match self.track.scan(&buf[self.pending..]) {
            Ok(n) => {
                self.pending += n;
                Ok(())
            }
            Err(_) => {
                self.failed = true;
                self.malformed = true;
                Err(io::ErrorKind::InvalidData.into())
            }
        }
    }

    fn discard(&mut self, buf: &mut BytesMut) -> Unread {
        if self.absorb(buf).is_err() {
            return Unread::Long;
        }
        buf.advance(self.pending);
        self.pending = 0;
        match self.track.remaining() {
            _ if self.track.ended() => Unread::None,
            Some(n) if n <= MAX_DRAIN && !self.expect_continue => Unread::Short,
            _ => Unread::Long,
        }
    }
}

pub(crate) struct H1Body<'a> {
    pub io: &'a mut Transport,
    pub buf: &'a mut BytesMut,
    pub state: &'a mut BodyState,
}

impl H1Body<'_> {
    pub fn buffered(&mut self) -> io::Result<&[u8]> {
        self.state.absorb(self.buf)?;
        Ok(&self.buf[..self.state.pending])
    }

    pub async fn raw(&mut self) -> io::Result<Option<&[u8]>> {
        loop {
            self.state.absorb(self.buf)?;
            if self.state.pending > 0 {
                return Ok(Some(&self.buf[..self.state.pending]));
            }
            if self.state.track.ended() {
                return Ok(None);
            }
            self.fill().await?;
        }
    }

    pub fn consume(&mut self, n: usize) {
        self.buf.advance(n);
        self.state.pending -= n;
    }

    pub async fn next_chunk(&mut self) -> io::Result<Option<Bytes>> {
        loop {
            let data = relay::take_data(&mut self.state.track, self.buf);
            let Ok(data) = data else {
                self.state.failed = true;
                self.state.malformed = true;
                return Err(io::ErrorKind::InvalidData.into());
            };
            if data.is_some() || self.state.track.ended() {
                return Ok(data);
            }
            self.fill().await?;
        }
    }

    pub fn prefer_large(&mut self, core: &Core) {
        let long = self
            .state
            .track
            .remaining()
            .is_none_or(|n| n > SMALL as u64);
        // A consumed TLS record can leave the cursor partway through a large buffer.
        // Reuse its allocation before asking the pool for a replacement.
        if long && !self.state.track.ended() && self.buf.is_empty() && !self.buf.try_reclaim(LARGE)
        {
            core.bufs
                .put(std::mem::replace(self.buf, core.bufs.take_large()));
        }
    }

    async fn fill(&mut self) -> io::Result<()> {
        let read = async {
            if self.state.expect_continue {
                self.state.expect_continue = false;
                self.io
                    .write_all_vectored(&mut [IoSlice::new(codec::CONTINUE)])
                    .await?;
            }
            match self.io.read(self.buf).await? {
                0 => Err(io::ErrorKind::UnexpectedEof.into()),
                _ => Ok(()),
            }
        }
        .await;
        self.state.failed |= read.is_err();
        read
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::Socket;
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;
    use std::rc::Rc;

    fn pair() -> (Transport, UnixStream) {
        let (ours, theirs) = UnixStream::pair().unwrap();
        ours.set_nonblocking(true).unwrap();
        let io = Transport::Plain(Socket::from_fd(ours.into()).unwrap());
        (io, theirs)
    }

    fn block_on<T>(test: impl Future<Output = T>) -> T {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(test)
    }

    async fn drain_raw(body: &mut H1Body<'_>) -> Vec<Vec<u8>> {
        let mut pieces = Vec::new();
        while let Some(piece) = body.raw().await.unwrap() {
            let piece = piece.to_vec();
            body.consume(piece.len());
            pieces.push(piece);
        }
        pieces
    }

    #[test]
    fn a_body_with_a_length_stops_at_its_last_byte() {
        block_on(async {
            let (mut io, mut client) = pair();
            let mut buf = BytesMut::from(&b"hel"[..]);
            let mut state = BodyState::new(Framing::Length("hello world".len() as u64), false);
            assert!(!state.is_empty() && !state.is_done());
            let mut body = H1Body {
                io: &mut io,
                buf: &mut buf,
                state: &mut state,
            };
            assert_eq!(body.buffered().unwrap(), b"hel", "what came with the head");
            assert_eq!(body.raw().await.unwrap(), Some(&b"hel"[..]));
            assert_eq!(
                body.raw().await.unwrap(),
                Some(&b"hel"[..]),
                "unconsumed bytes are handed out again"
            );
            body.consume(3);
            client.write_all(b"lo worldGET /next HTTP/1.1\r\n").unwrap();
            assert_eq!(body.raw().await.unwrap(), Some(&b"lo world"[..]));
            body.consume(7);
            assert_eq!(body.raw().await.unwrap(), Some(&b"d"[..]));
            body.consume(1);
            assert_eq!(body.raw().await.unwrap(), None);
            assert!(state.is_done());
            assert_eq!(
                &buf[..],
                b"GET /next HTTP/1.1\r\n",
                "the next request stays in the buffer"
            );
        });
    }

    #[test]
    fn a_chunked_body_is_followed_across_reads_to_its_last_chunk() {
        block_on(async {
            let (mut io, mut client) = pair();
            let mut buf = BytesMut::from(&b"4\r\nwi"[..]);
            let mut state = BodyState::new(Framing::Chunked, false);
            let mut body = H1Body {
                io: &mut io,
                buf: &mut buf,
                state: &mut state,
            };
            let writer = std::thread::spawn(move || {
                for part in [&b"ki\r\n5\r\npedia"[..], b"\r\n0\r\n\r\nGET /next"] {
                    std::thread::sleep(std::time::Duration::from_millis(20));
                    client.write_all(part).unwrap();
                }
                client
            });
            let raw = drain_raw(&mut body).await.concat();
            assert_eq!(
                raw, b"4\r\nwiki\r\n5\r\npedia\r\n0\r\n\r\n",
                "the chunk syntax is handed out as it was sent"
            );
            assert!(state.is_done());
            assert_eq!(&buf[..], b"GET /next");
            writer.join().unwrap();
        });
    }

    #[test]
    fn next_chunk_yields_the_data_of_a_chunked_body() {
        block_on(async {
            let (mut io, mut client) = pair();
            let mut buf = BytesMut::from(&b"4\r\nwiki\r\n5;x=y\r\npe"[..]);
            let mut state = BodyState::new(Framing::Chunked, false);
            let mut body = H1Body {
                io: &mut io,
                buf: &mut buf,
                state: &mut state,
            };
            client.write_all(b"dia\r\n0\r\n\r\n").unwrap();
            let mut data = Vec::new();
            while let Some(chunk) = body.next_chunk().await.unwrap() {
                data.extend_from_slice(&chunk);
            }
            assert_eq!(data, b"wikipedia");
            assert!(state.is_done());
        });
    }

    #[test]
    fn continue_is_sent_once_when_the_body_is_first_read_for() {
        block_on(async {
            let (mut io, mut client) = pair();
            let mut buf = BytesMut::new();
            let mut state = BodyState::new(Framing::Length(4), true);
            let mut body = H1Body {
                io: &mut io,
                buf: &mut buf,
                state: &mut state,
            };
            assert_eq!(body.buffered().unwrap(), b"", "looking sends nothing");
            let writer = std::thread::spawn(move || {
                let mut interim = [0u8; 25];
                client.read_exact(&mut interim).unwrap();
                assert_eq!(&interim, b"HTTP/1.1 100 Continue\r\n\r\n");
                client.write_all(b"da").unwrap();
                std::thread::sleep(std::time::Duration::from_millis(20));
                client.write_all(b"ta").unwrap();
                let mut rest = Vec::new();
                client.read_to_end(&mut rest).unwrap();
                rest
            });
            assert_eq!(drain_raw(&mut body).await.concat(), b"data");
            drop(io);
            assert_eq!(writer.join().unwrap(), b"", "one interim response, not two");
        });
    }

    #[test]
    fn a_client_that_closes_mid_body_fails_the_body() {
        block_on(async {
            let (mut io, mut client) = pair();
            let mut buf = BytesMut::new();
            let mut state = BodyState::new(Framing::Length(10), false);
            client.write_all(b"half").unwrap();
            drop(client);
            let mut body = H1Body {
                io: &mut io,
                buf: &mut buf,
                state: &mut state,
            };
            assert_eq!(body.raw().await.unwrap(), Some(&b"half"[..]));
            body.consume(4);
            let end = body.raw().await.unwrap_err();
            assert_eq!(end.kind(), io::ErrorKind::UnexpectedEof);
            assert!(state.failed && !state.is_done());
        });
    }

    #[test]
    fn broken_chunk_framing_fails_the_body() {
        block_on(async {
            let (mut io, _client) = pair();
            let mut buf = BytesMut::from(&b"zz\r\nnot hex"[..]);
            let mut state = BodyState::new(Framing::Chunked, false);
            let mut body = H1Body {
                io: &mut io,
                buf: &mut buf,
                state: &mut state,
            };
            assert_eq!(
                body.raw().await.unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
            assert!(state.failed);
        });
    }

    #[test]
    fn a_request_cut_short_by_the_connection_ending_is_dropped_in_its_block() {
        use crate::exchange::{Proto, Scheme};
        use crate::plan::{ListenerKey, ListenerKind};
        use crate::runtime::Generation;
        use crate::runtime::testing::{core, plan};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listen = "127.0.0.1:8080".parse().unwrap();
        let generation = Generation::standalone(plan(1, &[listen]), None, Default::default());
        let info = ConnInfo {
            remote: "192.0.2.1:5000".parse().unwrap(),
            scheme: Scheme::Http,
            proto: Proto::H1,
            listener: ListenerKey {
                addr: listen,
                kind: ListenerKind::Http,
            },
        };
        let core = core(&generation);
        let snapshot = core.snapshot();
        let held = || Rc::strong_count(&snapshot) - 2;
        block_on(async {
            let (io, client) = pair();
            client.set_nonblocking(true).unwrap();
            let mut client = tokio::net::UnixStream::from_std(client).unwrap();
            let serving = serve(core.accept(info), io);
            tokio::pin!(serving);
            for _ in 0..2 {
                client
                    .write_all(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n")
                    .await
                    .unwrap();
                let mut got = Vec::new();
                tokio::select! {
                    () = &mut serving => panic!("the connection ended"),
                    () = async {
                        while !got.ends_with(b"gen=000001\n") {
                            assert_ne!(client.read_buf(&mut got).await.unwrap(), 0);
                        }
                    } => {}
                }
                assert!(got.starts_with(b"HTTP/1.1 200"));
            }
            client.write_all(b"GET / HTTP/1.1\r\nHo").await.unwrap();
            tokio::select! {
                () = &mut serving => panic!("the connection ended"),
                () = async {
                    while held() == 0 {
                        tokio::task::yield_now().await;
                    }
                } => {}
            }
            assert_eq!(held(), 1, "the request waits for the rest of its head");
        });
        assert_eq!(held(), 0, "dropping the connection dropped the request");
    }

    #[test]
    fn a_first_request_is_answered_while_idle_connections_close() {
        use crate::exchange::{Proto, Scheme};
        use crate::plan::{ListenerKey, ListenerKind};
        use crate::runtime::Generation;
        use crate::runtime::testing::{core, plan};

        let listen = "127.0.0.1:8080".parse().unwrap();
        let generation = Generation::standalone(plan(1, &[listen]), None, Default::default());
        let info = ConnInfo {
            remote: "192.0.2.1:5000".parse().unwrap(),
            scheme: Scheme::Http,
            proto: Proto::H1,
            listener: ListenerKey {
                addr: listen,
                kind: ListenerKind::Http,
            },
        };
        let core = core(&generation);
        core.draining.set(true);
        core.keep_alive.set(false);
        core.closing_idle.set(true);
        let answered = block_on(async {
            let (io, mut client) = pair();
            client
                .write_all(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n")
                .unwrap();
            serve(core.accept(info), io).await;
            let mut got = Vec::new();
            client.read_to_end(&mut got).unwrap();
            String::from_utf8_lossy(&got).into_owned()
        });
        assert!(
            answered.starts_with("HTTP/1.1 200") && answered.contains("\r\nconnection: close\r\n"),
            "a request that arrived before the connection closed is answered, and the \
             connection closed: {answered:?}"
        );

        let paused = || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .start_paused(true)
                .build()
                .unwrap()
        };
        let late = paused().block_on(async {
            let (io, mut client) = pair();
            let send = async {
                tokio::time::sleep(Duration::from_millis(100)).await;
                client
                    .write_all(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n")
                    .unwrap();
            };
            tokio::join!(serve(core.accept(info), io), send);
            let mut got = Vec::new();
            client.read_to_end(&mut got).unwrap();
            String::from_utf8_lossy(&got).into_owned()
        });
        assert!(
            late.starts_with("HTTP/1.1 200") && late.contains("\r\nconnection: close\r\n"),
            "the first request of a connection, arriving a moment after the stop, is answered: \
             {late:?}"
        );

        let (nothing, waited) = paused().block_on(async {
            let (io, mut client) = pair();
            let started = tokio::time::Instant::now();
            serve(core.accept(info), io).await;
            let waited = started.elapsed();
            let mut got = Vec::new();
            client.read_to_end(&mut got).unwrap();
            (got, waited)
        });
        assert!(nothing.is_empty(), "{nothing:?}");
        assert_eq!(
            waited, LINGER,
            "a connection with nothing sent closes once its first request had time to come"
        );
    }

    #[test]
    fn an_unread_body_is_classified_by_what_is_still_to_come() {
        let unread = |framing, expect, buffered: &[u8]| {
            let mut state = BodyState::new(framing, expect);
            let mut buf = BytesMut::from(buffered);
            (state.discard(&mut buf), buf)
        };
        let (left, buf) = unread(Framing::None, false, b"GET /next");
        assert_eq!((left, &buf[..]), (Unread::None, &b"GET /next"[..]));
        let (left, buf) = unread(Framing::Length(4), false, b"bodyGET /next");
        assert_eq!(
            (left, &buf[..]),
            (Unread::None, &b"GET /next"[..]),
            "a body that arrived with its head is dropped from the buffer"
        );
        assert_eq!(unread(Framing::Length(4), false, b"bo").0, Unread::Short);
        assert_eq!(
            unread(Framing::Length(MAX_DRAIN), false, b"").0,
            Unread::Short
        );
        assert_eq!(
            unread(Framing::Length(MAX_DRAIN + 1), false, b"").0,
            Unread::Long
        );
        assert_eq!(
            unread(Framing::Length(4), true, b"").0,
            Unread::Long,
            "a client waiting for 100 Continue may never send the body"
        );
        assert_eq!(unread(Framing::Chunked, false, b"4\r\nwi").0, Unread::Long);
        assert_eq!(
            unread(Framing::Chunked, false, b"0\r\n\r\n").0,
            Unread::None
        );
        assert_eq!(unread(Framing::Chunked, false, b"zz\r\n").0, Unread::Long);
    }
}
