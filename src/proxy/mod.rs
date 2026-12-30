//! Reverse proxy to HTTP/1.1 origins (cleartext or TLS). The request's own task owns the
//! upstream connection for the duration of the exchange: checked out of the core-local pool,
//! written and read inline, checked back in when the response body ends cleanly.
//!
//! A proxy step's target is one origin (`Target::Origin`: no balancing state, no health) or a
//! pool (`Target::Pool`: an origin picked per attempt by `upstream::balance`).
//!
//! Retry: a pooled connection that fails before any byte of the response arrived (the origin
//! closed it while idle) is retried once on a freshly dialled connection, when the method is
//! idempotent, no body byte was consumed and no 103 went to the client. A pool target also
//! moves a failed attempt of such a request to another origin, up to its `retries`. Never
//! otherwise: bodies are not buffered to make them replayable, and hints the client holds are
//! not followed by another origin's response.
//!
//! Early hints: a step with `earlyHints` passes each 103 the origin sends ahead of its final
//! response on to an HTTP/2 or HTTP/3 client as it arrives, at most [`interim::MAX`] per
//! request, each with a field section no larger than `limits.maxHeadBytes`. Others are dropped
//! and counted on the origin. Every other 1xx is skipped.
//!
//! Errors map to statuses that go through the site's error routes: dial failure or reset
//! before the head -> 502, dial or response-header timeout -> 504, a pool with no origin to
//! pick -> 503.
//!
//! A request body over the `maxBody` limit in `ex.pending` is a 413 that says nothing about
//! the origin: no health failure, no retry, no upstream error in the metrics. A declared
//! length over it is refused before an origin is picked. A body of undeclared length is
//! counted on its way ([`Allowance`]); the first byte past the limit closes the origin's
//! connection, and an origin that had answered by then has its answer passed on.
//!
//! A client that goes away is noticed while its request body is being read, while a response
//! body is being relayed, and once the origin has taken a second to start its answer. Each
//! closes the origin's connection. A client that only closes its sending side counts as gone.

pub(crate) mod conn;
pub(crate) mod pool;
pub(crate) mod relay;
pub(crate) mod timer;
pub(crate) mod tls;

pub(crate) use conn::{UpstreamConn, UpstreamIo};

use crate::body::{Allowance, Body, RequestBody};
use crate::exchange::{Exchange, Proto};
use crate::exchange::{Refused, RefusedBy};
use crate::interim::{self, Interim};
use crate::msg::{Known, Method, ResponseHead, Status, Version};
use crate::net::buf::{Lender, SMALL};
use crate::net::{Socket, Transport};
use crate::pipeline::Response;
use crate::plan::{OriginAddr, OriginId, PoolId, ProxyPlan, Target};
use crate::proto::h1::client;
use crate::proto::h1::codec::{self, Limits, OutFraming, Parsed};
use crate::runtime::{Core, CoreSnapshot, out_of_resources};
use crate::upstream::Upstreams;
use crate::upstream::balance::{self, Tried};
use crate::upstream::health::{self, Outcome};
use bytes::{Buf, Bytes, BytesMut};
use relay::{Sent, Tracker};
use rustls::pki_types::ServerName;
use smallvec::SmallVec;
use std::future::poll_fn;
use std::io::{self, IoSlice};
use std::net::{SocketAddr, ToSocketAddrs};
use std::ops::Range;
use std::task::Poll;
use std::time::{Duration, Instant};
use timer::Deadline;

/// The shortest chunk of an origin's body [`UpstreamBody::next_kept`] lends with its buffer
/// rather than copies: a quarter of the buffer, so a lent buffer holds at most four times the
/// bytes it carries for as long as the writer keeps them.
const LEND: usize = SMALL;

/// The most pieces [`UpstreamBody::next_kept`] lends a buffer's data in. Each piece is a
/// write of its own, and on HTTP/3 a DATA frame of its own when the body's length is not
/// known: a read of many small chunks is cheaper joined in a copy.
const LEND_PIECES: usize = 4;

/// Field slots of the head parser: a response may carry as many fields as it can take.
const MAX_RESPONSE_FIELDS: u16 = 256;

/// The response body still on the upstream connection.
pub(crate) struct UpstreamBody {
    pub conn: Box<UpstreamConn>,
    /// Follows the body through the connection's bytes, those in `conn.buf` included.
    pub track: Tracker,
    /// The origin allows reuse (no `Connection: close`, HTTP/1.1, framing not EOF) and got
    /// the whole request.
    pub reusable: bool,
}

impl UpstreamBody {
    /// The body's length, when the origin declared one.
    pub fn len(&self) -> Option<u64> {
        self.track.remaining()
    }

    /// Ends the body: back to the pool if fully read and reusable, else closed.
    pub fn finish(self, core: &Core) {
        let UpstreamBody {
            mut conn,
            track,
            reusable,
        } = self;
        let leftover = !conn.buf.is_empty();
        core.bufs.put(std::mem::take(&mut conn.buf));
        if !reusable || !track.ended() || leftover {
            return;
        }
        core.upstreams.checkin(conn);
    }

    /// The next piece of body data, without chunk syntax; `None` at the end.
    pub async fn next_chunk(&mut self) -> io::Result<Option<Bytes>> {
        let UpstreamBody { conn, track, .. } = self;
        loop {
            let data = relay::take_data(track, &mut conn.buf)
                .map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?;
            if data.is_some() || track.ended() {
                return Ok(data);
            }
            if conn.io.read(&mut conn.buf).await? == 0 && !track.close() {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
        }
    }

    /// [`UpstreamBody::next_chunk`] for a writer that keeps each chunk after the write, as
    /// quinn keeps stream data until the client acknowledges it. A chunk must not be a slice
    /// of a buffer that later reads go into: it would keep that buffer from the pool for as
    /// long, and the next read would allocate another.
    ///
    /// The bytes that came with the head are copied out of the connection's buffer. Then a
    /// body with more than a small buffer's worth left is read into buffers of its own
    /// ([`Lender`]), and the connection's buffer goes back to the pool. Data of at least
    /// [`LEND`] bytes in a read, in at most [`LEND_PIECES`] pieces (chunks of a chunked body),
    /// is lent with the buffer it was read into, a piece per call, and the buffer comes back
    /// to the pool once the writer drops them all; less is copied, and the buffer reads on.
    /// `own` holds those buffers from one call to the next: the caller's, so that a body
    /// forwarded any other way does not carry it. Bytes left in it at the end of the body make
    /// the connection unfit for reuse, as bytes left in its own buffer do.
    pub async fn next_kept(
        &mut self,
        core: &Core,
        own: &mut Option<Box<Lender>>,
    ) -> io::Result<Option<Bytes>> {
        if let Some(piece) = own.as_deref_mut().and_then(Lender::next_lent) {
            return Ok(Some(piece));
        }
        let UpstreamBody { conn, track, .. } = self;
        let mut data: SmallVec<Range<usize>, 4> = SmallVec::new();
        loop {
            let buf = own.as_deref_mut().map_or(&mut conn.buf, Lender::buf);
            data.clear();
            let taken = track
                .decode(buf, &mut data)
                .map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?;
            let lend =
                data.len() <= LEND_PIECES && data.iter().map(Range::len).sum::<usize>() >= LEND;
            let chunk = match own.as_deref_mut() {
                Some(lender) if lend => {
                    lender.lend(&data, taken);
                    lender.next_lent()
                }
                _ => {
                    let buf = own.as_deref_mut().map_or(&mut conn.buf, Lender::buf);
                    let chunk = relay::copy_data(buf, &data);
                    buf.advance(taken);
                    chunk
                }
            };
            if chunk.is_some() {
                return Ok(chunk);
            }
            if track.ended() {
                if let Some(mut own) = own.take() {
                    self.reusable &= own.buf().is_empty();
                }
                return Ok(None);
            }
            if own.is_none() && track.remaining().is_none_or(|left| left > SMALL as u64) {
                *own = Some(Box::new(Lender::new(&conn.buf)));
                core.bufs.put(std::mem::take(&mut conn.buf));
            }
            let buf = own.as_deref_mut().map_or(&mut conn.buf, Lender::buf);
            if conn.io.read(buf).await? == 0 && !track.close() {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
        }
    }
}

/// An upgraded upstream connection (101) for the h1 driver to tunnel to.
pub(crate) struct Upgrade {
    pub conn: Box<UpstreamConn>,
    pub idle: Option<Duration>,
}

#[derive(Debug)]
pub(crate) enum ProxyError {
    Dial(io::Error),
    DialTimeout,
    Tls(#[expect(dead_code, reason = "the debug log shows it")] io::Error),
    ResponseHeaderTimeout,
    /// Reset or EOF before a complete response head.
    Upstream(#[expect(dead_code, reason = "the debug log shows it")] io::Error),
    BadResponse,
    /// The client went away while the request body was being forwarded, or sent none of it
    /// for the keep-alive timeout.
    ClientGone,
    /// No member of the pool may be picked; `ex.refused` says when to retry.
    NoOrigin,
    /// The request body is larger than its `maxBody` limit.
    BodyTooLarge,
}

impl ProxyError {
    pub fn status(&self) -> Status {
        match self {
            ProxyError::DialTimeout | ProxyError::ResponseHeaderTimeout => Status::GATEWAY_TIMEOUT,
            ProxyError::NoOrigin => Status::SERVICE_UNAVAILABLE,
            ProxyError::BodyTooLarge => Status::CONTENT_TOO_LARGE,
            _ => Status::BAD_GATEWAY,
        }
    }

    /// The metrics cause of a failed last attempt; `None` when no origin failed.
    pub fn cause(&self) -> Option<crate::metrics::Cause> {
        use crate::metrics::Cause;
        Some(match self {
            ProxyError::BodyTooLarge => return None,
            ProxyError::Dial(_) | ProxyError::NoOrigin => Cause::Connect,
            ProxyError::DialTimeout | ProxyError::ResponseHeaderTimeout => Cause::Timeout,
            ProxyError::Tls(_) => Cause::Tls,
            ProxyError::Upstream(_) | ProxyError::BadResponse | ProxyError::ClientGone => {
                Cause::Reset
            }
        })
    }
}

/// A body whose declared length is over its limit is refused before anything else.
///
/// Hot path:
/// 1. add [`via`] to the request's fields, then serialise the upstream request head into
///    `ex.out` (`client::write_request_head`, which applies the plan's header ops first);
///    the same bytes go to any origin, since the client's Host passes through. Those edits
///    are for this step's origin only and are rolled back once serialised, so an error route
///    that proxies the request again forwards what the client sent, with one Via;
/// 2. [`Attempts::next`] names the origin: the step's one origin, or the pool member
///    `upstream::balance::pick` returns;
/// 3. a pooled connection to it or [`dial`], then [`attempt`]: send head + body, read the
///    response head. A pooled connection that failed before any response byte, for a request
///    that can be replayed, is retried once on a fresh connection: the origin closed an idle
///    connection, which is neither a further attempt nor a health failure;
/// 4. [`Attempts::retry`] records a pool attempt's outcome; the result is returned from where
///    it was produced, or (a pool's failed attempt that may move to another origin) the
///    request goes back to 2.
///
/// One async function holds every step: each nested future would carry its own copies of the
/// arguments, and the request path moves this future's state on every poll of the pipeline
/// that contains it.
///
/// `ex.origin` names the origin of the last attempt (access log, metrics).
pub(crate) async fn forward(
    core: &Core,
    snap: &CoreSnapshot,
    plan: &ProxyPlan,
    ex: &mut Exchange,
    mut body: RequestBody<'_>,
    interim: &mut Interim<'_>,
    resp: &mut Response,
) -> Result<(), ProxyError> {
    if !Allowance::admits(ex.pending.max_body, &body) {
        return Err(ProxyError::BodyTooLarge);
    }
    let upgrade = wants_upgrade(ex);
    let received = ex.req.fields.checkpoint();
    ex.req
        .fields
        .append_own(b"via", Known::Other, via(ex.req.version));
    client::write_request_head(ex, plan, up_framing(&body), upgrade);
    ex.req.fields.rollback(received);
    let up = &*snap.upstreams;
    let mut attempts = Attempts::new(plan.to);
    'origins: loop {
        let id = attempts.next(core, snap, ex)?;
        ex.origin = Some(id);
        let mut pooled = core.upstreams.checkout(up.origin(id), id, up.epoch);
        let error = loop {
            // A pool target's connection carries a busy guard, so the requests in flight to
            // an origin are this core's checked-out connections to it.
            let busy = match attempts {
                Attempts::Pool { .. } => core.upstreams.busy(id, up.epoch),
                Attempts::Origin(_) => None,
            };
            let mut conn = match pooled.take() {
                Some(conn) => conn,
                None => match connection(core, up, id, plan.dial_timeout).await {
                    Ok(conn) => conn,
                    Err(error) => break error,
                },
            };
            let reused = conn.reused;
            conn.busy = busy;
            conn.buf = core.bufs.take();
            match attempt(
                core, snap, plan, ex, &mut body, conn, upgrade, interim, resp,
            )
            .await
            {
                Ok(()) => {
                    let replay = replayable(ex, &body, interim);
                    if !attempts.retry(core, snap, replay, id, Ok(resp)) {
                        return Ok(());
                    }
                    discard(core, ex, resp);
                    continue 'origins;
                }
                Err(failed) => {
                    let clients = matches!(
                        failed.error,
                        ProxyError::ClientGone | ProxyError::BodyTooLarge
                    );
                    ex.unanswered |= !clients;
                    if !(failed.replayable && reused && replayable(ex, &body, interim)) {
                        break failed.error;
                    }
                }
            }
        };
        let replay = replayable(ex, &body, interim);
        if !attempts.retry(core, snap, replay, id, Err(&error)) {
            return Err(error);
        }
        attempts.keep(error);
    }
}

/// The attempts of one proxied request. A single origin gets one. A pool gets up to
/// 1 + `retries`, each on the origin `upstream::balance::pick` returns, each recorded by
/// `upstream::health::observe`: a failed attempt (connect, TLS, reset before the head,
/// response-header timeout, a bad head, or a status in `failStatuses`) moves to another origin
/// when the request can be replayed, an idempotent method with no body byte consumed. When the
/// last attempt got a `failStatuses` response, that response is passed on. With no member to
/// pick: 503, and `ex.refused` says when to retry.
///
/// Lives across the attempts' awaits, so it keeps ids, not references into the snapshot.
enum Attempts {
    Origin(OriginId),
    Pool {
        pool: PoolId,
        tried: Tried,
        /// The error of the last failed attempt, returned when no member is left to pick.
        last: Option<ProxyError>,
    },
}

impl Attempts {
    fn new(to: Target) -> Attempts {
        match to {
            Target::Origin(id) => Attempts::Origin(id),
            Target::Pool(pool) => Attempts::Pool {
                pool,
                tried: Tried::new(),
                last: None,
            },
        }
    }

    /// The origin of the next attempt.
    #[inline]
    fn next(
        &mut self,
        core: &Core,
        snap: &CoreSnapshot,
        ex: &mut Exchange,
    ) -> Result<OriginId, ProxyError> {
        match self {
            Attempts::Origin(id) => Ok(*id),
            Attempts::Pool { pool, tried, last } => pick(core, snap, ex, *pool, tried, last),
        }
    }

    /// After an attempt on `id`: records its outcome for a pool, and says whether the request,
    /// [`replayable`] or not, moves on to another origin.
    #[inline]
    fn retry(
        &mut self,
        core: &Core,
        snap: &CoreSnapshot,
        replayable: bool,
        id: OriginId,
        result: Result<&Response, &ProxyError>,
    ) -> bool {
        match self {
            Attempts::Origin(_) => false,
            Attempts::Pool { pool, tried, .. } => {
                settle(core, snap, replayable, *pool, tried, id, result)
            }
        }
    }

    /// Keeps the error of a failed attempt, returned when no member is left to pick.
    fn keep(&mut self, error: ProxyError) {
        if let Attempts::Pool { last, .. } = self {
            *last = Some(error);
        }
    }
}

/// The pool member for the next attempt, or the error to answer with when none is left.
#[inline(never)]
fn pick(
    core: &Core,
    snap: &CoreSnapshot,
    ex: &mut Exchange,
    pool: PoolId,
    tried: &Tried,
    last: &mut Option<ProxyError>,
) -> Result<OriginId, ProxyError> {
    let spec = &snap.plan.pools[usize::from(pool.0)];
    let up = &*snap.upstreams;
    let members = up.members(pool);
    let now = core.clock.mono.get();
    let picked = {
        let state = core.upstreams.pool(pool);
        balance::pick(spec, members, up, &core.upstreams, &state, ex, tried, now)
    };
    picked.ok_or_else(|| {
        last.take().unwrap_or_else(|| {
            ex.refused = Some(Refused {
                by: RefusedBy::NoOrigin,
                retry_after: members.retry_after(up, now),
            });
            ProxyError::NoOrigin
        })
    })
}

/// Records the outcome of an attempt on pool member `id` (passive health) and decides a
/// retry: a failed attempt moves on while retries are left and the request can be replayed.
#[inline(never)]
fn settle(
    core: &Core,
    snap: &CoreSnapshot,
    replayable: bool,
    pool: PoolId,
    tried: &mut Tried,
    id: OriginId,
    result: Result<&Response, &ProxyError>,
) -> bool {
    let spec = &snap.plan.pools[usize::from(pool.0)];
    let up = &*snap.upstreams;
    let outcome = match result {
        Ok(resp) if spec.fail_statuses.contains(resp.head.status) => Outcome::Failed,
        Ok(_) => Outcome::Answered,
        Err(ProxyError::ClientGone | ProxyError::BodyTooLarge) => Outcome::Neutral,
        Err(_) => Outcome::Failed,
    };
    if let Some(local) = core.upstreams.local(id, up.epoch) {
        let now = core.clock.mono.get();
        health::observe(up.origin(id), &local, spec.passive.as_ref(), outcome, now);
    }
    let again = outcome == Outcome::Failed && tried.len() < usize::from(spec.retries) && replayable;
    if again {
        if let Some(metrics) = &snap.metrics {
            metrics.retried(id);
        }
        tried.push(id);
    }
    again
}

/// Whether a request may be sent again after a failed attempt: an idempotent method, no body
/// byte consumed, and no 103 passed on to the client, which holds its hints for the response
/// of the origin that sent them.
fn replayable(ex: &Exchange, body: &RequestBody<'_>, interim: &Interim<'_>) -> bool {
    ex.req.method.idempotent() && body.replayable() && interim.sent() == 0
}

/// Drops a response that will not be passed on: its head goes back to the exchange, its
/// connection is closed with its buffer returned.
fn discard(core: &Core, ex: &mut Exchange, resp: &mut Response) {
    ex.recycle(resp.take_head());
    if let Body::Upstream(body) = std::mem::replace(&mut resp.body, Body::Empty) {
        body.finish(core);
    }
}

/// The Via entry a gateway MUST add to each request it forwards (RFC 9110 §7.6.3): the
/// protocol the client spoke, then this proxy's pseudonym. Added as its own field line, after
/// any Via the client sent. Responses get none, as the RFC leaves it to a gateway.
fn via(version: Version) -> &'static [u8] {
    match version {
        Version::Http10 => b"1.0 upstreamer",
        Version::Http11 => b"1.1 upstreamer",
        Version::H2 => b"2 upstreamer",
        Version::H3 => b"3 upstreamer",
    }
}

/// Max-Forwards of a TRACE or OPTIONS request, when it holds a number (RFC 9110 §7.6.2).
/// Other methods may ignore the field, and do. A value too large for a `u128` reads as
/// `u128::MAX`: past this gateway's maximum either way.
pub(crate) fn max_forwards(ex: &Exchange) -> Option<u128> {
    if !matches!(ex.req.method, Method::Trace | Method::Options) {
        return None;
    }
    let value = ex.req.fields.get(Known::MaxForwards)?;
    if value.is_empty() || !value.iter().all(u8::is_ascii_digit) {
        return None;
    }
    Some(value.iter().fold(0u128, |n, &d| {
        n.saturating_mul(10).saturating_add(u128::from(d - b'0'))
    }))
}

/// What this gateway answers, as the final recipient, a TRACE or OPTIONS request whose
/// Max-Forwards is 0, which goes no further (RFC 9110 §7.6.2): 200 with no content to OPTIONS,
/// 501 to TRACE, since this gateway does not reflect requests back.
pub(crate) fn final_recipient(ex: &Exchange) -> Option<Status> {
    (max_forwards(ex)? == 0).then_some(match ex.req.method {
        Method::Trace => Status::NOT_IMPLEMENTED,
        _ => Status::OK,
    })
}

/// One try on one connection, its response written into `resp`. The connection moves into
/// the response body (or the upgrade) on success and is closed on failure.
#[allow(clippy::too_many_arguments)]
async fn attempt(
    core: &Core,
    snap: &CoreSnapshot,
    plan: &ProxyPlan,
    ex: &mut Exchange,
    body: &mut RequestBody<'_>,
    mut conn: Box<UpstreamConn>,
    upgrade: bool,
    interim: &mut Interim<'_>,
    resp: &mut Response,
) -> Result<(), Failed> {
    // A request body that goes silent for the keep-alive timeout is a client gone: it would
    // hold this connection to the origin, and the client's, as long as it liked.
    let idle = snap.plan.server.keep_alive;
    let mut allowance = Allowance::new(ex.pending.max_body, body);
    let sent = match &mut *body {
        RequestBody::H1(body) if !body.state.is_empty() => {
            if snap.plan.identity.is_some() {
                allowance.drop_trailers(body);
            }
            relay::copy_request(core, &ex.out, body, &mut conn, idle, &mut allowance).await
        }
        RequestBody::Empty | RequestBody::H1(_) => {
            // A failed write shows as a failed read of the response just below.
            let _ = conn
                .io
                .write_all_vectored(&mut [IoSlice::new(&ex.out)])
                .await;
            Ok(Sent::All)
        }
        body => send_chunks(&ex.out, body, &mut conn, idle, &mut allowance).await,
    };
    let sent = match sent {
        Ok(sent) => sent,
        Err(_) => return Err(conn.fail(core, ProxyError::ClientGone)),
    };

    let limits = Limits {
        max_head_bytes: snap.plan.server.max_head_bytes,
        max_header_fields: MAX_RESPONSE_FIELDS,
    };
    let mut head = ex.response_head(Status::OK);
    let mut now = tokio::time::Instant::now();
    let deadline = match sent {
        // Only an answer that is already here counts: the origin may wait for the rest.
        Sent::TooLarge => Some(now),
        _ => plan.response_header_timeout.map(|t| now + t),
    };
    let hints = plan.early_hints && interim.takes();
    let method = ex.req.method;
    let read = loop {
        let client = match &mut *body {
            RequestBody::H1(body) => Some((&mut *body.io, &mut *body.buf)),
            _ => None,
        };
        match read_head(
            &mut conn, &limits, method, now, deadline, client, &mut head, hints,
        )
        .await
        {
            Ok(Head::EarlyHints) => {
                pass_on(snap, ex, interim, &head).await;
                now = tokio::time::Instant::now();
            }
            Ok(Head::Final {
                framing,
                keep_alive,
            }) => break Ok((framing, keep_alive)),
            Err(error) => break Err(error),
        }
    };
    let (framing, keep_alive) = match read {
        Ok(read) => read,
        Err(error) => {
            ex.recycle(head);
            if sent == Sent::TooLarge {
                return Err(conn.fail(core, ProxyError::BodyTooLarge));
            }
            if let (ProxyError::ClientGone, RequestBody::H1(body)) = (&error, body) {
                body.state.failed = true;
            }
            return Err(conn.fail(core, error));
        }
    };
    // A response forwarded without a Date carries the time it arrived (RFC 9110 §6.6.1).
    if head.fields.get(Known::Date).is_none() {
        let date = *core.clock.http_date.borrow();
        head.fields
            .append_own(Known::Date.name(), Known::Date, &date);
    }

    if head.status == Status::SWITCHING_PROTOCOLS {
        if !upgrade {
            ex.recycle(head);
            return Err(conn.fail(core, ProxyError::BadResponse));
        }
        // The rest of the body would go through the tunnel, past its limit.
        if sent == Sent::TooLarge {
            ex.recycle(head);
            return Err(conn.fail(core, ProxyError::BodyTooLarge));
        }
        *resp = Response {
            head,
            body: Body::Empty,
            upgrade: Some(Upgrade {
                conn,
                idle: plan.tunnel_idle,
            }),
            local: false,
            original: None,
        };
        return Ok(());
    }

    let body = UpstreamBody {
        conn,
        track: Tracker::new(framing),
        reusable: keep_alive && sent == Sent::All,
    };
    let body = if body.track.ended() {
        body.finish(core);
        Body::Empty
    } else {
        Body::Upstream(body)
    };
    *resp = Response {
        head,
        body,
        upgrade: None,
        local: false,
        original: None,
    };
    Ok(())
}

/// How long the origin may take to start its answer before the client is watched: a wait
/// this long is rare, and watching costs the reactor an entry per wait.
pub(crate) const WATCH_CLIENT_AFTER: Duration = Duration::from_secs(1);

/// Passes a 103 on to the client, unless the request passed on [`interim::MAX`] already or
/// its field section is larger than `limits.maxHeadBytes`. One that does not go out is
/// counted on the origin.
async fn pass_on(
    snap: &CoreSnapshot,
    ex: &Exchange,
    interim: &mut Interim<'_>,
    head: &ResponseHead,
) {
    let fits = interim::field_section(head) <= snap.plan.server.max_head_bytes as usize;
    let sent = fits && interim.sent() < interim::MAX && interim.send(head).await;
    if !sent && let (Some(metrics), Some(origin)) = (&snap.metrics, ex.origin) {
        metrics.hint_dropped(origin);
    }
}

/// What the origin sent next, in the head [`read_head`] filled.
enum Head {
    /// 103 Early Hints, for a step that passes them on.
    EarlyHints,
    /// The final response head.
    Final {
        framing: codec::Framing,
        keep_alive: bool,
    },
}

/// Reads the origin's next response head into `head`: the final one, skipping interim (1xx)
/// responses, or with `hints` a 103 before it. The parsed head is cut off the connection's
/// buffer; body bytes that came with it stay. Past `deadline`, the wait ends with
/// [`ProxyError::ResponseHeaderTimeout`]. `now` is when the wait starts.
///
/// `client` is the h1 client's connection and read buffer. Once the origin has been silent
/// for [`WATCH_CLIENT_AFTER`], a client that closes ends the wait, so a hung origin does not
/// hold its connection for a client that left.
#[allow(clippy::too_many_arguments)]
async fn read_head(
    conn: &mut UpstreamConn,
    limits: &Limits,
    method: Method,
    now: tokio::time::Instant,
    deadline: Option<tokio::time::Instant>,
    mut client: Option<(&mut Transport, &mut BytesMut)>,
    head: &mut ResponseHead,
    hints: bool,
) -> Result<Head, ProxyError> {
    let UpstreamConn { io, buf, watch, .. } = conn;
    let watch_client = client.as_ref().map(|_| now + WATCH_CLIENT_AFTER);
    let mut watching = false;
    watch.set_at(match (deadline, watch_client) {
        (Some(deadline), Some(soon)) => Some(deadline.min(soon)),
        (deadline, soon) => deadline.or(soon),
    });
    loop {
        if !buf.is_empty() {
            match codec::parse_response(buf, limits, method, head) {
                Ok(Parsed::Complete {
                    head_len,
                    framing,
                    extra,
                }) => {
                    buf.advance(head_len);
                    if hints && head.status == Status::EARLY_HINTS {
                        return Ok(Head::EarlyHints);
                    }
                    let interim =
                        head.status.code() < 200 && head.status != Status::SWITCHING_PROTOCOLS;
                    if interim {
                        continue;
                    }
                    return Ok(Head::Final {
                        framing,
                        keep_alive: extra.keep_alive,
                    });
                }
                Ok(Parsed::Partial) => {}
                Err(_) => return Err(ProxyError::BadResponse),
            }
        }
        let wait = async {
            #[cfg(not(target_os = "epitaph"))]
            let read = io.read(buf);
            #[cfg(target_os = "epitaph")]
            let read = io.read_head(buf);
            tokio::pin!(read);
            let gone = async {
                match &mut client {
                    Some((client, kept)) if watching => relay::closed(client, kept).await,
                    _ => std::future::pending().await,
                }
            };
            tokio::pin!(gone);
            poll_fn(|cx| {
                if let Poll::Ready(read) = read.as_mut().poll(cx) {
                    return Poll::Ready(Wait::Read(read));
                }
                if gone.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(Wait::ClientGone);
                }
                watch.poll_expired(cx).map(|()| Wait::Expired)
            })
            .await
        };
        match wait.await {
            Wait::Read(Ok(0)) => {
                return Err(ProxyError::Upstream(io::ErrorKind::UnexpectedEof.into()));
            }
            Wait::Read(Ok(_)) => {}
            Wait::Read(Err(e)) => return Err(ProxyError::Upstream(e)),
            Wait::ClientGone => return Err(ProxyError::ClientGone),
            Wait::Expired if deadline.is_some_and(|d| tokio::time::Instant::now() >= d) => {
                return Err(ProxyError::ResponseHeaderTimeout);
            }
            Wait::Expired => {
                watching = true;
                watch.set_at(deadline);
            }
        }
    }
}

/// How a wait for the origin's response head ended.
enum Wait {
    Read(io::Result<usize>),
    ClientGone,
    Expired,
}

/// A request body that arrives as data chunks (h2, h3), sent with a length when the client
/// declared one and chunked otherwise. The error is the client's. `allowance` is shown every
/// chunk before it is sent.
async fn send_chunks(
    mut head: &[u8],
    body: &mut RequestBody<'_>,
    conn: &mut UpstreamConn,
    idle: Duration,
    allowance: &mut Allowance,
) -> io::Result<Sent> {
    let chunked = body.len().is_none();
    let mut size = [0u8; 18];
    loop {
        let chunk = tokio::time::timeout(idle, body.next_chunk())
            .await
            .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
        let data = chunk.as_deref().unwrap_or_default();
        if allowance.data(data).is_err() {
            return Ok(Sent::TooLarge);
        }
        let mut slices = relay::framed(head, data, chunked, chunk.is_none(), &mut size);
        if conn.io.write_all_vectored(&mut slices).await.is_err() {
            return Ok(Sent::Interrupted);
        }
        head = &[];
        if chunk.is_none() {
            return Ok(Sent::All);
        }
    }
}

/// `replayable`: nothing of the response had arrived, so the request may be sent again.
struct Failed {
    error: ProxyError,
    replayable: bool,
}

impl UpstreamConn {
    /// Closes a connection whose exchange failed, giving its buffer back.
    fn fail(mut self, core: &Core, error: ProxyError) -> Failed {
        let replayable = self.buf.is_empty() && matches!(error, ProxyError::Upstream(_));
        core.bufs.put(std::mem::take(&mut self.buf));
        Failed { error, replayable }
    }
}

/// An HTTP/1.1 request, of any method (RFC 9110 §7.8), with `Connection: upgrade` and an
/// Upgrade field, outside error handling: an error route answers with the error, never with a
/// tunnel. Not to h2c, which RFC 9113 §3.1 retires: a tunnel to an origin that took it would
/// carry the client's HTTP/2 requests past the routes.
fn wants_upgrade(ex: &Exchange) -> bool {
    let fields = &ex.req.fields;
    ex.error.is_none()
        && ex.conn.proto == Proto::H1
        && ex.req.version == Version::Http11
        && fields.get(Known::Upgrade).is_some_and(|v| !v.is_empty())
        && !fields.values_known(Known::Upgrade).any(names_h2c)
        && fields.has_token(Known::Connection, b"upgrade")
}

/// Whether an Upgrade field lists h2c, one of its drafts (`h2c-14`) or a version of it (`h2c/2`).
fn names_h2c(upgrade: &[u8]) -> bool {
    upgrade
        .split(|&b| b == b',')
        .filter_map(|protocol| protocol.trim_ascii_start().first_chunk::<3>())
        .any(|start| start.eq_ignore_ascii_case(b"h2c"))
}

/// Framing of the request body as sent upstream: an h1 body keeps the client's framing (a
/// chunked body passes through with its chunk syntax), a body that arrives as data chunks is
/// chunked here unless its length is known.
fn up_framing(body: &RequestBody<'_>) -> OutFraming {
    match body {
        RequestBody::Empty => OutFraming::None,
        RequestBody::H1(body) => match body.state.track.framing() {
            codec::Framing::Length(n) => OutFraming::Length(n),
            codec::Framing::Chunked => OutFraming::ChunkedPassthrough,
            codec::Framing::None | codec::Framing::UntilClose => OutFraming::None,
        },
        body => body.len().map_or(OutFraming::Chunked, OutFraming::Length),
    }
}

/// Dials origin `id` of `upstreams` within `timeout`: resolve (core cache, `getaddrinfo` on
/// the blocking pool on a miss), TCP connect with TCP_NODELAY, TLS handshake when the origin
/// has TLS (sessions resume through the client config's cache). When the process is out of file
/// descriptors, this core's idle connections give theirs up and the dial starts over. Takes the
/// table rather than the origin and its epoch: the dial future is part of every proxied
/// request's future, and one reference is smaller than three arguments.
pub(crate) async fn dial(
    core: &Core,
    upstreams: &Upstreams,
    id: OriginId,
    timeout: Duration,
) -> Result<Box<UpstreamConn>, ProxyError> {
    tokio::time::timeout(timeout, establish(core, upstreams, id))
        .await
        .map_err(|_| ProxyError::DialTimeout)?
}

/// A connection to origin `id` within `timeout`, when none is idle: a dialled one, or, with
/// every local port to the origin taken, one that another request returns.
async fn connection(
    core: &Core,
    upstreams: &Upstreams,
    id: OriginId,
    timeout: Duration,
) -> Result<Box<UpstreamConn>, ProxyError> {
    let connected = async {
        loop {
            // Boxed: few requests ever wait, and every one's future would hold the room.
            if core.upstreams.out_of_ports(id, upstreams.epoch)
                && let Some(conn) = Box::pin(core.upstreams.returned(id, upstreams.epoch)).await
            {
                return Ok(conn);
            }
            match establish(core, upstreams, id).await {
                Err(ProxyError::Dial(e))
                    if e.raw_os_error() == Some(libc::EADDRNOTAVAIL)
                        && core.upstreams.found_no_port(id, upstreams.epoch) => {}
                done => return done,
            }
        }
    };
    tokio::time::timeout(timeout, connected)
        .await
        .map_err(|_| ProxyError::DialTimeout)?
}

async fn establish(
    core: &Core,
    upstreams: &Upstreams,
    id: OriginId,
) -> Result<Box<UpstreamConn>, ProxyError> {
    let io = loop {
        match connect(core, upstreams, id).await {
            Err(ProxyError::Dial(e)) if out_of_resources(&e) && core.upstreams.shed() => {}
            done => break done?,
        }
    };
    Ok(Box::new(UpstreamConn {
        io,
        buf: BytesMut::new(),
        origin: id,
        epoch: upstreams.epoch,
        busy: None,
        idle_since: Instant::now(),
        reused: false,
        _open: core.upstreams.open(id, upstreams.epoch),
        watch: Deadline::default(),
    }))
}

async fn connect(
    core: &Core,
    upstreams: &Upstreams,
    id: OriginId,
) -> Result<UpstreamIo, ProxyError> {
    let up = &upstreams.origin(id).spec;
    let (sock, addr) = match up.addr {
        OriginAddr::Ip(addr) => (Socket::connect(addr).await.map_err(ProxyError::Dial)?, addr),
        OriginAddr::Name => connect_named(core, upstreams, id).await?,
    };
    let Some(tls) = &up.tls else {
        return Ok(UpstreamIo::Plain(Transport::Plain(sock)));
    };
    let name = match &tls.server_name {
        Some(name) => ServerName::try_from(name.to_string())
            .map_err(|e| ProxyError::Tls(io::Error::other(e)))?,
        None => ServerName::IpAddress(addr.ip().into()),
    };
    let config = core.upstreams.client_tls(tls.verify);
    let stream = tls::ClientStream::connect(sock, config, name)
        .await
        .map_err(ProxyError::Tls)?;
    Ok(UpstreamIo::Tls(Box::new(stream)))
}

/// Connects to the first address of the origin's name that takes the connection, and keeps
/// that address first for the next dial.
async fn connect_named(
    core: &Core,
    upstreams: &Upstreams,
    id: OriginId,
) -> Result<(Socket, SocketAddr), ProxyError> {
    let (up, epoch) = (&upstreams.origin(id).spec, upstreams.epoch);
    let addrs = match core.upstreams.resolved(id, epoch) {
        Some(addrs) => addrs,
        None => {
            let target = (up.host.to_string(), up.port);
            let resolved =
                tokio::task::spawn_blocking(move || target.to_socket_addrs().map(Vec::from_iter))
                    .await
                    .map_err(|e| ProxyError::Dial(io::Error::other(e)))?
                    .map_err(ProxyError::Dial)?;
            SmallVec::from_vec(resolved)
        }
    };
    let mut last = io::Error::from(io::ErrorKind::NotFound);
    for (i, &addr) in addrs.iter().enumerate() {
        match Socket::connect(addr).await {
            Ok(sock) => {
                let mut addrs = addrs.clone();
                addrs.swap(0, i);
                core.upstreams.remember(id, epoch, Some(addrs));
                return Ok((sock, addr));
            }
            Err(e) => last = e,
        }
    }
    core.upstreams.remember(id, epoch, None);
    Err(ProxyError::Dial(last))
}

#[cfg(test)]
mod tests {
    use crate::runtime::testing::{
        connect, counted_section_after, free_addr, origin, plan_from, read_response, served,
    };
    use crate::runtime::{Generation, allowed_cpus, spawn_workers, stop};
    use std::io::{Read, Write};
    use std::net::{SocketAddr, TcpListener};
    use std::sync::Arc;
    use std::time::Instant;

    fn proxied(origin: SocketAddr, listen: SocketAddr) -> Arc<Generation> {
        let plan = plan_from(
            1,
            &serde_json::json!({
                "version": 1,
                "listen": { "http": [listen], "https": [] },
                "sites": [{
                    "name": "proxied",
                    "hosts": ["*"],
                    "headers": { "X-Frame-Options": "DENY", "Server": null },
                    "routes": [{ "proxy": {
                        "to": format!("http://{origin}"),
                        "headers": { "X-Real-IP": "{remote_host}" },
                        "timeouts": { "responseHeader": "15s" },
                    } }],
                }],
            }),
        );
        Arc::new(Generation::standalone(plan, None, Arc::default()))
    }

    const REQUEST: &[u8] = b"GET /api/items?limit=20 HTTP/1.1\r\n\
        Host: app.example.com\r\n\
        User-Agent: Mozilla/5.0 (X11; Linux x86_64) Gecko/20100101 Firefox/131.0\r\n\
        Accept: application/json\r\n\
        Accept-Encoding: gzip, br\r\n\
        Cookie: session=0123456789abcdef; theme=dark\r\n\
        CF-Connecting-IP: 203.0.113.7\r\n\
        X-Forwarded-For: 203.0.113.7\r\n\
        \r\n";

    #[test]
    fn zero_allocations_per_proxied_request_after_warm_up() {
        const RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\n\
            Content-Type: application/json\r\n\
            Content-Length: 27\r\n\
            Cache-Control: no-store\r\n\
            Server: origin\r\n\
            \r\n\
            {\"items\":[1,2,3],\"next\":4}\n";
        let listen = free_addr();
        let generation = proxied(origin(RESPONSE), listen);
        let workers = spawn_workers(&[allowed_cpus()[0]], generation).unwrap();
        let mut conn = connect(listen);
        let mut request = || {
            conn.write_all(REQUEST).unwrap();
            let (head, body) = read_response(&mut conn).unwrap();
            assert!(head.starts_with("HTTP/1.1 200 OK\r\n"), "{head}");
            assert!(head.contains("\r\nx-frame-options: DENY\r\n"), "{head}");
            assert!(!head.contains("server:"), "{head}");
            assert_eq!(body, b"{\"items\":[1,2,3],\"next\":4}\n");
        };
        for _ in 0..2_000 {
            request();
        }
        let counted = counted_section_after(&mut request);
        let before = served(listen.port(), 0).allocations;
        let requests = 20_000;
        for _ in 0..requests {
            request();
        }
        let after = served(listen.port(), 0).allocations;
        drop(counted);
        stop(workers, Instant::now());
        println!(
            "core thread allocations over {requests} proxied keep-alive requests: {}",
            after - before
        );
        assert_eq!(after - before, 0, "allocations on the core thread");
    }

    #[test]
    fn zero_allocations_per_request_through_a_two_origin_pool_after_warm_up() {
        const RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
        let (a, b) = (origin(RESPONSE), origin(RESPONSE));
        let listen = free_addr();
        let plan = plan_from(
            1,
            &serde_json::json!({
                "version": 1,
                "listen": { "http": [listen], "https": [] },
                "sites": [{ "name": "pooled", "hosts": ["*"], "routes": [{ "proxy": {
                    "to": [format!("http://{a}"), format!("http://{b}")],
                    "failStatuses": [503],
                } }] }],
            }),
        );
        assert!(matches!(
            plan.sites[0].routes.steps[0].action,
            crate::plan::Action::Answer(crate::plan::Terminal::Proxy(ref p), _)
                if matches!(p.to, crate::plan::Target::Pool(_))
        ));
        let generation = Arc::new(Generation::standalone(plan, None, Arc::default()));
        let workers = spawn_workers(&[allowed_cpus()[0]], generation).unwrap();
        let mut conn = connect(listen);
        let mut request = || {
            conn.write_all(REQUEST).unwrap();
            let (head, body) = read_response(&mut conn).unwrap();
            assert!(head.starts_with("HTTP/1.1 200 OK\r\n"), "{head}");
            assert_eq!(body, b"ok");
        };
        for _ in 0..2_000 {
            request();
        }
        let counted = counted_section_after(&mut request);
        let before = served(listen.port(), 0).allocations;
        let requests = 20_000;
        for _ in 0..requests {
            request();
        }
        let after = served(listen.port(), 0).allocations;
        drop(counted);
        stop(workers, Instant::now());
        assert_eq!(after - before, 0, "allocations on the core thread");
    }

    /// An origin that answers each request with an empty 204 and hands over its head.
    fn recording_origin() -> (SocketAddr, std::sync::mpsc::Receiver<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (seen, heads) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { return };
                let seen = seen.clone();
                std::thread::spawn(move || {
                    let mut buf = [0u8; 4096];
                    let mut pending = Vec::new();
                    loop {
                        match stream.read(&mut buf) {
                            Ok(0) | Err(_) => return,
                            Ok(n) => pending.extend_from_slice(&buf[..n]),
                        }
                        while let Some(end) = memchr::memmem::find(&pending, b"\r\n\r\n") {
                            let head: Vec<u8> = pending.drain(..end + 4).collect();
                            let _ = seen.send(String::from_utf8(head).unwrap());
                            if stream
                                .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
                                .is_err()
                            {
                                return;
                            }
                        }
                    }
                });
            }
        });
        (addr, heads)
    }

    #[test]
    fn forwarded_requests_name_the_gateway_in_via() {
        let (origin, heads) = recording_origin();
        let listen = free_addr();
        let workers = spawn_workers(&[allowed_cpus()[0]], proxied(origin, listen)).unwrap();
        let mut conn = connect(listen);
        let via = |head: &str| -> Vec<String> {
            head.lines()
                .filter_map(|l| l.split_once(':'))
                .filter(|(n, _)| n.eq_ignore_ascii_case("via"))
                .map(|(_, v)| v.trim().to_owned())
                .collect()
        };

        conn.write_all(b"GET / HTTP/1.1\r\nHost: a.example\r\n\r\n")
            .unwrap();
        let (head, _) = read_response(&mut conn).unwrap();
        assert!(head.starts_with("HTTP/1.1 204"), "{head}");
        assert!(via(&head).is_empty(), "responses carry no Via: {head}");
        assert_eq!(via(&heads.recv().unwrap()), ["1.1 upstreamer"]);

        conn.write_all(b"GET / HTTP/1.1\r\nHost: a.example\r\nVia: 1.1 cdn\r\n\r\n")
            .unwrap();
        read_response(&mut conn).unwrap();
        assert_eq!(
            via(&heads.recv().unwrap()),
            ["1.1 cdn", "1.1 upstreamer"],
            "the client's Via first, then this hop (RFC 9110 §7.6.3)"
        );

        let mut old = connect(listen);
        old.write_all(b"GET / HTTP/1.0\r\nHost: a.example\r\n\r\n")
            .unwrap();
        read_response(&mut old).unwrap();
        assert_eq!(
            via(&heads.recv().unwrap()),
            ["1.0 upstreamer"],
            "the protocol the client spoke"
        );
        stop(workers, Instant::now());
    }
}
