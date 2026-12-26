//! HTTP/3 downstream (RFC 9114) on the QUIC of [`crate::net::quic`]. Each core runs one endpoint
//! per QUIC listener on its own SO_REUSEPORT UDP socket (GSO/GRO through quinn-udp); `runtime`
//! accepts on it and hands every incoming connection to [`serve`]. The kernel's 4-tuple hash
//! keeps a connection's packets on one core as long as the client does not migrate.
//!
//! - [`quic`]: what the layer asks of QUIC, and the error codes it answers with.
//! - [`frame`]: frames off a stream, each bounded by the length it declares.
//! - [`conn`]: the connection: its control stream, the client's unidirectional streams and
//!   their rules.
//! - [`request`]: a request stream: the request's head, body and trailers, and the response.
//! - This module: the driver that runs each request through the pipeline.
//!
//! Same pipeline as h1/h2: each request stream decodes its head into an exchange, runs
//! `pipeline::handle`, and sends the response body as DATA, one chunk read per chunk written,
//! under QUIC flow control. Request bodies stream to the origin the same way.
//!
//! Drain: a connection sends GOAWAY, lets its open streams finish and their last bytes
//! arrive, then closes with H3_NO_ERROR. Reload swaps the endpoint's server config, so the
//! socket and every open connection stay.

mod conn;
mod frame;
mod quic;
mod request;

use super::InProgress;
use super::head::{Limits, Verdict};
use super::qpack;
use crate::body::{Body, RequestBody};
use crate::exchange::{ConnInfo, Exchange, Proto, Scheme};
use crate::interim::Interim;
use crate::log::debug;
use crate::msg::{Known, Method, ResponseHead, Status};
use crate::net::quic::{Connection as QuicConnection, Incoming};
use crate::pipeline::{self, Response};
use crate::plan::{ListenerKey, ServerParams};
use crate::proxy::timer::Deadline;
use crate::runtime::Core;
use crate::spare::Spare;
use bytes::Buf;
use quic::Code;
use request::{Broken, NoHead};
use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::sync::Arc;
use std::task::{Poll, Waker};
use tokio::sync::Notify;

type Connection = conn::Connection<QuicConnection>;
type Request = request::Request<QuicConnection>;
type Outgoing = request::Outgoing<QuicConnection>;

/// The receive half of an h3 request stream that carries a body, lent to the pipeline.
pub(crate) type H3Body<'a> = request::Body<'a, QuicConnection>;

/// QUIC transport settings for the plan's limits: `maxStreams` bounds the request streams a
/// client may have open at once and `keepAlive` is how long a connection without traffic stays
/// open.
pub(crate) fn transport(server: &ServerParams) -> Arc<quinn_proto::TransportConfig> {
    let mut transport = quinn_proto::TransportConfig::default();
    transport
        .max_concurrent_bidi_streams(server.max_streams.into())
        .max_idle_timeout(quinn_proto::IdleTimeout::try_from(server.keep_alive).ok())
        // Nothing reads a DATAGRAM frame (RFC 9221), so none is offered: quinn would
        // otherwise advertise max_datagram_frame_size and buffer what a client sends.
        .datagram_receive_buffer_size(None);
    Arc::new(transport)
}

/// Serves one QUIC connection from handshake to close.
pub(crate) async fn serve(core: Rc<Core>, incoming: Incoming, listener: ListenerKey) {
    let server = core.snapshot().plan.server.clone();
    let info = ConnInfo {
        remote: incoming.remote_address(),
        local_port: listener.addr.port(),
        scheme: Scheme::Https,
        proto: Proto::H3,
        listener,
    };
    let start = async {
        let quic = incoming.accept().await.map_err(|e| e.to_string())?;
        let conn = Connection::open(quic.clone(), server.max_head_bytes.into())
            .await
            .map_err(|_| "closed before its streams opened")?;
        Ok::<_, String>((quic, conn))
    };
    let (quic, mut conn) = match tokio::time::timeout(server.header_timeout, start).await {
        Ok(Ok(conn)) => conn,
        Ok(Err(e)) => return debug!("core {}: QUIC from {}: {e}", core.index, info.remote),
        Err(_) => {
            return debug!(
                "core {}: QUIC from {}: handshake timeout",
                core.index, info.remote
            );
        }
    };
    let streams = Rc::new(Streams::default());
    accept(&core, &quic, &mut conn, info, &streams).await;
}

/// Accepts request streams until the client or the idle timeout ends the connection, or until
/// a drain's GOAWAY has let the last open stream finish and its bytes arrive. Dropping the
/// connection afterwards closes it with H3_NO_ERROR.
async fn accept(
    core: &Rc<Core>,
    quic: &QuicConnection,
    conn: &mut Connection,
    info: ConnInfo,
    streams: &Rc<Streams>,
) {
    let drain = core.until_drain();
    let done = async {
        streams.finished().await;
        acknowledged(quic).await;
        quiet(quic).await;
    };
    tokio::pin!(drain, done);
    let mut draining = false;
    loop {
        tokio::select! {
            // In this order: the drain is seen however fast streams arrive.
            biased;
            () = &mut drain, if !draining => {
                draining = true;
                streams.draining.set(true);
                conn.goaway();
            }
            accepted = conn.accept() => match accepted {
                // A stream at or past the GOAWAY's id is not processed, so the client may
                // retry it on a new connection (RFC 9114 section 5.2).
                Some(mut request) if draining => {
                    request.recv.stop(Code::RequestRejected);
                    request.send.reset(Code::RequestRejected);
                }
                Some(request) => core.h3_runners.start(core, info, request, streams.open()),
                None => {
                    if let Some(code) = conn.fault() {
                        debug!("core {}: h3 from {}: closed for {code:?}", core.index, info.remote);
                    }
                    return;
                }
            },
            () = &mut done, if draining => return,
        }
    }
}

/// The tasks that run request streams. A task that finished one waits for the next, so
/// a request starts with a wake-up rather than a spawn, which allocates the task: a core
/// allocates none once it has run its busiest moment's streams at once. A trim ends the
/// tasks no stream took since the last one.
#[derive(Default)]
pub(crate) struct Runners {
    idle: RefCell<Spare<Rc<Runner>>>,
}

/// A stream for a runner task to run.
struct Job(ConnInfo, Request, OpenStream);

#[derive(Default)]
struct Runner {
    job: Cell<Option<Job>>,
    /// Set by a trim: the task ends instead of waiting for a job.
    ended: Cell<bool>,
    /// The task, while it waits for a job.
    waker: Cell<Option<Waker>>,
}

impl Runner {
    fn wake(&self) {
        if let Some(waker) = self.waker.take() {
            waker.wake();
        }
    }
}

impl Runners {
    fn start(&self, core: &Rc<Core>, info: ConnInfo, request: Request, open: OpenStream) {
        let job = Job(info, request, open);
        let idle = self.idle.borrow_mut().pop();
        if let Some(runner) = idle {
            runner.job.set(Some(job));
            return runner.wake();
        }
        let runner = Rc::new(Runner::default());
        runner.job.set(Some(job));
        tokio::task::spawn_local(run(core.clone(), runner));
    }

    /// Ends the tasks no stream took since the last trim. Returns how many.
    pub fn trim(&self) -> usize {
        let mut ended = Vec::new();
        let count = self
            .idle
            .borrow_mut()
            .trim_with(|runner| ended.push(runner));
        // Woken outside the borrow: a runner may end at once.
        for runner in ended {
            runner.ended.set(true);
            runner.wake();
        }
        count
    }
}

/// A runner task: each stream it is handed, until the end. The stream's own future runs in a
/// block the core reuses once the stream finishes, so the waiting task stays small.
async fn run(core: Rc<Core>, runner: Rc<Runner>) {
    loop {
        let job = std::future::poll_fn(|cx| match runner.job.take() {
            Some(job) => Poll::Ready(Some(job)),
            None if runner.ended.get() => Poll::Ready(None),
            None => {
                runner.waker.set(Some(cx.waker().clone()));
                Poll::Pending
            }
        })
        .await;
        let Some(Job(info, request, open)) = job else {
            return;
        };
        core.h3_requests
            .run(stream(&core, info, request, open))
            .await;
        core.h3_runners.idle.borrow_mut().push(runner.clone());
    }
}

/// Resolves once the client has acknowledged every response: closing a connection discards what
/// is still on its way. A path can carry nothing for a while, so what tells a client that has
/// gone from one that is behind is only that it stays silent for all of [`SILENCE`].
async fn acknowledged(quic: &QuicConnection) {
    let heard = || quic.stats().udp_rx.datagrams;
    let mut before = heard();
    while tokio::time::timeout(SILENCE, quic.delivered())
        .await
        .is_err()
    {
        let now = heard();
        if now == before {
            return;
        }
        before = now;
    }
}

/// How long a draining connection waits for a client it hears nothing from. Lost packets are
/// sent again at intervals that double, so a path that was dark for half of it still has time to
/// show that it is back.
const SILENCE: std::time::Duration = std::time::Duration::from_secs(3);

/// Resolves once the connection has sent no stream data and no probe for a quiet window,
/// which is how long the client's acknowledgement of the last packet can take. That gives the
/// GOAWAY the time to arrive before the connection closes: it is on a stream without an end,
/// so the connection's counters are all there is to watch.
async fn quiet(quic: &QuicConnection) {
    let sent = || {
        let frames = quic.stats().frame_tx;
        frames.stream + frames.ping
    };
    let mut before = sent();
    loop {
        tokio::time::sleep(quic.rtt() * 3 + QUIET_SLACK).await;
        let now = sent();
        if now == before {
            return;
        }
        before = now;
    }
}

/// Added to three round trips in [`quiet`]: the client's acknowledgement delay (25 ms by
/// default, RFC 9000 section 18.2) twice, plus timer slack.
const QUIET_SLACK: std::time::Duration = std::time::Duration::from_millis(60);

/// The request streams of one connection that are still running.
#[derive(Default)]
struct Streams {
    open: Cell<usize>,
    /// Only a draining connection waits for its streams, so only then does the last stream
    /// to end wake it (the signal takes a lock).
    draining: Cell<bool>,
    none_open: Notify,
}

impl Streams {
    fn open(self: &Rc<Self>) -> OpenStream {
        self.open.set(self.open.get() + 1);
        OpenStream(self.clone())
    }
    /// Resolves once no stream is open.
    async fn finished(&self) {
        while self.open.get() > 0 {
            self.none_open.notified().await;
        }
    }
}

/// Counts a stream as open until dropped.
struct OpenStream(Rc<Streams>);

impl Drop for OpenStream {
    fn drop(&mut self) {
        let left = self.0.open.get() - 1;
        self.0.open.set(left);
        if left == 0 && self.0.draining.get() {
            self.0.none_open.notify_one();
        }
    }
}

/// One request, dropped where it stands once the client gives the stream up: an origin that
/// has nothing to say for a while would keep its connection for a client that is gone.
async fn stream(core: &Core, info: ConnInfo, request: Request, open: OpenStream) {
    let given_up = request.send.given_up();
    tokio::select! {
        biased;
        () = answer(core, info, request, open) => {}
        () = given_up => debug!("core {}: h3 stream given up by {}", core.index, info.remote),
    }
}

/// Reads a request's head, runs the pipeline, and sends the response.
async fn answer(core: &Core, info: ConnInfo, request: Request, _open: OpenStream) {
    // Once per request, as on h1: a reload applies to the next request of every connection.
    let snap = core.snapshot();
    let server = &snap.plan.server;
    let mut progress = InProgress {
        core,
        snap: &snap,
        ex: Some(core.exchanges.take(info, snap.plan.var_count)),
        answered: None,
        sent: 0,
    };
    let Some(ex) = progress.ex.as_deref_mut() else {
        return;
    };
    let Request { mut recv, mut send } = request;
    let limits = Limits {
        fields: server.max_header_fields.into(),
        size: server.max_head_bytes as usize,
    };
    // A head that has not arrived whole within the header timeout is answered 408, as h1
    // answers a slow head. h3 lets the response come before the request is complete (RFC
    // 9114 section 4.1), so only the stream ends, where h1 and h2 have to give up the
    // connection.
    let mut late = Deadline::default();
    let head = recv.head(&mut ex.req, limits);
    let verdict = match within(&mut late, server.header_timeout, head).await {
        Some(Ok(verdict)) => verdict,
        None => Verdict::Respond(Status::new(408).expect("408 is a status code")),
        Some(Err(no_head)) => {
            // RFC 9114 section 4.1.1: a stream that ends short of a request.
            if no_head == NoHead::Incomplete {
                send.reset(Code::RequestIncomplete);
            }
            return;
        }
    };
    // The response, or `None` for a malformed request, which is reset instead.
    let answered = match verdict {
        Verdict::Malformed => {
            recv.stop(Code::MessageError);
            None
        }
        Verdict::Respond(status) => {
            // Nothing more is read, so the receive half goes now with what it holds of the
            // head: a client that gives the stream no flow-control credit holds the response
            // back for as long as it keeps the connection.
            drop(recv);
            Some((pipeline::bare(ex, status), None))
        }
        Verdict::Run { length } => {
            // No flag on a head says it has no body: a DATA frame or the end of the stream
            // does. Either is awaited for the silence a request body is allowed on h1 and
            // h2, and a request that sends neither is answered 408 without being run.
            let started = within(&mut late, server.keep_alive, recv.body(length));
            let answered = match started.await {
                Some(Ok(body)) => {
                    let body = body.map_or(RequestBody::Empty, RequestBody::H3);
                    let interim = Interim::h3(H3Interim {
                        send: &mut send,
                        stall: server.keep_alive,
                    });
                    let mut resp = pipeline::Response::slot();
                    let log = pipeline::handle(core, &snap, ex, body, interim, &mut resp).await;
                    Some(Some((resp, log)))
                }
                Some(Err(Broken::Malformed)) => Some(None),
                Some(Err(broken)) => {
                    if broken == Broken::Gone {
                        send.reset(Code::RequestIncomplete);
                    }
                    return;
                }
                None => None,
            };
            match answered {
                Some(answered) => {
                    let answered = answered.filter(|_| !recv.is_malformed());
                    if answered.is_none() {
                        recv.stop(Code::MessageError);
                    }
                    answered
                }
                None => {
                    // As for a head answered at once, the receive half goes now.
                    drop(recv);
                    let status = Status::new(408).expect("408 is a status code");
                    Some((pipeline::bare(ex, status), None))
                }
            }
        }
    };
    let Some((resp, log)) = answered else {
        // RFC 9114 section 4.1.2: a malformed request is a stream error of type
        // H3_MESSAGE_ERROR, which ends both directions of the stream.
        send.reset(Code::MessageError);
        return;
    };
    #[cfg(test)]
    crate::runtime::testing::observe(core, &info);
    progress.answered = Some((log, resp.head.status));
    let stall = server.keep_alive;
    if let Err(e) = respond(core, &mut send, ex, resp, stall, &mut progress.sent).await {
        debug!("core {}: h3 response to {}: {e}", core.index, info.remote);
        send.reset(Code::InternalError);
    }
}

/// The send half of a request stream, for the interim responses that go ahead of its final
/// one.
pub(crate) struct H3Interim<'a> {
    send: &'a mut Outgoing,
    /// How long the stream may take none of a head, as in [`respond`].
    stall: std::time::Duration,
}

impl H3Interim<'_> {
    /// Sends `head` as a HEADERS frame of the stream (RFC 9114 section 4.1), once the client's
    /// flow control lets it. False when it did not go out: the stream is gone, the head is
    /// larger than the client's SETTINGS_MAX_FIELD_SECTION_SIZE, or the client took none of it
    /// within `stall`, which resets the stream: part of the frame may be out, and nothing can
    /// follow it.
    pub async fn send(&mut self, head: &ResponseHead) -> bool {
        let fields = |section: &mut qpack::Section<'_>| end_to_end(section, head, false);
        let sent = self.send.interim(head.status, fields);
        match within(&mut Deadline::default(), self.stall, sent).await {
            Some(sent) => sent.is_ok(),
            None => {
                self.send.reset(Code::InternalError);
                false
            }
        }
    }
}

/// Sends the response head, then the body chunk by chunk, then the end of the stream. `sent`
/// counts the body bytes handed to the stream. A chunk the stream does not take within `stall`
/// fails the response: a client that gives the stream no credit, and keeps the connection
/// from idling out, would otherwise hold the body and its origin connection for as long as it
/// liked.
async fn respond(
    core: &Core,
    send: &mut Outgoing,
    ex: &mut Exchange,
    resp: Response,
    stall: std::time::Duration,
    sent: &mut u64,
) -> Result<(), String> {
    let Response {
        head,
        mut body,
        upgrade: _,
        local,
    } = resp;
    let head_only = ex.req.method == Method::Head || !head.status.has_body();
    let length = if head_only {
        head_only_length(local, &head, &body)
    } else {
        body.len()
    };
    let fields = |section: &mut qpack::Section<'_>| {
        // A response made here is dated here, whatever Date its head carries.
        end_to_end(section, &head, local);
        if let Some(length) = length {
            let mut digits = [0u8; 20];
            let mut at = digits.len();
            let mut left = length;
            loop {
                at -= 1;
                digits[at] = b'0' + (left % 10) as u8;
                left /= 10;
                if left == 0 {
                    break;
                }
            }
            section.field(b"content-length", &digits[at..]);
        }
        if local {
            section.field(b"date", &*core.clock.http_date.borrow());
        }
    };
    const STALLED: &str = "the client took nothing for the keep-alive timeout";
    let mut stalled = Deadline::default();
    // A response without a body is followed by no DATA, whatever length its head states.
    let framed = if head_only { Some(0) } else { length };
    // The first read may already hold body bytes. With a declared length the
    // DATA header covers them and the rest of the body, so copy them straight
    // into the buffer that will hold the head. Never wait for more here.
    let buffered = match &mut body {
        Body::Upstream(upstream) if framed.is_some_and(|len| len > 0) => {
            let n = upstream
                .track
                .scan(&upstream.conn.buf)
                .expect("a body with a declared length has no chunk syntax");
            &upstream.conn.buf[..n]
        }
        _ => &[],
    };
    let rest = within(
        &mut stalled,
        stall,
        send.head(head.status, fields, framed, buffered),
    )
    .await
    .ok_or(STALLED)?
    .map_err(|e| e.to_string())?;
    ex.recycle(head);
    if !rest.is_empty() {
        within(&mut stalled, stall, send.data(rest))
            .await
            .ok_or(STALLED)?
            .map_err(|e| e.to_string())?;
    }
    let n = buffered.len();
    *sent += n as u64;
    if let Body::Upstream(upstream) = &mut body {
        upstream.conn.buf.advance(n);
    }
    if framed == Some(n as u64) {
        if let Body::Upstream(upstream) = body {
            upstream.finish(core);
        }
    } else {
        // quinn holds what it is given until the client acknowledges it.
        let mut own = None;
        while let Some(chunk) = body
            .next_kept_chunk(core, &mut own)
            .await
            .map_err(|e| e.to_string())?
        {
            let len = chunk.len() as u64;
            within(&mut stalled, stall, send.data(chunk))
                .await
                .ok_or(STALLED)?
                .map_err(|e| e.to_string())?;
            *sent += len;
        }
    }
    send.finish().map_err(|e| e.to_string())
}

/// Awaits `work` until `stalled` passes, armed `limit` from the moment `work` first does not
/// finish at once; `None` once it has passed. Work that finishes at once reads no clock. Work
/// that waits moves the deadline, a field write: the timer behind it is created by the first
/// wait and reused by the others.
async fn within<T>(
    stalled: &mut Deadline,
    limit: std::time::Duration,
    work: impl Future<Output = T>,
) -> Option<T> {
    let mut work = std::pin::pin!(work);
    let mut armed = false;
    std::future::poll_fn(|cx| {
        if let std::task::Poll::Ready(done) = work.as_mut().poll(cx) {
            return std::task::Poll::Ready(Some(done));
        }
        if !armed {
            stalled.set(Some(limit));
            armed = true;
        }
        stalled.poll_expired(cx).map(|()| None)
    })
    .await
}

/// Adds a response head's fields but those for one hop, Content-Length, which the stream's
/// framing replaces (the driver states the body's length when it is known), and with `dated`
/// the head's own Date, which the caller sends instead.
fn end_to_end(section: &mut qpack::Section<'_>, head: &ResponseHead, dated: bool) {
    for (name, value, tag) in head.fields.live() {
        match tag {
            Known::ContentLength => {}
            Known::Date if dated => {}
            tag if tag.hop_by_hop() => {}
            _ => section.field(name, value),
        }
    }
}

/// The Content-Length of a response that carries no body (HEAD, 204, 304): the length the
/// body would have. A local body has it; a proxied response keeps what the origin declared.
fn head_only_length(local: bool, head: &ResponseHead, body: &Body) -> Option<u64> {
    if local {
        return body.len();
    }
    head.fields
        .get(Known::ContentLength)
        .and_then(|v| std::str::from_utf8(v).ok()?.parse().ok())
}

/// Entry point for the fuzz target; not part of the API.
#[cfg(any(test, feature = "internals"))]
pub mod harness;

#[cfg(test)]
mod tests {
    use crate::exchange::{ConnInfo, Exchange, Proto, Scheme};
    use crate::msg::{Known, Status};
    use crate::pipeline;
    use crate::plan::{ListenerKind, Plan};
    use crate::runtime::testing::{plan_from, served};
    use crate::runtime::{Generation, TlsState, allowed_cpus, spawn_workers, stop};
    use crate::tls::{self, TicketKeys};
    use bytes::{Buf, Bytes};
    use std::net::SocketAddr;
    use std::sync::Arc;
    use std::time::Instant;

    /// A plan with one TLS site on `addr` (TCP and, with `http3`, UDP) that answers
    /// `hello`, and its certificates: a self-signed one, since the files do not exist.
    fn generation(addr: SocketAddr, http3: bool) -> Arc<Generation> {
        site(
            addr,
            http3,
            serde_json::json!({ "respond": { "body": "hello" } }),
        )
    }

    /// Like [`generation`], with the site's one route `route`.
    fn site(addr: SocketAddr, http3: bool, route: serde_json::Value) -> Arc<Generation> {
        let plan = plan_from(
            1,
            &serde_json::json!({
                "version": 1,
                "listen": { "http": [], "https": [] },
                "sites": [{
                    "name": "h3",
                    "hosts": ["h3.test"],
                    "listen": [addr],
                    "tls": {
                        "cert": "/nonexistent/h3.crt",
                        "key": "/nonexistent/h3.key",
                        "redirectHttp": false,
                        "http3": http3,
                    },
                    "routes": [route],
                }],
            }),
        );
        let certs = Arc::new(tls::load(&plan.certs, None).0);
        let tls = TlsState {
            certs,
            tickets: Arc::new(TicketKeys::generate(3600)),
        };
        Arc::new(Generation::standalone(plan, Some(tls), Arc::default()))
    }

    /// A response head passes on its end-to-end fields: none for one hop, no Content-Length,
    /// no removed field, and no Date when the driver dates the response.
    #[test]
    fn a_response_head_passes_on_its_end_to_end_fields() {
        let mut head = crate::msg::ResponseHead::new(Status::NOT_FOUND);
        head.fields.push(b"Content-Type", b"text/html");
        head.fields.push(b"Connection", b"close");
        head.fields.push(b"Keep-Alive", b"timeout=5");
        head.fields.push(b"Transfer-Encoding", b"chunked");
        head.fields.push(b"Content-Length", b"10");
        head.fields.push(b"Set-Cookie", b"a=1");
        head.fields.push(b"Date", b"Thu, 10 Dec 2026 21:00:00 GMT");
        head.fields.push(b"Set-Cookie", b"b=2");
        head.fields.push(b"X-Removed", b"x");
        let removed = crate::msg::HeaderName::new("x-removed").unwrap();
        head.fields.remove(&removed);
        let sent = |dated| {
            let mut section = Vec::new();
            super::qpack::section(&mut section, head.status, |section| {
                super::end_to_end(section, &head, dated);
            });
            let fields = super::qpack::decoded(&section).into_iter();
            fields
                .map(|(name, value)| {
                    let field = [name, value].map(|bytes| String::from_utf8(bytes).unwrap());
                    field.join(": ")
                })
                .collect::<Vec<_>>()
        };
        assert_eq!(
            sent(false),
            [
                ":status: 404",
                "content-type: text/html",
                "set-cookie: a=1",
                "date: Thu, 10 Dec 2026 21:00:00 GMT",
                "set-cookie: b=2",
            ]
        );
        assert_eq!(
            sent(true),
            [
                ":status: 404",
                "content-type: text/html",
                "set-cookie: a=1",
                "set-cookie: b=2",
            ]
        );
    }

    /// A free port for both TCP and UDP on loopback.
    fn free_addr() -> SocketAddr {
        loop {
            let addr = crate::runtime::testing::free_addr();
            if std::net::UdpSocket::bind(addr).is_ok() {
                return addr;
            }
        }
    }

    /// An h3 client connection from a UDP socket of its own.
    struct Client {
        send: h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
        endpoint: quinn::Endpoint,
    }

    impl Client {
        async fn connect(addr: SocketAddr) -> Client {
            let mut crypto = (*tls::client_config(false)).clone();
            crypto.alpn_protocols = vec![b"h3".to_vec()];
            let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(crypto).unwrap();
            let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
            endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(crypto)));
            let quic = endpoint.connect(addr, "h3.test").unwrap().await.unwrap();
            let (mut driver, send) = h3::client::new(h3_quinn::Connection::new(quic))
                .await
                .unwrap();
            tokio::spawn(async move { std::future::poll_fn(|cx| driver.poll_close(cx)).await });
            Client { send, endpoint }
        }

        /// Closes the connection, and waits until the server has its CONNECTION_CLOSE.
        async fn close(self) {
            self.endpoint.close(0u32.into(), b"");
            self.endpoint.wait_idle().await;
        }

        async fn get(&mut self) -> (u16, Vec<u8>) {
            let request = http::Request::get("https://h3.test/").body(()).unwrap();
            let mut stream = self.send.send_request(request).await.unwrap();
            stream.finish().await.unwrap();
            let response = stream.recv_response().await.unwrap();
            let mut body = Vec::new();
            while let Some(mut data) = stream.recv_data().await.unwrap() {
                body.extend_from_slice(&data.copy_to_bytes(data.remaining()));
            }
            (response.status().as_u16(), body)
        }
    }

    fn client_runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
    }

    #[test]
    fn connections_spread_over_cores() {
        let cores: Vec<usize> = allowed_cpus().into_iter().take(4).collect();
        let addr = free_addr();
        let workers = spawn_workers(&cores, generation(addr, true)).unwrap();
        let connections = 64;
        client_runtime().block_on(async {
            for _ in 0..connections {
                let mut client = Client::connect(addr).await;
                assert_eq!(client.get().await, (200, b"hello".to_vec()));
            }
        });
        stop(workers, Instant::now());
        let per_core: Vec<u64> = (0..cores.len())
            .map(|core| served(addr.port(), core).requests)
            .collect();
        println!(
            "h3 connections per core over {} cores: {per_core:?}",
            cores.len()
        );
        assert_eq!(per_core.iter().sum::<u64>(), connections);
        if cfg!(any(target_os = "linux", target_os = "epitaph")) {
            assert!(
                per_core.iter().all(|&n| n > 0),
                "the kernel spreads QUIC connections over every core: {per_core:?}"
            );
        }
    }

    #[test]
    fn allocations_per_request_on_the_core() {
        let addr = free_addr();
        let workers = spawn_workers(&[allowed_cpus()[0]], generation(addr, true)).unwrap();
        let requests = 2_000;
        let (before, after) = client_runtime().block_on(async {
            let mut client = Client::connect(addr).await;
            for _ in 0..500 {
                client.get().await;
            }
            let before = served(addr.port(), 0).allocations;
            for _ in 0..requests {
                assert_eq!(client.get().await.0, 200);
            }
            (before, served(addr.port(), 0).allocations)
        });
        stop(workers, Instant::now());
        let per_request = (after - before) as f64 / f64::from(requests);
        println!(
            "core thread allocations per h3 request (driver and quinn included): {per_request:.1}"
        );
        assert!(
            per_request < 200.0,
            "allocations per h3 request: {per_request:.1}"
        );
    }

    /// The bytes the core allocates for a proxied response are a few times its length, not
    /// a buffer of the origin connection's pool each.
    #[test]
    fn a_proxied_response_allocates_its_length_and_no_buffer() {
        const RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 1024\r\n\r\n";
        static BODY: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
        let response = BODY.get_or_init(|| [RESPONSE, &[b'x'; 1024]].concat());
        let origin = crate::runtime::testing::origin(response);
        let addr = free_addr();
        let route = serde_json::json!({ "proxy": format!("http://{origin}") });
        let workers = spawn_workers(&[allowed_cpus()[0]], site(addr, true, route)).unwrap();
        let requests = 1_000;
        let (before, after) = client_runtime().block_on(async {
            let mut client = Client::connect(addr).await;
            for _ in 0..200 {
                client.get().await;
            }
            let before = served(addr.port(), 0).allocated_bytes;
            for _ in 0..requests {
                let (status, body) = client.get().await;
                assert_eq!((status, body.len()), (200, 1024));
            }
            (before, served(addr.port(), 0).allocated_bytes)
        });
        stop(workers, Instant::now());
        let per_request = (after - before) / requests;
        println!("core thread bytes allocated per proxied h3 request of 1 KiB: {per_request}");
        assert!(
            per_request < 8 << 10,
            "{per_request} bytes allocated per proxied h3 response of 1 KiB"
        );
    }

    /// A proxied body of 1 MiB goes to quinn in buffers lent from the core's lending pool,
    /// which come back as the client acknowledges them: the core allocates a fraction of the
    /// body per response, not a copy of it or a buffer per chunk, and once the connection is
    /// gone no buffer is still lent. The same holds for a chunked body, whose chunk syntax
    /// left after a lent piece moves to the next buffer.
    #[test]
    fn a_long_proxied_body_is_lent_and_every_buffer_comes_back() {
        const LEN: usize = 1 << 20;
        static DECLARED: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
        static CHUNKED: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
        let declared = DECLARED.get_or_init(|| {
            let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {LEN}\r\n\r\n");
            [head.as_bytes(), &vec![b'x'; LEN]].concat()
        });
        let chunked = CHUNKED.get_or_init(|| {
            let mut response = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
            // Chunks of 100,000 bytes and the rest, so chunk lines land anywhere in a read.
            let mut left = LEN;
            while left > 0 {
                let n = left.min(100_000);
                response.extend_from_slice(format!("{n:x}\r\n").as_bytes());
                response.extend_from_slice(&vec![b'x'; n]);
                response.extend_from_slice(b"\r\n");
                left -= n;
            }
            response.extend_from_slice(b"0\r\n\r\n");
            response
        });
        for (framing, response) in [("declared", declared), ("chunked", chunked)] {
            lent_and_given_back(framing, response, LEN);
        }
    }

    fn lent_and_given_back(framing: &str, response: &'static [u8], len: usize) {
        let origin = crate::runtime::testing::origin(response);
        let addr = free_addr();
        let route = serde_json::json!({ "proxy": format!("http://{origin}") });
        let workers = spawn_workers(&[allowed_cpus()[0]], site(addr, true, route)).unwrap();
        let requests = 20;
        let (before, after, lent) = client_runtime().block_on(async {
            let mut client = Client::connect(addr).await;
            for _ in 0..5 {
                client.get().await;
            }
            let before = served(addr.port(), 0);
            for _ in 0..requests {
                let (status, body) = client.get().await;
                assert_eq!((status, body.len()), (200, len), "{framing}");
                assert!(body.iter().all(|&b| b == b'x'), "{framing}");
            }
            let after = served(addr.port(), 0);
            client.close().await;
            // Each request on a new connection records what the core has lent by then.
            let mut client = Client::connect(addr).await;
            let deadline = Instant::now() + std::time::Duration::from_secs(10);
            loop {
                client.get().await;
                let lent = served(addr.port(), 0).lent;
                if lent == 0 || Instant::now() > deadline {
                    break (before, after, lent);
                }
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
        });
        stop(workers, Instant::now());
        let allocations = (after.allocations - before.allocations) / requests;
        let bytes = (after.allocated_bytes - before.allocated_bytes) / requests;
        println!(
            "core thread per proxied h3 response of 1 MiB, {framing}: {allocations} allocations, \
             {bytes} bytes"
        );
        assert!(
            bytes < len as u64 / 4,
            "{framing}: {bytes} bytes allocated per proxied h3 response of 1 MiB"
        );
        assert_eq!(
            lent, 0,
            "{framing}: buffers still lent once the connection is gone"
        );
    }

    fn exchange(plan: &Plan, proto: Proto) -> Exchange {
        let listener = plan
            .listeners
            .iter()
            .find(|l| {
                (l.key.kind == ListenerKind::Quic) == (proto == Proto::H3)
                    && l.key.kind != ListenerKind::Http
            })
            .unwrap()
            .key;
        let conn = ConnInfo {
            remote: "192.0.2.1:5000".parse().unwrap(),
            local_port: listener.addr.port(),
            scheme: Scheme::Https,
            proto,
            listener,
        };
        Exchange::new(conn, plan.var_count)
    }

    #[test]
    fn alt_svc_advertises_h3_on_h1_and_h2_responses_of_http3_sites() {
        let addr: SocketAddr = "127.0.0.1:8443".parse().unwrap();
        let alt_svc = |http3: bool, proto: Proto| {
            let generation = generation(addr, http3);
            let plan = &generation.plan;
            let mut ex = exchange(plan, proto);
            let mut resp = pipeline::bare(&mut ex, Status::OK);
            pipeline::finalize(&plan.sites[0], &mut ex, &mut resp);
            resp.head.fields.get(Known::AltSvc).map(<[u8]>::to_vec)
        };
        let advertised = Some(br#"h3=":8443"; ma=86400"#.to_vec());
        assert_eq!(alt_svc(true, Proto::H1), advertised, "h1 over TLS");
        assert_eq!(alt_svc(true, Proto::H2), advertised, "h2");
        assert_eq!(alt_svc(true, Proto::H3), None, "not on h3 itself");
        assert_eq!(alt_svc(false, Proto::H1), None, "a site with http3 off");
    }
}
