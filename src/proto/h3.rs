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
use crate::proxy::http2::alongside;
use crate::proxy::timer::Deadline;
use crate::runtime::{ConnGuard, Core};
use crate::spare::Spare;
use bytes::Buf;
use quic::Code;
use request::{Broken, NoHead};
use std::cell::{Cell, RefCell};
use std::future::poll_fn;
use std::pin::Pin;
use std::rc::Rc;
use std::sync::Arc;
use std::task::{Poll, Waker};
use tokio::sync::Notify;

type Connection = conn::Connection<QuicConnection>;
type Request = request::Request<QuicConnection>;
type Outgoing = request::Outgoing<QuicConnection>;

pub(crate) type H3Body<'a> = request::Body<'a, QuicConnection>;

/// The request streams a client may open at once until it has used half of them. RFC 9114 section
/// 6.1 asks for at least 100, and quinn keeps an entry for every stream a client may open.
const FIRST_STREAMS: u32 = 100;

/// HTTP/3 has three streams of this kind: control and QPACK's two. The others are there for those
/// that a client opens to see that unknown ones are ignored (section 6.2.3).
const UNIDIRECTIONAL_STREAMS: u32 = 8;

/// The bytes a connection may send before the first acknowledgement: 32 datagrams, as quic-go and
/// QUICHE allow. RFC 9002 section 7.2 recommends ten, and the median page then takes a round
/// trip more.
const FIRST_WINDOW: u64 = 32 * 1200;

/// The request bodies a connection may have waiting for their origins, as over HTTP/2. quinn sets
/// no bound of its own past the 1.25 MB of each stream.
const UPLOADS: u32 = 4 << 20;

pub(crate) fn transport(server: &ServerParams) -> Arc<quinn_proto::TransportConfig> {
    let mut congestion = quinn_proto::congestion::CubicConfig::default();
    congestion.initial_window(FIRST_WINDOW);
    let mut transport = quinn_proto::TransportConfig::default();
    transport
        .congestion_controller_factory(Arc::new(congestion))
        .max_concurrent_bidi_streams(server.max_h3_streams.min(FIRST_STREAMS).into())
        .max_concurrent_uni_streams(UNIDIRECTIONAL_STREAMS.into())
        .receive_window(UPLOADS.into())
        .max_idle_timeout(quinn_proto::IdleTimeout::try_from(server.keep_alive).ok())
        // Nothing reads a DATAGRAM frame (RFC 9221), so none is offered: quinn would
        // otherwise advertise max_datagram_frame_size and buffer what a client sends.
        .datagram_receive_buffer_size(None);
    Arc::new(transport)
}

/// Serves a connection. What only its start and its end need has a block of its own, so that the
/// future of a connection that waits stays small.
pub(crate) fn serve(
    core: Rc<Core>,
    incoming: Incoming,
    listener: ListenerKey,
    guard: ConnGuard,
) -> impl Future<Output = ()> {
    let server = core.snapshot().plan.server.clone();
    let info = ConnInfo {
        remote: incoming.remote_address(),
        scheme: Scheme::Https,
        proto: Proto::H3,
        listener,
    };
    let max_field_section = server.max_head_bytes.into();
    let open = async move {
        let quic = incoming.accept().await.map_err(|e| e.to_string())?;
        Connection::open(quic, max_field_section)
            .await
            .map_err(|_| "closed before its streams opened".to_owned())
    };
    let open = Box::pin(tokio::time::timeout(server.header_timeout, open));
    async move {
        let _ = &guard;
        let opened = open.await.unwrap_or(Err("handshake timeout".to_owned()));
        let mut conn = match opened {
            Ok(conn) => conn,
            Err(e) => {
                debug!("core {}: QUIC from {}: {e}", core.index, info.remote);
                return;
            }
        };
        let streams = Rc::new(Streams::default());
        let max_streams = server.max_h3_streams;
        let mut widened = max_streams <= FIRST_STREAMS;
        let mut drain = std::pin::pin!(core.until_drain());
        let mut ending: Option<Pin<Box<dyn Future<Output = ()>>>> = None;
        loop {
            let next = poll_fn(|cx| {
                if ending.is_none() && drain.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(Next::Drain);
                }
                if let Poll::Ready(accepted) = conn.poll_accept(cx) {
                    return Poll::Ready(accepted.map_or(Next::Closed, Next::Request));
                }
                match &mut ending {
                    Some(ending) => ending.as_mut().poll(cx).map(|()| Next::Ended),
                    None => Poll::Pending,
                }
            });
            match next.await {
                Next::Drain => {
                    streams.draining.set(true);
                    conn.goaway();
                    let (streams, quic) = (streams.clone(), conn.quic().clone());
                    ending = Some(Box::pin(async move {
                        streams.finished().await;
                        acknowledged(&quic).await;
                        quiet(&quic).await;
                    }));
                }
                Next::Request(mut request) if ending.is_some() => {
                    request.recv.stop(Code::RequestRejected);
                    request.send.reset(Code::RequestRejected);
                }
                Next::Request(request) => {
                    core.h3_runners.start(&core, info, request, streams.open());
                    if !widened && streams.open.get() > FIRST_STREAMS as usize / 2 {
                        widened = true;
                        conn.quic().allow_requests(max_streams);
                    }
                }
                Next::Closed => {
                    if let Some(code) = conn.fault() {
                        debug!(
                            "core {}: h3 from {}: closed for {code:?}",
                            core.index, info.remote
                        );
                    }
                    return;
                }
                Next::Ended => return,
            }
        }
    }
}

#[expect(
    clippy::large_enum_variant,
    reason = "it lives for one step of the loop"
)]
enum Next {
    Request(Request),
    Drain,
    Closed,
    Ended,
}

#[derive(Default)]
pub(crate) struct Runners {
    idle: RefCell<Spare<Rc<Runner>>>,
}

struct Job(ConnInfo, Request, OpenStream);

#[derive(Default)]
struct Runner {
    job: Cell<Option<Job>>,
    ended: Cell<bool>,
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

    pub fn trim(&self) -> usize {
        let mut ended = Vec::new();
        let count = self
            .idle
            .borrow_mut()
            .trim_with(|runner| ended.push(runner));
        for runner in ended {
            runner.ended.set(true);
            runner.wake();
        }
        count
    }
}

async fn run(core: Rc<Core>, runner: Rc<Runner>) {
    loop {
        let job = poll_fn(|cx| match runner.job.take() {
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

/// Resolves once the client has acknowledged every response, because closing a connection discards
/// what is still on its way. A path can carry nothing for a while, so only silence for all of
/// [`SILENCE`] tells a client that has gone from one that is behind.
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

const SILENCE: std::time::Duration = std::time::Duration::from_secs(3);

/// Resolves once the connection has sent no stream data and no probe for a quiet window, which is
/// how long the client's acknowledgement of the last packet can take. That gives the GOAWAY time to
/// arrive before the connection closes. The GOAWAY is on a stream without an end, so the
/// connection's counters are all there is to watch.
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

#[derive(Default)]
struct Streams {
    open: Cell<usize>,
    draining: Cell<bool>,
    none_open: Notify,
}

impl Streams {
    fn open(self: &Rc<Self>) -> OpenStream {
        self.open.set(self.open.get() + 1);
        OpenStream(self.clone())
    }
    async fn finished(&self) {
        while self.open.get() > 0 {
            self.none_open.notified().await;
        }
    }
}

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

async fn stream(core: &Core, info: ConnInfo, request: Request, open: OpenStream) {
    let given_up = request.send.given_up();
    tokio::select! {
        biased;
        () = answer(core, info, request, open) => {}
        () = given_up => debug!("core {}: h3 stream given up by {}", core.index, info.remote),
    }
}

async fn answer(core: &Core, info: ConnInfo, request: Request, _open: OpenStream) {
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
    let mut late = Deadline::default();
    let head = recv.head(&mut ex.req, limits);
    let verdict = match within(&mut late, server.header_timeout, head).await {
        Some(Ok(verdict)) => verdict,
        None => Verdict::Respond(Status::new(408).expect("408 is a status code")),
        Some(Err(no_head)) => {
            if no_head == NoHead::Incomplete {
                send.reset(Code::RequestIncomplete);
            }
            return;
        }
    };
    let answered = match verdict {
        Verdict::Malformed => {
            recv.stop(Code::MessageError);
            None
        }
        Verdict::Respond(status) => {
            drop(recv);
            Some((pipeline::bare(ex, status), None, None))
        }
        Verdict::Run { length } => {
            let grpc = ex.req.fields.get(Known::ContentType);
            let grpc = grpc.is_some_and(|value| value.starts_with(b"application/grpc"));
            let body = async {
                match grpc {
                    true => Ok(Some(recv.open(length))),
                    false => recv.body(length).await,
                }
            };
            let started = within(&mut late, server.keep_alive, body);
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
                Some(answered) => match answered.filter(|_| !recv.is_malformed()) {
                    Some((mut resp, log)) => {
                        let upload = resp.body.take_upload();
                        if upload.is_none() {
                            recv.done();
                        }
                        Some((resp, log, upload.map(|upload| (upload, recv))))
                    }
                    None => {
                        recv.stop(Code::MessageError);
                        None
                    }
                },
                None => {
                    drop(recv);
                    let status = Status::new(408).expect("408 is a status code");
                    Some((pipeline::bare(ex, status), None, None))
                }
            }
        }
    };
    let Some((resp, log, rest)) = answered else {
        send.reset(Code::MessageError);
        return;
    };
    #[cfg(test)]
    crate::runtime::testing::observe(core, &info);
    progress.answered = Some((log, resp.head.status));
    let stall = server.keep_alive;
    let mut code = Code::InternalError;
    let sent = match rest {
        None => respond(core, &mut send, ex, resp, stall, &mut progress.sent).await,
        Some((upload, mut recv)) => {
            let respond = respond(core, &mut send, ex, resp, stall, &mut progress.sent);
            let body = RequestBody::H3(recv.lend());
            let sent = Box::pin(alongside(upload, body, respond)).await;
            if recv.is_malformed() {
                code = Code::MessageError;
            }
            sent
        }
    };
    if let Err(e) = sent {
        debug!("core {}: h3 response to {}: {e}", core.index, info.remote);
        send.reset(code);
    }
}

pub(crate) struct H3Interim<'a> {
    send: &'a mut Outgoing,
    stall: std::time::Duration,
}

impl H3Interim<'_> {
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
        local,
        ..
    } = resp;
    let head_only = ex.req.method == Method::Head || !head.status.has_body();
    let length = if head_only {
        head_only_length(local, &head, &body)
    } else {
        body.len()
    };
    let fields = |section: &mut qpack::Section<'_>| {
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
            section.field(b"content-length", &digits[at..], false);
        }
        if local {
            section.field(b"date", &*core.clock.http_date.borrow(), false);
        }
    };
    const STALLED: &str = "the client took nothing for the keep-alive timeout";
    let mut stalled = Deadline::default();
    let framed = if head_only { Some(0) } else { length };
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
        if let Some(trailers) = body.take_trailers() {
            within(&mut stalled, stall, send.trailers(&trailers))
                .await
                .ok_or(STALLED)?
                .map_err(|e| e.to_string())?;
        }
    }
    send.finish().map_err(|e| e.to_string())
}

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

fn end_to_end(section: &mut qpack::Section<'_>, head: &ResponseHead, dated: bool) {
    for (name, value, tag, guarded) in head.fields.live_guarded() {
        match tag {
            Known::ContentLength => {}
            Known::Date if dated => {}
            tag if tag.hop_by_hop() => {}
            _ => section.field(name, value, guarded),
        }
    }
}

fn head_only_length(local: bool, head: &ResponseHead, body: &Body) -> Option<u64> {
    if local {
        return body.len();
    }
    head.fields
        .get(Known::ContentLength)
        .and_then(|v| std::str::from_utf8(v).ok()?.parse().ok())
}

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

    fn generation(addr: SocketAddr, http3: bool) -> Arc<Generation> {
        site(
            addr,
            http3,
            serde_json::json!({ "respond": { "body": "hello" } }),
        )
    }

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

    #[test]
    fn a_response_head_passes_on_its_end_to_end_fields() {
        let mut head = crate::msg::ResponseHead::new(Status::NOT_FOUND);
        head.fields.push(b"Content-Type", b"text/html");
        head.fields.push(b"Connection", b"close");
        head.fields.push(b"Keep-Alive", b"timeout=5");
        head.fields.push(b"Transfer-Encoding", b"chunked");
        head.fields.push(b"Content-Length", b"10");
        head.fields.push(b"Set-Cookie", b"a=1");
        head.fields.guard_last();
        head.fields.push(b"Date", b"Thu, 10 Dec 2026 21:00:00 GMT");
        head.fields.push(b"Set-Cookie", b"b=2");
        head.fields.push(b"X-Removed", b"x");
        let removed = crate::msg::HeaderName::new("x-removed").unwrap();
        head.fields.remove(&removed);
        let sent = |dated| {
            let mut section = Vec::new();
            super::qpack::section(&mut section, Some(head.status), |section| {
                super::end_to_end(section, &head, dated);
            });
            let mut fields = Vec::new();
            super::qpack::decode(&section, &mut Vec::new(), |name, value, guarded| {
                let field = [name, value].map(|bytes| std::str::from_utf8(bytes).unwrap());
                let end = if guarded { " (never indexed)" } else { "" };
                fields.push(field.join(": ") + end);
            })
            .unwrap();
            fields
        };
        assert_eq!(
            sent(false),
            [
                ":status: 404",
                "content-type: text/html",
                "set-cookie: a=1 (never indexed)",
                "date: Thu, 10 Dec 2026 21:00:00 GMT",
                "set-cookie: b=2",
            ]
        );
        assert_eq!(
            sent(true),
            [
                ":status: 404",
                "content-type: text/html",
                "set-cookie: a=1 (never indexed)",
                "set-cookie: b=2",
            ]
        );
    }

    fn free_addr() -> SocketAddr {
        loop {
            let addr = crate::runtime::testing::free_addr();
            if std::net::UdpSocket::bind(addr).is_ok() {
                return addr;
            }
        }
    }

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
