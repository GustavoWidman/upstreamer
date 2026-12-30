mod links;
mod trailers;

pub(crate) use links::Links;

use super::pool::Busy;
use super::timer::Deadline;
use super::{
    Attempts, MAX_RESPONSE_FIELDS, ProxyError, WATCH_CLIENT_AFTER, discard, pass_on, relay,
    up_framing, via,
};
use crate::body::{Allowance, Body, RequestBody, TooLarge};
use crate::exchange::Exchange;
use crate::interim::Interim;
use crate::msg::{Fields, Known, ResponseHead, Status};
use crate::pipeline::Response;
use crate::plan::{OriginId, ProbePlan, ProxyPlan};
use crate::proto::h1::client;
use crate::proto::h1::codec::OutFraming;
use crate::proto::h1::server::H1Body;
use crate::proto::h2::{Answer, Broken, Connection, Expect, OriginStream, put_line};
use crate::runtime::{Core, CoreSnapshot};
use crate::upstream::Upstreams;
use bytes::Bytes;
use std::cell::Cell;
use std::future::poll_fn;
use std::io::{self, Write};
use std::pin::pin;
use std::rc::Rc;
use std::task::{Context, Poll, ready};

pub(crate) struct Http2Body {
    stream: Rc<OriginStream>,
    left: Option<u64>,
    upload: Option<Box<Upload>>,
    _busy: Option<Busy>,
}

impl Http2Body {
    // Trailers may follow the last byte of a declared length.
    pub fn len(&self) -> Option<u64> {
        match self.stream.at_end() {
            true => Some(0),
            false => self.left.filter(|&left| left > 0),
        }
    }

    pub async fn next_chunk(&mut self) -> io::Result<Option<Bytes>> {
        let chunk = self.stream.data().await.map_err(broken_body)?;
        if let (Some(left), Some(chunk)) = (&mut self.left, &chunk) {
            *left -= chunk.len() as u64;
        }
        Ok(chunk)
    }

    pub fn take_trailers(&mut self) -> Option<Box<Fields>> {
        self.stream.take_trailers()
    }

    pub fn take_upload(&mut self) -> Option<Box<Upload>> {
        self.upload.take()
    }
}

fn broken_body(broken: Broken) -> io::Error {
    match broken {
        Broken::Malformed => io::ErrorKind::InvalidData.into(),
        Broken::Lost => io::ErrorKind::UnexpectedEof.into(),
        Broken::Unprocessed | Broken::Reset(_) => io::ErrorKind::ConnectionReset.into(),
    }
}

pub(crate) struct Upload {
    stream: Rc<OriginStream>,
    allowance: Allowance,
    snap: Rc<CoreSnapshot>,
    chunk: Bytes,
    begun: bool,
    rest: Rest,
}

enum Rest {
    Body,
    End(Option<Box<Fields>>),
    Over,
}

enum Halt {
    Client,
    TooLarge,
}

impl Upload {
    pub fn is_over(&self) -> bool {
        matches!(self.rest, Rest::Over)
    }

    pub fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        if !self.chunk.is_empty() && !ready!(self.stream.poll_send(cx, &mut self.chunk)) {
            self.chunk = Bytes::new();
            self.rest = Rest::Over;
        }
        if let Rest::End(trailers) = &self.rest {
            self.stream.finish(trailers.as_deref());
            self.rest = Rest::Over;
        }
        Poll::Ready(())
    }

    pub fn take(&mut self, chunk: Bytes) -> Result<(), TooLarge> {
        self.begun = true;
        self.allowance.data(&chunk)?;
        self.chunk = chunk;
        Ok(())
    }

    pub fn end(&mut self, trailers: Option<Box<Fields>>) {
        let admitted = |sent| trailers::admitted(&self.snap.plan, sent);
        self.rest = Rest::End(trailers.and_then(admitted));
    }

    pub fn cancel(&self) {
        self.stream.cancel();
    }

    async fn run(&mut self, body: &mut RequestBody<'_>) -> Result<(), Halt> {
        loop {
            poll_fn(|cx| self.poll_flush(cx)).await;
            if self.is_over() {
                return Ok(());
            }
            match body.next_chunk().await {
                Ok(Some(chunk)) => self.take(chunk).map_err(|TooLarge| Halt::TooLarge)?,
                Ok(None) => self.end(body.take_trailers()),
                Err(_) => return Err(Halt::Client),
            }
        }
    }
}

pub(crate) async fn alongside<T>(
    mut upload: Box<Upload>,
    mut body: RequestBody<'_>,
    respond: impl Future<Output = T>,
) -> T {
    let mut sending = pin!(async {
        if upload.run(&mut body).await.is_err() {
            upload.cancel();
        }
    });
    let mut respond = pin!(respond);
    let mut sent = false;
    poll_fn(|cx| {
        sent = sent || sending.as_mut().poll(cx).is_ready();
        respond.as_mut().poll(cx)
    })
    .await
}

pub(super) async fn forward(
    core: &Core,
    snap: &CoreSnapshot,
    plan: &ProxyPlan,
    ex: &mut Exchange,
    mut body: RequestBody<'_>,
    interim: &mut Interim<'_>,
    resp: &mut Response,
) -> Result<(), ProxyError> {
    let received = ex.req.fields.checkpoint();
    ex.req
        .fields
        .append_own(b"via", Known::Other, via(ex.req.version));
    client::edit_request(ex, plan);
    write_request_head(ex, up_framing(&body));
    ex.req.fields.rollback(received);
    let mut attempts = Attempts::new(plan.to);
    'origins: loop {
        let id = attempts.next(core, snap, ex)?;
        ex.origin = Some(id);
        let mut after = 0;
        let failed = loop {
            let tried = attempt(
                core, snap, plan, ex, &mut body, interim, resp, id, after, &attempts,
            );
            let failed = match tried.await {
                Ok(begun) => {
                    let replay = !begun && interim.sent() == 0 && ex.req.method.idempotent();
                    if !attempts.retry(core, snap, replay, id, Ok(resp)) {
                        return Ok(());
                    }
                    discard(core, ex, resp);
                    continue 'origins;
                }
                Err(failed) => failed,
            };
            ex.unanswered |= !matches!(
                failed.error,
                ProxyError::ClientGone | ProxyError::BodyTooLarge
            );
            match failed.link {
                Some(serial) if after == 0 && failed.replayable(ex, interim) => after = serial,
                _ => break failed,
            }
        };
        let replay = failed.replayable(ex, interim);
        if !attempts.retry(core, snap, replay, id, Err(&failed.error)) {
            return Err(failed.error);
        }
        attempts.keep(failed.error);
    }
}

struct Failed {
    error: ProxyError,
    begun: bool,
    unprocessed: bool,
    link: Option<u64>,
}

impl Failed {
    fn replayable(&self, ex: &Exchange, interim: &Interim<'_>) -> bool {
        !self.begun && interim.sent() == 0 && (self.unprocessed || ex.req.method.idempotent())
    }
}

enum End {
    Client(Halt),
    Origin(Result<(ResponseHead, Option<u64>), Broken>),
    Late,
}

#[expect(
    clippy::too_many_arguments,
    reason = "the request's pieces are borrowed separately"
)]
async fn attempt(
    core: &Core,
    snap: &CoreSnapshot,
    plan: &ProxyPlan,
    ex: &mut Exchange,
    body: &mut RequestBody<'_>,
    interim: &mut Interim<'_>,
    resp: &mut Response,
    id: OriginId,
    after: u64,
    attempts: &Attempts,
) -> Result<bool, Failed> {
    let up = &*snap.upstreams;
    let links = core.upstreams.links(id, up.epoch);
    let found = tokio::time::timeout(plan.dial_timeout, links.connection(core, up, id, after));
    let (conn, serial) = found
        .await
        .unwrap_or(Err(ProxyError::DialTimeout))
        .map_err(|error| Failed {
            error,
            begun: false,
            unprocessed: true,
            link: None,
        })?;
    let busy = match attempts {
        Attempts::Pool { .. } => core.upstreams.busy(id, up.epoch),
        Attempts::Origin(_) => None,
    };
    let reused = conn.is_used();
    let empty = body.replayable();
    let expect = Expect {
        max_head: snap.plan.server.max_head_bytes as usize,
        max_fields: MAX_RESPONSE_FIELDS.into(),
        early_hints: plan.early_hints && interim.takes(),
        head_only: ex.req.method == crate::msg::Method::Head,
    };
    let blank = ex.response_head(Status::OK);
    let https = up.origin(id).spec.tls.is_some();
    let stream = Rc::new(conn.open(https, &ex.out, empty, expect, blank));
    let mut upload = Box::new(Upload {
        stream: stream.clone(),
        allowance: Allowance::new(ex.pending.max_body, body),
        snap: snap.shared(),
        chunk: Bytes::new(),
        begun: false,
        rest: if empty { Rest::Over } else { Rest::Body },
    });

    let sent = Cell::new(None);
    let end = {
        let mut sending = pin!(async {
            match upload.run(body).await {
                Err(halt) => halt,
                Ok(()) => {
                    sent.set(Some(conn.heard()));
                    client_left(body).await
                }
            }
        });
        let mut answer = pin!(async {
            loop {
                match stream.head().await {
                    Ok(Answer::EarlyHints(hint)) => pass_on(snap, ex, interim, &hint).await,
                    Ok(Answer::Final { head, length }) => return Ok((head, length)),
                    Err(broken) => return Err(broken),
                }
            }
        });
        let mut late = Deadline::default();
        let mut timed = false;
        poll_fn(|cx| {
            if let Poll::Ready(halt) = sending.as_mut().poll(cx) {
                return Poll::Ready(End::Client(halt));
            }
            if let Poll::Ready(answer) = answer.as_mut().poll(cx) {
                return Poll::Ready(End::Origin(answer));
            }
            if sent.get().is_some() && !timed {
                timed = true;
                late.set(plan.response_header_timeout);
            }
            late.poll_expired(cx).map(|()| End::Late)
        })
        .await
    };

    let begun = upload.begun;
    let failed = |error| Failed {
        error,
        begun,
        unprocessed: false,
        link: None,
    };
    let (mut head, length) = match end {
        End::Origin(Ok(answer)) => answer,
        End::Origin(Err(broken)) => {
            return Err(Failed {
                unprocessed: broken == Broken::Unprocessed,
                link: (broken == Broken::Unprocessed || reused && broken == Broken::Lost)
                    .then_some(serial),
                ..failed(match broken {
                    Broken::Malformed => ProxyError::BadResponse,
                    broken => ProxyError::Upstream(broken_body(broken)),
                })
            });
        }
        End::Client(Halt::Client) => return Err(failed(ProxyError::ClientGone)),
        End::Client(Halt::TooLarge) => return Err(failed(ProxyError::BodyTooLarge)),
        End::Late => {
            if sent.get() == Some(conn.heard()) {
                conn.retire();
            }
            return Err(failed(ProxyError::ResponseHeaderTimeout));
        }
    };
    if head.fields.get(Known::Date).is_none() {
        let date = *core.clock.http_date.borrow();
        head.fields
            .append_own(Known::Date.name(), Known::Date, &date);
    }
    let upload = (!upload.is_over()).then_some(upload);
    *resp = Response {
        head,
        body: Body::Http2(Box::new(Http2Body {
            stream,
            left: length,
            upload,
            _busy: busy,
        })),
        upgrade: None,
        local: false,
        original: None,
    };
    Ok(begun)
}

async fn client_left(body: &mut RequestBody<'_>) -> Halt {
    match body {
        RequestBody::H1(H1Body { io, buf, state }) => {
            tokio::time::sleep(WATCH_CLIENT_AFTER).await;
            relay::closed(io, buf).await;
            state.failed = true;
            Halt::Client
        }
        _ => std::future::pending().await,
    }
}

// An HPACK encoder belongs to one connection, and the request may be tried on several.
fn write_request_head(ex: &mut Exchange, framing: OutFraming) {
    let (req, out) = (&ex.req, &mut ex.out);
    out.clear();
    let mut line = |name: &[u8], value: &[u8]| {
        put_line(out, name, req.guarded, |out| out.extend_from_slice(value));
    };
    line(b":method", req.method_bytes());
    let authority = req.fields.get(Known::Host).unwrap_or(req.host());
    if !authority.is_empty() {
        line(b":authority", authority);
    }
    put_line(out, b":path", req.guarded, |out| {
        req.write_upstream_target(out)
    });
    for (name, field, tag, guarded) in req.fields.live_guarded() {
        let own = matches!(tag, Known::Host | Known::ContentLength | Known::Expect);
        if !own && !tag.hop_by_hop() {
            put_line(out, name, guarded, |out| out.extend_from_slice(field));
        }
    }
    if req.fields.has_token(Known::Te, b"trailers") {
        put_line(out, b"te", false, |out| out.extend_from_slice(b"trailers"));
    }
    if let OutFraming::Length(length) = framing {
        put_line(out, b"content-length", false, |out| {
            write!(out, "{length}").expect("a Vec takes every write");
        });
    }
}

pub(crate) async fn probe(
    core: &Core,
    up: &Upstreams,
    id: OriginId,
    plan: &ProbePlan,
) -> Option<Status> {
    let link = links::alone(core, up, id).await.ok()?;
    let conn: &Rc<Connection> = &link;
    let expect = Expect {
        max_head: 16 * 1024,
        max_fields: 128,
        early_hints: false,
        head_only: false,
    };
    let https = up.origin(id).spec.tls.is_some();
    let blank = ResponseHead::new(Status::OK);
    let stream = conn.open(https, &plan.request, true, expect, blank);
    match stream.head().await {
        Ok(Answer::Final { head, .. }) => Some(head.status),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exchange::{ConnInfo, Proto, Scheme};
    use crate::msg::Version;
    use crate::plan::{ListenerKey, ListenerKind};
    use crate::proto::h2::lines;

    fn written(fields: &[(&str, &str)], framing: OutFraming) -> String {
        let conn = ConnInfo {
            remote: "192.0.2.1:5000".parse().unwrap(),
            scheme: Scheme::Http,
            proto: Proto::H1,
            listener: ListenerKey {
                addr: "0.0.0.0:80".parse().unwrap(),
                kind: ListenerKind::Http,
            },
        };
        let mut ex = Exchange::new(conn, 0);
        ex.req
            .set_line(b"POST", b"/page?a=1", Version::Http11)
            .unwrap();
        for (name, value) in fields {
            ex.req.push_field(name.as_bytes(), value.as_bytes());
        }
        write_request_head(&mut ex, framing);
        lines(&ex.out)
            .map(|(name, value, _)| format!("{}={}\n", name.escape_ascii(), value.escape_ascii()))
            .collect()
    }

    #[test]
    fn a_request_head_leaves_out_the_fields_for_one_hop() {
        let fields = [
            ("Host", "app.example"),
            ("Connection", "keep-alive, te"),
            ("Keep-Alive", "timeout=5"),
            ("Proxy-Connection", "keep-alive"),
            ("Transfer-Encoding", "chunked"),
            ("Upgrade", "websocket"),
            ("Expect", "100-continue"),
            ("TE", "gzip, trailers"),
            ("X-Kept", "yes"),
        ];
        assert_eq!(
            written(&fields, OutFraming::Chunked),
            ":method=POST\n:authority=app.example\n:path=/page?a=1\nx-kept=yes\nte=trailers\n"
        );
        assert_eq!(
            written(&[("Host", "a"), ("TE", "gzip")], OutFraming::Length(7)),
            ":method=POST\n:authority=a\n:path=/page?a=1\ncontent-length=7\n"
        );
    }
}
