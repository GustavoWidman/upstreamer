use crate::auth;
use crate::body::{Body, RequestBody};
use crate::cache;
use crate::encode::{self, Decision};
use crate::exchange::{ASpan, ErrorInfo, Exchange, Proto, Scheme};
use crate::files;
use crate::interim::Interim;
use crate::log::debug;
use crate::msg::{Fields, Known, Method, ResponseHead, Status};
use crate::observe::{self, Started};
use crate::plan::SitePlan;
use crate::proxy;
use crate::proxy::Upgrade;
use crate::route::{self, Effects, Outcome};
use crate::runtime::{Core, CoreSnapshot};
use bytes::BytesMut;
use smallvec::SmallVec;
use std::cell::RefCell;

pub(crate) struct Response {
    pub head: ResponseHead,
    pub body: Body,
    pub upgrade: Option<Upgrade>,
    pub local: bool,
    pub original: Option<cache::Original>,
}

impl Response {
    pub fn slot() -> Response {
        Response {
            head: ResponseHead::new(Status::OK),
            body: Body::Empty,
            upgrade: None,
            local: false,
            original: None,
        }
    }

    pub fn take_head(&mut self) -> ResponseHead {
        std::mem::replace(&mut self.head, ResponseHead::new(Status::OK))
    }
}

pub(crate) async fn handle(
    core: &Core,
    snap: &CoreSnapshot,
    ex: &mut Exchange,
    body: RequestBody<'_>,
    mut interim: Interim<'_>,
    resp: &mut Response,
) -> Option<Started> {
    let plan = &*snap.plan;
    let Some((site_id, site)) = plan.site_for(&ex.conn.listener, ex.req.host()) else {
        let status = match ex.conn.scheme {
            Scheme::Https => Status::MISDIRECTED,
            Scheme::Http => Status::NOT_FOUND,
        };
        *resp = bare(ex, status);
        return None;
    };
    ex.site = Some(site_id);
    if let Some(trust) = &plan.trust {
        crate::trust::resolve(trust, ex);
    }
    let mut log = site.observe.as_ref().map(|o| observe::start(o, ex));
    ex.pending.max_body = plan.server.max_body;

    let outcome = match &plan.identity {
        Some(identity) if auth::prepare(identity, site, ex).is_err() => {
            *resp = bare(ex, Status::BAD_REQUEST);
            Outcome::Answered
        }
        _ => routed(core, snap, |fx| route::run(plan, site, ex, fx)),
    };
    let (outcome, body) = match outcome {
        Outcome::Auth(step) => {
            let checked = Box::pin(auth::run(core, snap, site, step, ex, body, resp)).await;
            if let Some(log) = &mut log {
                log.checked(ex);
            }
            checked
        }
        outcome => (outcome, body),
    };
    ex.pending.revalidates = encode::strip_etag_suffix(ex.pending.encode, &mut ex.req);

    let from_files = matches!(outcome, Outcome::Files { .. });
    if let Err(status) = answer(core, snap, outcome, ex, body, &mut interim, &mut log, resp).await {
        answer_error(core, snap, site, ex, status, &mut log, resp).await;
        // The file server's 405 names the methods it does answer (RFC 9110 §15.5.6). An
        // origin an error route proxied to answered for a resource of its own.
        if from_files && resp.local && resp.head.status.code() == 405 {
            resp.head.fields.push(b"allow", b"GET, HEAD");
        }
    }
    finalize(site, ex, resp);
    log
}

pub(crate) fn routed<R>(
    core: &Core,
    snap: &CoreSnapshot,
    route: impl FnOnce(&mut Effects<'_>) -> R,
) -> R {
    let mut regex = core.regex.borrow_mut();
    let mut catalog = core.catalog.borrow_mut();
    route(&mut Effects {
        regex: &mut regex,
        catalog: &mut catalog,
        now: core.clock.unix.get(),
        limits: &snap.limits,
    })
}

#[allow(clippy::too_many_arguments)]
async fn answer(
    core: &Core,
    snap: &CoreSnapshot,
    outcome: Outcome<'_>,
    ex: &mut Exchange,
    body: RequestBody<'_>,
    interim: &mut Interim<'_>,
    log: &mut Option<Started>,
    resp: &mut Response,
) -> Result<(), Status> {
    *resp = match outcome {
        Outcome::Proxy(plan) => {
            if let Some(status) = proxy::final_recipient(ex) {
                *resp = bare(ex, status);
                return Ok(());
            }
            if cache::may_change(snap, ex) {
                let changed = cache::change(core, snap, plan, ex, body, interim, *log, resp);
                return Box::pin(changed).await.map_err(|e| failure(core, ex, e));
            }
            if let Some(log) = log {
                log.upstream_started(ex);
            }
            let forwarded = proxy::forward(core, snap, plan, ex, body, interim, resp).await;
            if let Some(log) = log {
                log.upstream_ended(ex, &forwarded, resp);
            }
            return forwarded.map_err(|e| failure(core, ex, e));
        }
        Outcome::Cached(plan) => {
            let Some(missed) = cache::lookup(core, snap, plan, ex, &body, resp) else {
                return Ok(());
            };
            let fetched = cache::fetch(core, snap, plan, ex, body, interim, *log, resp, missed);
            return Box::pin(fetched).await.map_err(|e| failure(core, ex, e));
        }
        Outcome::Files { plan, root } => {
            let now = core.clock.unix.get();
            files::serve(plan, root, ex, &mut core.catalog.borrow_mut(), now)?
        }
        Outcome::Respond { status, body } => respond(ex, status, body),
        Outcome::Redirect { status, location } => redirect(ex, status, location)?,
        Outcome::Error(status) => return Err(status),
        Outcome::Metrics => crate::metrics::serve(core, snap, ex),
        Outcome::AcmeChallenge => crate::acme::http01(snap, ex)?,
        Outcome::Answered => return Ok(()),
        Outcome::Auth(_) => unreachable!("`auth::run` returns what comes after"),
    };
    Ok(())
}

fn failure(core: &Core, ex: &Exchange, e: proxy::ProxyError) -> Status {
    debug!("core {}: upstream of {:?}: {e:?}", core.index, ex.site);
    e.status()
}

async fn answer_error(
    core: &Core,
    snap: &CoreSnapshot,
    site: &SitePlan,
    ex: &mut Exchange,
    status: Status,
    log: &mut Option<Started>,
    resp: &mut Response,
) {
    ex.error = Some(ErrorInfo { status });
    if site.passwords {
        ex.req.fields.remove_known(Known::Authorization);
    }
    let outcome = routed(core, snap, |fx| route::run_error(&snap.plan, site, ex, fx));
    match outcome {
        Some(Outcome::Error(named)) => *resp = bare(ex, named),
        Some(outcome) => {
            let mut interim = Interim::none();
            let answered = answer(
                core,
                snap,
                outcome,
                ex,
                RequestBody::Empty,
                &mut interim,
                log,
                resp,
            )
            .await;
            if answered.is_err() {
                *resp = bare(ex, status);
            }
        }
        None => *resp = bare(ex, status),
    }
}

thread_local! {
    static RESPOND: RefCell<BytesMut> = RefCell::new(BytesMut::new());
}

fn respond(ex: &mut Exchange, status: Status, body: ASpan) -> Response {
    let mut head = ex.response_head(status);
    let text = ex.arena.get(body);
    let body = if text.is_empty() {
        Body::Empty
    } else {
        head.fields
            .append_known(Known::ContentType, b"text/plain; charset=utf-8");
        Body::Bytes(RESPOND.with_borrow_mut(|scratch| {
            scratch.extend_from_slice(text);
            scratch.split().freeze()
        }))
    };
    Response {
        head,
        body,
        upgrade: None,
        local: true,
        original: None,
    }
}

/// 400 when the expanded location holds a control byte or starts with two slashes, as a browser
/// reads it: without the spaces in front, and with `\` for `/`. A location built from request
/// bytes must not send the client to another origin.
fn redirect(ex: &mut Exchange, status: Status, location: ASpan) -> Result<Response, Status> {
    let to = ex.arena.get(location);
    let of_a_host = matches!(to.trim_ascii_start(), [b'/' | b'\\', b'/' | b'\\', ..]);
    if of_a_host || to.iter().any(u8::is_ascii_control) {
        return Err(Status::BAD_REQUEST);
    }
    let mut head = ex.response_head(status);
    head.fields.push(b"location", ex.arena.get(location));
    Ok(Response {
        head,
        body: Body::Empty,
        upgrade: None,
        local: true,
        original: None,
    })
}

pub(crate) fn finalize(site: &SitePlan, ex: &mut Exchange, resp: &mut Response) {
    let fields = &mut resp.head.fields;
    if ex.conn.proto != Proto::H3
        && let Some((_, alt_svc)) = site
            .alt_svc
            .iter()
            .find(|(port, _)| *port == ex.conn.listener.addr.port())
    {
        fields.set_known(Known::AltSvc, alt_svc);
    }
    if ex.conn.scheme == Scheme::Https
        && let Some(hsts) = &site.hsts
        && fields.get(Known::StrictTransportSecurity).is_none()
    {
        fields.append_known(Known::StrictTransportSecurity, hsts);
    }
    for op in site.headers.iter() {
        match &op.value {
            None => fields.remove(&op.name),
            Some(template) => match template.as_const() {
                Some(value) => fields.set(&op.name, value),
                None => {
                    let value = template.expand_field(ex);
                    fields.set(&op.name, ex.arena.get(value));
                }
            },
        }
    }
    for op in ex.pending.ops.iter() {
        let name = ex.arena.get(op.name);
        remove(fields, name, op.tag);
        if let Some(value) = op.value {
            fields.push(name, ex.arena.get(value));
        }
    }

    if let Some(refused) = ex.refused {
        retry_after(fields, resp.head.status, refused.retry_after);
    }
    if let Some(auth) = &ex.auth {
        auth::finish(auth, ex, &mut resp.head);
    }
    let fields = &mut resp.head.fields;

    if resp.head.status == Status::NOT_MODIFIED {
        fields.remove_known(Known::ContentType);
        if let Some(encoding) = ex.pending.revalidates {
            encode::revalidated(encoding, &mut resp.head);
        }
    }

    let len = representation_length(ex.req.method, resp);
    let original = resp.original.take();
    match encode::decide(ex.pending.encode, &ex.req, &resp.head, len) {
        Decision::Unchanged => {}
        Decision::Identity => resp.head.vary_accept_encoding = true,
        Decision::Encode(encoding) => {
            let body = std::mem::replace(&mut resp.body, Body::Empty);
            let head_only = ex.req.method == Method::Head;
            let gzip_level = ex.pending.encode.gzip_level;
            let copy =
                original.and_then(|original| original.compressed(encoding, gzip_level, &body));
            resp.body = match copy {
                Some(copy) => {
                    encode::encoded_head(encoding, &mut resp.head);
                    copy
                }
                None => encode::wrap(encoding, gzip_level, body, &mut resp.head, head_only),
            };
            resp.head.vary_accept_encoding = true;
        }
    }
    if resp.head.vary_accept_encoding {
        vary_accept_encoding(&mut resp.head.fields);
    }
}

fn representation_length(method: Method, resp: &Response) -> Option<u64> {
    if method != Method::Head || resp.local {
        return resp.body.len();
    }
    let declared = resp.head.fields.get(Known::ContentLength)?;
    std::str::from_utf8(declared).ok()?.parse().ok()
}

fn retry_after(fields: &mut Fields, status: Status, seconds: u32) {
    let refusal = status == Status::TOO_MANY_REQUESTS || status == Status::SERVICE_UNAVAILABLE;
    if !refusal || fields.live().any(|(name, _, _)| name == b"retry-after") {
        return;
    }
    let mut digits = [0u8; 10];
    let mut at = digits.len();
    let mut n = seconds;
    loop {
        at -= 1;
        digits[at] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    fields.push(b"retry-after", &digits[at..]);
}

fn remove(fields: &mut Fields, name: &[u8], tag: Known) {
    if tag != Known::Other {
        return fields.remove_known(tag);
    }
    let Fields { buf, table, .. } = fields;
    for field in table.iter_mut() {
        if field.live && field.tag == Known::Other && field.name.get(buf) == name {
            field.live = false;
        }
    }
}

fn vary_accept_encoding(fields: &mut Fields) {
    const TOKEN: &[u8] = b"Accept-Encoding";
    if fields.has_token(Known::Vary, TOKEN) || fields.has_token(Known::Vary, b"*") {
        return;
    }
    let mut vary: SmallVec<u8, 128> = SmallVec::new();
    for value in fields.values_known(Known::Vary).filter(|v| !v.is_empty()) {
        vary.extend_from_slice_copy(value);
        vary.extend_from_slice_copy(b", ");
    }
    vary.extend_from_slice_copy(TOKEN);
    fields.set_known(Known::Vary, &vary);
}

pub(crate) fn bare(ex: &mut Exchange, status: Status) -> Response {
    Response {
        head: ex.response_head(status),
        body: Body::Empty,
        upgrade: None,
        local: true,
        original: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encode::{Encoding, EncodingSet};
    use crate::exchange::{ConnInfo, PendingOp, Proto};
    use crate::msg::Version;
    use crate::plan::{Block, BlockKind, ListenerKey, ListenerKind};
    use bytes::Bytes;

    fn site() -> SitePlan {
        SitePlan {
            headers: Box::new([]),
            routes: Block {
                kind: BlockKind::Seq,
                steps: Box::new([]),
            },
            errors: Box::new([]),
            guarded: false,
            passwords: false,
            alt_svc: Box::new([]),
            hsts: None,
            observe: None,
        }
    }

    fn exchange(method: &str, headers: &[(&str, &str)]) -> Exchange {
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
            .set_line(method.as_bytes(), b"/page", Version::Http11)
            .unwrap();
        for (name, value) in headers {
            ex.req.push_field(name.as_bytes(), value.as_bytes());
        }
        ex.pending.encode = EncodingSet::new([Encoding::Zstd, Encoding::Gzip]);
        ex
    }

    fn page(ex: &mut Exchange, status: u16) -> Response {
        let mut head = ex.response_head(Status::new(status).unwrap());
        head.fields
            .append_known(Known::ContentType, b"text/html; charset=utf-8");
        head.fields.append_known(Known::ETag, b"\"v1\"");
        head.fields.push(b"accept-ranges", b"bytes");
        let body = if status == 304 {
            Body::Empty
        } else {
            Body::Bytes(Bytes::from(vec![b'a'; 2048]))
        };
        Response {
            head,
            body,
            upgrade: None,
            local: true,
            original: None,
        }
    }

    fn field<'r>(resp: &'r Response, name: &str) -> Option<&'r str> {
        resp.head
            .fields
            .live()
            .find(|(n, _, _)| *n == name.as_bytes())
            .map(|(_, v, _)| std::str::from_utf8(v).unwrap())
    }

    fn hsts(scheme: Scheme, origin: Option<&str>, op: Option<Option<&str>>) -> Vec<String> {
        let mut ex = exchange("GET", &[]);
        ex.conn.scheme = scheme;
        if let Some(value) = op {
            let name = ex.arena.push(b"strict-transport-security");
            let value = value.map(|v| ex.arena.push(v.as_bytes()));
            ex.pending.ops.push(PendingOp {
                name,
                tag: Known::StrictTransportSecurity,
                value,
            });
        }
        let mut resp = page(&mut ex, 200);
        if let Some(value) = origin {
            resp.head
                .fields
                .push(b"Strict-Transport-Security", value.as_bytes());
        }
        let site = SitePlan {
            hsts: Some((*b"max-age=600").into()),
            ..site()
        };
        finalize(&site, &mut ex, &mut resp);
        resp.head
            .fields
            .values_known(Known::StrictTransportSecurity)
            .map(|v| String::from_utf8(v.to_vec()).unwrap())
            .collect()
    }

    #[test]
    fn hsts_goes_on_responses_over_tls_that_carry_none() {
        assert_eq!(hsts(Scheme::Https, None, None), ["max-age=600"]);
        assert!(
            hsts(Scheme::Http, None, None).is_empty(),
            "RFC 6797 §7.2: never over plain HTTP"
        );
        assert_eq!(
            hsts(Scheme::Https, Some("max-age=0"), None),
            ["max-age=0"],
            "the origin's own is kept, alone"
        );
    }

    #[test]
    fn a_headers_step_replaces_or_removes_hsts() {
        assert_eq!(
            hsts(Scheme::Https, None, Some(Some("max-age=5"))),
            ["max-age=5"]
        );
        assert_eq!(
            hsts(Scheme::Https, Some("max-age=0"), Some(Some("max-age=5"))),
            ["max-age=5"]
        );
        assert!(hsts(Scheme::Https, None, Some(None)).is_empty());
    }

    #[test]
    fn a_304_carries_no_content_type_whoever_set_it() {
        let mut ex = exchange("GET", &[("If-None-Match", "\"v1\"")]);
        let name = ex.arena.push(b"content-type");
        let value = ex.arena.push(b"text/html; charset=utf-8");
        ex.pending.ops.push(PendingOp {
            name,
            tag: Known::ContentType,
            value: Some(value),
        });
        let mut resp = page(&mut ex, 304);
        finalize(&site(), &mut ex, &mut resp);
        assert_eq!(field(&resp, "content-type"), None, "RFC 9110 §15.4.5");
        assert_eq!(field(&resp, "etag"), Some("\"v1\""));
    }

    #[test]
    fn a_head_gets_the_fields_of_its_compressed_get() {
        let mut get = exchange("GET", &[("Accept-Encoding", "gzip")]);
        let mut sent = page(&mut get, 200);
        finalize(&site(), &mut get, &mut sent);
        let mut head = exchange("HEAD", &[("Accept-Encoding", "gzip")]);
        let mut shown = page(&mut head, 200);
        finalize(&site(), &mut head, &mut shown);
        for name in ["content-encoding", "etag", "vary", "accept-ranges"] {
            assert_eq!(field(&shown, name), field(&sent, name), "{name}");
        }
        assert_eq!(field(&shown, "content-encoding"), Some("gzip"));
        assert_eq!(field(&shown, "etag"), Some("\"v1-gzip\""));
        assert_eq!(field(&shown, "accept-ranges"), None);
        assert_eq!(shown.body.len(), None, "no identity Content-Length");
    }

    #[test]
    fn an_answer_that_no_compressor_was_left_for_varies_on_accept_encoding() {
        let long = || Body::Cached(Bytes::from(vec![b'a'; 100_000]));
        let mut held = Vec::new();
        let sent = loop {
            let mut ex = exchange("GET", &[("Accept-Encoding", "gzip")]);
            let mut resp = page(&mut ex, 200);
            resp.body = long();
            finalize(&site(), &mut ex, &mut resp);
            assert_eq!(field(&resp, "vary"), Some("Accept-Encoding"));
            match resp.body {
                Body::Encoded(_) => held.push(resp),
                _ => break resp,
            }
        };
        assert!(!held.is_empty());
        assert_eq!(field(&sent, "content-encoding"), None);
        assert_eq!(field(&sent, "etag"), Some("\"v1\""));
    }

    #[test]
    fn an_answer_compressed_for_other_clients_varies_on_accept_encoding() {
        let mut ex = exchange("GET", &[]);
        let mut resp = page(&mut ex, 200);
        finalize(&site(), &mut ex, &mut resp);
        assert_eq!(field(&resp, "content-encoding"), None);
        assert_eq!(field(&resp, "etag"), Some("\"v1\""));
        assert_eq!(field(&resp, "vary"), Some("Accept-Encoding"));

        let mut short = exchange("GET", &[]);
        let mut resp = page(&mut short, 200);
        resp.body = Body::Bytes(Bytes::from_static(b"short"));
        finalize(&site(), &mut short, &mut resp);
        assert_eq!(
            field(&resp, "vary"),
            None,
            "too short to compress for anyone"
        );
    }

    #[test]
    fn a_refused_request_says_when_to_retry_unless_an_op_did() {
        use crate::exchange::{Refused, RefusedBy};
        let refused = |status: u16, op: Option<&str>| {
            let mut ex = exchange("GET", &[]);
            ex.refused = Some(Refused {
                by: RefusedBy::Limit,
                retry_after: 30,
            });
            if let Some(value) = op {
                let name = ex.arena.push(b"retry-after");
                let value = ex.arena.push(value.as_bytes());
                ex.pending.ops.push(PendingOp {
                    name,
                    tag: Known::Other,
                    value: Some(value),
                });
            }
            let mut resp = bare(&mut ex, Status::new(status).unwrap());
            finalize(&site(), &mut ex, &mut resp);
            field(&resp, "retry-after").map(str::to_owned)
        };
        assert_eq!(refused(429, None).as_deref(), Some("30"));
        assert_eq!(refused(503, None).as_deref(), Some("30"));
        assert_eq!(refused(429, Some("120")).as_deref(), Some("120"));
        assert_eq!(
            refused(200, None),
            None,
            "an error route that answers 200 is not a refusal"
        );
        let mut ex = exchange("GET", &[]);
        let mut resp = bare(&mut ex, Status::SERVICE_UNAVAILABLE);
        finalize(&site(), &mut ex, &mut resp);
        assert_eq!(field(&resp, "retry-after"), None, "a 503 from an origin");
    }
}
