//! The one request handler every downstream driver calls (h1 per request, h2/h3 per stream).
//! It owns three decisions nothing else makes: which site, how an error becomes a response
//! (error routes), and the final header edit order ([`finalize`]).

use crate::body::{Body, RequestBody};
use crate::encode::{self, Decision};
use crate::exchange::{ASpan, ErrorInfo, Exchange, Proto, Scheme};
use crate::files;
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
    /// Set only on a 101 from the upstream of an h1 request: after writing the head, the h1
    /// driver relays bytes both ways between the client and this connection.
    pub upgrade: Option<Upgrade>,
    /// Produced here (files, respond, redirect, error) rather than by an upstream: the driver
    /// adds `Date` (from the core's cached clock) only to these.
    pub local: bool,
}

/// Hot path, in order:
/// 1. host -> site (421 on TLS, 404 on cleartext when none).
/// 2. `route::run` with the core's regex caches and catalog borrowed (sync; the borrows end
///    before the first await). An outcome other than proxy becomes 400 when the request asks
///    to upgrade.
/// 3. `answer`: proxy (await), files (sync, from the catalog), respond, redirect.
/// 4. An error status (from the outcome or the handler: 404 file, 502/504 upstream) goes
///    through `route::run_error` and `answer` once more; an error there answers bare.
/// 5. [`finalize`].
///
/// A response for a request that matched no site leaves `ex.site` unset. For a site that logs
/// or a plan that collects metrics, the request's record comes back with the response; the
/// driver completes it with [`observe::finish`] once the response is sent.
///
/// A plan with `trustedProxies` resolves the client address first, so the record, the
/// routes and every key see it.
pub(crate) async fn handle(
    core: &Core,
    snap: &CoreSnapshot,
    ex: &mut Exchange,
    body: RequestBody<'_>,
) -> (Response, Option<Started>) {
    let plan = &*snap.plan;
    let Some((site_id, site)) = plan.site_for(&ex.conn.listener, ex.req.host()) else {
        let status = match ex.conn.scheme {
            Scheme::Https => Status::MISDIRECTED,
            Scheme::Http => Status::NOT_FOUND,
        };
        return (bare(ex, status), None);
    };
    ex.site = Some(site_id);
    if let Some(trust) = &plan.trust {
        crate::trust::resolve(trust, ex);
    }
    let mut log = site.observe.as_ref().map(|o| observe::start(o, ex));

    let outcome = {
        let mut regex = core.regex.borrow_mut();
        let mut catalog = core.catalog.borrow_mut();
        let mut fx = Effects {
            regex: &mut regex,
            catalog: &mut catalog,
            now: core.clock.unix.get(),
            limits: &snap.limits,
        };
        route::run(plan, site, ex, &mut fx)
    };
    encode::strip_etag_suffix(ex.pending.encode, &mut ex.req);
    // Only an origin grants an upgrade. Anywhere else the request is refused, so a WebSocket
    // pointed at a file or a redirect fails its handshake instead of reading a page.
    let outcome = match outcome {
        Outcome::Proxy(_) | Outcome::Error(_) => outcome,
        _ if proxy::wants_tunnel(ex) => Outcome::Error(Status::BAD_REQUEST),
        _ => outcome,
    };

    let from_files = matches!(outcome, Outcome::Files { .. });
    let mut resp = match answer(core, snap, outcome, ex, body, &mut log).await {
        Ok(resp) => resp,
        Err(status) => {
            let mut resp = answer_error(core, snap, site, ex, status, &mut log).await;
            // The file server's 405 names the methods it does answer (RFC 9110 §15.5.6).
            if from_files && resp.head.status.code() == 405 {
                resp.head.fields.push(b"allow", b"GET, HEAD");
            }
            resp
        }
    };
    finalize(site, ex, &mut resp);
    (resp, log)
}

/// Executes an outcome. Error statuses come back as `Err` so `handle` routes them.
async fn answer(
    core: &Core,
    snap: &CoreSnapshot,
    outcome: Outcome<'_>,
    ex: &mut Exchange,
    body: RequestBody<'_>,
    log: &mut Option<Started>,
) -> Result<Response, Status> {
    match outcome {
        Outcome::Proxy(plan) => {
            if let Some(log) = log {
                log.upstream_started(ex);
            }
            let resp = proxy::forward(core, snap, plan, ex, body).await;
            if let Some(log) = log {
                let answer = match &resp {
                    Ok(r) => Ok(r.head.status),
                    Err(e) => Err(e.cause()),
                };
                log.upstream_answered(ex, answer);
            }
            resp.map_err(|e| {
                debug!("core {}: upstream of {:?}: {e:?}", core.index, ex.site);
                e.status()
            })
        }
        Outcome::Files { plan, root } => {
            files::serve(plan, root, ex, &mut core.catalog.borrow_mut())
        }
        Outcome::Respond { status, body } => Ok(respond(ex, status, body)),
        Outcome::Redirect { status, location } => redirect(ex, status, location),
        Outcome::Error(status) => Err(status),
        Outcome::Metrics => Ok(crate::metrics::serve(core, snap, ex)),
        Outcome::AcmeChallenge => crate::acme::http01(snap, ex),
    }
}

/// Error handling: the site's first error route for `status`, else a bare response.
async fn answer_error(
    core: &Core,
    snap: &CoreSnapshot,
    site: &SitePlan,
    ex: &mut Exchange,
    status: Status,
    log: &mut Option<Started>,
) -> Response {
    ex.error = Some(ErrorInfo { status });
    let outcome = {
        let mut regex = core.regex.borrow_mut();
        let mut catalog = core.catalog.borrow_mut();
        let mut fx = Effects {
            regex: &mut regex,
            catalog: &mut catalog,
            now: core.clock.unix.get(),
            limits: &snap.limits,
        };
        route::run_error(&snap.plan, site, ex, &mut fx)
    };
    match outcome {
        Some(outcome) => match answer(core, snap, outcome, ex, RequestBody::Empty, log).await {
            Ok(resp) => resp,
            Err(_) => bare(ex, status),
        },
        None => bare(ex, status),
    }
}

thread_local! {
    /// Where `respond` bodies are copied out of the exchange. Each body is split off as its
    /// own `Bytes`, and the buffer reuses its allocation once that response was written.
    static RESPOND: RefCell<BytesMut> = RefCell::new(BytesMut::new());
}

/// A response from the config: `text/plain; charset=utf-8` when the body is not empty.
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
    }
}

/// 400 when the expanded location starts with `//` or `/\` or holds a control byte: a
/// location built from request bytes must not send the client to another origin.
fn redirect(ex: &mut Exchange, status: Status, location: ASpan) -> Result<Response, Status> {
    let to = ex.arena.get(location);
    if to.starts_with(b"//") || to.starts_with(b"/\\") || to.iter().any(u8::is_ascii_control) {
        return Err(Status::BAD_REQUEST);
    }
    let mut head = ex.response_head(status);
    head.fields.push(b"location", ex.arena.get(location));
    Ok(Response {
        head,
        body: Body::Empty,
        upgrade: None,
        local: true,
    })
}

/// Final header edits, one fixed order for every response of a site:
/// 0. `Alt-Svc` advertising HTTP/3, on h1 and h2 responses of a site that serves it, so a
///    site header or step op can still change it,
/// 1. site headers,
/// 2. pending step ops in step order (the error route's alone when one answered),
/// 3. `Retry-After` on a 429 or 503 this proxy refused itself (a `limit` step, a pool with no
///    origin to pick), unless an op set one,
/// 4. a 304 loses Content-Type (RFC 9110 §15.4.5), whoever set it,
/// 5. dynamic compression, decided from the head as the ops left it,
/// 6. `Vary: Accept-Encoding` if another Accept-Encoding could have changed the answer (a
///    sidecar, or dynamic compression), merged into the Vary the ops set.
///
/// Framing headers are never touched here; the driver writes them.
pub(crate) fn finalize(site: &SitePlan, ex: &mut Exchange, resp: &mut Response) {
    let fields = &mut resp.head.fields;
    if let Some(alt_svc) = &site.alt_svc
        && ex.conn.proto != Proto::H3
    {
        fields.set_known(Known::AltSvc, alt_svc);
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

    if resp.head.status == Status::NOT_MODIFIED {
        fields.remove_known(Known::ContentType);
    }

    match encode::decide(ex.pending.encode, &ex.req, &resp.head, resp.body.len()) {
        Decision::Unchanged => {}
        Decision::Identity => resp.head.vary_accept_encoding = true,
        Decision::Encode(encoding) => {
            let body = std::mem::replace(&mut resp.body, Body::Empty);
            let head_only = ex.req.method == Method::Head;
            resp.body = encode::wrap(encoding, body, &mut resp.head, head_only);
        }
    }
    if resp.head.vary_accept_encoding {
        vary_accept_encoding(&mut resp.head.fields);
    }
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

/// Removes every field of a name the router resolved (lowercase, with its tag).
fn remove(fields: &mut Fields, name: &[u8], tag: Known) {
    if tag != Known::Other {
        return fields.remove_known(tag);
    }
    let Fields { buf, table } = fields;
    for field in table.iter_mut() {
        if field.live && field.tag == Known::Other && field.name.get(buf) == name {
            field.live = false;
        }
    }
}

/// Adds `Accept-Encoding` to the response's Vary, as one field with what is already there.
fn vary_accept_encoding(fields: &mut Fields) {
    const TOKEN: &[u8] = b"Accept-Encoding";
    if fields.has_token(Known::Vary, TOKEN) || fields.has_token(Known::Vary, b"*") {
        return;
    }
    let mut vary: SmallVec<[u8; 128]> = SmallVec::new();
    for value in fields.values_known(Known::Vary).filter(|v| !v.is_empty()) {
        vary.extend_from_slice(value);
        vary.extend_from_slice(b", ");
    }
    vary.extend_from_slice(TOKEN);
    fields.set_known(Known::Vary, &vary);
}

/// A bare response for statuses no error route handled: empty body, site headers still
/// applied by `finalize`.
pub(crate) fn bare(ex: &mut Exchange, status: Status) -> Response {
    Response {
        head: ex.response_head(status),
        body: Body::Empty,
        upgrade: None,
        local: true,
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
            name: "test".into(),
            headers: Box::new([]),
            routes: Block {
                kind: BlockKind::Seq,
                steps: Box::new([]),
            },
            errors: Box::new([]),
            alt_svc: None,
            observe: None,
        }
    }

    fn exchange(method: &str, headers: &[(&str, &str)]) -> Exchange {
        let conn = ConnInfo {
            remote: "192.0.2.1:5000".parse().unwrap(),
            local_port: 80,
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
        }
    }

    fn field<'r>(resp: &'r Response, name: &str) -> Option<&'r str> {
        resp.head
            .fields
            .live()
            .find(|(n, _, _)| *n == name.as_bytes())
            .map(|(_, v, _)| std::str::from_utf8(v).unwrap())
    }

    #[test]
    fn an_upgrade_is_connection_upgrade_with_an_upgrade_field_on_http_1_1() {
        let asks = |headers: &[(&str, &str)]| {
            let ex = exchange("GET", headers);
            (proxy::wants_upgrade(&ex), proxy::wants_tunnel(&ex))
        };
        let websocket = [
            ("Connection", "keep-alive, Upgrade"),
            ("Upgrade", "websocket"),
        ];
        assert_eq!(asks(&websocket), (true, true));
        assert_eq!(
            asks(&[("Upgrade", "websocket")]),
            (false, false),
            "Connection must list upgrade"
        );
        assert_eq!(
            asks(&[("Connection", "upgrade"), ("Upgrade", "")]),
            (false, false),
            "an empty Upgrade names no protocol"
        );
        assert_eq!(
            asks(&[
                ("Connection", "Upgrade, HTTP2-Settings"),
                ("Upgrade", "h2c"),
                ("HTTP2-Settings", "AAMAAABkAAQCAAAAAAIAAAAA"),
            ]),
            (true, false),
            "h2c is offered and ignored (RFC 9113 §3.1)"
        );
        assert_eq!(
            asks(&[("Connection", "upgrade"), ("Upgrade", "h2c, websocket")]),
            (true, true)
        );
        assert_eq!(
            asks(&[
                ("Connection", "upgrade"),
                ("Upgrade", "h2c"),
                ("Upgrade", "DERP")
            ]),
            (true, true)
        );

        let mut post = exchange("POST", &websocket);
        assert!(proxy::wants_tunnel(&post), "any method (RFC 9110 §7.8)");
        post.error = Some(ErrorInfo {
            status: Status::BAD_GATEWAY,
        });
        assert!(
            !proxy::wants_upgrade(&post),
            "an error route never answers with a tunnel"
        );

        let mut old = exchange("GET", &[]);
        old.req.set_line(b"GET", b"/", Version::Http10).unwrap();
        for (name, value) in websocket {
            old.req.push_field(name.as_bytes(), value.as_bytes());
        }
        assert!(
            !proxy::wants_upgrade(&old),
            "HTTP/1.0 ignores Upgrade (RFC 9110 §7.8)"
        );

        let mut h2 = exchange("GET", &websocket);
        h2.conn.proto = Proto::H2;
        assert!(!proxy::wants_upgrade(&h2), "HTTP/2 has no upgrade");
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
