//! `forwardAuth`: whether a request may go on is what an auth server says about it. Only an answer
//! with a 2xx status is a pass; another one, none or half of one is a refusal.
//!
//! The auth request is a proxied one, sent by `proxy::forward` on a copy of the exchange: a
//! `GET` with the client's fields, but for those about its body, those that ask for less than a
//! whole answer, and every one that says what the original request was, which are the proxy's to
//! say ([`goes`]).

use super::{Refusal, remove, spells};
use crate::body::{Body, RequestBody};
use crate::exchange::{ASpan, Auth, Exchange};
use crate::interim::Interim;
use crate::log::debug;
use crate::msg::{Fields, Known, ResponseHead};
use crate::pipeline::Response;
use crate::plan::{CLIENT_FIELDS, ForwardPlan};
use crate::proxy::{self, ProxyError};
use crate::runtime::{Core, CoreSnapshot};
use smallvec::SmallVec;
use std::time::Duration;

/// How much of an answer's body is read and dropped, so that its connection can carry the next
/// check.
const MAX_DRAIN: usize = 64 * 1024;

/// Asks the auth server of `step` about the request. `Ok`: it may go on, and has the fields of
/// the answer that the step copies.
pub(super) async fn check(
    core: &Core,
    snap: &CoreSnapshot,
    step: &ForwardPlan,
    ex: &mut Exchange,
    body: &mut RequestBody<'_>,
    resp: &mut Response,
) -> Result<(), Refusal> {
    let mut ask = request(step, ex);
    // The client's connection shows that the client left, unless its next bytes are a body.
    // That stays unread, and unasked for, until the request goes on.
    let watched = match body.replayable() {
        true => body.lend(),
        false => RequestBody::Empty,
    };
    let mut interim = Interim::none();
    proxy::forward(
        core,
        snap,
        &step.proxy,
        &mut ask,
        watched,
        &mut interim,
        resp,
    )
    .await
    .map_err(|error| unanswered(core, ex, error))?;

    let status = resp.head.status;
    note_user(step, ex, &resp.head);
    if (200..300).contains(&status.code()) {
        // An answer that breaks off is none.
        let drained = drain(core, step, resp).await;
        drained.map_err(|error| unanswered(core, ex, error))?;
        note_all(ex, &resp.head, b"set-cookie", |auth| &mut auth.cookies);
        for copy in step.copies.iter() {
            remove(&mut ex.req.fields, &copy.to.name);
        }
        for copy in step.copies.iter() {
            for value in resp.head.fields.values(&copy.from) {
                ex.req.fields.append(&copy.to, value);
                ex.req.fields.mark_told(None);
            }
        }
        ex.recycle(resp.take_head());
        return Ok(());
    }
    if step.errors && status.is_error() {
        let _ = drain(core, step, resp).await;
        note_all(ex, &resp.head, b"set-cookie", |auth| &mut auth.cookies);
        note_all(ex, &resp.head, b"www-authenticate", |auth| {
            &mut auth.challenges
        });
        ex.recycle(resp.take_head());
        return Err(Refusal::Denied(status));
    }
    // The edits so far describe the answer the route meant to give.
    ex.pending.ops.clear();
    Err(Refusal::Answered)
}

fn unanswered(core: &Core, ex: &Exchange, error: ProxyError) -> Refusal {
    if matches!(error, ProxyError::ClientGone) {
        return Refusal::Gone;
    }
    debug!(
        "core {}: auth server of {:?}: {error:?}",
        core.index, ex.site
    );
    Refusal::Failed(error.status())
}

/// Whether a field of the client's request is one of the auth request.
///
/// `Expect` and the fields for one hop are left out of any request the proxy sends. Left out
/// here are the fields about a body, which stays here; the conditions and ranges that would
/// get less than the answer; and what clients may claim about the request they sent, in names
/// that auth servers take for the proxy's word: `X-Forwarded-*`, `X-Original-*` and
/// `X-Rewrite-URL`, in any spelling, and a spelling of a field with the client's address, which
/// the proxy step writes itself. The chain a trusted peer sent in `X-Forwarded-For` stays
/// for the proxy step to extend or replace.
fn goes(name: &[u8], tag: Known, chained: bool) -> bool {
    match tag {
        Known::XForwardedFor => return chained,
        Known::Range
        | Known::IfRange
        | Known::IfMatch
        | Known::IfNoneMatch
        | Known::IfModifiedSince
        | Known::IfUnmodifiedSince
        | Known::Trailer
        | Known::Upgrade => return false,
        _ => {}
    }
    let starts = |with: &[u8]| {
        name.get(..with.len())
            .is_some_and(|name| spells(name, with))
    };
    !starts(b"content-")
        && !starts(b"x-forwarded-")
        && !starts(b"x-original-")
        && !spells(name, b"x-rewrite-url")
        && !CLIENT_FIELDS
            .iter()
            .any(|field| spells(name, field.as_bytes()) && name != field.as_bytes())
}

/// The request that asks the auth server about the one in `ex`.
fn request(step: &ForwardPlan, ex: &Exchange) -> Exchange {
    let mut ask = ex.fork();
    // The step's edits describe the client's request.
    let edits: SmallVec<[Option<ASpan>; 4]> = step
        .headers
        .iter()
        .map(|op| op.value.as_ref().map(|value| value.expand_field(&mut ask)))
        .collect();
    let method = ask.req.method_bytes().to_vec();
    let Fields { buf, table, .. } = &mut ask.req.fields;
    for field in table.iter_mut().filter(|field| field.live) {
        let chained = step.proxy.forwarding.forwarded_for;
        field.live = goes(field.name.get(buf), field.tag, chained);
    }
    ask.req.retarget(b"GET", &step.target);
    let fields = &mut ask.req.fields;
    fields.set_known(Known::Host, &step.host);
    fields.push(b"x-forwarded-method", &method);
    if let Some(auth) = &ex.auth {
        fields.push(b"x-forwarded-host", ask.arena.get(auth.host));
        fields.push(b"x-forwarded-uri", ask.arena.get(auth.uri));
    }
    for (op, value) in step.headers.iter().zip(edits) {
        match value {
            None => fields.remove(&op.name),
            Some(value) => fields.set(&op.name, ask.arena.get(value)),
        }
    }
    ask
}

/// Reads and drops the rest of an answer, so its connection goes back to the pool. More than
/// [`MAX_DRAIN`] closes it instead. An error is an answer that broke off, or took longer than
/// the step waits.
async fn drain(core: &Core, step: &ForwardPlan, resp: &mut Response) -> Result<(), ProxyError> {
    let mut body = std::mem::replace(&mut resp.body, Body::Empty);
    let read = async {
        let mut left = MAX_DRAIN;
        while let Some(chunk) = body.next_chunk(core).await? {
            match left.checked_sub(chunk.len()) {
                Some(rest) => left = rest,
                None => break,
            }
        }
        Ok(())
    };
    let timeout: Duration = step.proxy.dial_timeout;
    let read = tokio::time::timeout(timeout, read).await;
    if let Body::Upstream(rest) = body {
        rest.finish(core);
    }
    read.map_err(|_| ProxyError::ResponseHeaderTimeout)?
        .map_err(ProxyError::Upstream)
}

fn note_user(step: &ForwardPlan, ex: &mut Exchange, answer: &ResponseHead) {
    if let Some(name) = &step.user
        && let Some(user) = answer.fields.values(name).next()
        && let Some(auth) = &mut ex.auth
    {
        auth.user = Some(ex.arena.push(user));
    }
}

/// Keeps every value of the answer's field `name` for the final response, in the list that
/// `list` picks.
fn note_all(
    ex: &mut Exchange,
    answer: &ResponseHead,
    name: &[u8],
    list: impl FnOnce(&mut Auth) -> &mut SmallVec<[ASpan; 2]>,
) {
    if let Some(auth) = &mut ex.auth {
        let list = list(auth);
        for value in answer.fields.values_named(name) {
            list.push(ex.arena.push(value));
        }
    }
}
