use super::{Refusal, remove};
use crate::body::{Body, RequestBody};
use crate::exchange::{ASpan, Auth, Exchange};
use crate::interim::Interim;
use crate::log::debug;
use crate::msg::{Fields, Known, ResponseHead, spells};
use crate::pipeline::Response;
use crate::plan::{CLIENT_FIELDS, ForwardPlan, drop_respelled};
use crate::proxy::{self, ProxyError};
use crate::runtime::{Core, CoreSnapshot};
use smallvec::SmallVec;
use std::time::Duration;

const MAX_DRAIN: usize = 64 * 1024;

pub(super) async fn check(
    core: &Core,
    snap: &CoreSnapshot,
    step: &ForwardPlan,
    ex: &mut Exchange,
    body: &mut RequestBody<'_>,
    resp: &mut Response,
) -> Result<(), Refusal> {
    let mut ask = request(step, ex);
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

fn request(step: &ForwardPlan, ex: &Exchange) -> Exchange {
    let mut ask = ex.fork();
    let edits: SmallVec<Option<ASpan>, 4> = step
        .headers
        .iter()
        .map(|op| op.value.as_ref().map(|value| value.expand_field(&mut ask)))
        .collect();
    let method = ask.req.method_bytes().to_vec();
    let received = ask.req.fields.table.len();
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
    drop_respelled(&step.headers, fields, received);
    ask
}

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

fn note_all(
    ex: &mut Exchange,
    answer: &ResponseHead,
    name: &[u8],
    list: impl FnOnce(&mut Auth) -> &mut SmallVec<ASpan, 2>,
) {
    if let Some(auth) = &mut ex.auth {
        let list = list(auth);
        for value in answer.fields.values_named(name) {
            list.push(ex.arena.push(value));
        }
    }
}
