//! `forwardAuth` steps: whether a request may go on is what an auth server says about it.
//!
//! The server learns who sent a request, and origins learn it from request fields that a step
//! copies from the server's answer ([`Identity`]). No client may send those itself, to any
//! site: a site without a step may proxy to an origin that trusts them.
//!
//! The router stops at a step with `Outcome::Auth`; [`run`] asks, and goes on with the route
//! after a pass. Only an answer with a 2xx status is one. Whatever else happens (another answer,
//! none, half of one) ends the request, and what earlier steps wrote about the user goes before
//! an error route can send it anywhere.
//!
//! The auth request is a proxied one, sent by `proxy::forward` on a copy of the exchange: a
//! `GET` with the client's fields, but for those about its body, those that ask for less than a
//! whole answer, and every one that says what the original request was, which are the proxy's to
//! say ([`goes`]).

#[allow(dead_code)]
mod password;

use crate::body::{Body, RequestBody};
use crate::exchange::{ASpan, Auth, AuthResult, Exchange};
use crate::interim::Interim;
use crate::log::debug;
use crate::msg::{BadPath, Fields, Known, ResponseHead, Status};
use crate::pipeline::{self, Response};
use crate::plan::{AuthPlan, CLIENT_FIELDS, SitePlan};
use crate::proxy::{self, ProxyError};
use crate::route::{self, Effects, Outcome};
use crate::runtime::{Core, CoreSnapshot};
use smallvec::SmallVec;
use std::time::Duration;

/// How much of an answer's body is read and dropped, so that its connection can carry the next
/// check.
const MAX_DRAIN: usize = 64 * 1024;

/// The request fields that the auth steps of a config write, `Authorization` aside: a client
/// may send that one, and a step that writes it replaces it.
#[derive(Debug)]
pub(crate) struct Identity {
    /// Each [`folded`].
    pub names: Box<[Box<[u8]>]>,
}

/// A lowercase field name with a `-` for every byte that is neither a letter nor a digit.
/// Servers that hand fields to their application as variables (`HTTP_REMOTE_USER`) write one
/// byte for all of them, so an application reads `Remote_User` and `Remote.User` as `Remote-User`.
pub(crate) fn folded(name: &[u8]) -> Box<[u8]> {
    name.iter().map(|&b| fold(b)).collect()
}

fn fold(b: u8) -> u8 {
    match b.is_ascii_alphanumeric() {
        true => b.to_ascii_lowercase(),
        false => b'-',
    }
}

/// Whether `name` is a spelling of `folded`.
fn spells(name: &[u8], folded: &[u8]) -> bool {
    name.len() == folded.len() && name.iter().zip(folded).all(|(&b, &f)| fold(b) == f)
}

impl Identity {
    /// Removes the fields, and an `Authorization` that the config wrote, from a request that is
    /// not let through.
    fn revoke(&self, fields: &mut Fields) {
        self.strip(fields);
        if !fields.has_own(Known::Authorization) {
            fields.remove_known(Known::Authorization);
        }
    }

    /// Removes the fields from a request.
    pub fn strip(&self, fields: &mut Fields) {
        let Fields { buf, table, .. } = fields;
        for field in table.iter_mut().filter(|field| field.live) {
            let name = field.name.get(buf);
            field.live = !self.names.iter().any(|folded| spells(name, folded));
        }
    }
}

/// Removes every spelling of the field `name` from a request.
fn remove(fields: &mut Fields, name: &[u8]) {
    let name = folded(name);
    let Fields { buf, table, .. } = fields;
    for field in table.iter_mut().filter(|field| field.live) {
        field.live = !spells(field.name.get(buf), &name);
    }
}

/// Readies a request for the steps of a config with auth steps, before the first one: it has
/// no identity field the client chose, and where `site` guards paths, its path is the one an
/// origin acts on, and no field names another that some origins would act on instead. An error
/// is a path that two origins could read as different ones, or a host that an auth server could:
/// a site with a wildcard takes `a.test,b.test` for one name.
pub(crate) fn prepare(
    identity: &Identity,
    site: &SitePlan,
    ex: &mut Exchange,
) -> Result<(), BadPath> {
    identity.strip(&mut ex.req.fields);
    if site.guarded {
        ex.req.judge_path()?;
        let named = |b: &u8| b.is_ascii_alphanumeric() || b"-._[]:".contains(b);
        if !ex.req.host().iter().all(named) {
            return Err(BadPath);
        }
        let Exchange { req, arena, .. } = &mut *ex;
        for name in [&b"x-original-url"[..], b"x-rewrite-url"] {
            remove(&mut req.fields, name);
        }
        let uri = arena.build(|out| req.write_judged_target(out));
        let host = arena.build(|out| req.write_authority(out));
        ex.auth = Some(Box::new(Auth {
            uri,
            host,
            ..Auth::default()
        }));
    }
    Ok(())
}

/// Runs the route on from `step`, through it and every later auth step the request meets, to
/// what answers it: [`Outcome::Answered`] when a step did, with the answer in `resp`. The body
/// comes back for whatever does.
///
/// Boxed by its caller, so no other request's future has the room for it.
pub(crate) async fn run<'p, 'b>(
    core: &Core,
    snap: &'p CoreSnapshot,
    site: &'p SitePlan,
    mut step: &'p AuthPlan,
    ex: &mut Exchange,
    mut body: RequestBody<'b>,
    resp: &mut Response,
) -> (Outcome<'p>, RequestBody<'b>) {
    loop {
        let (result, ended) = match check(core, snap, step, ex, &mut body, resp).await {
            Ok(()) => (Some(AuthResult::Passed), None),
            Err(Refusal::Answered) => (Some(AuthResult::Denied), Some(Outcome::Answered)),
            Err(Refusal::Denied(status)) => {
                (Some(AuthResult::Denied), Some(Outcome::Error(status)))
            }
            // The check came to nothing, and no error route has anyone to answer.
            Err(Refusal::Failed(error @ ProxyError::ClientGone)) => {
                *resp = pipeline::bare(ex, error.status());
                (None, Some(Outcome::Answered))
            }
            Err(Refusal::Failed(error)) => {
                debug!(
                    "core {}: auth server of {:?}: {error:?}",
                    core.index, ex.site
                );
                (
                    Some(AuthResult::Failed),
                    Some(Outcome::Error(error.status())),
                )
            }
        };
        if let Some(auth) = &mut ex.auth {
            auth.result = result;
        }
        if let (Some(counters), Some(result)) = (&snap.metrics, result) {
            counters.checked(step.route, result);
        }
        if let Some(outcome) = ended {
            ex.route = step.route;
            if let Some(identity) = &snap.plan.identity {
                identity.revoke(&mut ex.req.fields);
            }
            return (outcome, body);
        }
        let next = |fx: &mut Effects<'_>| route::resume(&snap.plan, site, ex, fx, &step.at);
        match pipeline::routed(core, snap, next) {
            Outcome::Auth(later) => step = later,
            outcome => return (outcome, body),
        }
    }
}

/// Why a request does not go on.
enum Refusal {
    /// The auth server's answer, in the response, is the client's.
    Answered,
    /// The auth server refused with this status, for the error routes.
    Denied(Status),
    /// The auth server did not answer.
    Failed(ProxyError),
}

/// Asks the auth server of `step` about the request. `Ok`: it may go on, and has the fields of
/// the answer that the step copies.
async fn check(
    core: &Core,
    snap: &CoreSnapshot,
    step: &AuthPlan,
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
    .map_err(Refusal::Failed)?;

    let status = resp.head.status;
    note_user(step, ex, &resp.head);
    if (200..300).contains(&status.code()) {
        // An answer that breaks off is none.
        drain(core, step, resp).await.map_err(Refusal::Failed)?;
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
fn request(step: &AuthPlan, ex: &Exchange) -> Exchange {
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
async fn drain(core: &Core, step: &AuthPlan, resp: &mut Response) -> Result<(), ProxyError> {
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

fn note_user(step: &AuthPlan, ex: &mut Exchange, answer: &ResponseHead) {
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

/// Adds what auth servers have to say to the client to the final response of a request they
/// did not answer themselves: their cookies, and with a 401 their challenges.
///
/// A response with a cookie for one user must not be stored by a cache in front of this proxy,
/// whatever the origin said of it when it knew of no cookie.
pub(crate) fn finish(auth: &Auth, ex: &Exchange, resp: &mut ResponseHead) {
    if resp.status == Status::UNAUTHORIZED {
        for &value in &auth.challenges {
            resp.fields.push(b"www-authenticate", ex.arena.get(value));
        }
    }
    if auth.cookies.is_empty() {
        return;
    }
    for &value in &auth.cookies {
        resp.fields.push(b"set-cookie", ex.arena.get(value));
    }
    let Fields { buf, table, .. } = &mut resp.fields;
    for field in table.iter_mut().filter(|field| field.live) {
        let name = field.name.get(buf);
        field.live = !name.ends_with(b"cdn-cache-control") && name != b"surrogate-control";
    }
    resp.fields
        .set_known(Known::CacheControl, b"private, no-store");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_spelling_of_a_name_goes() {
        let identity = Identity {
            names: Box::new([folded(b"Remote-User"), folded(b"x.mail")]),
        };
        let mut fields = Fields::default();
        for name in [
            "Remote-User",
            "remote_user",
            "Remote.User",
            "REMOTE~USER",
            "X-Mail",
            "Remote-Users",
            "RemoteUser",
            "Remote-User-",
            "Authorization",
        ] {
            fields.push(name.as_bytes(), b"x");
        }
        identity.strip(&mut fields);
        let left: Vec<&[u8]> = fields.live().map(|(name, ..)| name).collect();
        let want: [&[u8]; 4] = [
            b"remote-users",
            b"remoteuser",
            b"remote-user-",
            b"authorization",
        ];
        assert_eq!(left, want);
    }
}
