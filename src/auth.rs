//! Auth steps: whether a request may go on.
//!
//! Origins learn who sent a request from request fields that a step writes ([`Identity`]). No
//! client may send those itself, to any site: a site without a step may proxy to an origin that
//! trusts them.
//!
//! The router stops at a step with `Outcome::Auth`; [`run`] has it checked, and goes on with the
//! route after a pass. Whatever else happens ends the request, and what earlier steps wrote about
//! the user goes before an error route can send it anywhere.

mod basic;
mod forward;
pub(crate) mod logins;
pub(crate) mod password;

use crate::body::RequestBody;
use crate::exchange::{Auth, AuthResult, Exchange};
use crate::msg::{BadPath, Fields, Known, ResponseHead, Status};
use crate::pipeline::{self, Response};
use crate::plan::{AuthPlan, Check, SitePlan};
use crate::route::{self, Effects, Outcome};
use crate::runtime::{Core, CoreSnapshot};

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
        let checked = match &step.check {
            Check::Forward(plan) => forward::check(core, snap, plan, ex, &mut body, resp).await,
            Check::Basic(plan) => basic::check(core, plan, ex, &mut body).await,
        };
        let (result, ended) = match checked {
            Ok(()) => (Some(AuthResult::Passed), None),
            Err(Refusal::Answered) => (Some(AuthResult::Denied), Some(Outcome::Answered)),
            Err(Refusal::Denied(status)) => {
                (Some(AuthResult::Denied), Some(Outcome::Error(status)))
            }
            Err(Refusal::Failed(status)) => {
                (Some(AuthResult::Failed), Some(Outcome::Error(status)))
            }
            // The check came to nothing, and no error route has anyone to answer.
            Err(Refusal::Gone) => {
                *resp = pipeline::bare(ex, Status::BAD_GATEWAY);
                (None, Some(Outcome::Answered))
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
    /// The check says no, with this status for the error routes.
    Denied(Status),
    /// There was no check, or none that came to an end: this status for the error routes.
    Failed(Status),
    /// The client left.
    Gone,
}

/// Adds what auth steps have to say to the client to the final response of a request that no
/// auth server answered itself: the servers' cookies, and with a 401 the challenges.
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
