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

#[derive(Debug)]
pub(crate) struct Identity {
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

fn spells(name: &[u8], folded: &[u8]) -> bool {
    name.len() == folded.len() && name.iter().zip(folded).all(|(&b, &f)| fold(b) == f)
}

impl Identity {
    fn revoke(&self, fields: &mut Fields) {
        self.strip(fields);
        if !fields.has_own(Known::Authorization) {
            fields.remove_known(Known::Authorization);
        }
    }

    pub fn strip(&self, fields: &mut Fields) {
        let Fields { buf, table, .. } = fields;
        for field in table.iter_mut().filter(|field| field.live) {
            let name = field.name.get(buf);
            field.live = !self.names.iter().any(|folded| spells(name, folded));
        }
    }
}

fn remove(fields: &mut Fields, name: &[u8]) {
    let name = folded(name);
    let Fields { buf, table, .. } = fields;
    for field in table.iter_mut().filter(|field| field.live) {
        field.live = !spells(field.name.get(buf), &name);
    }
}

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

enum Refusal {
    Answered,
    Denied(Status),
    Failed(Status),
    Gone,
}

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
