//! `forwardAuth` steps: whether a request may go on is what an auth server says about it.
//!
//! The server learns who sent a request, and origins learn it from request fields that a step
//! copies from the server's answer ([`Identity`]). No client may send those itself, to any
//! site: a site without a step may proxy to an origin that trusts them.

use crate::exchange::{Auth, Exchange};
use crate::msg::{BadPath, Fields};
use crate::plan::SitePlan;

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
    /// Removes the fields from a request.
    pub fn strip(&self, fields: &mut Fields) {
        let Fields { buf, table, .. } = fields;
        for field in table.iter_mut().filter(|field| field.live) {
            let name = field.name.get(buf);
            field.live = !self.names.iter().any(|folded| spells(name, folded));
        }
    }
}

/// Readies a request for the steps of a config with auth steps, before the first one: it has
/// no identity field the client chose, and where `site` guards paths, its path is the one an
/// origin acts on. An error is a path that two origins could read as different ones.
pub(crate) fn prepare(
    identity: &Identity,
    site: &SitePlan,
    ex: &mut Exchange,
) -> Result<(), BadPath> {
    identity.strip(&mut ex.req.fields);
    if site.guarded {
        ex.req.judge_path()?;
        let Exchange { req, arena, .. } = &mut *ex;
        let uri = arena.build(|out| req.write_clean_target(out));
        ex.auth = Some(Box::new(Auth { uri }));
    }
    Ok(())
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
