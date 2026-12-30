use super::logins::{Asked, Login, logins};
use super::{Refusal, remove};
use crate::body::RequestBody;
use crate::exchange::{Exchange, Refused, RefusedBy};
use crate::msg::{Fields, Known, Status};
use crate::plan::BasicPlan;
use crate::plan::template::net;
use crate::runtime::Core;
use base64ct::{Base64, Encoding};
use zeroize::Zeroizing;

pub(super) async fn check(
    core: &Core,
    step: &BasicPlan,
    ex: &mut Exchange,
    body: &mut RequestBody<'_>,
) -> Result<(), Refusal> {
    let Some(credentials) = Credentials::of(&ex.req.fields) else {
        return Err(refuse(step, ex));
    };
    if step.users.is_empty() {
        return Err(refuse(step, ex));
    }
    let (name, password) = credentials.parts();
    let logins = logins();
    let stand_in = logins.stand_in(name, step.users.len());
    let found = step
        .users
        .binary_search_by(|user| user.name.as_bytes().cmp(name));
    let known = found.is_ok();
    let hash = &step.users[found.unwrap_or(stand_in)].hash;
    if known && let Some(auth) = &mut ex.auth {
        auth.user = Some(ex.arena.push(name));
    }

    let digest = logins.digest(known, hash, name, password);
    let mut right = core.logins.borrow_mut().knows(&digest);
    if !right {
        let login = Login {
            digest,
            net: net(ex.client),
            hash: hash.clone(),
            known,
            password: Zeroizing::new(password.to_vec()),
        };
        let answer = match logins.ask(login) {
            Asked::Right => Some(true),
            Asked::Waits(answer) => tokio::select! {
                biased;
                right = answer => right.ok(),
                () = body.client_left() => return Err(Refusal::Gone),
            },
            Asked::Full => None,
        };
        let Some(answer) = answer else {
            ex.refused = Some(Refused {
                by: RefusedBy::Logins,
                retry_after: 1,
            });
            return Err(Refusal::Failed(Status::SERVICE_UNAVAILABLE));
        };
        right = answer;
        if right {
            core.logins.borrow_mut().add(digest);
        }
    }
    if !right {
        return Err(refuse(step, ex));
    }

    let fields = &mut ex.req.fields;
    if !step.forward_authorization {
        fields.remove_known(Known::Authorization);
    }
    if let Some(header) = &step.user_header {
        remove(fields, &header.name);
        fields.append(header, name);
        fields.mark_told(None);
    }
    Ok(())
}

fn refuse(step: &BasicPlan, ex: &mut Exchange) -> Refusal {
    if let Some(auth) = &mut ex.auth {
        auth.challenges.push(ex.arena.push(&step.challenge));
    }
    Refusal::Denied(Status::UNAUTHORIZED)
}

struct Credentials {
    text: Zeroizing<Vec<u8>>,
    colon: usize,
}

impl Credentials {
    fn of(fields: &Fields) -> Option<Credentials> {
        let mut values = fields.values_known(Known::Authorization);
        let (Some(value), None) = (values.next(), values.next()) else {
            return None;
        };
        let (scheme, coded) = value.split_at_checked(b"basic ".len())?;
        if !scheme.eq_ignore_ascii_case(b"basic ") {
            return None;
        }
        let coded = std::str::from_utf8(coded).ok()?.trim_start_matches(' ');
        let text = Zeroizing::new(Base64::decode_vec(coded).ok()?);
        if text.iter().any(u8::is_ascii_control) {
            return None;
        }
        let colon = text.iter().position(|&b| b == b':')?;
        Some(Credentials { text, colon })
    }

    fn parts(&self) -> (&[u8], &[u8]) {
        (&self.text[..self.colon], &self.text[self.colon + 1..])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parts(values: &[&str]) -> Option<(String, String)> {
        let mut fields = Fields::default();
        for value in values {
            fields.push(b"authorization", value.as_bytes());
        }
        let credentials = Credentials::of(&fields)?;
        let text = |part: &[u8]| String::from_utf8_lossy(part).into_owned();
        let (name, password) = credentials.parts();
        Some((text(name), text(password)))
    }

    #[test]
    fn one_field_with_a_name_and_a_password_is_taken() {
        let coded = |text: &str| Base64::encode_string(text.as_bytes());
        let basic = |text: &str| format!("Basic {}", coded(text));
        for (value, name, password) in [
            (
                "Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ==".into(),
                "Aladdin",
                "open sesame",
            ),
            ("Basic dGVzdDoxMjPCow==".into(), "test", "123£"),
            (format!("bASIC   {}", coded("a:b")), "a", "b"),
            (basic("a:b:c"), "a", "b:c"),
            (basic("a:"), "a", ""),
            (basic(":b"), "", "b"),
            (basic(" a : b "), " a ", " b "),
        ] {
            let want = Some((name.to_owned(), password.to_owned()));
            assert_eq!(parts(&[&value]), want, "{value}");
        }
        let good = basic("a:b");
        assert_eq!(parts(&[]), None);
        assert_eq!(parts(&[&good, &good]), None);
        for value in [
            "",
            "Basic",
            "Basic ",
            "Basic Og",
            "Basic YTpi=",
            "Basic YTo=\tYTo=",
            "Basic YTo=, Basic YTo=",
            "Basic YTp=",
            "Basic a:b",
            "Basic -_8=",
            "BasicYTpi",
            "Basic\tYTpi",
            "Bearer YTpi",
            "Digest username=\"a\"",
            "Basic\u{a0}YTpi",
            &basic("ab"),
            &basic("a\n:b"),
            &basic("a:b\0"),
            &basic("a:\x7f"),
        ] {
            assert_eq!(parts(&[value]), None, "{value:?}");
        }
    }
}
