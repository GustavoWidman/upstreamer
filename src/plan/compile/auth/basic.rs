//! Lowering of `basicAuth` steps. No diagnostic has a password hash in it, nor anything that may
//! be one: a value that is not what it should be is not shown.

use super::super::{Compiler, Ctx, Where};
use super::unwritable;
use crate::auth::folded;
use crate::auth::password::{self, Hash, holds_hash};
use crate::config::auth::BasicAuthSpec;
use crate::msg::{HeaderName, Known};
use crate::plan::{BasicPlan, User};
use std::path::Path;
use std::sync::Arc;

const DEFAULT_REALM: &str = "restricted";

impl Compiler<'_> {
    /// Errors: inside an error route; both of `users` and `usersFile`, or neither, or no user in
    /// them; a name that no request can carry, or that is there twice; a hash that is none, or
    /// takes too much work; a realm that is not printable ASCII; a `userHeader` that auth steps
    /// may not write.
    pub(in crate::plan::compile) fn basic_auth(
        &mut self,
        spec: &BasicAuthSpec,
        ctx: Ctx,
        at: &Where,
    ) -> Option<BasicPlan> {
        self.no_error_route("basicAuth", ctx, at)?;
        self.logins = true;
        self.site.passwords = true;
        let users = self.users(spec, at);
        let user_header = spec
            .user_header
            .as_deref()
            .map(|name| self.user_header(name, &at.at("userHeader")));
        self.writes(user_header.iter().flatten());
        let realm = spec.realm.as_deref().unwrap_or(DEFAULT_REALM);
        if !realm.bytes().all(|b| matches!(b, b' '..=b'~')) {
            self.error(&at.at("realm"), "a realm is printable ASCII");
        }
        let realm = realm.replace('\\', "\\\\").replace('"', "\\\"");
        Some(BasicPlan {
            users: users?.into(),
            challenge: format!("Basic realm=\"{realm}\", charset=\"UTF-8\"")
                .into_bytes()
                .into(),
            user_header: user_header.flatten(),
            forward_authorization: spec.forward_authorization,
        })
    }

    fn user_header(&mut self, name: &str, at: &Where) -> Option<HeaderName> {
        let Some(header) = HeaderName::new(name) else {
            self.error(at, format!("{name:?} is not a header field name"));
            return None;
        };
        let spelled = folded(&header.name);
        let refused = unwritable(name, &spelled).or_else(|| {
            (Known::from_lowercase(&spelled) == Known::Authorization)
                .then(|| "`Authorization` holds the password; name another field".to_owned())
        });
        match refused {
            None => Some(header),
            Some(message) => {
                self.error(at, message);
                None
            }
        }
    }

    /// The users of a step, by name.
    fn users(&mut self, spec: &BasicAuthSpec, at: &Where) -> Option<Vec<User>> {
        let users: Vec<Option<User>> = match (&spec.users, &spec.users_file) {
            (Some(_), Some(_)) => {
                self.error(at, "`users` and `usersFile` are both given; keep one");
                return None;
            }
            (None, None) => {
                self.error(at, "a `basicAuth` step needs `users` or `usersFile`");
                return None;
            }
            (Some(users), None) => {
                let at = at.at("users");
                let users = users.0.iter();
                users
                    .map(|(name, hash)| self.user(name, hash, "", &at))
                    .collect()
            }
            (None, Some(path)) => {
                let at = at.at("usersFile");
                if !path.is_absolute() {
                    self.error(&at, "`usersFile` is an absolute path");
                    return None;
                }
                match self.sources.read(path) {
                    Ok(bytes) => self.users_file(path, &bytes, &at),
                    Err(e) => {
                        let message = format!("cannot read {}: {e}", path.display());
                        if self.sources.without_secrets() {
                            self.warn(&at, message + "; its users are not checked");
                            return Some(Vec::new());
                        }
                        self.error(&at, message);
                        return None;
                    }
                }
            }
        };
        let listed = users.len();
        let mut users: Vec<User> = users.into_iter().flatten().collect();
        // Each user that is wrong has its error.
        if users.len() < listed {
            return None;
        }
        if users.is_empty() {
            let Some(path) = &spec.users_file else {
                self.error(at, "there are no users, so nobody could pass");
                return None;
            };
            // Whoever takes the last user out of a file ends that access too.
            let message = format!("{} has no users, so nobody passes", path.display());
            self.warn(&at.at("usersFile"), message);
        }
        users.sort_by(|a, b| a.name.cmp(&b.name));
        for pair in users.windows(2).filter(|p| p[0].name == p[1].name) {
            let message = format!("{} is there twice", password::user(&pair[0].name));
            self.error(&at.at("usersFile"), message);
        }
        Some(users)
    }

    /// The users of a file: a `name:hash` line each, among empty lines and comments. `None` for a
    /// line that is wrong.
    fn users_file(&mut self, path: &Path, bytes: &[u8], at: &Where) -> Vec<Option<User>> {
        let mut users = Vec::new();
        // Some editors start a file with a byte order mark.
        let bytes = bytes.strip_prefix("\u{feff}".as_bytes()).unwrap_or(bytes);
        for (n, line) in (1..).zip(bytes.split(|&b| b == b'\n')) {
            let place = format!("{} line {n}: ", path.display());
            let Ok(line) = std::str::from_utf8(line) else {
                self.error(at, format!("{place}not UTF-8"));
                users.push(None);
                continue;
            };
            let line = line.trim_end();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((name, hash)) = line.split_once(':') else {
                self.error(at, format!("{place}not `name:hash`"));
                users.push(None);
                continue;
            };
            users.push(self.user(name, hash, &place, at));
        }
        users
    }

    /// One user, from `place`, which starts a message about it.
    fn user(&mut self, name: &str, hash: &str, place: &str, at: &Where) -> Option<User> {
        // Nor is a name shown here, as a hash may be in it.
        let wrong = if name.is_empty() {
            Some("is empty".to_owned())
        } else if holds_hash(name) {
            Some("has a hash in it".to_owned())
        } else if name.starts_with('$') {
            Some("starts with `$`, as a hash does".to_owned())
        } else if name.contains(':') {
            Some("has a `:`, which ends the name in a request".to_owned())
        } else if let Some(c) = name.chars().find(|&c| unseen(c)) {
            Some(format!(
                "has U+{:04X} in it, which nobody sees",
                u32::from(c)
            ))
        } else if name.trim() != name {
            Some("has a space at its start or end".to_owned())
        } else {
            None
        };
        if let Some(wrong) = wrong {
            self.error(at, format!("{place}a user's name {wrong}"));
            return None;
        }
        match Hash::parse(hash) {
            Ok(hash) => Some(User {
                name: name.into(),
                hash: Arc::new(hash),
            }),
            Err(wrong) => {
                let user = password::user(name);
                self.error(at, format!("{place}the password of {user} {wrong}"));
                None
            }
        }
    }
}

/// Whether a name with `c` looks like one without it, or with a common space: control characters,
/// all other white space, and what Unicode calls `Default_Ignorable_Code_Point`.
fn unseen(c: char) -> bool {
    c.is_control()
        || (c.is_whitespace() && c != ' ')
        || matches!(c,
            '\u{ad}' | '\u{34f}' | '\u{61c}' | '\u{115f}'..='\u{1160}' | '\u{17b4}'..='\u{17b5}'
            | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}' | '\u{3164}' | '\u{fe00}'..='\u{fe0f}' | '\u{feff}'
            | '\u{ffa0}' | '\u{fff0}'..='\u{fff8}' | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}')
}

#[cfg(test)]
mod tests {
    use crate::config::{self, Format};
    use crate::plan::compile::{Sources, compile};
    use crate::plan::{Action, BasicPlan, Check, Diagnostic, Plan};
    use serde_json::{Value, json};
    use std::path::Path;

    const HASH: &str = "$2b$06$m0CrhHm10qJ3lXRY.5zDGO3rS2KdeeWLuGmsfGlMfOxih58VYVfxe";

    /// One file, `/users`, if it is there.
    struct File(Option<Vec<u8>>, bool);

    impl Sources for File {
        fn read(&self, path: &Path) -> std::io::Result<Vec<u8>> {
            assert_eq!(path, "/users");
            self.0.clone().ok_or(std::io::ErrorKind::NotFound.into())
        }
        fn without_secrets(&self) -> bool {
            self.1
        }
    }

    fn compiled(step: &Value, file: &File) -> Result<(Plan, Vec<Diagnostic>), Vec<String>> {
        let config = json!({ "version": 1, "sites": [
            { "name": "a", "hosts": ["*"], "routes": [{ "basicAuth": step }] },
        ] });
        let config = config::parse_config(Format::Json, config.to_string().as_bytes())
            .map_err(|e| vec![format!("{}: {}", e.pointer, e.message)])?;
        compile(&config.value, file, 1)
            .map_err(|diagnostics| diagnostics.iter().map(ToString::to_string).collect())
    }

    fn step(plan: &Plan) -> &BasicPlan {
        match &plan.sites[0].routes.steps[0].action {
            Action::Auth(step) => match &step.check {
                Check::Basic(plan) => plan,
                other => panic!("{other:?}"),
            },
            other => panic!("{other:?}"),
        }
    }

    fn names(plan: &BasicPlan) -> Vec<&str> {
        plan.users.iter().map(|user| &*user.name).collect()
    }

    #[test]
    fn a_step_has_its_defaults() {
        let users = json!({ "users": { "b": HASH, "a": HASH } });
        let (plan, warnings) = compiled(&users, &File(None, false)).unwrap();
        assert!(warnings.is_empty());
        assert!(plan.logins);
        assert!(plan.identity.as_ref().unwrap().names.is_empty());
        let step = step(&plan);
        assert_eq!(names(step), ["a", "b"]);
        assert_eq!(
            &*step.challenge,
            b"Basic realm=\"restricted\", charset=\"UTF-8\""
        );
        assert!(step.user_header.is_none() && !step.forward_authorization);
    }

    #[test]
    fn a_step_has_what_it_says() {
        let all = json!({
            "users": { "a": HASH },
            "realm": "the \"admin\" \\ area",
            "userHeader": "Remote-User",
            "forwardAuthorization": true,
        });
        let (plan, _) = compiled(&all, &File(None, false)).unwrap();
        let names = &plan.identity.as_ref().unwrap().names;
        assert_eq!(
            names.iter().map(|n| &**n).collect::<Vec<_>>(),
            [b"remote-user"]
        );
        let step = step(&plan);
        assert_eq!(
            &*step.challenge,
            br#"Basic realm="the \"admin\" \\ area", charset="UTF-8""#
        );
        assert!(step.user_header.is_some() && step.forward_authorization);
    }

    #[test]
    fn a_file_has_a_user_a_line() {
        let file = |text: &str| File(Some(text.replace("HASH", HASH).into()), false);
        let users = json!({ "usersFile": "/users" });
        let good = file("# people\n\nzoe:HASH\r\nan na:HASH  \n\n#x:y\njosé:HASH");
        let (plan, _) = compiled(&users, &good).unwrap();
        assert_eq!(names(step(&plan)), ["an na", "josé", "zoe"]);
        for (text, wants) in [
            ("a:HASH\nb:HASH\na:HASH", &["user \"a\" is there twice"][..]),
            (
                "a$b:hunter2\na$b:HASH\na$b:HASH",
                &["/users line 1: the password of a user with `$` in the name is neither"],
            ),
            (
                "a$b:HASH\na$b:HASH",
                &["a user with `$` in the name is there twice"],
            ),
            (
                "a:HASH\n\u{feff}b:HASH\nz HASH: x",
                &[
                    "/users line 2: a user's name has U+FEFF",
                    "/users line 3: a user's name has a hash in it",
                ],
            ),
            (
                "a:HASH\nHASH\n:HASH\nb:hunter2\nHASH:c\n b:HASH",
                &[
                    "/users line 2: not `name:hash`",
                    "/users line 3: a user's name is empty",
                    "/users line 4: the password of user \"b\" is neither a bcrypt hash",
                    "/users line 5: a user's name has a hash in it",
                    "/users line 6: a user's name has a space at its start or end",
                ],
            ),
        ] {
            let errors = compiled(&users, &file(text)).err().unwrap();
            assert_eq!(errors.len(), wants.len(), "{errors:?}");
            for (error, want) in errors.iter().zip(wants) {
                assert!(error.contains(want), "{error}");
                assert!(
                    !["$2b$", "hunter2", "a$b"].iter().any(|s| error.contains(s)),
                    "{error}"
                );
            }
        }
        let bytes = File(Some([b"a\xff:", HASH.as_bytes()].concat()), false);
        let errors = compiled(&users, &bytes).err().unwrap();
        assert!(errors[0].contains("/users line 1: not UTF-8"), "{errors:?}");
    }

    #[test]
    fn a_byte_order_mark_is_no_part_of_the_first_name() {
        let users = json!({ "usersFile": "/users" });
        for text in ["\u{feff}a:HASH\nb:HASH", "\u{feff}# two\na:HASH\nb:HASH"] {
            let file = File(Some(text.replace("HASH", HASH).into()), false);
            let (plan, _) = compiled(&users, &file).unwrap();
            assert_eq!(names(step(&plan)), ["a", "b"]);
        }
    }

    #[test]
    fn a_file_without_users_is_a_warning() {
        let users = json!({ "usersFile": "/users" });
        for text in ["", "\u{feff}", "\n# nobody\n"] {
            let file = File(Some(text.into()), false);
            let (plan, warnings) = compiled(&users, &file).unwrap();
            assert!(names(step(&plan)).is_empty());
            assert_eq!(warnings.len(), 1);
            let warning = warnings[0].to_string();
            assert!(
                warning.contains("basicAuth/usersFile: /users has no users, so nobody passes"),
                "{warning}"
            );
        }
    }

    #[test]
    fn a_missing_file_is_an_error_only_where_requests_are_served() {
        let users = json!({ "usersFile": "/users", "userHeader": "X-User" });
        let errors = compiled(&users, &File(None, false)).err().unwrap();
        assert!(errors[0].contains("cannot read /users: "), "{errors:?}");
        let (plan, warnings) = compiled(&users, &File(None, true)).unwrap();
        assert!(names(step(&plan)).is_empty());
        assert!(warnings[0].message.contains("cannot read /users: "));
        // A file that is there is read, and has to be right.
        let errors = compiled(&users, &File(Some(b"a:b".into()), true));
        assert!(errors.is_err());
    }

    #[test]
    fn invalid_steps_fail_without_showing_a_value() {
        let with = |key: &str, value: Value| {
            let mut step = json!({ "users": { "a": HASH } });
            step[key] = value;
            step
        };
        let user = |name: &str| json!({ "users": { name: HASH } });
        for (step, at, want) in [
            (json!({}), "", "needs `users` or `usersFile`"),
            (json!({ "users": {} }), "", "there are no users"),
            (with("usersFile", json!("/users")), "", "both given"),
            (
                json!({ "usersFile": format!("a:{HASH}") }),
                "/usersFile",
                "an absolute path",
            ),
            (
                json!({ "users": { "a": "hunter2" } }),
                "/users",
                "user \"a\" is neither",
            ),
            (
                json!({ "users": { "a": HASH.replace("06", "16") } }),
                "/users",
                "user \"a\" has a bcrypt cost",
            ),
            (user(""), "/users", "name is empty"),
            (user(HASH), "/users", "has a hash in it"),
            (user(&format!("a {HASH}")), "/users", "has a hash in it"),
            (user("$a"), "/users", "starts with `$`"),
            (user("a:b"), "/users", "has a `:`"),
            (user("a\u{7f}"), "/users", "has U+007F"),
            (user("a\u{200b}b"), "/users", "has U+200B"),
            (user("\u{e0041}a"), "/users", "has U+E0041"),
            (user("a\u{a0}b"), "/users", "has U+00A0"),
            (user("a "), "/users", "a space at its start or end"),
            (
                with("realm", json!("caf\u{e9}")),
                "/realm",
                "printable ASCII",
            ),
            (
                with("realm", json!("a\r\nb: c")),
                "/realm",
                "printable ASCII",
            ),
            (
                with("userHeader", json!("a b")),
                "/userHeader",
                "not a header field name",
            ),
            (
                with("userHeader", json!("authorization")),
                "/userHeader",
                "holds the password",
            ),
            (
                with("userHeader", json!("Cookie")),
                "/userHeader",
                "needs its own",
            ),
            (
                with("userHeader", json!("Content_Length")),
                "/userHeader",
                "framing",
            ),
            (
                with("userHeader", json!("X-Real-IP")),
                "/userHeader",
                "a proxy step writes",
            ),
            // Those that do not fit the schema.
            (json!(HASH), "", "expected a map with `users`"),
            (json!([HASH]), "", "expected a map with `users`"),
            (json!(12345), "", "expected a map with `users`"),
            (json!({ "users": 12345 }), "/users", "from names to hashes"),
            (json!({ "users": 1.5 }), "/users", "from names to hashes"),
            (json!({ "users": -12345 }), "/users", "from names to hashes"),
            (json!({ "users": true }), "/users", "from names to hashes"),
            (json!({ "users": HASH }), "/users", "from names to hashes"),
            (json!({ "users": [HASH] }), "/users", "from names to hashes"),
            (
                json!({ "users": { "a": [HASH] } }),
                "/users",
                "user \"a\" has a hash that is not a string",
            ),
            (
                json!({ "users": { "a$b": 1 } }),
                "/users",
                "a user with `$` in the name has a hash that is not a string",
            ),
            (json!({ HASH: "a" }), "", "an unknown key"),
            (json!({ "hunter2": "a" }), "", "an unknown key"),
            (with("realm", json!(12345)), "/realm", "expected a string"),
            (
                with("userHeader", json!([HASH])),
                "/userHeader",
                "expected a string",
            ),
            (
                with("usersFile", json!({ HASH: 1 })),
                "/usersFile",
                "expected a string",
            ),
            (
                with("forwardAuthorization", json!("hunter2")),
                "/forwardAuthorization",
                "expected true or false",
            ),
        ] {
            let errors = compiled(&step, &File(None, false)).err().unwrap();
            assert_eq!(errors.len(), 1, "{errors:?}");
            let error = &errors[0];
            assert!(
                error.contains(&format!("/sites/0/routes/0/basicAuth{at}: ")),
                "{error}"
            );
            assert!(error.contains(want), "{error}");
            for secret in ["$2b$", "m0Crh", "hunter2", "12345", "1.5", "a$b"] {
                assert!(!error.contains(secret), "{error}");
            }
        }
    }

    #[test]
    fn nothing_is_there_twice() {
        let error = |step: &str| {
            let step = step.replace("HASH", HASH);
            let site = format!(
                r#"{{ "name": "a", "hosts": ["*"], "routes": [{{ "basicAuth": {step} }}] }}"#
            );
            let config = format!(r#"{{ "version": 1, "sites": [{site}] }}"#);
            let config = config::parse_config(Format::Json, config.as_bytes());
            let e = config.err().unwrap();
            format!("{}: {}", e.pointer, e.message)
        };
        for (step, want) in [
            (
                r#"{ "users": { "a": "HASH", "b": "HASH", "a": "HASH" } }"#,
                "/users: user \"a\" is there twice",
            ),
            (
                r#"{ "users": { "a$b": "HASH", "a$b": "HASH" } }"#,
                "/users: a user with `$` in the name is there twice",
            ),
            (
                r#"{ "users": { "a": "HASH" }, "users": { "b": "HASH" } }"#,
                ": `users` is there twice",
            ),
            // Broken JSON there is no way to see a hash either.
            (r#"{ "users": { "HASH": oops } }"#, "/users/...: expected"),
        ] {
            let error = error(step);
            let want = format!("/sites/0/routes/0/basicAuth{want}");
            assert!(error.starts_with(&want), "{error}");
        }
    }

    #[test]
    fn an_error_route_has_no_step() {
        let config = json!({ "version": 1, "sites": [{
            "name": "a", "hosts": ["*"], "routes": [],
            "errors": [{ "routes": [{ "basicAuth": { "users": { "a": HASH } } }] }],
        }] });
        let config = config::parse_config(Format::Json, config.to_string().as_bytes());
        let config = config.unwrap_or_else(|e| panic!("{}", e.message)).value;
        let errors = compile(&config, &File(None, false), 1).err().unwrap();
        assert_eq!(errors.len(), 1);
        assert!(
            errors[0]
                .message
                .contains("`basicAuth` is not allowed in an error route")
        );
    }

    #[test]
    fn a_config_shows_no_hash_when_it_is_printed() {
        let step = json!({ "users": { "alice": HASH } });
        let config = json!({ "version": 1, "sites": [
            { "name": "a", "hosts": ["*"], "routes": [{ "basicAuth": step }] },
        ] });
        let config = config::parse_config(Format::Json, config.to_string().as_bytes());
        let config = config.unwrap_or_else(|e| panic!("{}", e.message)).value;
        let (plan, _) = compiled(&step, &File(None, false)).unwrap();
        for printed in [format!("{config:?}"), format!("{plan:?}")] {
            assert!(printed.contains("alice") && !printed.contains("m0Crh"));
        }
    }
}
