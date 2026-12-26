//! Lowering of auth steps: `forwardAuth` here, `basicAuth` in `auth/basic.rs`.

mod basic;

use super::{Compiler, Ctx, Where};
use crate::auth::{Identity, folded};
use crate::config::auth::{Copy, Denied, ForwardAuthSpec};
use crate::msg::{HeaderName, Known, RequestHead, Version};
use crate::plan::template::Scope;
use crate::plan::{
    Action, Block, CopyPlan, ForwardPlan, HeaderOp, OriginId, ProxyPlan, Target, client_field,
};
use std::time::Duration;

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);

impl Compiler<'_> {
    /// Errors: inside an error route; a `to` that is no `http` or `https` URL; a name in
    /// `copyHeaders` or `user` that is no field name; a field in `copyHeaders` that requests
    /// need for themselves, that a proxy step writes, or that is written twice; a `timeout` of
    /// 0; `Host` removed from the auth request.
    pub(super) fn forward_auth(
        &mut self,
        spec: &ForwardAuthSpec,
        ctx: Ctx,
        at: &Where,
        scope: &mut Scope<'_>,
    ) -> Option<ForwardPlan> {
        self.no_error_route("forwardAuth", ctx, at)?;
        let server = self.auth_server(spec, at);
        let copies = self.copies(&spec.copy_headers.0, &at.at("copyHeaders"));
        let user = spec.user.as_deref().map(|name| {
            let user = HeaderName::new(name);
            if user.is_none() {
                self.error(
                    &at.at("user"),
                    format!("{name:?} is not a header field name"),
                );
            }
            user
        });
        let timeout = spec.timeout.map_or(DEFAULT_TIMEOUT, |t| t.0);
        if timeout.is_zero() {
            self.error(&at.at("timeout"), "a timeout of 0 lets no request pass");
        }
        let headers = self.header_ops(&spec.headers, &at.at("headers"), scope);
        if let Some(op) = headers.iter().find(|op| removes_host(op)) {
            let name = spec.headers.keys().find(|k| k.eq_ignore_ascii_case("host"));
            self.error(
                &at.at("headers").key(name.map_or("Host", |k| k)),
                "a request needs a Host",
            );
        }
        self.writes(copies.iter().map(|copy| &copy.to));
        let (origin, target) = server?;
        // The auth request names the host itself, with the port the client used.
        let mut forwarding = self.forwarding(&spec.headers);
        forwarding.forwarded_host = false;
        Some(ForwardPlan {
            host: self.upstreams.origins[usize::from(origin.0)]
                .authority()
                .into_bytes()
                .into(),
            proxy: ProxyPlan {
                to: Target::Origin(origin),
                headers: Box::new([]),
                dial_timeout: timeout,
                response_header_timeout: Some(timeout),
                tunnel_idle: None,
                early_hints: false,
                forwarding,
            },
            target,
            headers: headers.into(),
            copies: copies.into(),
            user: user.flatten(),
            errors: spec.denied == Denied::Errors,
        })
    }

    /// `None`, with an error, for an auth step inside an error route.
    fn no_error_route(&mut self, step: &str, ctx: Ctx, at: &Where) -> Option<()> {
        if ctx.in_error_route {
            self.error(
                at,
                format!(
                    "`{step}` is not allowed in an error route: the request it would let through has already failed"
                ),
            );
            return None;
        }
        Some(())
    }

    /// Notes an auth step and the request fields it writes.
    fn writes<'n>(&mut self, fields: impl Iterator<Item = &'n HeaderName>) {
        // What the request goes on with is part of the key of the cached steps after it.
        self.site.told = true;
        let names = self.identity.get_or_insert_default();
        for field in fields.filter(|field| field.tag != Known::Authorization) {
            let name = folded(&field.name);
            if !names.contains(&name) {
                names.push(name);
            }
        }
    }

    /// The origin that `to` names, and the target its path and query make.
    fn auth_server(&mut self, spec: &ForwardAuthSpec, at: &Where) -> Option<(OriginId, Box<[u8]>)> {
        let to = &spec.to;
        let to_at = at.at("to");
        let skip_verify = spec.tls_skip_verify.then(|| at.at("tlsSkipVerify"));
        let authority = to.find("://").map_or(0, |i| i + 3);
        let (origin, target) = match to[authority..].find(['/', '?', '#']) {
            Some(i) => to.split_at(authority + i),
            None => (&**to, "/"),
        };
        let origin = self.auth_origin(origin, &to_at, skip_verify.as_ref());
        let target = match target.starts_with('/') {
            true => target.to_owned(),
            false => format!("/{target}"),
        };
        let valid = target.bytes().all(|b| b.is_ascii_graphic())
            && RequestHead::new()
                .set_line(b"GET", target.as_bytes(), Version::Http11)
                .is_ok();
        if !valid {
            self.error(
                &to_at,
                format!("{target:?} is not a request target: a path and a query, percent-encoded"),
            );
            return None;
        }
        Some((origin?, target.into_bytes().into()))
    }

    fn copies(&mut self, copies: &[Copy], at: &Where) -> Vec<CopyPlan> {
        let mut out: Vec<CopyPlan> = Vec::new();
        for copy in copies {
            let at = at.key(&copy.at);
            let [Some(to), Some(from)] = [&copy.to, &copy.from].map(|n| HeaderName::new(n)) else {
                self.error(
                    &at,
                    format!("{:?} is not a header field name", bad_name(copy)),
                );
                continue;
            };
            let name = &copy.to;
            let spelled = folded(&to.name);
            let twice = || {
                let twice = out.iter().any(|c| folded(&c.to.name) == spelled);
                twice.then(|| {
                    format!(
                        "`{name}` is written twice; servers read `-`, `_` and `.` in a name as one"
                    )
                })
            };
            match unwritable(name, &spelled).or_else(twice) {
                Some(message) => self.error(&at, message),
                None => out.push(CopyPlan { from, to }),
            }
        }
        out
    }

    /// The fields that auth steps write, once every site is compiled. A step whose `when`
    /// never holds counts: the config trusts the field all the same.
    pub(super) fn identity(&mut self) -> Option<Identity> {
        self.identity.take().map(|names| Identity {
            names: names.into(),
        })
    }

    /// Tells every auth step of a site's finished `routes` where it is, and returns whether
    /// there is one.
    pub(super) fn place(&mut self, routes: &mut Block, at: &Where) -> bool {
        place(routes).unwrap_or_else(|TooFar| {
            self.error(
                at,
                "an auth step comes after more than 65535 steps of a list",
            );
            false
        })
    }
}

fn bad_name(copy: &Copy) -> &str {
    match HeaderName::new(&copy.to) {
        None => &copy.to,
        Some(_) => &copy.from,
    }
}

fn removes_host(op: &HeaderOp) -> bool {
    op.name.tag == Known::Host && op.value.is_none()
}

/// Why no auth step may write the request field `name`, whose [`folded`] name is `spelled`.
fn unwritable(name: &str, spelled: &[u8]) -> Option<String> {
    let tag = Known::from_lowercase(spelled);
    if tag.framing() || tag.hop_by_hop() {
        Some(format!(
            "`{name}` is a framing or hop-by-hop header, which only the protocol layer writes"
        ))
    } else if proxied(tag, spelled) {
        Some(format!("a proxy step writes `{name}` itself"))
    } else if tag != Known::Other && tag != Known::Authorization {
        Some(format!(
            "every request loses the fields that auth steps write, and needs its own `{name}`"
        ))
    } else {
        None
    }
}

/// Whether a proxy step writes the field of this [`folded`] name.
fn proxied(tag: Known, name: &[u8]) -> bool {
    matches!(
        tag,
        Known::XForwardedFor | Known::XForwardedProto | Known::XForwardedHost
    ) || client_field(name).is_some()
}

/// An auth step that has more than 65535 steps before it in a block.
#[derive(Debug, PartialEq, Eq)]
struct TooFar;

/// Fills in [`AuthPlan::at`] of every auth step in `block`; whether there is one.
fn place(block: &mut Block) -> Result<bool, TooFar> {
    fn walk(block: &mut Block, at: &mut Vec<u16>) -> Result<bool, TooFar> {
        let mut found = false;
        for (index, step) in block.steps.iter_mut().enumerate() {
            let known = u16::try_from(index);
            at.push(known.unwrap_or(u16::MAX));
            let here = match &mut step.action {
                Action::Auth(auth) => {
                    auth.at = at.as_slice().into();
                    true
                }
                Action::Block(nested) => walk(nested, at)?,
                _ => false,
            };
            at.pop();
            if here && known.is_err() {
                return Err(TooFar);
            }
            found |= here;
        }
        Ok(found)
    }
    walk(block, &mut Vec::new())
}

#[cfg(test)]
mod tests {
    use crate::config::{self, Format};
    use crate::plan::compile::{FileSystem, compile};
    use crate::plan::{Action, Block, Check, ForwardPlan, Plan, Target};
    use serde_json::{Value, json};
    use std::time::Duration;

    fn compiled(config: Value) -> Result<Plan, Vec<String>> {
        let config = config::parse_config(Format::Json, config.to_string().as_bytes())
            .unwrap_or_else(|e| panic!("{}: {}", e.pointer, e.message))
            .value;
        match compile(&config, &FileSystem, 1) {
            Ok((plan, _)) => Ok(plan),
            Err(diagnostics) => Err(diagnostics.iter().map(ToString::to_string).collect()),
        }
    }

    fn site(routes: Value) -> Value {
        json!({ "version": 1, "sites": [{ "name": "a", "hosts": ["*"], "routes": routes }] })
    }

    fn asks(action: &Action) -> &ForwardPlan {
        match action {
            Action::Auth(step) => match &step.check {
                Check::Forward(plan) => plan,
                other => panic!("{other:?}"),
            },
            other => panic!("{other:?}"),
        }
    }

    fn step(plan: &Plan) -> &ForwardPlan {
        asks(&plan.sites[0].routes.steps[0].action)
    }

    fn text(bytes: &[u8]) -> &str {
        std::str::from_utf8(bytes).unwrap()
    }

    #[test]
    fn a_step_has_its_defaults() {
        let plan = compiled(site(json!([
            { "forwardAuth": { "to": "http://auth.lan:9091/api/check?rd=%2F" } },
        ])))
        .unwrap();
        let step = step(&plan);
        assert_eq!(text(&step.target), "/api/check?rd=%2F");
        assert_eq!(text(&step.host), "auth.lan:9091");
        let ten = Duration::from_secs(10);
        assert_eq!(step.proxy.dial_timeout, ten);
        assert_eq!(step.proxy.response_header_timeout, Some(ten));
        assert!(!step.errors && step.user.is_none() && step.copies.is_empty());
        assert!(plan.sites[0].guarded);
        assert!(plan.identity.unwrap().names.is_empty());
    }

    #[test]
    fn a_url_without_a_path_asks_for_the_root() {
        for (to, target, host) in [
            ("http://10.0.0.1", "/", "10.0.0.1"),
            ("https://auth.lan?a=b", "/?a=b", "auth.lan"),
            ("https://[::1]:444/x", "/x", "[::1]:444"),
        ] {
            let plan = compiled(site(json!([{ "forwardAuth": { "to": to } }]))).unwrap();
            let step = step(&plan);
            assert_eq!((text(&step.target), text(&step.host)), (target, host));
        }
    }

    #[test]
    fn the_names_of_every_site_are_collected_once_and_folded() {
        let ask =
            |copy: Value| json!({ "forwardAuth": { "to": "http://a/", "copyHeaders": copy } });
        let never = json!({ "when": { "any": [] }, "forwardAuth": {
            "to": "http://a/", "copyHeaders": ["X-Never"],
        } });
        let plan = compiled(json!({ "version": 1, "sites": [
            { "name": "open", "hosts": ["o"], "routes": [{ "respond": {} }] },
            { "name": "a", "hosts": ["a"], "routes": [
                { "routes": [ask(json!(["Remote-User", "Authorization"]))] },
            ] },
            { "name": "b", "hosts": ["b"], "routes": [
                ask(json!({ "remote_user": "X-Auth-Request-User", "X.Mail": "X-Mail" })),
                never,
            ] },
        ] }))
        .unwrap();
        let identity = plan.identity.unwrap();
        let names: Vec<&str> = identity.names.iter().map(|n| text(n)).collect();
        assert_eq!(names, ["remote-user", "x-mail", "x-never"]);
        let guarded: Vec<bool> = plan.sites.iter().map(|s| s.guarded).collect();
        assert_eq!(guarded, [false, true, true]);
        let step = asks(&plan.sites[2].routes.steps[0].action);
        assert_eq!(text(&step.copies[1].from.name), "x-auth-request-user");
        assert_eq!(text(&step.copies[1].to.name), "remote_user");
    }

    #[test]
    fn invalid_steps_fail_at_their_pointer() {
        let ask = |more: Value| {
            let mut step = json!({ "to": "http://127.0.0.1:9/check" });
            for (key, value) in more.as_object().unwrap() {
                step[key] = value.clone();
            }
            step
        };
        let cases = [
            (
                json!({ "to": "127.0.0.1:9/check" }),
                "/to",
                "write it as http://host:port",
            ),
            (json!({ "to": "http:///check" }), "/to", "no host"),
            (json!({ "to": "http://u@h/check" }), "/to", "no user info"),
            (
                json!({ "to": "http://h/a#b" }),
                "/to",
                "is not a request target",
            ),
            (
                json!({ "to": "http://h/a b" }),
                "/to",
                "is not a request target",
            ),
            (
                json!({ "to": "http://h/%zz" }),
                "/to",
                "is not a request target",
            ),
            (
                json!({ "tlsSkipVerify": true }),
                "/tlsSkipVerify",
                "applies to an https upstream",
            ),
            (json!({ "timeout": "0s" }), "/timeout", "a timeout of 0"),
            (
                json!({ "user": "a b" }),
                "/user",
                "\"a b\" is not a header field name",
            ),
            (
                json!({ "headers": { "host": false } }),
                "/headers/host",
                "a request needs a Host",
            ),
            (
                json!({ "headers": { "Connection": "x" } }),
                "/headers/Connection",
                "hop-by-hop",
            ),
            (
                json!({ "headers": { "X": "{nope}" } }),
                "/headers/X",
                "nope",
            ),
            (
                json!({ "copyHeaders": ["a b"] }),
                "/copyHeaders/0",
                "not a header field name",
            ),
            (
                json!({ "copyHeaders": { "X": "a b" } }),
                "/copyHeaders/X",
                "\"a b\" is not a header",
            ),
            (
                json!({ "copyHeaders": ["X", "Cookie"] }),
                "/copyHeaders/1",
                "needs its own `Cookie`",
            ),
            (
                json!({ "copyHeaders": ["Host"] }),
                "/copyHeaders/0",
                "needs its own `Host`",
            ),
            (
                json!({ "copyHeaders": ["Content_Type"] }),
                "/copyHeaders/0",
                "needs its own",
            ),
            (
                json!({ "copyHeaders": ["Content_Length"] }),
                "/copyHeaders/0",
                "a framing or hop-by-hop",
            ),
            (
                json!({ "copyHeaders": ["Upgrade"] }),
                "/copyHeaders/0",
                "a framing or hop-by-hop",
            ),
            (
                json!({ "copyHeaders": ["X_Real_IP"] }),
                "/copyHeaders/0",
                "a proxy step writes",
            ),
            (
                json!({ "copyHeaders": ["X-Forwarded-For"] }),
                "/copyHeaders/0",
                "a proxy step writes",
            ),
            (
                json!({ "copyHeaders": ["R-U", "r_u"] }),
                "/copyHeaders/1",
                "is written twice",
            ),
        ];
        for (more, pointer, message) in cases {
            let routes = json!([{ "forwardAuth": ask(more.clone()) }]);
            let errors = compiled(site(routes)).expect_err("an invalid step");
            let pointer = format!("/sites/0/routes/0/forwardAuth{pointer}:");
            assert_eq!(errors.len(), 1, "{more}: {errors:?}");
            assert!(errors[0].contains(&pointer), "{more}: {errors:?}");
            assert!(errors[0].contains(message), "{more}: {errors:?}");
        }
    }

    #[test]
    fn an_error_route_has_no_auth_step() {
        let errors = compiled(json!({ "version": 1, "sites": [{
            "name": "a", "hosts": ["*"],
            "errors": [{ "routes": [{ "forwardAuth": { "to": "http://a/" } }] }],
        }] }))
        .unwrap_err();
        assert_eq!(errors.len(), 1);
        assert!(
            errors[0]
                .contains("/sites/0/errors/0/routes/0/forwardAuth: `forwardAuth` is not allowed"),
            "{errors:?}"
        );
    }

    #[test]
    fn a_proxy_step_to_the_auth_server_sets_its_idle_timeout() {
        let ask = json!({ "forwardAuth": { "to": "http://127.0.0.1:9/check" } });
        let proxy = |idle: &str| {
            json!({ "proxy": {
            "to": "http://127.0.0.1:9", "timeouts": { "idle": idle },
        } })
        };
        for routes in [
            json!([ask, proxy("5s"), ask]),
            json!([ask, ask, proxy("5s")]),
        ] {
            let plan = compiled(site(routes)).unwrap();
            assert_eq!(plan.origins.len(), 1);
            assert_eq!(plan.origins[0].idle, Duration::from_secs(5));
            assert!(matches!(step(&plan).proxy.to, Target::Origin(_)));
        }
        let other =
            json!([ask, { "when": { "path": "/a" }, "proxy": "http://127.0.0.1:9" }, proxy("5s")]);
        let errors = compiled(site(other)).unwrap_err();
        assert!(
            errors[0].contains("already has idle timeout 2m"),
            "{errors:?}"
        );
    }

    #[test]
    fn a_step_past_the_places_that_have_a_name_is_an_error() {
        let routes = |before: usize| {
            let mut routes = vec![json!({ "maxBody": 1 }); before];
            routes.push(json!({ "forwardAuth": { "to": "http://a/" } }));
            json!([{ "routes": routes }])
        };
        let plan = compiled(site(routes(65535))).unwrap();
        let Action::Block(Block { steps, .. }) = &plan.sites[0].routes.steps[0].action else {
            panic!("nested routes");
        };
        let Action::Auth(step) = &steps[65535].action else {
            panic!("an auth step");
        };
        assert_eq!(*step.at, [0, 65535]);
        let errors = compiled(site(routes(65536))).unwrap_err();
        assert!(
            errors[0].contains("/sites/0/routes: an auth step comes after"),
            "{errors:?}"
        );
    }
}
