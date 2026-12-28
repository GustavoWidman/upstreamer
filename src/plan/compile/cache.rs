//! Lowering of `[cache]` and `proxy.cache`.

use super::{Compiler, Ctx, Where, fmt_duration};
use crate::cache::{policy, store::Store};
use crate::config::cache::{CacheSettings, CacheSpec, StoreSettings, Ttl};
use crate::config::{Dur, Members, ProxySpec, Size};
use crate::msg::{HeaderName, Known};
use crate::plan::template::{Placeholder, Scope};
use crate::plan::{
    Action, Block, CLIENT_FIELDS, CachePlan, CachedProxy, DiskSpec, HeaderOp, ProxyPlan, StoreSpec,
    Template, Terminal, client_field,
};
use std::sync::Arc;

const DEFAULT_SIZE: usize = 256 << 20;
/// Memory for the keys and heads of a store on disk.
const DEFAULT_MEMORY: usize = 64 << 20;
const MIN_SIZE: usize = Store::<policy::Freshness>::MIN_BUDGET;
/// A smaller slice costs a request more than it saves.
const MIN_SLICE: u64 = 64 << 10;
/// The statuses that `ttl` covers when it names none.
const COMMON: [u16; 3] = [200, 301, 302];

/// `[cache]`, compiled before the sites because cached steps read it.
pub(super) struct Settings {
    size: usize,
    disk: Option<DiskSpec>,
    max_object: usize,
    /// Some step is cached, so the plan has a store.
    used: bool,
}

impl Default for Settings {
    fn default() -> Settings {
        Settings {
            size: DEFAULT_SIZE,
            disk: None,
            max_object: DEFAULT_SIZE / 16,
            used: false,
        }
    }
}

impl Compiler<'_> {
    /// Errors: a `size` or `memory` the store cannot work with, a `maxObject` above an eighth of
    /// `size`, a `path` that depends on where the process starts, and a `memory` without one.
    pub(super) fn cache_settings(&mut self, settings: &StoreSettings, at: &Where) {
        let size = settings.size.map_or(DEFAULT_SIZE, bytes);
        if size < MIN_SIZE {
            self.error(&at.at("size"), "a cache needs at least 8 MiB");
            return;
        }
        self.cache.size = size;
        self.cache.max_object = size / 16;
        if let Some(max) = self.max_object(settings.max_object, at) {
            self.cache.max_object = max;
        }
        self.cache.disk = self.disk(settings, size, at);
    }

    fn disk(&mut self, settings: &StoreSettings, size: usize, at: &Where) -> Option<DiskSpec> {
        let Some(path) = &settings.path else {
            if settings.memory.is_some() {
                self.error(
                    &at.at("memory"),
                    "`memory` is for a cache with a `path`; without one, `size` is the memory",
                );
            }
            return None;
        };
        if !path.is_absolute() {
            self.error(
                &at.at("path"),
                format!("`{}` is not an absolute path", path.display()),
            );
        }
        let default = (size / 8).clamp(MIN_SIZE, DEFAULT_MEMORY);
        let memory = settings.memory.map_or(default, bytes);
        if memory < MIN_SIZE {
            self.error(
                &at.at("memory"),
                "a cache on disk needs at least 8 MiB of memory",
            );
        }
        Some(DiskSpec {
            path: path.clone(),
            memory,
        })
    }

    /// The store of the plan, when some step is cached. Warns about a `[cache]` that none uses.
    pub(super) fn cache_store(&mut self, configured: bool) -> Option<StoreSpec> {
        if !self.cache.used && configured {
            let at = Where {
                file: None,
                ptr: "/cache".to_owned(),
            };
            self.warn(&at, "no proxy step has `cache`, so nothing is stored");
        }
        self.cache.used.then_some(StoreSpec {
            size: self.cache.size,
            disk: self.cache.disk.take(),
        })
    }

    /// A proxy step's terminal; `at` is its `proxy` value. A step with `cache` turns the site's
    /// other proxy steps into ones that invalidate (see [`invalidating`]).
    ///
    /// Errors: `cache` in an error route; a `ttl` for a status that is never stored; a duration
    /// that is no whole number of seconds; a `maxObject` above an eighth of the store; a `slice`
    /// below 64 KiB, above `maxObject` or above a sixteenth of the store; a `by` that does not parse.
    pub(super) fn cached(
        &mut self,
        spec: &ProxySpec,
        proxy: ProxyPlan,
        ctx: Ctx,
        at: &Where,
        scope: &mut Scope<'_>,
    ) -> Option<Terminal> {
        let ProxySpec::Full(full) = spec else {
            return Some(Terminal::Proxy(proxy));
        };
        let Some(CacheSpec::On(settings)) = &full.cache else {
            return Some(Terminal::Proxy(proxy));
        };
        let at = at.at("cache");
        if ctx.in_error_route {
            self.error(
                &at,
                "`cache` is not allowed in an error route: its answer belongs to the request that failed",
            );
            return None;
        }
        self.cache.used = true;
        self.site.cached = true;
        let CacheSettings {
            ttl,
            stale_while_revalidate,
            stale_if_error,
            by,
            max_object,
            slice,
            status_header,
        } = settings;
        let ttl = self.ttl(ttl.as_ref(), &at.at("ttl"));
        let stale_while_revalidate =
            stale_while_revalidate.map_or(0, |d| self.seconds(d, &at.at("staleWhileRevalidate")));
        let stale_if_error = stale_if_error.map_or(0, |d| self.seconds(d, &at.at("staleIfError")));
        let max_object = self
            .max_object(*max_object, &at)
            .unwrap_or(self.cache.max_object);
        let slice = slice.map(|slice| slice.0);
        if let Some(slice) = slice {
            self.slice(slice, max_object, &at.at("slice"));
        }
        let mut templates = Vec::new();
        for (i, source) in by.iter().enumerate() {
            templates.push(self.template(source, &at.at("by").at(i), scope)?);
        }
        let (keyed, written) = varying(&proxy, &self.site.written);
        let cookies = proxy.headers.iter().all(|op| op.name.tag != Known::Cookie);
        let cache = CachePlan {
            step: identity(
                full,
                &proxy,
                by,
                (&ttl, stale_while_revalidate, stale_if_error),
                slice,
            ),
            ttl,
            stale_while_revalidate,
            stale_if_error,
            by: templates.into(),
            keyed,
            told: self.site.told,
            written: written.into(),
            cookies,
            max_object,
            slice,
            status_header: *status_header,
        };
        Some(Terminal::Cached(Arc::new(CachedProxy {
            proxy,
            cache: Some(cache),
        })))
    }

    fn ttl(&mut self, ttl: Option<&Ttl>, at: &Where) -> Box<[(u16, u32)]> {
        match ttl {
            None => Box::new([]),
            Some(Ttl::Common(d)) => {
                let seconds = self.seconds(*d, at);
                COMMON.map(|status| (status, seconds)).into()
            }
            Some(Ttl::ByStatus(map)) => map
                .iter()
                .map(|(&status, &d)| {
                    let at = at.at(status);
                    if !policy::status_is_stored(status) {
                        self.error(
                            &at,
                            format!("a response with status {status} is never stored"),
                        );
                    }
                    (status, self.seconds(d, &at))
                })
                .collect(),
        }
    }

    fn seconds(&mut self, d: Dur, at: &Where) -> u32 {
        if d.0.subsec_nanos() != 0 {
            let given = fmt_duration(d.0);
            self.error(at, format!("{given} is not a whole number of seconds"));
        }
        u32::try_from(d.0.as_secs()).unwrap_or(u32::MAX)
    }

    fn max_object(&mut self, max: Option<Size>, at: &Where) -> Option<usize> {
        let max = bytes(max?);
        let largest = self.cache.size / 8;
        if max > largest {
            self.error(
                &at.at("maxObject"),
                format!("the largest object is an eighth of the cache, {largest} bytes"),
            );
            return None;
        }
        Some(max)
    }

    fn slice(&mut self, slice: u64, max_object: usize, at: &Where) {
        // The copies under way share an eighth of the cache.
        let largest = self.cache.size / 16;
        if slice < MIN_SLICE {
            self.error(at, "a slice is at least 64 KiB");
        } else if slice > largest as u64 {
            self.error(
                at,
                format!("a slice is at most a sixteenth of the cache, {largest} bytes"),
            );
        } else if slice > max_object as u64 {
            self.error(
                at,
                format!("a slice is stored whole, so at most `maxObject`, {max_object} bytes"),
            );
        }
    }
}

fn bytes(size: Size) -> usize {
    usize::try_from(size.0).unwrap_or(usize::MAX)
}

/// A digest of all that the config says about the request the step sends and about how long its
/// responses are kept, by value: steps that differ in these have other digests, and a step
/// keeps its own over a reload. A stored response has the times of the step that stored it, so
/// `kept` (the `ttl`, `staleWhileRevalidate` and `staleIfError`) is in it. `by` is because a
/// key has no count of the expansions it holds, and `slice` because a file is stored in slices of
/// one size.
///
/// A cache on disk brings keys of an earlier process, so the digest depends on nothing but the
/// config. Where the text it is made of changes, those responses are lost, but not wrong.
fn identity(
    full: &crate::config::ProxyFull,
    proxy: &ProxyPlan,
    by: &[String],
    kept: (&[(u16, u32)], u32, u32),
    slice: Option<u64>,
) -> [u8; 32] {
    let to = match &full.to {
        Members::One(url) => format!("{:?}", [url]),
        Members::List(list) => {
            let urls: Vec<_> = list.iter().map(|member| member.url()).collect();
            format!("{urls:?}")
        }
        Members::Kubernetes(source) => format!("{source:?}"),
    };
    let mut text = format!(
        "{to} {} {:?} {:?} {by:?} {kept:?}",
        full.tls_skip_verify, full.headers, proxy.forwarding
    );
    if let Some(slice) = slice {
        text.push_str(&format!(" {slice}"));
    }
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, text.as_bytes());
    let mut out = [0; 32];
    out.copy_from_slice(digest.as_ref());
    out
}

/// Whether the placeholder is the client's address, or its connection's.
fn is_address(ph: &Placeholder) -> bool {
    matches!(
        ph,
        Placeholder::RemoteHost
            | Placeholder::RemoteNet
            | Placeholder::PeerHost
            | Placeholder::RemotePort
            | Placeholder::ForwardedFor
    )
}

/// Whether the value is the client's address and constant text, with no other placeholder.
pub(super) fn only_address(value: &Template) -> bool {
    value.placeholders().next().is_some() && value.placeholders().all(is_address)
}

/// Whether the value may have the client's address in it: from a placeholder, from a field that
/// names the client by convention, or from one of `written`.
fn addressed(value: &Template, written: &[HeaderName]) -> bool {
    value.placeholders().any(|ph| match ph {
        Placeholder::Header(name) => {
            name.tag == Known::XForwardedFor
                || client_field(&name.name).is_some()
                || written.contains(name)
        }
        ph => is_address(ph),
    })
}

impl super::Site {
    /// Notes what the `requestHeaders` of a step do to the requests of cached steps after it.
    pub(super) fn request_ops(&mut self, ops: &[HeaderOp]) {
        for op in ops {
            let Some(value) = &op.value else { continue };
            self.told = true;
            if addressed(value, &self.written) {
                self.written.push(op.name.clone());
            }
        }
    }
}

/// What the step writes into its requests that changes from one to the next, in two parts: the
/// header ops whose expansions are part of the key, by index, and the names of the fields that
/// may tell the client's address, those of `before` among them, which the `requestHeaders`
/// steps before it write.
///
/// An op is not in the key when it is constant, since the digest of the step has it, nor when
/// all it copies is the client's address, which would keep a copy for each client. A field
/// counts as the address there only if this step itself surely wrote it: what another step
/// writes under a `when` is the client's own where that does not hold.
fn varying(proxy: &ProxyPlan, before: &[HeaderName]) -> (Box<[usize]>, Vec<HeaderName>) {
    let forwarding = &proxy.forwarding;
    let client = CLIENT_FIELDS
        .iter()
        .enumerate()
        .filter(|(i, _)| forwarding.client & 1 << i != 0)
        .map(|(_, name)| *name);
    let forwarded_for = forwarding.forwarded_for.then_some("x-forwarded-for");
    let names = client.chain(forwarded_for).filter_map(HeaderName::new);
    // The first `sure` of them are this step's.
    let mut written: Vec<_> = names.collect();
    let mut sure = written.len();
    written.extend(before.iter().cloned());
    let mut keyed = Vec::new();
    for (i, op) in proxy.headers.iter().enumerate() {
        let Some(value) = &op.value else { continue };
        let copies = |ph: &Placeholder| match ph {
            Placeholder::Header(name) => written[..sure].contains(name),
            ph => is_address(ph),
        };
        if !value.placeholders().all(copies) {
            keyed.push(i);
        }
        if addressed(value, &written) {
            written.insert(sure, op.name.clone());
            sure += 1;
        }
    }
    (keyed.into(), written)
}

/// Makes every plain proxy step of a site with a cached one a step that invalidates what an
/// unsafe method changed (RFC 9111 §4.4), whichever step the method went through.
pub(super) fn invalidating(block: &mut Block) {
    for step in block.steps.iter_mut() {
        match &mut step.action {
            Action::Answer(terminal @ Terminal::Proxy(_), _) => {
                if let Terminal::Proxy(proxy) = std::mem::replace(terminal, Terminal::Metrics) {
                    *terminal = Terminal::Cached(Arc::new(CachedProxy { proxy, cache: None }));
                }
            }
            Action::Block(nested) => invalidating(nested),
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::config::{self, Format};
    use crate::plan::compile::{FileSystem, compile};
    use crate::plan::{
        Action, CachePlan, CachedProxy, Diagnostic, DiskSpec, Plan, Step, StoreSpec, Terminal,
    };
    use serde_json::{Value, json};

    fn compiled(
        top: Value,
        routes: Value,
        errors: Value,
    ) -> Result<(Plan, Vec<String>), Vec<String>> {
        let mut doc = json!({
            "version": 1,
            "sites": [{ "name": "a", "hosts": ["a.example"], "routes": routes, "errors": errors }],
        });
        for (key, value) in top.as_object().into_iter().flatten() {
            doc[key] = value.clone();
        }
        let config = config::parse_config(Format::Json, doc.to_string().as_bytes());
        let config = config.map_err(|e| vec![e.message])?.value;
        let text = |d: Vec<Diagnostic>| d.iter().map(ToString::to_string).collect();
        compile(&config, &FileSystem, 1)
            .map(|(plan, warnings)| (plan, text(warnings)))
            .map_err(text)
    }

    fn proxy(cache: Value) -> Value {
        json!({ "proxy": { "to": "http://127.0.0.1:1", "cache": cache } })
    }

    fn plan(top: Value, routes: Value) -> Plan {
        let (plan, warnings) = compiled(top, routes, json!([])).expect("a valid config");
        assert_eq!(warnings, [""; 0]);
        plan
    }

    fn errors(top: Value, routes: Value) -> Vec<String> {
        compiled(top, routes, json!([])).expect_err("an invalid config")
    }

    fn in_memory(size: usize) -> Option<StoreSpec> {
        Some(StoreSpec { size, disk: None })
    }

    fn step(step: &Step) -> &CachedProxy {
        match &step.action {
            Action::Answer(Terminal::Cached(cached), _) => cached,
            other => panic!("{other:?}"),
        }
    }

    fn cached(step_json: Value) -> CachePlan {
        let plan = plan(json!({}), json!([step_json]));
        let mut steps = plan.sites.into_vec().remove(0).routes.steps.into_vec();
        let Action::Answer(Terminal::Cached(cached), _) = steps.remove(0).action else {
            panic!("a cached step");
        };
        std::sync::Arc::into_inner(cached).unwrap().cache.unwrap()
    }

    #[test]
    fn a_plan_without_a_cached_step_has_no_store_and_plain_proxies() {
        for routes in [
            json!([proxy(json!(false))]),
            json!([{ "proxy": "http://127.0.0.1:1" }]),
        ] {
            let plan = plan(json!({}), routes);
            assert_eq!(plan.cache, None);
            let action = &plan.sites[0].routes.steps[0].action;
            assert!(matches!(action, Action::Answer(Terminal::Proxy(_), _)));
        }
        let (_, warnings) = compiled(json!({ "cache": {} }), json!([]), json!([])).unwrap();
        assert_eq!(
            warnings,
            ["warning: /cache: no proxy step has `cache`, so nothing is stored"]
        );
    }

    #[test]
    fn a_cached_step_turns_the_other_proxies_of_its_site_into_invalidating_ones() {
        let routes = json!([
            { "when": { "path": "/api/*" }, "routes": [{ "proxy": "http://127.0.0.1:2" }] },
            proxy(json!(true)),
        ]);
        let errors = json!([{ "routes": [{ "proxy": "http://127.0.0.1:3" }] }]);
        let (plan, _) = compiled(json!({}), routes, errors).unwrap();
        assert_eq!(plan.cache, in_memory(256 << 20));
        let site = &plan.sites[0];
        let Action::Block(nested) = &site.routes.steps[0].action else {
            panic!("a block");
        };
        assert!(step(&nested.steps[0]).cache.is_none());
        let cache = step(&site.routes.steps[1]).cache.as_ref().unwrap();
        assert_eq!(cache.max_object, 16 << 20);
        assert!(cache.ttl.is_empty() && !cache.status_header);
        let error = &site.errors[0].routes.steps[0].action;
        assert!(matches!(error, Action::Answer(Terminal::Proxy(_), _)));
    }

    #[test]
    fn settings_are_lowered() {
        let routes = json!([proxy(json!({
            "ttl": "10m", "staleWhileRevalidate": "30s", "staleIfError": "1h",
            "by": ["{header.X-Country}"], "maxObject": "1MiB", "statusHeader": true,
        }))]);
        let plan = plan(
            json!({ "cache": { "size": "64MiB", "maxObject": "2MiB" } }),
            routes,
        );
        assert_eq!(plan.cache, in_memory(64 << 20));
        let cache = step(&plan.sites[0].routes.steps[0]).cache.as_ref().unwrap();
        assert_eq!(*cache.ttl, [(200, 600), (301, 600), (302, 600)]);
        assert_eq!(
            (cache.stale_while_revalidate, cache.stale_if_error),
            (30, 3600)
        );
        assert_eq!((cache.by.len(), cache.max_object), (1, 1 << 20));
        assert!(cache.status_header);

        let by_status = cached(proxy(json!({ "ttl": { "200": "1h", "404": "5s" } })));
        assert_eq!(*by_status.ttl, [(200, 3600), (404, 5)]);
    }

    #[test]
    fn a_store_on_disk_has_an_eighth_of_its_size_in_memory_and_no_more_than_64_mib() {
        let disk = |settings: Value| {
            let mut cache = json!({ "path": "/var/cache/a" });
            for (key, value) in settings.as_object().unwrap() {
                cache[key] = value.clone();
            }
            let plan = plan(json!({ "cache": cache }), json!([proxy(json!(true))]));
            let StoreSpec { size, disk } = plan.cache.unwrap();
            let DiskSpec { path, memory } = disk.unwrap();
            assert_eq!(path, std::path::Path::new("/var/cache/a"));
            (size >> 20, memory >> 20)
        };
        assert_eq!(disk(json!({})), (256, 32));
        assert_eq!(disk(json!({ "size": "10GiB" })), (10240, 64));
        assert_eq!(disk(json!({ "size": "8MiB" })), (8, 8));
        assert_eq!(
            disk(json!({ "size": "8MiB", "memory": "100MiB" })),
            (8, 100)
        );
    }

    #[test]
    fn a_step_is_identified_by_the_requests_it_sends() {
        let identity = |proxy: Value| {
            let mut proxy = proxy;
            proxy["cache"] = json!(true);
            cached(json!({ "proxy": proxy })).step
        };
        let to = "http://127.0.0.1:1";
        let plain = identity(json!({ "to": to }));
        let same = json!({ "to": [to], "timeouts": { "dial": "1s" } });
        assert_eq!(plain, identity(same));
        for other in [
            json!({ "to": "http://127.0.0.1:2" }),
            json!({ "to": to, "headers": { "X-Site": "b" } }),
            json!({ "to": to, "headers": { "X-Site": null } }),
            json!({ "to": to, "clientAddressHeaders": false }),
        ] {
            assert_ne!(plain, identity(other.clone()), "{other}");
        }
    }

    /// The next process finds what this one stored under it.
    #[test]
    fn the_identity_of_a_step_is_the_same_in_every_process() {
        let step = cached(proxy(json!({ "ttl": "1m", "by": ["{header.X-A}"] }))).step;
        let hex: String = step.iter().map(|byte| format!("{byte:02x}")).collect();
        assert_eq!(
            hex,
            "cb1e3f2f83bf481a1ddfb4c9f498eb9e18329e6c378eafc1458d1473e6381897"
        );
    }

    /// A stored response has the times of the step that stored it.
    #[test]
    fn a_step_is_identified_by_how_long_it_keeps_responses() {
        let identity = |settings: Value| cached(proxy(settings)).step;
        let settings = [
            json!(true),
            json!({ "ttl": "1m" }),
            json!({ "ttl": "2m" }),
            json!({ "ttl": { "200": "1m" } }),
            json!({ "staleWhileRevalidate": "1m" }),
            json!({ "staleIfError": "1m" }),
            json!({ "slice": "1MiB" }),
            json!({ "slice": "2MiB" }),
        ];
        for (i, one) in settings.iter().enumerate() {
            for (j, other) in settings.iter().enumerate() {
                let same = identity(one.clone()) == identity(other.clone());
                assert_eq!(same, i == j, "{one} {other}");
            }
        }
        for same in [
            json!({ "ttl": { "302": "60s", "301": "60s", "200": "60s" } }),
            json!({ "ttl": "1m", "maxObject": "1MiB", "statusHeader": true }),
        ] {
            assert_eq!(
                identity(json!({ "ttl": "1m" })),
                identity(same.clone()),
                "{same}"
            );
        }
    }

    #[test]
    fn header_values_are_in_the_key_unless_they_tell_the_address() {
        let cache = cached(json!({ "proxy": {
            "to": "http://127.0.0.1:1",
            "cache": true,
            "headers": {
                "A-Constant": "x",
                "B-Session": "{cookie.session}",
                "C-Address": "{remote_host}",
                "D-Both": "{remote_host} {header.X-Country}",
                "X-Forwarded-Proto": "https",
            },
        } }));
        assert_eq!(*cache.keyed, [1, 3]);
        let written: Vec<_> = cache.written.iter().map(|n| &*n.name).collect();
        assert_eq!(written[0], b"x-real-ip");
        let last = written.len() - 3..;
        assert_eq!(
            written[last],
            [&b"x-forwarded-for"[..], b"c-address", b"d-both"]
        );
    }

    #[test]
    fn a_copy_of_a_field_that_tells_the_address_tells_it_too() {
        let of = |before: Value, more: Value| {
            let mut step = json!({ "to": "http://127.0.0.1:1", "cache": true });
            for (key, value) in more.as_object().unwrap() {
                step[key] = value.clone();
            }
            let routes = json!([{ "requestHeaders": before }, { "proxy": step }]);
            let plan = plan(json!({}), routes);
            let steps = &plan.sites[0].routes.steps;
            let cache = step_of(steps.last().unwrap());
            let copy = cache.written.iter().any(|n| *n.name == *b"x-copy");
            (copy, !cache.keyed.is_empty())
        };
        fn step_of(step: &Step) -> &CachePlan {
            super::tests::step(step).cache.as_ref().unwrap()
        }
        let (tells, keyed) = (true, true);
        let copy = |value: &str| json!({ "headers": { "X-Copy": value } });
        for name in ["X-Real-IP", "X-Forwarded-For", "CF-Connecting-IP"] {
            let copy = copy(&format!("{{header.{name}}}"));
            assert_eq!(of(json!({}), copy.clone()), (tells, !keyed), "{name}");
        }
        // The client's own where the step does not write it.
        let mut off = copy("{header.X-Real-IP}");
        off["clientAddressHeaders"] = json!(false);
        assert_eq!(of(json!({}), off), (tells, keyed));
        assert_eq!(
            of(json!({}), copy("{header.X-My}")),
            (!tells, keyed),
            "a field of the client's"
        );
        let before = json!({ "X-My": "{remote_host}" });
        assert_eq!(of(before, copy("{header.X-My}")), (tells, keyed));
        let twice = json!({ "headers": {
            "X-A": "a {remote_host}", "X-Copy": "{header.X-A}",
        } });
        assert_eq!(of(json!({}), twice), (tells, !keyed));
        let before = json!({ "X-Copy": "{header.X-Real-IP}" });
        assert_eq!(of(before, json!({})), (tells, !keyed));
    }

    #[test]
    fn a_step_knows_of_the_request_headers_that_steps_before_it_set() {
        let last = |steps: &[Value]| {
            let mut routes = steps.to_vec();
            routes.push(proxy(json!(true)));
            let plan = plan(json!({}), json!(routes));
            let steps = &plan.sites[0].routes.steps;
            let cache = step(steps.last().unwrap()).cache.as_ref().unwrap();
            let names = cache
                .written
                .iter()
                .map(|n| String::from_utf8_lossy(&n.name));
            let own = names.filter(|n| n.starts_with("x-my")).map(String::from);
            (cache.told, own.collect::<Vec<_>>())
        };
        let set = |ops: Value| json!({ "requestHeaders": ops });
        assert_eq!(last(&[]), (false, vec![]));
        assert_eq!(last(&[set(json!({ "Cookie": null }))]), (false, vec![]));
        let constant = json!({ "when": { "path": "/a" }, "requestHeaders": { "X-A": "b" } });
        assert_eq!(last(&[constant]), (true, vec![]));
        let nested = json!({ "routes": [set(json!({ "X-A": "{cookie.a}" }))] });
        assert_eq!(last(&[nested]), (true, vec![]));
        let address = set(json!({ "X-My": "{remote_host}" }));
        assert_eq!(last(&[address]), (true, vec!["x-my".into()]));
        let both = set(json!({ "X-My": "{remote_host} {path}" }));
        assert_eq!(last(&[both]), (true, vec!["x-my".into()]));
    }

    #[test]
    fn what_cannot_be_cached_is_an_error() {
        let one = |top: Value, routes: Value| {
            let errors = errors(top, routes);
            assert_eq!(errors.len(), 1, "{errors:?}");
            errors[0].clone()
        };
        let at = "/sites/0/routes/0/proxy/cache";
        let cases = [
            (
                json!({ "ttl": { "500": "1s" } }),
                "/ttl/500: a response with status 500 is never stored",
            ),
            (
                json!({ "ttl": "1500ms" }),
                "/ttl: 1500ms is not a whole number of seconds",
            ),
            (
                json!({ "staleIfError": "1ms" }),
                "/staleIfError: 1ms is not a whole number of seconds",
            ),
            (
                json!({ "maxObject": "33MiB" }),
                "/maxObject: the largest object is an eighth of the cache, 33554432 bytes",
            ),
            (
                json!({ "slice": "63KiB" }),
                "/slice: a slice is at least 64 KiB",
            ),
            (
                json!({ "maxObject": "1MiB", "slice": "2MiB" }),
                "/slice: a slice is stored whole, so at most `maxObject`, 1048576 bytes",
            ),
            (
                json!({ "maxObject": "32MiB", "slice": "32MiB" }),
                "/slice: a slice is at most a sixteenth of the cache, 16777216 bytes",
            ),
        ];
        for (cache, message) in cases {
            assert_eq!(
                one(json!({}), json!([proxy(cache)])),
                format!("{at}{message}")
            );
        }
        assert_eq!(
            one(
                json!({ "cache": { "size": "7MiB" } }),
                json!([proxy(json!(true))])
            ),
            "/cache/size: a cache needs at least 8 MiB"
        );
        assert_eq!(
            one(
                json!({ "cache": { "maxObject": "33MiB" } }),
                json!([proxy(json!(true))])
            ),
            "/cache/maxObject: the largest object is an eighth of the cache, 33554432 bytes"
        );
        let store = |cache: Value| one(json!({ "cache": cache }), json!([proxy(json!(true))]));
        assert_eq!(
            store(json!({ "memory": "64MiB" })),
            "/cache/memory: `memory` is for a cache with a `path`; without one, `size` is the memory"
        );
        assert_eq!(
            store(json!({ "path": "/x", "memory": "7MiB" })),
            "/cache/memory: a cache on disk needs at least 8 MiB of memory"
        );
        assert_eq!(
            store(json!({ "path": "x" })),
            "/cache/path: `x` is not an absolute path"
        );
        let unknown = one(json!({ "cache": { "dir": "/x" } }), json!([]));
        assert!(unknown.starts_with("unknown field `dir`"), "{unknown}");
        let unknown = one(json!({}), json!([proxy(json!({ "key": "x" }))]));
        assert!(unknown.starts_with("unknown field `key`"), "{unknown}");

        let in_errors =
            |cache| compiled(json!({}), json!([]), json!([{ "routes": [proxy(cache)] }]));
        assert!(in_errors(json!(false)).is_ok());
        assert_eq!(
            in_errors(json!(true)).unwrap_err(),
            [
                "/sites/0/errors/0/routes/0/proxy/cache: `cache` is not allowed in an error route: its answer belongs to the request that failed"
            ]
        );
    }
}
