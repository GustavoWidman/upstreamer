use super::{Compiler, DEFAULT_IDLE, Where, fmt_duration, parse_origin};
use crate::config::{
    ActiveSpec, BalanceSpec, Dur, HealthSpec, Member, Members, PassiveSpec, ProxyFull, ProxySpec,
};
use crate::plan::template::Scope;
use crate::plan::{
    BalancePlan, MembersPlan, OriginAddr, OriginId, OriginProtocol, OriginSpec, PassivePlan,
    PoolId, PoolPlan, ProbePlan, SourceSpec, StatusSet, Target, UpstreamTls,
};
use crate::proto::h2::put_line;
use std::time::Duration;

#[derive(Default)]
pub(super) struct Upstreams {
    pub(super) origins: Vec<OriginSpec>,
    asked: Vec<usize>,
    pub(super) pools: Vec<PoolPlan>,
    pub(super) sources: Vec<SourceSpec>,
}

const MAX_WEIGHT: u16 = 1000;
const DEFAULT_MAX_FAILS: u8 = 3;
const DEFAULT_COOLDOWN: Duration = Duration::from_secs(10);
const DEFAULT_PROBE_INTERVAL: Duration = Duration::from_secs(10);
const DEFAULT_PROBE_TIMEOUT: Duration = Duration::from_secs(2);
const DEFAULT_HEALTHY_AFTER: u8 = 2;
const DEFAULT_UNHEALTHY_AFTER: u8 = 3;

struct Probe {
    path: String,
    host: Option<String>,
    expect: StatusSet,
    cadence: Cadence,
}

pub(super) struct Every {
    pub interval: Option<Dur>,
    pub timeout: Option<Dur>,
    pub healthy_after: Option<u8>,
    pub unhealthy_after: Option<u8>,
}

#[derive(Clone, Copy)]
pub(super) struct Cadence {
    interval: Duration,
    timeout: Duration,
    healthy_after: u8,
    unhealthy_after: u8,
}

impl Cadence {
    pub fn probe(self, request: Box<[u8]>, expect: StatusSet) -> ProbePlan {
        ProbePlan {
            request,
            interval: self.interval,
            timeout: self.timeout,
            expect,
            healthy_after: self.healthy_after,
            unhealthy_after: self.unhealthy_after,
        }
    }
}

struct Settings<'a> {
    skip_verify: Option<&'a Where>,
    http2: bool,
    idle: Option<Duration>,
    idle_at: &'a Where,
    probe: Option<&'a Probe>,
}

impl Probe {
    fn plan(&self, default_host: &str, http2: bool) -> ProbePlan {
        const AGENT: &str = "upstreamer-health-check";
        let host = self.host.as_deref().unwrap_or(default_host);
        let request = match http2 {
            false => format!(
                "GET {} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {AGENT}\r\n\
                 Accept: */*\r\nConnection: close\r\n\r\n",
                self.path
            )
            .into_bytes(),
            true => {
                let mut lines = Vec::new();
                for (name, value) in [
                    (":method", "GET"),
                    (":path", &*self.path),
                    (":authority", host),
                    ("user-agent", AGENT),
                    ("accept", "*/*"),
                ] {
                    put_line(&mut lines, name.as_bytes(), false, |out| {
                        out.extend_from_slice(value.as_bytes());
                    });
                }
                lines
            }
        };
        self.cadence.probe(request.into(), self.expect)
    }
}

impl Compiler<'_> {
    pub(super) fn target(
        &mut self,
        spec: &ProxySpec,
        idle: Duration,
        at: &Where,
        scope: &mut Scope<'_>,
    ) -> Option<Target> {
        let idle_at = at.at("timeouts").at("idle");
        let full = match spec {
            ProxySpec::To(url) => {
                let settings = Settings {
                    skip_verify: None,
                    http2: false,
                    idle: Some(idle),
                    idle_at: &idle_at,
                    probe: None,
                };
                return self.origin(url, at, &settings).map(Target::Origin);
            }
            ProxySpec::Full(full) => full,
        };
        let skip_verify = full.tls_skip_verify.then(|| at.at("tlsSkipVerify"));
        let mut settings = Settings {
            skip_verify: skip_verify.as_ref(),
            http2: full.http2,
            idle: Some(idle),
            idle_at: &idle_at,
            probe: None,
        };
        let checked =
            full.retries.is_some() || !full.fail_statuses.is_empty() || full.health.is_some();
        let single = match &full.to {
            Members::One(url) => Some((url, at.at("to"))),
            Members::List(list) if list.len() == 1 => match &list[0] {
                Member::Url(url) => Some((url, at.at("to").at(0))),
                Member::Weighted { url, weight } if *weight > 0 => {
                    Some((url, at.at("to").at(0).at("url")))
                }
                Member::Weighted { .. } => None,
            },
            _ => None,
        };
        if let Some((url, url_at)) = single.filter(|_| !checked) {
            if full.balance.is_some() {
                self.warn(
                    &at.at("balance"),
                    "`balance` has no effect on a single origin",
                );
            }
            return self.origin(url, &url_at, &settings).map(Target::Origin);
        }

        let balance = self.balance(full, at, scope);
        let fail_statuses = self.fail_statuses(full, at);
        let (passive, probe) = self.health(full.health.as_ref(), &at.at("health"));
        settings.probe = probe.as_ref();
        let members = match &full.to {
            Members::One(url) => {
                let id = self.origin(url, &at.at("to"), &settings);
                MembersPlan::Static(Box::new([(id?, 1)]))
            }
            Members::List(list) => self.list(list, &at.at("to"), &settings)?,
            Members::Kubernetes(source) => {
                MembersPlan::Discovered(self.source(source, full, idle, probe.as_ref(), at)?)
            }
        };
        let (balance, fail_statuses, passive) = (balance?, fail_statuses?, passive?);
        let several = match &members {
            MembersPlan::Static(m) => m.len() > 1,
            MembersPlan::Discovered(_) => true,
        };
        let pool = PoolPlan {
            members,
            balance,
            retries: full.retries.unwrap_or(u8::from(several)),
            fail_statuses,
            passive,
        };
        Some(Target::Pool(self.pool(pool)))
    }

    fn balance(
        &mut self,
        full: &ProxyFull,
        at: &Where,
        scope: &mut Scope<'_>,
    ) -> Option<BalancePlan> {
        Some(match &full.balance {
            None | Some(BalanceSpec::RoundRobin) => BalancePlan::RoundRobin,
            Some(BalanceSpec::LeastRequests) => BalancePlan::LeastRequests,
            Some(BalanceSpec::P2c) => BalancePlan::P2c,
            Some(BalanceSpec::Hash(key)) => {
                BalancePlan::Hash(self.key(key, &at.at("balance").at("hash"), scope)?)
            }
        })
    }

    fn fail_statuses(&mut self, full: &ProxyFull, at: &Where) -> Option<StatusSet> {
        let mut set = StatusSet::default();
        let mut ok = true;
        for (i, &code) in full.fail_statuses.iter().enumerate() {
            if set.insert(code).is_none() {
                self.error(
                    &at.at("failStatuses").at(i),
                    format!("{code} is not an HTTP status (100 to 599)"),
                );
                ok = false;
            }
        }
        ok.then_some(set)
    }

    fn health(
        &mut self,
        spec: Option<&HealthSpec>,
        at: &Where,
    ) -> (Option<Option<PassivePlan>>, Option<Probe>) {
        let passive = self.passive(spec.and_then(|h| h.passive.as_ref()), &at.at("passive"));
        let probe = match spec.and_then(|h| h.active.as_ref()) {
            Some(active) => self.active_check(active, &at.at("active")),
            None => None,
        };
        (passive, probe)
    }

    pub(super) fn passive(
        &mut self,
        passive: Option<&PassiveSpec>,
        at: &Where,
    ) -> Option<Option<PassivePlan>> {
        let max_fails = passive
            .and_then(|p| p.max_fails)
            .unwrap_or(DEFAULT_MAX_FAILS);
        let cooldown = passive
            .and_then(|p| p.cooldown.as_ref())
            .map_or(DEFAULT_COOLDOWN, |d| d.0);
        if max_fails == 0 {
            Some(None)
        } else if cooldown < Duration::from_secs(1) {
            self.error(&at.at("cooldown"), "an ejection lasts at least 1s");
            None
        } else {
            let whole = cooldown.as_secs() + u64::from(cooldown.subsec_nanos() > 0);
            Some(Some(PassivePlan {
                max_fails,
                cooldown: whole.try_into().unwrap_or(u32::MAX),
            }))
        }
    }

    fn active_check(&mut self, spec: &ActiveSpec, at: &Where) -> Option<Probe> {
        let mut ok = true;
        let mut fail = |c: &mut Self, key: &str, message: String| {
            c.error(&at.at(key), message);
            ok = false;
        };
        let visible = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_graphic());
        if !spec.path.starts_with('/') || !visible(&spec.path) {
            fail(
                self,
                "path",
                format!(
                    "{:?} is not a request path: start it with / and leave out spaces",
                    spec.path
                ),
            );
        }
        if let Some(host) = spec.host.as_deref().filter(|h| !visible(h)) {
            fail(self, "host", format!("{host:?} is not a Host value"));
        }
        let mut expect = StatusSet::default();
        match &spec.expect {
            None => {
                for code in 200..400 {
                    expect.insert(code);
                }
            }
            Some(codes) if codes.is_empty() => {
                fail(self, "expect", "list at least one status".to_owned())
            }
            Some(codes) => {
                for (i, &code) in codes.iter().enumerate() {
                    if expect.insert(code).is_none() {
                        self.error(
                            &at.at("expect").at(i),
                            format!("{code} is not an HTTP status (100 to 599)"),
                        );
                        ok = false;
                    }
                }
            }
        }
        let cadence = self.cadence(
            Every {
                interval: spec.interval,
                timeout: spec.timeout,
                healthy_after: spec.healthy_after,
                unhealthy_after: spec.unhealthy_after,
            },
            at,
        )?;
        ok.then(|| Probe {
            path: spec.path.clone(),
            host: spec.host.clone(),
            expect,
            cadence,
        })
    }

    pub(super) fn cadence(&mut self, every: Every, at: &Where) -> Option<Cadence> {
        let cadence = Cadence {
            interval: every.interval.map_or(DEFAULT_PROBE_INTERVAL, |d| d.0),
            timeout: every.timeout.map_or(DEFAULT_PROBE_TIMEOUT, |d| d.0),
            healthy_after: every.healthy_after.unwrap_or(DEFAULT_HEALTHY_AFTER),
            unhealthy_after: every.unhealthy_after.unwrap_or(DEFAULT_UNHEALTHY_AFTER),
        };
        let mut ok = true;
        for (key, d) in [("interval", cadence.interval), ("timeout", cadence.timeout)] {
            if d < Duration::from_millis(100) {
                self.error(
                    &at.at(key),
                    format!("{} is shorter than 100ms", fmt_duration(d)),
                );
                ok = false;
            }
        }
        for (key, count) in [
            ("healthyAfter", cadence.healthy_after),
            ("unhealthyAfter", cadence.unhealthy_after),
        ] {
            if count == 0 {
                self.error(&at.at(key), "count at least 1");
                ok = false;
            }
        }
        ok.then_some(cadence)
    }

    fn list(
        &mut self,
        list: &[Member],
        at: &Where,
        settings: &Settings<'_>,
    ) -> Option<MembersPlan> {
        let list = list.iter().enumerate().map(|(i, member)| match member {
            Member::Url(url) => (&**url, 1, at.at(i)),
            Member::Weighted { url, weight } => (&**url, *weight, at.at(i).at("url")),
        });
        self.members(list, at, |c, url, at| c.origin(url, at, settings))
    }

    pub(super) fn members<'m>(
        &mut self,
        list: impl ExactSizeIterator<Item = (&'m str, u16, Where)>,
        at: &Where,
        mut origin: impl FnMut(&mut Self, &str, &Where) -> Option<OriginId>,
    ) -> Option<MembersPlan> {
        if list.len() == 0 {
            self.error(at, "list at least one origin");
            return None;
        }
        let mut members: Vec<(OriginId, u16)> = Vec::with_capacity(list.len());
        let mut ok = true;
        for (i, (address, weight, address_at)) in list.enumerate() {
            if weight > MAX_WEIGHT {
                self.error(
                    &at.at(i).at("weight"),
                    format!("weight {weight} is above {MAX_WEIGHT}"),
                );
                ok = false;
            }
            let Some(id) = origin(self, address, &address_at) else {
                ok = false;
                continue;
            };
            if members.iter().any(|&(other, _)| other == id) {
                self.error(
                    &address_at,
                    format!("origin {address} is listed twice; give it one entry with a weight"),
                );
                ok = false;
            }
            members.push((id, weight));
        }
        if ok && members.iter().all(|&(_, w)| w == 0) {
            self.error(
                at,
                "every origin has weight 0, so none would ever be picked",
            );
            ok = false;
        }
        ok.then(|| MembersPlan::Static(members.into()))
    }

    #[cfg(not(feature = "kubernetes"))]
    fn source(
        &mut self,
        _: &crate::config::KubernetesSource,
        _: &ProxyFull,
        _: Duration,
        _: Option<&Probe>,
        at: &Where,
    ) -> Option<crate::plan::SourceId> {
        self.error(
            &at.at("to").at("kubernetes"),
            "this upstreamer is built without Kubernetes support; use the `kubernetes` package",
        );
        None
    }

    #[cfg(feature = "kubernetes")]
    fn source(
        &mut self,
        spec: &crate::config::KubernetesSource,
        full: &ProxyFull,
        idle: Duration,
        probe: Option<&Probe>,
        at: &Where,
    ) -> Option<crate::plan::SourceId> {
        use crate::config::PortRef;
        use crate::plan::{KubePort, KubeSelect, KubeSource, KubeWatch, SourceId};
        let at_source = at.at("to").at("kubernetes");
        let mut ok = true;
        if spec.namespace.is_empty() {
            self.error(&at_source.at("namespace"), "name the namespace");
            ok = false;
        }
        let select = match (&spec.service, &spec.selector) {
            (Some(service), None) if !service.is_empty() => {
                Some(KubeSelect::Service(service.as_str().into()))
            }
            (None, Some(selector)) if !selector.is_empty() => {
                Some(KubeSelect::Labels(selector.as_str().into()))
            }
            (Some(_), Some(_)) => {
                self.error(&at_source, "name a `service` or a `selector`, not both");
                None
            }
            _ => {
                self.error(&at_source, "name a `service` or a `selector`");
                None
            }
        };
        let port = match &spec.port {
            PortRef::Number(0) => {
                self.error(&at_source.at("port"), "0 is not a port");
                None
            }
            PortRef::Number(n) => Some(KubePort::Number(*n)),
            PortRef::Name(name) if name.is_empty() => {
                self.error(&at_source.at("port"), "name the port or give its number");
                None
            }
            PortRef::Name(name) => Some(KubePort::Name(name.as_str().into())),
        };
        let https = match spec.scheme.as_deref() {
            None | Some("http") => false,
            Some("https") => true,
            Some(other) => {
                self.error(
                    &at_source.at("scheme"),
                    format!("scheme {other:?} is neither \"http\" nor \"https\""),
                );
                ok = false;
                false
            }
        };
        if !https && spec.server_name.is_some() {
            self.error(
                &at_source.at("serverName"),
                "serverName applies to `scheme = \"https\"`",
            );
            ok = false;
        }
        if !https && full.tls_skip_verify {
            self.error(
                &at.at("tlsSkipVerify"),
                "tlsSkipVerify applies to an https upstream",
            );
            ok = false;
        }
        let (select, port) = (select?, port?);
        let shown_port = match &port {
            KubePort::Number(n) => n.to_string(),
            KubePort::Name(name) => name.to_string(),
        };
        let (shown, probe_host) = match &select {
            KubeSelect::Service(s) => (s.to_string(), Some(format!("{s}.{}.svc", spec.namespace))),
            KubeSelect::Labels(l) => (l.to_string(), None),
        };
        let probe = match probe {
            Some(probe) => {
                let host = probe
                    .host
                    .clone()
                    .or_else(|| spec.server_name.clone())
                    .or(probe_host);
                match host {
                    Some(host) => Some(probe.plan(&host, full.http2)),
                    None => {
                        self.error(
                            &at.at("health").at("active").at("host"),
                            "a selector names no single host: set the probe's `host`",
                        );
                        ok = false;
                        None
                    }
                }
            }
            None => None,
        };
        if !ok {
            return None;
        }
        let source = SourceSpec::Kubernetes(KubeSource {
            label: format!("kubernetes:{}/{shown}:{shown_port}", spec.namespace).into(),
            watch: std::sync::Arc::new(KubeWatch {
                namespace: spec.namespace.as_str().into(),
                select,
                port,
            }),
            https,
            server_name: spec.server_name.as_deref().map(Into::into),
            verify: !full.tls_skip_verify,
            http2: full.http2,
            idle,
            probe,
        });
        let sources = &mut self.upstreams.sources;
        let index = sources
            .iter()
            .position(|s| *s == source)
            .unwrap_or_else(|| {
                sources.push(source);
                sources.len() - 1
            });
        Some(SourceId(index as u16))
    }

    pub(super) fn auth_origin(
        &mut self,
        url: &str,
        at: &Where,
        skip_verify: Option<&Where>,
    ) -> Option<OriginId> {
        let settings = Settings {
            skip_verify,
            http2: false,
            idle: None,
            idle_at: at,
            probe: None,
        };
        self.origin(url, at, &settings)
    }

    fn origin(&mut self, url: &str, url_at: &Where, settings: &Settings<'_>) -> Option<OriginId> {
        let &Settings {
            skip_verify,
            http2,
            idle,
            idle_at,
            probe,
        } = settings;
        let (https, origin) = match parse_origin(url) {
            Ok(o) => o,
            Err(message) => {
                self.error(url_at, message);
                return None;
            }
        };
        if let Some(skip_at) = skip_verify.filter(|_| !https) {
            self.error(skip_at, "tlsSkipVerify applies to an https upstream");
            return None;
        }
        let tls = https.then(|| UpstreamTls {
            server_name: match origin.addr {
                OriginAddr::Ip(_) => None,
                OriginAddr::Name => Some(origin.host.clone()),
            },
            verify: skip_verify.is_none(),
        });
        let mut spec = OriginSpec {
            host: origin.host,
            port: origin.port,
            addr: origin.addr,
            tls,
            protocol: OriginProtocol::http(http2),
            idle: idle.unwrap_or(DEFAULT_IDLE),
            probe: None,
        };
        spec.probe = probe.map(|p| p.plan(&spec.authority(), http2));
        let key = spec.key();
        let Upstreams { origins, asked, .. } = &mut self.upstreams;
        let Some(i) = origins.iter().position(|o| o.key() == key) else {
            if idle.is_none() {
                asked.push(origins.len());
            }
            origins.push(spec);
            return Some(OriginId(origins.len() as u16 - 1));
        };
        let known = &mut origins[i];
        let Some(idle) = idle else {
            return Some(OriginId(i as u16));
        };
        if let Some(at) = asked.iter().position(|&asked| asked == i) {
            asked.swap_remove(at);
            known.idle = idle;
        }
        if known.idle != idle {
            let theirs = fmt_duration(known.idle);
            let ours = fmt_duration(idle);
            self.error(
                idle_at,
                format!(
                    "origin {url} already has idle timeout {theirs} from another proxy step, not {ours}; one origin has one idle timeout"
                ),
            );
            return None;
        }
        if !known.checked_by(spec.probe) {
            self.error(
                url_at,
                format!(
                    "origin {url} already has another health check from another proxy step; one origin has one health check"
                ),
            );
            return None;
        }
        Some(OriginId(i as u16))
    }

    pub(super) fn pool(&mut self, pool: PoolPlan) -> PoolId {
        let pools = &mut self.upstreams.pools;
        let index = pools.iter().position(|p| *p == pool).unwrap_or_else(|| {
            pools.push(pool);
            pools.len() - 1
        });
        PoolId(index as u16)
    }
}

impl OriginSpec {
    pub(super) fn checked_by(&mut self, probe: Option<ProbePlan>) -> bool {
        match (&self.probe, probe) {
            (Some(theirs), Some(ours)) => *theirs == ours,
            (None, Some(ours)) => {
                self.probe = Some(ours);
                true
            }
            (_, None) => true,
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::config::{self, Format};
    use crate::msg::Status;
    use crate::plan::compile::{FileSystem, compile};
    use crate::plan::{
        Action, BalancePlan, Diagnostic, KeyPlan, MembersPlan, OriginId, PassivePlan, Plan,
        PoolPlan, Target, Terminal,
    };
    use std::time::Duration;

    fn compiled(proxies: &[serde_json::Value]) -> Result<(Plan, Vec<String>), Vec<String>> {
        let routes: Vec<_> = proxies
            .iter()
            .enumerate()
            .map(|(i, p)| serde_json::json!({ "when": { "path": format!("/{i}") }, "proxy": p }))
            .collect();
        let json = serde_json::json!({
            "version": 1,
            "sites": [{ "name": "a", "hosts": ["a.example"], "routes": routes }],
        });
        let config = config::parse_config(Format::Json, json.to_string().as_bytes())
            .expect("schema")
            .value;
        let text = |d: Vec<Diagnostic>| d.iter().map(ToString::to_string).collect::<Vec<_>>();
        compile(&config, &FileSystem, 1)
            .map(|(plan, warnings)| (plan, text(warnings)))
            .map_err(text)
    }

    fn errors(proxy: serde_json::Value) -> Vec<String> {
        compiled(&[proxy]).expect_err("an invalid target")
    }

    fn targets(plan: &Plan) -> Vec<Target> {
        plan.sites[0]
            .routes
            .steps
            .iter()
            .map(|s| match &s.action {
                Action::Answer(Terminal::Proxy(p), _) => p.to,
                other => panic!("{other:?}"),
            })
            .collect()
    }

    fn pool(proxy: serde_json::Value) -> (Plan, usize) {
        let (plan, _) = compiled(&[proxy]).expect("a valid target");
        let Target::Pool(id) = targets(&plan)[0] else {
            panic!("{:?}", targets(&plan))
        };
        (plan, usize::from(id.0))
    }

    #[test]
    fn a_list_is_a_pool_with_every_default() {
        let (plan, id) =
            pool(serde_json::json!({ "to": ["http://10.0.0.1:80", "http://10.0.0.2:80"] }));
        assert_eq!(
            plan.pools[id],
            PoolPlan {
                members: MembersPlan::Static(Box::new([(OriginId(0), 1), (OriginId(1), 1)])),
                balance: BalancePlan::RoundRobin,
                retries: 1,
                fail_statuses: Default::default(),
                passive: Some(PassivePlan {
                    max_fails: 3,
                    cooldown: 10
                }),
            }
        );
        assert!(plan.origins.iter().all(|o| o.probe.is_none()));
    }

    #[test]
    fn a_single_origin_stays_target_origin_unless_a_health_or_retry_setting_names_it() {
        let (plan, warnings) = compiled(&[
            serde_json::json!({ "to": "http://10.0.0.1:80", "balance": "p2c" }),
            serde_json::json!({ "to": ["http://10.0.0.1:80"] }),
            serde_json::json!({ "to": "http://10.0.0.1:80", "retries": 2 }),
            serde_json::json!({ "to": "http://10.0.0.1:80", "health": {} }),
        ])
        .unwrap();
        let t = targets(&plan);
        assert_eq!(&t[..2], [Target::Origin(OriginId(0)); 2]);
        assert!(matches!(t[2], Target::Pool(_)) && matches!(t[3], Target::Pool(_)));
        assert_ne!(t[2], t[3], "pools differ by value");
        let Target::Pool(health) = t[3] else {
            unreachable!()
        };
        assert_eq!(
            plan.pools[usize::from(health.0)].retries,
            0,
            "one origin retries nothing"
        );
        assert_eq!(
            warnings,
            [
                "warning: /sites/0/routes/0/proxy/balance: `balance` has no effect on a single origin"
            ]
        );
    }

    #[test]
    fn weights_policies_fail_statuses_and_hash_keys_lower_to_the_pool() {
        let (plan, id) = pool(serde_json::json!({
            "to": [{ "url": "http://10.0.0.1:80", "weight": 5 }, { "url": "http://10.0.0.2:80", "weight": 0 }],
            "balance": { "hash": "{remote_host}" },
            "failStatuses": [502, 503],
            "retries": 3,
            "health": { "passive": { "maxFails": 0 } },
        }));
        let p = &plan.pools[id];
        assert_eq!(
            p.members,
            MembersPlan::Static(Box::new([(OriginId(0), 5), (OriginId(1), 0)]))
        );
        assert_eq!(p.balance, BalancePlan::Hash(KeyPlan::RemoteHost));
        assert!(p.fail_statuses.contains(Status::new(503).unwrap()));
        assert!(!p.fail_statuses.contains(Status::new(500).unwrap()));
        assert_eq!(
            (p.retries, p.passive),
            (3, None),
            "maxFails 0 turns passive checks off"
        );
        for (spec, want) in [
            ("leastRequests", BalancePlan::LeastRequests),
            ("p2c", BalancePlan::P2c),
            ("roundRobin", BalancePlan::RoundRobin),
        ] {
            let (plan, id) = pool(serde_json::json!({
                "to": ["http://10.0.0.1:80", "http://10.0.0.2:80"], "balance": spec,
            }));
            assert_eq!(plan.pools[id].balance, want);
        }
    }

    #[test]
    fn an_active_check_belongs_to_each_origin_with_its_own_host() {
        let (plan, _) = pool(serde_json::json!({
            "to": ["http://10.0.0.1:8080", "https://storage.lan", "http://[::1]:80"],
            "health": { "active": { "path": "/healthz?full=1", "expect": [200, 204] } },
        }));
        let request = |i: usize| {
            String::from_utf8(plan.origins[i].probe.as_ref().unwrap().request.to_vec()).unwrap()
        };
        assert_eq!(
            request(0),
            "GET /healthz?full=1 HTTP/1.1\r\nHost: 10.0.0.1:8080\r\nUser-Agent: upstreamer-health-check\r\nAccept: */*\r\nConnection: close\r\n\r\n"
        );
        assert!(
            request(1).contains("\r\nHost: storage.lan\r\n"),
            "the scheme's port is implied"
        );
        assert!(request(2).contains("\r\nHost: [::1]\r\n"));
        let probe = plan.origins[0].probe.as_ref().unwrap();
        assert_eq!(
            (
                probe.interval,
                probe.timeout,
                probe.healthy_after,
                probe.unhealthy_after
            ),
            (Duration::from_secs(10), Duration::from_secs(2), 2, 3)
        );
        assert!(probe.expect.contains(Status::new(204).unwrap()));
        assert!(!probe.expect.contains(Status::new(301).unwrap()));

        let (plan, _) = pool(serde_json::json!({
            "to": ["http://10.0.0.1:80", "http://10.0.0.2:80"],
            "health": { "active": { "path": "/", "host": "app.internal" } },
        }));
        let probe = plan.origins[0].probe.as_ref().unwrap();
        assert!(String::from_utf8_lossy(&probe.request).contains("\r\nHost: app.internal\r\n"));
        assert!(
            probe.expect.contains(Status::new(302).unwrap()),
            "2xx and 3xx by default"
        );
        assert!(!probe.expect.contains(Status::new(404).unwrap()));
    }

    #[test]
    fn one_origin_has_one_health_check() {
        let a = serde_json::json!({
            "to": ["http://10.0.0.1:80", "http://10.0.0.2:80"],
            "health": { "active": { "path": "/a" } },
        });
        let b = serde_json::json!({
            "to": ["http://10.0.0.1:80", "http://10.0.0.3:80"],
            "health": { "active": { "path": "/b" } },
        });
        let errors = compiled(&[a.clone(), b]).unwrap_err();
        assert_eq!(
            errors,
            [
                "/sites/0/routes/1/proxy/to/0: origin http://10.0.0.1:80 already has another health check from another proxy step; one origin has one health check"
            ]
        );
        let (plan, _) = compiled(&[serde_json::json!("http://10.0.0.1:80"), a.clone(), a]).unwrap();
        assert!(
            plan.origins[0].probe.is_some(),
            "a probe from one step applies wherever the origin is used"
        );
    }

    #[test]
    fn invalid_targets_fail_at_their_pointer() {
        let cases = [
            (
                serde_json::json!({ "to": [] }),
                "/sites/0/routes/0/proxy/to: list at least one origin",
            ),
            (
                serde_json::json!({ "to": [{ "url": "http://a:1", "weight": 1001 }, "http://b:1"] }),
                "/sites/0/routes/0/proxy/to/0/weight: weight 1001 is above 1000",
            ),
            (
                serde_json::json!({ "to": [{ "url": "http://a:1", "weight": 0 }, { "url": "http://b:1", "weight": 0 }] }),
                "/sites/0/routes/0/proxy/to: every origin has weight 0, so none would ever be picked",
            ),
            (
                serde_json::json!({ "to": ["http://a:1", "http://A:1/"] }),
                "/sites/0/routes/0/proxy/to/1: origin http://A:1/ is listed twice; give it one entry with a weight",
            ),
            (
                serde_json::json!({ "to": ["http://a:1", "http://b:1"], "failStatuses": [503, 600] }),
                "/sites/0/routes/0/proxy/failStatuses/1: 600 is not an HTTP status (100 to 599)",
            ),
            (
                serde_json::json!({ "to": ["http://a:1", "http://b:1"], "balance": { "hash": "{re.1}" } }),
                "/sites/0/routes/0/proxy/balance/hash: ",
            ),
            (
                serde_json::json!({ "to": ["http://a:1", "http://b:1"], "health": { "passive": { "cooldown": "500ms" } } }),
                "/sites/0/routes/0/proxy/health/passive/cooldown: an ejection lasts at least 1s",
            ),
            (
                serde_json::json!({ "to": ["http://a:1", "http://b:1"], "health": { "active": { "path": "health" } } }),
                "/sites/0/routes/0/proxy/health/active/path: \"health\" is not a request path: start it with / and leave out spaces",
            ),
            (
                serde_json::json!({ "to": ["http://a:1", "http://b:1"], "health": { "active": { "path": "/", "expect": [700] } } }),
                "/sites/0/routes/0/proxy/health/active/expect/0: 700 is not an HTTP status (100 to 599)",
            ),
            (
                serde_json::json!({ "to": ["http://a:1", "http://b:1"], "health": { "active": { "path": "/", "unhealthyAfter": 0 } } }),
                "/sites/0/routes/0/proxy/health/active/unhealthyAfter: count at least 1",
            ),
            (
                serde_json::json!({ "to": ["http://a:1", "https://b:1"], "tlsSkipVerify": true }),
                "/sites/0/routes/0/proxy/tlsSkipVerify: tlsSkipVerify applies to an https upstream",
            ),
        ];
        for (proxy, want) in cases {
            let got = errors(proxy.clone());
            assert!(
                got.len() == 1 && got[0].starts_with(want),
                "{proxy}: {got:?}"
            );
        }
    }

    #[cfg(not(feature = "kubernetes"))]
    #[test]
    fn a_kubernetes_source_needs_the_feature() {
        assert_eq!(
            errors(
                serde_json::json!({ "to": { "kubernetes": { "namespace": "n", "service": "s", "port": 80 } } })
            ),
            [
                "/sites/0/routes/0/proxy/to/kubernetes: this upstreamer is built without Kubernetes support; use the `kubernetes` package"
            ]
        );
    }

    #[cfg(feature = "kubernetes")]
    #[test]
    fn a_kubernetes_source_is_a_discovered_pool_labelled_by_what_it_watches() {
        use crate::plan::{KubePort, KubeSelect, SourceSpec};
        let (plan, id) = pool(serde_json::json!({
            "to": { "kubernetes": {
                "namespace": "web", "service": "shop", "port": "http",
                "scheme": "https", "serverName": "shop.web.svc",
            } },
            "health": { "active": { "path": "/ready" } },
        }));
        let p = &plan.pools[id];
        assert_eq!(
            (&p.members, p.retries),
            (&MembersPlan::Discovered(crate::plan::SourceId(0)), 1)
        );
        let SourceSpec::Kubernetes(k) = &plan.sources[0];
        assert_eq!(&*k.label, "kubernetes:web/shop:http");
        assert_eq!(k.watch.select, KubeSelect::Service("shop".into()));
        assert_eq!(k.watch.port, KubePort::Name("http".into()));
        assert!(k.https && k.verify);
        assert_eq!(k.server_name.as_deref(), Some("shop.web.svc"));
        let probe = String::from_utf8(k.probe.as_ref().unwrap().request.to_vec()).unwrap();
        assert!(probe.contains("\r\nHost: shop.web.svc\r\n"), "{probe}");

        let (plan, _) = compiled(&[
            serde_json::json!({ "to": { "kubernetes": { "namespace": "web", "selector": "app=shop", "port": 8080 } } }),
            serde_json::json!({ "to": { "kubernetes": { "namespace": "web", "selector": "app=shop", "port": 8080 } } }),
        ])
        .unwrap();
        assert_eq!(plan.sources.len(), 1, "equal sources are one source");
        let SourceSpec::Kubernetes(k) = &plan.sources[0];
        assert_eq!(&*k.label, "kubernetes:web/app=shop:8080");
        assert!(k.probe.is_none() && !k.https);

        for (source, want) in [
            (
                serde_json::json!({ "namespace": "web", "port": 80 }),
                "/sites/0/routes/0/proxy/to/kubernetes: name a `service` or a `selector`",
            ),
            (
                serde_json::json!({ "namespace": "web", "service": "a", "selector": "b", "port": 80 }),
                "/sites/0/routes/0/proxy/to/kubernetes: name a `service` or a `selector`, not both",
            ),
            (
                serde_json::json!({ "namespace": "web", "service": "a", "port": 80, "serverName": "a" }),
                "/sites/0/routes/0/proxy/to/kubernetes/serverName: serverName applies to `scheme = \"https\"`",
            ),
            (
                serde_json::json!({ "namespace": "web", "service": "a", "port": 80, "scheme": "h2c" }),
                "/sites/0/routes/0/proxy/to/kubernetes/scheme: scheme \"h2c\" is neither \"http\" nor \"https\"",
            ),
        ] {
            assert_eq!(
                errors(serde_json::json!({ "to": { "kubernetes": source } })),
                [want]
            );
        }
        assert_eq!(
            errors(serde_json::json!({
                "to": { "kubernetes": { "namespace": "web", "selector": "app=shop", "port": 80 } },
                "health": { "active": { "path": "/" } },
            })),
            [
                "/sites/0/routes/0/proxy/health/active/host: a selector names no single host: set the probe's `host`"
            ]
        );
    }
}
