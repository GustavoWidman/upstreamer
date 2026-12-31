use super::upstream::Every;
use super::{Compiler, DEFAULT_DIAL, DEFAULT_IDLE, Where, fmt_duration, kind_name, parse_address};
use crate::config::forward::{Balance, Forward, Origin, Origins, Protocol};
use crate::forward::proxy_protocol;
use crate::net::listen::SocketKind;
use crate::plan::{
    BalancePlan, HostIndex, KeyPlan, ListenerKey, ListenerKind, ListenerSpec, MembersPlan,
    OriginId, OriginProtocol, OriginSpec, PoolPlan, ProbePlan, StatusSet, Target, TcpPlan, UdpPlan,
};
use std::time::Duration;

/// Long enough for a client that says something every now and then, as a VPN's keepalive does.
const DEFAULT_SESSION_IDLE: Duration = Duration::from_secs(60);
const DEFAULT_MAX_SESSIONS: u32 = 10_000;

#[derive(Default)]
pub(super) struct Forwards {
    pub tcp: Vec<TcpPlan>,
    pub udp: Vec<UdpPlan>,
}

impl Compiler<'_> {
    pub(super) fn forwards(
        &mut self,
        forwards: &[Forward],
        listeners: &mut Vec<ListenerSpec>,
    ) -> Forwards {
        let mut plans = Forwards::default();
        for (i, forward) in forwards.iter().enumerate() {
            let at = Where {
                file: None,
                ptr: format!("/forwards/{i}"),
            };
            let earlier = &forwards[..i];
            if forward.name.is_empty() {
                self.error(&at.at("name"), "a forward needs a name");
            } else if earlier.iter().any(|other| other.name == forward.name) {
                let message = format!("another forward is named `{}` already", forward.name);
                self.error(&at.at("name"), message);
            }
            self.forward_listeners(forward, earlier, listeners, &at.at("listen"));
            self.only_of_the_other_protocol(forward, &at);
            let Some(to) = self.forward_target(forward, &at) else {
                continue;
            };
            let (name, listen) = (
                forward.name.as_str().into(),
                forward.listen.as_slice().into(),
            );
            let timeouts = &forward.timeouts;
            match forward.protocol {
                Protocol::Tcp => plans.tcp.push(TcpPlan {
                    name,
                    listen,
                    to,
                    dial_timeout: timeouts.dial.map_or(DEFAULT_DIAL, |d| d.0),
                    idle: timeouts.idle.map(|d| d.0),
                    proxy_protocol: forward.proxy_protocol,
                }),
                Protocol::Udp => plans.udp.push(UdpPlan {
                    name,
                    listen,
                    to,
                    idle: timeouts.idle.map_or(DEFAULT_SESSION_IDLE, |d| d.0),
                    max_sessions: forward.max_sessions.unwrap_or(DEFAULT_MAX_SESSIONS),
                }),
            }
        }
        plans
    }

    fn only_of_the_other_protocol(&mut self, forward: &Forward, at: &Where) {
        if forward.protocol == Protocol::Tcp {
            if forward.max_sessions.is_some() {
                self.error(&at.at("maxSessions"), "only a `udp` forward has sessions");
            }
            return;
        }
        if forward.proxy_protocol.is_some() {
            let message = "a `udp` forward cannot tell the origin the client's address";
            self.error(&at.at("proxyProtocol"), message);
        }
        if forward.health.as_ref().is_some_and(|h| h.active.is_some()) {
            let message = "a `udp` forward has no active check: UDP itself never says that an \
                           origin works";
            self.error(&at.at("health").at("active"), message);
        }
        if forward.timeouts.dial.is_some() {
            let message = "a `udp` forward makes no connections";
            self.error(&at.at("timeouts").at("dial"), message);
        }
        if let Some(idle) = &forward.timeouts.idle
            && idle.0 < Duration::from_secs(1)
        {
            let message = format!("{} is shorter than 1s", fmt_duration(idle.0));
            self.error(&at.at("timeouts").at("idle"), message);
        }
        if forward.max_sessions == Some(0) {
            self.error(&at.at("maxSessions"), "with 0 sessions no client is served");
        }
    }

    fn forward_listeners(
        &mut self,
        forward: &Forward,
        earlier: &[Forward],
        listeners: &mut Vec<ListenerSpec>,
        at: &Where,
    ) {
        if forward.listen.is_empty() {
            self.error(at, "list at least one address to listen on");
        }
        let kind = match forward.protocol {
            Protocol::Tcp => ListenerKind::Tcp,
            Protocol::Udp => ListenerKind::Udp,
        };
        for (i, &addr) in forward.listen.iter().enumerate() {
            let taken = listeners
                .iter()
                .find(|l| l.key.addr == addr && SocketKind::of(l.key.kind) == SocketKind::of(kind));
            let Some(taken) = taken else {
                listeners.push(ListenerSpec {
                    key: ListenerKey { addr, kind },
                    hosts: HostIndex::default(),
                });
                continue;
            };
            let message = if taken.key.kind != kind {
                format!(
                    "sites are served over {} on {addr}",
                    kind_name(taken.key.kind)
                )
            } else if let Some(other) = earlier.iter().find(|f| f.listen.contains(&addr)) {
                format!("{addr} belongs to the forward `{}` already", other.name)
            } else {
                format!("{addr} is listed twice")
            };
            self.error(&at.at(i), message);
        }
    }

    fn forward_target(&mut self, forward: &Forward, at: &Where) -> Option<Target> {
        let to = at.at("to");
        let list: Vec<(&str, u16, Where)> = match &forward.to {
            Origins::One(address) => vec![(address, 1, to.clone())],
            Origins::List(list) => list
                .iter()
                .enumerate()
                .map(|(i, origin)| match origin {
                    Origin::Address(address) => (&**address, 1, to.at(i)),
                    Origin::Weighted { address, weight } => {
                        (&**address, *weight, to.at(i).at("address"))
                    }
                })
                .collect(),
        };
        if let ([(address, 1.., address_at)], None) = (&*list, &forward.health) {
            if forward.balance.is_some() {
                self.warn(
                    &at.at("balance"),
                    "`balance` has no effect on a single origin",
                );
            }
            let id = self.forward_origin(forward.protocol, address, address_at, None);
            return id.map(Target::Origin);
        }

        let balance = self.forward_balance(forward.balance.as_ref(), &at.at("balance"));
        let health = forward.health.as_ref();
        let health_at = at.at("health");
        let passive = self.passive(
            health.and_then(|h| h.passive.as_ref()),
            &health_at.at("passive"),
        );
        let probe = health.and_then(|h| h.active.as_ref()).and_then(|active| {
            let every = Every {
                interval: active.interval,
                timeout: active.timeout,
                healthy_after: active.healthy_after,
                unhealthy_after: active.unhealthy_after,
            };
            let cadence = self.cadence(every, &health_at.at("active"))?;
            let greeting = proxy_protocol::local(forward.proxy_protocol);
            Some(cadence.probe(greeting.into(), StatusSet::default()))
        });
        let members = self.members(list.into_iter(), &to, |c, address, at| {
            c.forward_origin(forward.protocol, address, at, probe.clone())
        })?;
        let others = match &members {
            MembersPlan::Static(members) => members.len() - 1,
            MembersPlan::Discovered(_) => 0,
        };
        let pool = PoolPlan {
            members,
            balance: balance?,
            retries: others.try_into().unwrap_or(u8::MAX),
            fail_statuses: StatusSet::default(),
            passive: passive?,
        };
        Some(Target::Pool(self.pool(pool)))
    }

    fn forward_balance(&mut self, balance: Option<&Balance>, at: &Where) -> Option<BalancePlan> {
        Some(match balance {
            None | Some(Balance::RoundRobin) => BalancePlan::RoundRobin,
            Some(Balance::LeastConnections) => BalancePlan::LeastRequests,
            Some(Balance::Hash(key)) => BalancePlan::Hash(match key.as_str() {
                "{remote_host}" => KeyPlan::RemoteHost,
                "{remote_net}" => KeyPlan::RemoteNet,
                _ => {
                    self.error(
                        &at.at("hash"),
                        "a forward knows only the client's address: \
                         hash `{remote_host}` or `{remote_net}`",
                    );
                    return None;
                }
            }),
        })
    }

    fn forward_origin(
        &mut self,
        protocol: Protocol,
        address: &str,
        at: &Where,
        probe: Option<ProbePlan>,
    ) -> Option<OriginId> {
        let parsed = match parse_address(address, None) {
            Ok(parsed) => parsed,
            Err(why) => {
                self.error(
                    at,
                    format!("origin {address:?}: {why}; write it as host:port"),
                );
                return None;
            }
        };
        let spec = OriginSpec {
            host: parsed.host,
            port: parsed.port,
            addr: parsed.addr,
            tls: None,
            protocol: match protocol {
                Protocol::Tcp => OriginProtocol::Tcp,
                Protocol::Udp => OriginProtocol::Udp,
            },
            idle: DEFAULT_IDLE,
            probe: None,
        };
        let key = spec.key();
        let origins = &mut self.upstreams.origins;
        let index = origins
            .iter()
            .position(|o| o.key() == key)
            .unwrap_or_else(|| {
                origins.push(spec);
                origins.len() - 1
            });
        if !origins[index].checked_by(probe) {
            self.error(
                at,
                format!(
                    "origin {address} already has another health check from another forward; one origin has one health check"
                ),
            );
            return None;
        }
        Some(OriginId(index as u16))
    }
}

#[cfg(test)]
mod tests {
    use crate::config::{self, Format};
    use crate::plan::compile::{FileSystem, compile};
    use crate::plan::{BalancePlan, MembersPlan, Plan, Target};
    use std::time::Duration;

    fn compiled(forwards: &str) -> Result<(Plan, Vec<String>), Vec<String>> {
        let sites = r#"[{"name":"a","hosts":["*"],"listen":["0.0.0.0:80"]}]"#;
        let json = format!(r#"{{"version":1,"sites":{sites},"forwards":[{forwards}]}}"#);
        let config = config::parse_config(Format::Json, json.as_bytes())
            .expect("schema")
            .value;
        let text = |all: Vec<_>| all.iter().map(ToString::to_string).collect();
        match compile(&config, &FileSystem, 1) {
            Ok((plan, warnings)) => Ok((plan, text(warnings))),
            Err(errors) => Err(text(errors)),
        }
    }

    fn mistakes(forwards: &str) -> Vec<String> {
        compiled(forwards).expect_err(forwards)
    }

    #[test]
    fn one_origin_is_dialled_directly_and_several_are_a_pool() {
        let (plan, warnings) = compiled(
            r#"{"name":"ssh","listen":["0.0.0.0:22"],"to":"10.0.0.1:22"},
               {"name":"db","listen":["0.0.0.0:5432"],
                "to":["db-1.internal:5432",{"address":"10.0.0.1:22","weight":2}],
                "balance":"leastConnections","timeouts":{"dial":"1s","idle":"1h"}}"#,
        )
        .unwrap();
        assert!(warnings.is_empty(), "{warnings:?}");
        let ssh = plan.tcp_at("0.0.0.0:22".parse().unwrap()).unwrap();
        let Target::Origin(only) = ssh.to else {
            panic!("a pool of one: {:?}", ssh.to);
        };
        assert_eq!((ssh.dial_timeout, ssh.idle), (Duration::from_secs(5), None));

        let db = plan.tcp_at("0.0.0.0:5432".parse().unwrap()).unwrap();
        let Target::Pool(pool) = db.to else {
            panic!("no pool: {:?}", db.to);
        };
        let pool = &plan.pools[usize::from(pool.0)];
        let MembersPlan::Static(members) = &pool.members else {
            panic!("members from a source");
        };
        assert_eq!(members[1], (only, 2), "both forwards share the origin");
        assert_eq!(pool.retries, 1, "the other member is tried");
        assert!(matches!(pool.balance, BalancePlan::LeastRequests));
        assert!(pool.passive.is_some(), "a list ejects what fails");
        assert_eq!(db.dial_timeout, Duration::from_secs(1));
        assert_eq!(db.idle, Some(Duration::from_secs(3600)));
        assert!(plan.tcp_at("0.0.0.0:80".parse().unwrap()).is_none());
    }

    #[test]
    fn the_same_port_can_be_forwarded_over_tcp_and_over_udp() {
        let (plan, warnings) = compiled(
            r#"{"name":"dns","listen":["0.0.0.0:53"],"to":["10.0.0.1:53","10.0.0.2:53"]},
               {"name":"dns-udp","protocol":"udp","listen":["0.0.0.0:53"],
                "to":["10.0.0.1:53","10.0.0.2:53"]}"#,
        )
        .unwrap();
        assert!(warnings.is_empty(), "{warnings:?}");
        let at = "0.0.0.0:53".parse().unwrap();
        let (_, udp) = plan.udp_at(at).unwrap();
        assert_eq!(&*plan.tcp_at(at).unwrap().name, "dns");
        assert_eq!(&*udp.name, "dns-udp");
        assert_eq!(
            (udp.idle, udp.max_sessions),
            (Duration::from_secs(60), 10_000)
        );
        assert_eq!(
            plan.origins.len(),
            4,
            "each protocol has origins of its own"
        );
    }

    #[test]
    fn mistakes_are_named_at_their_pointer() {
        let one = |more: &str| format!(r#"{{"name":"f","listen":["0.0.0.0:1"],{more}}}"#);
        let cases = [
            (
                one(r#""to":"db.internal""#),
                "/forwards/0/to: origin \"db.internal\": ",
            ),
            (one(r#""to":[]"#), "/forwards/0/to: "),
            (
                one(r#""to":["a:1","b:1"],"balance":{"hash":"{path}"}"#),
                "/forwards/0/balance/hash: a forward knows only the client's address",
            ),
            (
                one(r#""to":"a:1","maxSessions":5"#),
                "/forwards/0/maxSessions: only a `udp` forward has sessions",
            ),
            (
                one(r#""protocol":"udp","to":"a:1","maxSessions":0"#),
                "/forwards/0/maxSessions: with 0 sessions",
            ),
            (
                one(r#""protocol":"udp","to":"a:1","proxyProtocol":"v2""#),
                "/forwards/0/proxyProtocol: a `udp` forward cannot tell",
            ),
            (
                one(r#""protocol":"udp","to":["a:1","b:1"],"health":{"active":{}}"#),
                "/forwards/0/health/active: a `udp` forward has no active check",
            ),
            (
                one(r#""protocol":"udp","to":"a:1","timeouts":{"dial":"1s"}"#),
                "/forwards/0/timeouts/dial: a `udp` forward makes no connections",
            ),
            (
                one(r#""protocol":"udp","to":"a:1","timeouts":{"idle":"900ms"}"#),
                "/forwards/0/timeouts/idle: 900ms is shorter than 1s",
            ),
            (
                one(r#""to":["a:1","b:1"],"health":{"active":{"interval":"1ms"}}"#),
                "/forwards/0/health/active/interval: 1ms is shorter than 100ms",
            ),
            (
                r#"{"name":"","listen":["0.0.0.0:1"],"to":"a:1"}"#.to_owned(),
                "/forwards/0/name: a forward needs a name",
            ),
            (
                r#"{"name":"f","listen":[],"to":"a:1"}"#.to_owned(),
                "/forwards/0/listen: list at least one address to listen on",
            ),
            (
                r#"{"name":"f","listen":["0.0.0.0:80"],"to":"a:1"}"#.to_owned(),
                "/forwards/0/listen/0: sites are served over http on 0.0.0.0:80",
            ),
            (
                r#"{"name":"f","listen":["0.0.0.0:1","0.0.0.0:1"],"to":"a:1"}"#.to_owned(),
                "/forwards/0/listen/1: 0.0.0.0:1 is listed twice",
            ),
        ];
        for (forward, want) in cases {
            let found = mistakes(&forward);
            assert_eq!(found.len(), 1, "{forward}: {found:?}");
            assert!(found[0].starts_with(want), "{forward}: {found:?}");
        }
    }

    #[test]
    fn two_forwards_share_no_name_and_no_address() {
        let found = mistakes(
            r#"{"name":"f","listen":["0.0.0.0:1"],"to":"a:1"},
               {"name":"f","listen":["0.0.0.0:1"],"to":"a:1"}"#,
        );
        assert_eq!(
            found,
            [
                "/forwards/1/name: another forward is named `f` already",
                "/forwards/1/listen/0: 0.0.0.0:1 belongs to the forward `f` already",
            ]
        );
    }

    #[test]
    fn an_origin_has_one_health_check() {
        let with = |interval: &str, port: u16| {
            format!(
                r#"{{"name":"f{port}","listen":["0.0.0.0:{port}"],"to":"a:1",
                    "health":{{"active":{{"interval":"{interval}"}}}}}}"#
            )
        };
        let same = format!("{},{}", with("1s", 1), with("1s", 2));
        let (plan, _) = compiled(&same).unwrap();
        assert_eq!(plan.origins.len(), 1);
        assert!(plan.origins[0].probe.is_some());

        let found = mistakes(&format!("{},{}", with("1s", 1), with("2s", 2)));
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(
            found[0].starts_with("/forwards/1/to: origin a:1 already has another health check"),
            "{found:?}"
        );
    }
}
