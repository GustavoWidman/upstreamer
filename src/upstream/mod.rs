pub(crate) mod balance;
pub(crate) mod health;
mod maglev;
mod tables;

pub(crate) use health::Health;

use crate::discover::{Found, SourceKey, SourceState};
use crate::plan::{
    MembersPlan, OriginAddr, OriginId, OriginKey, OriginProtocol, OriginSpec, Plan, PoolId,
    SourceSpec, UpstreamTls,
};
use std::collections::HashMap;
use std::hash::{BuildHasher, Hash, Hasher, RandomState};
use std::net::SocketAddr;
use std::ops::Range;
use std::sync::Arc;
use std::sync::atomic::AtomicU32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Epoch(pub u32);

pub(crate) struct Upstreams {
    pub epoch: Epoch,
    origins: Box<[Origin]>,
    pools: Box<[Members]>,
    sessions: Box<[Arc<AtomicU32>]>,
}

pub(crate) struct Origin {
    pub spec: OriginSpec,
    pub health: Arc<Health>,
    pub label: Arc<str>,
    pub probe_core: u16,
}

pub(crate) struct Members {
    pub origins: Box<[OriginId]>,
    pub weights: Box<[u16]>,
    pub select: Select,
    /// How often the forwards of every core have picked from the pool. A core sees few of their
    /// connections, so its own turn would not spread them.
    pub picks: AtomicU32,
}

pub(crate) enum Select {
    Sequence(Box<[u16]>),
    Maglev {
        table: Box<[u16]>,
        fallback: Box<[u16]>,
    },
    Weights,
}

impl Upstreams {
    /// How many sessions the UDP forward at `index` of the plan has open, over all cores.
    pub fn sessions(&self, index: usize) -> &Arc<AtomicU32> {
        &self.sessions[index]
    }
    #[inline]
    pub fn origin(&self, id: OriginId) -> &Origin {
        &self.origins[id.0 as usize]
    }
    pub fn members(&self, pool: PoolId) -> &Members {
        &self.pools[pool.0 as usize]
    }
    pub fn origins(&self) -> &[Origin] {
        &self.origins
    }
}

impl Members {
    pub fn retry_after(&self, upstreams: &Upstreams, now: u32) -> u32 {
        self.origins
            .iter()
            .zip(self.weights.iter())
            .filter(|&(_, &weight)| weight > 0)
            .map(|(&id, _)| {
                let origin = upstreams.origin(id);
                let ejected = origin.health.ejected_until().saturating_sub(now);
                let probe = match &origin.spec.probe {
                    Some(probe) if origin.health.probe_down() => {
                        probe.interval.as_secs().try_into().unwrap_or(u32::MAX)
                    }
                    _ => 0,
                };
                ejected.max(probe)
            })
            .min()
            .unwrap_or(1)
            .max(1)
    }
}

#[derive(Clone, Debug)]
pub(crate) struct Endpoints {
    pub addrs: Arc<[SocketAddr]>,
    pub state: Option<SourceState>,
}

impl Endpoints {
    pub fn synced(&self) -> bool {
        matches!(self.state, Some(SourceState::Synced))
    }
}

pub(crate) struct Registry {
    next_epoch: u32,
    cores: u16,
    health: HashMap<OriginKey, Arc<Health>>,
    found: HashMap<SourceKey, Endpoints>,
    /// By the name of the forward, so that a reload does not forget those that go on.
    sessions: HashMap<Arc<str>, Arc<AtomicU32>>,
}

impl Registry {
    pub fn new(cores: u16) -> Registry {
        Registry {
            next_epoch: 1,
            cores: cores.max(1),
            health: HashMap::new(),
            found: HashMap::new(),
            sessions: HashMap::new(),
        }
    }

    pub fn build(&mut self, plan: &Plan) -> Arc<Upstreams> {
        let epoch = Epoch(self.next_epoch);
        self.next_epoch = self.next_epoch.wrapping_add(1);
        self.found
            .retain(|key, _| plan.sources.iter().any(|s| source_key(s) == *key));
        for source in plan.sources.iter() {
            self.found
                .entry(source_key(source))
                .or_insert_with(|| Endpoints {
                    addrs: Arc::from([]),
                    state: None,
                });
        }
        let mut health = HashMap::new();
        let mut origins: Vec<Origin> = Vec::with_capacity(plan.origins.len());
        for spec in plan.origins.iter() {
            let label = label(spec);
            origins.push(self.origin(&mut health, spec.clone(), label));
        }
        let mut ranges: Vec<Range<usize>> = Vec::with_capacity(plan.sources.len());
        for source in plan.sources.iter() {
            let start = origins.len();
            if let Some(found) = self.found.get(&source_key(source)) {
                for &addr in found.addrs.iter() {
                    let (spec, label) = discovered(source, addr);
                    origins.push(self.origin(&mut health, spec, label));
                }
            }
            ranges.push(start..origins.len());
        }
        self.health = health;
        let sessions = plan.udp.iter().map(|forward| {
            let open = self.sessions.get(&forward.name).cloned();
            (forward.name.clone(), open.unwrap_or_default())
        });
        let (names, sessions): (Vec<_>, Vec<_>) = sessions.unzip();
        self.sessions = names.into_iter().zip(sessions.iter().cloned()).collect();
        let pools = plan
            .pools
            .iter()
            .map(|pool| {
                let (ids, weights): (Vec<OriginId>, Vec<u16>) = match &pool.members {
                    MembersPlan::Static(members) => members.iter().copied().unzip(),
                    MembersPlan::Discovered(source) => ranges[source.0 as usize]
                        .clone()
                        .map(|i| (OriginId(i as u16), 1))
                        .unzip(),
                };
                let keys: Vec<u64> = ids
                    .iter()
                    .map(|id| identity_hash(&origins[id.0 as usize].spec.key()))
                    .collect();
                Members {
                    select: tables::select(&pool.balance, &keys, &weights),
                    origins: ids.into(),
                    weights: weights.into(),
                    // From anywhere, so that new tables do not favour the first origin.
                    picks: AtomicU32::new(RandomState::new().hash_one(epoch.0) as u32),
                }
            })
            .collect();
        Arc::new(Upstreams {
            epoch,
            origins: origins.into(),
            pools,
            sessions: sessions.into(),
        })
    }

    pub fn discovered(&mut self, plan: &Plan, found: Found) -> Option<Arc<Upstreams>> {
        if !plan.sources.iter().any(|s| source_key(s) == found.source) {
            return None;
        }
        let endpoints = Endpoints {
            addrs: found.endpoints,
            state: Some(found.state),
        };
        let changed = self
            .found
            .get(&found.source)
            .is_none_or(|last| last.addrs != endpoints.addrs);
        self.found.insert(found.source, endpoints);
        changed.then(|| self.build(plan))
    }

    pub fn sources(&self) -> impl Iterator<Item = (&SourceKey, &Endpoints)> {
        self.found.iter()
    }

    fn origin(
        &self,
        health: &mut HashMap<OriginKey, Arc<Health>>,
        spec: OriginSpec,
        label: Arc<str>,
    ) -> Origin {
        let key = spec.key();
        let probe_core = (identity_hash(&key) % u64::from(self.cores)) as u16;
        let cell = health
            .entry(key.clone())
            .or_insert_with(|| self.health.get(&key).cloned().unwrap_or_default())
            .clone();
        Origin {
            spec,
            health: cell,
            label,
            probe_core,
        }
    }
}

fn source_key(source: &SourceSpec) -> SourceKey {
    match source {
        SourceSpec::Kubernetes(k) => SourceKey::Kubernetes(k.watch.clone()),
    }
}

fn discovered(source: &SourceSpec, addr: SocketAddr) -> (OriginSpec, Arc<str>) {
    match source {
        SourceSpec::Kubernetes(k) => (
            OriginSpec {
                host: addr.ip().to_string().into(),
                port: addr.port(),
                addr: OriginAddr::Ip(addr),
                tls: k.https.then(|| UpstreamTls {
                    server_name: k.server_name.clone(),
                    verify: k.verify,
                }),
                protocol: OriginProtocol::http(k.http2),
                idle: k.idle,
                probe: k.probe.clone(),
            },
            Arc::from(&*k.label),
        ),
    }
}

fn label(spec: &OriginSpec) -> Arc<str> {
    if spec.host.contains(':') && !spec.host.starts_with('[') {
        format!("[{}]:{}", spec.host, spec.port).into()
    } else {
        format!("{}:{}", spec.host, spec.port).into()
    }
}

fn identity_hash(key: &OriginKey) -> u64 {
    let mut h = rustc_hash::FxHasher::with_seed(crate::key::FIXED_SEED as usize);
    key.hash(&mut h);
    h.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plan::{
        BalancePlan, KubePort, KubeSelect, KubeSource, KubeWatch, PoolPlan, SourceId, StatusSet,
    };
    use crate::runtime::testing::plan_from;
    use std::time::Duration;

    fn proxied(origins: &[&str]) -> Plan {
        let routes: Vec<_> = origins
            .iter()
            .enumerate()
            .map(|(i, o)| serde_json::json!({ "when": { "path": format!("/{i}") }, "proxy": o }))
            .collect();
        plan_from(
            1,
            &serde_json::json!({
                "version": 1,
                "listen": { "http": ["127.0.0.1:1"] },
                "sites": [{ "name": "a", "hosts": ["*"], "routes": routes }],
            }),
        )
    }

    fn with_source(mut plan: Plan) -> (Plan, SourceKey) {
        let watch = Arc::new(KubeWatch {
            namespace: "web".into(),
            select: KubeSelect::Service("shop".into()),
            port: KubePort::Number(8080),
        });
        plan.sources = Box::new([SourceSpec::Kubernetes(KubeSource {
            watch: watch.clone(),
            https: false,
            server_name: None,
            verify: true,
            http2: false,
            idle: Duration::from_secs(60),
            probe: None,
            label: "kubernetes:web/shop:8080".into(),
        })]);
        plan.pools = Box::new([PoolPlan {
            members: MembersPlan::Discovered(SourceId(0)),
            balance: BalancePlan::RoundRobin,
            retries: 1,
            fail_statuses: StatusSet::default(),
            passive: None,
        }]);
        (plan, SourceKey::Kubernetes(watch))
    }

    fn found(source: &SourceKey, addrs: &[&str]) -> Found {
        Found {
            source: source.clone(),
            endpoints: addrs.iter().map(|a| a.parse().unwrap()).collect(),
            state: SourceState::Synced,
        }
    }

    #[test]
    fn static_origins_keep_their_ids_and_health_follows_identity() {
        let mut registry = Registry::new(4);
        let first = registry.build(&proxied(&["http://10.0.0.1:80", "http://10.0.0.2:80"]));
        assert_eq!(first.epoch, Epoch(1));
        assert_eq!(&*first.origin(OriginId(1)).label, "10.0.0.2:80");
        first.origin(OriginId(1)).health.set_probe(true);

        let next = registry.build(&proxied(&["http://10.0.0.2:80", "http://[::1]:81"]));
        assert_eq!(next.epoch, Epoch(2), "every table is a new epoch");
        assert!(
            Arc::ptr_eq(
                &first.origin(OriginId(1)).health,
                &next.origin(OriginId(0)).health
            ),
            "an origin that stays keeps its cell at its new index"
        );
        assert!(next.origin(OriginId(0)).health.probe_down());
        assert!(
            !next.origin(OriginId(1)).health.probe_down(),
            "a new origin starts healthy"
        );
        assert_eq!(&*next.origin(OriginId(1)).label, "[::1]:81");
        assert_eq!(
            first.origin(OriginId(1)).probe_core,
            next.origin(OriginId(0)).probe_core,
            "the probing core follows identity"
        );

        let again = registry.build(&proxied(&["http://10.0.0.1:80"]));
        assert!(
            !again.origin(OriginId(0)).health.probe_down(),
            "a cell is dropped when its origin leaves"
        );
    }

    #[test]
    fn discovered_members_follow_static_origins_and_republish_only_on_change() {
        let (plan, source) = with_source(proxied(&["http://10.0.0.1:80"]));
        let mut registry = Registry::new(2);
        let empty = registry.build(&plan);
        assert!(
            empty.members(PoolId(0)).origins.is_empty(),
            "no member before a report"
        );

        let up = registry
            .discovered(&plan, found(&source, &["10.1.0.5:8080", "10.1.0.6:8080"]))
            .expect("new endpoints publish");
        assert_eq!(up.origins().len(), 3);
        assert_eq!(
            &*up.origin(OriginId(0)).label,
            "10.0.0.1:80",
            "static first"
        );
        assert_eq!(&*up.members(PoolId(0)).origins, [OriginId(1), OriginId(2)]);
        assert_eq!(&*up.members(PoolId(0)).weights, [1, 1]);
        assert_eq!(&*up.origin(OriginId(2)).label, "kubernetes:web/shop:8080");
        assert!(matches!(up.origin(OriginId(2)).spec.addr, OriginAddr::Ip(a) if a.port() == 8080));
        up.origin(OriginId(2)).health.set_probe(true);

        assert!(
            registry
                .discovered(&plan, found(&source, &["10.1.0.5:8080", "10.1.0.6:8080"]))
                .is_none(),
            "a resync with the same endpoints publishes nothing"
        );
        let shrunk = registry
            .discovered(&plan, found(&source, &["10.1.0.6:8080"]))
            .unwrap();
        assert_eq!(&*shrunk.members(PoolId(0)).origins, [OriginId(1)]);
        assert!(
            shrunk.origin(OriginId(1)).health.probe_down(),
            "the pod that stayed keeps its cell"
        );
        assert_ne!(shrunk.epoch, up.epoch);

        let reloaded = registry.build(&plan);
        assert_eq!(
            &*reloaded.members(PoolId(0)).origins,
            [OriginId(1)],
            "a reload keeps the last endpoints"
        );
        let other = proxied(&["http://10.0.0.1:80"]);
        assert!(
            registry
                .discovered(&other, found(&source, &["10.1.0.9:8080"]))
                .is_none(),
            "a plan without the source ignores it"
        );
    }
}
