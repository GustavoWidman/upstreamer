//! Which origin a client of a forward gets.

use crate::log::warning;
use crate::plan::{OriginId, OriginProtocol, PoolId, Target};
use crate::proxy::{ProxyError, pool};
use crate::runtime::{Core, CoreSnapshot};
use crate::upstream::balance::{self, Demand, PoolLocal, Tried};
use crate::upstream::health::{self, Outcome};
use crate::upstream::{Origin, Upstreams};
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

/// A connection's hold on its origin.
pub(crate) struct Held {
    pub label: Arc<str>,
    pub load: Load,
}

/// Has a connection count in this core's gauge and in the balancing of all cores while the origin
/// is in the config.
pub(crate) struct Load {
    _busy: Option<pool::Busy>,
    _open: Option<health::Open>,
}

impl Held {
    fn on(core: &Core, up: &Upstreams, id: OriginId) -> Held {
        let origin = up.origin(id);
        Held {
            label: origin.label.clone(),
            load: Load {
                _busy: core.upstreams.busy(id, up.epoch),
                _open: Some(origin.health.count_open()),
            },
        }
    }

    pub fn labelled(core: &Core, up: &Upstreams, label: &str) -> Held {
        let known = up.origins().iter().position(|origin| {
            origin.spec.protocol == OriginProtocol::Tcp && *origin.label == *label
        });
        match known {
            Some(index) => Held::on(core, up, OriginId(index as u16)),
            None => Held {
                label: label.into(),
                load: Load {
                    _busy: None,
                    _open: None,
                },
            },
        }
    }
}

/// The search for an origin that takes one client.
pub(crate) struct Search<'a> {
    pub core: &'a Core,
    pub snap: &'a CoreSnapshot,
    pub name: &'a str,
    pub to: Target,
    pub client: IpAddr,
    tried: Tried,
}

impl<'a> Search<'a> {
    pub fn new(
        core: &'a Core,
        snap: &'a CoreSnapshot,
        name: &'a str,
        to: Target,
        client: IpAddr,
    ) -> Search<'a> {
        Search {
            core,
            snap,
            name,
            to,
            client,
            tried: Tried::new(),
        }
    }

    /// The origin to try next, or `None` when the health checks have every one down.
    pub fn next(&self) -> Option<(OriginId, Held)> {
        let up = &*self.snap.upstreams;
        let id = match self.to {
            Target::Origin(id) => id,
            Target::Pool(pool) => self.pick(up, pool)?,
        };
        Some((id, Held::on(self.core, up, id)))
    }

    fn pick(&self, up: &Upstreams, pool: PoolId) -> Option<OriginId> {
        let members = up.members(pool);
        let demand = Demand {
            load: |id| up.origin(id).health.open(),
            hash: |key: &_| crate::key::of_client(key, self.client, crate::key::FIXED_SEED),
            passes: balance::FOR_A_CONNECTION,
        };
        balance::pick(
            &self.snap.plan.pools[usize::from(pool.0)],
            members,
            up,
            &PoolLocal::at(members.picks.fetch_add(1, Ordering::Relaxed)),
            demand,
            &self.tried,
            self.core.clock.mono.get(),
        )
    }

    pub fn answered(&self, id: OriginId) {
        self.observe(id, Outcome::Answered);
    }

    fn observe(&self, id: OriginId, outcome: Outcome) {
        let Target::Pool(pool) = self.to else {
            return;
        };
        let spec = &self.snap.plan.pools[usize::from(pool.0)];
        let up = &*self.snap.upstreams;
        if let Some(local) = self.core.upstreams.local(id, up.epoch) {
            let now = self.core.clock.mono.get();
            health::observe(up.origin(id), &local, spec.passive.as_ref(), outcome, now);
        }
    }

    /// Counts and logs that an origin did not take the client, and says whether to try another.
    pub fn failed(&mut self, id: OriginId, error: &ProxyError) -> bool {
        self.observe(id, Outcome::Failed);
        self.report(id, error);
        let Target::Pool(pool) = self.to else {
            return false;
        };
        let retries = self.snap.plan.pools[usize::from(pool.0)].retries;
        if self.tried.len() >= usize::from(retries) {
            return false;
        }
        if let Some(metrics) = &self.snap.metrics {
            metrics.retried(id);
        }
        self.tried.push(id);
        true
    }

    fn report(&self, id: OriginId, error: &ProxyError) {
        if let (Some(metrics), Some(cause)) = (&self.snap.metrics, error.cause()) {
            metrics.upstream(id, Err(cause), Duration::ZERO);
        }
        let Origin { health, label, .. } = self.snap.upstreams.origin(id);
        if health.reports(self.core.clock.mono.get()) {
            let why = match error {
                ProxyError::DialTimeout => "no answer in time".to_owned(),
                ProxyError::Dial(e) => e.to_string(),
                error => format!("{error:?}"),
            };
            warning!("forward {}: cannot connect to {label}: {why}", self.name);
        }
    }
}
