use crate::forward::flow::{End, Flow, Link, Stage};
use crate::forward::{moving, proxy_protocol};
use crate::log::warning;
use crate::metrics::ForwardCounters;
use crate::net::Polled;
use crate::net::listen::keepalive;
use crate::plan::{ListenerKey, OriginId, OriginProtocol, PoolId, ProbePlan, Target, TcpPlan};
use crate::proxy::{self, ProxyError, pool};
use crate::runtime::handover::wire::Idle;
use crate::runtime::{Core, CoreSnapshot, out_of_resources};
use crate::upstream::balance::{self, Demand, PoolLocal, Tried};
use crate::upstream::health::{self, Outcome};
use crate::upstream::{Origin, Upstreams};
use bytes::BytesMut;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

pub(crate) async fn serve(core: &Core, listener: ListenerKey, client: Polled, remote: SocketAddr) {
    let snap = core.snapshot();
    let Some(plan) = snap.plan.tcp_at(listener.addr) else {
        return;
    };
    let counters = core.forwards.of(&plan.name);
    let Some((origin, held)) = connect(core, &snap, plan, remote.ip()).await else {
        counters.failed();
        return client.reset();
    };
    let _open = counters.connected();
    let mut link = Link::new(client, origin, plan.idle.map(Idle::of));
    if let Some(version) = plan.proxy_protocol {
        let Ok(server) = link.client.local_addr() else {
            return link.abort().await;
        };
        let header = proxy_protocol::header(version, remote, server);
        link.to_origin = Flow::holding(BytesMut::from(&*header), Stage::Open);
    }
    drop(snap);
    carry(core, listener.addr, link, &counters, held).await;
}

/// Carries a connection to its end here, or until a successor takes it over.
pub(crate) async fn carry(
    core: &Core,
    listener: SocketAddr,
    mut link: Link,
    counters: &ForwardCounters,
    held: Held,
) {
    let end = link.run(core, &counters.bytes, core.tunnels.turn()).await;
    let broken = match end {
        End::Paused(mut turn) => {
            if moving::give(core, &mut turn, listener, &held.label, &mut link).await {
                return;
            }
            drop(turn);
            let never = std::future::pending::<()>();
            matches!(link.run(core, &counters.bytes, never).await, End::Broken)
        }
        end => matches!(end, End::Broken),
    };
    if broken {
        link.abort().await;
    }
}

/// A connection's hold on its origin. The connection counts in this core's gauge and in the
/// balancing of all cores while the origin is in the config.
pub(crate) struct Held {
    label: Arc<str>,
    _busy: Option<pool::Busy>,
    _open: Option<health::Open>,
}

impl Held {
    fn on(core: &Core, up: &Upstreams, id: OriginId) -> Held {
        let origin = up.origin(id);
        Held {
            label: origin.label.clone(),
            _busy: core.upstreams.busy(id, up.epoch),
            _open: Some(origin.health.count_open()),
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
                _busy: None,
                _open: None,
            },
        }
    }
}

async fn connect(
    core: &Core,
    snap: &CoreSnapshot,
    plan: &TcpPlan,
    client: IpAddr,
) -> Option<(Polled, Held)> {
    let up = &*snap.upstreams;
    let mut tried = Tried::new();
    loop {
        let id = match plan.to {
            Target::Origin(id) => id,
            Target::Pool(pool) => pick(core, snap, pool, client, &tried)?,
        };
        let held = Held::on(core, up, id);
        let dialed = dial(core, up, id, plan.dial_timeout).await;
        let again = match plan.to {
            Target::Origin(_) => false,
            Target::Pool(pool) => settle(core, snap, pool, id, dialed.is_ok(), &mut tried),
        };
        match dialed {
            Ok(sock) => return Some((sock, held)),
            Err(error) => report(core, snap, plan, id, &error),
        }
        if !again {
            return None;
        }
    }
}

fn pick(
    core: &Core,
    snap: &CoreSnapshot,
    pool: PoolId,
    client: IpAddr,
    tried: &Tried,
) -> Option<OriginId> {
    let up = &*snap.upstreams;
    let members = up.members(pool);
    let demand = Demand {
        load: |id| up.origin(id).health.open(),
        hash: |key: &_| crate::key::of_client(key, client, crate::key::FIXED_SEED),
        passes: balance::FOR_A_CONNECTION,
    };
    balance::pick(
        &snap.plan.pools[usize::from(pool.0)],
        members,
        up,
        &PoolLocal::at(members.picks.fetch_add(1, Ordering::Relaxed)),
        demand,
        tried,
        core.clock.mono.get(),
    )
}

/// Counts the attempt for the origin's health, and says whether to try another origin.
fn settle(
    core: &Core,
    snap: &CoreSnapshot,
    pool: PoolId,
    id: OriginId,
    connected: bool,
    tried: &mut Tried,
) -> bool {
    let spec = &snap.plan.pools[usize::from(pool.0)];
    let up = &*snap.upstreams;
    let outcome = match connected {
        true => Outcome::Answered,
        false => Outcome::Failed,
    };
    if let Some(local) = core.upstreams.local(id, up.epoch) {
        let now = core.clock.mono.get();
        health::observe(up.origin(id), &local, spec.passive.as_ref(), outcome, now);
    }
    let again = !connected && tried.len() < usize::from(spec.retries);
    if again {
        if let Some(metrics) = &snap.metrics {
            metrics.retried(id);
        }
        tried.push(id);
    }
    again
}

fn report(core: &Core, snap: &CoreSnapshot, plan: &TcpPlan, id: OriginId, error: &ProxyError) {
    if let (Some(metrics), Some(cause)) = (&snap.metrics, error.cause()) {
        metrics.upstream(id, Err(cause), Duration::ZERO);
    }
    let Origin { health, label, .. } = snap.upstreams.origin(id);
    if health.reports(core.clock.mono.get()) {
        let why = match error {
            ProxyError::DialTimeout => "no answer in time".to_owned(),
            ProxyError::Dial(e) => e.to_string(),
            error => format!("{error:?}"),
        };
        warning!("forward {}: cannot connect to {label}: {why}", plan.name);
    }
}

async fn dial(
    core: &Core,
    up: &Upstreams,
    id: OriginId,
    timeout: Duration,
) -> Result<Polled, ProxyError> {
    let connected = async {
        loop {
            match proxy::reach(core, up, id, Polled::connect).await {
                Err(ProxyError::Dial(e)) if out_of_resources(&e) && core.upstreams.shed() => {}
                done => return done.map(|(sock, _)| sock),
            }
        }
    };
    let sock = tokio::time::timeout(timeout, connected)
        .await
        .map_err(|_| ProxyError::DialTimeout)??;
    // Without it, an origin that vanished would hold an idle connection open for good.
    let _ = socket2::SockRef::from(&sock.fd()).set_tcp_keepalive(&keepalive());
    Ok(sock)
}

/// A health check passes once the origin accepts a connection.
pub(crate) async fn probe(core: &Core, up: &Upstreams, id: OriginId, plan: &ProbePlan) -> bool {
    let Ok(origin) = dial(core, up, id, plan.timeout).await else {
        return false;
    };
    plan.request.is_empty() || origin.try_write(&plan.request).is_ok()
}
