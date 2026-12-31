use crate::forward::flow::{End, Flow, Link, Stage};
use crate::forward::origin::{Held, Search};
use crate::forward::{moving, proxy_protocol};
use crate::metrics::ForwardCounters;
use crate::net::Polled;
use crate::net::listen::keepalive;
use crate::plan::{ListenerKey, OriginId, ProbePlan, TcpPlan};
use crate::proxy::{self, ProxyError};
use crate::runtime::handover::wire::Idle;
use crate::runtime::{Core, CoreSnapshot, out_of_resources};
use crate::upstream::Upstreams;
use bytes::BytesMut;
use std::net::{IpAddr, SocketAddr};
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

async fn connect(
    core: &Core,
    snap: &CoreSnapshot,
    plan: &TcpPlan,
    client: IpAddr,
) -> Option<(Polled, Held)> {
    let mut search = Search::new(core, snap, &plan.name, plan.to, client);
    loop {
        let (id, held) = search.next()?;
        match dial(core, &snap.upstreams, id, plan.dial_timeout).await {
            Ok(sock) => {
                search.answered(id);
                return Some((sock, held));
            }
            Err(error) if search.failed(id, &error) => {}
            Err(_) => return None,
        }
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
