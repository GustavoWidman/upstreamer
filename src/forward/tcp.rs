use crate::forward::flow::{End, Flow, Link, Stage};
use crate::forward::origin::{Held, Search};
use crate::forward::{moving, proxy_protocol};
use crate::metrics::ForwardCounters;
use crate::net::Socket;
use crate::plan::{OriginId, ProbePlan, TcpPlan};
use crate::proxy::{self, ProxyError};
use crate::runtime::handover::wire::Idle;
use crate::runtime::{ConnGuard, Core, CoreSnapshot, out_of_resources};
use crate::upstream::Upstreams;
use bytes::BytesMut;
use std::future::Pending;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::pin;
use std::time::Duration;

/// What a connection needs only for a moment is boxed. Its task stays as it is until it ends, and
/// is most of what an idle connection takes here.
#[expect(
    clippy::manual_async_fn,
    reason = "an async fn keeps a second copy of its arguments in its state"
)]
pub(crate) fn serve(
    conn: ConnGuard,
    client: Socket,
    remote: SocketAddr,
) -> impl Future<Output = ()> {
    async move {
        let core = &*conn.core;
        let snap = core.snapshot();
        let Some(plan) = snap.plan.tcp_at(conn.key.addr) else {
            return;
        };
        let counters = core.forwards.of(&plan.name);
        let found = Box::pin(connect(core, &snap, plan, remote.ip())).await;
        let Some((origin, held)) = found else {
            counters.failed();
            return client.reset();
        };
        let _open = counters.connected();
        let ahead = plan.proxy_protocol.map(|version| {
            let server = client.local_addr()?;
            io::Result::Ok(proxy_protocol::header(version, remote, server))
        });
        let to_origin = match ahead.transpose() {
            Ok(Some(header)) => Flow::holding(BytesMut::from(&*header), Stage::Open),
            Ok(None) => Flow::default(),
            Err(_) => {
                origin.reset();
                return client.reset();
            }
        };
        let idle = plan.idle.map(Idle::of);
        drop(snap);
        let link = Link::new(client, origin, to_origin, idle);
        carry(&conn, link, &counters, held).await;
    }
}

/// Carries a connection to its end here, or until a successor takes it over.
#[expect(
    clippy::manual_async_fn,
    reason = "an async fn keeps a second copy of its arguments in its state"
)]
pub(crate) fn carry(
    conn: &ConnGuard,
    mut link: Link,
    counters: &ForwardCounters,
    held: Held,
) -> impl Future<Output = ()> {
    async move {
        // The future takes all of it, not only the label: until it ends the origin has a client.
        let _ = &held;
        let core = &*conn.core;
        let end = {
            let turn = pin!(Some(core.tunnels.turn()));
            link.run(core, &counters.bytes, turn).await
        };
        let broken = match end {
            End::Paused(turn) => {
                let given = moving::give(core, turn, conn.key.addr, &held.label, &mut link);
                if Box::pin(given).await {
                    return;
                }
                let never = pin!(None::<Pending<()>>);
                matches!(link.run(core, &counters.bytes, never).await, End::Broken)
            }
            end => matches!(end, End::Broken),
        };
        if broken {
            Box::pin(link.abort()).await;
        }
    }
}

async fn connect(
    core: &Core,
    snap: &CoreSnapshot,
    plan: &TcpPlan,
    client: IpAddr,
) -> Option<(Socket, Held)> {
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
) -> Result<Socket, ProxyError> {
    let connected = async {
        loop {
            match proxy::reach(core, up, id, Socket::connect).await {
                Err(ProxyError::Dial(e)) if out_of_resources(&e) && core.upstreams.shed() => {}
                done => return done.map(|(sock, _)| sock),
            }
        }
    };
    tokio::time::timeout(timeout, connected)
        .await
        .map_err(|_| ProxyError::DialTimeout)?
}

/// A health check passes once the origin accepts a connection.
pub(crate) async fn probe(core: &Core, up: &Upstreams, id: OriginId, plan: &ProbePlan) -> bool {
    let Ok(origin) = dial(core, up, id, plan.timeout).await else {
        return false;
    };
    plan.request.is_empty() || origin.try_write(&plan.request).is_ok()
}
