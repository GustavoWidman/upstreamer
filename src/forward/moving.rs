//! A forward's connections that move to the process that takes over.

use crate::forward::flow::{Flow, Link};
use crate::forward::origin::Held;
use crate::forward::tcp;
use crate::net::Socket;
use crate::plan::{ListenerKey, ListenerKind};
use crate::runtime::Core;
use crate::runtime::handover::channel::Offer;
use crate::runtime::handover::moving::{Turn, both, offer};
use crate::runtime::handover::stream::{Half, Stream};
use bytes::BytesMut;
use std::net::SocketAddr;
use std::os::fd::OwnedFd;
use std::rc::Rc;
use std::sync::Arc;

/// Offers a connection to the successor. When it is not taken, `link` can go on.
pub(crate) async fn give(
    core: &Core,
    mut turn: Turn,
    listener: SocketAddr,
    origin: &str,
    link: &mut Link,
) -> bool {
    #[cfg(target_os = "epitaph")]
    if link.leave_queue().is_err() {
        return false;
    }
    let idle = link.idle();
    let (to_origin, to_client) = (link.to_origin.stage(), link.to_client.stage());
    let (Ok(for_origin), Ok(for_client)) = (link.to_origin.bytes(), link.to_client.bytes()) else {
        return false;
    };
    let message = Stream {
        listener,
        origin,
        to_origin: Half {
            held: for_origin,
            stage: to_origin,
        },
        to_client: Half {
            held: for_client,
            stage: to_client,
        },
        idle,
    }
    .encode();
    match message {
        Ok(message) => {
            offer(
                core,
                &mut turn,
                &message,
                [link.client.fd(), link.origin.fd()],
            )
            .await
        }
        Err(_) => false,
    }
}

pub(crate) struct Adopted {
    link: Link,
    listener: ListenerKey,
    forward: Arc<str>,
    held: Held,
}

impl Adopted {
    pub fn new(core: &Core, Offer { message, fds }: Offer) -> Result<Adopted, String> {
        if core.draining.get() {
            return Err("this process is stopping".to_owned());
        }
        let stream = Stream::decode(&message).map_err(|e| e.to_string())?;
        let [client, origin] = both(fds)?;
        let addr = stream.listener;
        let snap = core.snapshot();
        let Some(plan) = snap.plan.tcp_at(addr) else {
            return Err(format!("no forward on {addr} here"));
        };
        let socket = |fd: OwnedFd, side: &str| {
            Socket::from_fd(fd).map_err(|e| format!("the {side}'s socket: {e}"))
        };
        let (client, origin) = (socket(client, "client")?, socket(origin, "origin")?);
        let flow = |Half { held, stage }| Flow::holding(BytesMut::from(held), stage);
        let mut link = Link::new(client, origin, flow(stream.to_origin), stream.idle);
        link.to_client = flow(stream.to_client);
        Ok(Adopted {
            link,
            listener: ListenerKey {
                addr,
                kind: ListenerKind::Tcp,
            },
            forward: plan.name.clone(),
            held: Held::labelled(core, &snap.upstreams, stream.origin),
        })
    }

    pub async fn run(self, core: Rc<Core>) {
        let conn = core.track(self.listener);
        let counters = core.forwards.of(&self.forward);
        let _open = counters.opened();
        tcp::carry(&conn, self.link, &counters, self.held).await;
    }
}
