use super::super::{ProxyError, connect};
use crate::log::warning;
use crate::net::Transport;
use crate::plan::OriginId;
use crate::proto::h2::Connection;
use crate::runtime::{Core, out_of_resources};
use crate::upstream::Upstreams;
use std::cell::{Cell, RefCell};
use std::io;
use std::ops::Deref;
use std::rc::Rc;
use std::time::{Duration, Instant};
use tokio::sync::Notify;

const DEAD_AFTER: Duration = Duration::from_secs(60);

const COMPLAIN_EVERY: Duration = Duration::from_secs(10);

pub(crate) struct Link {
    conn: Rc<Connection>,
    serial: u64,
}

impl Deref for Link {
    type Target = Rc<Connection>;
    fn deref(&self) -> &Rc<Connection> {
        &self.conn
    }
}

impl Drop for Link {
    fn drop(&mut self) {
        self.conn.retire();
    }
}

#[derive(Default)]
struct Dial {
    failed: RefCell<Option<ProxyError>>,
}

#[derive(Default)]
pub(crate) struct Links {
    open: RefCell<Vec<Link>>,
    dial: RefCell<Option<Rc<Dial>>>,
    changed: Rc<Notify>,
    opened: Cell<u64>,
    complained: Cell<Option<Instant>>,
}

impl Links {
    pub async fn connection(
        &self,
        core: &Core,
        up: &Upstreams,
        id: OriginId,
        after: u64,
    ) -> Result<(Rc<Connection>, u64), ProxyError> {
        loop {
            if let Some(found) = self.with_room(after) {
                return Ok(found);
            }
            let dial = self.dial.borrow().clone();
            if let Some(dial) = dial {
                self.changed.notified().await;
                if let Some(error) = &*dial.failed.borrow()
                    && self.with_room(after).is_none()
                {
                    return Err(again(error));
                }
            } else if self.is_closed_to_all(after) {
                self.changed.notified().await;
            } else {
                let dialing = Dialing::start(self);
                match self.open(core, up, id).await {
                    Ok(link) => self.open.borrow_mut().push(link),
                    Err(error) => {
                        self.complain(up, id, &error);
                        *dialing.dial.failed.borrow_mut() = Some(again(&error));
                        return Err(error);
                    }
                }
            }
        }
    }

    fn with_room(&self, after: u64) -> Option<(Rc<Connection>, u64)> {
        let mut open = self.open.borrow_mut();
        open.retain(|link| link.is_open());
        let link = open
            .iter()
            .find(|link| link.serial > after && link.has_room())?;
        Some((link.conn.clone(), link.serial))
    }

    fn is_closed_to_all(&self, after: u64) -> bool {
        let open = self.open.borrow();
        open.iter()
            .any(|link| link.serial > after && link.takes_none())
    }

    async fn open(&self, core: &Core, up: &Upstreams, id: OriginId) -> Result<Link, ProxyError> {
        let io = loop {
            match connect(core, up, id).await {
                Err(ProxyError::Dial(e)) if out_of_resources(&e) && core.upstreams.shed() => {}
                done => break done?,
            }
        };
        watch_for_death(&io);
        let held = core.upstreams.open(id, up.epoch);
        let max_head = core.snapshot().plan.server.max_head_bytes as usize;
        let conn = Connection::start(core.shared(), io, max_head, self.changed.clone(), held);
        self.opened.set(self.opened.get() + 1);
        let link = Link {
            conn,
            serial: self.opened.get(),
        };
        match link.started().await {
            true => Ok(link),
            false => Err(ProxyError::Upstream(io::Error::other(
                "it did not answer as an HTTP/2 server",
            ))),
        }
    }

    fn complain(&self, up: &Upstreams, id: OriginId, error: &ProxyError) {
        let (ProxyError::Tls(e) | ProxyError::Upstream(e)) = error else {
            return;
        };
        let now = Instant::now();
        let quiet = |last: Instant| now.duration_since(last) < COMPLAIN_EVERY;
        if !self.complained.get().is_some_and(quiet) {
            self.complained.set(Some(now));
            warning!("origin {}: no HTTP/2 connection: {e}", up.origin(id).label);
        }
    }

    pub fn sweep(&self, now: Instant, idle: Duration, down: bool) {
        self.open.borrow_mut().retain(|link| {
            !down
                && link.is_open()
                && link
                    .idle_since()
                    .is_none_or(|since| now.saturating_duration_since(since) < idle)
        });
    }

    pub fn shed(&self) -> bool {
        let mut open = self.open.borrow_mut();
        let before = open.len();
        open.retain(|link| link.idle_since().is_none());
        open.len() < before
    }
}

pub(super) async fn alone(core: &Core, up: &Upstreams, id: OriginId) -> Result<Link, ProxyError> {
    Links::default().open(core, up, id).await
}

struct Dialing<'a> {
    links: &'a Links,
    dial: Rc<Dial>,
}

impl<'a> Dialing<'a> {
    fn start(links: &'a Links) -> Dialing<'a> {
        let dial = Rc::new(Dial::default());
        *links.dial.borrow_mut() = Some(dial.clone());
        Dialing { links, dial }
    }
}

impl Drop for Dialing<'_> {
    fn drop(&mut self) {
        *self.links.dial.borrow_mut() = None;
        self.links.changed.notify_waiters();
    }
}

fn again(error: &ProxyError) -> ProxyError {
    let same = |e: &io::Error| io::Error::new(e.kind(), e.to_string());
    match error {
        ProxyError::Dial(e) => ProxyError::Dial(same(e)),
        ProxyError::Tls(e) => ProxyError::Tls(same(e)),
        ProxyError::Upstream(e) => ProxyError::Upstream(same(e)),
        _ => ProxyError::DialTimeout,
    }
}

/// Has the kernel fail a connection whose origin is gone without a word. An HTTP/2 PING would
/// tell the same, but gRPC servers close the connections of clients that send many.
fn watch_for_death(io: &Transport) {
    let fd = io.socket().fd();
    let sock = socket2::SockRef::from(&fd);
    let probes = 3;
    let keepalive = socket2::TcpKeepalive::new()
        .with_time(DEAD_AFTER / 2)
        .with_interval(DEAD_AFTER / 2 / probes)
        .with_retries(probes);
    let _ = sock.set_tcp_keepalive(&keepalive);
    #[cfg(any(target_os = "linux", target_os = "epitaph"))]
    {
        let millis = DEAD_AFTER.as_millis() as libc::c_int;
        let _ = crate::net::listen::setsockopt_int(
            &sock,
            libc::IPPROTO_TCP,
            libc::TCP_USER_TIMEOUT,
            millis,
        );
    }
}
