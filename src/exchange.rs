use crate::encode::{Encoding, EncodingSet};
use crate::msg::{Known, RequestHead, ResponseHead, Status};
use crate::plan::{ListenerKey, OriginId, RouteSlot, SiteId};
use smallvec::SmallVec;
use std::net::{IpAddr, SocketAddr};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct ASpan {
    pub start: u32,
    pub end: u32,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct Arena {
    bytes: Vec<u8>,
}

impl Arena {
    pub fn push(&mut self, b: &[u8]) -> ASpan {
        self.build(|out| out.extend_from_slice(b))
    }
    pub fn build(&mut self, f: impl FnOnce(&mut Vec<u8>)) -> ASpan {
        let start = self.bytes.len();
        f(&mut self.bytes);
        debug_assert!(self.bytes.len() >= start, "arena writers only append");
        ASpan {
            start: start as u32,
            end: self.bytes.len() as u32,
        }
    }
    pub fn get(&self, s: ASpan) -> &[u8] {
        &self.bytes[s.start as usize..s.end as usize]
    }
    pub fn clear(&mut self) {
        self.bytes.clear();
    }
    pub fn capacity(&self) -> usize {
        self.bytes.capacity()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Scheme {
    Http,
    Https,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Proto {
    H1,
    H2,
    H3,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct ConnInfo {
    pub remote: SocketAddr,
    pub scheme: Scheme,
    pub proto: Proto,
    pub listener: ListenerKey,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct PendingOp {
    pub name: ASpan,
    pub tag: Known,
    pub value: Option<ASpan>,
}

#[derive(Debug, Default)]
pub(crate) struct Pending {
    pub ops: SmallVec<PendingOp, 8>,
    pub encode: EncodingSet,
    pub revalidates: Option<Encoding>,
    pub max_body: Option<u64>,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct ErrorInfo {
    pub status: Status,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Refused {
    pub by: RefusedBy,
    pub retry_after: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RefusedBy {
    Limit,
    NoOrigin,
    Logins,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum CacheResult {
    Hit,
    Miss,
    Stale,
    Revalidated,
    Bypass,
}

impl CacheResult {
    pub const ALL: [CacheResult; 5] = [
        CacheResult::Hit,
        CacheResult::Miss,
        CacheResult::Stale,
        CacheResult::Revalidated,
        CacheResult::Bypass,
    ];

    pub fn name(self) -> &'static str {
        match self {
            CacheResult::Hit => "hit",
            CacheResult::Miss => "miss",
            CacheResult::Stale => "stale",
            CacheResult::Revalidated => "revalidated",
            CacheResult::Bypass => "bypass",
        }
    }
}

#[derive(Debug, Default)]
pub(crate) struct Auth {
    pub uri: ASpan,
    pub host: ASpan,
    pub result: Option<AuthResult>,
    pub user: Option<ASpan>,
    pub cookies: SmallVec<ASpan, 2>,
    pub challenges: SmallVec<ASpan, 2>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum AuthResult {
    Passed,
    Denied,
    Failed,
}

impl AuthResult {
    pub const ALL: [AuthResult; 3] = [AuthResult::Passed, AuthResult::Denied, AuthResult::Failed];

    pub fn name(self) -> &'static str {
        match self {
            AuthResult::Passed => "passed",
            AuthResult::Denied => "denied",
            AuthResult::Failed => "failed",
        }
    }
}

#[derive(Debug)]
pub(crate) struct Exchange {
    pub req: RequestHead,
    pub conn: ConnInfo,
    pub client: IpAddr,
    pub trusted_peer: bool,
    pub site: Option<SiteId>,
    pub vars: SmallVec<Option<ASpan>, 8>,
    pub captures: SmallVec<Option<ASpan>, 4>,
    pub arena: Arena,
    pub pending: Pending,
    pub error: Option<ErrorInfo>,
    pub route: RouteSlot,
    pub origin: Option<OriginId>,
    pub refused: Option<Refused>,
    pub unanswered: bool,
    pub cache: Option<CacheResult>,
    pub auth: Option<Box<Auth>>,
    pub upstream: crate::observe::Upstream,
    pub out: Vec<u8>,
    spare_head: Option<ResponseHead>,
}

impl Exchange {
    pub fn new(conn: ConnInfo, vars: u16) -> Exchange {
        let mut ex = Exchange {
            req: RequestHead::new(),
            conn,
            client: conn.remote.ip(),
            trusted_peer: false,
            site: None,
            vars: SmallVec::new(),
            captures: SmallVec::new(),
            arena: Arena::default(),
            pending: Pending::default(),
            error: None,
            route: RouteSlot(0),
            origin: None,
            refused: None,
            unanswered: false,
            cache: None,
            auth: None,
            upstream: Default::default(),
            out: Vec::new(),
            spare_head: None,
        };
        ex.vars.resize(vars as usize, None);
        ex
    }
    pub fn begin(&mut self, conn: ConnInfo, vars: u16) {
        self.req.clear();
        self.conn = conn;
        self.client = conn.remote.ip();
        self.trusted_peer = false;
        self.site = None;
        self.vars.clear();
        self.vars.resize(vars as usize, None);
        self.captures.clear();
        self.arena.clear();
        self.pending.ops.clear();
        self.pending.encode = EncodingSet::default();
        self.pending.revalidates = None;
        self.pending.max_body = None;
        self.error = None;
        self.route = RouteSlot(0);
        self.origin = None;
        self.refused = None;
        self.unanswered = false;
        self.cache = None;
        self.auth = None;
        self.out.clear();
    }
    pub fn fork(&self) -> Exchange {
        Exchange {
            req: self.req.clone(),
            client: self.client,
            trusted_peer: self.trusted_peer,
            site: self.site,
            vars: self.vars.clone(),
            captures: self.captures.clone(),
            arena: self.arena.clone(),
            ..Exchange::new(self.conn, 0)
        }
    }
    pub fn response_head(&mut self, status: Status) -> ResponseHead {
        match self.spare_head.take() {
            Some(mut head) => {
                head.clear(status);
                head
            }
            None => ResponseHead::new(status),
        }
    }
    pub fn recycle(&mut self, head: ResponseHead) {
        self.spare_head = Some(head);
    }
    fn retained(&self) -> usize {
        self.req.fields.retained()
            + self.arena.capacity()
            + self.out.capacity()
            + self.spare_head.as_ref().map_or(0, |h| h.fields.retained())
    }
    #[cfg(test)]
    pub fn var(&self, id: crate::plan::VarId) -> Option<&[u8]> {
        self.vars[id.0 as usize].map(|s| self.arena.get(s))
    }
}

#[derive(Default)]
#[allow(
    clippy::vec_box,
    reason = "an exchange moves between the pool and its connection as a pointer"
)]
pub(crate) struct ExchangePool {
    free: std::cell::RefCell<crate::spare::Spare<Box<Exchange>>>,
}

const RETAIN_BYTES: usize = 128 * 1024;
const RETAIN_COUNT: usize = 1024;

impl ExchangePool {
    pub fn take(&self, conn: ConnInfo, vars: u16) -> Box<Exchange> {
        match self.free.borrow_mut().pop() {
            Some(mut ex) => {
                ex.begin(conn, vars);
                ex
            }
            None => Box::new(Exchange::new(conn, vars)),
        }
    }
    pub fn trim(&self) -> usize {
        self.free.borrow_mut().trim_with(drop)
    }
    pub fn put(&self, ex: Box<Exchange>) {
        let mut free = self.free.borrow_mut();
        if ex.retained() <= RETAIN_BYTES && free.len() < RETAIN_COUNT {
            free.push(ex);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plan::ListenerKind;

    fn conn() -> ConnInfo {
        ConnInfo {
            remote: "192.0.2.1:5000".parse().unwrap(),
            scheme: Scheme::Http,
            proto: Proto::H1,
            listener: ListenerKey {
                addr: "0.0.0.0:80".parse().unwrap(),
                kind: ListenerKind::Http,
            },
        }
    }

    #[test]
    fn arena_spans() {
        let mut arena = Arena::default();
        let a = arena.push(b"hello");
        let b = arena.build(|out| {
            out.extend_from_within(a.start as usize..a.end as usize);
            out.extend_from_slice(b" world");
        });
        assert_eq!(arena.get(a), b"hello");
        assert_eq!(arena.get(b), b"hello world");
    }

    #[test]
    fn pooled_exchange_is_reused_and_reset() {
        let pool = ExchangePool::default();
        let mut ex = pool.take(conn(), 2);
        ex.vars[1] = Some(ex.arena.push(b"x"));
        ex.req
            .set_line(b"GET", b"/a", crate::msg::Version::Http11)
            .unwrap();
        ex.error = Some(ErrorInfo {
            status: Status::NOT_FOUND,
        });
        ex.pending.max_body = Some(1);
        ex.client = "203.0.113.9".parse().unwrap();
        ex.route = RouteSlot(3);
        ex.origin = Some(OriginId(1));
        ex.refused = Some(Refused {
            by: RefusedBy::Limit,
            retry_after: 2,
        });
        ex.auth = Some(Box::default());
        let addr = &*ex as *const Exchange;
        pool.put(ex);
        let ex = pool.take(conn(), 3);
        assert_eq!(&*ex as *const Exchange, addr);
        assert_eq!(ex.vars.as_slice(), &[None, None, None]);
        assert!(ex.error.is_none() && ex.auth.is_none());
        assert_eq!(ex.pending.max_body, None);
        assert_eq!(ex.client, conn().remote.ip());
        assert_eq!(
            (ex.route, ex.origin, ex.refused),
            (RouteSlot(0), None, None)
        );
        assert_eq!(ex.req.path().as_bytes(), b"");
    }
}
