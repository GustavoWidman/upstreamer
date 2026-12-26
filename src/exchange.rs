//! Per-request state. One `Exchange` per in-flight request: per h1 connection while it has a
//! request (taken from the core's pool when the request's first byte arrives, returned when
//! the response is written), per h2/h3 stream. Idle connections hold none.
//!
//! Everything a request produces while routing (expanded templates, var values, captures,
//! resolved header ops) lands in [`Arena`], a recycled byte buffer cleared per request. The
//! steady state allocates nothing.

use crate::encode::{Encoding, EncodingSet};
use crate::msg::{Known, RequestHead, ResponseHead, Status};
use crate::plan::{ListenerKey, OriginId, RouteSlot, SiteId, VarId};
use smallvec::SmallVec;
use std::net::{IpAddr, SocketAddr};

/// Span into [`Arena`].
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
    /// Appends via a writer closure and returns the span it wrote (template expansion). The
    /// closure sees the whole arena, so it may copy earlier spans with `extend_from_within`; it
    /// must only append.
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

/// Facts about the downstream connection, fixed for its life.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ConnInfo {
    pub remote: SocketAddr,
    pub local_port: u16,
    pub scheme: Scheme,
    pub proto: Proto,
    /// The listening socket this connection came from, by identity rather than by index into a
    /// plan, so host lookup stays right after a reload re-indexes listeners. A connection whose
    /// listener is gone from the new plan gets 421/404 and is closed.
    pub listener: ListenerKey,
}

/// A response header op resolved during routing, applied in order by `pipeline::finalize`.
#[derive(Clone, Copy, Debug)]
pub(crate) struct PendingOp {
    pub name: ASpan,
    pub tag: Known,
    /// `None` removes.
    pub value: Option<ASpan>,
}

/// What routing decided about the request's body and its response before a handler ran.
#[derive(Debug, Default)]
pub(crate) struct Pending {
    pub ops: SmallVec<[PendingOp; 8]>,
    pub encode: EncodingSet,
    /// The coding of the compressed representation the client revalidates, whose suffix
    /// came off its If-None-Match: a 304 names that representation.
    pub revalidates: Option<Encoding>,
    /// The largest request body a proxy step may forward, in bytes; `None`: no limit.
    pub max_body: Option<u64>,
}

/// Set when the request entered error handling; read by `{err.*}` and by `files` (which
/// serves an error page with the error's status and ignores conditionals and ranges).
#[derive(Clone, Copy, Debug)]
pub(crate) struct ErrorInfo {
    pub status: Status,
}

/// This proxy refused the request itself: a `limit` step (429), a pool with no origin to
/// pick (503), or a login that cannot be checked for the moment (503). `finalize` turns it into
/// `Retry-After`, `{err.retry_after}` reads it, and metrics count a `Limit` as a rejection, so no
/// consumer guesses the cause from the status.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Refused {
    pub by: RefusedBy,
    /// Seconds until a retry could be admitted, at least 1.
    pub retry_after: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RefusedBy {
    Limit,
    NoOrigin,
    /// The queue of a `basicAuth` step's logins is full, or there is no memory to check one in.
    Logins,
}

/// How a cached proxy step answered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum CacheResult {
    /// From a fresh stored response.
    Hit,
    /// From the origin, whether its response was stored or not.
    Miss,
    /// From a stored response that is stale: one request revalidates it, or the origin failed.
    Stale,
    /// From a stored response that the origin confirmed for this request.
    Revalidated,
    /// From the origin, for a request the cache does not handle.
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

    /// The name the access log and the metrics have for it.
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

/// What the auth steps of a site know and note about a request.
#[derive(Debug, Default)]
pub(crate) struct Auth {
    /// The path an origin acts on and the query, as the client asked for them: what the auth
    /// server is asked about, whatever steps make of the target.
    pub uri: ASpan,
    /// The host that picked the site, and the port the client sent: where the auth server is
    /// told the request went, whatever steps make of `Host`.
    pub host: ASpan,
    /// What came of the last check.
    pub result: Option<AuthResult>,
    /// Who the user is: what the auth server says, or a name that `basicAuth` knows, whether the
    /// password was right or not.
    pub user: Option<ASpan>,
    /// The `Set-Cookie` values of auth servers' answers, for the final response.
    pub cookies: SmallVec<[ASpan; 2]>,
    /// The `WWW-Authenticate` values of a refusal that went to the error routes.
    pub challenges: SmallVec<[ASpan; 2]>,
}

/// What came of an auth step.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum AuthResult {
    /// The request went on.
    Passed,
    /// The step refused it, or its auth server sent the client elsewhere to log in.
    Denied,
    /// There was no telling: the auth server did not answer, or too many logins waited.
    Failed,
}

impl AuthResult {
    pub const ALL: [AuthResult; 3] = [AuthResult::Passed, AuthResult::Denied, AuthResult::Failed];

    /// The name the access log and the metrics have for it.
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
    /// The client's address: the peer's, or the one a trusted proxy forwarded. What
    /// `{remote_host}`, access logs, rate-limit keys and hash keys read.
    pub client: IpAddr,
    /// The peer is one of the plan's trusted proxies, so the `X-Forwarded-For` chain it sent
    /// is kept in the one sent upstream, whatever its header gave as the client.
    pub trusted_peer: bool,
    pub site: Option<SiteId>,
    /// Indexed by [`VarId`]; sized to the plan's var count when the exchange starts.
    pub vars: SmallVec<[Option<ASpan>; 8]>,
    /// Capture groups of the regex in the current step's `when`; cleared before every step,
    /// so a `{re.N}` can never read a stale match (the compiler rejects `{re.N}` where no
    /// regex with N groups is in that step).
    pub captures: SmallVec<[Option<ASpan>; 4]>,
    pub arena: Arena,
    pub pending: Pending,
    pub error: Option<ErrorInfo>,
    /// The series label of the step that answered; slot 0 until one does. Stored only in a
    /// plan that collects metrics.
    pub route: RouteSlot,
    /// The origin of the last proxy attempt.
    pub origin: Option<OriginId>,
    pub refused: Option<Refused>,
    /// An origin was sent the request, or a part of it, and gave no answer. Not when that was
    /// the client's doing.
    pub unanswered: bool,
    /// Set by a cached proxy step.
    pub cache: Option<CacheResult>,
    /// `Some` on a site with an auth step.
    pub auth: Option<Box<Auth>>,
    /// The upstream attempt as metrics see it; written only while metrics are collected.
    pub upstream: crate::observe::Upstream,
    /// Scratch for serialising heads this exchange writes (upstream request, h1 response);
    /// recycled with the exchange.
    pub out: Vec<u8>,
    /// Spare response head (buffer kept between requests).
    spare_head: Option<ResponseHead>,
}

impl Exchange {
    /// A fresh exchange for a request on `conn` under a plan with `vars` vars. The steady state
    /// recycles exchanges through [`ExchangePool`] instead.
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
    /// Prepares a recycled exchange for a new request on `conn` under a plan with `vars` vars:
    /// clears everything, keeps capacities.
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
    /// An exchange of its own for a second request like this one, which this one's proxy step
    /// sends while this one goes on: what the step's templates and its origin's choice read.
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
    /// A response head with this exchange's recycled buffer (proxied and local responses).
    pub fn response_head(&mut self, status: Status) -> ResponseHead {
        match self.spare_head.take() {
            Some(mut head) => {
                head.clear(status);
                head
            }
            None => ResponseHead::new(status),
        }
    }
    /// Takes a written response's head back so its buffer is reused by the next request.
    pub fn recycle(&mut self, head: ResponseHead) {
        self.spare_head = Some(head);
    }
    /// Bytes this exchange keeps allocated between requests.
    fn retained(&self) -> usize {
        self.req.fields.retained()
            + self.arena.capacity()
            + self.out.capacity()
            + self.spare_head.as_ref().map_or(0, |h| h.fields.retained())
    }
    pub fn var(&self, id: VarId) -> Option<&[u8]> {
        self.vars[id.0 as usize].map(|s| self.arena.get(s))
    }
}

/// Per-core free list of exchanges, so neither a new connection nor a new h2 stream allocates
/// one in the steady state.
#[derive(Default)]
#[allow(
    clippy::vec_box,
    reason = "an exchange moves between the pool and its connection as a pointer"
)]
pub(crate) struct ExchangePool {
    free: std::cell::RefCell<crate::spare::Spare<Box<Exchange>>>,
}

/// Buffers above this are dropped with their exchange instead of pooled.
const RETAIN_BYTES: usize = 128 * 1024;
/// Free exchanges kept per core.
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
    /// Keeps the exchange unless its buffers grew past the retention cap (a huge head must
    /// not pin memory forever).
    /// Frees the exchanges no request took since the last trim. Returns how many.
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
            local_port: 80,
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
