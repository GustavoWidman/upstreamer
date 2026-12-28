//! The way of a request through the cache.
//!
//! [`lookup`] answers from a fresh stored response, without a wait and without an allocation.
//! Every other request goes to [`fetch`], whose future is boxed, so a request that needs no
//! origin carries none of its state. There a request
//!
//! - is served a stale response that may be used while one request revalidates it, and starts
//!   that request in the background if none runs;
//! - leads: it asks the origin for a response to store, or whether the stale one still holds;
//! - follows: it waits for the response of the one that leads, then looks again;
//! - or goes alone: it is forwarded as it came, and its answer is not stored.
//!
//! A leader asks for the whole response, whatever its client asked: the client's conditions are
//! taken out of the request and evaluated against what comes back.
//!
//! Requests the cache does not handle are forwarded as by a plain proxy step. One with an
//! unsafe method that succeeds removes what is stored for its URL (RFC 9111 §4.4).

use super::compressed::Original;
use super::copy::{Copy, Filling};
use super::policy::{
    self, AcceptEncoding, Arrival, Asked, CacheStatus, Class, Defaults, Forwarded, Freshness,
    State, Storable, Vary,
};
use super::store::{self, Ended, FillGuard, Reading, Role, Stored};
use super::{CoreCache, purge, record};
use crate::body::{Body, PIECE, RequestBody};
use crate::exchange::{ASpan, CacheResult, Exchange, Scheme};
use crate::files::negotiate::{self, Conditional, RangeDecision, Validators};
use crate::files::{FileBody, Source};
use crate::interim::Interim;
use crate::msg::{Fields, Known, Method, ResponseHead, Status};
use crate::observe::Started;
use crate::pipeline::{self, Response};
use crate::plan::{CachePlan, CachedProxy, ProxyPlan};
use crate::proto::h1::codec::Framing;
use crate::proxy::{self, ProxyError};
use crate::runtime::{Core, CoreSnapshot};
use smallvec::SmallVec;
use std::cell::Cell;
use std::io::Write;
use std::ops::Range;
use std::rc::Rc;
use std::sync::Arc;
use std::thread::LocalKey;
use std::time::Duration;
use tokio::time::Instant;

pub(super) type Object = store::Object<Freshness>;

/// How long a request waits for the responses of others, all together.
const FOLLOW: Duration = Duration::from_secs(5);
/// How long a request that no client waits for may take, its body included.
const BACKGROUND: Duration = Duration::from_secs(60);
/// The most of them at a time on a core.
const BACKGROUND_TASKS: usize = 64;

/// What [`lookup`] could not answer.
pub(crate) enum Missed {
    NotHandled(Forwarded),
    /// The stored response that answers but is not fresh, if there is one.
    Handled(Query, Option<Rc<Object>>),
}

/// What a request is looked up by.
#[derive(Clone, Copy)]
pub(crate) struct Query {
    asked: Asked,
    uri: u64,
    key: ASpan,
    /// Where the URL starts in the key.
    url: usize,
}

/// Answers the request from a fresh stored response, or says what else to do with it.
pub(crate) fn lookup(
    core: &Core,
    snap: &CoreSnapshot,
    plan: &Arc<CachedProxy>,
    ex: &mut Exchange,
    body: &RequestBody<'_>,
    resp: &mut Response,
) -> Option<Missed> {
    let mut asked = match policy::classify(&ex.req, !body.replayable()) {
        Class::NotHandled(why) => return Some(Missed::NotHandled(why)),
        Class::Handled(asked) => asked,
    };
    let Some(step) = Step::new(core, snap, plan) else {
        return Some(Missed::NotHandled(Forwarded::Bypass));
    };
    asked.cookie &= step.rules.cookies;
    let query = step.query(ex, asked);
    let found = step.find(ex, query);
    let now = core.clock.unix.get();
    match found {
        Some(object) if object.meta().state(now) == State::Fresh => {
            let ttl = object.meta().ttl(now);
            step.serve(
                ex,
                resp,
                &object,
                CacheResult::Hit,
                CacheStatus::Hit { ttl },
            );
            None
        }
        found => Some(Missed::Handled(query, found)),
    }
}

/// Answers a request that [`lookup`] did not.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn fetch(
    core: &Core,
    snap: &CoreSnapshot,
    plan: &Arc<CachedProxy>,
    ex: &mut Exchange,
    body: RequestBody<'_>,
    interim: &mut Interim<'_>,
    log: Option<Started>,
    resp: &mut Response,
    missed: Missed,
) -> Result<(), ProxyError> {
    let origin = Origin {
        core,
        snap,
        proxy: &plan.proxy,
        log,
    };
    let step = Step::new(core, snap, plan);
    // What a request whose origin fails is counted as.
    ex.cache = step.as_ref().map(|_| match missed {
        Missed::NotHandled(_) => CacheResult::Bypass,
        Missed::Handled(..) => CacheResult::Miss,
    });
    match (missed, step) {
        (Missed::Handled(query, found), Some(step)) => {
            step.answer(origin, ex, body, interim, resp, query, found)
                .await
        }
        (Missed::NotHandled(why), step) => {
            if let Some(status) = proxy::final_recipient(ex) {
                *resp = pipeline::bare(ex, status);
                return Ok(());
            }
            let asked = origin.ask(ex, body, interim, resp).await;
            let answered = asked.is_ok().then_some(resp.head.status);
            if invalidates(ex, answered) {
                let url = url(&plan.proxy, ex);
                // A reload may have made another store since the request began.
                let current = core.snapshot();
                for cache in [&snap.cache, &current.cache].into_iter().flatten() {
                    cache.shared.store.changed(ex.arena.get(url));
                }
            }
            asked?;
            if resp.upgrade.is_some() {
                // The cache has no part in a tunnel.
                ex.cache = None;
            } else if let Some(step) = step {
                let status = CacheStatus::Forwarded {
                    why,
                    status: None,
                    ttl: None,
                    stored: false,
                    collapsed: None,
                };
                step.label(ex, &mut resp.head, CacheResult::Bypass, status);
            }
            Ok(())
        }
        (Missed::Handled(..), None) => origin.ask(ex, body, interim, resp).await,
    }
}

/// Whether what is stored for the request's URL may have changed by it: its method is not known
/// to be safe, and it was answered with a success or a redirect, or an origin that got it, in
/// this attempt or one before, never said.
fn invalidates(ex: &Exchange, answered: Option<Status>) -> bool {
    let safe = matches!(
        ex.req.method,
        Method::Get | Method::Head | Method::Options | Method::Trace
    );
    let done = answered.is_some_and(|status| matches!(status.code(), 200..=399));
    !safe && (done || ex.unanswered)
}

// ---- Keys ----

/// The Host the step sends: what its header ops make of it, else the client's own bytes.
fn sent_host(proxy: &ProxyPlan, ex: &mut Exchange) -> ASpan {
    let op = proxy.headers.iter().find(|op| op.name.tag == Known::Host);
    match op.map(|op| &op.value) {
        Some(Some(template)) => template.expand_field(ex),
        Some(None) => ex.arena.push(ex.req.host()),
        None => {
            let host = ex.req.fields.get(Known::Host);
            ex.arena.push(host.unwrap_or(ex.req.host()))
        }
    }
}

/// Writes what `before` writes and then the URL as the origin gets it, which [`store::Store::hash`] takes.
/// Returns where both are, and where the URL is.
fn write_uri(
    ex: &mut Exchange,
    host: ASpan,
    before: impl FnOnce(&Fields, &mut Vec<u8>),
) -> (ASpan, ASpan) {
    let Exchange { req, arena, .. } = ex;
    let mut uri = ASpan::default();
    let whole = arena.build(|out| {
        before(&req.fields, out);
        uri.start = out.len() as u32;
        out.extend_from_slice(&(host.end - host.start).to_le_bytes());
        out.extend_from_within(host.start as usize..host.end as usize);
        req.write_upstream_target(out);
    });
    uri.end = whole.end;
    (whole, uri)
}

/// The request's URL as the step sends it: every variant stored for it is under its hash,
/// whichever step stored it.
fn url(proxy: &ProxyPlan, ex: &mut Exchange) -> ASpan {
    let host = sent_host(proxy, ex);
    write_uri(ex, host, |_, _| {}).1
}

/// The URL the client asked for, without its scheme, for [`record::encode`]: empty where that is the
/// URL in the key.
fn asked_url(ex: &Exchange, query: Query) -> Vec<u8> {
    let mut asked = Vec::new();
    ex.req.write_authority(&mut asked);
    let host = asked.len();
    ex.req.write_client_target(&mut asked);
    let sent = &ex.arena.get(query.key)[query.url..];
    let same = purge::split_url(sent).is_some_and(|(sent_host, target)| {
        sent_host.eq_ignore_ascii_case(&asked[..host]) && *target == asked[host..]
    });
    if same {
        asked.clear();
    }
    asked
}

// ---- The origin ----

/// Where a request is forwarded to.
#[derive(Clone, Copy)]
struct Origin<'a> {
    core: &'a Core,
    snap: &'a CoreSnapshot,
    proxy: &'a ProxyPlan,
    log: Option<Started>,
}

impl Origin<'_> {
    async fn ask(
        self,
        ex: &mut Exchange,
        body: RequestBody<'_>,
        interim: &mut Interim<'_>,
        resp: &mut Response,
    ) -> Result<(), ProxyError> {
        if let Some(log) = &self.log {
            log.upstream_started(ex);
        }
        let forwarded =
            proxy::forward(self.core, self.snap, self.proxy, ex, body, interim, resp).await;
        if let Some(log) = &self.log {
            log.upstream_ended(ex, &forwarded, resp);
        }
        forwarded
    }
}

/// Whether the origin failed, so that a stale response may stand in for its answer (RFC 5861
/// §4). A client that left is no failure of the origin.
fn failed(asked: &Result<(), ProxyError>, resp: &Response) -> bool {
    match asked {
        Ok(()) => matches!(resp.head.status.code(), 500 | 502 | 503 | 504),
        Err(e) => !matches!(e, ProxyError::ClientGone | ProxyError::BodyTooLarge),
    }
}

// ---- A cached step ----

/// A cached step at work on one core.
#[derive(Clone, Copy)]
struct Step<'a> {
    core: &'a Core,
    snap: &'a CoreSnapshot,
    cache: &'a Rc<CoreCache>,
    plan: &'a Arc<CachedProxy>,
    rules: &'a CachePlan,
}

impl<'a> Step<'a> {
    /// `None` for a step that only invalidates, and when there is no store.
    fn new(core: &'a Core, snap: &'a CoreSnapshot, plan: &'a Arc<CachedProxy>) -> Option<Step<'a>> {
        Some(Step {
            core,
            snap,
            cache: snap.cache.as_ref()?,
            plan,
            rules: plan.cache.as_ref()?,
        })
    }

    fn now(&self) -> i64 {
        self.core.clock.unix.get()
    }

    /// The key: everything the response may depend on beside what its Vary names. It is made of
    /// the step (by value), the scheme and the host the client used, which the origin is told
    /// of, the fields the client sent that origins read a URL from, the fields and expansions the
    /// config adds, and the URL. The step fixes how many expansions there are, and all but the
    /// last part have their length before them.
    fn query(&self, ex: &mut Exchange, asked: Asked) -> Query {
        let rules = self.rules;
        let ops = &self.plan.proxy.headers;
        let mut parts: SmallVec<[ASpan; 4]> = SmallVec::new();
        for &i in rules.keyed.iter() {
            parts.extend(ops[i].value.as_ref().map(|value| value.expand_field(ex)));
        }
        for template in rules.by.iter() {
            parts.push(template.expand(ex));
        }
        let host = sent_host(&self.plan.proxy, ex);
        parts.push(ex.arena.push(ex.req.host()));
        let https = ex.conn.scheme == Scheme::Https;
        let (key, uri) = write_uri(ex, host, |fields, out| {
            out.extend_from_slice(&rules.step);
            out.push(u8::from(https) | u8::from(rules.told) << 1);
            if rules.told {
                fields.told(out);
            }
            fields.steering(out);
            for part in parts {
                out.extend_from_slice(&(part.end - part.start).to_le_bytes());
                out.extend_from_within(part.start as usize..part.end as usize);
            }
        });
        Query {
            asked,
            uri: self.cache.shared.store.hash(ex.arena.get(uri)),
            key,
            url: (uri.start - key.start) as usize,
        }
    }

    /// The latest stored response that answers the request, fresh or not. A small body has been
    /// read, so whatever the response is used for, and however long after, cannot fail; one that
    /// cannot be read is not there for the next lookup.
    fn find(&self, ex: &Exchange, query: Query) -> Option<Rc<Object>> {
        let matches = answers(ex, query.asked);
        let key = ex.arena.get(query.key);
        let local = &self.cache.local;
        loop {
            let found = local.lookup(query.uri, key, &matches)?;
            if local.read(&found) {
                return Some(found);
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn answer(
        self,
        origin: Origin<'_>,
        ex: &mut Exchange,
        body: RequestBody<'_>,
        interim: &mut Interim<'_>,
        resp: &mut Response,
        query: Query,
        mut found: Option<Rc<Object>>,
    ) -> Result<(), ProxyError> {
        let deadline = Instant::now() + FOLLOW;
        let mut asking = Asking {
            query,
            why: self.why(ex, query, found.is_some()),
            collapsed: None,
        };
        loop {
            let now = self.now();
            if let Some(object) = &found {
                let ttl = object.meta().ttl(now);
                match object.meta().state(now) {
                    // Stored since the first lookup, by the request this one waited for.
                    State::Fresh => {
                        let status = match asking.collapsed {
                            Some(_) => asking.status(None, Some(ttl), false),
                            None => CacheStatus::Hit { ttl },
                        };
                        self.serve(ex, resp, object, CacheResult::Hit, status);
                        return Ok(());
                    }
                    State::StaleWhileRevalidate if query.asked.store => {
                        self.revalidate(ex, query, object);
                        let status = CacheStatus::Hit { ttl };
                        self.serve(ex, resp, object, CacheResult::Stale, status);
                        return Ok(());
                    }
                    _ => {}
                }
            }
            // Of requests that each need an answer of the origin, one waiting for the other would
            // have them answered one by one.
            let each = found.as_ref().is_some_and(|o| o.meta().never_fresh());
            match self.role(ex, query, found.as_deref(), !each) {
                Role::Lead(guard) => {
                    return self
                        .lead(origin, ex, body, interim, resp, asking, guard, found)
                        .await;
                }
                // Its head may forbid what is asked here, and says so too late.
                Role::Follow(fill) if query.asked.authorization && !fill.head_known() => break,
                Role::Follow(fill) => {
                    let ended = fill.wait(deadline, shares(ex, query.asked, now)).await;
                    asking.collapsed = Some(true);
                    match ended {
                        Ended::Again => {}
                        Ended::Declined if !query.asked.cookie => {}
                        Ended::Failed if self.stand_in(ex, resp, asking, found.as_ref(), None) => {
                            return Ok(());
                        }
                        Ended::Failed | Ended::Declined | Ended::Alone => {
                            asking.collapsed = Some(false);
                            break;
                        }
                    }
                }
                Role::Alone => break,
                Role::Again => {}
            }
            found = self.find(ex, query);
        }
        self.alone(origin, ex, body, interim, resp, asking, found)
            .await
    }

    /// Why the request goes to the origin, for `Cache-Status`, the one reader.
    fn why(&self, ex: &Exchange, query: Query, found: bool) -> Forwarded {
        let any = || {
            let key = ex.arena.get(query.key);
            let local = &self.cache.local;
            self.rules.status_header && local.lookup(query.uri, key, |_, _| true).is_some()
        };
        match found {
            true => Forwarded::Stale,
            false if any() => Forwarded::VaryMiss,
            false => Forwarded::UriMiss,
        }
    }

    /// What to do about a key that nothing fresh answers. Without `join`, the request does not
    /// wait for another's response but validates `stale` for itself.
    fn role(
        &self,
        ex: &Exchange,
        query: Query,
        stale: Option<&Object>,
        join: bool,
    ) -> Role<Freshness> {
        let fields = &ex.req.fields;
        let store = &self.cache.shared.store;
        let key = ex.arena.get(query.key);
        let conditional = [Known::IfNoneMatch, Known::IfModifiedSince]
            .iter()
            .any(|&tag| fields.get(tag).is_some());
        let alone = !query.asked.store
            || AcceptEncoding::of(fields).is_some_and(|ae| !ae.stands_for_the_original())
            // Asked for the whole response, the origin would send one that is not stored to a
            // client that needs none.
            || conditional && store.marked(query.uri, key);
        if alone {
            return Role::Alone;
        }
        let matches = answers(ex, query.asked);
        let role = match stale.filter(|_| !join) {
            Some(stale) => store.validate(query.uri, key, query.url, stale, matches),
            None => {
                let shares = shares(ex, query.asked, self.now());
                store.fill(query.uri, key, query.url, stale, matches, shares)
            }
        };
        if let Role::Lead(guard) = &role {
            guard.asked(asked_url(ex, query));
        }
        role
    }

    /// Asks the origin for a response to store. With a stale one that has a validator, asks
    /// whether that still holds.
    #[allow(clippy::too_many_arguments)]
    async fn lead(
        self,
        origin: Origin<'_>,
        ex: &mut Exchange,
        mut body: RequestBody<'_>,
        interim: &mut Interim<'_>,
        resp: &mut Response,
        asking: Asking,
        guard: FillGuard<Freshness>,
        stale: Option<Rc<Object>>,
    ) -> Result<(), ProxyError> {
        let mut stored = stale.as_ref().map(|stale| {
            let mut head = ResponseHead::new(Status::OK);
            record::decode(stale.head(), &mut head);
            head
        });
        let (asked, arrival) = loop {
            let (requested, sent) = (self.now(), Instant::now());
            let received = ex.req.fields.checkpoint();
            let conditional = prepare(ex, stored.as_ref(), requested);
            let asked = origin.ask(ex, body.lend(), interim, resp).await;
            let arrival = Arrival {
                requested,
                received: self.now(),
                delay: sent.elapsed().as_secs() as u32,
                until_close: false,
            };
            ex.req.fields.rollback(received);
            let confirmed = asked.is_ok() && resp.head.status == Status::NOT_MODIFIED;
            let (true, Some(mut head), Some(object)) =
                (conditional && confirmed, stored.take(), &stale)
            else {
                break (asked, arrival);
            };
            if policy::freshen(&mut head, &resp.head, arrival.received) {
                ex.recycle(resp.take_head());
                self.confirmed(ex, resp, asking, guard, object, head, arrival);
                return Ok(());
            }
            // The origin confirmed some other response: ask again, for a whole one.
            ex.recycle(resp.take_head());
        };
        // The next follower asks in place of a client that left; the origin's failure is
        // everyone's.
        if failed(&asked, resp) {
            guard.fail();
            let answered = asked.is_ok().then_some(resp.head.status);
            if self.stand_in(ex, resp, asking, stale.as_ref(), answered) {
                return Ok(());
            }
            asked?;
            let status = asking.status(None, None, false);
            self.label(ex, &mut resp.head, CacheResult::Miss, status);
            return Ok(());
        }
        asked?;
        self.received(ex, resp, asking, guard, stale.as_deref(), arrival);
        Ok(())
    }

    /// The origin's 304 holds for the stored response, whose head it updated to `head`.
    #[allow(clippy::too_many_arguments)]
    fn confirmed(
        &self,
        ex: &mut Exchange,
        resp: &mut Response,
        asking: Asking,
        guard: FillGuard<Freshness>,
        object: &Rc<Object>,
        mut head: ResponseHead,
        arrival: Arrival,
    ) {
        let now = arrival.received;
        let mut meta = None;
        match self.storable(asking.query.asked, &head, object.body_len(), arrival) {
            Ok((freshness, vary)) => {
                let mut bytes = Vec::new();
                // Still the URL of the client that had it stored.
                let asked = record::asked(object.head());
                record::encode(&head, &vary, &ex.req.fields, asked, &mut bytes);
                let matches = |head: &[u8], _: &Freshness| record::answers(head, &ex.req.fields);
                guard.freshen(object, &bytes, freshness, matches);
                set_age(&mut head, freshness.age(now));
                meta = Some(freshness);
            }
            Err(for_everyone) => {
                self.cache.shared.store.remove(object);
                match for_everyone {
                    true => guard.refuse(),
                    false => guard.decline(),
                }
            }
        }
        let ttl = meta.map(|meta| meta.ttl(now));
        let status = asking.status(Some(Status::NOT_MODIFIED), ttl, meta.is_some());
        self.respond(ex, resp, head, object, object.meta().date);
        self.label(ex, &mut resp.head, CacheResult::Revalidated, status);
    }

    /// The origin's response, which is stored if it may be.
    fn received(
        &self,
        ex: &mut Exchange,
        resp: &mut Response,
        asking: Asking,
        guard: FillGuard<Freshness>,
        stale: Option<&Object>,
        arrival: Arrival,
    ) {
        let now = arrival.received;
        let framing = match &resp.body {
            Body::Upstream(body) => body.track.framing(),
            _ => Framing::None,
        };
        let arrival = Arrival {
            until_close: framing == Framing::UntilClose,
            ..arrival
        };
        let len = resp.body.len().map(|len| len as usize);
        let mut meta = None;
        match self.storable(asking.query.asked, &resp.head, len.unwrap_or(0), arrival) {
            Ok((freshness, vary)) => {
                let fields = &ex.req.fields;
                let mut bytes = Vec::new();
                let asked = asked_url(ex, asking.query);
                record::encode(&resp.head, &vary, fields, &asked, &mut bytes);
                let mut copy = Copy {
                    guard,
                    left: self.rules.max_object,
                    request: fields.clone(),
                };
                if copy.guard.head(&bytes, freshness, len) {
                    meta = Some(freshness);
                    match std::mem::replace(&mut resp.body, Body::Empty) {
                        Body::Upstream(body) => {
                            resp.body = Body::Filling(Box::new(Filling::new(body, copy)));
                        }
                        _ => copy.publish(),
                    }
                }
            }
            Err(for_everyone) => {
                // What is stored is out of date. An error says nothing about it.
                if let Some(stale) = stale.filter(|_| resp.head.status.code() < 500) {
                    self.cache.shared.store.remove(stale);
                }
                match for_everyone {
                    true => guard.refuse(),
                    false => guard.decline(),
                }
            }
        }
        if resp.head.status == Status::OK
            && conditions(ex, &resp.head, now) == Conditional::NotModified
        {
            not_modified(&mut resp.head);
            match std::mem::replace(&mut resp.body, Body::Empty) {
                body @ Body::Filling(_) => self.drain(body),
                Body::Upstream(body) => body.finish(self.core),
                _ => {}
            }
        }
        let status = asking.status(None, meta.map(|meta| meta.ttl(now)), meta.is_some());
        self.label(ex, &mut resp.head, CacheResult::Miss, status);
    }

    /// Whether a response with a body of `len` bytes may be stored: how long it is good for and
    /// what it varies on, or whether it is refused to everyone.
    fn storable(
        &self,
        asked: Asked,
        head: &ResponseHead,
        len: usize,
        arrival: Arrival,
    ) -> Result<(Freshness, Vary), bool> {
        let code = head.status.code();
        let ttl = self.rules.ttl.iter().find(|(status, _)| *status == code);
        let defaults = Defaults {
            ttl: ttl.map(|&(_, seconds)| seconds),
            stale_while_revalidate: self.rules.stale_while_revalidate,
            stale_if_error: self.rules.stale_if_error,
        };
        let freshness = match policy::storable(asked, head, &defaults, arrival) {
            Storable::Yes(freshness) => freshness,
            Storable::No { for_everyone } => return Err(for_everyone),
        };
        let vary = Vary::of(&head.fields);
        let vary = vary.filter(|vary| vary.is_of_client(&self.rules.written));
        let vary = vary.filter(|_| len <= self.rules.max_object);
        vary.map(|vary| (freshness, vary)).ok_or(true)
    }

    /// Forwards the request as it came and stores nothing.
    #[allow(clippy::too_many_arguments)]
    async fn alone(
        self,
        origin: Origin<'_>,
        ex: &mut Exchange,
        body: RequestBody<'_>,
        interim: &mut Interim<'_>,
        resp: &mut Response,
        asking: Asking,
        stale: Option<Rc<Object>>,
    ) -> Result<(), ProxyError> {
        let asked = origin.ask(ex, body, interim, resp).await;
        let answered = asked.is_ok().then_some(resp.head.status);
        if failed(&asked, resp) && self.stand_in(ex, resp, asking, stale.as_ref(), answered) {
            return Ok(());
        }
        asked?;
        let status = asking.status(None, None, false);
        self.label(ex, &mut resp.head, CacheResult::Miss, status);
        Ok(())
    }

    /// Answers with the stale response in place of the origin's failure, if it may be used.
    /// `answered` is the status of that failure, where the origin sent this request one.
    fn stand_in(
        &self,
        ex: &mut Exchange,
        resp: &mut Response,
        asking: Asking,
        stale: Option<&Rc<Object>>,
        answered: Option<Status>,
    ) -> bool {
        let now = self.now();
        let Some(stale) = stale.filter(|stale| stale.meta().state(now) <= State::StaleIfError)
        else {
            return false;
        };
        ex.recycle(resp.take_head());
        if let Body::Upstream(body) = std::mem::replace(&mut resp.body, Body::Empty) {
            body.finish(self.core);
        }
        ex.refused = None;
        let status = asking.status(answered, Some(stale.meta().ttl(now)), false);
        self.serve(ex, resp, stale, CacheResult::Stale, status);
        true
    }

    // ---- In the background ----

    /// Starts a request that revalidates `stale`, unless one runs.
    fn revalidate(&self, ex: &Exchange, query: Query, stale: &Rc<Object>) {
        // The origins are named by their place in the snapshot's plan.
        let core = self.core.shared();
        let snap = core.snapshot();
        if !std::ptr::eq(&*snap, self.snap) {
            return;
        }
        let Some(place) = Background::enter() else {
            return;
        };
        let Role::Lead(guard) = self.role(ex, query, Some(stale), true) else {
            return;
        };
        let mut ex = ex.fork();
        let (plan, stale) = (self.plan.clone(), stale.clone());
        place.run(async move {
            let Some(step) = Step::new(&core, &snap, &plan) else {
                return;
            };
            let origin = Origin {
                core: &core,
                snap: &snap,
                proxy: &plan.proxy,
                log: None,
            };
            let asking = Asking {
                query,
                why: Forwarded::Stale,
                collapsed: None,
            };
            let mut resp = Response::slot();
            let none = &mut Interim::none();
            let body = RequestBody::Empty;
            let answered = step
                .lead(
                    origin,
                    &mut ex,
                    body,
                    none,
                    &mut resp,
                    asking,
                    guard,
                    Some(stale),
                )
                .await;
            if answered.is_ok() {
                read_to_end(&core, resp.body).await;
            }
        });
    }

    /// Reads the rest of a body that is being stored and that no client reads. With too many
    /// of them, it is not stored.
    fn drain(&self, body: Body) {
        if let Some(place) = Background::enter() {
            let core = self.core.shared();
            place.run(async move { read_to_end(&core, body).await });
        }
    }

    // ---- Answers ----

    /// Answers with a stored response.
    fn serve(
        &self,
        ex: &mut Exchange,
        resp: &mut Response,
        object: &Rc<Object>,
        result: CacheResult,
        status: CacheStatus,
    ) {
        let mut head = ex.response_head(Status::OK);
        record::decode(object.head(), &mut head);
        set_age(&mut head, object.meta().age(self.now()));
        self.respond(ex, resp, head, object, object.meta().date);
        self.label(ex, &mut resp.head, result, status);
    }

    /// Answers with `head` over the body of `object`: with what the request's conditions and
    /// its range leave of them. `date` is when the response was made.
    fn respond(
        &self,
        ex: &mut Exchange,
        resp: &mut Response,
        mut head: ResponseHead,
        object: &Rc<Object>,
        date: i64,
    ) {
        let len = object.body_len();
        let mut local = false;
        let mut body = Body::Empty;
        let mut original = None;
        // Only a 200 is subject to conditions and ranges (RFC 9110 §13.2.1, §14.2).
        let ok = head.status == Status::OK;
        let ranged = ok && ex.req.method == Method::Get;
        let range = match ex.req.fields.get(Known::Range).filter(|_| ranged) {
            None => RangeDecision::Full,
            range => negotiate::range(
                range,
                ex.req.fields.get(Known::IfRange),
                head.fields.get(Known::ETag),
                len as u64,
            ),
        };
        if ok && conditions(ex, &head, date) == Conditional::NotModified {
            not_modified(&mut head);
        } else if ex.req.method == Method::Head {
            // A 204 has none (RFC 9110 §8.6).
            if head.status.has_body() {
                head.fields
                    .append_with(b"content-length", Known::ContentLength, true, |out| {
                        let _ = write!(out, "{len}");
                    });
            }
        } else {
            match range {
                RangeDecision::Full => {
                    body = whole(object);
                    original = (!ex.pending.encode.is_empty()).then(|| Original {
                        object: object.clone(),
                        cache: self.cache.clone(),
                        core: self.core.shared(),
                    });
                }
                RangeDecision::Partial(range) => {
                    head.status = Status::PARTIAL_CONTENT;
                    let (start, end) = (range.start as usize, range.end as usize);
                    content_range(&mut head, format_args!("bytes {start}-{}/{len}", end - 1));
                    body = match object.body() {
                        Stored::Bytes(bytes) => pieces(bytes.slice(start..end)),
                        Stored::File(from, at) => of_file(from, at + range.start..at + range.end),
                    };
                }
                RangeDecision::NotSatisfiable => {
                    head.clear(Status::RANGE_NOT_SATISFIABLE);
                    content_range(&mut head, format_args!("bytes */{len}"));
                    local = true;
                }
            }
        }
        *resp = Response {
            head,
            body,
            upgrade: None,
            local,
            original,
        };
    }

    /// Notes how the request was answered, for the log, the metrics and, where the step has it,
    /// `Cache-Status`.
    fn label(
        &self,
        ex: &mut Exchange,
        head: &mut ResponseHead,
        result: CacheResult,
        status: CacheStatus,
    ) {
        ex.cache = Some(result);
        record::strip(&mut head.fields);
        if self.rules.status_header {
            head.fields
                .append_with(b"cache-status", Known::Other, true, |out| status.write(out));
        }
    }
}

/// A request that needs the origin, and what its answer will say of the way there.
#[derive(Clone, Copy)]
struct Asking {
    query: Query,
    why: Forwarded,
    /// It waited for the response of another: whether it could use it.
    collapsed: Option<bool>,
}

impl Asking {
    fn status(self, status: Option<Status>, ttl: Option<i64>, stored: bool) -> CacheStatus {
        CacheStatus::Forwarded {
            why: self.why,
            status,
            ttl,
            stored,
            collapsed: self.collapsed,
        }
    }
}

/// Whether a stored response answers the request: the fields its Vary names have the same
/// values, and it may be shared with this client.
fn answers(ex: &Exchange, asked: Asked) -> impl Fn(&[u8], &Freshness) -> bool {
    let fields = &ex.req.fields;
    move |head, meta| meta.shared_with(asked) && record::answers(head, fields)
}

/// Whether a response on its way will answer the request without another word to the origin.
fn shares(ex: &Exchange, asked: Asked, now: i64) -> impl Fn(&[u8], &Freshness) -> bool {
    let answers = answers(ex, asked);
    move |head, meta| meta.state(now) == State::Fresh && answers(head, meta)
}

/// Makes the client's request one for a response to store: without its conditions, with the
/// stored response's validators in their place if it has any, and with an Accept-Encoding that
/// other clients share. Whether it has validators.
fn prepare(ex: &mut Exchange, stored: Option<&ResponseHead>, now: i64) -> bool {
    let fields = &mut ex.req.fields;
    fields.remove_known(Known::IfNoneMatch);
    fields.remove_known(Known::IfModifiedSince);
    if let Some(accepted) = AcceptEncoding::of(fields) {
        fields.set_known(Known::AcceptEncoding, accepted.value());
    }
    let Some(validators) = stored.and_then(|head| policy::validators(head, now)) else {
        return false;
    };
    if let Some(etag) = validators.etag {
        fields.append_known(Known::IfNoneMatch, etag);
    }
    if let Some(date) = validators.last_modified {
        fields.append_known(Known::IfModifiedSince, date);
    }
    true
}

/// Evaluates the client's conditions against a response made at `date`, which stands in for a
/// Last-Modified it does not have (RFC 9111 §4.3.2).
fn conditions(ex: &Exchange, head: &ResponseHead, date: i64) -> Conditional {
    let asked = |tag| ex.req.fields.get(tag).is_some();
    if !asked(Known::IfNoneMatch) && !asked(Known::IfModifiedSince) {
        return Conditional::Proceed;
    }
    let modified = head.fields.get(Known::LastModified);
    let validators = Validators {
        etag: head.fields.get(Known::ETag).unwrap_or_default(),
        modified: modified.and_then(negotiate::parse_http_date).or(Some(date)),
    };
    negotiate::conditional(&ex.req.fields, &validators)
}

/// Makes the head of a 200 that of a 304: without the fields that describe a body.
fn not_modified(head: &mut ResponseHead) {
    head.status = Status::NOT_MODIFIED;
    for tag in [
        Known::ContentLength,
        Known::ContentType,
        Known::ContentEncoding,
    ] {
        head.fields.remove_known(tag);
    }
}

/// Replaces Age.
fn set_age(head: &mut ResponseHead, age: u32) {
    const AGE: &[u8] = b"age";
    let fields = &mut head.fields;
    for field in fields.table.iter_mut().filter(|f| f.tag == Known::Other) {
        field.live &= field.name.get(&fields.buf) != AGE;
    }
    fields.append_with(AGE, Known::Other, true, |out| {
        let _ = write!(out, "{age}");
    });
}

fn content_range(head: &mut ResponseHead, value: std::fmt::Arguments<'_>) {
    head.fields
        .append_with(b"content-range", Known::Other, true, |out| {
            let _ = out.write_fmt(value);
        });
}

/// A stored body that is sent from its file.
fn of_file(from: Reading, range: Range<u64>) -> Body {
    Body::File(FileBody {
        source: Source::Stored(from),
        range,
    })
}

/// All of a stored body.
pub(super) fn whole(object: &Object) -> Body {
    match object.body() {
        Stored::Bytes(bytes) => pieces(bytes),
        Stored::File(from, at) => of_file(from, at..at + object.body_len() as u64),
    }
}

/// A stored body in memory: one write for a small one, pieces for a large one, so that no client takes a
/// core for as long as megabytes take to encrypt.
pub(super) fn pieces(bytes: bytes::Bytes) -> Body {
    match bytes.len() {
        0 => Body::Empty,
        1..=PIECE => Body::Bytes(bytes),
        _ => Body::Cached(bytes),
    }
}

/// A place among the tasks of this core that no client waits for. There are few, since clients do
/// not wait for one before they cause the next.
pub(super) struct Background {
    running: &'static LocalKey<Cell<usize>>,
}

thread_local! {
    static REQUESTS: Cell<usize> = const { Cell::new(0) };
    static COPIES: Cell<usize> = const { Cell::new(0) };
}

impl Background {
    /// For a request to the origin: at most [`BACKGROUND_TASKS`] at a time.
    fn enter() -> Option<Background> {
        Background::among(&REQUESTS, BACKGROUND_TASKS)
    }

    /// For a compressed copy: one at a time. It waits for nothing but its turn on the core, and
    /// with each that runs beside it the clients would wait for one turn more.
    pub fn copy() -> Option<Background> {
        Background::among(&COPIES, 1)
    }

    fn among(running: &'static LocalKey<Cell<usize>>, most: usize) -> Option<Background> {
        (running.get() < most).then(|| {
            running.set(running.get() + 1);
            Background { running }
        })
    }

    /// Runs `work` as a task of this core, for at most [`BACKGROUND`].
    pub fn run(self, work: impl Future<Output = ()> + 'static) {
        tokio::task::spawn_local(async move {
            let _ = tokio::time::timeout(BACKGROUND, work).await;
            drop(self);
        });
    }
}

impl Drop for Background {
    fn drop(&mut self) {
        self.running.set(self.running.get() - 1);
    }
}

/// Reads a body that no client reads for as long as it is being stored.
async fn read_to_end(core: &Core, mut body: Body) {
    while matches!(&body, Body::Filling(filling) if filling.stores()) {
        if !matches!(body.next_chunk(core).await, Ok(Some(_))) {
            return;
        }
    }
}
