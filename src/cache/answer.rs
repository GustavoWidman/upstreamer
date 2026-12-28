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
//! A step with a `slice` asks for that much of a file at a time instead, and serves what it has of
//! it with the rest from the origin ([`super::slices`]).
//!
//! Requests the cache does not handle are forwarded as by a plain proxy step. One with an
//! unsafe method that succeeds removes what is stored for its URL (RFC 9111 §4.4).

use super::compressed::Original;
use super::copy::{Copy, Filling};
use super::policy::{
    self, AcceptEncoding, Arrival, Asked, CacheStatus, Class, Defaults, Forwarded, Freshness,
    State, Storable, Vary,
};
use super::slices::{File, Kept, More, Part, Slices};
use super::store::{self, Ended, FillGuard, Reading, Role, Stored};
use super::{CoreCache, purge, record};
use crate::body::{Body, PIECE, RequestBody};
use crate::exchange::{ASpan, CacheResult, Exchange, Scheme};
use crate::files::negotiate::{self, Conditional, RangeDecision, Validators};
use crate::files::{FileBody, Source};
use crate::interim::Interim;
use crate::msg::{Fields, Known, Method, ResponseHead, Status};
use crate::net::buf::Lender;
use crate::observe::Started;
use crate::pipeline::{self, Response};
use crate::plan::{CachePlan, CachedProxy, ProxyPlan};
use crate::proto::h1::codec::Framing;
use crate::proxy::{self, ProxyError};
use crate::runtime::{Core, CoreSnapshot};
use smallvec::SmallVec;
use std::cell::Cell;
use std::io::{self, Write};
use std::ops::Range;
use std::rc::Rc;
use std::sync::Arc;
use std::thread::LocalKey;
use std::time::Duration;
use tokio::time::Instant;

pub(super) type Object = store::Object<Freshness>;

/// How long a request waits for the responses of others, all together.
pub(super) const FOLLOW: Duration = Duration::from_secs(5);
/// How long a request that no client waits for may take, its body included.
const BACKGROUND: Duration = Duration::from_secs(60);
/// The most of them at a time on a core.
const BACKGROUND_TASKS: usize = 64;
/// How long, in seconds, a file that was stored is expected to stay as it is.
const SOON: i64 = 120;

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
    asked.store &= !asked.range || step.rules.slice.is_some();
    let query = step.query(ex, asked);
    let found = step.find(ex, query);
    let now = core.clock.unix.get();
    match found {
        Some(object) if object.meta().state(now) == State::Fresh => {
            let ttl = object.meta().ttl(now);
            let status = CacheStatus::Hit { ttl };
            let served = step.serve(ex, resp, query, &object, CacheResult::Hit, status);
            (!served).then_some(Missed::Handled(query, Some(object)))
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
            let change = (!is_safe(ex)).then(|| {
                let url = url(&plan.proxy, ex);
                let url = Some(ex.arena.get(url).into());
                Change { core, snap, url }
            });
            let asked = origin.ask(ex, body, interim, resp).await;
            if let Some(change) = change {
                change.settle(ex, &asked, resp);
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

fn is_safe(ex: &Exchange) -> bool {
    matches!(
        ex.req.method,
        Method::Get | Method::Head | Method::Options | Method::Trace
    )
}

/// A request whose method is not known to be safe, while the origin has it. Dropped before the
/// answer is known, as when its client leaves or the process has to exit, it may have changed what
/// is stored for its URL.
struct Change<'a> {
    core: &'a Core,
    snap: &'a CoreSnapshot,
    /// `None` once it is known that nothing has changed.
    url: Option<Box<[u8]>>,
}

impl Change<'_> {
    /// It has changed something if it was answered with a success or a redirect, or if an origin
    /// that got it, in this attempt or one before, never said or was not waited for.
    fn settle(mut self, ex: &Exchange, asked: &Result<(), ProxyError>, resp: &Response) {
        let may_have = match asked {
            Ok(()) => matches!(resp.head.status.code(), 200..=399),
            Err(e) => matches!(e, ProxyError::ClientGone),
        };
        if !may_have && !ex.unanswered {
            self.url = None;
        }
    }
}

impl Drop for Change<'_> {
    fn drop(&mut self) {
        let Some(url) = &self.url else { return };
        // A reload may have made another store since the request began.
        let current = self.core.snapshot();
        for cache in [&self.snap.cache, &current.cache].into_iter().flatten() {
            cache.shared.store.changed(url);
        }
    }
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
                        if self.serve(ex, resp, query, object, CacheResult::Hit, status) {
                            return Ok(());
                        }
                        asking.why = Forwarded::Partial;
                        let status = asking.status(None, Some(ttl), false);
                        self.fill_in(ex, resp, query, object);
                        if opened(ex, resp).await {
                            self.label(ex, &mut resp.head, CacheResult::Miss, status);
                            return Ok(());
                        }
                        break;
                    }
                    State::StaleWhileRevalidate if query.asked.store => {
                        self.revalidate(ex, query, object);
                        let status = CacheStatus::Hit { ttl };
                        if self.serve(ex, resp, query, object, CacheResult::Stale, status) {
                            return Ok(());
                        }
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
            // client that needs none, or a part.
            || (conditional || query.asked.range) && store.marked(query.uri, key);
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
            decode(stale, &mut head);
            head
        });
        let slice = self.slice(ex, asking.query);
        let (asked, arrival) = loop {
            let (requested, sent) = (self.now(), Instant::now());
            let received = ex.req.fields.checkpoint();
            let conditional = prepare(ex, stored.as_ref(), slice.as_ref(), requested);
            let asked = origin.ask(ex, body.lend(), interim, resp).await;
            let arrival = arrival(requested, sent, self.now());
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
                if opened(ex, resp).await {
                    return Ok(());
                }
                return self
                    .alone(origin, ex, body, interim, resp, asking, stale)
                    .await;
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
        let answered = resp.head.status;
        if let Some(slice) = slice
            && matches!(
                answered,
                Status::PARTIAL_CONTENT | Status::RANGE_NOT_SATISFIABLE
            )
        {
            let part = Part::of(&resp.head, &resp.body);
            match part.filter(|part| part.fills(&slice)) {
                Some(part) if part.is_whole() => whole_head(&mut resp.head),
                Some(part) => {
                    let size = slice.end - slice.start;
                    let stale = stale.as_deref();
                    self.sliced(ex, resp, asking, guard, stale, part, size, arrival);
                    if opened(ex, resp).await {
                        return Ok(());
                    }
                    return self
                        .alone(origin, ex, body, interim, resp, asking, None)
                        .await;
                }
                None => {
                    // A range past the end of the file is only this client's.
                    match answered == Status::RANGE_NOT_SATISFIABLE && slice.start > 0 {
                        true => guard.decline(),
                        false => guard.refuse(),
                    }
                    clear(self.core, ex, resp);
                    return self
                        .alone(origin, ex, body, interim, resp, asking, stale)
                        .await;
                }
            }
        }
        self.received(ex, resp, asking, guard, stale.as_deref(), arrival);
        Ok(())
    }

    /// The part of a file that the origin is asked for first: the slice that the client's own
    /// range begins in.
    fn slice(&self, ex: &Exchange, query: Query) -> Option<Range<u64>> {
        let size = self.rules.slice?;
        // Not where slices were tried a moment ago and could not be stored.
        let store = &self.cache.shared.store;
        if store.marked(query.uri, ex.arena.get(query.key)) {
            return None;
        }
        // Of a file as long as any: the last bytes of this one are not known yet.
        let range = ex.req.fields.get(Known::Range);
        let start = match negotiate::range(range, None, None, u64::MAX) {
            RangeDecision::Partial(range) if range.start < u64::MAX / 2 => range.start,
            _ => 0,
        };
        let start = start - start % size;
        Some(start..start + size)
    }

    /// The origin's 206 has a slice of a file, of which there are more: answers with what the client
    /// asked for. Stores what the origin says of the file, and the slice as it is sent, if they may
    /// be.
    #[allow(clippy::too_many_arguments)]
    fn sliced(
        &self,
        ex: &mut Exchange,
        resp: &mut Response,
        asking: Asking,
        mut guard: FillGuard<Freshness>,
        stale: Option<&Object>,
        part: Part,
        size: u64,
        arrival: Arrival,
    ) {
        let query = asking.query;
        whole_head(&mut resp.head);
        let mut kept = None;
        let mut stored = false;
        let mut body = std::mem::replace(&mut resp.body, Body::Empty);
        match self.storable(query.asked, &resp.head, 0, arrival) {
            Ok((freshness, vary)) => {
                let file = Kept {
                    file: File::new(part.len, size),
                    version: guard.version(),
                    freshness,
                    cache: self.cache.clone(),
                };
                if let Body::Upstream(slice) = body {
                    body = file.keep(part.range.start, slice);
                }
                // After the slice: whoever finds the file waits for it.
                let mut bytes = Vec::new();
                let asked = asked_url(ex, query);
                resp.head.status = File::STATUS;
                record::encode(&resp.head, &vary, &ex.req.fields, &asked, &mut bytes);
                resp.head.status = Status::OK;
                let request = ex.req.fields.clone();
                stored = guard.head(&bytes, freshness, Some(File::LEN))
                    && guard.push(&file.file.write())
                    && guard.publish(move |head, _| record::answers(head, &request));
                kept = Some(file);
            }
            Err(for_everyone) => {
                self.outdate(&guard, stale);
                match for_everyone {
                    true => guard.refuse(),
                    false => guard.decline(),
                }
            }
        }
        let ttl = kept.as_ref().map(|k| k.freshness.ttl(arrival.received));
        let more = self.more(ex, query, part.len, &resp.head, kept);
        match select(ex, &mut resp.head, arrival.received, part.len) {
            Some(range) if part.range.contains(&range.start) => {
                let slices = Slices::within(body, part.range, range).and(more);
                resp.body = Body::Sliced(Box::new(slices));
            }
            Some(range) => {
                abandon(self.core, body, None);
                resp.body = Body::Sliced(Box::new(Slices::new(range, more)));
            }
            None => abandon(self.core, body, None),
        }
        resp.local = resp.head.status == Status::RANGE_NOT_SATISFIABLE;
        let status = asking.status(None, ttl, stored);
        self.label(ex, &mut resp.head, CacheResult::Miss, status);
    }

    /// Where a file of `len` bytes with this head comes from, for the body of a response to this
    /// request.
    fn more(
        &self,
        ex: &Exchange,
        query: Query,
        len: u64,
        head: &ResponseHead,
        kept: Option<Kept>,
    ) -> More {
        More {
            kept,
            len,
            etag: head.fields.get(Known::ETag).unwrap_or_default().into(),
            origin: Asker {
                core: self.core.shared(),
                snap: self.snap.shared(),
                plan: self.plan.clone(),
                ex: ex.fork(),
                query,
                plain: head.fields.get(Known::ContentEncoding).is_none(),
            },
        }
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
                let status = head.status;
                head.status = record::status(object.head()).unwrap_or(status);
                record::encode(&head, &vary, &ex.req.fields, asked, &mut bytes);
                head.status = status;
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
        self.respond(ex, resp, asking.query, head, object);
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
                    request: Some(fields.clone()),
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
                if resp.head.status.code() < 500 {
                    self.outdate(&guard, stale);
                }
                match for_everyone {
                    true => guard.refuse(),
                    false => guard.decline(),
                }
            }
        }
        if resp.head.status == Status::OK {
            let whole = 0..len.unwrap_or(0) as u64;
            let worth = meta.is_some() || self.rules.slice.is_some_and(|slice| whole.end <= slice);
            let range = match len {
                Some(_) if worth => select(ex, &mut resp.head, now, whole.end),
                // An origin that ignored the range of the request: a part is not worth all the
                // bytes before it, if they are not stored.
                _ => match conditions(ex, &resp.head, now) {
                    Conditional::NotModified => {
                        not_modified(&mut resp.head);
                        None
                    }
                    _ => Some(whole.clone()),
                },
            };
            match range {
                None => {
                    let body = std::mem::replace(&mut resp.body, Body::Empty);
                    abandon(self.core, body, None);
                }
                Some(range) if range == whole => {}
                Some(range) => {
                    let body = std::mem::replace(&mut resp.body, Body::Empty);
                    resp.body = Body::Sliced(Box::new(Slices::within(body, whole, range)));
                }
            }
            resp.local = resp.head.status == Status::RANGE_NOT_SATISFIABLE;
        }
        let status = asking.status(None, meta.map(|meta| meta.ttl(now)), meta.is_some());
        self.label(ex, &mut resp.head, CacheResult::Miss, status);
    }

    /// The origin gave another response than the `stale` one that is stored, if one is, and it is
    /// not stored in its place.
    fn outdate(&self, guard: &FillGuard<Freshness>, stale: Option<&Object>) {
        match stale {
            Some(stale) => self.cache.shared.store.remove(stale),
            None => guard.outdate(),
        }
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
        let status = asking.status(answered, Some(stale.meta().ttl(now)), false);
        let mut instead = Response::slot();
        if !self.serve(
            ex,
            &mut instead,
            asking.query,
            stale,
            CacheResult::Stale,
            status,
        ) {
            return false;
        }
        clear(self.core, ex, resp);
        *resp = instead;
        ex.refused = None;
        true
    }

    // ---- In the background ----

    /// Starts a request that revalidates `stale`, unless one runs.
    fn revalidate(&self, ex: &Exchange, query: Query, stale: &Rc<Object>) {
        let (core, snap) = (self.core.shared(), self.snap.shared());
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
                read_to_end(&core, resp.body, None).await;
            }
        });
    }

    // ---- Answers ----

    /// Answers with a stored response. False, with nothing changed, for a file whose first bytes
    /// that the client gets are not stored.
    fn serve(
        &self,
        ex: &mut Exchange,
        resp: &mut Response,
        query: Query,
        object: &Rc<Object>,
        result: CacheResult,
        status: CacheStatus,
    ) -> bool {
        self.fill_in(ex, resp, query, object);
        if let Body::Sliced(slices) = &mut resp.body
            && !slices.open_stored()
        {
            clear(self.core, ex, resp);
            return false;
        }
        self.label(ex, &mut resp.head, result, status);
        true
    }

    /// Makes `resp` what is stored, as it is now.
    fn fill_in(&self, ex: &mut Exchange, resp: &mut Response, query: Query, object: &Rc<Object>) {
        let mut head = ex.response_head(Status::OK);
        decode(object, &mut head);
        set_age(&mut head, object.meta().age(self.now()));
        self.respond(ex, resp, query, head, object);
    }

    /// Answers with `head` over the body of `object`: with what the request's conditions and
    /// its range leave of them. The first bytes of a file are still to be opened.
    fn respond(
        &self,
        ex: &mut Exchange,
        resp: &mut Response,
        query: Query,
        mut head: ResponseHead,
        object: &Rc<Object>,
    ) {
        let file = File::of(object);
        let len = file.map_or(object.body_len() as u64, |file| file.len);
        let mut original = None;
        let body = match (select(ex, &mut head, object.meta().date, len), file) {
            (None, _) => Body::Empty,
            (Some(range), Some(file)) => {
                let kept = Kept {
                    file,
                    version: object.version(),
                    freshness: *object.meta(),
                    cache: self.cache.clone(),
                };
                let more = self.more(ex, query, len, &head, Some(kept));
                Body::Sliced(Box::new(Slices::new(range, more)))
            }
            (Some(range), None) => {
                let all = head.status != Status::PARTIAL_CONTENT;
                original = (all && !ex.pending.encode.is_empty()).then(|| Original {
                    object: object.clone(),
                    cache: self.cache.clone(),
                    core: self.core.shared(),
                });
                part(object, range)
            }
        };
        let local = head.status == Status::RANGE_NOT_SATISFIABLE;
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

/// The way to the origin of a body that asks it for more once its response has begun.
pub(super) struct Asker {
    pub core: Rc<Core>,
    snap: Rc<CoreSnapshot>,
    plan: Arc<CachedProxy>,
    /// A request like the client's.
    ex: Exchange,
    query: Query,
    /// The file is not compressed.
    plain: bool,
}

impl Asker {
    /// The origin's answer to the request for `range` of its file. An answer that says it failed is
    /// an error.
    pub async fn ask(&self, range: &Range<u64>) -> io::Result<(Response, Arrival)> {
        // The origins there are now, unless the config names others.
        let current = self.core.snapshot();
        let same = Arc::ptr_eq(&current.plan, &self.snap.plan);
        let origin = Origin {
            core: &self.core,
            snap: if same { &current } else { &self.snap },
            proxy: &self.plan.proxy,
            log: None,
        };
        let (requested, sent) = (self.core.clock.unix.get(), Instant::now());
        let mut ex = self.ex.fork();
        prepare(&mut ex, None, Some(range), requested);
        if self.plain {
            // An origin that says no Vary may have a compressed one for this client.
            let fields = &mut ex.req.fields;
            fields.set_known(Known::AcceptEncoding, b"identity");
        }
        let mut resp = Response::slot();
        let none = &mut Interim::none();
        let asked = origin
            .ask(&mut ex, RequestBody::Empty, none, &mut resp)
            .await;
        if asked.is_err() || failed(&asked, &resp) {
            return Err(io::Error::other("the origin failed"));
        }
        let received = self.core.clock.unix.get();
        Ok((resp, arrival(requested, sent, received)))
    }

    /// Whether a part of the file may be stored for others too, by what came with it.
    pub fn storable(&self, head: &mut ResponseHead, arrival: Arrival) -> bool {
        whole_head(head);
        let step = Step::new(&self.core, &self.snap, &self.plan);
        step.is_some_and(|step| step.storable(self.query.asked, head, 0, arrival).is_ok())
    }

    /// The origin has another file than `kept`, which is not stored from here on. A file that is
    /// another so soon may be one that the origins do not agree on, and each response would be cut:
    /// requests for it are forwarded as they come for a while, and those for one that is not stored.
    pub fn changed(&self, kept: Option<&Kept>) {
        let key = self.ex.arena.get(self.query.key);
        let url = &key[self.query.url..];
        if let Some(kept) = kept {
            // Before the lookups: it may be on its way to the disk, and none finds it until then.
            let store = &kept.cache.shared.store;
            store.withdraw(store.hash(url), kept.version);
        }
        let current = self.core.snapshot();
        for cache in [&self.snap.cache, &current.cache].into_iter().flatten() {
            let (store, local) = (&cache.shared.store, &cache.local);
            let uri = store.hash(url);
            if let Some(Kept {
                file, freshness, ..
            }) = kept
            {
                let same = |o: &Rc<Object>| local.read(o) && File::of(o) == Some(*file);
                match local.lookup(uri, key, answers(&self.ex, self.query.asked)) {
                    Some(object) if same(&object) => store.remove(&object),
                    other => {
                        // It may be with the process that has taken over.
                        store.tell(url);
                        // Another took its place here.
                        if other.is_some() {
                            continue;
                        }
                    }
                }
                if self.core.clock.unix.get() - freshness.received >= SOON {
                    continue;
                }
            }
            store.mark(uri, key);
        }
    }
}

/// When the answer to a request came that was sent at `sent`.
fn arrival(requested: i64, sent: Instant, received: i64) -> Arrival {
    Arrival {
        requested,
        received,
        delay: sent.elapsed().as_secs() as u32,
        until_close: false,
    }
}

/// Writes the head of a stored response into `head`, an empty one. That of a file is what a
/// request for all of it gets.
fn decode(object: &Object, head: &mut ResponseHead) {
    record::decode(object.head(), head);
    if head.status == File::STATUS {
        head.status = Status::OK;
    }
}

/// Makes the head of a 206 that of the 200 with the whole file.
fn whole_head(head: &mut ResponseHead) {
    head.status = Status::OK;
    head.fields.remove_known(Known::ContentLength);
    remove(&mut head.fields, b"content-range");
    of_other_bytes(head);
}

/// Removes the digest of the bytes that the origin sent, of which the answer has more or less (RFC
/// 9530 §2). A Repr-Digest is that of the file.
fn of_other_bytes(head: &mut ResponseHead) {
    remove(&mut head.fields, b"content-digest");
    remove(&mut head.fields, b"content-md5");
}

/// Has the first bytes of a file ready before the head is sent, while there can be another answer.
/// False, and no answer left, if they cannot be had.
async fn opened(ex: &mut Exchange, resp: &mut Response) -> bool {
    if let Body::Sliced(slices) = &mut resp.body
        && slices.open().await.is_err()
    {
        ex.recycle(resp.take_head());
        resp.body = Body::Empty;
        return false;
    }
    true
}

/// Drops an answer.
fn clear(core: &Core, ex: &mut Exchange, resp: &mut Response) {
    ex.recycle(resp.take_head());
    if let Body::Upstream(body) = std::mem::replace(&mut resp.body, Body::Empty) {
        body.finish(core);
    }
}

/// There is one object for a key, and it answers whoever asks for it.
pub(super) fn any(_: &[u8], _: &Freshness) -> bool {
    true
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
/// other clients share. With a `slice`, for that range of a file. Whether it has validators.
fn prepare(
    ex: &mut Exchange,
    stored: Option<&ResponseHead>,
    slice: Option<&Range<u64>>,
    now: i64,
) -> bool {
    let fields = &mut ex.req.fields;
    fields.remove_known(Known::IfNoneMatch);
    fields.remove_known(Known::IfModifiedSince);
    if let Some(Range { start, end }) = slice {
        fields.remove_known(Known::Range);
        fields.remove_known(Known::IfRange);
        fields.append_with(b"range", Known::Range, true, |out| {
            let _ = write!(out, "bytes={start}-{}", end - 1);
        });
    }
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

/// Makes the head of a stored response that of the answer to the request: what its conditions and
/// its range leave of a body of `len` bytes. Returns which of them are sent, if any. `date` is when
/// the response was made.
fn select(ex: &Exchange, head: &mut ResponseHead, date: i64, len: u64) -> Option<Range<u64>> {
    // Only a 200 is subject to conditions and ranges (RFC 9110 §13.2.1, §14.2).
    let ok = head.status == Status::OK;
    if ok && conditions(ex, head, date) == Conditional::NotModified {
        not_modified(head);
        return None;
    }
    if ex.req.method == Method::Head {
        // A 204 has none (RFC 9110 §8.6).
        if head.status.has_body() {
            head.fields
                .append_with(b"content-length", Known::ContentLength, true, |out| {
                    let _ = write!(out, "{len}");
                });
        }
        return None;
    }
    let fields = &ex.req.fields;
    let range = match fields.get(Known::Range).filter(|_| ok) {
        None => RangeDecision::Full,
        range => {
            let etag = head.fields.get(Known::ETag);
            negotiate::range(range, fields.get(Known::IfRange), etag, len)
        }
    };
    match range {
        RangeDecision::Full => Some(0..len),
        RangeDecision::Partial(range) => {
            head.status = Status::PARTIAL_CONTENT;
            of_other_bytes(head);
            let (start, last) = (range.start, range.end - 1);
            content_range(head, format_args!("bytes {start}-{last}/{len}"));
            Some(range)
        }
        RangeDecision::NotSatisfiable => {
            head.clear(Status::RANGE_NOT_SATISFIABLE);
            content_range(head, format_args!("bytes */{len}"));
            None
        }
    }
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
    remove(&mut head.fields, AGE);
    head.fields.append_with(AGE, Known::Other, true, |out| {
        let _ = write!(out, "{age}");
    });
}

/// Removes the fields of this name, which has no tag.
fn remove(fields: &mut Fields, name: &[u8]) {
    for field in fields.table.iter_mut().filter(|f| f.tag == Known::Other) {
        field.live &= field.name.get(&fields.buf) != name;
    }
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
    part(object, 0..object.body_len() as u64)
}

/// A range of a stored body.
pub(super) fn part(object: &Object, range: Range<u64>) -> Body {
    match object.body() {
        Stored::Bytes(bytes) if range.end - range.start == bytes.len() as u64 => pieces(bytes),
        Stored::Bytes(bytes) => pieces(bytes.slice(range.start as usize..range.end as usize)),
        Stored::File(from, at) => of_file(from, at + range.start..at + range.end),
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
    static RESTS: Cell<usize> = const { Cell::new(0) };
    static COPIES: Cell<usize> = const { Cell::new(0) };
}

impl Background {
    /// For a request to the origin: at most [`BACKGROUND_TASKS`] at a time.
    fn enter() -> Option<Background> {
        Background::among(&REQUESTS, BACKGROUND_TASKS)
    }

    /// For the rest of a response that is being stored: as many again, so that requests for a few
    /// bytes of many files leave stale responses their revalidation.
    fn rest() -> Option<Background> {
        Background::among(&RESTS, BACKGROUND_TASKS)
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

/// Ends a body that no client reads. What is being stored of it is read in the background, unless
/// that has too much to do. `own` is what [`Body::next_kept_chunk`] read it with.
pub(super) fn abandon(core: &Core, body: Body, own: Option<Box<Lender>>) {
    match body {
        Body::Filling(_) => {
            if let Some(place) = Background::rest() {
                let core = core.shared();
                place.run(async move { read_to_end(&core, body, own).await });
            }
        }
        Body::Upstream(mut body) => {
            body.reusable &= own.is_none_or(|mut own| own.buf().is_empty());
            body.finish(core);
        }
        _ => {}
    }
}

/// Reads a body that no client reads for as long as it is being stored.
async fn read_to_end(core: &Core, body: Body, mut own: Option<Box<Lender>>) {
    let mut body = match body {
        Body::Sliced(slices) => slices.into_current(),
        body => body,
    };
    while matches!(&body, Body::Filling(filling) if filling.stores()) {
        let next = match own {
            Some(_) => body.next_kept_chunk(core, &mut own).await,
            None => body.next_chunk(core).await,
        };
        if !matches!(next, Ok(Some(_))) {
            return;
        }
    }
}
