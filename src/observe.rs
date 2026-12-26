//! What happens to a request once it is over: its access log line and its metrics. The one
//! place that decides, per request, which of them runs. `access.rs` keeps the line format and
//! the per-core writer; `metrics` keeps the counters.
//!
//! A site that neither logs nor runs under a plan that collects metrics has no `Observe`, and
//! `pipeline::handle` never calls in here.

use crate::access;
use crate::exchange::{ASpan, Exchange, RefusedBy};
use crate::msg::Status;
use crate::pipeline::Response;
use crate::plan::{LogId, Observe, OriginId, RouteSlot};
use crate::proxy::ProxyError;
use crate::runtime::handover::tunnel::{Account, Log, Metrics, Origin};
use crate::runtime::{Core, CoreSnapshot, monotonic_nanos};
use std::time::Duration;

/// What the pipeline noted about a request, until the driver finishes it. `Copy` and as small
/// as the access log's record was (32 bytes on Linux): the pipeline future holds it across the
/// proxy's await, and future size costs memmoves per stream. What metrics note about the
/// upstream attempt lives in the exchange instead ([`Upstream`]).
#[derive(Clone, Copy, Debug)]
pub(crate) struct Started {
    /// [`monotonic_nanos`] when the request started.
    at: u64,
    /// The request's fields, formatted into the arena while still as received; empty unless
    /// `log`.
    request: ASpan,
    log: Option<LogId>,
    metrics: bool,
}

/// When a proxied request's first upstream attempt started and when its answer came back, in
/// microseconds after the request started (saturating at about 71 minutes; 0: not proxied, or
/// no answer), and what the answer was. Kept in `Exchange::upstream`, written only while
/// metrics are collected.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Upstream {
    pub started_at: u32,
    pub answered_at: u32,
    pub answer: Answer,
}

/// A status, or the cause of a failed last attempt, in two bytes: 0 for no answer, a
/// `metrics::Cause` (1 to 5), or a status code (100 and up).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Answer(u16);

impl Answer {
    fn get(self) -> Option<Result<Status, crate::metrics::Cause>> {
        match crate::metrics::Cause::from_code(self.0) {
            Some(cause) => Some(Err(cause)),
            None => Status::new(self.0).map(Ok),
        }
    }
}

/// One clock read; for a logging site, the request's fields into the arena.
pub(crate) fn start(observe: &Observe, ex: &mut Exchange) -> Started {
    let at = monotonic_nanos();
    let request = match observe.log {
        Some(_) => access::request_fields(ex),
        None => ASpan::default(),
    };
    if observe.metrics {
        ex.upstream = Upstream::default();
    }
    Started {
        at,
        request,
        log: observe.log,
        metrics: observe.metrics,
    }
}

impl Started {
    /// Once auth steps ran: the line gets what they found out.
    pub fn checked(&mut self, ex: &mut Exchange) {
        if self.log.is_some() {
            self.request = access::auth_fields(ex, self.request);
        }
    }

    /// Before `proxy::forward`: a clock read when metrics are collected.
    #[inline]
    pub fn upstream_started(&self, ex: &mut Exchange) {
        if self.metrics {
            ex.upstream.started_at = micros_since(self.at);
        }
    }

    #[inline]
    fn upstream_answered(&self, ex: &mut Exchange, answer: Result<Status, crate::metrics::Cause>) {
        if self.metrics {
            ex.upstream.answered_at = micros_since(self.at);
            ex.upstream.answer = match answer {
                Ok(status) => Answer(status.code()),
                Err(cause) => Answer(cause as u16),
            };
        }
    }

    /// After it, with what it returned and wrote into `resp`: a clock read when metrics are
    /// collected.
    #[inline]
    pub fn upstream_ended(
        &self,
        ex: &mut Exchange,
        forwarded: &Result<(), ProxyError>,
        resp: &Response,
    ) {
        let answer = match forwarded {
            Ok(()) => Some(Ok(resp.head.status)),
            Err(e) => e.cause().map(Err),
        };
        if let Some(answer) = answer {
            self.upstream_answered(ex, answer);
        }
    }
}

/// Microseconds since `at`, saturating at about 71 minutes.
fn micros_since(at: u64) -> u32 {
    (monotonic_nanos().saturating_sub(at) / 1_000).min(u64::from(u32::MAX)) as u32
}

/// Called by the driver once the response or tunnel is over, with what it sent and the
/// snapshot the request ran under. The origin comes from `ex.origin`, the route from
/// `ex.route`, a limit rejection from `ex.refused`.
pub(crate) fn finish(
    core: &Core,
    snap: &CoreSnapshot,
    ex: &Exchange,
    started: Started,
    status: Status,
    bytes: u64,
) {
    let end = monotonic_nanos();
    let took = Duration::from_nanos(end.saturating_sub(started.at));
    if let Some(log) = started.log {
        let line = access::Line {
            ts: core.clock.wall(end),
            request: ex.arena.get(started.request),
            status,
            bytes,
            duration: took,
            upstream: ex.origin.map(|id| {
                let spec = &snap.upstreams.origin(id).spec;
                (&*spec.host, spec.port)
            }),
            cache: ex.cache,
        };
        core.access.append(&snap.access, log, |out| line.write(out));
    }
    if started.metrics {
        record_metrics(snap, ex, status, took);
    }
}

/// What a proxied request is accounted with at its end, for a process that ends it without
/// this one's plan: [`finish`]'s arguments as names and numbers. `started` is what the
/// pipeline returned for the request. `None` for a request that reached no origin.
pub(crate) fn account<'a>(
    started: Option<&Started>,
    snap: &'a CoreSnapshot,
    ex: &'a Exchange,
    status: Status,
    bytes: u64,
) -> Option<Account<'a>> {
    let origin = snap.upstreams.origin(ex.origin?);
    let log = started.and_then(|started| {
        let path = snap.plan.access_logs.get(usize::from(started.log?.0))?;
        Some(Log {
            path: path.as_os_str().as_encoded_bytes(),
            request: ex.arena.get(started.request),
        })
    });
    let metrics = started
        .filter(|started| started.metrics && snap.metrics.is_some())
        .and_then(|_| {
            let label = snap.plan.routes.get(usize::from(ex.route.0))?;
            let took = ex
                .upstream
                .answered_at
                .saturating_sub(ex.upstream.started_at);
            Some(Metrics {
                site: &label.site,
                route: &label.route,
                answer: (ex.upstream.answer.0 != 0).then_some((ex.upstream.answer.0, took)),
            })
        });
    Some(Account {
        started: started.map_or_else(monotonic_nanos, |started| started.at),
        status: status.code(),
        sent: bytes,
        listener: ex.conn.listener,
        origin: Origin {
            label: &origin.label,
            host: &origin.spec.host,
            port: origin.spec.port,
            pooled: false,
        },
        log,
        metrics,
    })
}

/// [`finish`] for a request another process started, from what [`account`] made of it there:
/// the line goes to the file of that path and the request counts in the series of those
/// labels, where the plan this core serves has them.
pub(crate) fn finish_account(core: &Core, account: &Account<'_>) {
    let Some(status) = Status::new(account.status) else {
        return;
    };
    let snap = core.snapshot();
    let end = monotonic_nanos();
    let took = Duration::from_nanos(end.saturating_sub(account.started));
    if let Some(log) = &account.log {
        let file = snap
            .plan
            .access_logs
            .iter()
            .position(|path| path.as_os_str().as_encoded_bytes() == log.path);
        if let Some(file) = file {
            let line = access::Line {
                ts: core.clock.wall(end),
                request: log.request,
                status,
                bytes: account.sent,
                duration: took,
                upstream: Some((account.origin.host, account.origin.port)),
                // The cache has no part in a tunnel.
                cache: None,
            };
            core.access
                .append(&snap.access, LogId(file as u16), |out| line.write(out));
        }
    }
    let (Some(metrics), Some(counters)) = (&account.metrics, &snap.metrics) else {
        return;
    };
    let route = snap
        .plan
        .routes
        .iter()
        .position(|label| *label.site == *metrics.site && *label.route == *metrics.route);
    if let Some(route) = route {
        counters.request(RouteSlot(route as u16), status, took);
    }
    let origin = snap
        .upstreams
        .origins()
        .iter()
        .position(|origin| *origin.label == *account.origin.label);
    if let (Some(origin), Some((answer, micros))) = (origin, metrics.answer)
        && let Some(answer) = Answer(answer).get()
    {
        let took = Duration::from_micros(u64::from(micros));
        counters.upstream(OriginId(origin as u16), answer, took);
    }
}

/// The metrics half of [`finish`]: the request's series, its rejection by a `limit` step,
/// how a cached step answered it, and its upstream series when it was proxied (`ex.upstream`).
/// Three to eight `Cell` adds.
#[inline]
fn record_metrics(snap: &CoreSnapshot, ex: &Exchange, status: Status, took: Duration) {
    let Some(counters) = &snap.metrics else {
        return;
    };
    counters.request(ex.route, status, took);
    if matches!(ex.refused, Some(r) if r.by == RefusedBy::Limit) {
        counters.limited(ex.route);
    }
    if let Some(result) = ex.cache {
        counters.cached(ex.route, result);
    }
    if let (Some(origin), Some(answer)) = (ex.origin, ex.upstream.answer.get()) {
        let took = ex
            .upstream
            .answered_at
            .saturating_sub(ex.upstream.started_at);
        counters.upstream(origin, answer, Duration::from_micros(u64::from(took)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn started_is_no_larger_than_three_words() {
        let size = size_of::<Started>();
        assert!(size <= 24, "observe::Started is {size} bytes");
    }
}
