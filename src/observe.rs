use crate::access;
use crate::exchange::{ASpan, Exchange, RefusedBy};
use crate::msg::Status;
use crate::pipeline::Response;
use crate::plan::{LogId, Observe, OriginId, RouteSlot};
use crate::proxy::ProxyError;
use crate::runtime::handover::tunnel::{Account, Log, Metrics, Origin};
use crate::runtime::{Core, CoreSnapshot, monotonic_nanos};
use std::time::Duration;

#[derive(Clone, Copy, Debug)]
pub(crate) struct Started {
    at: u64,
    request: ASpan,
    log: Option<LogId>,
    metrics: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Upstream {
    pub started_at: u32,
    pub answered_at: u32,
    pub answer: Answer,
}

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
    pub fn checked(&mut self, ex: &mut Exchange) {
        if self.log.is_some() {
            self.request = access::auth_fields(ex, self.request);
        }
    }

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

fn micros_since(at: u64) -> u32 {
    (monotonic_nanos().saturating_sub(at) / 1_000).min(u64::from(u32::MAX)) as u32
}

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
