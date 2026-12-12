//! What a replay records, per worker thread, merged at the end into one JSON document.

use std::collections::BTreeMap;

use base64::Engine as _;
use hdrhistogram::Histogram;
use hdrhistogram::serialization::{Serializer as _, V2DeflateSerializer};
use serde_json::{Value, json};

/// Why a request did not complete with a 2xx response of the requested size.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ErrorKind {
    /// The TCP connect or the UDP socket failed.
    Connect,
    /// The TLS or QUIC handshake failed.
    Handshake,
    /// The peer broke the protocol, reset the stream or refused it.
    Protocol,
    /// The response was not a 2xx.
    Status,
    /// The response body was not the requested size.
    Size,
    /// The connection closed before the response completed.
    Closed,
    /// The request had not completed when the run's drain period ended.
    Timeout,
    /// The client held as many sessions as it allows and did not start this one.
    Overload,
}

impl ErrorKind {
    pub fn name(self) -> &'static str {
        match self {
            Self::Connect => "connect",
            Self::Handshake => "handshake",
            Self::Protocol => "protocol",
            Self::Status => "status",
            Self::Size => "size",
            Self::Closed => "closed",
            Self::Timeout => "timeout",
            Self::Overload => "overload",
        }
    }
}

pub const ERROR_KINDS: [ErrorKind; 8] = [
    ErrorKind::Connect,
    ErrorKind::Handshake,
    ErrorKind::Protocol,
    ErrorKind::Status,
    ErrorKind::Size,
    ErrorKind::Closed,
    ErrorKind::Timeout,
    ErrorKind::Overload,
];

/// Microseconds, up to an hour; larger values are recorded as an hour.
fn histogram() -> Histogram<u64> {
    Histogram::new_with_bounds(1, 3_600_000_000, 3).expect("histogram bounds")
}

pub struct Stats {
    pub sessions: u64,
    pub sessions_ok: u64,
    pub requests: u64,
    pub requests_ok: u64,
    pub body_bytes: u64,
    pub errors: BTreeMap<ErrorKind, u64>,
    pub connections: u64,
    pub handshakes_full: u64,
    pub handshakes_resumed: u64,
    /// Sessions that offered a ticket, and sessions the trace marks returning.
    pub tickets_offered: u64,
    pub returning: u64,
    /// Completed requests per connection: how many connections completed each k.
    pub k: BTreeMap<u32, u64>,
    pub request_latency: Histogram<u64>,
    pub session_latency: Histogram<u64>,
    pub send_lag: Histogram<u64>,
    /// The send lag of session starts alone: how late the scheduler opened connections.
    pub start_lag: Histogram<u64>,
    /// How late each worker's timer woke for a session start. Start lag well above it means
    /// the worker ran late because other work was ready; wake lag itself means the thread
    /// was not running at all.
    pub wake_lag: Histogram<u64>,
    /// The requests of an HTTP/2 or HTTP/3 burst after its first: from the burst's intended
    /// instant to when each was handed to the connection. That is the client building the
    /// burst one request after another, as a browser does, so it is reported apart from the
    /// send lag.
    pub burst_lag: Histogram<u64>,
    /// Responses that completed inside the measured window, whatever session they belong to:
    /// with the client's CPU time over the same window this gives CPU per request.
    pub window_requests: u64,
    pub window_body_bytes: u64,
    /// Completed requests of every session, warm-up included: what reached the server.
    pub all_requests_ok: u64,
    /// With `--stall-us`, the thread's long task polls and late wake-ups (stall.rs).
    pub stalls: Vec<Value>,
}

impl Default for Stats {
    fn default() -> Self {
        Stats {
            sessions: 0,
            sessions_ok: 0,
            requests: 0,
            requests_ok: 0,
            body_bytes: 0,
            errors: BTreeMap::new(),
            connections: 0,
            handshakes_full: 0,
            handshakes_resumed: 0,
            tickets_offered: 0,
            returning: 0,
            k: BTreeMap::new(),
            request_latency: histogram(),
            session_latency: histogram(),
            send_lag: histogram(),
            start_lag: histogram(),
            wake_lag: histogram(),
            burst_lag: histogram(),
            window_requests: 0,
            window_body_bytes: 0,
            all_requests_ok: 0,
            stalls: Vec::new(),
        }
    }
}

impl Stats {
    pub fn error(&mut self, kind: ErrorKind, n: u64) {
        if n > 0 {
            *self.errors.entry(kind).or_default() += n;
        }
    }

    pub fn merge(&mut self, o: &Stats) {
        self.sessions += o.sessions;
        self.sessions_ok += o.sessions_ok;
        self.requests += o.requests;
        self.requests_ok += o.requests_ok;
        self.body_bytes += o.body_bytes;
        for (k, v) in &o.errors {
            *self.errors.entry(*k).or_default() += v;
        }
        self.connections += o.connections;
        self.handshakes_full += o.handshakes_full;
        self.handshakes_resumed += o.handshakes_resumed;
        self.tickets_offered += o.tickets_offered;
        self.returning += o.returning;
        for (k, v) in &o.k {
            *self.k.entry(*k).or_default() += v;
        }
        self.request_latency
            .add(&o.request_latency)
            .expect("same bounds");
        self.session_latency
            .add(&o.session_latency)
            .expect("same bounds");
        self.send_lag.add(&o.send_lag).expect("same bounds");
        self.start_lag.add(&o.start_lag).expect("same bounds");
        self.wake_lag.add(&o.wake_lag).expect("same bounds");
        self.burst_lag.add(&o.burst_lag).expect("same bounds");
        self.window_requests += o.window_requests;
        self.window_body_bytes += o.window_body_bytes;
        self.all_requests_ok += o.all_requests_ok;
        self.stalls.extend(o.stalls.iter().cloned());
    }

    pub fn errors_total(&self) -> u64 {
        self.errors.values().sum()
    }

    pub fn json(&self) -> Value {
        let mut errors: BTreeMap<&str, u64> = ERROR_KINDS.iter().map(|k| (k.name(), 0)).collect();
        for (k, v) in &self.errors {
            errors.insert(k.name(), *v);
        }
        json!({
            "sessions": self.sessions,
            "sessions_ok": self.sessions_ok,
            "requests": self.requests,
            "requests_ok": self.requests_ok,
            "body_bytes": self.body_bytes,
            "errors": errors,
            "errors_total": self.errors_total(),
            "connections": self.connections,
            "handshakes": {
                "full": self.handshakes_full,
                "resumed": self.handshakes_resumed,
                "tickets_offered": self.tickets_offered,
                "returning_sessions": self.returning,
            },
            "k": self.k.iter().map(|(k, v)| (k.to_string(), *v)).collect::<BTreeMap<_, _>>(),
            "latency_us": {
                "request": summary(&self.request_latency),
                "session": summary(&self.session_latency),
            },
            "send_lag_us": summary(&self.send_lag),
            "start_lag_us": summary(&self.start_lag),
            "wake_lag_us": summary(&self.wake_lag),
            "burst_lag_us": summary(&self.burst_lag),
        })
    }
}

/// Percentiles of a histogram of microseconds, and the histogram itself in HdrHistogram's V2
/// deflate encoding, base64, so runs can be merged later.
pub fn summary(h: &Histogram<u64>) -> Value {
    let mut raw = Vec::new();
    V2DeflateSerializer::new()
        .serialize(h, &mut raw)
        .expect("serialize histogram");
    if h.is_empty() {
        return json!({"count": 0, "hdr": base64::engine::general_purpose::STANDARD.encode(raw)});
    }
    json!({
        "count": h.len(),
        "mean": h.mean(),
        "p50": h.value_at_quantile(0.50),
        "p90": h.value_at_quantile(0.90),
        "p99": h.value_at_quantile(0.99),
        "p999": h.value_at_quantile(0.999),
        "max": h.max(),
        "hdr": base64::engine::general_purpose::STANDARD.encode(raw),
    })
}
