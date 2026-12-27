//! Open-loop replay of a trace.
//!
//! The sessions are split over worker threads by user, so every session of a user, and its
//! ticket, stays on one thread. Each thread is pinned to one of the load generator's CPUs and
//! runs a single-threaded runtime. Its scheduler starts each session at the instant the trace
//! gives, whatever the sessions before it are doing: the offered load never waits for the
//! server.
//!
//! Latency runs from each request's intended send time: the session's start for its first
//! request; for a later HTTP/1.1 request, when its predecessor completed; for the later HTTP/2
//! and HTTP/3 requests, which go together, when the first completed. A slow server therefore
//! shows in the latency of every request it delays, not only in the one it served late
//! (coordinated omission). Send lag is how late the client itself was at each instant the
//! schedule fixes: from a session's start to when it opened the socket, from an HTTP/1.1
//! request's intended instant to when it was written, and from an HTTP/2 or HTTP/3 burst's
//! intended instant to when its first request was handed to the connection. The burst's later
//! requests follow as fast as the client builds them, one after another as a browser does; their
//! delay is reported apart as burst lag and costs the client CPU, not schedule. A request the
//! server's stream limit holds back waits for the server, not the client, so its wait is in its
//! latency and in neither lag. Only sessions that start at or after the warm-up count;
//! responses that complete inside the measured window count towards CPU per request.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::rc::Rc;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use boring::ex_data::Index;
use boring::ssl::{Ssl, SslConnector, SslMethod, SslSession, SslSessionCacheMode, SslVerifyMode};
use serde_json::{Value, json};

use crate::stats::{ErrorKind, Stats};
use crate::sys;
use crate::trace::{Protocol, Session, Trace};

pub struct Config {
    pub target: SocketAddr,
    pub sni: String,
    /// `host:port` for Host and :authority.
    pub authority: String,
    pub sources: Vec<IpAddr>,
    pub cpus: Vec<usize>,
    pub threads: usize,
    pub warmup: Duration,
    pub drain: Duration,
    /// Sessions in flight per thread beyond which a new one is not started.
    pub max_sessions: usize,
    pub lag_limit_us: u64,
    /// Report task polls and scheduler wake-ups this many microseconds long or late (0: off).
    pub stall_us: u64,
}

thread_local! {
    static TLS_TICKETS: RefCell<HashMap<u64, SslSession>> = RefCell::new(HashMap::new());
    static QUIC_TICKETS: RefCell<HashMap<u64, Vec<u8>>> = RefCell::new(HashMap::new());
}

fn user_index() -> Index<Ssl, u64> {
    static INDEX: OnceLock<Index<Ssl, u64>> = OnceLock::new();
    *INDEX.get_or_init(|| Ssl::new_ex_index().expect("ex_data index"))
}

/// A user's ticket, taken out when offered: BoringSSL treats a TLS 1.3 ticket as single-use,
/// as Chrome does, and the connection that resumes stores the server's next ticket.
pub fn take_tls_ticket(user: u64) -> Option<SslSession> {
    TLS_TICKETS.with(|t| t.borrow_mut().remove(&user))
}

pub fn take_quic_ticket(user: u64) -> Option<Vec<u8>> {
    QUIC_TICKETS.with(|t| t.borrow_mut().remove(&user))
}

pub fn store_quic_ticket(user: u64, ticket: Vec<u8>) {
    QUIC_TICKETS.with(|t| t.borrow_mut().insert(user, ticket));
}

pub fn tls_connector(protocol: Protocol) -> SslConnector {
    let mut b = SslConnector::builder(SslMethod::tls()).expect("TLS context");
    // The benchmark's certificate is self-signed; every server is treated alike.
    b.set_verify(SslVerifyMode::NONE);
    let alpn: &[u8] = if protocol == Protocol::H2 {
        b"\x02h2"
    } else {
        b"\x08http/1.1"
    };
    b.set_alpn_protos(alpn).expect("ALPN");
    b.set_session_cache_mode(SslSessionCacheMode::CLIENT);
    b.set_new_session_callback(|ssl, session| {
        if let Some(&user) = ssl.ex_data(user_index()) {
            TLS_TICKETS.with(|t| t.borrow_mut().insert(user, session));
        }
    });
    b.build()
}

pub fn tls_configure(
    connector: &SslConnector,
    user: u64,
    ticket: Option<&SslSession>,
) -> Result<boring::ssl::ConnectConfiguration, ErrorKind> {
    let mut c = connector.configure().map_err(|_| ErrorKind::Handshake)?;
    c.set_verify_hostname(false);
    c.set_ex_data(user_index(), user);
    if let Some(t) = ticket {
        // The session came from a connection to the same server with the same context.
        unsafe { c.set_session(t) }.map_err(|_| ErrorKind::Handshake)?;
    }
    Ok(c)
}

/// What one worker thread shares between its sessions.
pub struct Shard {
    pub cfg: std::sync::Arc<Config>,
    pub protocol: Protocol,
    pub stats: RefCell<Stats>,
    pub window: (Instant, Instant),
    pub tls: Option<SslConnector>,
    pub quic: Option<RefCell<quiche::Config>>,
    pub h3: Option<quiche::h3::Config>,
    pub ids: Cell<u64>,
    inflight: Cell<usize>,
}

impl Shard {
    pub fn source(&self, slot: u32) -> Option<IpAddr> {
        if self.cfg.sources.is_empty() {
            None
        } else {
            Some(self.cfg.sources[slot as usize % self.cfg.sources.len()])
        }
    }

    pub fn origin(&self) -> String {
        format!("https://{}", self.cfg.authority)
    }
}

/// `window` is what a session's socket can hold (`sys::udp_window`).
pub fn quic_config(window: u64) -> quiche::Config {
    let mut c = quiche::Config::new(quiche::PROTOCOL_VERSION).expect("QUIC config");
    c.verify_peer(false);
    c.set_application_protos(quiche::h3::APPLICATION_PROTOCOL)
        .expect("ALPN");
    // Chrome's transport parameters: 100 bidirectional streams, 30 s idle timeout. No early
    // data. Its flow control windows, 15 MiB for the connection and 6 MiB for a stream, only
    // where the socket can hold as much, and never grown past that.
    let (all, stream) = (window.min(15_728_640), window.min(6_291_456));
    c.set_max_idle_timeout(30_000);
    c.set_initial_max_data(all);
    c.set_initial_max_stream_data_bidi_local(stream);
    c.set_initial_max_stream_data_bidi_remote(stream);
    c.set_initial_max_stream_data_uni(stream);
    c.set_max_connection_window(all);
    c.set_max_stream_window(stream);
    c.set_initial_max_streams_bidi(100);
    c.set_initial_max_streams_uni(103);
    c.set_disable_active_migration(true);
    // A request goes out whole or waits, and quiche's CUBIC grows its window only when the last
    // flight filled it: requests that leave a gap at its end stay at the initial ten datagrams a
    // round trip for good. BBR grows by what arrived.
    c.set_cc_algorithm(quiche::CongestionControlAlgorithm::Bbr2Gcongestion);
    c
}

/// One session's record. Requests that never completed when it is dropped, because the run's
/// drain period ended, count as timeouts.
pub struct Recorder {
    shard: Rc<Shard>,
    pub measured: bool,
    pub start: Instant,
    total: u32,
    done: u32,
    ok: u32,
    last: Instant,
}

impl Recorder {
    pub fn lag(&self, intended: Instant) {
        if self.measured {
            let us = Instant::now()
                .saturating_duration_since(intended)
                .as_micros() as u64;
            self.shard.stats.borrow_mut().send_lag.saturating_record(us);
        }
    }

    /// A request of a burst after its first: see `Stats::burst_lag`.
    pub fn burst_lag(&self, intended: Instant) {
        if self.measured {
            let us = Instant::now()
                .saturating_duration_since(intended)
                .as_micros() as u64;
            self.shard
                .stats
                .borrow_mut()
                .burst_lag
                .saturating_record(us);
        }
    }

    /// The send lag of the session's start, when the client opens its socket.
    pub fn start_lag(&self) {
        if self.measured {
            let us = Instant::now()
                .saturating_duration_since(self.start)
                .as_micros() as u64;
            let mut s = self.shard.stats.borrow_mut();
            s.send_lag.saturating_record(us);
            s.start_lag.saturating_record(us);
        }
    }

    pub fn connected(&self) {
        if self.measured {
            self.shard.stats.borrow_mut().connections += 1;
        }
    }

    pub fn handshake(&self, resumed: bool) {
        if self.measured {
            let mut s = self.shard.stats.borrow_mut();
            if resumed {
                s.handshakes_resumed += 1;
            } else {
                s.handshakes_full += 1;
            }
        }
    }

    pub fn ok(&mut self, intended: Instant, bytes: u64) {
        let now = Instant::now();
        self.done += 1;
        self.ok += 1;
        self.last = now;
        let mut s = self.shard.stats.borrow_mut();
        s.all_requests_ok += 1;
        if self.measured {
            s.requests_ok += 1;
            s.body_bytes += bytes;
            s.request_latency
                .saturating_record(now.saturating_duration_since(intended).as_micros() as u64);
        }
        if now >= self.shard.window.0 && now < self.shard.window.1 {
            s.window_requests += 1;
            s.window_body_bytes += bytes;
        }
    }

    /// A completed response that was not a 2xx of the requested size.
    pub fn bad(&mut self, kind: ErrorKind) {
        self.done += 1;
        if self.measured {
            self.shard.stats.borrow_mut().error(kind, 1);
        }
    }

    /// Every request not yet completed fails for `kind`.
    pub fn fail_rest(&mut self, kind: ErrorKind) {
        let n = self.total - self.done;
        self.done = self.total;
        if self.measured {
            self.shard.stats.borrow_mut().error(kind, n as u64);
        }
    }
}

impl Drop for Recorder {
    fn drop(&mut self) {
        if !self.measured {
            return;
        }
        let mut s = self.shard.stats.borrow_mut();
        s.error(ErrorKind::Timeout, (self.total - self.done) as u64);
        s.sessions += 1;
        s.requests += self.total as u64;
        *s.k.entry(self.ok).or_default() += 1;
        if self.ok == self.total {
            s.sessions_ok += 1;
            s.session_latency.saturating_record(
                self.last.saturating_duration_since(self.start).as_micros() as u64,
            );
        }
    }
}

async fn session(shard: Rc<Shard>, s: Session, start: Instant) {
    let measured = start >= shard.window.0;
    let rec = Rc::new(RefCell::new(Recorder {
        shard: shard.clone(),
        measured,
        start,
        total: s.requests.len() as u32,
        done: 0,
        ok: 0,
        last: start,
    }));
    if measured {
        let mut st = shard.stats.borrow_mut();
        st.returning += s.returning as u64;
    }
    rec.borrow().start_lag();
    match shard.protocol {
        Protocol::H1 => crate::h1::session(&shard, &s, &rec).await,
        Protocol::H2 => crate::h2c::session(&shard, &s, &rec).await,
        Protocol::H3 => crate::h3::session(&shard, &s, &rec).await,
    }
}

/// Counts a session the client could not start: every request is an overload error.
fn overloaded(shard: &Rc<Shard>, s: &Session, start: Instant) {
    let mut rec = Recorder {
        shard: shard.clone(),
        measured: start >= shard.window.0,
        start,
        total: s.requests.len() as u32,
        done: 0,
        ok: 0,
        last: start,
    };
    rec.fail_rest(ErrorKind::Overload);
}

async fn run_shard(shard: Rc<Shard>, sessions: Vec<Session>, t0: Instant, end: Instant) {
    let timer = sys::Timer::new().expect("timer");
    let mut tasks = tokio::task::JoinSet::new();
    for s in sessions {
        let start = t0 + Duration::from_micros(s.t_us);
        timer.until(start).await;
        if start >= shard.window.0 {
            let us = Instant::now().saturating_duration_since(start).as_micros() as u64;
            shard.stats.borrow_mut().wake_lag.saturating_record(us);
            crate::stall::wake(start, us);
        }
        while tasks.try_join_next().is_some() {}
        if shard.inflight.get() >= shard.cfg.max_sessions {
            overloaded(&shard, &s, start);
            continue;
        }
        let sh = shard.clone();
        shard.inflight.set(shard.inflight.get() + 1);
        tasks.spawn_local(crate::stall::watch("session", async move {
            let _ = tokio::time::timeout_at(end.into(), session(sh.clone(), s, start)).await;
            sh.inflight.set(sh.inflight.get() - 1);
        }));
    }
    while tasks.join_next().await.is_some() {}
}

/// Measured sessions of the trace as the trace has them, to compare with what happened.
fn planned(sessions: &[Session], warmup_us: u64) -> Value {
    let mut k: BTreeMap<String, u64> = BTreeMap::new();
    let (mut n, mut requests, mut returning, mut bytes) = (0u64, 0u64, 0u64, 0u64);
    for s in sessions.iter().filter(|s| s.t_us >= warmup_us) {
        n += 1;
        requests += s.requests.len() as u64;
        returning += s.returning as u64;
        bytes += s.requests.iter().map(|r| r.bytes).sum::<u64>();
        *k.entry(s.requests.len().to_string()).or_default() += 1;
    }
    json!({"sessions": n, "requests": requests, "returning_sessions": returning, "body_bytes": bytes, "k": k})
}

pub fn run(trace: Trace, cfg: Config, trace_path: &str) -> Value {
    let protocol = trace.header.protocol;
    let duration = Duration::from_secs_f64(trace.header.duration_s);
    assert!(
        cfg.warmup < duration,
        "the warm-up must be shorter than the trace"
    );
    let plan = planned(&trace.sessions, cfg.warmup.as_micros() as u64);
    let threads = cfg.threads;
    let mut per: Vec<Vec<Session>> = (0..threads).map(|_| Vec::new()).collect();
    for s in trace.sessions {
        per[(s.user % threads as u64) as usize].push(s);
    }
    let cfg = std::sync::Arc::new(cfg);
    // A lead time for every thread to start before the first session is due.
    let t0 = Instant::now() + Duration::from_millis(300);
    let window = (t0 + cfg.warmup, t0 + duration);
    let end = window.1 + cfg.drain;
    let handles: Vec<_> = per
        .into_iter()
        .enumerate()
        .map(|(i, sessions)| {
            let cfg = cfg.clone();
            std::thread::Builder::new()
                .name(format!("replay-{i}"))
                .spawn(move || {
                    if let Some(&cpu) = cfg.cpus.get(i) {
                        sys::pin(cpu).expect("pin to CPU");
                    }
                    let rt = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .expect("runtime");
                    let shard = Rc::new(Shard {
                        protocol,
                        stats: RefCell::new(Stats::default()),
                        window,
                        tls: (protocol != Protocol::H3).then(|| tls_connector(protocol)),
                        quic: (protocol == Protocol::H3).then(|| {
                            let held = sys::udp_window(cfg.target).expect("a UDP socket");
                            RefCell::new(quic_config(held))
                        }),
                        h3: (protocol == Protocol::H3)
                            .then(|| quiche::h3::Config::new().expect("h3 config")),
                        ids: Cell::new((i as u64) << 48),
                        inflight: Cell::new(0),
                        cfg,
                    });
                    crate::stall::enable(shard.cfg.stall_us, t0);
                    let local = tokio::task::LocalSet::new();
                    local.block_on(&rt, run_shard(shard.clone(), sessions, t0, end));
                    drop(local);
                    let mut stats = std::mem::take(&mut *shard.stats.borrow_mut());
                    stats.stalls = crate::stall::take();
                    stats
                })
                .expect("thread")
        })
        .collect();

    let sleep_until = |at: Instant| {
        let now = Instant::now();
        if at > now {
            std::thread::sleep(at - now);
        }
    };
    sleep_until(window.0);
    let u0 = sys::usage();
    println!("BENCH_CLIENT window-start");
    sleep_until(window.1);
    let u1 = sys::usage();
    println!("BENCH_CLIENT window-end");

    let mut stats = Stats::default();
    for h in handles {
        stats.merge(&h.join().expect("worker thread"));
    }
    let usage = sys::usage();
    let window_s = (window.1 - window.0).as_secs_f64();
    let cpu_s = u1.cpu_s - u0.cpu_s;
    let lag_p99 = stats.send_lag.value_at_quantile(0.99);
    let measured = stats.json();
    json!({
        "tool": "bench-client",
        "version": env!("CARGO_PKG_VERSION"),
        "protocol": protocol,
        "target": cfg.target.to_string(),
        "sni": cfg.sni,
        "authority": cfg.authority,
        "sources": cfg.sources.len(),
        "threads": threads,
        "cpus": cfg.cpus,
        "warmup_s": cfg.warmup.as_secs_f64(),
        "window_s": window_s,
        "drain_s": cfg.drain.as_secs_f64(),
        "trace": {
            "path": trace_path,
            "seed": trace.header.seed,
            "rate": trace.header.rate,
            "duration_s": trace.header.duration_s,
            "summary": trace.header.summary,
            "measured": plan,
        },
        "offered_rate": plan["requests"].as_u64().unwrap_or(0) as f64 / window_s,
        "measured": measured,
        "window": {
            "requests": stats.window_requests,
            "body_bytes": stats.window_body_bytes,
            "rate": stats.window_requests as f64 / window_s,
            "cpu_s": cpu_s,
            "user_s": u1.user_s - u0.user_s,
            "system_s": u1.system_s - u0.system_s,
            "voluntary_switches": u1.voluntary_switches - u0.voluntary_switches,
            "involuntary_switches": u1.involuntary_switches - u0.involuntary_switches,
            "cpu_us_per_request": if stats.window_requests > 0 { cpu_s * 1e6 / stats.window_requests as f64 } else { 0.0 },
        },
        "all_requests_ok": stats.all_requests_ok,
        "cpu_s_total": usage.cpu_s,
        "max_rss_bytes": usage.max_rss_bytes,
        "stall_us": cfg.stall_us,
        "stalls": stats.stalls,
        "lag_limit_us": cfg.lag_limit_us,
        "lagged": lag_p99 > cfg.lag_limit_us,
    })
}
