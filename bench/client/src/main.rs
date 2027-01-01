//! bench-client: the benchmark's load generator.
//!
//! ```text
//! bench-client inputs                      print the default trace inputs
//! bench-client trace  --protocol h1|h2|h3 --rate R --duration S [--ramp S] [--seed N] [--inputs F]
//!                     --out T
//! bench-client replay --trace T --target ADDR:PORT [--sni NAME] [--authority HOST:PORT]
//!                     [--warmup S] [--drain S] [--cpus 1,2,3 | --threads N]
//!                     [--sources A.B.C.D-E | --sources A,B,...] [--max-sessions N]
//!                     [--lag-limit-us N] [--stall-us N] --out RESULT.json
//! bench-client idle   --protocol h2|h3|ws --target ADDR:PORT [--sni NAME] [--path P]
//!                     [--connections N] [--concurrency N] [--hold S] [--timeout S]
//! bench-client load   --protocol h1|ws --target ADDR:PORT [--sni NAME] --path P --bytes N
//!                     [--connections N] [--concurrency N] [--cpus 1,2,3 | --threads N]
//!                     [--timeout S] [--wait stdin] --duration S
//! bench-client sink   --listen ADDR:PORT --cert PEM --key PEM [--threads N]
//! ```
//!
//! `trace` draws a trace from a seed and the inputs (trace.rs); `replay` sends it open loop to
//! a server and writes the result as JSON (replay.rs); `idle` opens connections, leaves them alone
//! and checks that they still answer (idle.rs); `load` sends requests, or messages over
//! WebSockets, in a closed loop over connections it has opened before (load.rs); `sink` answers `/bytes/<n>` over
//! HTTP/1.1 and HTTP/2 on TLS and over HTTP/3 on QUIC, the far end of a `direct` run that
//! measures the client's own ceiling (sink.rs).

mod dist;
mod h1;
mod h2c;
mod h3;
mod headers;
mod idle;
mod load;
mod replay;
mod sink;
mod stall;
mod stats;
mod sys;
mod trace;
mod ws;

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::path::PathBuf;
use std::time::Duration;

fn die(msg: impl std::fmt::Display) -> ! {
    eprintln!("bench-client: {msg}");
    std::process::exit(2);
}

fn flags(args: &[String], known: &[&str]) -> HashMap<String, String> {
    let mut out = HashMap::new();
    let mut it = args.iter();
    while let Some(flag) = it.next() {
        let name = flag
            .strip_prefix("--")
            .unwrap_or_else(|| die(format!("unexpected argument {flag}")));
        if !known.contains(&name) {
            die(format!(
                "unknown flag --{name}; known: --{}",
                known.join(", --")
            ));
        }
        let value = it
            .next()
            .unwrap_or_else(|| die(format!("--{name} needs a value")));
        out.insert(name.to_owned(), value.clone());
    }
    out
}

fn get<T: std::str::FromStr>(f: &HashMap<String, String>, name: &str) -> Option<T> {
    f.get(name).map(|v| {
        v.parse()
            .unwrap_or_else(|_| die(format!("--{name}: cannot parse {v:?}")))
    })
}

fn need<T: std::str::FromStr>(f: &HashMap<String, String>, name: &str) -> T {
    get(f, name).unwrap_or_else(|| die(format!("--{name} is required")))
}

fn cpus(spec: &str) -> Vec<usize> {
    let mut out = Vec::new();
    for part in spec.split(',').filter(|p| !p.is_empty()) {
        let (lo, hi) = part.split_once('-').unwrap_or((part, part));
        let (lo, hi): (usize, usize) = (
            lo.parse().unwrap_or_else(|_| die("--cpus")),
            hi.parse().unwrap_or_else(|_| die("--cpus")),
        );
        out.extend(lo..=hi);
    }
    out
}

fn sources(spec: &str) -> Vec<IpAddr> {
    let mut out = Vec::new();
    for part in spec.split(',').filter(|p| !p.is_empty()) {
        if let Some((first, last)) = part.split_once('-') {
            let first: std::net::Ipv4Addr = first
                .parse()
                .unwrap_or_else(|_| die(format!("--sources {part}")));
            let last: u8 = last
                .parse()
                .unwrap_or_else(|_| die(format!("--sources {part}")));
            let o = first.octets();
            for d in o[3]..=last {
                out.push(IpAddr::from([o[0], o[1], o[2], d]));
            }
        } else {
            out.push(
                part.parse()
                    .unwrap_or_else(|_| die(format!("--sources {part}"))),
            );
        }
    }
    out
}

fn target(f: &HashMap<String, String>) -> SocketAddr {
    let spec: String = need(f, "target");
    spec.to_socket_addrs()
        .ok()
        .and_then(|mut a| a.next())
        .unwrap_or_else(|| die(format!("--target {spec}: not an address")))
}

fn cmd_trace(args: &[String]) {
    let f = flags(
        args,
        &[
            "protocol", "rate", "duration", "ramp", "seed", "inputs", "out",
        ],
    );
    let protocol =
        trace::Protocol::parse(&need::<String>(&f, "protocol")).unwrap_or_else(|e| die(e));
    let inputs = trace::Inputs::load(f.get("inputs").map(PathBuf::from).as_deref())
        .unwrap_or_else(|e| die(e));
    let rate: f64 = need(&f, "rate");
    let duration: f64 = need(&f, "duration");
    if rate <= 0.0 || duration <= 0.0 {
        die("--rate and --duration must be positive");
    }
    let ramp: f64 = get(&f, "ramp").unwrap_or(0.0);
    if !(0.0..=duration).contains(&ramp) {
        die("--ramp must lie within the trace");
    }
    let t = trace::generate(
        &inputs,
        protocol,
        get(&f, "seed").unwrap_or(1),
        rate,
        duration,
        ramp,
    );
    let out: PathBuf = need(&f, "out");
    t.write(&out)
        .unwrap_or_else(|e| die(format!("{}: {e}", out.display())));
    println!(
        "{}",
        serde_json::to_string(&t.header.summary).expect("summary")
    );
}

fn cmd_replay(args: &[String]) {
    let f = flags(
        args,
        &[
            "trace",
            "target",
            "sni",
            "authority",
            "warmup",
            "drain",
            "cpus",
            "threads",
            "sources",
            "max-sessions",
            "lag-limit-us",
            "stall-us",
            "out",
        ],
    );
    let trace_path: String = need(&f, "trace");
    let trace = trace::Trace::read(std::path::Path::new(&trace_path)).unwrap_or_else(|e| die(e));
    let target = target(&f);
    let sni: String = get(&f, "sni").unwrap_or_else(|| "localhost".into());
    let cpus = f.get("cpus").map(|c| cpus(c)).unwrap_or_default();
    let threads = if cpus.is_empty() {
        get(&f, "threads")
            .unwrap_or_else(|| std::thread::available_parallelism().map_or(1, |n| n.get()))
    } else {
        cpus.len()
    };
    let warmup = Duration::from_secs_f64(get(&f, "warmup").unwrap_or(0.0));
    if warmup.as_secs_f64() >= trace.header.duration_s {
        die("--warmup must be shorter than the trace");
    }
    let cfg = replay::Config {
        target,
        authority: get(&f, "authority").unwrap_or_else(|| format!("{sni}:{}", target.port())),
        sni,
        sources: f.get("sources").map(|s| sources(s)).unwrap_or_default(),
        cpus,
        threads: threads.max(1),
        warmup,
        drain: Duration::from_secs_f64(get(&f, "drain").unwrap_or(10.0)),
        max_sessions: get::<usize>(&f, "max-sessions").unwrap_or(100_000) / threads.max(1),
        lag_limit_us: get(&f, "lag-limit-us").unwrap_or(1000),
        stall_us: get(&f, "stall-us").unwrap_or(0),
    };
    let out: PathBuf = need(&f, "out");
    let result = replay::run(trace, cfg, &trace_path);
    std::fs::write(&out, serde_json::to_vec_pretty(&result).expect("json"))
        .unwrap_or_else(|e| die(format!("{}: {e}", out.display())));
    let m = &result["measured"];
    println!(
        "BENCH_CLIENT_RESULT requests_ok={} errors={} offered_rate={:.1} window_rate={:.1} request_p99_us={} send_lag_p99_us={} lagged={}",
        m["requests_ok"],
        m["errors_total"],
        result["offered_rate"].as_f64().unwrap_or(0.0),
        result["window"]["rate"].as_f64().unwrap_or(0.0),
        m["latency_us"]["request"]["p99"],
        m["send_lag_us"]["p99"],
        result["lagged"],
    );
}

fn cmd_idle(args: &[String]) {
    let f = flags(
        args,
        &[
            "protocol",
            "target",
            "sni",
            "path",
            "connections",
            "concurrency",
            "hold",
            "timeout",
        ],
    );
    let kind = idle::Kind::parse(&need::<String>(&f, "protocol")).unwrap_or_else(|e| die(e));
    sys::raise_open_files();
    let seconds = |name, default| Duration::from_secs_f64(get(&f, name).unwrap_or(default));
    let result = idle::run(idle::Config {
        target: target(&f),
        kind,
        sni: get(&f, "sni").unwrap_or_else(|| "localhost".into()),
        path: get(&f, "path").unwrap_or_else(|| "/bytes/2".into()),
        connections: get(&f, "connections").unwrap_or(10_000),
        concurrency: get(&f, "concurrency").unwrap_or(256),
        hold: seconds("hold", 10.0),
        timeout: seconds("timeout", 30.0),
    });
    println!("BENCH_IDLE_RESULT {result}");
}

fn cmd_load(args: &[String]) {
    let f = flags(
        args,
        &[
            "protocol",
            "target",
            "sni",
            "path",
            "connections",
            "concurrency",
            "bytes",
            "cpus",
            "threads",
            "timeout",
            "duration",
            "wait",
        ],
    );
    let cpus = f.get("cpus").map(|c| cpus(c)).unwrap_or_default();
    let connections: usize = get(&f, "connections").unwrap_or(256);
    let threads = if cpus.is_empty() {
        get(&f, "threads").unwrap_or(1)
    } else {
        cpus.len()
    };
    let result = load::run(load::Config {
        target: target(&f),
        kind: load::Kind::parse(&need::<String>(&f, "protocol")).unwrap_or_else(|e| die(e)),
        sni: get(&f, "sni").unwrap_or_else(|| "localhost".into()),
        path: need(&f, "path"),
        connections,
        concurrency: get(&f, "concurrency").unwrap_or(32),
        bytes: need(&f, "bytes"),
        duration: Duration::from_secs_f64(need(&f, "duration")),
        threads: threads.clamp(1, connections.max(1)),
        cpus,
        timeout: Duration::from_secs_f64(get(&f, "timeout").unwrap_or(10.0)),
        wait: f.contains_key("wait"),
    });
    println!("BENCH_LOAD {result}");
}

fn cmd_sink(args: &[String]) {
    let f = flags(args, &["listen", "cert", "key", "threads", "cpus"]);
    let listen: SocketAddr = need(&f, "listen");
    let cpus = f.get("cpus").map(|c| cpus(c)).unwrap_or_default();
    let threads = if cpus.is_empty() {
        get(&f, "threads")
            .unwrap_or_else(|| std::thread::available_parallelism().map_or(1, |n| n.get()))
    } else {
        cpus.len()
    };
    sink::run(
        listen,
        need::<PathBuf>(&f, "cert"),
        need::<PathBuf>(&f, "key"),
        threads.max(1),
        cpus,
    );
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    sys::make_room();
    match args.first().map(String::as_str) {
        Some("inputs") => print!("{}", trace::DEFAULT_INPUTS),
        Some("trace") => cmd_trace(&args[1..]),
        Some("replay") => cmd_replay(&args[1..]),
        Some("idle") => cmd_idle(&args[1..]),
        Some("load") => cmd_load(&args[1..]),
        Some("sink") => cmd_sink(&args[1..]),
        _ => die(
            "usage: bench-client inputs | trace ... | replay ... | idle ... | load ... | sink ... (see the source's header)",
        ),
    }
}
