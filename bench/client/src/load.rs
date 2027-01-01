//! A closed loop over connections that are all open before it begins. Each sends a request over
//! HTTP/1.1, or a message over a WebSocket, and waits for its answer, one after the other.
//!
//! Prints `BENCH_LOAD {json}`. With `wait` it says `BENCH_LOAD_READY` once every connection is open
//! and has had an answer, and starts when a line arrives on its standard input, so what surrounds it
//! can measure the loop without the opening.
//!
//! Every echo is compared with what was sent, whose first bytes count the connection's messages, so
//! an answer to another one is no answer. A response over HTTP/1.1 must have the size that was
//! asked for. A server may close a connection after a response: the client opens another.

use std::net::SocketAddr;
use std::sync::{Arc, Barrier};
use std::time::{Duration, Instant};

use boring::ssl::SslConnector;
use hdrhistogram::Histogram;
use serde_json::{Value, json};
use tokio::io::AsyncWriteExt;
use tokio::sync::Semaphore;

use crate::h1;
use crate::replay::tls_connector;
use crate::sys;
use crate::trace::Protocol;
use crate::ws::{Failure, Tls, WebSocket, connect};

#[derive(Clone, Copy, Debug)]
pub enum Kind {
    Http1,
    WebSocket,
}

impl Kind {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "h1" => Ok(Self::Http1),
            "ws" => Ok(Self::WebSocket),
            _ => Err(format!("unknown protocol {s:?}: h1 or ws")),
        }
    }
}

pub struct Config {
    pub target: SocketAddr,
    pub kind: Kind,
    pub sni: String,
    pub path: String,
    pub connections: usize,
    /// How many each thread opens at once.
    pub concurrency: usize,
    /// The bytes of a message, or of a response.
    pub bytes: usize,
    pub duration: Duration,
    pub cpus: Vec<usize>,
    pub threads: usize,
    pub timeout: Duration,
    pub wait: bool,
}

struct Http1 {
    io: Tls,
    request: Vec<u8>,
    read: Vec<u8>,
}

enum Connection {
    Http1(Http1),
    WebSocket(WebSocket, Vec<u8>),
}

struct Answer {
    right: bool,
    /// Whether the server closes the connection after it.
    last: bool,
}

impl Connection {
    /// Opens a connection and gets a first answer on it, so no server waits for one that says nothing.
    async fn open(cfg: &Config, tls: &SslConnector) -> Result<Self, Failure> {
        let mut opened = match cfg.kind {
            Kind::Http1 => {
                let host = format!("{}:{}", cfg.sni, cfg.target.port());
                let request = format!("GET {} HTTP/1.1\r\nHost: {host}\r\n\r\n", cfg.path);
                Self::Http1(Http1 {
                    io: connect(cfg.target, tls, &cfg.sni).await?,
                    request: request.into_bytes(),
                    read: Vec::new(),
                })
            }
            Kind::WebSocket => {
                let ws = WebSocket::open(cfg.target, tls, &cfg.sni, &cfg.path).await?;
                Self::WebSocket(ws, vec![b'x'; cfg.bytes])
            }
        };
        match opened.ask(0, cfg.bytes).await? {
            Answer {
                right: true,
                last: false,
            } => Ok(opened),
            _ => Err("bad first answer"),
        }
    }

    async fn open_in_time(cfg: &Config, tls: &SslConnector) -> Result<Self, Failure> {
        tokio::time::timeout(cfg.timeout, Self::open(cfg, tls))
            .await
            .unwrap_or(Err("timeout"))
    }

    async fn ask(&mut self, count: u64, bytes: usize) -> Result<Answer, Failure> {
        match self {
            Self::Http1(Http1 { io, request, read }) => {
                io.write_all(request).await.map_err(|_| "closed")?;
                let got = h1::response(io, read, &mut None)
                    .await
                    .map_err(|_| "bad answer")?;
                Ok(Answer {
                    right: got.status == 200 && got.body == bytes as u64,
                    last: got.close,
                })
            }
            Self::WebSocket(ws, message) => {
                let n = message.len().min(8);
                message[..n].copy_from_slice(&count.to_le_bytes()[..n]);
                let right = ws.echo(message).await?;
                Ok(Answer { right, last: false })
            }
        }
    }
}

struct Tally {
    answered: u64,
    wrong: u64,
    connect_errors: u64,
    errors: u64,
    reopened: u64,
    /// In nanoseconds.
    latency: Histogram<u64>,
}

impl Tally {
    fn new() -> Self {
        Self {
            answered: 0,
            wrong: 0,
            connect_errors: 0,
            errors: 0,
            reopened: 0,
            latency: Histogram::new_with_bounds(100, 60_000_000_000, 3).expect("histogram"),
        }
    }

    fn add(&mut self, one: Self) {
        self.answered += one.answered;
        self.wrong += one.wrong;
        self.connect_errors += one.connect_errors;
        self.errors += one.errors;
        self.reopened += one.reopened;
        self.latency.add(one.latency).expect("same bounds");
    }
}

/// Asks one time after the other until the end of the window. `tally` is the thread's.
async fn converse(
    mut connection: Connection,
    cfg: Arc<Config>,
    tls: SslConnector,
    start: Instant,
    tally: std::rc::Rc<std::cell::RefCell<Tally>>,
) {
    let end = start + cfg.duration;
    let mut sent = Instant::now();
    for count in 1u64.. {
        let asked = tokio::time::timeout(cfg.timeout, connection.ask(count, cfg.bytes));
        let Ok(Ok(answer)) = asked.await else {
            tally.borrow_mut().errors += 1;
            return;
        };
        let now = Instant::now();
        if now >= end {
            return;
        }
        {
            let mut tally = tally.borrow_mut();
            tally.answered += u64::from(answer.right);
            tally.wrong += u64::from(!answer.right);
            tally
                .latency
                .saturating_record((now - sent).as_nanos() as u64);
        }
        sent = now;
        if answer.last {
            let Ok(next) = Connection::open_in_time(&cfg, &tls).await else {
                tally.borrow_mut().connect_errors += 1;
                return;
            };
            connection = next;
            tally.borrow_mut().reopened += 1;
            sent = Instant::now();
        }
    }
}

/// Where the threads and the one that started them meet: all connections open, then go.
struct Gate {
    open: Barrier,
    go: Barrier,
}

fn run_thread(cfg: Arc<Config>, index: usize, gate: Arc<Gate>) -> Tally {
    if let Some(&cpu) = cfg.cpus.get(index) {
        sys::pin(cpu).expect("pin to CPU");
    }
    let mine = cfg.connections / cfg.threads + usize::from(index < cfg.connections % cfg.threads);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let local = tokio::task::LocalSet::new();
    let total = std::rc::Rc::new(std::cell::RefCell::new(Tally::new()));
    let tallied = total.clone();
    local.block_on(&rt, async move {
        let tls = tls_connector(Protocol::H1);
        let few = Arc::new(Semaphore::new(cfg.concurrency));
        let mut opening = tokio::task::JoinSet::new();
        for _ in 0..mine {
            let (cfg, tls, few) = (cfg.clone(), tls.clone(), few.clone());
            opening.spawn_local(async move {
                let _one = few.acquire().await.expect("semaphore");
                Connection::open_in_time(&cfg, &tls).await
            });
        }
        let mut open = Vec::with_capacity(mine);
        while let Some(opened) = opening.join_next().await {
            match opened.expect("task") {
                Ok(connection) => open.push(connection),
                Err(why) => {
                    let mut total = total.borrow_mut();
                    if total.connect_errors == 0 {
                        eprintln!("bench-client: a connection did not open: {why}");
                    }
                    total.connect_errors += 1;
                }
            }
        }
        gate.open.wait();
        gate.go.wait();
        let start = Instant::now();
        let mut talks = tokio::task::JoinSet::new();
        for connection in open {
            let talk = converse(connection, cfg.clone(), tls.clone(), start, total.clone());
            talks.spawn_local(talk);
        }
        while let Some(talk) = talks.join_next().await {
            talk.expect("task");
        }
    });
    drop(local);
    std::rc::Rc::into_inner(tallied)
        .expect("the loop has ended")
        .into_inner()
}

pub fn run(cfg: Config) -> Value {
    sys::raise_open_files();
    let gate = Arc::new(Gate {
        open: Barrier::new(cfg.threads + 1),
        go: Barrier::new(cfg.threads + 1),
    });
    let cfg = Arc::new(cfg);
    let threads: Vec<_> = (0..cfg.threads)
        .map(|i| {
            let (cfg, gate) = (cfg.clone(), gate.clone());
            std::thread::spawn(move || run_thread(cfg, i, gate))
        })
        .collect();
    gate.open.wait();
    if cfg.wait {
        println!("BENCH_LOAD_READY");
        std::io::stdin()
            .read_line(&mut String::new())
            .expect("a line on stdin");
    }
    gate.go.wait();
    let mut total = Tally::new();
    for thread in threads {
        total.add(thread.join().expect("thread"));
    }
    let ms = |ns: f64| ns / 1e6;
    let at = |q| ms(total.latency.value_at_quantile(q) as f64);
    json!({
        "answered": total.answered,
        "duration_s": cfg.duration.as_secs_f64(),
        "body_bytes": total.answered * cfg.bytes as u64,
        "wrong": total.wrong,
        "connect_errors": total.connect_errors,
        "errors": total.errors,
        "reopened": total.reopened,
        "p50_ms": at(0.5),
        "p99_ms": at(0.99),
        "p999_ms": at(0.999),
        "max_ms": ms(total.latency.max() as f64),
        "mean_ms": ms(total.latency.mean()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// A server over TLS that answers each request with 16 bytes and closes every connection after
    /// `each` answers.
    fn server(each: usize) -> (SocketAddr, Arc<AtomicUsize>) {
        use boring::ssl::{SslAcceptor, SslFiletype, SslMethod};
        static SERVERS: AtomicUsize = AtomicUsize::new(0);
        let nth = SERVERS.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("bench-client-load-{}-{nth}", std::process::id()));
        let (cert, key) = crate::h3::tests::certificate(&dir);
        let mut tls = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
        tls.set_certificate_chain_file(&cert).unwrap();
        tls.set_private_key_file(&key, SslFiletype::PEM).unwrap();
        let tls = tls.build();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let opened = Arc::new(AtomicUsize::new(0));
        let count = opened.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let tls = tls.clone();
                count.fetch_add(1, Ordering::Relaxed);
                std::thread::spawn(move || {
                    let mut io = tls.accept(stream.unwrap()).unwrap();
                    let mut request = [0; 1024];
                    for nth in 1..=each {
                        if io.read(&mut request).unwrap_or(0) == 0 {
                            return;
                        }
                        let last = if nth == each {
                            "Connection: close\r\n"
                        } else {
                            ""
                        };
                        let answer = format!(
                            "HTTP/1.1 200 OK\r\n{last}Content-Length: 16\r\n\r\n{}",
                            "x".repeat(16)
                        );
                        io.write_all(answer.as_bytes()).unwrap();
                    }
                    let _ = io.shutdown();
                });
            }
        });
        (address, opened)
    }

    fn load(target: SocketAddr, bytes: usize) -> Value {
        run(Config {
            target,
            kind: Kind::Http1,
            sni: "localhost".into(),
            path: "/bytes/16".into(),
            connections: 5,
            concurrency: 2,
            bytes,
            duration: Duration::from_millis(200),
            cpus: vec![],
            threads: 2,
            timeout: Duration::from_secs(5),
            wait: false,
        })
    }

    #[test]
    fn every_connection_is_opened_once_and_asks_again_and_again() {
        let (target, opened) = server(usize::MAX);
        let got = load(target, 16);
        assert!(got["answered"].as_u64().unwrap() > 5, "{got}");
        for none in ["wrong", "connect_errors", "errors", "reopened"] {
            assert_eq!(got[none], 0, "{none} of {got}");
        }
        assert_eq!(opened.load(Ordering::Relaxed), 5);
    }

    #[test]
    fn a_connection_the_server_closes_is_opened_again() {
        let (target, opened) = server(3);
        let got = load(target, 16);
        assert_eq!(
            (&got["errors"], &got["connect_errors"]),
            (&json!(0), &json!(0)),
            "{got}"
        );
        let reopened = got["reopened"].as_u64().unwrap();
        assert!(reopened > 0, "{got}");
        assert!(opened.load(Ordering::Relaxed) as u64 >= 5 + reopened);
    }

    #[test]
    fn a_response_of_another_size_opens_nothing() {
        let (target, _) = server(usize::MAX);
        assert_eq!(load(target, 17)["connect_errors"], 5);
    }
}
