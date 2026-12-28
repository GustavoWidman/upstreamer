//! A reload that finds another program file at the path the proxy was started from hands the
//! listening sockets over to a process of that file: observed through the `NOTIFY_SOCKET`
//! protocol, the two processes, and what clients get over HTTP/1.1, HTTP/2 and HTTP/3 while it
//! happens. A reload is asked for by SIGHUP, or by `upstreamer reload`, which exits with what
//! came of it.

#![cfg(any(target_os = "linux", target_os = "epitaph"))]

mod support;

use serde_json::{Value, json};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};
use support::auth::{hash, login};
use support::clients::{self, H2, H3, Reply, reserve_udp};
use support::{Client, Origin, PATIENCE, Proxy, Reserved, ok};

const HOST: &str = "upgraded.test";

/// The program file a proxy is started from, in a directory of its own, so that another file
/// can take its place.
struct Program {
    path: PathBuf,
    _dir: tempfile::TempDir,
}

impl Program {
    fn install() -> Program {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("upstreamer");
        std::fs::copy(env!("CARGO_BIN_EXE_upstreamer"), &path).unwrap();
        settle(&path);
        Program { path, _dir: dir }
    }

    /// Puts another copy of the program at the path: a different file with the same content.
    fn replace(&self) {
        let next = self.path.with_extension("next");
        std::fs::copy(env!("CARGO_BIN_EXE_upstreamer"), &next).unwrap();
        settle(&next);
        std::fs::rename(next, &self.path).unwrap();
    }

    /// Puts a file with `content` and `mode` at the path.
    fn replace_with(&self, content: &str, mode: u32) {
        let next = self.path.with_extension("next");
        std::fs::write(&next, content).unwrap();
        std::fs::set_permissions(&next, std::fs::Permissions::from_mode(mode)).unwrap();
        settle(&next);
        std::fs::rename(next, &self.path).unwrap();
    }
}

/// Waits until the file this process just wrote at `path` can be executed. The kernel refuses
/// to run a file that is open for writing, and a child another test forked while the file was
/// written holds it open until that child runs its own program.
fn settle(path: &std::path::Path) {
    let deadline = Instant::now() + PATIENCE;
    loop {
        let run = std::process::Command::new(path)
            .arg("--help")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
        match run {
            Err(e) if e.raw_os_error() == Some(libc::ETXTBSY) => {
                assert!(Instant::now() < deadline, "{} stays busy", path.display());
                std::thread::sleep(Duration::from_millis(5));
            }
            _ => return,
        }
    }
}

/// A cleartext site for every host on the proxy's own port and a TLS site for [`HOST`] on
/// `tls` (TCP and QUIC), both made of `routes`.
fn sites(dir: &tempfile::TempDir, tls: SocketAddr, routes: Value) -> Value {
    json!([
        { "name": "plain", "hosts": ["*"], "routes": routes.clone() },
        {
            "name": "tls",
            "hosts": [HOST],
            "listen": [tls],
            "tls": {
                "cert": dir.path().join("c"),
                "key": dir.path().join("k"),
                "redirectHttp": false,
                "http3": true,
            },
            "routes": routes,
        },
    ])
}

/// `/local` answers `/local <generation>` from the proxy; every other path is proxied to
/// `origin`.
fn routes(origin: &Origin, generation: u64) -> Value {
    json!([
        { "when": { "path": "/local" }, "respond": { "body": format!("/local {generation}") } },
        { "proxy": origin.url() },
    ])
}

/// An origin that answers every request with its path.
fn echo_origin() -> Origin {
    Origin::answering(|request| ok(request.line().split(' ').nth(1).unwrap_or_default()))
}

/// Whether process `pid` runs: one that exited and awaits its parent does not.
fn runs(pid: u32) -> bool {
    std::fs::read_to_string(format!("/proc/{pid}/stat"))
        .is_ok_and(|stat| !stat.rsplit(')').next().unwrap_or("").starts_with(" Z"))
}

/// The program file process `pid` runs.
fn program_of(pid: u32) -> PathBuf {
    std::fs::read_link(format!("/proc/{pid}/exe")).unwrap()
}

/// Whether process `pid` reads a UDP socket bound to `port`: one is registered with an epoll
/// instance of the process. `/proc/net/udp` gives the sockets of the port by inode, and the
/// `fdinfo` of an epoll descriptor lists what it watches the same way.
fn reads_udp(pid: u32, port: u16) -> bool {
    let sockets = std::fs::read_to_string("/proc/net/udp").unwrap();
    let inodes: Vec<&str> = sockets
        .lines()
        .map(|line| line.split_whitespace().collect::<Vec<_>>())
        .filter(|fields| fields.len() > 9 && fields[1].ends_with(&format!(":{port:04X}")))
        .map(|fields| fields[9])
        .collect();
    assert!(
        !inodes.is_empty(),
        "a UDP socket on port {port}:\n{sockets}"
    );
    let Ok(descriptors) = std::fs::read_dir(format!("/proc/{pid}/fdinfo")) else {
        return false;
    };
    // `tfd:        5 events:       1d data: ffffffffffffffff  pos:0 ino:61af sdev:7`
    let watched = |info: String| -> Vec<String> {
        let targets = info.lines().filter(|line| line.starts_with("tfd:"));
        let inodes = targets.filter_map(|line| line.split("ino:").nth(1)?.split(' ').next());
        inodes
            .filter_map(|inode| u64::from_str_radix(inode, 16).ok())
            .map(|inode| inode.to_string())
            .collect()
    };
    descriptors
        .filter_map(|entry| std::fs::read_to_string(entry.ok()?.path()).ok())
        .flat_map(watched)
        .any(|inode| inodes.contains(&inode.as_str()))
}

/// Reads the notifications of a handover that succeeds; returns the successor's process id.
fn handed_over(proxy: &Proxy) -> u32 {
    let reloading = proxy.notification();
    assert!(
        reloading.starts_with("RELOADING=1\nMONOTONIC_USEC="),
        "{reloading}"
    );
    let moved = proxy.notification();
    let pid: u32 = moved
        .strip_prefix("MAINPID=")
        .and_then(|rest| rest.strip_suffix("\nREADY=1"))
        .unwrap_or_else(|| panic!("the main process moves and the reload ends: {moved:?}"))
        .parse()
        .unwrap();
    assert_eq!(
        proxy.notification(),
        "STATUS=serving generation 1",
        "the successor reports its status once it is the main process, and no second READY=1: \
         the service manager would take that for the end of a reload it has not asked for yet"
    );
    pid
}

/// What `upstreamer reload` came to.
struct Asked {
    code: Option<i32>,
    stdout: String,
    stderr: String,
    took: Duration,
}

/// Runs `upstreamer reload` on the proxy's reload socket until it exits. The command is the
/// program the tests are built with, whatever file is at the proxy's start path: a program
/// that cannot serve may still be able to ask.
fn ask(proxy: &Proxy) -> Asked {
    ask_at(&proxy.reload_socket)
}

fn ask_at(reload_socket: &std::path::Path) -> Asked {
    let started = Instant::now();
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_upstreamer"))
        .arg("reload")
        .arg("--reload-socket")
        .arg(reload_socket)
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    Asked {
        code: out.status.code(),
        stdout: String::from_utf8(out.stdout).unwrap(),
        stderr: String::from_utf8(out.stderr).unwrap(),
        took: started.elapsed(),
    }
}

/// Asks for a reload that must fail: the command exits 1 with the reason on stderr, after the
/// proxy ended the reload towards the service manager with the same reason in its status.
/// Returns the reason.
fn ask_refused(proxy: &Proxy) -> String {
    let asked = ask(proxy);
    let reloading = proxy.notification();
    assert!(reloading.starts_with("RELOADING=1"), "{reloading}");
    let ended = proxy.notification();
    let status = ended
        .strip_prefix("READY=1\nSTATUS=")
        .unwrap_or_else(|| panic!("the reload ends with a status: {ended:?}"));
    assert_eq!(
        (asked.code, asked.stdout.as_str(), asked.stderr.as_str()),
        (Some(1), "", format!("upstreamer: {status}\n").as_str()),
        "the command fails with the reason the status has"
    );
    status
        .strip_prefix("reload failed, ")
        .unwrap_or_else(|| panic!("a failed reload says so: {status:?}"))
        .to_owned()
}

/// Stops the successor (the process group gets the signal) and waits until it is gone.
fn stop_successor(proxy: &Proxy, pid: u32) {
    proxy.signal(libc::SIGTERM);
    support::eventually("the successor exits", || !runs(pid));
}

#[derive(Clone, Default)]
struct Gate(Arc<(Mutex<bool>, Condvar)>);

impl Gate {
    fn open(&self) {
        *self.0.0.lock().unwrap() = true;
        self.0.1.notify_all();
    }
    fn wait(&self, limit: Duration) -> bool {
        let (open, cv) = &*self.0;
        let guard = cv
            .wait_timeout_while(open.lock().unwrap(), limit, |open| !*open)
            .unwrap();
        *guard.0
    }
}

/// An origin whose `/slow` answers once `release` opens, after counting the request in
/// `reached`; every other path answers at once with the path.
fn slow_origin(reached: Arc<AtomicUsize>, release: Gate) -> Origin {
    Origin::answering(move |request| {
        let target = request
            .line()
            .split(' ')
            .nth(1)
            .unwrap_or_default()
            .to_owned();
        if target.starts_with("/slow") {
            reached.fetch_add(1, Ordering::SeqCst);
            if !release.wait(PATIENCE) {
                return Vec::new();
            }
            return ok("finished");
        }
        ok(&target)
    })
}

fn multi_thread_runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
}

/// One `GET` on a cleartext HTTP/1.1 connection. Returns the reply and whether the server
/// said it closes the connection.
fn h1_exchange(conn: &mut TcpStream, path: &str, close: bool) -> Result<(Reply, bool), String> {
    let close = if close { "Connection: close\r\n" } else { "" };
    let request = format!("GET {path} HTTP/1.1\r\nHost: plain\r\n{close}\r\n");
    conn.write_all(request.as_bytes())
        .map_err(|e| format!("write: {e}"))?;
    let mut raw = Vec::new();
    let mut chunk = [0u8; 4096];
    let end = loop {
        if let Some(at) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break at + 4;
        }
        match conn.read(&mut chunk).map_err(|e| format!("read: {e}"))? {
            0 => return Err(format!("closed after {} bytes of a response", raw.len())),
            n => raw.extend_from_slice(&chunk[..n]),
        }
    };
    let head = String::from_utf8_lossy(&raw[..end]).into_owned();
    let status = head
        .split(' ')
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| format!("not a status line: {head}"))?;
    let length: usize = support::header(&head, "content-length")
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| format!("no Content-Length: {head}"))?;
    let mut body = raw.split_off(end);
    while body.len() < length {
        match conn.read(&mut chunk).map_err(|e| format!("read: {e}"))? {
            0 => return Err("closed inside a body".to_owned()),
            n => body.extend_from_slice(&chunk[..n]),
        }
    }
    let closes = support::header(&head, "connection").is_some_and(|v| v == "close");
    Ok((Reply { status, body }, closes))
}

fn h1_connect(addr: SocketAddr) -> Result<TcpStream, String> {
    let conn = TcpStream::connect(addr).map_err(|e| format!("connect: {e}"))?;
    conn.set_read_timeout(Some(PATIENCE)).unwrap();
    conn.set_nodelay(true).unwrap();
    Ok(conn)
}

/// What one kind of client saw: requests answered, requests a GOAWAY left unprocessed, and
/// every request that failed.
#[derive(Default)]
struct Tally {
    ok: AtomicUsize,
    refused: AtomicUsize,
    failed: Mutex<Vec<String>>,
}

/// A stream that a graceful GOAWAY left above its last stream id: the server never
/// processed it, and the client may send it again (RFC 9113 8.7). Rust's `h2` reports it
/// instead of retrying it, which browsers, curl, Go and httpx do.
fn refused(e: &h2::Error) -> bool {
    e.is_go_away() && e.is_remote() && e.reason() == Some(h2::Reason::NO_ERROR)
}

impl Tally {
    fn record_h2(&self, outcome: Result<Reply, h2::Error>) {
        match outcome {
            Err(e) if refused(&e) => {
                self.refused.fetch_add(1, Ordering::Relaxed);
            }
            outcome => self.record(outcome.map_err(|e| e.to_string())),
        }
    }

    fn record(&self, outcome: Result<Reply, String>) {
        match outcome {
            Ok(reply) if reply.status == 200 && reply.text().starts_with('/') => {
                self.ok.fetch_add(1, Ordering::Relaxed);
            }
            Ok(reply) => {
                let failure = format!("{} {}", reply.status, reply.text());
                self.failed.lock().unwrap().push(failure);
            }
            Err(e) => self.failed.lock().unwrap().push(e),
        }
    }
}

/// The kinds of clients a [`Load`] runs, in the order of its tallies.
const KINDS: [&str; 7] = [
    "h1 keep-alive",
    "h1 new connection",
    "h1 TLS new connection",
    "h2 streams",
    "h2 new connection",
    "h3 streams",
    "h3 new connection",
];
/// The kinds over TCP: no request of theirs may fail.
const TCP_KINDS: std::ops::Range<usize> = 0..5;

/// Clients of every kind that send requests one after another until stopped. A client on a
/// kept connection follows what the server says about it: `Connection: close` and GOAWAY end
/// the connection, and its next request goes on a new one. No client sends a request again;
/// an HTTP/2 request a GOAWAY left unprocessed is counted apart (see [`refused`]).
struct Load {
    stop: Arc<AtomicBool>,
    tallies: Arc<Vec<Tally>>,
    threads: Vec<std::thread::JoinHandle<()>>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
    runtime: tokio::runtime::Runtime,
}

impl Load {
    fn start(plain: SocketAddr, tls: SocketAddr) -> Load {
        let stop = Arc::new(AtomicBool::new(false));
        let tallies: Arc<Vec<Tally>> = Arc::new(KINDS.iter().map(|_| Tally::default()).collect());
        let path = |n: usize| {
            if n.is_multiple_of(2) {
                "/local"
            } else {
                "/proxied"
            }
        };
        let mut threads = Vec::new();
        for _ in 0..4 {
            let (stop, tallies) = (stop.clone(), tallies.clone());
            threads.push(std::thread::spawn(move || {
                let mut kept: Option<TcpStream> = None;
                let mut n = 0;
                while !stop.load(Ordering::Relaxed) {
                    n += 1;
                    let outcome =
                        kept.take()
                            .map_or_else(|| h1_connect(plain), Ok)
                            .and_then(|mut conn| {
                                let (reply, closes) = h1_exchange(&mut conn, path(n), false)?;
                                if !closes {
                                    kept = Some(conn);
                                }
                                Ok(reply)
                            });
                    tallies[0].record(outcome);
                }
            }));
        }
        {
            let (stop, tallies) = (stop.clone(), tallies.clone());
            threads.push(std::thread::spawn(move || {
                let mut n = 0;
                while !stop.load(Ordering::Relaxed) {
                    n += 1;
                    let outcome = h1_connect(plain)
                        .and_then(|mut conn| h1_exchange(&mut conn, path(n), true))
                        .map(|(reply, _)| reply);
                    tallies[1].record(outcome);
                }
            }));
        }
        {
            let (stop, tallies) = (stop.clone(), tallies.clone());
            threads.push(std::thread::spawn(move || {
                let mut n = 0;
                while !stop.load(Ordering::Relaxed) {
                    n += 1;
                    let outcome =
                        clients::h1_tls_get(tls, HOST, path(n)).map_err(|e| e.to_string());
                    tallies[2].record(outcome);
                }
            }));
        }

        let runtime = multi_thread_runtime();
        let mut tasks = Vec::new();
        for task in 0..4 {
            let (stop, tallies) = (stop.clone(), tallies.clone());
            tasks.push(runtime.spawn(async move {
                let mut kept: Option<H2> = None;
                let mut n = task;
                while !stop.load(Ordering::Relaxed) {
                    let mut conn = match kept.take() {
                        Some(conn) => conn,
                        None => match H2::connect(tls, HOST).await {
                            Ok(conn) => conn,
                            Err(e) => {
                                tallies[3].record(Err(format!("connect: {e}")));
                                continue;
                            }
                        },
                    };
                    // A connection that takes no new stream (the server sent GOAWAY) is
                    // replaced; the request was not sent on it.
                    if let Ok(response) = conn.start_get(path(n)).await {
                        n += 1;
                        tallies[3].record_h2(response.await);
                        kept = Some(conn);
                    }
                }
            }));
        }
        {
            let (stop, tallies) = (stop.clone(), tallies.clone());
            tasks.push(runtime.spawn(async move {
                let mut n = 0;
                while !stop.load(Ordering::Relaxed) {
                    n += 1;
                    match H2::connect(tls, HOST).await {
                        Ok(mut h2) => tallies[4].record_h2(h2.get(path(n)).await),
                        Err(e) => tallies[4].record(Err(format!("connect: {e}"))),
                    }
                }
            }));
        }
        for task in 0..4 {
            let (stop, tallies) = (stop.clone(), tallies.clone());
            tasks.push(runtime.spawn(async move {
                let mut kept: Option<H3> = None;
                let mut n = task;
                while !stop.load(Ordering::Relaxed) {
                    let mut conn = match kept.take() {
                        Some(conn) => conn,
                        None => match H3::connect(tls, HOST).await {
                            Ok(conn) => conn,
                            Err(e) => {
                                tallies[5].record(Err(format!("connect: {e}")));
                                continue;
                            }
                        },
                    };
                    n += 1;
                    let outcome = match conn.start_get(path(n)).await {
                        Ok(response) => response.await,
                        Err(e) => Err(e),
                    };
                    if outcome.is_ok() {
                        kept = Some(conn);
                    }
                    tallies[5].record(outcome);
                }
            }));
        }
        {
            let (stop, tallies) = (stop.clone(), tallies.clone());
            tasks.push(runtime.spawn(async move {
                let mut n = 0;
                while !stop.load(Ordering::Relaxed) {
                    n += 1;
                    let outcome = async {
                        let mut h3 = H3::connect(tls, HOST)
                            .await
                            .map_err(|e| format!("connect: {e}"))?;
                        h3.get(path(n)).await
                    };
                    let outcome = tokio::time::timeout(PATIENCE, outcome)
                        .await
                        .unwrap_or_else(|_| Err("no answer".to_owned()));
                    tallies[6].record(outcome);
                }
            }));
        }
        Load {
            stop,
            tallies,
            threads,
            tasks,
            runtime,
        }
    }

    /// Requests answered so far, per kind.
    fn answered(&self) -> Vec<usize> {
        let answered = self.tallies.iter().map(|t| t.ok.load(Ordering::Relaxed));
        answered.collect()
    }

    fn stop(mut self) -> Arc<Vec<Tally>> {
        self.stop.store(true, Ordering::Relaxed);
        for thread in std::mem::take(&mut self.threads) {
            thread.join().unwrap();
        }
        for task in std::mem::take(&mut self.tasks) {
            self.runtime.block_on(task).unwrap();
        }
        self.tallies.clone()
    }
}

/// Stops the clients of a test that fails while they run, before the runtime shuts down: a
/// client whose connect then fails at once would loop without yielding, and the runtime would
/// wait for it forever instead of letting the failure be reported.
impl Drop for Load {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

#[test]
fn a_replaced_program_takes_over_under_load_without_failing_a_request() {
    let origin = echo_origin();
    let program = Program::install();
    let dir = tempfile::tempdir().unwrap();
    let tls = reserve_udp();
    let top = json!({ "timeouts": { "shutdown": "4s" } });
    let mut proxy = Proxy::start_program(
        &program.path,
        sites(&dir, tls.addr, routes(&origin, 1)),
        top.clone(),
    );
    let old = proxy.pid();
    let mut idle = proxy.client();
    assert_eq!(idle.get("/local").text(), "/local 1");

    let load = Load::start(proxy.addr, tls.addr);
    support::eventually("every kind of client is answered", || {
        load.answered().iter().all(|&n| n >= 20)
    });

    program.replace();
    proxy.rewrite_with(sites(&dir, tls.addr, routes(&origin, 2)), top);
    proxy.signal(libc::SIGHUP);
    let new = handed_over(&proxy);
    let at_handover = load.answered();
    assert_ne!(new, old, "another process is the main one");
    assert!(runs(new));
    assert_eq!(
        program_of(new),
        program.path,
        "it runs the file at the path"
    );
    assert_ne!(program_of(old), program.path, "which the old one does not");

    let late = idle.get("/local");
    assert_eq!(
        (late.text().as_str(), late.header("connection")),
        ("/local 1", Some("close")),
        "a request on a connection kept from before is answered by the old process, which \
         then closes it"
    );
    assert!(idle.closed());
    let status = proxy.exit_within(PATIENCE).expect("the old process exits");
    assert!(status.success(), "{status}");

    support::eventually(
        "every kind of client is answered by the new process",
        || {
            let now = load.answered();
            now.iter()
                .zip(&at_handover)
                .all(|(now, then)| now >= &(then + 20))
        },
    );
    let tallies = load.stop();
    assert_eq!(proxy.client().get("/local").text(), "/local 2");
    for (kind, tally) in KINDS.iter().zip(tallies.iter()) {
        let failed = tally.failed.lock().unwrap();
        println!(
            "{kind}: {} answered, {} refused unprocessed, {} failed {:?}",
            tally.ok.load(Ordering::Relaxed),
            tally.refused.load(Ordering::Relaxed),
            failed.len(),
            &failed[..failed.len().min(3)]
        );
    }
    for kind in TCP_KINDS {
        let failed = tallies[kind].failed.lock().unwrap();
        assert!(failed.is_empty(), "{}: {failed:?}", KINDS[kind]);
    }
    stop_successor(&proxy, new);
}

#[test]
fn requests_in_flight_finish_on_the_old_process_while_the_new_one_serves() {
    let reached = Arc::new(AtomicUsize::new(0));
    let release = Gate::default();
    let origin = slow_origin(reached.clone(), release.clone());
    let program = Program::install();
    let dir = tempfile::tempdir().unwrap();
    let tls = reserve_udp();
    let top = json!({ "timeouts": { "shutdown": "15s" } });
    let mut proxy = Proxy::start_program(
        &program.path,
        sites(&dir, tls.addr, json!([{ "proxy": origin.url() }])),
        top,
    );
    let (plain, tls) = (proxy.addr, tls.addr);
    let rt = multi_thread_runtime();

    let h1_plain = std::thread::spawn(move || {
        let mut conn = h1_connect(plain)?;
        h1_exchange(&mut conn, "/slow", false).map(|(reply, _)| reply)
    });
    let h1_tls = std::thread::spawn(move || {
        clients::h1_tls_get(tls, HOST, "/slow").map_err(|e| e.to_string())
    });
    let h2 = rt.spawn(async move {
        let mut h2 = H2::connect(tls, HOST).await.map_err(|e| e.to_string())?;
        h2.get("/slow").await.map_err(|e| e.to_string())
    });
    let h3 = rt.spawn(async move {
        let mut h3 = H3::connect(tls, HOST).await?;
        h3.get("/slow").await
    });
    support::eventually("every slow request reached the origin", || {
        reached.load(Ordering::SeqCst) == 4
    });

    program.replace();
    proxy.signal(libc::SIGHUP);
    let new = handed_over(&proxy);
    assert_ne!(new, proxy.pid());

    let (reply, _) = h1_exchange(&mut h1_connect(plain).unwrap(), "/fast", true).unwrap();
    assert_eq!((reply.status, reply.text().as_str()), (200, "/fast"));
    let reply = clients::h1_tls_get(tls, HOST, "/fast").unwrap();
    assert_eq!((reply.status, reply.text().as_str()), (200, "/fast"));
    let reply = rt
        .block_on(async {
            H2::connect(tls, HOST)
                .await?
                .get("/fast")
                .await
                .map_err(std::io::Error::other)
        })
        .unwrap();
    assert_eq!((reply.status, reply.text().as_str()), (200, "/fast"));
    assert!(
        proxy.exit_within(Duration::ZERO).is_none(),
        "the old process waits for its requests in flight"
    );

    // The old process reads the UDP sockets while it has a QUIC connection, so a handshake
    // begun now is answered once it lets go.
    assert!(
        reads_udp(proxy.pid(), tls.port()) && !reads_udp(new, tls.port()),
        "a datagram has one reader: the process whose QUIC connections it may belong to"
    );
    let asked = Instant::now();
    let h3_new = rt.spawn(async move {
        let mut h3 = H3::connect(tls, HOST).await?;
        h3.get("/fast").await
    });
    std::thread::sleep(Duration::from_millis(300));
    assert!(
        !h3_new.is_finished(),
        "no process answers a new QUIC connection while the old one has one open"
    );

    release.open();
    let outcomes = [
        h1_plain.join().unwrap(),
        h1_tls.join().unwrap(),
        rt.block_on(h2).unwrap(),
        rt.block_on(h3).unwrap(),
    ];
    for (protocol, outcome) in ["h1", "h1 over TLS", "h2", "h3"].iter().zip(outcomes) {
        let reply = outcome.unwrap_or_else(|e| panic!("{protocol}: {e}"));
        assert_eq!(
            (reply.status, reply.text().as_str()),
            (200, "finished"),
            "{protocol}"
        );
    }
    let reply = rt
        .block_on(h3_new)
        .unwrap()
        .expect("the handshake begun during the handover completes on the new process");
    assert_eq!((reply.status, reply.text().as_str()), (200, "/fast"));
    println!(
        "a QUIC connection begun while the old process still had one was answered after {:?}",
        asked.elapsed()
    );
    let status = proxy.exit_within(PATIENCE).expect("the old process exits");
    assert!(status.success(), "{status}");
    assert!(
        reads_udp(new, tls.port()),
        "the new process took the UDP sockets"
    );
    stop_successor(&proxy, new);
}

/// The old process ends once the login that it hashes has its answer, and the new one, which
/// remembers nobody, has threads of its own.
#[test]
fn a_login_is_answered_by_the_process_that_hashes_it() {
    let program = Program::install();
    let dir = tempfile::tempdir().unwrap();
    let tls = reserve_udp();
    let users = json!({ "users": { "alice": hash(14, "a") } });
    let mut proxy = Proxy::start_program(
        &program.path,
        sites(
            &dir,
            tls.addr,
            json!([{ "basicAuth": users }, { "respond": { "body": "in" } }]),
        ),
        json!({ "timeouts": { "shutdown": "15s" } }),
    );
    let request = |lines: &str| format!("GET / HTTP/1.1\r\nHost: x\r\n{lines}\r\n\r\n");
    let mut old = proxy.client();
    let alice = request(&login("alice", "a"));
    old.send(alice.as_bytes()).unwrap();
    std::thread::sleep(Duration::from_millis(100));

    program.replace();
    proxy.signal(libc::SIGHUP);
    let new = handed_over(&proxy);
    assert_eq!(proxy.client().roundtrip(&request("X-A: b")).status, 401);
    assert_eq!(proxy.client().roundtrip(&alice).text(), "in");
    assert_eq!(old.response(false).unwrap().text(), "in");
    drop(old);
    let status = proxy.exit_within(PATIENCE).expect("the old process exits");
    assert!(status.success(), "{status}");
    stop_successor(&proxy, new);
}

/// An origin of pages that stay fresh, which can go down. It holds a POST until `release` opens.
struct Pages {
    origin: Origin,
    down: Arc<AtomicBool>,
    posted: Arc<AtomicUsize>,
    release: Gate,
}

impl Pages {
    /// More than the sockets between two processes take.
    const LARGE: usize = 30_000_000;

    fn start() -> Pages {
        let (down, posted) = (Arc::<AtomicBool>::default(), Arc::<AtomicUsize>::default());
        let release = Gate::default();
        let large = support::payload(Self::LARGE);
        let origin = Origin::answering({
            let (down, posted, release) = (down.clone(), posted.clone(), release.clone());
            move |request| {
                let body: &[u8] = match request.line() {
                    line if line.starts_with("POST") => {
                        posted.fetch_add(1, Ordering::SeqCst);
                        release.wait(PATIENCE);
                        b"done"
                    }
                    _ if down.load(Ordering::SeqCst) => {
                        return b"HTTP/1.1 503 Down\r\nContent-Length: 0\r\n\r\n".to_vec();
                    }
                    line if line.contains("/large") => &large,
                    _ => b"page",
                };
                let head = format!(
                    "HTTP/1.1 200 OK\r\nCache-Control: max-age=600\r\nContent-Length: {}\r\n\r\n",
                    body.len()
                );
                [head.as_bytes(), body].concat()
            }
        });
        Pages {
            origin,
            down,
            posted,
            release,
        }
    }

    fn sites(&self) -> Value {
        support::site(json!([{ "proxy": { "to": self.origin.url(), "cache": true } }]))
    }

    fn top(size: &str) -> Value {
        json!({ "timeouts": { "shutdown": "15s" }, "cache": { "size": size } })
    }

    fn proxy(&self, program: &Program) -> Proxy {
        Proxy::start_program(&program.path, self.sites(), Self::top("512MiB"))
    }

    /// Sends a POST, which stays at the origin.
    fn post(&self, proxy: &Proxy, path: &str) -> Client {
        let mut client = proxy.client();
        let post = format!("POST {path} HTTP/1.1\r\nHost: test\r\nContent-Length: 0\r\n\r\n");
        client.send(post.as_bytes()).unwrap();
        support::eventually("the POST reached the origin", || {
            self.posted.load(Ordering::SeqCst) == 1
        });
        client
    }
}

fn is_hit(proxy: &Proxy, path: &str) -> bool {
    proxy.client().get(path).header("age").is_some()
}

fn upgrade(program: &Program, proxy: &Proxy) -> u32 {
    program.replace();
    proxy.signal(libc::SIGHUP);
    handed_over(proxy)
}

/// The names of the threads of process `pid`.
fn threads(pid: u32) -> Vec<String> {
    let tasks = std::fs::read_dir(format!("/proc/{pid}/task")).unwrap();
    let name = |task: std::io::Result<std::fs::DirEntry>| {
        std::fs::read_to_string(task.unwrap().path().join("comm")).unwrap_or_default()
    };
    tasks.map(|task| name(task).trim().to_owned()).collect()
}

/// The new process serves what the old one had stored while the origin is down, without what the
/// last requests of the old one change, and a client that is slow to read there gets its response
/// whole. A process whose cache is smaller takes what fits.
#[test]
fn a_cache_in_memory_goes_from_process_to_process() {
    let (pages, program) = (Pages::start(), Program::install());
    let mut proxy = pages.proxy(&program);
    for path in ["/changed", "/kept", "/large"] {
        support::eventually("it is stored", || is_hit(&proxy, path));
    }
    let mut reader = proxy.client();
    reader
        .send(b"GET /large HTTP/1.1\r\nHost: test\r\n\r\n")
        .unwrap();
    let head = reader.head().unwrap();
    assert!(support::header(&head, "age").is_some(), "{head}");
    let mut writer = pages.post(&proxy, "/changed");
    pages.down.store(true, Ordering::SeqCst);

    let second = upgrade(&program, &proxy);
    for path in ["/changed", "/kept", "/large"] {
        support::eventually("it arrives", || is_hit(&proxy, path));
    }
    assert!(proxy.client().get("/large").body == support::payload(Pages::LARGE));
    support::eventually("the old process has no cache", || {
        !threads(proxy.pid()).contains(&"cache".to_owned())
    });
    pages.release.open();
    assert_eq!(writer.response(false).unwrap().text(), "done");
    support::eventually("the change is heard", || !is_hit(&proxy, "/changed"));
    assert!(is_hit(&proxy, "/kept"));
    assert!(reader.bytes(Pages::LARGE) == support::payload(Pages::LARGE));
    drop((reader, writer));
    let status = proxy.exit_within(PATIENCE).expect("the old process exits");
    assert!(status.success(), "{status}");
    support::eventually("its end is heard", || {
        !threads(second).contains(&"cache-receive".to_owned())
    });
    assert!(is_hit(&proxy, "/kept") && is_hit(&proxy, "/large"));

    proxy.rewrite_with(pages.sites(), Pages::top("16MiB"));
    let third = upgrade(&program, &proxy);
    support::eventually("the process before is gone", || !runs(second));
    assert!(is_hit(&proxy, "/kept"));
    assert!(!is_hit(&proxy, "/large"));
    stop_successor(&proxy, third);
}

/// The range of `file` that the request asks for. Its name is what tells it from another.
fn ranged(request: &support::Request, name: &str, file: &[u8]) -> Vec<u8> {
    let (first, last) = range(request);
    let (last, len) = (last.min(file.len() - 1), file.len());
    let part = &file[first..=last];
    let head = format!(
        "HTTP/1.1 206 Partial Content\r\nCache-Control: max-age=600\r\nETag: \"{name}\"\r\n\
         Content-Range: bytes {first}-{last}/{len}\r\nContent-Length: {}\r\n\r\n",
        part.len()
    );
    [head.as_bytes(), part].concat()
}

/// The first and the last byte that the request asks for.
fn range(request: &support::Request) -> (usize, usize) {
    let range = request.header("range").expect("a range");
    let (first, last) = range["bytes=".len()..].split_once('-').unwrap();
    (first.parse().unwrap(), last.parse().unwrap())
}

/// Asks for `/file` with `lines`: whether it was stored, and its bytes. They end early where a slice
/// is missing that the origin does not give.
fn fetch(proxy: &Proxy, lines: &str) -> (bool, Vec<u8>) {
    let mut client = proxy.client();
    let get = format!("GET /file HTTP/1.1\r\nHost: test\r\nConnection: close\r\n{lines}\r\n");
    client.send(get.as_bytes()).unwrap();
    let head = client.head().unwrap();
    (support::header(&head, "age").is_some(), client.rest())
}

/// An origin of a file with slices of 64 KiB, which can go down and can get another file. It holds
/// what comes after the first two slices until `release` opens.
struct Sliced {
    origin: Origin,
    down: Arc<AtomicBool>,
    changed: Arc<AtomicBool>,
    /// Where each range starts that it was asked for.
    asked: Arc<Mutex<Vec<usize>>>,
    release: Gate,
}

impl Sliced {
    const SLICE: usize = 64 * 1024;
    const FILE: usize = 5 * Self::SLICE + 1000;
    /// Asks for the first two slices.
    const START: &str = "Range: bytes=0-100000\r\n";

    fn start() -> Sliced {
        let (down, changed) = (Arc::<AtomicBool>::default(), Arc::<AtomicBool>::default());
        let asked = Arc::<Mutex<Vec<usize>>>::default();
        let release = Gate::default();
        let origin = Origin::answering({
            let (down, changed) = (down.clone(), changed.clone());
            let (asked, release) = (asked.clone(), release.clone());
            move |request| {
                if down.load(Ordering::SeqCst) {
                    return b"HTTP/1.1 503 Down\r\nContent-Length: 0\r\n\r\n".to_vec();
                }
                let (first, _) = range(request);
                asked.lock().unwrap().push(first);
                if first >= 2 * Self::SLICE {
                    release.wait(PATIENCE);
                }
                let changed = changed.load(Ordering::SeqCst);
                let name = if changed { "new" } else { "old" };
                ranged(request, name, &Self::file(changed))
            }
        });
        Sliced {
            origin,
            down,
            changed,
            asked,
            release,
        }
    }

    fn file(changed: bool) -> Vec<u8> {
        let mut file = support::payload(Self::FILE);
        file[0] = u8::from(changed);
        file
    }

    /// What a request for the start gets from the store.
    fn stored(changed: bool) -> (bool, Vec<u8>) {
        (true, Self::file(changed)[..=100_000].to_vec())
    }

    /// A proxy that has stored the first two slices, and no more.
    fn proxy(&self, program: &Program) -> Proxy {
        let sites = support::site(json!([
            { "proxy": { "to": self.origin.url(), "cache": { "slice": "64KiB" } } },
        ]));
        let proxy = Proxy::start_program(&program.path, sites, Pages::top("64MiB"));
        fetch(&proxy, Self::START);
        self.down.store(true, Ordering::SeqCst);
        support::eventually("the start is stored", || {
            fetch(&proxy, Self::START) == Self::stored(false)
        });
        assert_eq!(*self.asked.lock().unwrap(), [0, Self::SLICE]);
        proxy
    }
}

/// The slices that the old process has stored go along, and only the others are asked for.
#[test]
fn a_file_that_is_handed_over_in_part_is_completed_by_the_new_process() {
    let (file, program) = (Sliced::start(), Program::install());
    file.release.open();
    let proxy = file.proxy(&program);
    let new = upgrade(&program, &proxy);
    support::eventually("the start arrives", || {
        fetch(&proxy, Sliced::START) == Sliced::stored(false)
    });
    file.asked.lock().unwrap().clear();
    file.down.store(false, Ordering::SeqCst);
    let whole = (true, Sliced::file(false));
    assert!(fetch(&proxy, "") == whole);
    let missing = [2, 3, 4, 5].map(|slice| slice * Sliced::SLICE);
    assert_eq!(*file.asked.lock().unwrap(), missing);
    file.down.store(true, Ordering::SeqCst);
    support::eventually("the rest is stored", || fetch(&proxy, "") == whole);
    stop_successor(&proxy, new);
}

/// A client of the old process is in the middle of a file when the origin has another. By then the
/// old process has given the file away.
#[test]
fn a_file_that_the_old_process_finds_changed_is_not_served_by_the_new_one() {
    let (file, program) = (Sliced::start(), Program::install());
    let proxy = file.proxy(&program);
    file.down.store(false, Ordering::SeqCst);
    let mut reader = proxy.client();
    let get = "GET /file HTTP/1.1\r\nHost: test\r\n\r\n";
    reader.send(get.as_bytes()).unwrap();
    support::eventually("the third slice is asked for", || {
        file.asked.lock().unwrap().contains(&(2 * Sliced::SLICE))
    });
    file.down.store(true, Ordering::SeqCst);
    let new = upgrade(&program, &proxy);
    support::eventually("the start arrives", || {
        fetch(&proxy, Sliced::START) == Sliced::stored(false)
    });
    file.changed.store(true, Ordering::SeqCst);
    file.down.store(false, Ordering::SeqCst);
    file.release.open();
    reader.head().unwrap();
    assert!(reader.rest().len() < Sliced::FILE, "it is cut");
    support::eventually("the change is heard", || {
        fetch(&proxy, Sliced::START) == Sliced::stored(true)
    });
    stop_successor(&proxy, new);
}

/// A file goes along with its slices, a page without the compressed copy that the old process made
/// of it, and a purge is asked of the process that serves.
#[test]
fn slices_and_compressed_pages_go_from_process_to_process() {
    const FILE: usize = 1_000_000;
    let down = Arc::new(AtomicBool::new(false));
    let origin = Origin::answering({
        let down = down.clone();
        move |request| {
            let body = support::payload(FILE);
            let page: &[u8] = match request.header("range") {
                _ if down.load(Ordering::SeqCst) => {
                    return b"HTTP/1.1 503 Down\r\nContent-Length: 0\r\n\r\n".to_vec();
                }
                Some(_) if request.line().contains("/file") => return ranged(request, "x", &body),
                _ => &[b'a'; 5000],
            };
            let head = format!(
                "HTTP/1.1 200 OK\r\nCache-Control: max-age=600\r\nContent-Type: text/html\r\n\
                 Content-Length: {}\r\n\r\n",
                page.len()
            );
            [head.as_bytes(), page].concat()
        }
    });
    let program = Program::install();
    let proxy = Proxy::start_program(
        &program.path,
        support::site(json!([
            { "encode": ["gzip"] },
            { "proxy": { "to": origin.url(), "cache": { "slice": "64KiB" } } },
        ])),
        json!({ "timeouts": { "shutdown": "15s" }, "cache": { "size": "64MiB" } }),
    );
    let whole = || fetch(&proxy, "") == (true, support::payload(FILE));
    let get = "GET /page HTTP/1.1\r\nHost: test\r\nAccept-Encoding: gzip\r\n\r\n";
    let page = || {
        let response = proxy.client().roundtrip(get);
        let coding = response.header("content-encoding").map(str::to_owned);
        (response.header("age").is_some(), coding, response.body)
    };
    support::eventually("the file is stored", whole);
    support::eventually("the page is stored", || page().0);
    let before = page();
    assert_eq!(before.1.as_deref(), Some("gzip"));
    down.store(true, Ordering::SeqCst);

    let second = upgrade(&program, &proxy);
    support::eventually("the file arrives", whole);
    support::eventually("the page arrives", || page().0);
    assert!(page() == before);
    let purge = std::process::Command::new(env!("CARGO_BIN_EXE_upstreamer"))
        .args(["purge", "test/file", "--reload-socket"])
        .arg(&proxy.reload_socket)
        .output()
        .unwrap();
    assert!(purge.status.success(), "{purge:?}");
    assert_eq!(proxy.client().get("/file").status, 503);
    assert!(page() == before);
    stop_successor(&proxy, second);
}

/// What the first of three processes changes is heard by the last, through the second.
#[test]
fn a_cache_in_memory_goes_through_two_handovers_at_once() {
    let (pages, program) = (Pages::start(), Program::install());
    let mut proxy = pages.proxy(&program);
    for path in ["/changed", "/kept"] {
        support::eventually("it is stored", || is_hit(&proxy, path));
    }
    let mut writer = pages.post(&proxy, "/changed");
    pages.down.store(true, Ordering::SeqCst);
    let mut last = Vec::new();
    for _ in 0..2 {
        last.push(upgrade(&program, &proxy));
        for path in ["/changed", "/kept"] {
            support::eventually("it arrives", || is_hit(&proxy, path));
        }
    }
    let [second, third] = last[..] else {
        unreachable!()
    };
    assert!(runs(second), "it hears the first one");
    pages.release.open();
    assert_eq!(writer.response(false).unwrap().text(), "done");
    support::eventually("the change is heard", || !is_hit(&proxy, "/changed"));
    drop(writer);
    let status = proxy
        .exit_within(PATIENCE)
        .expect("the first process exits");
    assert!(status.success(), "{status}");
    support::eventually("the second process exits", || !runs(second));
    support::eventually("their end is heard", || {
        !threads(third).contains(&"cache-receive".to_owned())
    });
    assert!(is_hit(&proxy, "/kept"));
    stop_successor(&proxy, third);
}

/// A new process that is killed or stands still while the cache is sent to it does not keep the
/// old one from ending what it has under way, nor from exiting.
#[test]
fn a_new_process_that_takes_no_cache_does_not_keep_the_old_one() {
    for signal in [libc::SIGKILL, libc::SIGSTOP] {
        let (pages, program) = (Pages::start(), Program::install());
        let mut proxy = pages.proxy(&program);
        for i in 0..12 {
            let path = format!("/large/{i}");
            support::eventually("it is stored", || is_hit(&proxy, &path));
        }
        let mut writer = pages.post(&proxy, "/changed");
        let new = upgrade(&program, &proxy);
        // SAFETY: a plain syscall on a process of this test.
        assert_eq!(unsafe { libc::kill(new as i32, signal) }, 0);
        pages.release.open();
        assert_eq!(writer.response(false).unwrap().text(), "done");
        drop(writer);
        let status = proxy.exit_within(PATIENCE);
        assert!(status.expect("the old process exits").success());
        if signal == libc::SIGSTOP {
            // SAFETY: as above.
            assert_eq!(unsafe { libc::kill(new as i32, libc::SIGCONT) }, 0);
            // It could not be told that the old one has nothing more to say.
            support::eventually("its cache is open", || is_hit(&proxy, "/page"));
            stop_successor(&proxy, new);
        }
    }
}

/// What the old process changed and did not get to tell is unknown, so nothing it sent is served.
#[test]
fn a_cache_in_memory_of_a_process_that_was_killed_is_not_used() {
    let (pages, program) = (Pages::start(), Program::install());
    let mut proxy = pages.proxy(&program);
    support::eventually("it is stored", || is_hit(&proxy, "/page"));
    let writer = pages.post(&proxy, "/page");
    pages.down.store(true, Ordering::SeqCst);
    let new = upgrade(&program, &proxy);
    support::eventually("it arrives", || is_hit(&proxy, "/page"));
    // SAFETY: a plain syscall on a process of this test.
    assert_eq!(unsafe { libc::kill(proxy.pid() as i32, libc::SIGKILL) }, 0);
    assert!(proxy.exit_within(PATIENCE).is_some());
    support::eventually("nothing of it is left", || !is_hit(&proxy, "/page"));
    pages.release.open();
    drop(writer);
    stop_successor(&proxy, new);
}

/// The new process has stored a page again when the old one answers a POST that changes it, and has
/// another cache by then than the one it began with: `top` is its config, from the start or after a
/// reload.
fn a_change_is_heard_with(top: Value, reload: bool) {
    let (pages, program) = (Pages::start(), Program::install());
    let proxy = pages.proxy(&program);
    support::eventually("it is stored", || is_hit(&proxy, "/changed"));
    let mut writer = pages.post(&proxy, "/changed");
    if !reload {
        proxy.rewrite_with(pages.sites(), top.clone());
    }
    let new = upgrade(&program, &proxy);
    if reload {
        proxy.rewrite_with(pages.sites(), top);
        let asked = ask(&proxy);
        assert_eq!(asked.code, Some(0), "{}", asked.stderr);
    }
    for path in ["/changed", "/kept"] {
        support::eventually("it is stored", || is_hit(&proxy, path));
    }
    pages.down.store(true, Ordering::SeqCst);
    pages.release.open();
    assert_eq!(writer.response(false).unwrap().text(), "done");
    support::eventually("the change is heard", || !is_hit(&proxy, "/changed"));
    assert!(is_hit(&proxy, "/kept"));
    stop_successor(&proxy, new);
}

#[test]
fn a_change_in_the_old_process_is_heard_after_a_reload_to_another_size() {
    a_change_is_heard_with(Pages::top("64MiB"), true);
}

#[test]
fn a_change_in_the_old_process_is_heard_with_a_cache_that_moved_to_disk() {
    let dir = tempfile::tempdir().unwrap();
    let cache = json!({ "path": dir.path().join("c") });
    let top = json!({ "timeouts": { "shutdown": "15s" }, "cache": cache });
    a_change_is_heard_with(top, false);
}

/// The old process has to exit before the origin has answered. Only that page is asked for anew.
#[test]
fn a_change_that_is_cut_at_the_shutdown_deadline_is_heard() {
    let dir = tempfile::tempdir().unwrap();
    for cache in [
        json!({ "size": "64MiB" }),
        json!({ "path": dir.path().join("c") }),
    ] {
        let (pages, program) = (Pages::start(), Program::install());
        let top = json!({ "timeouts": { "shutdown": "1s" }, "cache": cache });
        let mut proxy = Proxy::start_program(&program.path, pages.sites(), top);
        for path in ["/changed", "/kept"] {
            support::eventually("it is stored", || is_hit(&proxy, path));
        }
        let _writer = pages.post(&proxy, "/changed");
        pages.down.store(true, Ordering::SeqCst);
        let new = upgrade(&program, &proxy);
        for path in ["/changed", "/kept"] {
            support::eventually("it arrives", || is_hit(&proxy, path));
        }
        assert!(proxy.exit_within(PATIENCE).unwrap().success());
        support::eventually("the change is heard", || !is_hit(&proxy, "/changed"));
        assert!(is_hit(&proxy, "/kept"));
        pages.release.open();
        stop_successor(&proxy, new);
    }
}

/// The process that runs the program file `path` beside `other`.
fn beside(path: &std::path::Path, other: u32) -> Option<u32> {
    let all = std::fs::read_dir("/proc").unwrap();
    let mut pids = all.filter_map(|e| e.ok()?.file_name().to_str()?.parse::<u32>().ok());
    pids.find(|&pid| {
        pid != other && std::fs::read_link(format!("/proc/{pid}/exe")).is_ok_and(|exe| exe == path)
    })
}

/// Each page is changed by a POST that the origin answers the old process once the new one has asked
/// for the page. The thread of the old process that hands over shares its CPU with another program.
#[test]
fn a_change_is_heard_from_the_first_response_of_the_new_process_on() {
    let count = 200;
    let changed: Arc<Vec<Gate>> = Arc::new((0..count).map(|_| Gate::default()).collect());
    let posted = Arc::new(AtomicUsize::new(0));
    let origin = Origin::answering({
        let (changed, posted) = (changed.clone(), posted.clone());
        move |request| {
            let path = request.line().split(' ').nth(1).unwrap();
            let gate = &changed[path[1..].parse::<usize>().unwrap()];
            let body = if request.line().starts_with("POST") {
                posted.fetch_add(1, Ordering::SeqCst);
                gate.wait(PATIENCE);
                "done"
            } else if gate.wait(Duration::ZERO) {
                "new"
            } else {
                gate.open();
                "old"
            };
            let len = body.len();
            format!(
                "HTTP/1.1 200 OK\r\nCache-Control: max-age=600\r\nContent-Length: {len}\r\n\r\n{body}"
            )
            .into_bytes()
        }
    });
    let program = Program::install();
    let sites = support::site(json!([{ "proxy": { "to": origin.url(), "cache": true } }]));
    let proxy = Proxy::start_program(&program.path, sites, Pages::top("64MiB"));
    let mut writers: Vec<Client> = (0..count)
        .map(|i| {
            let mut client = proxy.client();
            let post = format!("POST /{i} HTTP/1.1\r\nHost: test\r\nContent-Length: 0\r\n\r\n");
            client.send(post.as_bytes()).unwrap();
            client
        })
        .collect();
    support::eventually("the POSTs reached the origin", || {
        posted.load(Ordering::SeqCst) == count
    });

    let over = Arc::new(AtomicBool::new(false));
    program.replace();
    proxy.signal(libc::SIGHUP);
    assert!(proxy.notification().starts_with("RELOADING=1"));
    support::eventually("the new process runs", || {
        beside(&program.path, proxy.pid()).is_some()
    });
    // SAFETY: the set and the priority are plain data, and the calls take them and the ids of
    // threads.
    let busy = unsafe {
        let mut cpu: libc::cpu_set_t = std::mem::zeroed();
        libc::CPU_SET(0, &mut cpu);
        let len = size_of::<libc::cpu_set_t>();
        assert_eq!(libc::sched_setaffinity(proxy.pid() as i32, len, &cpu), 0);
        let idle: libc::sched_param = std::mem::zeroed();
        // Epitaph's C library has the function and refuses it.
        let (call, policy) = (libc::SYS_sched_setscheduler, libc::SCHED_IDLE);
        assert_eq!(libc::syscall(call, proxy.pid(), policy, &idle), 0);
        let over = over.clone();
        std::thread::spawn(move || {
            assert_eq!(libc::sched_setaffinity(0, len, &cpu), 0);
            while !over.load(Ordering::Relaxed) {
                std::hint::spin_loop();
            }
        })
    };
    let moved = proxy.notification();
    assert!(moved.starts_with("MAINPID="), "{moved}");
    let new: u32 = moved["MAINPID=".len()..]
        .lines()
        .next()
        .unwrap()
        .parse()
        .unwrap();
    // Every core of the old process has stopped accepting.
    let addr = proxy.addr;
    let readers: Vec<_> = (0..8)
        .map(|n| {
            std::thread::spawn(move || {
                for i in (n..count).step_by(8) {
                    Client::connect(addr).get(&format!("/{i}"));
                }
            })
        })
        .collect();
    readers
        .into_iter()
        .for_each(|reader| reader.join().unwrap());
    for writer in &mut writers {
        assert_eq!(writer.response(false).unwrap().text(), "done");
    }
    over.store(true, Ordering::Relaxed);
    busy.join().unwrap();
    // A page whose change was not heard stays as it is for ten minutes.
    support::eventually("every change is heard", || {
        (0..count).all(|i| proxy.client().get(&format!("/{i}")).text() != "old")
    });
    stop_successor(&proxy, new);
}

/// `UPSTREAMER_OLD` is the program of a version that hands over no cache in memory.
#[test]
#[ignore]
fn a_version_without_this_hands_over_and_takes_over() {
    let old = PathBuf::from(std::env::var_os("UPSTREAMER_OLD").expect("a program"));
    let this = PathBuf::from(env!("CARGO_BIN_EXE_upstreamer"));
    for (first, then) in [(&old, &this), (&this, &old)] {
        let (pages, program) = (Pages::start(), Program::install());
        let put = |from: &PathBuf| {
            let next = program.path.with_extension("next");
            std::fs::copy(from, &next).unwrap();
            settle(&next);
            std::fs::rename(next, &program.path).unwrap();
        };
        put(first);
        let mut proxy = pages.proxy(&program);
        support::eventually("it is stored", || is_hit(&proxy, "/page"));
        put(then);
        proxy.signal(libc::SIGHUP);
        let new = handed_over(&proxy);
        assert!(!is_hit(&proxy, "/page"), "the cache starts empty");
        support::eventually("it is stored", || is_hit(&proxy, "/page"));
        let start = Instant::now();
        let status = proxy.exit_within(PATIENCE).expect("the old process exits");
        assert!(status.success() && start.elapsed() < Duration::from_secs(10));
        assert!(is_hit(&proxy, "/page"));
        stop_successor(&proxy, new);
    }
}

/// The memory of its own that process `pid` holds, in bytes. None once it is gone.
fn held_by(pid: u32) -> Option<usize> {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    let line = status.lines().find(|line| line.starts_with("RssAnon:"))?;
    let kib: usize = line.split_whitespace().nth(1)?.parse().ok()?;
    Some(kib * 1024)
}

/// The two together never hold much more than one cache.
#[test]
fn the_old_process_gives_back_what_it_sends() {
    let (pages, program) = (Pages::start(), Program::install());
    let mut proxy = pages.proxy(&program);
    for i in 0..12 {
        let path = format!("/large/{i}");
        support::eventually("it is stored", || is_hit(&proxy, &path));
    }
    let mut client = proxy.client();
    for i in 0..20_000 {
        assert_eq!(client.get(&format!("/{i}")).status, 200);
    }
    drop(client);
    let mut writer = pages.post(&proxy, "/changed");
    let before = held_by(proxy.pid()).unwrap();
    program.replace();
    proxy.signal(libc::SIGHUP);
    assert!(proxy.notification().starts_with("RELOADING=1"));
    let moved = proxy.notification();
    let new: u32 = moved["MAINPID=".len()..]
        .lines()
        .next()
        .unwrap()
        .parse()
        .unwrap();
    let (start, mut most) = (Instant::now(), 0);
    while start.elapsed() < Duration::from_secs(4) {
        let [old, new] = [proxy.pid(), new].map(|pid| held_by(pid).unwrap_or(0));
        most = most.max(old + new);
        std::thread::sleep(Duration::from_millis(2));
    }
    let after = [proxy.pid(), new].map(|pid| held_by(pid).unwrap() >> 20);
    assert!(is_hit(&proxy, "/large/0") && is_hit(&proxy, "/19999"));
    pages.release.open();
    assert_eq!(writer.response(false).unwrap().text(), "done");
    drop(writer);
    assert!(proxy.exit_within(PATIENCE).unwrap().success());
    stop_successor(&proxy, new);
    assert!(
        most < before / 2 * 3 && after[0] < 60,
        "{before} before, {most} at most, {after:?} MiB after"
    );
}

/// Both processes of the unit get the signal while the cache is on its way.
#[test]
fn a_stop_while_the_cache_is_sent_ends_both_processes() {
    let (pages, program) = (Pages::start(), Program::install());
    let mut proxy = pages.proxy(&program);
    for i in 0..12 {
        let path = format!("/large/{i}");
        support::eventually("it is stored", || is_hit(&proxy, &path));
    }
    let new = upgrade(&program, &proxy);
    let start = Instant::now();
    stop_successor(&proxy, new);
    assert!(proxy.exit_within(PATIENCE).unwrap().success());
    assert!(
        start.elapsed() < Duration::from_secs(3),
        "{:?}",
        start.elapsed()
    );
}

/// The new process serves what the old one had stored, without what is purged or what the last
/// requests of the old one change, and a client that is slow to read there gets its response whole.
#[test]
fn a_cache_on_disk_goes_from_process_to_process() {
    const LARGE: usize = 30_000_000;
    let (reached, release) = (Arc::new(AtomicUsize::new(0)), Gate::default());
    let answered = Arc::new(AtomicUsize::new(0));
    let origin = Origin::answering({
        let (reached, release, answered) = (reached.clone(), release.clone(), answered.clone());
        move |request| {
            let body = match request.line() {
                line if line.starts_with("POST") => {
                    reached.fetch_add(1, Ordering::SeqCst);
                    release.wait(PATIENCE);
                    b"done".to_vec()
                }
                line if line.contains("/large") => support::payload(LARGE),
                _ => format!("{}", answered.fetch_add(1, Ordering::SeqCst)).into_bytes(),
            };
            let head = format!(
                "HTTP/1.1 200 OK\r\nCache-Control: max-age=600\r\nContent-Length: {}\r\n\r\n",
                body.len()
            );
            [head.into_bytes(), body].concat()
        }
    });
    let dirs = tempfile::tempdir().unwrap();
    let (a, b) = (dirs.path().join("a"), dirs.path().join("b"));
    let sites = support::site(json!([{ "proxy": { "to": origin.url(), "cache": true } }]));
    let top = |path: &std::path::Path| {
        json!({
            "timeouts": { "shutdown": "15s" },
            "cache": { "path": path, "size": "512MiB" },
        })
    };
    let program = Program::install();
    let mut proxy = Proxy::start_program(&program.path, sites.clone(), top(&a));
    let addr = proxy.addr;
    let is_hit = |path: &str| {
        let response = Client::connect(addr).get(path);
        assert_eq!(response.status, 200);
        response.header("age").is_some()
    };
    let opened = || support::eventually("the cache opens", || is_hit("/probe"));
    let entries = |dir: &std::path::Path, what: &str| {
        let names = std::fs::read_dir(dir).unwrap();
        let names = names.map(|entry| entry.unwrap().file_name().into_string().unwrap());
        names.filter(|name| name.contains(what)).count()
    };
    opened();
    for path in [
        "/changed",
        "/kept",
        "/large",
        "/purged/a",
        "/purged/b",
        "/purged/c",
    ] {
        support::eventually("it is stored", || is_hit(path));
    }
    // The new process takes the reload socket over, so this asks whichever of the two serves.
    let purge = |url: &str| {
        let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_upstreamer"));
        let command = command.arg("purge").arg("--reload-socket");
        let done = command.arg(&proxy.reload_socket).arg(url).output().unwrap();
        assert!(done.status.success(), "{done:?}");
        String::from_utf8(done.stdout).unwrap()
    };
    assert_eq!(purge("test/purged/a"), "purged 1 response\n");
    // More than the sockets between the two take.
    let mut reader = Client::connect(addr);
    let get = |path: &str| format!("GET {path} HTTP/1.1\r\nHost: test\r\n\r\n");
    reader.send(get("/large").as_bytes()).unwrap();
    let head = reader.head().unwrap();
    assert!(support::header(&head, "age").is_some(), "{head}");
    let mut writer = Client::connect(addr);
    let post = b"POST /changed HTTP/1.1\r\nHost: test\r\nContent-Length: 0\r\n\r\n";
    writer.send(post).unwrap();
    support::eventually("the change reached the origin", || {
        reached.load(Ordering::SeqCst) == 1
    });

    program.replace();
    proxy.signal(libc::SIGHUP);
    let second = handed_over(&proxy);
    // Perhaps before the cache opens: it opens without it then.
    purge("test/purged/b");
    opened();
    assert_eq!(purge("test/purged/c*"), "purged 1 response\n");
    let before = answered.load(Ordering::SeqCst);
    assert!(is_hit("/kept") && is_hit("/changed") && is_hit("/large"));
    assert_eq!(answered.load(Ordering::SeqCst), before);
    // The old process still runs, and says so.
    assert_eq!(entries(&a, "gone-"), 1);
    release.open();
    assert_eq!(writer.response(false).unwrap().text(), "done");
    support::eventually("the change is heard", || !is_hit("/changed"));
    assert!(is_hit("/kept"));
    assert!(reader.bytes(LARGE) == support::payload(LARGE));
    drop((reader, writer));
    let status = proxy.exit_within(PATIENCE).expect("the old process exits");
    assert!(status.success(), "{status}");
    support::eventually("its end is heard", || entries(&a, "gone-") == 0);
    assert!(is_hit("/kept"));
    for path in ["/purged/a", "/purged/b", "/purged/c"] {
        assert!(!is_hit(path), "{path}");
    }

    // What is left at a path is not for a process that did not take over from its last user.
    let mut last = second;
    for path in [&b, &a] {
        proxy.rewrite_with(sites.clone(), top(path));
        program.replace();
        proxy.signal(libc::SIGHUP);
        let next = handed_over(&proxy);
        support::eventually("the process before is gone", || !runs(last));
        last = next;
        opened();
        assert!(!is_hit("/kept"));
        support::eventually("it is stored", || is_hit("/kept"));
        assert_eq!(entries(path, "index"), 0);
    }
    stop_successor(&proxy, last);
}

/// The client's end of a tunnel through the proxy.
enum Side {
    Plain(TcpStream),
    Tls(Box<clients::TlsStream<TcpStream>>),
}

impl Read for Side {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Side::Plain(sock) => sock.read(buf),
            Side::Tls(tls) => tls.read(buf),
        }
    }
}

impl Write for Side {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            Side::Plain(sock) => sock.write(buf),
            Side::Tls(tls) => tls.write(buf),
        }
    }
    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Side::Plain(sock) => sock.flush(),
            Side::Tls(tls) => tls.flush(),
        }
    }
}

/// How a client reaches the proxy for a tunnel.
#[derive(Clone, Copy, PartialEq)]
enum Over {
    Cleartext,
    Tls(&'static rustls::SupportedProtocolVersion),
}

impl Side {
    /// Connects to `addr` and asks for an upgrade, which the origin grants.
    fn open(addr: SocketAddr, over: Over) -> Side {
        let mut side = match over {
            Over::Cleartext => {
                let sock = TcpStream::connect(addr).unwrap();
                sock.set_read_timeout(Some(PATIENCE)).unwrap();
                Side::Plain(sock)
            }
            Over::Tls(version) => {
                let config = clients::client_config_for(&[b"http/1.1"], &[version]);
                let name = rustls::pki_types::ServerName::try_from(HOST).unwrap();
                let mut tls = rustls::ClientConnection::new(config, name).unwrap();
                let mut sock = TcpStream::connect(addr).unwrap();
                sock.set_read_timeout(Some(PATIENCE)).unwrap();
                while tls.is_handshaking() {
                    tls.complete_io(&mut sock).unwrap();
                }
                assert_eq!(tls.protocol_version(), Some(version.version));
                Side::Tls(Box::new(clients::TlsStream { sock, tls }))
            }
        };
        let request = format!(
            "GET /t HTTP/1.1\r\nHost: {HOST}\r\nConnection: upgrade\r\nUpgrade: echo\r\n\r\n"
        );
        side.say(request.as_bytes());
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.extend_from_slice(&side.hear(1));
        }
        let head = String::from_utf8(head).unwrap();
        assert!(head.starts_with("HTTP/1.1 101 "), "{head}");
        side
    }

    fn say(&mut self, bytes: &[u8]) {
        self.write_all(bytes).unwrap();
        self.flush().unwrap();
    }

    fn hear(&mut self, n: usize) -> Vec<u8> {
        let mut bytes = vec![0; n];
        self.read_exact(&mut bytes).expect("the bytes arrive");
        bytes
    }

    /// Whether the proxy ended the tunnel: the next read finds the end of the stream.
    fn ended(&mut self) -> bool {
        let mut byte = [0u8; 1];
        match self.read(&mut byte) {
            Ok(0) => true,
            Ok(_) => false,
            Err(e) => matches!(
                e.kind(),
                std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::UnexpectedEof
            ),
        }
    }
}

const SWITCH: &[u8] =
    b"HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: echo\r\n\r\n";

/// An origin that grants an upgrade and then gives its end of the tunnel to the test.
fn tunnel_origin() -> (Origin, std::sync::mpsc::Receiver<TcpStream>) {
    let (ends, end) = std::sync::mpsc::channel();
    let ends = Mutex::new(ends);
    let origin = Origin::start(move |stream, _| {
        let mut conn = Client::over(stream.try_clone().unwrap());
        if conn.request().is_some() && conn.send(SWITCH).is_ok() {
            let _ = ends.lock().unwrap().send(stream);
        }
    });
    (origin, end)
}

/// An origin that grants an upgrade and then sends back what it is sent.
fn echo_tunnel_origin() -> Origin {
    Origin::start(|stream, _| {
        let mut conn = Client::over(stream.try_clone().unwrap());
        if conn.request().is_none() || conn.send(SWITCH).is_err() {
            return;
        }
        let mut buf = [0u8; 1024];
        let mut stream = stream;
        while let Ok(n) = stream.read(&mut buf) {
            if n == 0 || stream.write_all(&buf[..n]).is_err() {
                return;
            }
        }
    })
}

/// The sites of the tunnel tests: a cleartext one on the proxy's own port and a TLS one for
/// [`HOST`] on `tls`, both logging to `log`, serving their metrics and proxying to `to`.
fn tunnel_sites(
    dir: &tempfile::TempDir,
    tls: SocketAddr,
    log: &std::path::Path,
    to: Value,
) -> Value {
    let routes = json!([
        { "name": "scrape", "when": { "path": "/metrics" }, "metrics": {} },
        { "when": { "path": "/local" }, "respond": { "body": "local" } },
        { "name": "tunnel", "proxy": to },
    ]);
    json!([
        { "name": "plain", "hosts": ["*"], "accessLog": log, "routes": routes.clone() },
        {
            "name": "tls",
            "hosts": [HOST],
            "listen": [tls],
            "accessLog": log,
            "tls": {
                "cert": dir.path().join("c"),
                "key": dir.path().join("k"),
                "redirectHttp": false,
                "http3": false,
            },
            "routes": routes,
        },
    ])
}

/// The access log's lines for the tunnel's request.
fn tunnel_lines(log: &std::path::Path) -> Vec<Value> {
    std::fs::read_to_string(log)
        .unwrap_or_default()
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .filter(|line| line["target"] == "/t")
        .collect()
}

/// The sum of the samples of `name` whose labels contain every one of `labels`, in the
/// metrics the process that now accepts on `addr` serves.
fn scraped(addr: SocketAddr, name: &str, labels: &[&str]) -> u64 {
    let mut client = Client::connect(addr);
    let text = client
        .roundtrip("GET /metrics HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n")
        .text();
    text.lines()
        .filter(|line| !line.starts_with('#'))
        .filter_map(|line| line.rsplit_once(' '))
        .filter(|(series, _)| {
            series.split('{').next() == Some(name) && labels.iter().all(|l| series.contains(l))
        })
        .map(|(_, value)| value.parse::<f64>().expect("a number") as u64)
        .sum()
}

/// What one end of a tunnel sends in [`a_tunnel_moves`]: the words `k * MIX ^ seed` for
/// `k = 0, 1, ...`, little endian, so that a byte lost, repeated or out of place shows at its
/// offset however many bytes the path held. Written `piece` bytes at a time.
#[derive(Clone, Copy)]
struct Stream {
    seed: u64,
    piece: usize,
}

impl Stream {
    /// The `len` bytes from offset `at` on.
    fn bytes(self, at: usize, len: usize) -> Vec<u8> {
        const MIX: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut bytes = Vec::with_capacity(len + 16);
        for k in at / 8..(at + len).div_ceil(8) {
            bytes.extend_from_slice(&((k as u64).wrapping_mul(MIX) ^ self.seed).to_le_bytes());
        }
        bytes.drain(..at % 8);
        bytes.truncate(len);
        bytes
    }

    /// Writes pieces to `to` until [`Stream::stop`] is called on `sent`, which counts each
    /// piece before it is written: a writer that waits on a full path counts the piece it waits
    /// with, and one that is stopped writes nothing after it.
    fn send(self, to: &mut impl Write, sent: &AtomicUsize) {
        let mut at = 0;
        while sent
            .compare_exchange(at, at + self.piece, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
        {
            to.write_all(&self.bytes(at, self.piece)).unwrap();
            at += self.piece;
        }
        to.flush().unwrap();
    }

    /// Stops the writer that counts in `sent`, and returns how many bytes it sends in all.
    fn stop(sent: &AtomicUsize) -> usize {
        const STOPPED: usize = 1 << (usize::BITS - 1);
        sent.fetch_or(STOPPED, Ordering::SeqCst)
    }

    /// Reads the first `len` bytes of the stream from `from`, in order.
    fn hear(self, from: &mut impl Read, len: usize, what: &str) {
        let mut got = vec![0; 64 << 10];
        let mut at = 0;
        while at < len {
            let n = got.len().min(len - at);
            from.read_exact(&mut got[..n]).expect(what);
            assert!(
                got[..n] == self.bytes(at, n),
                "{what}, in order: a byte differs among the {n} at offset {at}"
            );
            at += n;
        }
    }
}

/// Waits until neither count has moved for a while: both writers wait on a full path.
fn stalled(counts: [&AtomicUsize; 2]) {
    let read = || counts.map(|count| count.load(Ordering::SeqCst));
    let deadline = Instant::now() + PATIENCE;
    let (mut last, mut since) = (read(), Instant::now());
    while since.elapsed() < Duration::from_millis(400) {
        assert!(Instant::now() < deadline, "the writers never stopped");
        std::thread::sleep(Duration::from_millis(20));
        let now = read();
        if now != last {
            (last, since) = (now, Instant::now());
        }
    }
}

/// A tunnel that is backed up in both directions moves to the process that replaces the one
/// it was opened in, twice: the first process exits long before its shutdown deadline, every
/// byte arrives in order, and the request is logged and counted once, by the last process.
fn a_tunnel_moves(over: Over) {
    let (origin, far_end) = tunnel_origin();
    let program = Program::install();
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("access.log");
    let tls = Reserved::new();
    let mut proxy = Proxy::start_program(
        &program.path,
        tunnel_sites(&dir, tls.addr, &log, json!(origin.url())),
        json!({ "timeouts": { "shutdown": "120s" } }),
    );
    let (addr, site) = match over {
        Over::Cleartext => (proxy.addr, "plain"),
        Over::Tls(_) => (tls.addr, "tls"),
    };
    let mut near = Side::open(addr, over);
    let opened = Instant::now();
    let mut far = far_end.recv_timeout(PATIENCE).expect("the origin's end");
    near.say(b"to the origin\n");
    let mut line = [0u8; 14];
    far.read_exact(&mut line).unwrap();
    assert_eq!(&line, b"to the origin\n");
    far.write_all(b"to the client\n").unwrap();
    assert_eq!(near.hear(14), b"to the client\n");
    let mut delivered = 14;
    // The process the tunnel is in, when it is not the one the test started.
    let mut holder = None;

    for _ in 0..2 {
        // Both ends send until the path takes no more, and read nothing: the proxy holds bytes
        // of both directions, and under TLS records it has sealed and not written. They send
        // as much as the path holds, whatever the kernel lets its sockets buffer. A piece of
        // one direction is a byte longer than one of the other, so their totals differ.
        let up = Stream {
            seed: 0x7570,
            piece: 64 << 10,
        };
        let down = Stream {
            seed: 0x646f_776e,
            piece: (64 << 10) + 1,
        };
        let (went_up, went_down) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let (tell, told) = std::sync::mpsc::channel();
        let client = std::thread::spawn({
            let went_up = went_up.clone();
            move || {
                up.send(&mut near, &went_up);
                let expect = told.recv().unwrap();
                down.hear(&mut near, expect, "the client reads what the origin sent");
                near
            }
        });
        let server = std::thread::spawn({
            let went_down = went_down.clone();
            let mut far = far.try_clone().unwrap();
            move || down.send(&mut far, &went_down)
        });
        stalled([&went_up, &went_down]);
        let (up_len, down_len) = (Stream::stop(&went_up), Stream::stop(&went_down));
        tell.send(down_len).unwrap();

        program.replace();
        let handed = Instant::now();
        proxy.signal(libc::SIGHUP);
        let new = handed_over(&proxy);
        match holder {
            None => {
                let status = proxy
                    .exit_within(PATIENCE)
                    .expect("the first process exits once its tunnel has moved");
                assert!(status.success(), "{status}");
            }
            Some(pid) => support::eventually("the second process exits", || !runs(pid)),
        }
        let left = handed.elapsed();
        assert!(
            left < Duration::from_secs(60),
            "the process the tunnel was in exited after {left:?}, at its shutdown deadline"
        );
        holder = Some(new);

        up.hear(&mut far, up_len, "the origin reads what the client sent");
        near = client.join().unwrap();
        server.join().unwrap();
        delivered += down_len;

        if let Side::Tls(tls) = &mut near
            && over == Over::Tls(&rustls::version::TLS13)
        {
            // New keys for what the client sends; the proxy answers with new keys for what
            // it sends.
            tls.tls.refresh_traffic_keys().unwrap();
        }
        near.say(b"after the move\n");
        let mut line = [0u8; 15];
        far.read_exact(&mut line).unwrap();
        assert_eq!(&line, b"after the move\n");
        far.write_all(b"and back\n").unwrap();
        assert_eq!(near.hear(9), b"and back\n");
        delivered += 9;
    }

    let lasted = opened.elapsed();
    drop(near);
    let mut rest = Vec::new();
    far.read_to_end(&mut rest).expect("the origin's side ends");
    assert!(rest.is_empty(), "{} bytes nobody sent", rest.len());
    support::eventually("the tunnel's line", || !tunnel_lines(&log).is_empty());
    let lines = tunnel_lines(&log);
    assert_eq!(lines.len(), 1, "the request is logged once: {lines:#?}");
    let line = &lines[0];
    assert_eq!(line["status"], 101, "{line}");
    assert_eq!(line["bytes"], delivered, "{line}");
    assert_eq!(line["upstream"], origin.addr.to_string(), "{line}");
    let duration = line["duration"].as_f64().unwrap();
    assert!(
        duration >= lasted.as_secs_f64() && duration < lasted.as_secs_f64() + 5.0,
        "the line's duration is the tunnel's, {lasted:?}, from the first process on: {line}"
    );
    let site = format!("site=\"{site}\"");
    let labels = [site.as_str(), "route=\"tunnel\""];
    assert_eq!(
        scraped(proxy.addr, "upstreamer_requests_total", &labels),
        1,
        "the request counts once, in the process the tunnel ended in"
    );
    assert_eq!(
        scraped(proxy.addr, "upstreamer_upstream_responses_total", &[]),
        1,
        "and so does the origin's answer"
    );
    stop_successor(&proxy, holder.expect("handed over"));
}

#[test]
fn a_cleartext_tunnel_moves_to_the_new_process_with_what_it_holds() {
    a_tunnel_moves(Over::Cleartext);
}

#[test]
fn a_tls13_tunnel_moves_to_the_new_process_and_updates_its_keys_there() {
    a_tunnel_moves(Over::Tls(&rustls::version::TLS13));
}

#[test]
fn a_tls12_tunnel_moves_to_the_new_process_with_what_it_holds() {
    a_tunnel_moves(Over::Tls(&rustls::version::TLS12));
}

/// A handover during which `tunnel` stays in `proxy`, whose shutdown deadline is 3 s: it runs
/// on in the old process while the new one serves, and is cut at the deadline.
fn stays_until_the_deadline(mut proxy: Proxy, mut tunnel: Side) {
    let handed = Instant::now();
    proxy.signal(libc::SIGHUP);
    let new = handed_over(&proxy);
    let fresh = proxy.client().get("/local");
    assert_eq!(
        fresh.text(),
        "local",
        "the new process serves new connections"
    );
    tunnel.say(b"ping\n");
    assert_eq!(
        tunnel.hear(5),
        b"ping\n",
        "the tunnel runs on in the old process"
    );
    assert!(tunnel.ended(), "and is cut at its shutdown deadline");
    let cut = handed.elapsed();
    assert!(
        cut >= Duration::from_millis(2500),
        "cut after {cut:?}, before the deadline"
    );
    let status = proxy.exit_within(PATIENCE).expect("the old process exits");
    assert!(status.success(), "{status}");
    stop_successor(&proxy, new);
}

#[test]
fn a_tunnel_stays_in_the_old_process_when_the_new_program_takes_none() {
    let origin = echo_tunnel_origin();
    let program = Program::install();
    let dir = tempfile::tempdir().unwrap();
    let tls = Reserved::new();
    let log = dir.path().join("access.log");
    let proxy = Proxy::start_program(
        &program.path,
        tunnel_sites(&dir, tls.addr, &log, json!(origin.url())),
        json!({ "timeouts": { "shutdown": "3s" } }),
    );
    let tunnel = Side::open(proxy.addr, Over::Cleartext);
    // A program from before tunnels moved reads a document without the field that names the
    // channels, and so reports `ready` and nothing more. The descriptor it is given the
    // document on is one below 10 that nothing else has: not every `sh` redirects a higher one.
    program.replace_with(
        &format!(
            r#"#!/bin/sh
doc=$(mktemp) || exit 1
sed 's/,"tunnels":\[[0-9,]*\]//' "/proc/self/fd/$UPSTREAMER_HANDOVER" > "$doc" || exit 1
for n in 3 4 5 6 7 8 9; do [ -e "/proc/$$/fd/$n" ] || break; done
[ -e "/proc/$$/fd/$n" ] && exit 1
eval "exec $n<\"\$doc\""
rm -f "$doc"
UPSTREAMER_HANDOVER=$n exec "{}" "$@"
"#,
            env!("CARGO_BIN_EXE_upstreamer")
        ),
        0o755,
    );
    stays_until_the_deadline(proxy, tunnel);
}

#[test]
fn a_tunnel_the_new_process_refuses_stays_in_the_old_one() {
    let origin = echo_tunnel_origin();
    let program = Program::install();
    let dir = tempfile::tempdir().unwrap();
    let tls = Reserved::new();
    let log = dir.path().join("access.log");
    let proxy = Proxy::start_program(
        &program.path,
        tunnel_sites(&dir, tls.addr, &log, json!(origin.url())),
        json!({ "timeouts": { "shutdown": "3s" } }),
    );
    let tunnel = Side::open(tls.addr, Over::Tls(&rustls::version::TLS13));
    // The new process serves no listener on the address the tunnel's client connected to.
    proxy.rewrite_with(
        json!([{ "name": "plain", "hosts": ["*"], "routes": [{ "respond": { "body": "local" } }] }]),
        json!({ "timeouts": { "shutdown": "3s" } }),
    );
    program.replace();
    stays_until_the_deadline(proxy, tunnel);
}

/// A TLS origin with a self-signed certificate that grants an upgrade and then sends back what
/// it is sent.
fn tls_echo_tunnel_origin() -> Origin {
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec!["origin.internal".to_owned()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let key = rustls::pki_types::PrivateKeyDer::try_from(key.serialize_der()).unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.der().clone()], key)
        .unwrap();
    let config = Arc::new(config);
    Origin::start(move |stream, _| {
        let tls = rustls::ServerConnection::new(config.clone()).unwrap();
        let mut stream = rustls::StreamOwned::new(tls, stream);
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            if stream.read(&mut byte).unwrap_or(0) == 0 {
                return;
            }
            head.push(byte[0]);
        }
        if stream.write_all(SWITCH).is_err() {
            return;
        }
        let mut buf = [0u8; 1024];
        while let Ok(n) = stream.read(&mut buf) {
            if n == 0 || stream.write_all(&buf[..n]).is_err() {
                return;
            }
        }
    })
}

#[test]
fn a_tunnel_to_a_tls_origin_stays_in_the_old_process() {
    let origin = tls_echo_tunnel_origin();
    let program = Program::install();
    let dir = tempfile::tempdir().unwrap();
    let tls = Reserved::new();
    let log = dir.path().join("access.log");
    let to = json!({ "to": format!("https://{}", origin.addr), "tlsSkipVerify": true });
    let proxy = Proxy::start_program(
        &program.path,
        tunnel_sites(&dir, tls.addr, &log, to),
        json!({ "timeouts": { "shutdown": "3s" } }),
    );
    let tunnel = Side::open(proxy.addr, Over::Cleartext);
    program.replace();
    stays_until_the_deadline(proxy, tunnel);
}

#[test]
fn a_second_handover_leaves_the_udp_sockets_with_the_first_process_until_it_lets_go() {
    let reached = Arc::new(AtomicUsize::new(0));
    let release = Gate::default();
    let origin = slow_origin(reached.clone(), release.clone());
    let program = Program::install();
    let dir = tempfile::tempdir().unwrap();
    let tls = reserve_udp();
    let top = json!({ "timeouts": { "shutdown": "15s" } });
    let mut proxy = Proxy::start_program(
        &program.path,
        sites(&dir, tls.addr, json!([{ "proxy": origin.url() }])),
        top,
    );
    let (first, tls) = (proxy.pid(), tls.addr);
    let rt = multi_thread_runtime();
    let slow = rt.spawn(async move {
        let mut h3 = H3::connect(tls, HOST).await?;
        h3.get("/slow").await
    });
    support::eventually("the slow request reached the origin", || {
        reached.load(Ordering::SeqCst) == 1
    });

    program.replace();
    proxy.signal(libc::SIGHUP);
    let second = handed_over(&proxy);
    program.replace();
    proxy.signal(libc::SIGHUP);
    let third = handed_over(&proxy);
    assert!(second != first && third != second && runs(third));
    let reply = clients::h1_tls_get(tls, HOST, "/fast").unwrap();
    assert_eq!((reply.status, reply.text().as_str()), (200, "/fast"));
    std::thread::sleep(Duration::from_millis(300));
    assert!(
        reads_udp(first, tls.port())
            && !reads_udp(second, tls.port())
            && !reads_udp(third, tls.port()),
        "the process with the QUIC connection is the one reader, two handovers later"
    );

    release.open();
    let reply = rt
        .block_on(slow)
        .unwrap()
        .expect("the request in flight finishes");
    assert_eq!((reply.status, reply.text().as_str()), (200, "finished"));
    let status = proxy
        .exit_within(PATIENCE)
        .expect("the first process exits");
    assert!(status.success(), "{status}");
    support::eventually("the last process reads the UDP sockets", || {
        reads_udp(third, tls.port())
    });
    support::eventually("the process in between is gone", || !runs(second));
    let reply = rt
        .block_on(async { H3::connect(tls, HOST).await?.get("/fast").await })
        .expect("HTTP/3 on the last process");
    assert_eq!((reply.status, reply.text().as_str()), (200, "/fast"));
    stop_successor(&proxy, third);
}

fn plain_site(body: &str) -> Value {
    json!([{ "name": "plain", "hosts": ["*"], "routes": [{ "respond": { "body": body } }] }])
}

#[test]
fn the_reload_command_succeeds_once_the_config_is_applied_or_the_new_program_serves() {
    let program = Program::install();
    let mut proxy = Proxy::start_program(&program.path, plain_site("one"), json!({}));
    let old = proxy.pid();

    proxy.rewrite(plain_site("two"));
    let asked = ask(&proxy);
    assert_eq!(
        (asked.code, asked.stdout.as_str(), asked.stderr.as_str()),
        (Some(0), "serving generation 2\n", ""),
        "the same file at the path: the config is reloaded in the process"
    );
    assert_eq!(
        proxy.client().get("/").text(),
        "two",
        "the config is applied when the command returns"
    );
    assert!(proxy.notification().starts_with("RELOADING=1"));
    assert_eq!(proxy.notification(), "READY=1\nSTATUS=serving generation 2");

    program.replace();
    proxy.rewrite(plain_site("three"));
    let asked = ask(&proxy);
    let new = handed_over(&proxy);
    assert_eq!(
        (asked.code, asked.stdout, asked.stderr.as_str()),
        (Some(0), format!("handed over to process {new}\n"), ""),
        "another file at the path: the command returns once its process is the main one"
    );
    assert_ne!(new, old);
    assert_eq!(program_of(new), program.path);
    assert_eq!(proxy.client().get("/").text(), "three");
    let status = proxy.exit_within(PATIENCE).expect("the old process exits");
    assert!(status.success(), "{status}");

    proxy.rewrite(plain_site("four"));
    let asked = ask(&proxy);
    assert_eq!(
        (asked.code, asked.stdout.as_str(), asked.stderr.as_str()),
        (Some(0), "serving generation 2\n", ""),
        "the new process answers on the socket it was handed"
    );
    assert_eq!(proxy.client().get("/").text(), "four");
    stop_successor(&proxy, new);
}

#[test]
fn a_connection_made_after_a_handover_is_reported_is_served_by_the_new_process() {
    let program = Program::install();
    let proxy = Proxy::start_program(&program.path, plain_site("old"), json!({}));
    program.replace();
    proxy.rewrite(plain_site("new"));

    // Clients that open a connection per request, and note when and which process answered.
    const CLIENTS: usize = 4;
    let stop = Arc::new(AtomicBool::new(false));
    let answered = Arc::new([AtomicUsize::new(0), AtomicUsize::new(0)]);
    let clients: Vec<_> = (0..CLIENTS)
        .map(|_| {
            let (stop, answered, addr) = (stop.clone(), answered.clone(), proxy.addr);
            std::thread::spawn(move || {
                let mut seen = Vec::new();
                while !stop.load(Ordering::Relaxed) {
                    let opened = Instant::now();
                    let answer = h1_connect(addr)
                        .and_then(|mut conn| h1_exchange(&mut conn, "/", true))
                        .map(|(reply, _)| reply.text());
                    let by_new = usize::from(answer.as_deref() == Ok("new"));
                    answered[by_new].fetch_add(1, Ordering::Relaxed);
                    seen.push((opened, answer));
                }
                seen
            })
        })
        .collect();
    let [by_old, by_new] = &*answered;
    support::eventually("the old process answers the clients", || {
        by_old.load(Ordering::Relaxed) > CLIENTS
    });

    proxy.signal(libc::SIGHUP);
    assert!(proxy.notification().starts_with("RELOADING=1"));
    let moved = proxy.notification();
    let reported = Instant::now();
    let new: u32 = moved
        .strip_prefix("MAINPID=")
        .and_then(|rest| rest.strip_suffix("\nREADY=1"))
        .unwrap_or_else(|| panic!("the main process moves and the reload ends: {moved:?}"))
        .parse()
        .unwrap();
    // More answers than clients: one client's second, on a connection made after the report.
    let so_far = by_new.load(Ordering::Relaxed);
    support::eventually("the new process answers the clients", || {
        by_new.load(Ordering::Relaxed) > so_far + CLIENTS
    });
    stop.store(true, Ordering::Relaxed);

    let seen: Vec<(Instant, Result<String, String>)> = clients
        .into_iter()
        .flat_map(|client| client.join().unwrap())
        .collect();
    let failed: Vec<_> = seen.iter().filter_map(|(_, a)| a.as_ref().err()).collect();
    assert!(failed.is_empty(), "no request fails: {failed:?}");
    let by = |process: &str, after: bool| {
        let answered = seen.iter().filter(|(opened, answer)| {
            (*opened > reported) == after && answer.as_deref() == Ok(process)
        });
        answered.count()
    };
    assert_eq!(
        by("old", true),
        0,
        "the old process answers no connection made after the reload was reported done \
         ({} of them answered by the new one)",
        by("new", true)
    );
    assert!(
        by("old", false) > 0 && by("new", true) > 0,
        "the clients ran across the handover"
    );
    stop_successor(&proxy, new);
}

#[test]
fn a_program_that_cannot_take_over_leaves_the_running_one_serving() {
    let program = Program::install();
    let mut proxy = Proxy::start_program(&program.path, plain_site("one"), json!({}));
    let mut kept = proxy.client();
    assert_eq!(kept.get("/").text(), "one");

    proxy.rewrite(plain_site("two"));
    assert_eq!(
        proxy.reload(),
        "serving generation 2",
        "the same file at the path: the config is reloaded in the process"
    );

    let still_serving = |proxy: &mut Proxy, kept: &mut Client| {
        let reply = kept.get("/");
        assert_eq!(
            (reply.text().as_str(), reply.header("connection")),
            ("two", None),
            "a kept connection goes on"
        );
        assert_eq!(proxy.client().get("/").text(), "two", "and so do new ones");
        assert!(proxy.exit_within(Duration::ZERO).is_none());
    };
    let refused = format!(
        "still serving generation 2: cannot hand over to {}: ",
        program.path.display()
    );

    proxy.rewrite(plain_site("{lang}"));
    let reason = ask_refused(&proxy);
    assert!(
        reason.starts_with("still serving generation 2: ")
            && reason.contains("/sites/0/routes/0/respond/body")
            && reason.contains("unknown placeholder `{lang}`"),
        "a config that does not compile: {reason}"
    );
    still_serving(&mut proxy, &mut kept);

    proxy.rewrite(plain_site("three"));
    program.replace_with("#!/bin/sh\nexit 1\n", 0o755);
    assert_eq!(
        ask_refused(&proxy),
        format!("{refused}it exited before it was ready"),
        "a program that exits"
    );
    still_serving(&mut proxy, &mut kept);

    program.replace_with("#!/bin/sh\nexit 1\n", 0o644);
    let reason = ask_refused(&proxy);
    assert!(
        reason.starts_with(&format!("{refused}cannot start it: ")),
        "a file that cannot be executed: {reason}"
    );
    still_serving(&mut proxy, &mut kept);

    program.replace();
    proxy.rewrite(plain_site("{lang}"));
    let reason = ask_refused(&proxy);
    assert!(
        reason.starts_with(&refused)
            && reason.contains("/sites/0/routes/0/respond/body")
            && reason.contains("unknown placeholder `{lang}`"),
        "a program that fails says what is wrong with the config: {reason}"
    );
    still_serving(&mut proxy, &mut kept);

    program.replace_with("#!/bin/sh\nexit 1\n", 0o755);
    assert_eq!(
        proxy.reload(),
        format!("reload failed, {refused}it exited before it was ready"),
        "a SIGHUP fails the same way, and tells only the status"
    );
    still_serving(&mut proxy, &mut kept);

    program.replace();
    proxy.rewrite(plain_site("three"));
    proxy.signal(libc::SIGHUP);
    let new = handed_over(&proxy);
    assert_eq!(proxy.client().get("/").text(), "three");
    let status = proxy.exit_within(PATIENCE).expect("the old process exits");
    assert!(status.success(), "{status}");
    stop_successor(&proxy, new);
}

/// systemd names the main process of a service in `SYSTEMD_EXEC_PID`, and gives a unit of
/// `Type=simple` no `NOTIFY_SOCKET`.
#[test]
fn a_service_that_takes_no_notifications_keeps_its_process_when_the_program_is_replaced() {
    struct Running(std::process::Child);
    impl Drop for Running {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let program = Program::install();
    let port = Reserved::new();
    let dir = tempfile::tempdir().unwrap();
    let (config, socket) = (dir.path().join("config.json"), dir.path().join("reload"));
    let write = |body: &str| {
        let document = json!({
            "version": 1,
            "listen": { "http": [port.addr], "https": [] },
            "sites": plain_site(body),
        });
        std::fs::write(&config, document.to_string()).unwrap();
    };
    write("one");
    let mut service = Running(
        std::process::Command::new("/bin/sh")
            .args(["-c", "SYSTEMD_EXEC_PID=$$ exec \"$@\"", "sh"])
            .arg(&program.path)
            .arg("run")
            .arg(&config)
            .arg("--reload-socket")
            .arg(&socket)
            .env_remove("NOTIFY_SOCKET")
            .stdin(std::process::Stdio::null())
            .spawn()
            .unwrap(),
    );
    support::eventually("the proxy listens", || {
        TcpStream::connect(port.addr).is_ok()
    });

    write("two");
    let asked = ask_at(&socket);
    assert_eq!(asked.code, Some(0), "a config is applied: {}", asked.stderr);
    assert_eq!(Client::connect(port.addr).get("/").text(), "two");

    write("three");
    program.replace();
    let asked = ask_at(&socket);
    assert_eq!(
        (asked.code, asked.stdout.as_str(), asked.stderr),
        (
            Some(1),
            "",
            format!(
                "upstreamer: reload failed, still serving generation 2: cannot hand over to {}: \
                 systemd would stop the service as this process exits. restart it, or give its \
                 unit Type=notify-reload\n",
                program.path.display()
            )
        )
    );
    assert_eq!(Client::connect(port.addr).get("/").text(), "two");
    assert!(service.0.try_wait().unwrap().is_none(), "it still runs");
}

#[test]
fn a_program_that_never_gets_ready_fails_the_reload_command_when_its_time_is_up() {
    let program = Program::install();
    let mut proxy = Proxy::start_program(&program.path, plain_site("one"), json!({}));
    // Only as the proxy starts it: the test runs the file once to see that it can be run.
    program.replace_with(
        "#!/bin/sh\n[ \"$1\" = run ] || exit 0\nexec sleep 600\n",
        0o755,
    );
    let asked = ask(&proxy);
    assert_eq!(
        (asked.code, asked.stdout.as_str(), asked.stderr),
        (
            Some(1),
            "",
            format!(
                "upstreamer: reload failed, still serving generation 1: cannot hand over to {}: \
                 not ready after 30 s\n",
                program.path.display()
            )
        )
    );
    assert!(
        asked.took >= Duration::from_secs(30) && asked.took < Duration::from_secs(40),
        "the command waits as long as the proxy waits for the program: {:?}",
        asked.took
    );
    assert!(proxy.notification().starts_with("RELOADING=1"));
    assert!(
        proxy
            .notification()
            .starts_with("READY=1\nSTATUS=reload failed, still serving generation 1: ")
    );
    assert_eq!(proxy.client().get("/").text(), "one");
    assert!(proxy.exit_within(Duration::ZERO).is_none());
}

#[test]
fn the_reload_command_cannot_ask_a_process_that_is_not_there() {
    let program = Program::install();
    let proxy = Proxy::start_program(&program.path, plain_site("one"), json!({}));
    let socket = proxy.reload_socket.clone();
    drop(proxy);
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_upstreamer"))
        .args(["reload", "--reload-socket"])
        .arg(&socket)
        .output()
        .unwrap();
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert_eq!(out.status.code(), Some(3), "{stderr}");
    assert!(
        stderr.starts_with(&format!(
            "upstreamer: no process listens at {}: ",
            socket.display()
        )),
        "{stderr}"
    );
}

/// One `GET /` over TLS on a connection of its own, with `config`'s sessions; says whether the
/// handshake resumed one.
fn tls_get(config: &Arc<rustls::ClientConfig>, addr: SocketAddr) -> (Reply, rustls::HandshakeKind) {
    let name = rustls::pki_types::ServerName::try_from(HOST).unwrap();
    let mut tls = rustls::ClientConnection::new(config.clone(), name).unwrap();
    let mut sock = TcpStream::connect(addr).unwrap();
    sock.set_read_timeout(Some(PATIENCE)).unwrap();
    while tls.is_handshaking() {
        tls.complete_io(&mut sock).unwrap();
    }
    let kind = tls.handshake_kind().unwrap();
    let mut io = clients::TlsStream { sock, tls };
    io.write_all(format!("GET / HTTP/1.1\r\nHost: {HOST}\r\nConnection: close\r\n\r\n").as_bytes())
        .unwrap();
    io.flush().unwrap();
    (clients::read_h1_response(&mut io).unwrap(), kind)
}

#[test]
fn a_tls_session_of_the_old_process_resumes_on_the_new_one() {
    let program = Program::install();
    let dir = tempfile::tempdir().unwrap();
    let port = Reserved::new();
    let site = json!([{
        "name": "tls",
        "hosts": [HOST],
        "listen": [port.addr],
        "tls": {
            "cert": dir.path().join("c"),
            "key": dir.path().join("k"),
            "redirectHttp": false,
            "http3": false,
        },
        "routes": [{ "respond": { "body": "tls" } }],
    }]);
    let mut proxy = Proxy::start_program(&program.path, site, json!({}));
    let config = clients::client_config(&[b"http/1.1"]);
    assert_eq!(tls_get(&config, port.addr).1, rustls::HandshakeKind::Full);
    assert_eq!(
        tls_get(&config, port.addr).1,
        rustls::HandshakeKind::Resumed,
        "the client resumes sessions at all"
    );

    program.replace();
    proxy.signal(libc::SIGHUP);
    let new = handed_over(&proxy);
    let (reply, kind) = tls_get(&config, port.addr);
    assert_eq!((reply.status, reply.text().as_str()), (200, "tls"));
    assert_eq!(
        kind,
        rustls::HandshakeKind::Resumed,
        "the new process decrypts a ticket the old one issued"
    );
    let status = proxy.exit_within(PATIENCE).expect("the old process exits");
    assert!(status.success(), "{status}");
    stop_successor(&proxy, new);
}

#[test]
fn a_stop_during_a_handover_stops_both_processes() {
    let reached = Arc::new(AtomicUsize::new(0));
    let release = Gate::default();
    let origin = slow_origin(reached.clone(), release.clone());
    let program = Program::install();
    let routes = json!([{ "proxy": origin.url() }]);
    let site = json!([{ "name": "plain", "hosts": ["*"], "routes": routes }]);
    let top = json!({ "timeouts": { "shutdown": "15s" } });
    let mut proxy = Proxy::start_program(&program.path, site, top);
    let plain = proxy.addr;
    let slow = std::thread::spawn(move || {
        let mut conn = h1_connect(plain)?;
        h1_exchange(&mut conn, "/slow", false).map(|(reply, _)| reply)
    });
    support::eventually("the slow request reached the origin", || {
        reached.load(Ordering::SeqCst) == 1
    });

    program.replace();
    proxy.signal(libc::SIGHUP);
    let new = handed_over(&proxy);
    assert!(proxy.exit_within(Duration::ZERO).is_none() && runs(new));

    proxy.signal(libc::SIGTERM);
    assert_eq!(
        proxy.notification(),
        "STOPPING=1",
        "the main process says it stops"
    );
    support::eventually(
        "the new process, which has nothing in flight, exits",
        || !runs(new),
    );
    assert!(
        proxy.exit_within(Duration::from_millis(200)).is_none(),
        "the old process still waits for its request"
    );
    release.open();
    let reply = slow.join().unwrap().unwrap();
    assert_eq!((reply.status, reply.text().as_str()), (200, "finished"));
    let status = proxy.exit_within(PATIENCE).expect("the old process exits");
    assert!(status.success(), "{status}");
}
