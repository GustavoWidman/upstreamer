//! HTTP/1.1 and HTTP/2 origin for the proxy benchmarks.
//!
//! `GET /bytes/<n>` answers with an n-byte body, any other path with a 2-byte
//! body. `GET /cache/<id>/<n>` answers with an n-byte body that a shared cache may
//! store for an hour (`Cache-Control: public, max-age=3600`), with a strong ETag
//! made of the id and the size, so each id is an object of its own, and the `Date`
//! caches compute its age from. `GET /page/<id>/<n>` is the same with n bytes of HTML that
//! compress like a web page. A WebSocket at `/echo` gets every message back (`ws.rs`). Request bodies (Content-Length or chunked) are read and discarded.
//! `GET /__stats` over HTTP/1.1 reports counters as JSON and is not counted itself.
//!
//! One thread per core, each with its own SO_REUSEPORT listener per address and
//! a single-threaded runtime, so no lock or cross-thread wakeup sits on the
//! request path. `--listen` may repeat: every address serves the same thing,
//! and `/__stats` counts the requests each address after the first took, so a
//! balancing proxy's split is visible.
//!
//! A connection that opens with HTTP/2's preface is served over HTTP/2 without TLS (`h2.rs`).
//! Such connections are few and carry many requests each, so the kernel's spread over the
//! listeners would leave some threads with two and others with none: each goes to the thread
//! that has the fewest.
//!
//! `--listen-tls <addr:port>`, with the PEM files `--cert` and `--key`, serves HTTP/1.1 over TLS 1.3 there
//! (`tls.rs`). `/__stats` tells how many of the requests came that way.
//!
//! `--udp <addr:port>`, on Linux, answers datagrams there too, on a socket per thread: each comes back
//! as it is, or as the run of datagrams it asks for (`lib.rs`). `/__stats` counts one as a request.
//!
//! `--log-targets <file>` appends the request target of every counted request to the file, one
//! per line, so a test can check that the URLs a load generator sent reached the origin intact.
//! It writes once per request and is meant for checks, not measured runs.

mod h2;
mod hpack;
mod tls;
mod ws;

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};

#[cfg(target_os = "linux")]
use bench_origin::{Head as Message, run};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use tokio::sync::mpsc::{UnboundedSender, unbounded_channel};

use tls::Stream;

const MAX_BODY: usize = 64 << 20;
const READ_CHUNK: usize = 64 << 10;
const MAX_HEAD: usize = 64 << 10;

static REQUESTS: AtomicU64 = AtomicU64::new(0);
static HTTP2_REQUESTS: AtomicU64 = AtomicU64::new(0);
static TLS_REQUESTS: AtomicU64 = AtomicU64::new(0);
static CONNECTIONS: AtomicU64 = AtomicU64::new(0);
static OPEN: AtomicU64 = AtomicU64::new(0);
static OPEN_PEAK: AtomicU64 = AtomicU64::new(0);
static BODY_BYTES_IN: AtomicU64 = AtomicU64::new(0);
static BODY_BYTES_OUT: AtomicU64 = AtomicU64::new(0);
static NON_GET_REQUESTS: AtomicU64 = AtomicU64::new(0);
const MAX_LISTEN: usize = 4;
static LISTENER_REQUESTS: [AtomicU64; MAX_LISTEN] = [const { AtomicU64::new(0) }; MAX_LISTEN];
static LISTENERS: OnceLock<usize> = OnceLock::new();
static TARGETS: OnceLock<Mutex<std::fs::File>> = OnceLock::new();

fn payload() -> &'static [u8] {
    static PAYLOAD: OnceLock<Vec<u8>> = OnceLock::new();
    PAYLOAD.get_or_init(|| vec![b'x'; MAX_BODY])
}

const MAX_PAGE: usize = 1 << 20;

const WORDS: &str = "the of and to in a is that for it as was with be by on not he this are or his from at \
    which but have an had they you were their one all we can her has there been if more when will would who so \
    no out up into them then she some about its him two time could only new other these may also after first any \
    like over such our man even most made way must state down should because long each just those people how too \
    little good very make world still own see men work here between both life being under never day same another \
    know while last might us great old year off come since against go came right used take three house few use \
    during without again place around however home small found thought went say part once general high upon \
    school every does got united left number course war until always away something fact water though less \
    public put think almost hand enough far took head yet government system better set told nothing night end \
    why called find going look asked later point knew next city business case group problem side given order \
    service report section market window letter kitchen garden bridge answer station village mountain harbour \
    library teacher engine paper picture";

fn page() -> &'static [u8] {
    static PAGE: OnceLock<Vec<u8>> = OnceLock::new();
    PAGE.get_or_init(|| {
        let words: Vec<&str> = WORDS.split_whitespace().collect();
        let mut state = 1u64;
        let mut below = move |n: usize| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state >> 11) as usize % n
        };
        let mut text = |least: usize, spread: usize| {
            let count = least + below(spread);
            let picked: Vec<&str> = (0..count).map(|_| words[below(words.len()).min(below(words.len()))]).collect();
            (picked.join(" "), below(1 << 20))
        };
        let mut html = String::from(
            "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<title>Articles</title>\n\
             <link rel=\"stylesheet\" href=\"/assets/site.css\">\n</head>\n<body>\n<main>\n",
        );
        while html.len() < MAX_PAGE {
            let ((title, id), (tag, date), (body, _)) = (text(3, 4), text(1, 1), text(12, 30));
            let (month, day, link) = (date % 12 + 1, date / 12 % 28 + 1, title.replace(' ', "-"));
            html += &format!(
                "<article class=\"card\" id=\"item-{id}\">\n  <h2 class=\"card-title\"><a class=\"link\" \
                 href=\"/articles/{id}/{link}\">{title}</a></h2>\n  <p class=\"card-meta\"><time \
                 datetime=\"2026-{month:02}-{day:02}\">{day}/{month}</time> <span class=\"tag\">{tag}</span></p>\n  \
                 <p class=\"card-text\">{body}.</p>\n</article>\n"
            );
        }
        html.into_bytes()
    })
}

struct Args {
    listen: Vec<SocketAddr>,
    listen_tls: Option<SocketAddr>,
    acceptor: Option<TlsAcceptor>,
    udp: Option<SocketAddr>,
    threads: usize,
}

fn parse_args() -> Args {
    let mut listen = Vec::new();
    let (mut listen_tls, mut cert, mut key) = (None, None, None);
    let mut udp = None;
    let mut threads = std::thread::available_parallelism().map_or(1, |n| n.get());
    let mut it = std::env::args().skip(1);
    while let Some(flag) = it.next() {
        let value = it.next().unwrap_or_else(|| panic!("{flag} needs a value"));
        match flag.as_str() {
            "--listen" => listen.push(value.parse().expect("--listen <addr:port>")),
            "--listen-tls" => listen_tls = Some(value.parse().expect("--listen-tls <addr:port>")),
            "--cert" => cert = Some(value),
            "--key" => key = Some(value),
            "--udp" => udp = Some(value.parse().expect("--udp <addr:port>")),
            "--threads" => threads = value.parse().expect("--threads <n>"),
            "--log-targets" => {
                let file = std::fs::OpenOptions::new().create(true).append(true).open(&value).expect("--log-targets <file>");
                TARGETS.set(Mutex::new(file)).expect("one --log-targets");
            }
            _ => panic!("unknown flag {flag}"),
        }
    }
    if listen.is_empty() {
        listen.push("127.0.0.1:18080".parse().unwrap());
    }
    assert!(listen.len() <= MAX_LISTEN, "at most {MAX_LISTEN} --listen addresses");
    let acceptor = listen_tls.map(|_| {
        let file = |path: Option<String>| path.expect("--listen-tls needs --cert and --key");
        tls::acceptor(file(cert).as_ref(), file(key).as_ref())
    });
    Args { listen, listen_tls, acceptor, udp, threads }
}

/// One of the sockets that share `addr`, one for each thread.
fn shared(addr: SocketAddr, kind: socket2::Type) -> socket2::Socket {
    let socket = socket2::Socket::new(socket2::Domain::for_address(addr), kind, None).unwrap();
    socket.set_reuse_address(true).unwrap();
    socket.set_reuse_port(true).unwrap();
    socket.set_nonblocking(true).unwrap();
    socket.bind(&addr.into()).unwrap();
    socket
}

fn listener(addr: SocketAddr) -> std::net::TcpListener {
    let socket = shared(addr, socket2::Type::STREAM);
    socket.listen(4096).unwrap();
    socket.into()
}

#[cfg(target_os = "linux")]
fn datagrams(addr: SocketAddr) -> std::net::UdpSocket {
    let socket = shared(addr, socket2::Type::DGRAM);
    run::prepare(&socket).unwrap();
    socket.into()
}

#[cfg(not(target_os = "linux"))]
fn datagrams(_: SocketAddr) -> std::net::UdpSocket {
    panic!("--udp needs Linux")
}

/// Answers every datagram `socket` receives. Those that arrived as a run come from one client and
/// ask for the same.
#[cfg(target_os = "linux")]
async fn answer_datagrams(socket: std::net::UdpSocket) -> std::io::Result<()> {
    use tokio::io::Interest;
    let socket = tokio::net::UdpSocket::from_std(socket)?;
    let mut buffer = vec![0; 1 << 16];
    let mut answers = vec![b'x'; run::MAX_BYTES];
    loop {
        let got = socket.async_io(Interest::READABLE, || run::receive(&socket, &mut buffer)).await?;
        let messages = &buffer[..got.len];
        let (mut count, mut sent) = (0, 0);
        let mut reply = async |bytes: &[u8], each: usize| {
            sent += bytes.len();
            // A client that is gone is no reason to stop answering the others.
            let _ = socket.async_io(Interest::WRITABLE, || run::send(&socket, Some(&got.from), bytes, each)).await;
        };
        if Message::read(messages).is_none_or(|message| message.answers == 0) {
            count = messages.len().div_ceil(got.each.max(1));
            reply(messages, got.each).await;
        } else {
            for message in messages.chunks(got.each).filter_map(Message::read) {
                count += 1;
                if let Some(len) = bench_origin::answer(message, &mut answers) {
                    reply(&answers[..len], message.answer_bytes.into()).await;
                }
            }
        }
        REQUESTS.fetch_add(count as u64, Ordering::Relaxed);
        BODY_BYTES_IN.fetch_add(messages.len() as u64, Ordering::Relaxed);
        BODY_BYTES_OUT.fetch_add(sent as u64, Ordering::Relaxed);
    }
}

#[cfg(not(target_os = "linux"))]
async fn answer_datagrams(_: std::net::UdpSocket) -> std::io::Result<()> {
    Ok(())
}

/// Makes the process's table of descriptors large while it has one thread. Linux doubles a full
/// table, and in a process with several threads each doubling stops every thread that accepts a
/// connection for milliseconds, up to a tenth of a second on a busy machine.
fn make_room() {
    #[cfg(target_os = "linux")]
    unsafe {
        let mut limit: libc::rlimit = std::mem::zeroed();
        libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit);
        let last = limit.rlim_cur.min(1 << 16) as libc::c_int - 1;
        let fd = libc::fcntl(0, libc::F_DUPFD_CLOEXEC, last);
        assert!(fd >= 0, "fcntl: {}", std::io::Error::last_os_error());
        libc::close(fd);
    }
}

fn main() {
    make_room();
    let args = parse_args();
    LISTENERS.set(args.listen.len()).unwrap();
    payload();
    page();
    let (threads, handed): (Vec<_>, Vec<_>) = (0..args.threads)
        .map(|_| {
            let (inbox, handed) = unbounded_channel();
            (Thread { inbox, http2_connections: 0 }, handed)
        })
        .unzip();
    assert!(THREADS.set(threads.into()).is_ok());
    let workers: Vec<_> = handed
        .into_iter()
        .map(|mut handed| {
            // One with TLS counts as the first address.
            let plain = args.listen.iter().enumerate().map(|(index, &addr)| (index, listener(addr), None));
            let tls = args.listen_tls.map(|addr| (0, listener(addr), args.acceptor.clone()));
            let std_listeners: Vec<_> = plain.chain(tls).collect();
            let udp = args.udp.map(datagrams);
            std::thread::spawn(move || {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_io()
                    .build()
                    .unwrap();
                let local = tokio::task::LocalSet::new();
                local.block_on(&rt, async move {
                    if let Some(udp) = udp {
                        tokio::task::spawn_local(async move {
                            let ended = answer_datagrams(udp).await;
                            panic!("answering datagrams ended: {ended:?}");
                        });
                    }
                    let accepts: Vec<_> = std_listeners
                        .into_iter()
                        .map(|(index, std_listener, acceptor)| {
                            tokio::task::spawn_local(async move {
                                let listener = TcpListener::from_std(std_listener).unwrap();
                                loop {
                                    let Ok((stream, _)) = listener.accept().await else { continue };
                                    CONNECTIONS.fetch_add(1, Ordering::Relaxed);
                                    let acceptor = acceptor.clone();
                                    tokio::task::spawn_local(async move {
                                        if let Err(e) = open(stream, index, acceptor).await {
                                            eprintln!("a TLS handshake failed: {e}");
                                        }
                                    });
                                }
                            })
                        })
                        .collect();
                    while let Some(Handed { stream, early, listener, _seat }) = handed.recv().await {
                        let stream = TcpStream::from_std(stream).unwrap();
                        tokio::task::spawn_local(async move {
                            let _open = Open::new();
                            if let Err(e) = h2::serve(stream, &early, listener).await {
                                eprintln!("an HTTP/2 connection ended: {e}");
                            }
                            drop(_seat);
                        });
                    }
                    for accept in accepts {
                        let _ = accept.await;
                    }
                });
            })
        })
        .collect();
    #[cfg(target_os = "linux")]
    THREAD_CLOCKS.set(workers.iter().map(clock_of).collect()).unwrap();
    eprintln!("bench-origin listening on {:?} with {} threads", args.listen, args.threads);
    for worker in workers {
        worker.join().unwrap();
    }
}

/// An HTTP/2 connection on its way to the thread that serves it, with what was read of it.
struct Handed {
    stream: std::net::TcpStream,
    early: Vec<u8>,
    listener: usize,
    _seat: Seat,
}

struct Thread {
    inbox: UnboundedSender<Handed>,
    http2_connections: usize,
}

static THREADS: OnceLock<Mutex<Vec<Thread>>> = OnceLock::new();

/// A place among the HTTP/2 connections of a thread.
struct Seat(usize);

impl Drop for Seat {
    fn drop(&mut self) {
        THREADS.get().unwrap().lock().unwrap()[self.0].http2_connections -= 1;
    }
}

/// Gives a connection to the thread that serves the fewest over HTTP/2.
fn hand_over(stream: TcpStream, early: Vec<u8>, listener: usize) -> std::io::Result<()> {
    let stream = stream.into_std()?;
    let mut threads = THREADS.get().unwrap().lock().unwrap();
    let least = (0..threads.len()).min_by_key(|&i| threads[i].http2_connections).unwrap();
    threads[least].http2_connections += 1;
    let refused = threads[least].inbox.send(Handed { stream, early, listener, _seat: Seat(least) });
    // A refused connection gives its seat back, which takes the lock.
    drop(threads);
    drop(refused);
    Ok(())
}

#[cfg(target_os = "linux")]
static THREAD_CLOCKS: OnceLock<Vec<libc::clockid_t>> = OnceLock::new();

#[cfg(target_os = "linux")]
fn clock_of(worker: &std::thread::JoinHandle<()>) -> libc::clockid_t {
    use std::os::unix::thread::JoinHandleExt;
    let mut clock = 0;
    let failed = unsafe { libc::pthread_getcpuclockid(worker.as_pthread_t(), &mut clock) };
    assert_eq!(failed, 0, "pthread_getcpuclockid");
    clock
}

/// The CPU time each thread has used, in microseconds: nothing where threads have no clock.
fn thread_cpu_us() -> Vec<i64> {
    #[cfg(target_os = "linux")]
    return THREAD_CLOCKS.get().map_or(Vec::new(), |clocks| {
        let read = |&clock: &libc::clockid_t| unsafe {
            let mut time: libc::timespec = std::mem::zeroed();
            libc::clock_gettime(clock, &mut time);
            time.tv_sec * 1_000_000 + time.tv_nsec / 1000
        };
        clocks.iter().map(read).collect()
    });
    #[cfg(not(target_os = "linux"))]
    Vec::new()
}

/// A connection that asked for something other than the counters, while it is open.
struct Open;

impl Open {
    fn new() -> Open {
        let open = OPEN.fetch_add(1, Ordering::Relaxed) + 1;
        OPEN_PEAK.fetch_max(open, Ordering::Relaxed);
        Open
    }
}

impl Drop for Open {
    fn drop(&mut self) {
        OPEN.fetch_sub(1, Ordering::Relaxed);
    }
}

/// What a request asks for: a number of bytes, of a cacheable object if it names one.
#[derive(Clone, Copy, Debug, PartialEq)]
struct Answer {
    bytes: usize,
    object: Option<u64>,
    html: bool,
}

impl Answer {
    /// The answer to a request that counts, whose target joins the log if there is one.
    fn to(target: &str, get: bool) -> Answer {
        if let Some(log) = TARGETS.get() {
            use std::io::Write;
            let _ = log.lock().unwrap().write_all(format!("{target}\n").as_bytes());
        }
        if !get {
            NON_GET_REQUESTS.fetch_add(1, Ordering::Relaxed);
        }
        let path = path_of(target);
        if let Some(n) = path.strip_prefix("/bytes/").and_then(|n| n.parse::<usize>().ok()) {
            Answer { bytes: n.min(MAX_BODY), object: None, html: false }
        } else if let Some((id, bytes, html)) = cacheable(path) {
            Answer { bytes, object: Some(id), html }
        } else {
            Answer { bytes: 2, object: None, html: false }
        }
    }

    fn body(&self) -> &'static [u8] {
        let whole = if self.html { page() } else { payload() };
        &whole[..self.bytes]
    }

    fn fields(&self, mut field: impl FnMut(&str, &str)) {
        field("content-type", if self.html { "text/html" } else { "application/octet-stream" });
        field("content-length", &self.bytes.to_string());
        if let Some(id) = self.object {
            field("cache-control", "public, max-age=3600");
            field("date", &httpdate::fmt_http_date(std::time::SystemTime::now()));
            field("etag", &format!("\"{id}-{}\"", self.bytes));
        }
    }
}

fn path_of(target: &str) -> &str {
    target.split('?').next().unwrap_or(target)
}

/// What a connection speaks other than HTTP/1.1 without TLS.
#[derive(Clone, Copy, PartialEq)]
enum Over {
    Plain,
    Tls,
    Http2,
}

fn count(listener: usize, body_in: usize, body_out: usize, over: Over) {
    REQUESTS.fetch_add(1, Ordering::Relaxed);
    match over {
        Over::Plain => 0,
        Over::Tls => TLS_REQUESTS.fetch_add(1, Ordering::Relaxed),
        Over::Http2 => HTTP2_REQUESTS.fetch_add(1, Ordering::Relaxed),
    };
    if listener > 0 {
        LISTENER_REQUESTS[listener].fetch_add(1, Ordering::Relaxed);
    }
    BODY_BYTES_IN.fetch_add(body_in as u64, Ordering::Relaxed);
    BODY_BYTES_OUT.fetch_add(body_out as u64, Ordering::Relaxed);
}

enum Framing {
    None,
    Length(usize),
    Chunked,
}

struct Head {
    len: usize,
    framing: Framing,
    close: bool,
    expect_continue: bool,
    /// The key of a request to open a WebSocket at `/echo`.
    websocket: Option<Vec<u8>>,
    /// None for the counters.
    answer: Option<Answer>,
}

fn cacheable(path: &str) -> Option<(u64, usize, bool)> {
    let (rest, html, most) = match path.strip_prefix("/page/") {
        Some(rest) => (rest, true, MAX_PAGE),
        None => (path.strip_prefix("/cache/")?, false, MAX_BODY),
    };
    let (id, n) = rest.split_once('/')?;
    Some((id.parse().ok()?, n.parse::<usize>().ok()?.min(most), html))
}

fn header_is(value: &[u8], token: &str) -> bool {
    value
        .split(|&b| b == b',')
        .any(|part| part.trim_ascii().eq_ignore_ascii_case(token.as_bytes()))
}

fn parse_head(buf: &[u8]) -> Result<Option<Head>, ()> {
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut req = httparse::Request::new(&mut headers);
    let len = match req.parse(buf) {
        Ok(httparse::Status::Complete(len)) => len,
        Ok(httparse::Status::Partial) => return Ok(None),
        Err(_) => return Err(()),
    };
    let mut framing = Framing::None;
    let mut close = req.version == Some(0);
    let mut expect_continue = false;
    let mut websocket = None;
    for h in req.headers.iter() {
        if h.name.eq_ignore_ascii_case("content-length") {
            let n = std::str::from_utf8(h.value).map_err(|_| ())?.trim().parse().map_err(|_| ())?;
            framing = Framing::Length(n);
        } else if h.name.eq_ignore_ascii_case("transfer-encoding") && header_is(h.value, "chunked") {
            framing = Framing::Chunked;
        } else if h.name.eq_ignore_ascii_case("connection") {
            if header_is(h.value, "close") {
                close = true;
            } else if header_is(h.value, "keep-alive") {
                close = false;
            }
        } else if h.name.eq_ignore_ascii_case("expect") && header_is(h.value, "100-continue") {
            expect_continue = true;
        } else if h.name.eq_ignore_ascii_case("sec-websocket-key") {
            websocket = Some(h.value.to_vec());
        }
    }
    let target = req.path.unwrap_or("/");
    let upgrades = |h: &httparse::Header| h.name.eq_ignore_ascii_case("upgrade") && header_is(h.value, "websocket");
    if websocket.is_some() && path_of(target) == "/echo" && req.headers.iter().any(upgrades) {
        return Ok(Some(Head { len, framing, close, expect_continue, websocket, answer: None }));
    }
    let answer = (path_of(target) != "/__stats").then(|| Answer::to(target, req.method == Some("GET")));
    Ok(Some(Head { len, framing, close, expect_continue, websocket: None, answer }))
}

struct Conn {
    stream: Stream,
    buf: Vec<u8>,
    start: usize,
}

impl Conn {
    fn over(&self) -> Over {
        match self.stream {
            Stream::Plain(_) => Over::Plain,
            Stream::Tls(_) => Over::Tls,
        }
    }

    fn pending(&self) -> &[u8] {
        &self.buf[self.start..]
    }

    async fn fill(&mut self) -> std::io::Result<bool> {
        if self.start == self.buf.len() {
            self.buf.clear();
            self.start = 0;
        } else if self.start > 0 && self.buf.len() + READ_CHUNK > self.buf.capacity() {
            self.buf.drain(..self.start);
            self.start = 0;
        }
        // Into the vector's spare room, so a connection touches only the memory its requests fill.
        self.buf.reserve(READ_CHUNK);
        Ok(self.stream.read_buf(&mut self.buf).await? > 0)
    }

    async fn skip(&mut self, mut n: usize) -> std::io::Result<()> {
        while n > 0 {
            if self.pending().is_empty() && !self.fill().await? {
                return Err(std::io::ErrorKind::UnexpectedEof.into());
            }
            let take = n.min(self.pending().len());
            self.start += take;
            n -= take;
        }
        Ok(())
    }

    async fn line(&mut self) -> std::io::Result<Vec<u8>> {
        loop {
            if let Some(i) = self.pending().windows(2).position(|w| w == b"\r\n") {
                let line = self.pending()[..i].to_vec();
                self.start += i + 2;
                return Ok(line);
            }
            if self.pending().len() > MAX_HEAD || !self.fill().await? {
                return Err(std::io::ErrorKind::InvalidData.into());
            }
        }
    }

    async fn skip_chunked(&mut self) -> std::io::Result<usize> {
        let mut total = 0;
        loop {
            let line = self.line().await?;
            let size = line.split(|&b| b == b';').next().unwrap_or(&[]);
            let size = std::str::from_utf8(size)
                .ok()
                .and_then(|s| usize::from_str_radix(s.trim(), 16).ok())
                .ok_or(std::io::ErrorKind::InvalidData)?;
            if size == 0 {
                while !self.line().await?.is_empty() {}
                return Ok(total);
            }
            self.skip(size).await?;
            if !self.line().await?.is_empty() {
                return Err(std::io::ErrorKind::InvalidData.into());
            }
            total += size;
        }
    }
}

fn stats_json() -> String {
    let requests = REQUESTS.load(Ordering::Relaxed);
    let others: Vec<u64> = LISTENER_REQUESTS[1..*LISTENERS.get().unwrap()].iter().map(|c| c.load(Ordering::Relaxed)).collect();
    let mut by_listener = vec![requests.saturating_sub(others.iter().sum())];
    by_listener.extend(others);
    // The most at once since the counters were last read.
    let peak = OPEN_PEAK.swap(OPEN.load(Ordering::Relaxed), Ordering::Relaxed);
    format!(
        "{{\"requests\":{},\"http2_requests\":{},\"tls_requests\":{},\"requests_by_listener\":{:?},\"connections\":{},\"connections_peak\":{},\
         \"thread_cpu_us\":{:?},\"body_bytes_in\":{},\"body_bytes_out\":{},\"non_get_requests\":{}}}",
        requests,
        HTTP2_REQUESTS.load(Ordering::Relaxed),
        TLS_REQUESTS.load(Ordering::Relaxed),
        by_listener,
        CONNECTIONS.load(Ordering::Relaxed),
        peak,
        thread_cpu_us(),
        BODY_BYTES_IN.load(Ordering::Relaxed),
        BODY_BYTES_OUT.load(Ordering::Relaxed),
        NON_GET_REQUESTS.load(Ordering::Relaxed),
    )
}

/// Serves a new connection until it ends. An error is one of its TLS handshake.
async fn open(stream: TcpStream, listener: usize, acceptor: Option<TlsAcceptor>) -> std::io::Result<()> {
    stream.set_nodelay(true)?;
    let stream = match acceptor {
        None => Stream::Plain(stream),
        Some(acceptor) => Stream::Tls(Box::new(acceptor.accept(stream).await?)),
    };
    let _ = serve(stream, listener).await;
    Ok(())
}

async fn serve(stream: Stream, listener: usize) -> std::io::Result<()> {
    let mut conn = Conn { stream, buf: Vec::with_capacity(2 * READ_CHUNK), start: 0 };
    let over = conn.over();
    let mut out = Vec::with_capacity(READ_CHUNK);
    let mut open = None;
    loop {
        let head = loop {
            match parse_head(conn.pending()) {
                Ok(Some(head)) => break head,
                Ok(None) if conn.pending().len() < MAX_HEAD => {
                    if !conn.fill().await? {
                        return Ok(());
                    }
                }
                Err(()) if open.is_none() && over == Over::Plain && opens_http2(conn.pending()) => {
                    while conn.pending().len() < h2::PREFACE.len() {
                        if !conn.fill().await? {
                            return Ok(());
                        }
                    }
                    if conn.pending().starts_with(h2::PREFACE) {
                        let Stream::Plain(stream) = conn.stream else { unreachable!("it is plain") };
                        return hand_over(stream, conn.buf.split_off(conn.start), listener);
                    }
                }
                _ => {
                    conn.stream
                        .write_all(b"HTTP/1.1 400 Bad Request\r\ncontent-length: 0\r\nconnection: close\r\n\r\n")
                        .await?;
                    return Ok(());
                }
            }
        };
        conn.start += head.len;
        if let Some(key) = head.websocket {
            let _open = open.take().unwrap_or_else(Open::new);
            let accept = ws::accept(&key);
            let answer = format!(
                "HTTP/1.1 101 Switching Protocols\r\nupgrade: websocket\r\nconnection: upgrade\r\n\
                 sec-websocket-accept: {accept}\r\n\r\n"
            );
            conn.stream.write_all(answer.as_bytes()).await?;
            conn.stream.flush().await?;
            return ws::echo(conn, listener).await;
        }
        if head.expect_continue {
            conn.stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await?;
            conn.stream.flush().await?;
        }
        let body_in = match head.framing {
            Framing::None => 0,
            Framing::Length(n) => {
                conn.skip(n).await?;
                n
            }
            Framing::Chunked => conn.skip_chunked().await?,
        };

        out.clear();
        out.extend_from_slice(b"HTTP/1.1 200 OK");
        let mut field = |name: &str, value: &str| {
            for part in ["\r\n", name, ": ", value] {
                out.extend_from_slice(part.as_bytes());
            }
        };
        let stats;
        let body: &[u8] = match head.answer {
            Some(answer) => {
                open.get_or_insert_with(Open::new);
                answer.fields(field);
                count(listener, body_in, answer.bytes, over);
                answer.body()
            }
            None => {
                stats = stats_json();
                field("content-type", "application/json");
                field("content-length", &stats.len().to_string());
                stats.as_bytes()
            }
        };
        if head.close {
            out.extend_from_slice(b"\r\nconnection: close");
        }
        out.extend_from_slice(b"\r\n\r\n");
        if body.len() <= READ_CHUNK {
            out.extend_from_slice(body);
            conn.stream.write_all(&out).await?;
        } else {
            conn.stream.write_all(&out).await?;
            conn.stream.write_all(body).await?;
        }
        conn.stream.flush().await?;
        if head.close {
            conn.stream.shutdown().await?;
            return Ok(());
        }
    }
}

/// Whether the bytes a connection opened with, which are no HTTP/1.1 request, can be HTTP/2's preface.
fn opens_http2(bytes: &[u8]) -> bool {
    let n = bytes.len().min(h2::PREFACE.len());
    n > 0 && bytes[..n] == h2::PREFACE[..n]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn answer(target: &str) -> Option<Answer> {
        parse_head(format!("GET {target} HTTP/1.1\r\nhost: x\r\n\r\n").as_bytes()).unwrap().unwrap().answer
    }

    #[test]
    fn only_a_cache_or_page_path_is_an_object() {
        for (target, bytes, object) in [
            ("/bytes/1024", Some(1024), None),
            ("/bytes/x", Some(2), None),
            ("/", Some(2), None),
            ("/__stats", None, None),
            ("/cache/7/1024", Some(1024), Some(7)),
            ("/cache/7/1024?u=1", Some(1024), Some(7)),
            ("/cache/9999/99999999999", Some(MAX_BODY), Some(9999)),
            ("/cache/7", Some(2), None),
            ("/cache/a/1024", Some(2), None),
            ("/page/7/65536", Some(65536), Some(7)),
            ("/page/7/99999999999", Some(MAX_PAGE), Some(7)),
            ("/page/65536", Some(2), None),
        ] {
            let html = object.is_some() && target.starts_with("/page/");
            assert_eq!(answer(target), bytes.map(|bytes| Answer { bytes, object, html }), "{target}");
        }
    }

    #[test]
    fn the_page_is_text_of_full_length() {
        assert!(page().len() >= MAX_PAGE);
        assert!(page().is_ascii());
    }
}
