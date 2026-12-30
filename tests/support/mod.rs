#![allow(dead_code)]

pub mod auth;
pub mod clients;

use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::net::UnixDatagram;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

pub const PATIENCE: Duration = Duration::from_secs(20);

pub struct Proxy {
    child: Child,
    pub addr: SocketAddr,
    pub ready: String,
    config: PathBuf,
    pub reload_socket: PathBuf,
    notify: UnixDatagram,
    _port: Reserved,
    _dir: tempfile::TempDir,
}

pub fn site(routes: Value) -> Value {
    json!([{ "name": "test", "hosts": ["*"], "routes": routes }])
}

impl Proxy {
    pub fn start(sites: Value) -> Proxy {
        Proxy::start_with(sites, json!({}))
    }

    pub fn start_with(sites: Value, top: Value) -> Proxy {
        Proxy::start_program(env!("CARGO_BIN_EXE_upstreamer").as_ref(), sites, top)
    }

    pub fn start_program(binary: &std::path::Path, sites: Value, top: Value) -> Proxy {
        Proxy::start_program_in(&[], binary, sites, top, &[])
    }

    pub fn start_limited(soft: usize, hard: usize, sites: Value, top: Value) -> Proxy {
        let limit = format!("ulimit -Sn {soft} && ulimit -Hn {hard} && exec \"$0\" \"$@\"");
        let binary = env!("CARGO_BIN_EXE_upstreamer").as_ref();
        Proxy::start_program_in(&["sh", "-c", &limit], binary, sites, top, &[])
    }

    pub fn start_in(sites: Value, top: Value, env: &[(&str, &std::path::Path)]) -> Proxy {
        let binary = env!("CARGO_BIN_EXE_upstreamer").as_ref();
        Proxy::start_program_in(&[], binary, sites, top, env)
    }

    pub fn start_debug(sites: Value, top: Value, log: &std::path::Path) -> Proxy {
        let to = format!("exec \"$0\" \"$@\" 2>'{}'", log.display());
        let binary = env!("CARGO_BIN_EXE_upstreamer").as_ref();
        let env = [("UPSTREAMER_DEBUG", "1".as_ref())];
        Proxy::start_program_in(&["sh", "-c", &to], binary, sites, top, &env)
    }

    fn start_program_in(
        under: &[&str],
        binary: &std::path::Path,
        sites: Value,
        top: Value,
        env: &[(&str, &std::path::Path)],
    ) -> Proxy {
        let dir = tempfile::tempdir().unwrap();
        let port = Reserved::new();
        let addr = port.addr;
        let config = dir.path().join("config.json");
        std::fs::write(&config, document(addr, sites, top).to_string()).unwrap();
        let reload_socket = dir.path().join("reload");
        let notify_path = dir.path().join("notify");
        let notify = UnixDatagram::bind(&notify_path).unwrap();
        notify
            .set_read_timeout(Some(Duration::from_millis(50)))
            .unwrap();

        // The proxy gets a process group of its own, so signals reach it through a wrapper.
        let wrap = std::env::var("UPSTREAMER_WRAP").unwrap_or_default();
        let mut words = wrap
            .split_whitespace()
            .chain(under.iter().copied())
            .map(std::ffi::OsStr::new)
            .chain([binary.as_os_str()]);
        let mut command = Command::new(words.next().unwrap());
        let mut child = command
            .args(words)
            .arg("run")
            .arg(&config)
            .arg("--reload-socket")
            .arg(&reload_socket)
            .env("NOTIFY_SOCKET", &notify_path)
            .envs(env.iter().copied())
            .stdin(Stdio::null())
            .process_group(0)
            .spawn()
            .expect("the upstreamer binary starts");
        let deadline = Instant::now() + PATIENCE;
        let mut buf = [0u8; 4096];
        let ready = loop {
            if let Ok(n) = notify.recv(&mut buf) {
                break String::from_utf8_lossy(&buf[..n]).into_owned();
            }
            if let Ok(Some(status)) = child.try_wait() {
                panic!("upstreamer exited at startup: {status}");
            }
            assert!(Instant::now() < deadline, "upstreamer never became ready");
        };
        assert!(ready.starts_with("READY=1"), "{ready}");
        notify.set_read_timeout(Some(PATIENCE)).unwrap();
        Proxy {
            child,
            addr,
            ready,
            config,
            reload_socket,
            notify,
            _port: port,
            _dir: dir,
        }
    }

    pub fn notification(&self) -> String {
        let mut buf = [0u8; 4096];
        let n = self.notify.recv(&mut buf).expect("a notification");
        String::from_utf8_lossy(&buf[..n]).into_owned()
    }

    pub fn reload(&self) -> String {
        self.signal(libc::SIGHUP);
        let reloading = self.notification();
        assert!(reloading.starts_with("RELOADING=1"), "{reloading}");
        let ready = self.notification();
        let status = ready.strip_prefix("READY=1\nSTATUS=").expect("a status");
        status.to_owned()
    }

    pub fn rewrite(&self, sites: Value) {
        self.rewrite_with(sites, json!({}));
    }

    pub fn rewrite_with(&self, sites: Value, top: Value) {
        self.rewrite_raw(document(self.addr, sites, top).to_string().as_bytes());
    }

    pub fn rewrite_raw(&self, bytes: &[u8]) {
        let temp = self.config.with_extension("new");
        std::fs::write(&temp, bytes).unwrap();
        std::fs::rename(temp, &self.config).unwrap();
    }

    pub fn exit_within(&mut self, limit: Duration) -> Option<std::process::ExitStatus> {
        let deadline = Instant::now() + limit;
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                return Some(status);
            }
            if Instant::now() >= deadline {
                return None;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    pub fn signal(&self, signal: libc::c_int) {
        // SAFETY: signals the process group of the child this test started and has not
        // waited for.
        assert_eq!(unsafe { libc::kill(-(self.child.id() as i32), signal) }, 0);
    }

    pub fn client(&self) -> Client {
        Client::connect(self.addr)
    }

    pub fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.addr)
    }
}

impl Drop for Proxy {
    fn drop(&mut self) {
        // A test that stopped the proxy itself leaves no process group to signal.
        // SAFETY: as in `signal`; a failure only means the group is gone.
        unsafe { libc::kill(-(self.child.id() as i32), libc::SIGTERM) };
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if matches!(self.child.try_wait(), Ok(Some(_))) {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn document(addr: SocketAddr, sites: Value, top: Value) -> Value {
    let mut doc = json!({
        "version": 1,
        "workers": 2,
        "listen": { "http": [addr], "https": [] },
        "timeouts": { "shutdown": "1s" },
        "sites": sites,
    });
    for (key, value) in top.as_object().into_iter().flatten() {
        doc[key] = value.clone();
    }
    doc
}

/// A loopback port held by a socket that is bound and never listens. While it lives no
/// other socket is given the port by the kernel, and a socket that binds it by number has to
/// set SO_REUSEPORT, as the proxy does. The hold does not set SO_REUSEADDR: on Linux a socket
/// with SO_REUSEADDR binds a port that a SO_REUSEADDR socket holds without listening, and once
/// that socket listens without SO_REUSEPORT the proxy cannot bind the port. Programs written in
/// Go, such as pebble, bind that way the ports a test chose for them a moment earlier.
pub struct Reserved {
    pub addr: SocketAddr,
    _socket: socket2::Socket,
    udp: Option<socket2::Socket>,
}

impl Reserved {
    #[allow(clippy::new_without_default)]
    pub fn new() -> Reserved {
        use socket2::{Domain, Protocol, Socket, Type};
        let socket = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)).unwrap();
        socket.set_reuse_port(true).unwrap();
        let any: SocketAddr = "127.0.0.1:0".parse().unwrap();
        socket.bind(&any.into()).unwrap();
        let addr = socket.local_addr().unwrap().as_socket().unwrap();
        Reserved {
            addr,
            _socket: socket,
            udp: None,
        }
    }
}

/// A loopback address where connections are refused at once. A port that was merely free a
/// moment ago could go to a server of a test running alongside, which would then answer in
/// place of the refusal. On Linux the port stays held, for as long as the test process runs,
/// by a socket that is bound and never listens: the kernel refuses connections to it, and
/// with neither SO_REUSEADDR nor SO_REUSEPORT set no other socket can bind it. macOS lets a
/// connection to such a socket time out instead of refusing it, so there the port is one that
/// was free a moment ago.
pub fn closed_addr() -> SocketAddr {
    #[cfg(any(target_os = "linux", target_os = "epitaph"))]
    {
        use socket2::{Domain, Protocol, Socket, Type};
        let socket = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)).unwrap();
        let any: SocketAddr = "127.0.0.1:0".parse().unwrap();
        socket.bind(&any.into()).unwrap();
        let addr = socket.local_addr().unwrap().as_socket().unwrap();
        std::mem::forget(socket);
        addr
    }
    #[cfg(not(any(target_os = "linux", target_os = "epitaph")))]
    {
        TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
    }
}

pub struct Origin {
    pub addr: SocketAddr,
    accepted: Arc<AtomicUsize>,
}

impl Origin {
    pub fn start(serve: impl Fn(TcpStream, usize) + Send + Sync + 'static) -> Origin {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let accepted = Arc::new(AtomicUsize::new(0));
        let serve = Arc::new(serve);
        std::thread::spawn({
            let accepted = accepted.clone();
            move || {
                for stream in listener.incoming() {
                    let Ok(stream) = stream else { return };
                    stream.set_read_timeout(Some(PATIENCE)).unwrap();
                    let index = accepted.fetch_add(1, Ordering::SeqCst);
                    let serve = serve.clone();
                    std::thread::spawn(move || serve(stream, index));
                }
            }
        });
        Origin { addr, accepted }
    }

    pub fn answering(answer: impl Fn(&Request) -> Vec<u8> + Send + Sync + 'static) -> Origin {
        Origin::start(move |stream, _| {
            let mut conn = Client::over(stream);
            while let Some(request) = conn.request() {
                if conn.send(&answer(&request)).is_err() {
                    return;
                }
            }
        })
    }

    pub fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    pub fn connections(&self) -> usize {
        self.accepted.load(Ordering::SeqCst)
    }
}

#[derive(Debug, Clone)]
pub struct Request {
    pub head: String,
    pub body: Vec<u8>,
}

impl Request {
    pub fn line(&self) -> &str {
        self.head.lines().next().unwrap_or_default()
    }
    pub fn header(&self, name: &str) -> Option<&str> {
        header(&self.head, name)
    }
}

#[derive(Debug, Clone)]
pub struct Response {
    pub status: u16,
    pub head: String,
    pub body: Vec<u8>,
}

impl Response {
    pub fn header(&self, name: &str) -> Option<&str> {
        header(&self.head, name)
    }
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

pub fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines().skip(1).find_map(|line| {
        let (field, value) = line.split_once(':')?;
        field.eq_ignore_ascii_case(name).then(|| value.trim())
    })
}

pub struct Client {
    reader: BufReader<TcpStream>,
}

impl Client {
    pub fn connect(addr: SocketAddr) -> Client {
        let stream = TcpStream::connect(addr).expect("the proxy accepts");
        stream.set_read_timeout(Some(PATIENCE)).unwrap();
        stream.set_nodelay(true).unwrap();
        Client::over(stream)
    }

    pub fn over(stream: TcpStream) -> Client {
        Client {
            reader: BufReader::new(stream),
        }
    }

    pub fn stream(&self) -> &TcpStream {
        self.reader.get_ref()
    }

    pub fn send(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        self.reader.get_mut().write_all(bytes)
    }

    pub fn roundtrip(&mut self, request: &str) -> Response {
        self.send(request.as_bytes()).unwrap();
        let head_only = request.starts_with("HEAD ");
        self.response(head_only).expect("a response")
    }

    pub fn get(&mut self, path: &str) -> Response {
        self.roundtrip(&format!("GET {path} HTTP/1.1\r\nHost: test\r\n\r\n"))
    }

    pub fn head(&mut self) -> Option<String> {
        let mut head = String::new();
        loop {
            let mut line = String::new();
            match self.reader.read_line(&mut line) {
                Ok(0) if head.is_empty() => return None,
                Ok(0) => panic!("the peer closed inside a head: {head:?}"),
                Ok(_) => {}
                Err(e) if head.is_empty() && e.kind() == std::io::ErrorKind::ConnectionReset => {
                    return None;
                }
                Err(e) => panic!("reading a head after {head:?}: {e}"),
            }
            head.push_str(&line);
            if line == "\r\n" {
                return Some(head);
            }
        }
    }

    pub fn head_line(&mut self) -> String {
        let mut line = String::new();
        self.reader.read_line(&mut line).expect("a line arrives");
        line
    }

    pub fn bytes(&mut self, n: usize) -> Vec<u8> {
        let mut bytes = vec![0; n];
        self.reader
            .read_exact(&mut bytes)
            .expect("the bytes arrive");
        bytes
    }

    pub fn rest(&mut self) -> Vec<u8> {
        let mut bytes = Vec::new();
        match self.reader.read_to_end(&mut bytes) {
            Ok(_) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => bytes,
            Err(e) => panic!("reading to the end: {e}"),
        }
    }

    pub fn closed(&mut self) -> bool {
        let mut byte = [0u8; 1];
        match self.reader.read(&mut byte) {
            Ok(0) => true,
            Ok(_) => false,
            Err(e) => e.kind() == std::io::ErrorKind::ConnectionReset,
        }
    }

    pub fn chunked_raw(&mut self) -> Vec<u8> {
        let mut raw = Vec::new();
        loop {
            let mut line = Vec::new();
            self.reader.read_until(b'\n', &mut line).unwrap();
            assert!(line.ends_with(b"\r\n"), "a chunk size line: {line:?}");
            let digits = line.split(|&b| b == b';' || b == b'\r').next().unwrap();
            let size = usize::from_str_radix(std::str::from_utf8(digits).unwrap().trim(), 16)
                .expect("a chunk size");
            raw.extend_from_slice(&line);
            if size == 0 {
                loop {
                    let mut trailer = Vec::new();
                    self.reader.read_until(b'\n', &mut trailer).unwrap();
                    raw.extend_from_slice(&trailer);
                    if trailer == b"\r\n" {
                        return raw;
                    }
                }
            }
            raw.extend_from_slice(&self.bytes(size + 2));
        }
    }

    pub fn response(&mut self, head_only: bool) -> Option<Response> {
        let head = self.head()?;
        let status: u16 = head
            .split(' ')
            .nth(1)
            .and_then(|code| code.parse().ok())
            .unwrap_or_else(|| panic!("a status line: {head:?}"));
        let bodiless = head_only || status < 200 || status == 204 || status == 304;
        let body = if bodiless {
            Vec::new()
        } else if let Some(length) = header(&head, "content-length") {
            self.bytes(length.parse().expect("a length"))
        } else if header(&head, "transfer-encoding").is_some() {
            dechunk(&self.chunked_raw())
        } else {
            self.rest()
        };
        Some(Response { status, head, body })
    }

    pub fn request(&mut self) -> Option<Request> {
        let head = self.head()?;
        let body = if let Some(length) = header(&head, "content-length") {
            self.bytes(length.parse().expect("a length"))
        } else if header(&head, "transfer-encoding").is_some() {
            self.chunked_raw()
        } else {
            Vec::new()
        };
        Some(Request { head, body })
    }
}

pub fn dechunk(raw: &[u8]) -> Vec<u8> {
    let mut data = Vec::new();
    let mut rest = raw;
    loop {
        let line_end = rest.windows(2).position(|w| w == b"\r\n").unwrap();
        let digits = rest[..line_end].split(|&b| b == b';').next().unwrap();
        let size = usize::from_str_radix(std::str::from_utf8(digits).unwrap().trim(), 16).unwrap();
        if size == 0 {
            return data;
        }
        let start = line_end + 2;
        data.extend_from_slice(&rest[start..start + size]);
        rest = &rest[start + size + 2..];
    }
}

pub fn ok(body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

pub fn sha256(bytes: &[u8]) -> String {
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, bytes);
    digest.as_ref().iter().map(|b| format!("{b:02x}")).collect()
}

pub fn payload(len: usize) -> Vec<u8> {
    let mut state = 0x2545_f491_4f6c_dd1du64;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state as u8
        })
        .collect()
}

pub fn curl(args: &[&str]) -> Option<Output> {
    match Command::new("curl")
        .args(["--silent", "--show-error", "--max-time", "20"])
        .args(args)
        .output()
    {
        Ok(output) => Some(output),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            eprintln!("skipped: curl is not installed");
            None
        }
        Err(e) => panic!("curl: {e}"),
    }
}

pub fn eventually(what: &str, condition: impl Fn() -> bool) {
    let deadline = Instant::now() + PATIENCE;
    while !condition() {
        assert!(Instant::now() < deadline, "never happened: {what}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

pub fn websocket_accept(key: &str) -> String {
    let mut input = key.as_bytes().to_vec();
    input.extend_from_slice(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA1_FOR_LEGACY_USE_ONLY, &input);
    base64(digest.as_ref())
}

pub fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for group in bytes.chunks(3) {
        let n = group
            .iter()
            .enumerate()
            .fold(0u32, |n, (i, &b)| n | u32::from(b) << (16 - 8 * i));
        for i in 0..4 {
            if i <= group.len() {
                out.push(ALPHABET[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

pub fn websocket_frame(opcode: u8, payload: &[u8], mask: Option<[u8; 4]>) -> Vec<u8> {
    assert!(payload.len() < 126, "short frames only");
    let mut frame = vec![
        0x80 | opcode,
        payload.len() as u8 | if mask.is_some() { 0x80 } else { 0 },
    ];
    match mask {
        Some(mask) => {
            frame.extend_from_slice(&mask);
            frame.extend(payload.iter().enumerate().map(|(i, b)| b ^ mask[i % 4]));
        }
        None => frame.extend_from_slice(payload),
    }
    frame
}

pub fn read_websocket_frame(conn: &mut Client) -> (u8, Vec<u8>) {
    let header = conn.bytes(2);
    let len = usize::from(header[1] & 0x7f);
    assert!(len < 126, "short frames only");
    let mask = (header[1] & 0x80 != 0).then(|| conn.bytes(4));
    let mut payload = conn.bytes(len);
    if let Some(mask) = mask {
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= mask[i % 4];
        }
    }
    (header[0] & 0x0f, payload)
}
