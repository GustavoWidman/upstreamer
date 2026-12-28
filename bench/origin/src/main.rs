//! HTTP/1.1 origin for the proxy benchmarks.
//!
//! `GET /bytes/<n>` answers with an n-byte body, any other path with a 2-byte
//! body. `GET /cache/<id>/<n>` answers with an n-byte body that a shared cache may
//! store for an hour (`Cache-Control: public, max-age=3600`), with a strong ETag
//! made of the id and the size, so each id is an object of its own, and the `Date`
//! caches compute its age from. `GET /page/<id>/<n>` is the same with n bytes of HTML that
//! compress like a web page. Request bodies (Content-Length or chunked) are read and discarded.
//! `GET /__stats` reports counters as JSON and is not counted itself.
//!
//! One thread per core, each with its own SO_REUSEPORT listener per address and
//! a single-threaded runtime, so no lock or cross-thread wakeup sits on the
//! request path. `--listen` may repeat: every address serves the same thing,
//! and `/__stats` counts the requests each address after the first took, so a
//! balancing proxy's split is visible.
//!
//! `--log-targets <file>` appends the request target of every counted request to the file, one
//! per line, so a test can check that the URLs a load generator sent reached the origin intact.
//! It writes once per request and is meant for checks, not measured runs.

use std::net::SocketAddr;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const MAX_BODY: usize = 64 << 20;
const READ_CHUNK: usize = 64 << 10;
const MAX_HEAD: usize = 64 << 10;

static REQUESTS: AtomicU64 = AtomicU64::new(0);
static CONNECTIONS: AtomicU64 = AtomicU64::new(0);
static BODY_BYTES_IN: AtomicU64 = AtomicU64::new(0);
static BODY_BYTES_OUT: AtomicU64 = AtomicU64::new(0);
static NON_GET_REQUESTS: AtomicU64 = AtomicU64::new(0);
const MAX_LISTEN: usize = 4;
/// Requests per address after the first. The first address's share is `REQUESTS` minus
/// these, so a single-address origin does no extra counting.
static LISTENER_REQUESTS: [AtomicU64; MAX_LISTEN] = [const { AtomicU64::new(0) }; MAX_LISTEN];
static LISTENERS: OnceLock<usize> = OnceLock::new();
static TARGETS: OnceLock<std::sync::Mutex<std::fs::File>> = OnceLock::new();

fn payload() -> &'static [u8] {
    static PAYLOAD: OnceLock<Vec<u8>> = OnceLock::new();
    PAYLOAD.get_or_init(|| vec![b'x'; MAX_BODY])
}

const MAX_PAGE: usize = 1 << 20;

/// The words of the pages. Those near the front come up most, as in real text.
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

/// An HTML list of articles, the same in every process: markup that repeats around text that does
/// not, so that gzip makes it about four to five times smaller. A page is its first bytes.
fn page() -> &'static [u8] {
    static PAGE: OnceLock<Vec<u8>> = OnceLock::new();
    PAGE.get_or_init(|| {
        let words: Vec<&str> = WORDS.split_whitespace().collect();
        let mut state = 1u64;
        let mut below = move |n: usize| {
            // xorshift64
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
    threads: usize,
}

fn parse_args() -> Args {
    let mut listen = Vec::new();
    let mut threads = std::thread::available_parallelism().map_or(1, |n| n.get());
    let mut it = std::env::args().skip(1);
    while let Some(flag) = it.next() {
        let value = it.next().unwrap_or_else(|| panic!("{flag} needs a value"));
        match flag.as_str() {
            "--listen" => listen.push(value.parse().expect("--listen <addr:port>")),
            "--threads" => threads = value.parse().expect("--threads <n>"),
            "--log-targets" => {
                let file = std::fs::OpenOptions::new().create(true).append(true).open(&value).expect("--log-targets <file>");
                TARGETS.set(std::sync::Mutex::new(file)).expect("one --log-targets");
            }
            _ => panic!("unknown flag {flag}"),
        }
    }
    if listen.is_empty() {
        listen.push("127.0.0.1:18080".parse().unwrap());
    }
    assert!(listen.len() <= MAX_LISTEN, "at most {MAX_LISTEN} --listen addresses");
    Args { listen, threads }
}

fn listener(addr: SocketAddr) -> std::net::TcpListener {
    let socket = socket2::Socket::new(
        socket2::Domain::for_address(addr),
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    )
    .unwrap();
    socket.set_reuse_address(true).unwrap();
    socket.set_reuse_port(true).unwrap();
    socket.set_nonblocking(true).unwrap();
    socket.bind(&addr.into()).unwrap();
    socket.listen(4096).unwrap();
    socket.into()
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
    let workers: Vec<_> = (0..args.threads)
        .map(|_| {
            let std_listeners: Vec<_> = args.listen.iter().map(|&addr| listener(addr)).collect();
            std::thread::spawn(move || {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_io()
                    .build()
                    .unwrap();
                let local = tokio::task::LocalSet::new();
                local.block_on(&rt, async move {
                    let accepts: Vec<_> = std_listeners
                        .into_iter()
                        .enumerate()
                        .map(|(index, std_listener)| {
                            tokio::task::spawn_local(async move {
                                let listener = TcpListener::from_std(std_listener).unwrap();
                                loop {
                                    let Ok((stream, _)) = listener.accept().await else { continue };
                                    CONNECTIONS.fetch_add(1, Ordering::Relaxed);
                                    tokio::task::spawn_local(async move {
                                        let _ = serve(stream, index).await;
                                    });
                                }
                            })
                        })
                        .collect();
                    for accept in accepts {
                        let _ = accept.await;
                    }
                });
            })
        })
        .collect();
    eprintln!("bench-origin listening on {:?} with {} threads", args.listen, args.threads);
    for worker in workers {
        worker.join().unwrap();
    }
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
    response_bytes: Option<usize>,
    /// The id of a cacheable object, which selects the caching fields of its response.
    object: Option<u64>,
    /// Whether the body is a page's text.
    html: bool,
    counted: bool,
}

/// The id and the body size of `/cache/<id>/<n>` and `/page/<id>/<n>`, and whether it is a page.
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
        }
    }
    let target = req.path.unwrap_or("/");
    let path = target.split('?').next().unwrap_or(target);
    let counted = path != "/__stats";
    if counted && let Some(log) = TARGETS.get() {
        use std::io::Write;
        let _ = log.lock().unwrap().write_all(format!("{target}\n").as_bytes());
    }
    if counted && req.method != Some("GET") {
        NON_GET_REQUESTS.fetch_add(1, Ordering::Relaxed);
    }
    let mut object = None;
    let mut html = false;
    let response_bytes = if !counted {
        None
    } else if let Some(n) = path.strip_prefix("/bytes/").and_then(|n| n.parse::<usize>().ok()) {
        Some(n.min(MAX_BODY))
    } else if let Some((id, n, page)) = cacheable(path) {
        object = Some(id);
        html = page;
        Some(n)
    } else {
        Some(2)
    };
    Ok(Some(Head { len, framing, close, expect_continue, response_bytes, object, html, counted }))
}

struct Conn {
    stream: TcpStream,
    buf: Vec<u8>,
    start: usize,
}

impl Conn {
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
        let old = self.buf.len();
        self.buf.resize(old + READ_CHUNK, 0);
        let n = self.stream.read(&mut self.buf[old..]).await?;
        self.buf.truncate(old + n);
        Ok(n > 0)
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
    format!(
        "{{\"requests\":{},\"requests_by_listener\":{:?},\"connections\":{},\"body_bytes_in\":{},\"body_bytes_out\":{},\"non_get_requests\":{}}}",
        requests,
        by_listener,
        CONNECTIONS.load(Ordering::Relaxed),
        BODY_BYTES_IN.load(Ordering::Relaxed),
        BODY_BYTES_OUT.load(Ordering::Relaxed),
        NON_GET_REQUESTS.load(Ordering::Relaxed),
    )
}

async fn serve(stream: TcpStream, listener: usize) -> std::io::Result<()> {
    stream.set_nodelay(true)?;
    let mut conn = Conn { stream, buf: Vec::with_capacity(2 * READ_CHUNK), start: 0 };
    let mut out = Vec::with_capacity(READ_CHUNK);
    loop {
        let head = loop {
            match parse_head(conn.pending()) {
                Ok(Some(head)) => break head,
                Ok(None) if conn.pending().len() < MAX_HEAD => {
                    if !conn.fill().await? {
                        return Ok(());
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
        if head.expect_continue {
            conn.stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await?;
        }
        let body_in = match head.framing {
            Framing::None => 0,
            Framing::Length(n) => {
                conn.skip(n).await?;
                n
            }
            Framing::Chunked => conn.skip_chunked().await?,
        };

        let stats;
        let (status_line, body): (&str, &[u8]) = match head.response_bytes {
            Some(n) if head.html => ("HTTP/1.1 200 OK", &page()[..n]),
            Some(n) => ("HTTP/1.1 200 OK", &payload()[..n]),
            None => {
                stats = stats_json();
                ("HTTP/1.1 200 OK", stats.as_bytes())
            }
        };
        if head.counted {
            REQUESTS.fetch_add(1, Ordering::Relaxed);
            if listener > 0 {
                LISTENER_REQUESTS[listener].fetch_add(1, Ordering::Relaxed);
            }
            BODY_BYTES_IN.fetch_add(body_in as u64, Ordering::Relaxed);
            BODY_BYTES_OUT.fetch_add(body.len() as u64, Ordering::Relaxed);
        }

        out.clear();
        out.extend_from_slice(status_line.as_bytes());
        let content_type = if head.html { "text/html" } else { "application/octet-stream" };
        out.extend_from_slice(b"\r\ncontent-type: ");
        out.extend_from_slice(content_type.as_bytes());
        out.extend_from_slice(b"\r\ncontent-length: ");
        out.extend_from_slice(body.len().to_string().as_bytes());
        if let Some(id) = head.object {
            let date = httpdate::fmt_http_date(std::time::SystemTime::now());
            let fields =
                format!("\r\ncache-control: public, max-age=3600\r\ndate: {date}\r\netag: \"{id}-{}\"", body.len());
            out.extend_from_slice(fields.as_bytes());
        }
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
        if head.close {
            conn.stream.shutdown().await?;
            return Ok(());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn head(target: &str) -> Head {
        parse_head(format!("GET {target} HTTP/1.1\r\nhost: x\r\n\r\n").as_bytes()).unwrap().unwrap()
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
            let head = head(target);
            assert_eq!((head.response_bytes, head.object), (bytes, object), "{target}");
            assert_eq!(head.html, object.is_some() && target.starts_with("/page/"), "{target}");
        }
    }

    #[test]
    fn the_page_is_text_of_full_length() {
        assert!(page().len() >= MAX_PAGE);
        assert!(page().is_ascii());
    }
}
