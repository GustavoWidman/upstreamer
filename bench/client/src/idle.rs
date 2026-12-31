//! Idle HTTP/2, HTTP/3 and WebSocket connections: opens N of them, gets one answer on each, leaves them
//! alone, then checks that each still answers. Its lines are those of harness/idle_client.py,
//! which does the same over HTTP/1.1: `BENCH_IDLE_READY ...` once every connection has its first
//! answer, and `BENCH_IDLE_RESULT {json}` at the end.
//!
//! One thread drives all of them. A connection that is left alone is still driven: it answers
//! pings and takes what the server sends.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::rc::Rc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use quiche::h3::NameValue;
use serde_json::{Value, json};
use tokio::net::UdpSocket;
use tokio::sync::{Notify, Semaphore};

use crate::h3::{SCRATCH, flush};
use crate::replay::{quic_config, tls_connector};
use crate::sys;
use crate::trace::Protocol;
use crate::ws::{Failure, WebSocket};

/// Longer than any run, so a connection ends by the server's timeout or not at all.
const NEVER_MS: u64 = 3_600_000;
/// The bytes of a WebSocket's message.
const MESSAGE: usize = 64;

#[derive(Clone, Copy, Debug)]
pub enum Kind {
    H2,
    H3,
    WebSocket,
}

impl Kind {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "h2" => Ok(Self::H2),
            "h3" => Ok(Self::H3),
            "ws" => Ok(Self::WebSocket),
            _ => Err(format!(
                "unknown protocol {s:?}: h2, h3 or ws (harness/idle_client.py holds HTTP/1.1)"
            )),
        }
    }
}

pub struct Config {
    pub target: SocketAddr,
    pub kind: Kind,
    pub sni: String,
    pub path: String,
    pub connections: usize,
    /// How many may open or ask at once.
    pub concurrency: usize,
    pub hold: Duration,
    pub timeout: Duration,
}

/// One connection, whose requests are a GET with a small answer or a message that comes back.
trait Idle: Sized {
    async fn open(cfg: &Shared) -> Result<Self, Failure>;
    /// The status of the answer to one request, whose body has been read.
    async fn ask(&mut self) -> Result<u16, Failure>;
    /// Keeps the connection going until the `other` future is done.
    async fn wait<T>(&mut self, other: impl Future<Output = T>) -> Result<T, Failure>;
    /// Ends the connection in a way that leaves none of the proxy's ports taken, where there is one.
    async fn leave(&mut self) {}
}

struct Shared {
    cfg: Config,
    authority: String,
    tls: boring::ssl::SslConnector,
    quic: RefCell<quiche::Config>,
    h3: quiche::h3::Config,
}

struct Http2 {
    requests: h2::client::SendRequest<Bytes>,
    uri: String,
    driver: tokio::task::JoinHandle<()>,
}

impl Idle for Http2 {
    async fn open(s: &Shared) -> Result<Self, Failure> {
        let sock = sys::socket(s.cfg.target, None, socket2::Type::STREAM).map_err(|_| "socket")?;
        let tcp = tokio::net::TcpSocket::from_std_stream(sock.into())
            .connect(s.cfg.target)
            .await
            .map_err(|_| "connect")?;
        tcp.set_nodelay(true).map_err(|_| "socket")?;
        let mut tls = s.tls.configure().map_err(|_| "handshake")?;
        tls.set_verify_hostname(false);
        let tls = tokio_boring::connect(tls, &s.cfg.sni, tcp)
            .await
            .map_err(|_| "handshake")?;
        if tls.ssl().selected_alpn_protocol() != Some(b"h2") {
            return Err("no h2");
        }
        let (requests, conn) = h2::client::Builder::new()
            .enable_push(false)
            .handshake::<_, Bytes>(tls)
            .await
            .map_err(|_| "handshake")?;
        let driver = tokio::task::spawn_local(async move {
            let _ = conn.await;
        });
        Ok(Self {
            requests,
            uri: format!("https://{}{}", s.authority, s.cfg.path),
            driver,
        })
    }

    async fn ask(&mut self) -> Result<u16, Failure> {
        let request = http::Request::get(&self.uri).body(()).expect("request");
        let mut client = self.requests.clone().ready().await.map_err(|_| "closed")?;
        let (answer, _) = client.send_request(request, true).map_err(|_| "closed")?;
        let answer = answer.await.map_err(|_| "closed")?;
        let status = answer.status().as_u16();
        let mut body = answer.into_body();
        while let Some(chunk) = body.data().await {
            let chunk = chunk.map_err(|_| "closed")?;
            let _ = body.flow_control().release_capacity(chunk.len());
        }
        Ok(status)
    }

    async fn wait<T>(&mut self, other: impl Future<Output = T>) -> Result<T, Failure> {
        tokio::select! {
            done = other => Ok(done),
            _ = &mut self.driver => Err("closed"),
        }
    }
}

struct Http3 {
    conn: quiche::Connection,
    h3: Option<quiche::h3::Connection>,
    sock: UdpSocket,
    info: quiche::RecvInfo,
    request: Vec<quiche::h3::Header>,
}

impl Http3 {
    /// Sends what is due, then waits for a datagram or a timer and handles it.
    async fn step(&mut self) -> Result<(), Failure> {
        flush(&mut self.conn, &self.sock)
            .await
            .map_err(|_| "closed")?;
        if self.conn.is_closed() {
            return Err("closed");
        }
        let due = self.conn.timeout_instant();
        tokio::select! {
            ready = self.sock.readable() => ready.map_err(|_| "closed")?,
            () = async {
                match due {
                    Some(at) => tokio::time::sleep_until(at.into()).await,
                    None => std::future::pending().await,
                }
            } => {}
        }
        if due.is_some_and(|at| at <= Instant::now()) {
            self.conn.on_timeout();
        }
        SCRATCH.with(|b| {
            let mut b = b.borrow_mut();
            loop {
                match self.sock.try_recv(&mut b) {
                    Ok(n) => {
                        let _ = self.conn.recv(&mut b[..n], self.info);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => return Ok(()),
                    Err(_) => return Err("closed"),
                }
            }
        })?;
        flush(&mut self.conn, &self.sock)
            .await
            .map_err(|_| "closed")
    }
}

impl Idle for Http3 {
    async fn open(s: &Shared) -> Result<Self, Failure> {
        let target = s.cfg.target;
        let sock = sys::socket(target, None, socket2::Type::DGRAM)
            .and_then(|sock| UdpSocket::from_std(sock.into()))
            .map_err(|_| "socket")?;
        sock.connect(target).await.map_err(|_| "connect")?;
        let local = sock.local_addr().map_err(|_| "socket")?;
        // A client's port is its own among those of its address, and so is an ID made of it.
        let mut id = [0u8; 16];
        id[..2].copy_from_slice(&local.port().to_be_bytes());
        let id = quiche::ConnectionId::from_ref(&id);
        let conn = quiche::connect(
            Some(&s.cfg.sni),
            &id,
            local,
            target,
            &mut s.quic.borrow_mut(),
        )
        .map_err(|_| "handshake")?;
        let field =
            |name: &str, value: &str| quiche::h3::Header::new(name.as_bytes(), value.as_bytes());
        let mut c = Self {
            conn,
            h3: None,
            sock,
            info: quiche::RecvInfo {
                from: target,
                to: local,
            },
            request: vec![
                field(":method", "GET"),
                field(":scheme", "https"),
                field(":authority", &s.authority),
                field(":path", &s.cfg.path),
            ],
        };
        while !c.conn.is_established() {
            c.step().await.map_err(|_| "handshake")?;
        }
        let h3 = quiche::h3::Connection::with_transport(&mut c.conn, &s.h3);
        c.h3 = Some(h3.map_err(|_| "handshake")?);
        Ok(c)
    }

    async fn ask(&mut self) -> Result<u16, Failure> {
        let mut asked = None;
        let mut status = 0;
        loop {
            let h3 = self.h3.as_mut().expect("an open connection");
            if asked.is_none() {
                match h3.send_request(&mut self.conn, &self.request, true) {
                    Ok(id) => asked = Some(id),
                    Err(
                        quiche::h3::Error::StreamBlocked
                        | quiche::h3::Error::TransportError(quiche::Error::StreamLimit),
                    ) => {}
                    Err(_) => return Err("closed"),
                }
            }
            loop {
                match h3.poll(&mut self.conn) {
                    Ok((id, quiche::h3::Event::Headers { list, .. })) if Some(id) == asked => {
                        let field = list.iter().find(|f| f.name() == b":status");
                        status = field
                            .and_then(|f| std::str::from_utf8(f.value()).ok()?.parse().ok())
                            .unwrap_or(0);
                    }
                    Ok((id, quiche::h3::Event::Data)) => {
                        SCRATCH.with(|b| {
                            let mut b = b.borrow_mut();
                            while h3.recv_body(&mut self.conn, id, &mut b).is_ok() {}
                        });
                    }
                    Ok((id, quiche::h3::Event::Finished)) if Some(id) == asked => {
                        return Ok(status);
                    }
                    Ok((id, quiche::h3::Event::Reset(_))) if Some(id) == asked => {
                        return Err("reset");
                    }
                    Ok(_) => {}
                    Err(quiche::h3::Error::Done) => break,
                    Err(_) => return Err("closed"),
                }
            }
            self.step().await?;
        }
    }

    async fn wait<T>(&mut self, other: impl Future<Output = T>) -> Result<T, Failure> {
        tokio::pin!(other);
        loop {
            tokio::select! {
                done = &mut other => return Ok(done),
                stepped = self.step() => stepped?,
            }
        }
    }
}

impl Idle for WebSocket {
    async fn open(s: &Shared) -> Result<Self, Failure> {
        WebSocket::open(s.cfg.target, &s.tls, &s.cfg.sni, &s.cfg.path).await
    }

    async fn ask(&mut self) -> Result<u16, Failure> {
        Ok(if self.echo(&[b'x'; MESSAGE]).await? {
            200
        } else {
            500
        })
    }

    async fn wait<T>(&mut self, other: impl Future<Output = T>) -> Result<T, Failure> {
        tokio::select! {
            done = other => Ok(done),
            why = self.idle() => Err(why),
        }
    }

    async fn leave(&mut self) {
        self.close().await;
    }
}

#[derive(Default)]
struct Tally {
    opened: usize,
    settled: usize,
    alive: usize,
    statuses: BTreeMap<u16, usize>,
    errors: BTreeMap<&'static str, usize>,
}

async fn connection<C: Idle>(
    s: Rc<Shared>,
    opening: Rc<Semaphore>,
    tally: Rc<RefCell<Tally>>,
    settled: Rc<Notify>,
    again: Rc<Semaphore>,
) {
    let timeout = s.cfg.timeout;
    let opened = {
        let _permit = opening.acquire().await.expect("semaphore");
        tokio::time::timeout(timeout, async {
            let mut c = C::open(&s).await?;
            let status = c.ask().await?;
            Ok::<_, Failure>((c, status))
        })
        .await
        .unwrap_or(Err("timeout"))
    };
    let mut c = {
        let mut t = tally.borrow_mut();
        t.settled += 1;
        settled.notify_one();
        match opened {
            Ok((c, status)) => {
                t.opened += 1;
                *t.statuses.entry(status).or_default() += 1;
                c
            }
            Err(why) => {
                *t.errors.entry(why).or_default() += 1;
                return;
            }
        }
    };
    let Ok(_permit) = c.wait(again.acquire()).await else {
        return;
    };
    if matches!(tokio::time::timeout(timeout, c.ask()).await, Ok(Ok(200))) {
        tally.borrow_mut().alive += 1;
        let _ = tokio::time::timeout(timeout, c.leave()).await;
    }
}

async fn all<C: Idle + 'static>(s: Rc<Shared>) -> Value {
    let start = Instant::now();
    let tally = Rc::new(RefCell::new(Tally::default()));
    let opening = Rc::new(Semaphore::new(s.cfg.concurrency));
    let settled = Rc::new(Notify::new());
    // As few ask again at once as opened at once: all of them together would be another load.
    let again = Rc::new(Semaphore::new(0));
    let mut tasks = tokio::task::JoinSet::new();
    for _ in 0..s.cfg.connections {
        tasks.spawn_local(connection::<C>(
            s.clone(),
            opening.clone(),
            tally.clone(),
            settled.clone(),
            again.clone(),
        ));
    }
    while tally.borrow().settled < s.cfg.connections {
        settled.notified().await;
    }
    let open_s = start.elapsed().as_secs_f64();
    println!(
        "BENCH_IDLE_READY open={} seconds={open_s:.2}",
        tally.borrow().opened
    );
    tokio::time::sleep(s.cfg.hold).await;
    again.add_permits(s.cfg.concurrency);
    while tasks.join_next().await.is_some() {}
    let t = tally.borrow();
    json!({
        "connections": s.cfg.connections,
        "opened": t.opened,
        "open_seconds": open_s,
        "statuses": t.statuses,
        "errors": t.errors,
        "alive_after_hold": t.alive,
        "hold_seconds": s.cfg.hold.as_secs_f64(),
    })
}

pub fn run(cfg: Config) -> Value {
    let window = sys::udp_window(cfg.target).expect("UDP socket");
    let mut quic = quic_config(window);
    quic.set_max_idle_timeout(NEVER_MS);
    let s = Rc::new(Shared {
        authority: format!("{}:{}", cfg.sni, cfg.target.port()),
        tls: tls_connector(match cfg.kind {
            Kind::WebSocket => Protocol::H1,
            _ => Protocol::H2,
        }),
        quic: RefCell::new(quic),
        h3: quiche::h3::Config::new().expect("h3 config"),
        cfg,
    });
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let local = tokio::task::LocalSet::new();
    local.block_on(&rt, async {
        match s.cfg.kind {
            Kind::H2 => all::<Http2>(s).await,
            Kind::H3 => all::<Http3>(s).await,
            Kind::WebSocket => all::<WebSocket>(s).await,
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const CONNECTIONS: usize = 40;

    fn against_the_sink(kind: Kind, path: &str) -> Value {
        let dir = std::env::temp_dir().join(format!(
            "bench-client-idle-{kind:?}{}-{}",
            path.replace('/', "-"),
            std::process::id()
        ));
        let (cert, key) = crate::h3::tests::certificate(&dir);
        let target = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        std::thread::spawn(move || crate::sink::run(target, cert, key, 1, Vec::new()));
        while std::net::TcpStream::connect(target).is_err() {
            std::thread::sleep(Duration::from_millis(10));
        }
        let result = run(Config {
            target,
            kind,
            sni: "localhost".into(),
            path: path.into(),
            connections: CONNECTIONS,
            concurrency: 8,
            hold: Duration::from_millis(200),
            timeout: Duration::from_secs(10),
        });
        std::fs::remove_dir_all(&dir).unwrap();
        result
    }

    #[test]
    fn every_connection_answers_before_and_after_it_was_idle() {
        for kind in [Kind::H2, Kind::H3] {
            let r = against_the_sink(kind, "/bytes/2");
            assert_eq!(r["statuses"]["200"], CONNECTIONS, "{r}");
            assert_eq!(r["alive_after_hold"], CONNECTIONS, "{r}");
        }
    }

    #[test]
    fn a_connection_that_does_not_open_is_an_error() {
        // The sink speaks no WebSocket.
        let r = against_the_sink(Kind::WebSocket, "/echo");
        assert_eq!(
            (&r["opened"], &r["errors"]["refused"]),
            (&json!(0), &json!(CONNECTIONS)),
            "{r}"
        );
    }
}
