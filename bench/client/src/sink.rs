//! The far end of a `direct` run: answers `GET /bytes/<n>` with n bytes over HTTP/1.1 and
//! HTTP/2 on TLS (ALPN picks) and over HTTP/3 on QUIC, on one port. It does what a proxy's
//! client side does and nothing behind it, so a client sending to it runs out of CPU, or shows
//! by its idle time that it has room, before the far end does.
//!
//! One thread per CPU, each with a single-threaded runtime and its own SO_REUSEPORT TCP
//! listener and UDP socket. The kernel hashes each connection's addresses to one socket, so a
//! QUIC connection's datagrams always reach the thread that holds it. Every thread shares one
//! TLS context and one QUIC configuration, so a ticket one thread issued resumes on another.

use std::cell::RefCell;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Instant;

use boring::ssl::{AlpnError, SslAcceptor, SslFiletype, SslMethod};
use bytes::Bytes;
use quiche::h3::NameValue;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::mpsc;

const MAX_BODY: usize = 64 << 20;
const CONN_ID_LEN: usize = 16;

fn payload() -> &'static Bytes {
    static P: OnceLock<Bytes> = OnceLock::new();
    P.get_or_init(|| Bytes::from(vec![b'x'; MAX_BODY]))
}

fn size(path: &str) -> usize {
    let path = path.split('?').next().unwrap_or(path);
    path.strip_prefix("/bytes/")
        .and_then(|n| n.parse::<usize>().ok())
        .map_or(2, |n| n.min(MAX_BODY))
}

fn reuseport(addr: SocketAddr, kind: socket2::Type) -> socket2::Socket {
    let proto = if kind == socket2::Type::STREAM {
        socket2::Protocol::TCP
    } else {
        socket2::Protocol::UDP
    };
    let s = socket2::Socket::new(socket2::Domain::for_address(addr), kind, Some(proto))
        .expect("socket");
    s.set_reuse_address(true).expect("SO_REUSEADDR");
    #[cfg(unix)]
    s.set_reuse_port(true).expect("SO_REUSEPORT");
    s.set_nonblocking(true).expect("nonblocking");
    s.bind(&addr.into())
        .unwrap_or_else(|e| panic!("bind {addr}: {e}"));
    if kind == socket2::Type::STREAM {
        s.listen(4096).expect("listen");
    } else {
        // One socket per thread takes every connection's datagrams.
        s.set_recv_buffer_size(4 << 20).expect("SO_RCVBUF");
    }
    s
}

pub fn run(listen: SocketAddr, cert: PathBuf, key: PathBuf, threads: usize, cpus: Vec<usize>) {
    let mut b = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).expect("TLS context");
    b.set_certificate_chain_file(&cert).expect("certificate");
    b.set_private_key_file(&key, SslFiletype::PEM).expect("key");
    b.set_alpn_select_callback(|_, client| {
        boring::ssl::select_next_proto(b"\x02h2\x08http/1.1", client).ok_or(AlpnError::NOACK)
    });
    let acceptor = Arc::new(b.build());

    let mut q = quiche::Config::new(quiche::PROTOCOL_VERSION).expect("QUIC config");
    q.load_cert_chain_from_pem_file(cert.to_str().expect("cert path"))
        .expect("certificate");
    q.load_priv_key_from_pem_file(key.to_str().expect("key path"))
        .expect("key");
    q.set_application_protos(quiche::h3::APPLICATION_PROTOCOL)
        .expect("ALPN");
    q.set_max_idle_timeout(75_000);
    q.set_initial_max_data(16 << 20);
    q.set_initial_max_stream_data_bidi_local(16 << 20);
    q.set_initial_max_stream_data_bidi_remote(1 << 20);
    q.set_initial_max_stream_data_uni(1 << 20);
    q.set_initial_max_streams_bidi(128);
    q.set_initial_max_streams_uni(16);
    q.set_disable_active_migration(true);
    let quic = Arc::new(Mutex::new(q));

    payload();
    let workers: Vec<_> = (0..threads)
        .map(|i| {
            let (acceptor, quic, cpu) = (acceptor.clone(), quic.clone(), cpus.get(i).copied());
            let tcp = reuseport(listen, socket2::Type::STREAM);
            let udp = reuseport(listen, socket2::Type::DGRAM);
            std::thread::spawn(move || {
                if let Some(cpu) = cpu {
                    crate::sys::pin(cpu).expect("pin to CPU");
                }
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("runtime");
                let local = tokio::task::LocalSet::new();
                local.block_on(&rt, async move {
                    let tcp = TcpListener::from_std(tcp.into()).expect("listener");
                    let udp = Rc::new(UdpSocket::from_std(udp.into()).expect("UDP socket"));
                    tokio::task::spawn_local(quic_loop(udp, quic, i as u64));
                    loop {
                        let Ok((stream, _)) = tcp.accept().await else {
                            continue;
                        };
                        let acceptor = acceptor.clone();
                        tokio::task::spawn_local(async move {
                            let _ = stream.set_nodelay(true);
                            let Ok(tls) = tokio_boring::accept(&acceptor, stream).await else {
                                return;
                            };
                            if tls.ssl().selected_alpn_protocol() == Some(b"h2") {
                                let _ = serve_h2(tls).await;
                            } else {
                                let _ = serve_h1(tls).await;
                            }
                        });
                    }
                });
            })
        })
        .collect();
    eprintln!("bench-client sink listening on {listen} (TCP and UDP) with {threads} threads");
    for w in workers {
        let _ = w.join();
    }
}

async fn serve_h1<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    mut io: S,
) -> std::io::Result<()> {
    let mut buf = Vec::with_capacity(16 << 10);
    let mut head = Vec::with_capacity(128);
    loop {
        let (len, n, close, body) = loop {
            let mut hs = [httparse::EMPTY_HEADER; 64];
            let mut req = httparse::Request::new(&mut hs);
            match req.parse(&buf) {
                Ok(httparse::Status::Complete(len)) => {
                    let mut close = false;
                    let mut body = 0usize;
                    for h in req.headers.iter() {
                        if h.name.eq_ignore_ascii_case("connection")
                            && h.value.eq_ignore_ascii_case(b"close")
                        {
                            close = true;
                        } else if h.name.eq_ignore_ascii_case("content-length") {
                            body = std::str::from_utf8(h.value)
                                .ok()
                                .and_then(|v| v.trim().parse().ok())
                                .unwrap_or(0);
                        }
                    }
                    break (len, size(req.path.unwrap_or("/")), close, body);
                }
                Ok(httparse::Status::Partial) if buf.len() < 64 << 10 => {
                    let old = buf.len();
                    buf.resize(old + (16 << 10), 0);
                    let r = io.read(&mut buf[old..]).await;
                    let got = *r.as_ref().unwrap_or(&0);
                    buf.truncate(old + got);
                    if got == 0 {
                        return Ok(());
                    }
                }
                _ => return Ok(()),
            }
        };
        buf.drain(..len);
        let mut left = body;
        while left > 0 {
            if buf.is_empty() {
                buf.resize(16 << 10, 0);
                let got = io.read(&mut buf).await?;
                buf.truncate(got);
                if got == 0 {
                    return Ok(());
                }
            }
            let take = left.min(buf.len());
            buf.drain(..take);
            left -= take;
        }
        head.clear();
        head.extend_from_slice(
            b"HTTP/1.1 200 OK\r\ncontent-type: application/octet-stream\r\ncontent-length: ",
        );
        head.extend_from_slice(n.to_string().as_bytes());
        head.extend_from_slice(b"\r\n\r\n");
        if n <= 16 << 10 {
            head.extend_from_slice(&payload()[..n]);
            io.write_all(&head).await?;
        } else {
            io.write_all(&head).await?;
            io.write_all(&payload()[..n]).await?;
        }
        if close {
            return io.shutdown().await;
        }
    }
}

async fn serve_h2<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + 'static>(
    io: S,
) -> Result<(), h2::Error> {
    let mut conn = h2::server::Builder::new()
        .max_concurrent_streams(128)
        .handshake::<_, Bytes>(io)
        .await?;
    while let Some(next) = conn.accept().await {
        let (req, mut respond) = next?;
        tokio::task::spawn_local(async move {
            let n = size(req.uri().path_and_query().map_or("/", |p| p.as_str()));
            let resp = http::Response::builder()
                .status(200)
                .header("content-type", "application/octet-stream")
                .header("content-length", n)
                .body(())
                .expect("response");
            let Ok(mut send) = respond.send_response(resp, n == 0) else {
                return;
            };
            let mut off = 0;
            while off < n {
                send.reserve_capacity(n - off);
                let Some(Ok(cap)) = std::future::poll_fn(|cx| send.poll_capacity(cx)).await else {
                    return;
                };
                let end = (off + cap).min(n);
                if send.send_data(payload().slice(off..end), end == n).is_err() {
                    return;
                }
                off = end;
            }
        });
    }
    Ok(())
}

type Conns = Rc<RefCell<HashMap<Vec<u8>, mpsc::UnboundedSender<(Vec<u8>, SocketAddr)>>>>;

async fn quic_loop(sock: Rc<UdpSocket>, cfg: Arc<Mutex<quiche::Config>>, thread: u64) {
    let local = sock.local_addr().expect("local address");
    let conns: Conns = Rc::new(RefCell::new(HashMap::new()));
    let mut buf = vec![0u8; 65_536];
    let mut next_id = thread << 48;
    loop {
        let Ok((n, from)) = sock.recv_from(&mut buf).await else {
            continue;
        };
        let Ok(hdr) = quiche::Header::from_slice(&mut buf[..n], CONN_ID_LEN) else {
            continue;
        };
        let known = conns.borrow().get(hdr.dcid.as_ref()).cloned();
        if let Some(tx) = known {
            let _ = tx.send((buf[..n].to_vec(), from));
            continue;
        }
        if hdr.ty != quiche::Type::Initial {
            continue;
        }
        next_id += 1;
        let mut scid = [0u8; CONN_ID_LEN];
        scid[..8].copy_from_slice(&crate::dist::mix(next_id).to_le_bytes());
        scid[8..].copy_from_slice(&next_id.to_le_bytes());
        let conn = {
            let mut c = cfg.lock().expect("QUIC config");
            match quiche::accept(
                &quiche::ConnectionId::from_ref(&scid),
                None,
                local,
                from,
                &mut c,
            ) {
                Ok(c) => c,
                Err(_) => continue,
            }
        };
        let (tx, rx) = mpsc::unbounded_channel();
        let ids = vec![scid.to_vec(), hdr.dcid.to_vec()];
        for id in &ids {
            conns.borrow_mut().insert(id.clone(), tx.clone());
        }
        let _ = tx.send((buf[..n].to_vec(), from));
        tokio::task::spawn_local(quic_conn(conn, rx, sock.clone(), local, conns.clone(), ids));
    }
}

async fn quic_send(conn: &mut quiche::Connection, sock: &UdpSocket, out: &mut [u8]) {
    loop {
        match conn.send(out) {
            Ok((n, info)) => {
                if sock.try_send_to(&out[..n], info.to).is_err() {
                    let _ = sock.send_to(&out[..n], info.to).await;
                }
            }
            Err(_) => return,
        }
    }
}

async fn quic_conn(
    mut conn: quiche::Connection,
    mut rx: mpsc::UnboundedReceiver<(Vec<u8>, SocketAddr)>,
    sock: Rc<UdpSocket>,
    local: SocketAddr,
    conns: Conns,
    ids: Vec<Vec<u8>>,
) {
    let mut out = vec![0u8; 1500];
    let mut h3: Option<quiche::h3::Connection> = None;
    let h3cfg = quiche::h3::Config::new().expect("h3 config");
    // Requests whose response head did not fit the stream's or the connection's send capacity:
    // stream id and body size, in arrival order.
    let mut heads: Vec<(u64, usize)> = Vec::new();
    // Streams whose response body is not all written yet: stream id, bytes written, size.
    let mut pending: Vec<(u64, usize, usize)> = Vec::new();
    loop {
        let timeout = conn.timeout_instant();
        tokio::select! {
            got = rx.recv() => {
                let Some((mut d, from)) = got else { break };
                let _ = conn.recv(&mut d, quiche::RecvInfo { from, to: local });
                while let Ok((mut d, from)) = rx.try_recv() {
                    let _ = conn.recv(&mut d, quiche::RecvInfo { from, to: local });
                }
            }
            _ = async {
                match timeout {
                    Some(at) => tokio::time::sleep_until(at.into()).await,
                    None => std::future::pending().await,
                }
            } => {}
        }
        if timeout.is_some_and(|t| t <= Instant::now()) {
            conn.on_timeout();
        }
        if h3.is_none() && (conn.is_established() || conn.is_in_early_data()) {
            h3 = quiche::h3::Connection::with_transport(&mut conn, &h3cfg).ok();
        }
        if let Some(h) = h3.as_mut() {
            loop {
                match h.poll(&mut conn) {
                    Ok((id, quiche::h3::Event::Headers { list, .. })) => {
                        let path = list
                            .iter()
                            .find(|f| f.name() == b":path")
                            .map(|f| f.value().to_vec())
                            .unwrap_or_default();
                        heads.push((id, size(std::str::from_utf8(&path).unwrap_or("/"))));
                    }
                    Ok(_) => {}
                    Err(_) => break,
                }
            }
            // A head that does not fit now waits for capacity, as a body does; dropping it
            // would leave the request unanswered and its stream never released.
            heads.retain(|&(id, n)| {
                let headers = [
                    quiche::h3::Header::new(b":status", b"200"),
                    quiche::h3::Header::new(b"content-type", b"application/octet-stream"),
                    quiche::h3::Header::new(b"content-length", n.to_string().as_bytes()),
                ];
                match h.send_response(&mut conn, id, &headers, n == 0) {
                    Ok(()) => {
                        if n > 0 {
                            pending.push((id, 0, n));
                        }
                        false
                    }
                    Err(quiche::h3::Error::StreamBlocked) => true,
                    Err(_) => false,
                }
            });
            pending.retain_mut(|(id, off, n)| {
                while *off < *n {
                    match h.send_body(&mut conn, *id, &payload()[*off..*n], true) {
                        Ok(w) if w > 0 => *off += w,
                        Ok(_) | Err(quiche::h3::Error::Done) => return true,
                        Err(_) => return false,
                    }
                }
                false
            });
        }
        quic_send(&mut conn, &sock, &mut out).await;
        if conn.is_closed() {
            break;
        }
    }
    let mut map = conns.borrow_mut();
    for id in ids {
        map.remove(&id);
    }
}
