//! HTTP/3 over QUIC with Cloudflare's quiche: one connected UDP socket per session, the first
//! request alone, then the rest together, as many at a time as the server's stream limit
//! allows. quiche has no I/O of its own; this loop moves datagrams between it and the socket
//! and drives its timers.

use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;
use std::time::Instant;

use quiche::h3::NameValue;
use tokio::net::UdpSocket;

use crate::dist::mix;
use crate::h1::Pace;
use crate::headers;
use crate::replay::{Recorder, Shard, store_quic_ticket, take_quic_ticket};
use crate::stats::ErrorKind;
use crate::trace::{Protocol, Session};

const DATAGRAM: usize = 65_536;
/// Datagrams one session reads before it yields its thread. A datagram costs the client tens of
/// microseconds (receive, decrypt, acknowledge), and the thread's scheduler only learns that a
/// session is due between polls of its tasks, so a poll must stay well under the send-lag limit.
const BATCH: usize = 8;

thread_local! {
    // Datagrams and body bytes pass through here between awaits; no session holds it across one.
    static SCRATCH: RefCell<Vec<u8>> = RefCell::new(vec![0; DATAGRAM]);
}

struct Stream {
    index: usize,
    intended: Instant,
    status: u16,
    bytes: u64,
}

/// Sends every datagram quiche has ready.
async fn flush(conn: &mut quiche::Connection, sock: &UdpSocket) -> Result<(), ErrorKind> {
    loop {
        let pending = SCRATCH.with(|b| {
            let mut b = b.borrow_mut();
            match conn.send(&mut b) {
                Ok((n, _)) => match sock.try_send(&b[..n]) {
                    Ok(_) => Ok(None),
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        Ok(Some(b[..n].to_vec()))
                    }
                    Err(_) => Err(ErrorKind::Closed),
                },
                Err(quiche::Error::Done) => Err(ErrorKind::Timeout),
                Err(_) => Err(ErrorKind::Protocol),
            }
        });
        match pending {
            Ok(None) => {}
            Ok(Some(datagram)) => {
                sock.send(&datagram).await.map_err(|_| ErrorKind::Closed)?;
            }
            // Nothing left to send.
            Err(ErrorKind::Timeout) => return Ok(()),
            Err(k) => return Err(k),
        }
    }
}

pub async fn session(shard: &Rc<Shard>, s: &Session, rec: &Rc<RefCell<Recorder>>) {
    let fail = |kind| rec.borrow_mut().fail_rest(kind);
    let target = shard.cfg.target;
    let sock = match crate::sys::socket(target, shard.source(s.src), socket2::Type::DGRAM)
        .and_then(|s| UdpSocket::from_std(s.into()))
    {
        Ok(sock) => sock,
        Err(_) => return fail(ErrorKind::Connect),
    };
    if sock.connect(target).await.is_err() {
        return fail(ErrorKind::Connect);
    }
    let local = match sock.local_addr() {
        Ok(a) => a,
        Err(_) => return fail(ErrorKind::Connect),
    };
    let id = shard.ids.get();
    shard.ids.set(id + 1);
    let mut scid = [0u8; 16];
    scid[..8].copy_from_slice(&mix(id).to_le_bytes());
    scid[8..].copy_from_slice(&id.to_le_bytes());
    let scid = quiche::ConnectionId::from_ref(&scid);
    let mut conn = {
        let mut cfg = shard.quic.as_ref().expect("QUIC config").borrow_mut();
        match quiche::connect(Some(&shard.cfg.sni), &scid, local, target, &mut cfg) {
            Ok(c) => c,
            Err(_) => return fail(ErrorKind::Handshake),
        }
    };
    let ticket = if s.returning {
        take_quic_ticket(s.user)
    } else {
        None
    };
    if let Some(t) = &ticket {
        if conn.set_session(t).is_ok() && rec.borrow().measured {
            shard.stats.borrow_mut().tickets_offered += 1;
        }
    }
    rec.borrow().connected();

    let origin = shard.origin();
    let referer = format!("{origin}{}", headers::PAGE);
    let cookie = headers::cookie(s.user, s.cookie as usize);
    let mut pace = Pace::new(s.read_bps);
    let mut h3: Option<quiche::h3::Connection> = None;
    let mut streams: HashMap<u64, Stream> = HashMap::new();
    // Streams with body bytes a slow reader has not read yet.
    let mut unread: Vec<u64> = Vec::new();
    let mut next = 0usize;
    let mut waited: Option<usize> = None;
    let mut first_done: Option<Instant> = None;
    let mut done = 0usize;
    let total = s.requests.len();
    let mut read_due: Option<Instant> = None;

    loop {
        if h3.is_none() && conn.is_established() {
            match quiche::h3::Connection::with_transport(
                &mut conn,
                shard.h3.as_ref().expect("h3 config"),
            ) {
                Ok(h) => h3 = Some(h),
                Err(_) => {
                    fail(ErrorKind::Protocol);
                    break;
                }
            }
            rec.borrow().handshake(conn.is_resumed());
        }
        if let Some(h) = h3.as_mut() {
            // Requests: the first alone, the rest once it has completed.
            let mut fatal = None;
            while next < total && (next == 0 || first_done.is_some()) {
                let intended = if next == 0 {
                    rec.borrow().start
                } else {
                    first_done.unwrap()
                };
                // Once a request has waited for a free stream, the server's stream limit holds
                // back every request after it: that wait is the server's and shows in their
                // latency, not in the send lag.
                if next > 0 && waited.is_none() && conn.peer_streams_left_bidi() > 0 {
                    if next == 1 {
                        rec.borrow().lag(intended);
                    } else {
                        rec.borrow().burst_lag(intended);
                    }
                }
                let r = &s.requests[next];
                let path = r.path();
                let mut list = vec![
                    quiche::h3::Header::new(b":method", b"GET"),
                    quiche::h3::Header::new(b":authority", shard.cfg.authority.as_bytes()),
                    quiche::h3::Header::new(b":scheme", b"https"),
                    quiche::h3::Header::new(b":path", path.as_bytes()),
                ];
                for f in headers::fields(r.kind, Protocol::H3, &origin, &referer, cookie.as_deref())
                {
                    list.push(quiche::h3::Header::new(
                        f.name.as_bytes(),
                        f.value.as_str().as_bytes(),
                    ));
                }
                match h.send_request(&mut conn, &list, true) {
                    Ok(id) => {
                        streams.insert(
                            id,
                            Stream {
                                index: next,
                                intended,
                                status: 0,
                                bytes: 0,
                            },
                        );
                        next += 1;
                        if next == 1 {
                            break;
                        }
                    }
                    // At the server's stream limit: wait for a stream to finish.
                    Err(quiche::h3::Error::StreamBlocked)
                    | Err(quiche::h3::Error::TransportError(quiche::Error::StreamLimit)) => {
                        waited = Some(next);
                        break;
                    }
                    Err(_) => {
                        fatal = Some(ErrorKind::Protocol);
                        break;
                    }
                }
            }
            // Responses.
            let mut finished: Vec<(u64, bool)> = Vec::new();
            loop {
                match h.poll(&mut conn) {
                    Ok((id, quiche::h3::Event::Headers { list, .. })) => {
                        if let Some(st) = streams.get_mut(&id) {
                            if st.status == 0 || (100..200).contains(&st.status) {
                                st.status = list
                                    .iter()
                                    .find(|f| f.name() == b":status")
                                    .and_then(|f| std::str::from_utf8(f.value()).ok()?.parse().ok())
                                    .unwrap_or(0);
                            }
                        }
                    }
                    Ok((id, quiche::h3::Event::Data)) => {
                        if !unread.contains(&id) {
                            unread.push(id);
                        }
                    }
                    Ok((id, quiche::h3::Event::Finished)) => finished.push((id, true)),
                    Ok((id, quiche::h3::Event::Reset(_))) => finished.push((id, false)),
                    Ok((_, quiche::h3::Event::GoAway))
                    | Ok((_, quiche::h3::Event::PriorityUpdate)) => {}
                    Err(quiche::h3::Error::Done) => break,
                    Err(_) => {
                        fatal = Some(ErrorKind::Protocol);
                        break;
                    }
                }
            }
            // Bodies, at the session's pace for a slow reader.
            if read_due.is_none_or(|d| d <= Instant::now()) {
                read_due = None;
                unread.retain(|&id| {
                    if read_due.is_some() {
                        return true;
                    }
                    SCRATCH.with(|b| {
                        let mut b = b.borrow_mut();
                        let limit = if pace.is_some() { 4096 } else { b.len() };
                        loop {
                            match h.recv_body(&mut conn, id, &mut b[..limit]) {
                                Ok(n) => {
                                    if let Some(st) = streams.get_mut(&id) {
                                        st.bytes += n as u64;
                                    }
                                    if let Some(p) = pace.as_mut() {
                                        let due = p.due(n);
                                        if due > Instant::now() {
                                            read_due = Some(due);
                                            return true;
                                        }
                                    }
                                }
                                Err(_) => return false,
                            }
                        }
                    })
                });
                // Reading a body to its end makes quiche report the stream finished.
                loop {
                    match h.poll(&mut conn) {
                        Ok((id, quiche::h3::Event::Finished)) => finished.push((id, true)),
                        Ok((id, quiche::h3::Event::Reset(_))) => finished.push((id, false)),
                        Ok((id, quiche::h3::Event::Data)) => {
                            if !unread.contains(&id) {
                                unread.push(id);
                            }
                        }
                        Ok(_) => {}
                        Err(_) => break,
                    }
                }
            }
            // A finished stream frees a stream slot, and the first one releases the rest.
            let freed = !finished.is_empty() && next < total;
            for (id, clean) in finished {
                if let Some(st) = streams.remove(&id) {
                    unread.retain(|&u| u != id);
                    let r = &s.requests[st.index];
                    let mut rr = rec.borrow_mut();
                    if !clean {
                        rr.bad(ErrorKind::Protocol);
                    } else if !(200..300).contains(&st.status) {
                        rr.bad(ErrorKind::Status);
                    } else if st.bytes != r.bytes {
                        rr.bad(ErrorKind::Size);
                    } else {
                        rr.ok(st.intended, st.bytes);
                    }
                    done += 1;
                    if st.index == 0 {
                        first_done = Some(Instant::now());
                    }
                }
            }
            if let Some(k) = fatal {
                fail(k);
                let _ = conn.close(true, 0x101, b"");
                let _ = flush(&mut conn, &sock).await;
                break;
            }
            if done == total {
                if let Some(t) = conn.session() {
                    store_quic_ticket(s.user, t.to_vec());
                }
                // H3_NO_ERROR.
                let _ = conn.close(true, 0x100, b"");
                let _ = flush(&mut conn, &sock).await;
                return;
            }
            if freed {
                continue;
            }
        }
        if let Err(k) = flush(&mut conn, &sock).await {
            fail(k);
            break;
        }
        if conn.is_closed() {
            fail(if h3.is_some() {
                ErrorKind::Closed
            } else {
                ErrorKind::Handshake
            });
            break;
        }
        let timeout = conn.timeout_instant();
        let wake = match (timeout, read_due) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        tokio::select! {
            r = sock.readable() => {
                if r.is_err() {
                    fail(ErrorKind::Closed);
                    break;
                }
                let info = quiche::RecvInfo { from: target, to: local };
                let mut taken = 0;
                let broken = loop {
                    if taken == BATCH {
                        break false;
                    }
                    let got = SCRATCH.with(|b| {
                        let mut b = b.borrow_mut();
                        match sock.try_recv(&mut b) {
                            Ok(n) => {
                                let _ = conn.recv(&mut b[..n], info);
                                Ok(true)
                            }
                            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => Ok(false),
                            // An ICMP error on the connected socket: the server's port is closed.
                            Err(_) => Err(()),
                        }
                    });
                    match got {
                        Ok(true) => taken += 1,
                        Ok(false) => break false,
                        Err(()) => break true,
                    }
                };
                if broken {
                    fail(if h3.is_some() { ErrorKind::Closed } else { ErrorKind::Connect });
                    break;
                }
                if taken == BATCH {
                    // The server sends faster than this session reads: let the thread's other
                    // sessions and its scheduler run before reading on.
                    tokio::task::yield_now().await;
                }
            }
            _ = async {
                match wake {
                    Some(at) => tokio::time::sleep_until(at.into()).await,
                    None => std::future::pending().await,
                }
            } => {}
        }
        if timeout.is_some_and(|t| t <= Instant::now()) {
            conn.on_timeout();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use boring::asn1::Asn1Time;
    use boring::ec::{EcGroup, EcKey};
    use boring::hash::MessageDigest;
    use boring::nid::Nid;
    use boring::pkey::PKey;
    use boring::x509::X509;
    use std::time::Duration;

    const REQUESTS: usize = 99;

    fn server_config() -> quiche::Config {
        let curve = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        let key = PKey::from_ec_key(EcKey::generate(&curve).unwrap()).unwrap();
        let mut cert = X509::builder().unwrap();
        cert.set_pubkey(&key).unwrap();
        cert.set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        cert.set_not_after(&Asn1Time::days_from_now(1).unwrap())
            .unwrap();
        cert.sign(&key, MessageDigest::sha256()).unwrap();
        let dir = std::env::temp_dir().join(format!("bench-client-h3-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (cert_file, key_file) = (dir.join("cert.pem"), dir.join("key.pem"));
        std::fs::write(&cert_file, cert.build().to_pem().unwrap()).unwrap();
        std::fs::write(&key_file, key.private_key_to_pem_pkcs8().unwrap()).unwrap();
        let mut c = quiche::Config::new(quiche::PROTOCOL_VERSION).unwrap();
        c.load_cert_chain_from_pem_file(cert_file.to_str().unwrap())
            .unwrap();
        c.load_priv_key_from_pem_file(key_file.to_str().unwrap())
            .unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        c.set_application_protos(quiche::h3::APPLICATION_PROTOCOL)
            .unwrap();
        c.set_initial_max_data(1 << 20);
        c.set_initial_max_stream_data_bidi_remote(1 << 16);
        c.set_initial_max_stream_data_uni(1 << 16);
        c.set_initial_max_streams_bidi(100);
        c.set_initial_max_streams_uni(3);
        c
    }

    /// Hands every datagram that one side has ready to the other, 1 ms later.
    fn deliver(from: &mut quiche::Connection, to: &mut quiche::Connection) {
        let mut buf = [0; 1500];
        let mut flight = Vec::new();
        while let Ok((n, info)) = from.send(&mut buf) {
            flight.push((buf[..n].to_vec(), info));
        }
        std::thread::sleep(Duration::from_millis(1));
        for (mut d, info) in flight {
            let info = quiche::RecvInfo {
                from: info.from,
                to: info.to,
            };
            let _ = to.recv(&mut d, info);
        }
    }

    /// Whole requests that reached the server after each round trip, for a page of requests with a
    /// cookie of this length.
    fn arrivals(cookie: usize) -> Vec<usize> {
        let (here, there) = (
            "127.0.0.1:1000".parse().unwrap(),
            "127.0.0.1:2000".parse().unwrap(),
        );
        let id = |b| quiche::ConnectionId::from_vec(vec![b; 16]);
        let mut client = quiche::connect(
            Some("localhost"),
            &id(1),
            here,
            there,
            &mut crate::replay::quic_config(3 << 20),
        )
        .unwrap();
        let mut server = quiche::accept(&id(2), None, there, here, &mut server_config()).unwrap();
        while !(client.is_established() && server.is_established()) {
            deliver(&mut client, &mut server);
            deliver(&mut server, &mut client);
        }
        let h3 = quiche::h3::Config::new().unwrap();
        let mut h = quiche::h3::Connection::with_transport(&mut client, &h3).unwrap();
        let mut far = quiche::h3::Connection::with_transport(&mut server, &h3).unwrap();
        let cookie = headers::cookie(1, cookie);
        let mut fields = vec![
            quiche::h3::Header::new(b":method", b"GET"),
            quiche::h3::Header::new(b":scheme", b"https"),
            quiche::h3::Header::new(b":authority", b"localhost"),
            quiche::h3::Header::new(b":path", b"/"),
        ];
        for f in headers::fields(
            crate::trace::Kind::Image,
            Protocol::H3,
            "https://localhost",
            "https://localhost/",
            cookie.as_deref(),
        ) {
            fields.push(quiche::h3::Header::new(
                f.name.as_bytes(),
                f.value.as_str().as_bytes(),
            ));
        }
        let (mut sent, mut arrived) = (0, Vec::new());
        while arrived.last() != Some(&REQUESTS) && arrived.len() < 50 {
            while sent < REQUESTS && h.send_request(&mut client, &fields, true).is_ok() {
                sent += 1;
            }
            deliver(&mut client, &mut server);
            let mut whole = arrived.last().copied().unwrap_or(0);
            while let Ok((_, event)) = far.poll(&mut server) {
                whole += usize::from(matches!(event, quiche::h3::Event::Headers { .. }));
            }
            arrived.push(whole);
            deliver(&mut server, &mut client);
        }
        arrived
    }

    #[test]
    fn the_window_opens_whatever_the_size_of_a_request() {
        // Requests of 1000 and 1600 bytes of cookie leave a gap at the end of the first window.
        for cookie in [100, 700, 1000, 1300, 1600] {
            let arrived = arrivals(cookie);
            assert!(
                arrived.len() <= 5,
                "a {cookie}-byte cookie: {arrived:?} requests after each round trip"
            );
        }
    }
}
