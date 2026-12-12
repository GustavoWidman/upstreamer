//! HTTP/2 over TLS with the `h2` crate: the first request alone, standing for the document,
//! then the rest together, as many at a time as the server's stream limit allows.

use std::cell::RefCell;
use std::rc::Rc;
use std::time::Instant;

use bytes::Bytes;

use crate::h1::{Pace, handshake};
use crate::headers;
use crate::replay::{Recorder, Shard};
use crate::stats::ErrorKind;
use crate::trace::{Protocol, Request, Session};

fn request(
    shard: &Shard,
    r: &Request,
    origin: &str,
    referer: &str,
    cookie: Option<&str>,
) -> http::Request<()> {
    let mut b = http::Request::get(format!("{origin}{}", r.path()));
    for h in headers::fields(r.kind, Protocol::H2, origin, referer, cookie) {
        b = b.header(h.name, h.value.as_str());
    }
    let _ = shard;
    b.body(()).expect("request")
}

fn kind(e: &h2::Error) -> ErrorKind {
    if e.is_io() {
        ErrorKind::Closed
    } else {
        ErrorKind::Protocol
    }
}

/// Awaits one response and reads its body, releasing flow-control credit as it reads (at the
/// session's pace for a slow reader, which holds the server to that rate).
async fn exchange(
    resp: h2::client::ResponseFuture,
    expected: u64,
    pace: Rc<RefCell<Option<Pace>>>,
) -> Result<u64, ErrorKind> {
    let resp = resp.await.map_err(|e| kind(&e))?;
    let status = resp.status().as_u16();
    let mut body = resp.into_body();
    let mut n = 0u64;
    while let Some(chunk) = body.data().await {
        let chunk: Bytes = chunk.map_err(|e| kind(&e))?;
        n += chunk.len() as u64;
        let due = pace.borrow_mut().as_mut().map(|p| p.due(chunk.len()));
        if let Some(due) = due {
            if due > Instant::now() {
                tokio::time::sleep_until(due.into()).await;
            }
        }
        let _ = body.flow_control().release_capacity(chunk.len());
    }
    if !(200..300).contains(&status) {
        return Err(ErrorKind::Status);
    }
    if n != expected {
        return Err(ErrorKind::Size);
    }
    Ok(n)
}

fn record(rec: &Rc<RefCell<Recorder>>, intended: Instant, outcome: Result<u64, ErrorKind>) {
    match outcome {
        Ok(n) => rec.borrow_mut().ok(intended, n),
        Err(k) => rec.borrow_mut().bad(k),
    }
}

/// Requests of a burst built between two yields.
const BURST_YIELD: usize = 16;

pub async fn session(shard: &Rc<Shard>, s: &Session, rec: &Rc<RefCell<Recorder>>) {
    let tls = match handshake(shard, s, rec).await {
        Ok(t) => t,
        Err(kind) => return rec.borrow_mut().fail_rest(kind),
    };
    // Chrome's SETTINGS: a 64 KiB header table, no push, 6 MiB stream windows, a 256 KiB
    // header list, and a 15 MiB connection window.
    crate::stall::phase("h2-handshake");
    let handshake = h2::client::Builder::new()
        .header_table_size(65_536)
        .enable_push(false)
        .initial_window_size(6_291_456)
        .max_header_list_size(262_144)
        .initial_connection_window_size(15_728_640)
        .handshake::<_, Bytes>(tls)
        .await;
    let (client, conn) = match handshake {
        Ok(x) => x,
        Err(_) => return rec.borrow_mut().fail_rest(ErrorKind::Protocol),
    };
    let driver = tokio::task::spawn_local(crate::stall::watch("h2-connection", async move {
        let _ = conn.await;
    }));
    let origin = shard.origin();
    let referer = format!("{origin}{}", headers::PAGE);
    let cookie = headers::cookie(s.user, s.cookie as usize);
    let pace = Rc::new(RefCell::new(Pace::new(s.read_bps)));

    let first = &s.requests[0];
    let start = rec.borrow().start;
    let mut client = match client.ready().await {
        Ok(c) => c,
        Err(e) => return rec.borrow_mut().fail_rest(kind(&e)),
    };
    let outcome = match client.send_request(
        request(shard, first, &origin, &referer, cookie.as_deref()),
        true,
    ) {
        Ok((resp, _)) => exchange(resp, first.bytes, pace.clone()).await,
        Err(e) => Err(kind(&e)),
    };
    let failed = matches!(outcome, Err(ErrorKind::Closed | ErrorKind::Protocol));
    record(rec, start, outcome);
    if failed {
        driver.abort();
        return rec.borrow_mut().fail_rest(ErrorKind::Closed);
    }

    let intended = Instant::now();
    // Each stream records its own outcome the moment it completes.
    let mut streams = tokio::task::JoinSet::new();
    let open = Rc::new(std::cell::Cell::new(0usize));
    let mut limited = false;
    for (j, r) in s.requests[1..].iter().enumerate() {
        // Building a request costs microseconds and a burst can hold hundreds: hand the thread
        // back now and then so it starts the sessions that fall due meanwhile.
        if j > 0 && j % BURST_YIELD == 0 {
            tokio::task::yield_now().await;
        }
        // Once a request waits for a free stream, the server's stream limit holds back every
        // request after it; that wait is the server's and shows in their latency. Send lag
        // counts only the requests the client could send at once.
        limited |= open.get() >= client.current_max_send_streams();
        client = match client.ready().await {
            Ok(c) => c,
            Err(e) => {
                while streams.join_next().await.is_some() {}
                driver.abort();
                return rec.borrow_mut().fail_rest(kind(&e));
            }
        };
        match client.send_request(
            request(shard, r, &origin, &referer, cookie.as_deref()),
            true,
        ) {
            Ok((resp, _)) => {
                if !limited {
                    if j == 0 {
                        rec.borrow().lag(intended);
                    } else {
                        rec.borrow().burst_lag(intended);
                    }
                }
                open.set(open.get() + 1);
                let (rec, pace, expected, open) =
                    (rec.clone(), pace.clone(), r.bytes, open.clone());
                streams.spawn_local(crate::stall::watch("h2-stream", async move {
                    let outcome = exchange(resp, expected, pace).await;
                    open.set(open.get() - 1);
                    record(&rec, intended, outcome)
                }));
            }
            Err(e) => record(rec, intended, Err(kind(&e))),
        }
        while streams.try_join_next().is_some() {}
    }
    drop(client);
    while streams.join_next().await.is_some() {}
    let _ = driver.await;
}
