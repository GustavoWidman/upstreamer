mod support;

use bytes::{Buf, Bytes};
use h2::server::SendResponse;
use h2::{Reason, RecvStream, SendStream};
use http::{HeaderMap, Request, Response};
use serde_json::{Value, json};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};
use support::clients::{H2, H3, reserve_udp};
use support::{Client, Origin, PATIENCE, Proxy, Reserved, closed_addr, eventually, payload};

const HOST: &str = "test.example";
const CLEAR: &str = "clear.example";

struct Front {
    proxy: Proxy,
    tls: Reserved,
    clear: Reserved,
}

impl Front {
    fn start(routes: Value) -> Front {
        Front::start_with(routes, json!({}))
    }

    fn start_with(routes: Value, mut top: Value) -> Front {
        let (tls, clear) = (reserve_udp(), Reserved::new());
        top["listen"] = json!({ "http": [clear.addr], "https": [tls.addr] });
        top["workers"] = json!(1);
        Front {
            proxy: Proxy::start_with(sites(routes), top),
            tls,
            clear,
        }
    }

    fn to(origin: SocketAddr, mut proxy: Value) -> Front {
        proxy["to"] = json!(format!("http://{origin}"));
        proxy["http2"] = json!(true);
        Front::start(json!([{ "proxy": proxy }]))
    }

    async fn h2(&self) -> H2 {
        H2::connect(self.tls.addr, HOST).await.expect("HTTP/2")
    }

    async fn h3(&self) -> H3 {
        H3::connect(self.tls.addr, HOST).await.expect("HTTP/3")
    }

    fn h1(&self) -> Client {
        Client::connect(self.clear.addr)
    }
}

fn sites(routes: Value) -> Value {
    json!([
        {
            "name": "test",
            "hosts": [HOST],
            "routes": routes,
            "tls": {
                "cert": "/nonexistent/fullchain.pem",
                "key": "/nonexistent/key.pem",
                "redirectHttp": false,
            },
        },
        { "name": "clear", "hosts": [CLEAR], "routes": routes },
    ])
}

fn run<T>(test: impl Future<Output = T>) -> T {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async { tokio::time::timeout(PATIENCE, test).await })
        .expect("the test finishes in time")
}

struct Server {
    addr: SocketAddr,
    connections: Arc<AtomicUsize>,
    most: Arc<AtomicUsize>,
    _rt: tokio::runtime::Runtime,
}

impl Server {
    fn start<F>(
        answer: impl Fn(Request<RecvStream>, SendResponse<Bytes>) -> F + Clone + Send + 'static,
    ) -> Server
    where
        F: Future<Output = ()> + Send + 'static,
    {
        Server::limited(1000, answer)
    }

    fn limited<F>(
        streams: u32,
        answer: impl Fn(Request<RecvStream>, SendResponse<Bytes>) -> F + Clone + Send + 'static,
    ) -> Server
    where
        F: Future<Output = ()> + Send + 'static,
    {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let listener = rt
            .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let (connections, most) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let (accepted, highest) = (connections.clone(), most.clone());
        rt.spawn(async move {
            while let Ok((io, _)) = listener.accept().await {
                accepted.fetch_add(1, Ordering::SeqCst);
                let (answer, highest) = (answer.clone(), highest.clone());
                tokio::spawn(async move {
                    let mut builder = h2::server::Builder::new();
                    builder.max_concurrent_streams(streams);
                    let Ok(mut conn) = builder.handshake::<_, Bytes>(io).await else {
                        return;
                    };
                    let running = Arc::new(AtomicUsize::new(0));
                    while let Some(Ok((request, respond))) = conn.accept().await {
                        let now = running.fetch_add(1, Ordering::SeqCst) + 1;
                        highest.fetch_max(now, Ordering::SeqCst);
                        let (answered, running) = (answer(request, respond), running.clone());
                        tokio::spawn(async move {
                            answered.await;
                            running.fetch_sub(1, Ordering::SeqCst);
                        });
                    }
                });
            }
        });
        Server {
            addr,
            connections,
            most,
            _rt: rt,
        }
    }

    fn connections(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }
}

fn trailers(pairs: &[(&'static str, &str)]) -> HeaderMap {
    let mut map = HeaderMap::new();
    for (name, value) in pairs {
        map.insert(*name, value.parse().unwrap());
    }
    map
}

async fn read(recv: &mut RecvStream) -> Result<(Vec<u8>, Option<HeaderMap>), h2::Error> {
    let mut body = Vec::new();
    while let Some(data) = recv.data().await {
        let data = data?;
        let _ = recv.flow_control().release_capacity(data.len());
        body.extend_from_slice(&data);
    }
    Ok((body, recv.trailers().await?))
}

async fn send(stream: &mut SendStream<Bytes>, mut data: Bytes) -> Result<(), h2::Error> {
    while !data.is_empty() {
        stream.reserve_capacity(data.len());
        let Some(room) = std::future::poll_fn(|cx| stream.poll_capacity(cx)).await else {
            return Err(Reason::CANCEL.into());
        };
        stream.send_data(data.split_to(room?.min(data.len())), false)?;
    }
    Ok(())
}

async fn echo(request: Request<RecvStream>, mut respond: SendResponse<Bytes>) {
    let (parts, mut recv) = request.into_parts();
    let te = parts
        .headers
        .get("te")
        .map_or("", |te| te.to_str().unwrap());
    let head = Response::builder()
        .header("x-seen", format!("{} {}", parts.method, parts.uri))
        .header("x-te", te)
        .body(())
        .unwrap();
    let mut stream = respond.send_response(head, false).unwrap();
    while let Some(Ok(data)) = recv.data().await {
        let _ = recv.flow_control().release_capacity(data.len());
        if send(&mut stream, data).await.is_err() {
            return;
        }
    }
    let mut last = recv.trailers().await.ok().flatten().unwrap_or_default();
    last.insert("x-end", "yes".parse().unwrap());
    let _ = stream.send_trailers(last);
}

async fn open(
    client: &mut H2,
    request: http::request::Builder,
) -> (h2::client::ResponseFuture, SendStream<Bytes>) {
    std::future::poll_fn(|cx| client.send.poll_ready(cx))
        .await
        .unwrap();
    client
        .send
        .send_request(request.body(()).unwrap(), false)
        .unwrap()
}

#[test]
fn a_request_and_its_response_keep_their_trailers_over_http2() {
    let origin = Server::start(echo);
    let front = Front::to(origin.addr, json!({}));
    run(async {
        let mut client = front.h2().await;
        let request = Request::post(client.uri("/a?b=c")).header("te", "trailers");
        let (response, mut stream) = open(&mut client, request).await;
        stream.send_data("hello".into(), false).unwrap();
        stream
            .send_trailers(trailers(&[("x-checksum", "abc")]))
            .unwrap();
        let (head, mut recv) = response.await.unwrap().into_parts();
        assert_eq!(head.status, 200);
        assert_eq!(
            head.headers["x-seen"],
            format!("POST http://{HOST}/a?b=c").as_str(),
            "the client's authority goes on"
        );
        assert_eq!(head.headers["x-te"], "trailers");
        let (body, last) = read(&mut recv).await.unwrap();
        assert_eq!(body, b"hello");
        assert_eq!(
            last.unwrap(),
            trailers(&[("x-checksum", "abc"), ("x-end", "yes")])
        );
    });
}

#[test]
fn a_response_of_trailers_only_ends_with_its_head() {
    let origin = Server::start(async |_, mut respond: SendResponse<Bytes>| {
        let head = Response::builder()
            .header("grpc-status", "5")
            .body(())
            .unwrap();
        respond.send_response(head, true).unwrap();
    });
    let front = Front::to(origin.addr, json!({}));
    run(async {
        let mut client = front.h2().await;
        let (response, _stream) = client.start_post("/", None).await.unwrap();
        let (head, recv) = response.await.unwrap().into_parts();
        assert_eq!(head.headers["grpc-status"], "5");
        assert!(recv.is_end_stream(), "nothing follows the head");
    });
}

#[test]
fn an_http3_client_and_an_http2_origin_exchange_trailers_as_they_stream() {
    let origin = Server::start(echo);
    let front = Front::to(origin.addr, json!({}));
    run(async {
        let mut client = front.h3().await;
        // The type tells that the client may wait for the head before it sends its first byte.
        let request = Request::post(client.uri("/"))
            .header("content-type", "application/grpc")
            .header("te", "trailers")
            .body(())
            .unwrap();
        let mut stream = client.open(request).await.unwrap();
        let head = stream.recv_response().await.unwrap();
        assert_eq!(head.status(), 200);
        assert_eq!(head.headers()["x-te"], "trailers");
        for piece in ["one", "two"] {
            stream.send_data(piece.into()).await.unwrap();
            let mut data = stream.recv_data().await.unwrap().unwrap();
            assert_eq!(data.copy_to_bytes(data.remaining()), piece);
        }
        stream
            .send_trailers(trailers(&[("x-checksum", "abc")]))
            .await
            .unwrap();
        stream.finish().await.unwrap();
        assert!(stream.recv_data().await.unwrap().is_none());
        assert_eq!(
            stream.recv_trailers().await.unwrap().unwrap(),
            trailers(&[("x-checksum", "abc"), ("x-end", "yes")])
        );
    });
}

#[test]
fn trailers_neither_frame_a_message_nor_bring_back_a_field_the_proxy_writes() {
    let (told, seen) = mpsc::channel();
    let origin = Server::start(
        move |request: Request<RecvStream>, mut respond: SendResponse<Bytes>| {
            let told = told.clone();
            async move {
                let (_, last) = read(&mut request.into_body()).await.unwrap();
                told.send(last).unwrap();
                let mut stream = respond.send_response(Response::new(()), false).unwrap();
                let last = [("transfer_encoding", "chunked"), ("content-length", "9")];
                stream
                    .send_trailers(trailers(&[last[0], last[1], ("x-end", "yes")]))
                    .unwrap();
            }
        },
    );
    let front = Front::start(json!([
        { "requestHeaders": { "X-Zone": "a", "X-Gone": null } },
        { "proxy": {
            "to": format!("http://{}", origin.addr),
            "http2": true,
            "headers": { "X-App": "b" },
        } },
    ]));
    let sent = trailers(&[
        ("x-checksum", "abc"),
        ("transfer_encoding", "chunked"),
        ("content_length", "9"),
        ("content-length", "9"),
        ("x_real_ip", "192.0.2.9"),
        ("cf-connecting-ip", "192.0.2.9"),
        ("x_forwarded_for", "192.0.2.9"),
        ("x-zone", "admin"),
        ("x_gone", "back"),
        ("x_app", "mine"),
    ]);
    let kept = trailers(&[("x-checksum", "abc")]);
    let answered = trailers(&[("x-end", "yes")]);
    run(async {
        let mut client = front.h2().await;
        let request = Request::post(client.uri("/"));
        let (response, mut stream) = open(&mut client, request).await;
        stream.send_trailers(sent.clone()).unwrap();
        let mut body = response.await.unwrap().into_body();
        assert_eq!(read(&mut body).await.unwrap().1.unwrap(), answered);
        assert_eq!(seen.recv().unwrap().unwrap(), kept);

        let mut client = front.h3().await;
        let request = Request::post(client.uri("/")).body(()).unwrap();
        let mut stream = client.open(request).await.unwrap();
        stream.send_data("hello".into()).await.unwrap();
        stream.send_trailers(sent).await.unwrap();
        stream.finish().await.unwrap();
        stream.recv_response().await.unwrap();
        assert!(stream.recv_data().await.unwrap().is_none());
        assert_eq!(stream.recv_trailers().await.unwrap().unwrap(), answered);
        assert_eq!(seen.recv().unwrap().unwrap(), kept);
    });
}

#[test]
fn a_request_head_loses_the_spellings_of_what_the_proxy_writes() {
    let origin = Server::start(
        |request: Request<RecvStream>, mut respond: SendResponse<Bytes>| async move {
            let names = ["x_real_ip", "x_forwarded_for", "x-real-ip"];
            let seen = names.map(|name| request.headers().contains_key(name));
            let head = Response::builder().header("x-seen", format!("{seen:?}"));
            respond.send_response(head.body(()).unwrap(), true).unwrap();
        },
    );
    let front = Front::to(origin.addr, json!({}));
    let spelled = "X_Real_IP: 192.0.2.9\r\nX_Forwarded_For: 192.0.2.9\r\n\r\n";
    let request = get("/").replacen("\r\n\r\n", &format!("\r\n{spelled}"), 1);
    let reply = front.h1().roundtrip(&request);
    assert_eq!(reply.header("x-seen"), Some("[false, false, true]"));
}

#[test]
fn an_http1_client_gets_the_response_without_its_trailers() {
    let origin = Server::start(echo);
    let front = Front::to(origin.addr, json!({}));
    let mut client = front.h1();
    for _ in 0..2 {
        let response = client.roundtrip(&format!(
            "POST / HTTP/1.1\r\nHost: {CLEAR}\r\nContent-Length: 5\r\n\r\nhello"
        ));
        assert_eq!(response.status, 200);
        assert_eq!(response.body, b"hello");
        assert_eq!(response.header("transfer-encoding"), Some("chunked"));
    }
    client
        .send(format!("GET / HTTP/1.1\r\nHost: {CLEAR}\r\nConnection: close\r\n\r\n").as_bytes())
        .unwrap();
    client.head().unwrap();
    assert_eq!(
        client.rest(),
        b"0\r\n\r\n",
        "the last chunk has no trailers"
    );
}

#[test]
fn both_directions_of_an_exchange_stream_at_once() {
    let origin = Server::start(echo);
    let front = Front::to(origin.addr, json!({}));
    run(async {
        let mut client = front.h2().await;
        let (response, mut stream) = client.start_post("/", None).await.unwrap();
        let mut recv = response.await.unwrap().into_body();
        for i in 0..20 {
            let piece = format!("piece {i}");
            stream.send_data(piece.clone().into(), false).unwrap();
            let data = recv.data().await.unwrap().unwrap();
            assert_eq!(data, piece, "answered before the next is sent");
        }
        stream.send_data(Bytes::new(), true).unwrap();
        let (rest, last) = read(&mut recv).await.unwrap();
        assert!(rest.is_empty());
        assert_eq!(last.unwrap()["x-end"], "yes");
    });

    let mut client = front.h1();
    client
        .send(
            format!("POST / HTTP/1.1\r\nHost: {CLEAR}\r\nTransfer-Encoding: chunked\r\n\r\n")
                .as_bytes(),
        )
        .unwrap();
    let head = client.head().unwrap().to_lowercase();
    assert!(head.contains("connection: close"), "{head}");
    for _ in 0..20 {
        client.send(b"3\r\nabc\r\n").unwrap();
        assert_eq!(client.bytes(8), b"3\r\nabc\r\n");
    }
    client.send(b"0\r\n\r\n").unwrap();
    assert_eq!(client.rest(), b"0\r\n\r\n");
}

#[test]
fn large_bodies_cross_whole_in_both_directions_at_once() {
    let origin = Server::start(echo);
    let front = Front::to(origin.addr, json!({}));
    let body = payload(5_000_000);
    run(async {
        let mut client = front.h2().await;
        let (response, mut stream) = client.start_post("/", None).await.unwrap();
        let sending = async {
            send(&mut stream, body.clone().into()).await.unwrap();
            stream.send_data(Bytes::new(), true).unwrap();
        };
        let reading = async {
            read(&mut response.await.unwrap().into_body())
                .await
                .unwrap()
                .0
        };
        let ((), echoed) = tokio::join!(sending, reading);
        assert!(echoed == body, "{} bytes", echoed.len());
    });
    let client = front.h1();
    let mut writer = client.stream().try_clone().unwrap();
    let mut reader = client;
    std::thread::scope(|scope| {
        scope.spawn(|| {
            let head = format!(
                "POST / HTTP/1.1\r\nHost: {CLEAR}\r\nContent-Length: {}\r\n\r\n",
                body.len()
            );
            writer.write_all(head.as_bytes()).unwrap();
            writer.write_all(&body).unwrap();
        });
        let response = reader.response(false).unwrap();
        assert!(response.body == body, "{} bytes", response.body.len());
    });
}

#[test]
fn a_client_that_does_not_read_holds_the_origin_back() {
    let sent = Arc::new(AtomicUsize::new(0));
    let counted = sent.clone();
    let origin = Server::start(move |_, mut respond: SendResponse<Bytes>| {
        let sent = counted.clone();
        async move {
            let mut stream = respond.send_response(Response::new(()), false).unwrap();
            let piece = Bytes::from(payload(16 * 1024));
            while send(&mut stream, piece.clone()).await.is_ok() {
                sent.fetch_add(piece.len(), Ordering::SeqCst);
            }
        }
    });
    let front = Front::to(origin.addr, json!({}));
    run(async {
        let mut client = front.h2().await;
        let (response, _stream) = client.start_post("/", None).await.unwrap();
        let _unread = response.await.unwrap().into_body();
        tokio::time::sleep(Duration::from_millis(500)).await;
        let before = sent.load(Ordering::SeqCst);
        assert!(
            before < 1 << 20,
            "{before} bytes for a client that reads none"
        );
    });
}

/// In MiB, where there is a /proc to read it from.
fn resident(proxy: &Proxy) -> Option<usize> {
    let status = std::fs::read_to_string(format!("/proc/{}/status", proxy.pid())).ok()?;
    let line = status.lines().find_map(|line| line.strip_prefix("VmRSS:"));
    let kib = line?.split_whitespace().next()?;
    Some(kib.parse::<usize>().ok()? >> 10)
}

#[test]
fn many_clients_that_stop_reading_hold_little_each_and_can_read_on() {
    const CLIENTS: usize = 2;
    const DOWNLOADS: usize = 225;
    let sent = Arc::new(AtomicUsize::new(0));
    let counted = sent.clone();
    let body = Bytes::from(payload(400 << 10));
    let whole = body.clone();
    let origin = Server::start(move |_, mut respond: SendResponse<Bytes>| {
        let (sent, body) = (counted.clone(), body.clone());
        async move {
            let mut stream = respond.send_response(Response::new(()), false).unwrap();
            for at in (0..body.len()).step_by(16 << 10) {
                let piece = body.slice(at..body.len().min(at + (16 << 10)));
                sent.fetch_add(piece.len(), Ordering::SeqCst);
                if send(&mut stream, piece).await.is_err() {
                    return;
                }
            }
            let _ = stream.send_data(Bytes::new(), true);
        }
    });
    let front = Front::to(origin.addr, json!({}));
    run(async {
        assert_eq!(front.h2().await.get("/").await.unwrap().body, whole);
        let idle = resident(&front.proxy);
        let mut clients = Vec::new();
        let mut unread = Vec::new();
        for _ in 0..CLIENTS {
            let mut client = front.h2().await;
            for _ in 0..DOWNLOADS {
                let response = client.start_get("/").await.unwrap();
                unread.push(response);
            }
            clients.push(client);
        }
        let mut before = 0;
        // Until the origin has sent all that it may.
        loop {
            tokio::time::sleep(Duration::from_millis(300)).await;
            match sent.load(Ordering::SeqCst) {
                now if now == before => break,
                now => before = now,
            }
        }
        if let (Some(idle), Some(held)) = (idle, resident(&front.proxy)) {
            let grown = held - idle;
            assert!(
                grown < 90,
                "{grown} MiB for {} downloads",
                CLIENTS * DOWNLOADS
            );
        }

        let mut reading = tokio::task::JoinSet::new();
        for response in unread {
            reading.spawn(response);
        }
        while let Some(response) = reading.join_next().await {
            let body = response.unwrap().unwrap().body;
            assert!(body == whole, "{} bytes", body.len());
        }
    });
}

#[test]
fn a_head_request_and_statuses_without_content_have_no_body() {
    let origin = Server::start(
        async |request: Request<RecvStream>, mut respond: SendResponse<Bytes>| {
            let status = match request.uri().path() {
                "/204" => 204,
                "/304" => 304,
                _ => 200,
            };
            let mut head = Response::builder().status(status);
            if status == 200 {
                head = head.header("content-length", "7");
            }
            respond.send_response(head.body(()).unwrap(), true).unwrap();
        },
    );
    let front = Front::to(origin.addr, json!({}));
    let mut client = front.h1();
    client
        .send(format!("HEAD / HTTP/1.1\r\nHost: {CLEAR}\r\n\r\n").as_bytes())
        .unwrap();
    let head = client.response(true).unwrap();
    assert_eq!(
        (head.status, head.header("content-length")),
        (200, Some("7"))
    );
    for status in [204, 304] {
        let request = format!("GET /{status} HTTP/1.1\r\nHost: {CLEAR}\r\n\r\n");
        client.send(request.as_bytes()).unwrap();
        assert_eq!(client.response(true).unwrap().status, status);
    }
    run(async {
        let mut client = front.h2().await;
        let request = Request::head(client.uri("/")).body(()).unwrap();
        let fetched = client.fetch(request).await.unwrap();
        assert_eq!(fetched.headers["content-length"], "7");
        assert!(fetched.body.is_empty());
    });
}

#[test]
fn early_hints_of_an_http2_origin_reach_an_http2_client() {
    let origin = Origin::start(|stream, _| {
        let mut peer = Peer::accept(stream);
        let id = peer.request();
        let mut hint = vec![0x08, 3];
        hint.extend_from_slice(b"103");
        literal(&mut hint, "link", "</a.css>; rel=preload");
        peer.frame(HEADERS, END_HEADERS, id, &hint);
        peer.frame(HEADERS, END_HEADERS | END_STREAM, id, &[0x88]);
        peer.wait();
    });
    let front = Front::to(origin.addr, json!({ "earlyHints": true }));
    run(async {
        let mut client = front.h2().await;
        let request = Request::get(client.uri("/")).body(()).unwrap();
        let mut hints = Vec::new();
        let interim = |head: http::response::Parts| hints.push(head.headers["link"].clone());
        let fetched = client.fetch_interim(request, interim).await.unwrap();
        assert_eq!(fetched.status, 200);
        assert_eq!(hints, ["</a.css>; rel=preload"]);
    });
}

#[test]
fn requests_share_a_connection_up_to_the_origins_limit() {
    let (enter, leave) = (
        Arc::new(AtomicUsize::new(0)),
        Arc::new(tokio::sync::Notify::new()),
    );
    let (entered, left) = (enter.clone(), leave.clone());
    let origin = Server::limited(10, move |_, mut respond: SendResponse<Bytes>| {
        let (entered, left) = (entered.clone(), left.clone());
        async move {
            let released = left.notified();
            entered.fetch_add(1, Ordering::SeqCst);
            released.await;
            respond.send_response(Response::new(()), true).unwrap();
        }
    });
    let front = Front::to(origin.addr, json!({}));
    run(async {
        let mut client = front.h2().await;
        let mut waiting = Vec::new();
        for _ in 0..35 {
            let response = client.start_get("/").await.unwrap();
            waiting.push(tokio::spawn(response));
        }
        while enter.load(Ordering::SeqCst) < 35 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        leave.notify_waiters();
        for response in waiting {
            assert_eq!(response.await.unwrap().unwrap().status, 200);
        }
    });
    assert_eq!(origin.connections(), 4, "35 requests, 10 to a connection");
    assert_eq!(origin.most.load(Ordering::SeqCst), 10);
}

#[test]
fn an_idle_connection_is_closed_and_a_kept_one_is_used_again() {
    let origin = Server::start(echo);
    let front = Front::to(origin.addr, json!({ "timeouts": { "idle": "1s" } }));
    let mut client = front.h1();
    let request = format!("GET / HTTP/1.1\r\nHost: {CLEAR}\r\n\r\n");
    for _ in 0..5 {
        assert_eq!(client.roundtrip(&request).status, 200);
    }
    assert_eq!(origin.connections(), 1);
    let started = Instant::now();
    while origin.connections() == 1 {
        assert!(
            started.elapsed() < PATIENCE,
            "the connection was never closed"
        );
        std::thread::sleep(Duration::from_secs(3));
        assert_eq!(front.h1().roundtrip(&request).status, 200);
    }
}

#[test]
fn a_reload_keeps_the_origins_connection_and_the_streams_on_it() {
    let origin = Server::start(echo);
    let front = Front::to(origin.addr, json!({}));
    run(async {
        let mut client = front.h2().await;
        let (response, mut stream) = client.start_post("/", None).await.unwrap();
        let mut recv = response.await.unwrap().into_body();
        assert!(front.proxy.reload().contains("generation"), "a reload");
        stream.send_data("after".into(), true).unwrap();
        assert_eq!(read(&mut recv).await.unwrap().0, b"after");
        assert_eq!(client.get("/").await.unwrap().status, 200);
        assert_eq!(origin.connections(), 1);
    });
}

#[test]
fn a_shutdown_waits_for_the_exchange_in_progress() {
    let origin = Server::start(echo);
    let mut front = Front::to(origin.addr, json!({}));
    run(async {
        let mut client = front.h2().await;
        let (response, mut stream) = client.start_post("/", None).await.unwrap();
        let mut recv = response.await.unwrap().into_body();
        front.proxy.signal(libc::SIGTERM);
        tokio::time::sleep(Duration::from_millis(300)).await;
        stream.send_data("after".into(), true).unwrap();
        let (body, last) = read(&mut recv).await.unwrap();
        assert_eq!(body, b"after");
        assert_eq!(last.unwrap()["x-end"], "yes");
    });
    let status = front.proxy.exit_within(PATIENCE).expect("it exits");
    assert!(status.success(), "{status}");
}

#[test]
fn a_client_that_resets_its_stream_resets_the_origins() {
    let (told, resets) = mpsc::channel();
    let origin = Server::start(
        move |request: Request<RecvStream>, mut respond: SendResponse<Bytes>| {
            let told = told.clone();
            async move {
                if request.uri().path() == "/early" {
                    let gone = std::future::poll_fn(|cx| respond.poll_reset(cx)).await;
                    return told.send(gone.unwrap()).unwrap();
                }
                let mut stream = respond.send_response(Response::new(()), false).unwrap();
                let gone = std::future::poll_fn(|cx| stream.poll_reset(cx)).await;
                told.send(gone.unwrap()).unwrap();
            }
        },
    );
    let front = Front::to(origin.addr, json!({}));
    run(async {
        let mut client = front.h2().await;
        let (_response, mut stream) = client.start_post("/early", None).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        stream.send_reset(Reason::CANCEL);
        let (response, mut stream) = client.start_post("/late", None).await.unwrap();
        let _recv = response.await.unwrap();
        stream.send_reset(Reason::CANCEL);
        tokio::time::sleep(Duration::from_millis(100)).await;
    });
    for _ in 0..2 {
        assert_eq!(resets.recv_timeout(PATIENCE).unwrap(), Reason::CANCEL);
    }
    assert_eq!(origin.connections(), 1, "the connection stays");
}

#[test]
fn an_origin_that_resets_its_stream_breaks_the_response_off() {
    let origin = Server::start(
        async |request: Request<RecvStream>, mut respond: SendResponse<Bytes>| {
            if request.uri().path() == "/early" {
                return respond.send_reset(Reason::INTERNAL_ERROR);
            }
            let mut stream = respond.send_response(Response::new(()), false).unwrap();
            stream.send_data("part".into(), false).unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
            stream.send_reset(Reason::INTERNAL_ERROR);
        },
    );
    let front = Front::to(origin.addr, json!({}));
    run(async {
        let mut client = front.h2().await;
        assert_eq!(client.get("/early").await.unwrap().status, 502);
        let error = client.get("/late").await.unwrap_err();
        assert!(error.is_reset(), "{error}");
        let error = front.h3().await.get("/late").await;
        assert!(error.is_err(), "{error:?}");
    });
    let mut client = front.h1();
    client
        .send(format!("GET /late HTTP/1.1\r\nHost: {CLEAR}\r\n\r\n").as_bytes())
        .unwrap();
    client.head().unwrap();
    assert_eq!(client.rest(), b"4\r\npart\r\n", "no last chunk");
    assert_eq!(origin.connections(), 1, "the connection stays");
}

#[test]
fn a_refused_stream_goes_to_another_connection_whatever_its_method() {
    let origin = Origin::start(|stream, n| {
        let mut peer = Peer::accept(stream);
        while let Some(id) = peer.next_request() {
            match n {
                0 => peer.frame(RST_STREAM, 0, id, &7u32.to_be_bytes()),
                _ => peer.frame(HEADERS, END_HEADERS | END_STREAM, id, &[0x88]),
            }
        }
    });
    let front = Front::to(origin.addr, json!({}));
    let response = front.h1().roundtrip(&format!(
        "POST / HTTP/1.1\r\nHost: {CLEAR}\r\nContent-Length: 0\r\n\r\n"
    ));
    assert_eq!(response.status, 200);
    assert_eq!(origin.connections(), 2);
}

#[test]
fn a_goaway_moves_the_streams_above_its_last_one_and_keeps_the_others() {
    let origin = Origin::start(|stream, n| {
        let mut peer = Peer::accept(stream);
        if n > 0 {
            while let Some(id) = peer.next_request() {
                peer.frame(HEADERS, END_HEADERS | END_STREAM, id, &[0x88]);
            }
            return;
        }
        let first = peer.request();
        peer.request();
        let mut goaway = first.to_be_bytes().to_vec();
        goaway.extend_from_slice(&0u32.to_be_bytes());
        peer.frame(GOAWAY, 0, 0, &goaway);
        std::thread::sleep(Duration::from_millis(200));
        peer.frame(HEADERS, END_HEADERS, first, &[0x88]);
        peer.frame(DATA, END_STREAM, first, b"first");
        assert_eq!(peer.next_request(), None, "it takes no more requests");
    });
    let front = Front::to(origin.addr, json!({}));
    run(async {
        let mut client = front.h2().await;
        let first = client.start_get("/1").await.unwrap();
        let second = client.start_get("/2").await.unwrap();
        let (first, second) = tokio::join!(first, second);
        assert_eq!(first.unwrap().text(), "first");
        let second = second.unwrap();
        assert_eq!((second.status, second.body.len()), (200, 0));
    });
    assert_eq!(origin.connections(), 2);
}

#[test]
fn a_connection_that_dies_fails_what_cannot_be_sent_again() {
    let origin = Origin::start(|stream, _| {
        let mut peer = Peer::accept(stream);
        let id = peer.request();
        peer.frame(HEADERS, END_HEADERS | END_STREAM, id, &[0x88]);
        peer.next_request();
    });
    let front = Front::to(origin.addr, json!({}));
    let mut client = front.h1();
    let request =
        |method: &str| format!("{method} / HTTP/1.1\r\nHost: {CLEAR}\r\nContent-Length: 0\r\n\r\n");
    assert_eq!(client.roundtrip(&request("GET")).status, 200);
    assert_eq!(client.roundtrip(&request("GET")).status, 200, "sent again");
    assert_eq!(origin.connections(), 2);
    assert_eq!(client.roundtrip(&request("POST")).status, 502);
    assert_eq!(origin.connections(), 2, "a POST the origin may have had");
}

#[test]
fn a_malformed_response_is_a_502_and_malformed_trailers_a_reset() {
    // Malformed trailers follow once the client has the head: a proxy that reads both at once
    // has sent nothing yet, and answers 502.
    let (head_read, head_seen) = mpsc::channel();
    let head_seen = Mutex::new(head_seen);
    let origin = Origin::start(move |stream, _| {
        let mut peer = Peer::accept(stream);
        while let Some((id, path)) = peer.next_request_path() {
            let mut section = vec![0x88];
            let (bad, large) = ("Upper", "x".repeat(70_000));
            match &*path {
                "/name" => {
                    literal(&mut section, bad, "v");
                    peer.frame(HEADERS, END_HEADERS | END_STREAM, id, &section);
                }
                "/no-status" => {
                    section.clear();
                    literal(&mut section, "x-a", "v");
                    peer.frame(HEADERS, END_HEADERS | END_STREAM, id, &section);
                }
                path => {
                    peer.frame(HEADERS, END_HEADERS, id, &section);
                    head_seen.lock().unwrap().recv_timeout(PATIENCE).unwrap();
                    let mut last = Vec::new();
                    match path {
                        "/status" => last.push(0x88),
                        "/upper" => literal(&mut last, bad, "v"),
                        _ => literal(&mut last, "x-large", &large),
                    }
                    let mut pieces = last.chunks(16_000).peekable();
                    let (mut kind, mut flags) = (HEADERS, END_STREAM);
                    while let Some(piece) = pieces.next() {
                        let end = if pieces.peek().is_none() {
                            END_HEADERS
                        } else {
                            0
                        };
                        peer.frame(kind, flags | end, id, piece);
                        (kind, flags) = (CONTINUATION, 0);
                    }
                }
            }
        }
    });
    let front = Front::to(origin.addr, json!({}));
    run(async {
        let mut client = front.h2().await;
        for path in ["/name", "/no-status"] {
            assert_eq!(client.get(path).await.unwrap().status, 502, "{path}");
        }
        for path in ["/status", "/upper", "/large"] {
            std::future::poll_fn(|cx| client.send.poll_ready(cx))
                .await
                .unwrap();
            let request = Request::get(client.uri(path)).body(()).unwrap();
            let (response, _) = client.send.send_request(request, true).unwrap();
            let response = response.await.expect(path);
            assert_eq!(response.status(), 200, "{path}");
            head_read.send(()).unwrap();
            let error = response
                .into_body()
                .data()
                .await
                .expect(path)
                .expect_err(path);
            assert!(error.is_reset(), "{path}: {error}");
        }
    });
}

#[test]
fn an_origin_that_does_not_answer_in_time_is_a_504() {
    let origin = Server::start(
        async |request: Request<RecvStream>, mut respond: SendResponse<Bytes>| {
            if request.uri().path() == "/slow" {
                std::future::pending::<()>().await;
            }
            let (body, _) = read(&mut request.into_body()).await.unwrap();
            let mut stream = respond.send_response(Response::new(()), false).unwrap();
            stream.send_data(body.into(), true).unwrap();
        },
    );
    let front = Front::to(
        origin.addr,
        json!({ "timeouts": { "responseHeader": "300ms" } }),
    );
    run(async {
        let mut client = front.h2().await;
        assert_eq!(client.get("/slow").await.unwrap().status, 504);
        let (response, mut stream) = client.start_post("/", None).await.unwrap();
        tokio::time::sleep(Duration::from_millis(600)).await;
        stream.send_data("late".into(), true).unwrap();
        assert_eq!(
            support::clients::read_h2(response).await.unwrap().text(),
            "late"
        );
    });
}

#[test]
fn an_origin_that_does_not_speak_http2_is_a_502() {
    let clear = Origin::answering(|_| support::ok("HTTP/1.1"));
    let front = Front::to(clear.addr, json!({}));
    assert_eq!(front.h1().roundtrip(&get("/")).status, 502);

    let front = Front::to(closed_addr(), json!({}));
    assert_eq!(front.h1().roundtrip(&get("/")).status, 502);
}

fn get(path: &str) -> String {
    format!("GET {path} HTTP/1.1\r\nHost: {CLEAR}\r\n\r\n")
}

fn tls_origin(alpn: &[&[u8]], serve: impl Fn(Peer<Tls>) + Send + Sync + 'static) -> Origin {
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec!["origin.internal".to_owned()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let key = rustls::pki_types::PrivateKeyDer::try_from(key.serialize_der()).unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.der().clone()], key)
        .unwrap();
    config.alpn_protocols = alpn.iter().map(|name| name.to_vec()).collect();
    let config = Arc::new(config);
    Origin::start(move |stream, _| {
        let tls = rustls::ServerConnection::new(config.clone()).unwrap();
        let mut stream = rustls::StreamOwned::new(tls, stream);
        while stream.conn.is_handshaking() {
            if stream.conn.complete_io(&mut stream.sock).is_err() {
                return;
            }
        }
        if stream.conn.alpn_protocol() == Some(b"h2") {
            serve(Peer::accept(stream));
        }
    })
}

type Tls = rustls::StreamOwned<rustls::ServerConnection, TcpStream>;

#[test]
fn an_https_origin_has_to_choose_h2() {
    let answer = |mut peer: Peer<Tls>| {
        while let Some(id) = peer.next_request() {
            peer.frame(HEADERS, END_HEADERS, id, &[0x88]);
            peer.frame(DATA, END_STREAM, id, b"over h2");
        }
    };
    let log = tempfile::NamedTempFile::new().unwrap();
    let start = |origin: &Origin| {
        let to = format!("https://{}", origin.addr);
        let proxy = json!({ "to": to, "http2": true, "tlsSkipVerify": true });
        let port = Reserved::new();
        let top = json!({ "listen": { "http": [port.addr], "https": [] } });
        let sites = support::site(json!([{ "proxy": proxy }]));
        (Proxy::start_debug(sites, top, log.path()), port)
    };
    let both = tls_origin(&[b"http/1.1", b"h2"], answer);
    let (_proxy, port) = start(&both);
    let response = Client::connect(port.addr).roundtrip(&get("/"));
    assert_eq!((response.status, &*response.text()), (200, "over h2"));

    let old = tls_origin(&[b"http/1.1"], answer);
    let (_proxy, port) = start(&old);
    assert_eq!(Client::connect(port.addr).roundtrip(&get("/")).status, 502);
    eventually("the log names the origin", || {
        let log = std::fs::read_to_string(log.path()).unwrap();
        log.contains(&format!("origin {}: no HTTP/2 connection", old.addr))
    });
}

#[test]
fn a_body_over_the_limit_is_a_413() {
    let origin = Server::start(
        async |request: Request<RecvStream>, mut respond: SendResponse<Bytes>| {
            if read(&mut request.into_body()).await.is_ok() {
                respond.send_response(Response::new(()), true).unwrap();
            }
        },
    );
    let proxy = json!({ "to": format!("http://{}", origin.addr), "http2": true });
    let front = Front::start(json!([{ "maxBody": 1000 }, { "proxy": proxy }]));
    run(async {
        let mut client = front.h2().await;
        for declared in [true, false] {
            let fits = client.post("/", &[b'a'; 1000], declared).await.unwrap();
            assert_eq!(fits.status, 200);
            let over = client.post("/", &[b'a'; 1001], declared).await.unwrap();
            assert_eq!(over.status, 413, "declared: {declared}");
        }
    });
}

#[test]
fn a_pool_moves_a_failed_request_to_another_origin() {
    let answer = |status: u16| {
        Server::start(move |_, mut respond: SendResponse<Bytes>| async move {
            let head = Response::builder().status(status).body(()).unwrap();
            respond.send_response(head, true).unwrap();
        })
    };
    let (good, bad) = (answer(200), answer(503));
    let to = [bad.addr, closed_addr(), good.addr].map(|addr| format!("http://{addr}"));
    let front = Front::start(json!([{ "proxy": {
        "to": to,
        "http2": true,
        "retries": 2,
        "failStatuses": [503],
        "health": { "passive": { "maxFails": 1, "cooldown": "60s" } },
    } }]));
    let mut client = front.h1();
    for _ in 0..12 {
        assert_eq!(client.roundtrip(&get("/")).status, 200);
    }
    assert_eq!(bad.connections(), 1);
}

#[test]
fn headers_limits_metrics_and_the_access_log_apply_to_it() {
    let origin = Server::start(
        |request: Request<RecvStream>, mut respond: SendResponse<Bytes>| async move {
            let field = |name| match request.headers().get(name) {
                Some(value) => value.to_str().unwrap().to_owned(),
                None => "none".to_owned(),
            };
            let head = Response::builder()
                .header("server", "origin")
                .header("content-length", "5")
                .header(
                    "x-got",
                    format!("{} {}", field("x-app"), field("x-real-ip")),
                )
                .body(())
                .unwrap();
            let mut stream = respond.send_response(head, false).unwrap();
            stream.send_data("hello".into(), true).unwrap();
        },
    );
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("access.log");
    let proxy = json!({
        "to": format!("http://{}", origin.addr),
        "http2": true,
        "headers": { "X-App": "one", "X-Secret": null },
    });
    let routes = json!([
        { "when": { "path": "/metrics" }, "metrics": {} },
        { "limit": { "rate": "1/h", "burst": 2 } },
        { "headers": { "Server": null, "X-Frame-Options": "DENY" } },
        { "proxy": proxy },
    ]);
    let (tls, clear) = (reserve_udp(), Reserved::new());
    let mut sites = sites(routes);
    sites[1]["accessLog"] = json!(log);
    let top = json!({
        "listen": { "http": [clear.addr], "https": [tls.addr] },
        "workers": 1,
    });
    let front = Front {
        proxy: Proxy::start_with(sites, top),
        tls,
        clear,
    };
    let mut client = front.h1();
    for _ in 0..2 {
        let reply = client.roundtrip(&get("/items"));
        assert_eq!((reply.status, reply.text().as_str()), (200, "hello"));
        assert_eq!(reply.header("x-got"), Some("one 127.0.0.1"));
        assert_eq!(reply.header("server"), None);
        assert_eq!(reply.header("x-frame-options"), Some("DENY"));
    }
    assert_eq!(client.roundtrip(&get("/items")).status, 429);

    let scraped = client.roundtrip(&get("/metrics")).text();
    let answered = scraped
        .lines()
        .find(|line| line.starts_with("upstreamer_upstream_responses_total{"))
        .expect("the origin's responses are counted");
    assert!(answered.contains(&origin.addr.to_string()), "{answered}");
    assert!(answered.ends_with(" 2"), "{answered}");

    let read = || std::fs::read_to_string(&log).unwrap_or_default();
    eventually("the log has the requests", || read().lines().count() >= 3);
    let line: Value = serde_json::from_str(read().lines().next().unwrap()).unwrap();
    assert_eq!(line["bytes"], 5);
    assert_eq!(line["upstream"], origin.addr.to_string());
}

#[test]
fn a_health_check_speaks_http2() {
    let healthy = Arc::new(Mutex::new(200));
    let status = healthy.clone();
    let origin = Server::start(
        move |request: Request<RecvStream>, mut respond: SendResponse<Bytes>| {
            let checked = request.uri().path() == "/health";
            let status = if checked {
                *status.lock().unwrap()
            } else {
                200
            };
            async move {
                let head = Response::builder().status(status).body(()).unwrap();
                respond.send_response(head, true).unwrap();
            }
        },
    );
    let front = Front::to(
        origin.addr,
        json!({ "health": { "active": {
            "path": "/health",
            "interval": "100ms",
            "healthyAfter": 1,
            "unhealthyAfter": 1,
        } } }),
    );
    let answers = |status| move |front: &Front| front.h1().roundtrip(&get("/")).status == status;
    eventually("the origin passes", || answers(200)(&front));
    *healthy.lock().unwrap() = 500;
    eventually("the origin is out", || answers(503)(&front));
    *healthy.lock().unwrap() = 200;
    eventually("the origin is back", || answers(200)(&front));
}

#[test]
fn a_websocket_upgrade_reaches_an_http2_origin_as_a_plain_request() {
    let origin = Server::start(
        async |request: Request<RecvStream>, mut respond: SendResponse<Bytes>| {
            let plain = !request.headers().contains_key("upgrade");
            let status = if plain { 426 } else { 500 };
            let head = Response::builder().status(status).body(()).unwrap();
            respond.send_response(head, true).unwrap();
        },
    );
    let front = Front::to(origin.addr, json!({}));
    let response = front.h1().roundtrip(&format!(
        "GET / HTTP/1.1\r\nHost: {CLEAR}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
    ));
    assert_eq!(response.status, 426);
}

const DATA: u8 = 0;
const HEADERS: u8 = 1;
const RST_STREAM: u8 = 3;
const SETTINGS: u8 = 4;
const GOAWAY: u8 = 7;
const CONTINUATION: u8 = 9;
const END_STREAM: u8 = 1;
const END_HEADERS: u8 = 4;

struct Peer<IO = TcpStream> {
    io: IO,
}

impl<IO: Read + Write> Peer<IO> {
    fn accept(mut io: IO) -> Peer<IO> {
        let mut preface = [0; 24];
        io.read_exact(&mut preface).unwrap();
        assert_eq!(&preface, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
        let mut peer = Peer { io };
        peer.frame(SETTINGS, 0, 0, &[]);
        peer
    }

    fn frame(&mut self, kind: u8, flags: u8, stream: u32, payload: &[u8]) {
        let mut frame = (payload.len() as u32).to_be_bytes()[1..].to_vec();
        frame.extend_from_slice(&[kind, flags]);
        frame.extend_from_slice(&stream.to_be_bytes());
        frame.extend_from_slice(payload);
        let _ = self.io.write_all(&frame).and_then(|()| self.io.flush());
    }

    fn read(&mut self) -> Option<(u8, u32, Vec<u8>)> {
        let mut head = [0; 9];
        self.io.read_exact(&mut head).ok()?;
        let len = u32::from_be_bytes([0, head[0], head[1], head[2]]);
        let mut payload = vec![0; len as usize];
        self.io.read_exact(&mut payload).ok()?;
        let stream = u32::from_be_bytes([head[5], head[6], head[7], head[8]]);
        Some((head[3], stream, payload))
    }

    fn next_request(&mut self) -> Option<u32> {
        self.next_request_path().map(|(id, _)| id)
    }

    fn next_request_path(&mut self) -> Option<(u32, String)> {
        loop {
            if let (HEADERS, id, block) = self.read()? {
                return Some((id, path(&block)));
            }
        }
    }

    fn request(&mut self) -> u32 {
        self.next_request().expect("a request")
    }

    fn wait(&mut self) {
        while self.read().is_some() {}
    }
}

/// The path in a request's field block, where the proxy writes it as it is, without the Huffman
/// code; empty when it is none of those a test tells apart.
fn path(block: &[u8]) -> String {
    let known = ["/name", "/no-status", "/status", "/upper", "/large"];
    let sent = |path: &&str| block.windows(path.len()).any(|at| at == path.as_bytes());
    known
        .iter()
        .find(|path| sent(path))
        .map_or(String::new(), |path| path.to_string())
}

/// Appends a field never indexed, without the Huffman code (RFC 7541 section 6.2.3).
fn literal(block: &mut Vec<u8>, name: &str, value: &str) {
    block.push(0x10);
    for text in [name, value] {
        match text.len() {
            short @ 0..127 => block.push(short as u8),
            long => {
                block.push(127);
                let mut left = long - 127;
                while left >= 128 {
                    block.push(left as u8 | 128);
                    left >>= 7;
                }
                block.push(left as u8);
            }
        }
        block.extend_from_slice(text.as_bytes());
    }
}
