mod support;

use bytes::{Buf, BufMut, Bytes};
use http::uri::PathAndQuery;
use hyper_util::rt::TokioIo;
use serde_json::json;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use support::clients::{TlsStream, reserve_udp};
use support::{PATIENCE, Proxy, Reserved, eventually, payload};
use tokio::sync::{Barrier, mpsc};
use tokio_stream::wrappers::ReceiverStream;
use tokio_stream::{Stream, StreamExt};
use tonic::body::Body;
use tonic::codec::{Codec, DecodeBuf, Decoder, EncodeBuf, Encoder};
use tonic::transport::server::TcpIncoming;
use tonic::transport::{Channel, Endpoint, Server};
use tonic::{Code, Request, Response, Status, Streaming};
use tower::service_fn;

const HOST: &str = "grpc.example";
const AT_ONCE: usize = 200;

/// Messages are bytes, so nothing is generated from a schema.
#[derive(Clone, Copy, Default)]
struct Raw;

impl Codec for Raw {
    type Encode = Bytes;
    type Decode = Bytes;
    type Encoder = Raw;
    type Decoder = Raw;

    fn encoder(&mut self) -> Raw {
        Raw
    }

    fn decoder(&mut self) -> Raw {
        Raw
    }
}

impl Encoder for Raw {
    type Item = Bytes;
    type Error = Status;

    fn encode(&mut self, item: Bytes, dst: &mut EncodeBuf<'_>) -> Result<(), Status> {
        dst.put(item);
        Ok(())
    }
}

impl Decoder for Raw {
    type Item = Bytes;
    type Error = Status;

    fn decode(&mut self, src: &mut DecodeBuf<'_>) -> Result<Option<Bytes>, Status> {
        Ok(Some(src.copy_to_bytes(src.remaining())))
    }
}

struct Seen {
    hanging: AtomicUsize,
    timeout: Mutex<Option<String>>,
    together: Barrier,
}

struct Hanging(Arc<Seen>);

impl Hanging {
    fn new(seen: Arc<Seen>) -> Hanging {
        seen.hanging.fetch_add(1, Ordering::SeqCst);
        Hanging(seen)
    }
}

impl Drop for Hanging {
    fn drop(&mut self) {
        self.0.hanging.fetch_sub(1, Ordering::SeqCst);
    }
}

fn number(message: &Bytes) -> usize {
    std::str::from_utf8(message).unwrap().parse().unwrap()
}

fn text(value: impl ToString) -> Bytes {
    value.to_string().into()
}

async fn serve(
    seen: Arc<Seen>,
    request: http::Request<Body>,
) -> Result<http::Response<Body>, Infallible> {
    assert_eq!(request.headers()["te"], "trailers");
    let mut grpc = tonic::server::Grpc::new(Raw);
    let path = request.uri().path().to_owned();
    Ok(match path.as_str() {
        "/test.Shop/Echo" => {
            let echo = |request: Request<Bytes>| async {
                let mut response = Response::new(Bytes::new());
                if let Some(token) = request.metadata().get("x-token") {
                    response.metadata_mut().insert("x-token", token.clone());
                }
                *response.get_mut() = request.into_inner();
                Ok::<_, Status>(response)
            };
            grpc.unary(service_fn(echo), request).await
        }
        "/test.Shop/Count" => {
            let count = |request: Request<Bytes>| async move {
                let numbers = 0..number(request.get_ref());
                let messages = tokio_stream::iter(numbers).map(|n| Ok::<_, Status>(text(n)));
                Ok::<_, Status>(Response::new(messages))
            };
            grpc.server_streaming(service_fn(count), request).await
        }
        "/test.Shop/Sum" => {
            let sum = |request: Request<Streaming<Bytes>>| async {
                let mut messages = request.into_inner();
                let mut sum = 0;
                while let Some(message) = messages.message().await? {
                    sum += number(&message);
                }
                Ok::<_, Status>(Response::new(text(sum)))
            };
            grpc.client_streaming(service_fn(sum), request).await
        }
        "/test.Shop/Chat" => {
            let chat = |request: Request<Streaming<Bytes>>| async {
                Ok::<_, Status>(Response::new(request.into_inner()))
            };
            grpc.streaming(service_fn(chat), request).await
        }
        "/test.Shop/Fail" => {
            let fail = |_: Request<Bytes>| async {
                let failed =
                    Status::with_details(Code::FailedPrecondition, "sold out: 100%", text("why"));
                Ok::<_, Status>(Response::new(tokio_stream::iter([
                    Ok(text("first")),
                    Err(failed),
                ])))
            };
            grpc.server_streaming(service_fn(fail), request).await
        }
        "/test.Shop/Refuse" => {
            let refuse =
                |_: Request<Bytes>| async { Err::<Response<Bytes>, _>(Status::not_found("none")) };
            grpc.unary(service_fn(refuse), request).await
        }
        "/test.Shop/Hang" => {
            let timeout = request.headers().get("grpc-timeout");
            *seen.timeout.lock().unwrap() = timeout.map(|t| t.to_str().unwrap().to_owned());
            let hang = |_: Request<Bytes>| {
                let hanging = Hanging::new(seen.clone());
                async move {
                    let _hanging = hanging;
                    std::future::pending::<Result<Response<Bytes>, Status>>().await
                }
            };
            grpc.unary(service_fn(hang), request).await
        }
        "/test.Shop/Meet" => {
            let meet = |request: Request<Bytes>| async {
                seen.together.wait().await;
                Ok::<_, Status>(Response::new(request.into_inner()))
            };
            grpc.unary(service_fn(meet), request).await
        }
        _ => Status::unimplemented(path).into_http(),
    })
}

struct Shop {
    seen: Arc<Seen>,
    connections: Arc<AtomicUsize>,
    channel: Channel,
    _proxy: Proxy,
}

impl Shop {
    async fn open() -> Shop {
        let seen = Arc::new(Seen {
            hanging: AtomicUsize::new(0),
            timeout: Mutex::new(None),
            together: Barrier::new(AT_ONCE),
        });
        let incoming = TcpIncoming::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let origin = incoming.local_addr().unwrap();
        let service = {
            let seen = seen.clone();
            service_fn(move |request| serve(seen.clone(), request))
        };
        tokio::spawn(Server::builder().serve_with_incoming(service, incoming));

        let (tls, clear) = (reserve_udp(), Reserved::new());
        let proxy = Proxy::start_with(
            json!([{
                "name": "grpc",
                "hosts": [HOST],
                "routes": [{ "proxy": { "to": format!("http://{origin}"), "http2": true } }],
                "tls": { "cert": "/nonexistent/fullchain.pem", "key": "/nonexistent/key.pem" },
            }]),
            json!({
                "listen": { "http": [clear.addr], "https": [tls.addr] },
                "limits": { "maxStreams": 256 },
            }),
        );
        let connections = Arc::new(AtomicUsize::new(0));
        Shop {
            seen,
            channel: channel(tls.addr, connections.clone()).await,
            connections,
            _proxy: proxy,
        }
    }

    async fn client(&self) -> tonic::client::Grpc<Channel> {
        let mut client = tonic::client::Grpc::new(self.channel.clone());
        client.ready().await.unwrap();
        client
    }

    async fn unary(
        &self,
        method: &'static str,
        request: Request<Bytes>,
    ) -> Result<Response<Bytes>, Status> {
        let path = PathAndQuery::from_static(method);
        self.client().await.unary(request, path, Raw).await
    }

    async fn server_streaming(
        &self,
        method: &'static str,
        message: Bytes,
    ) -> Result<Streaming<Bytes>, Status> {
        let (path, request) = (PathAndQuery::from_static(method), Request::new(message));
        let mut client = self.client().await;
        let streaming = client.server_streaming(request, path, Raw);
        streaming.await.map(Response::into_inner)
    }

    async fn streaming(
        &self,
        method: &'static str,
        messages: impl Stream<Item = Bytes> + Send + 'static,
    ) -> Result<Streaming<Bytes>, Status> {
        let (path, request) = (PathAndQuery::from_static(method), Request::new(messages));
        let mut client = self.client().await;
        let streaming = client.streaming(request, path, Raw);
        streaming.await.map(Response::into_inner)
    }

    async fn hangs(&self, calls: usize) {
        let seen = self.seen.clone();
        let hanging = move || seen.hanging.load(Ordering::SeqCst) == calls;
        tokio::task::spawn_blocking(move || eventually("the calls that hang", hanging))
            .await
            .unwrap();
    }
}

async fn channel(addr: SocketAddr, connections: Arc<AtomicUsize>) -> Channel {
    let connect = move |_| {
        connections.fetch_add(1, Ordering::SeqCst);
        async move { TlsStream::connect_tokio(addr, HOST, &[b"h2"]).map(TokioIo::new) }
    };
    Endpoint::from_shared(format!("https://{HOST}"))
        .unwrap()
        .connect_with_connector(service_fn(connect))
        .await
        .unwrap()
}

fn run<T>(test: impl Future<Output = T>) -> T {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async { tokio::time::timeout(PATIENCE, test).await })
        .expect("the test finishes in time")
}

#[test]
fn a_unary_call() {
    run(async {
        let shop = Shop::open().await;
        let mut request = Request::new(Bytes::from_static(b"apples"));
        request
            .metadata_mut()
            .insert("x-token", "t1".parse().unwrap());
        let response = shop.unary("/test.Shop/Echo", request).await.unwrap();
        assert_eq!(response.metadata().get("x-token").unwrap(), "t1");
        assert_eq!(response.get_ref(), "apples");
    });
}

#[test]
fn a_server_streaming_call() {
    run(async {
        let shop = Shop::open().await;
        let mut messages = shop
            .server_streaming("/test.Shop/Count", text(1000))
            .await
            .unwrap();
        for n in 0..1000 {
            assert_eq!(messages.message().await.unwrap(), Some(text(n)));
        }
        assert_eq!(messages.message().await.unwrap(), None);
        assert!(messages.trailers().await.unwrap().is_some());
    });
}

#[test]
fn a_client_streaming_call() {
    run(async {
        let shop = Shop::open().await;
        let path = PathAndQuery::from_static("/test.Shop/Sum");
        let request = Request::new(tokio_stream::iter(1..=1000).map(text));
        let mut client = shop.client().await;
        let sum = client.client_streaming(request, path, Raw).await.unwrap();
        assert_eq!(sum.get_ref(), "500500");
    });
}

#[test]
fn a_bidirectional_call_answers_each_message_before_the_next() {
    run(async {
        let shop = Shop::open().await;
        let (say, said) = mpsc::channel(1);
        let mut heard = shop
            .streaming("/test.Shop/Chat", ReceiverStream::new(said))
            .await
            .unwrap();
        for n in 0..100 {
            say.send(text(n)).await.unwrap();
            assert_eq!(heard.message().await.unwrap(), Some(text(n)));
        }
        drop(say);
        assert_eq!(heard.message().await.unwrap(), None);
    });
}

#[test]
fn an_error_after_a_message() {
    run(async {
        let shop = Shop::open().await;
        let mut messages = shop
            .server_streaming("/test.Shop/Fail", Bytes::new())
            .await
            .unwrap();
        assert_eq!(messages.message().await.unwrap(), Some(text("first")));
        let failed = messages.message().await.unwrap_err();
        assert_eq!(failed.code(), Code::FailedPrecondition);
        assert_eq!(failed.message(), "sold out: 100%");
        assert_eq!(failed.details(), b"why");
    });
}

#[test]
fn an_error_without_a_message() {
    run(async {
        let shop = Shop::open().await;
        let refused = shop.unary("/test.Shop/Refuse", Request::new(Bytes::new()));
        let refused = refused.await.unwrap_err();
        assert_eq!(
            (refused.code(), refused.message()),
            (Code::NotFound, "none")
        );
        let unknown = shop.unary("/test.Shop/Nothing", Request::new(Bytes::new()));
        assert_eq!(unknown.await.unwrap_err().code(), Code::Unimplemented);
    });
}

#[test]
fn a_cancelled_call_is_cancelled_at_the_origin() {
    run(async {
        let shop = Shop::open().await;
        let mut hang = Box::pin(shop.unary("/test.Shop/Hang", Request::new(Bytes::new())));
        tokio::select! {
            answered = &mut hang => panic!("{answered:?}"),
            () = shop.hangs(1) => {}
        }
        drop(hang);
        shop.hangs(0).await;
        let echoed = shop.unary("/test.Shop/Echo", Request::new(text("still here")));
        assert_eq!(echoed.await.unwrap().get_ref(), "still here");
        assert_eq!(shop.connections.load(Ordering::SeqCst), 1);
    });
}

#[test]
fn a_deadline_reaches_the_origin_and_ends_the_call() {
    run(async {
        let shop = Shop::open().await;
        let mut request = Request::new(Bytes::new());
        request.set_timeout(Duration::from_millis(300));
        let late = shop.unary("/test.Shop/Hang", request).await.unwrap_err();
        // tonic names a deadline it measured itself CANCELLED.
        assert!(
            matches!(late.code(), Code::DeadlineExceeded | Code::Cancelled),
            "{late:?}"
        );
        assert_eq!(
            shop.seen.timeout.lock().unwrap().as_deref(),
            Some("300000u")
        );
        shop.hangs(0).await;
    });
}

#[test]
fn a_message_of_4_mib() {
    run(async {
        let shop = Shop::open().await;
        let message = Bytes::from(payload(4 << 20));
        let echoed = shop.unary("/test.Shop/Echo", Request::new(message.clone()));
        assert!(echoed.await.unwrap().into_inner() == message);
    });
}

#[test]
fn two_hundred_calls_at_once_over_one_connection() {
    run(async {
        let shop = Arc::new(Shop::open().await);
        let calls: Vec<_> = (0..AT_ONCE)
            .map(|n| {
                let shop = shop.clone();
                tokio::spawn(async move {
                    let met = shop.unary("/test.Shop/Meet", Request::new(text(n))).await;
                    assert_eq!(met.unwrap().into_inner(), text(n));
                })
            })
            .collect();
        for call in calls {
            call.await.unwrap();
        }
        assert_eq!(shop.connections.load(Ordering::SeqCst), 1);
    });
}
