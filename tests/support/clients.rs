//! Clients that speak TLS, HTTP/2 and HTTP/3 to the proxy. Certificates are not verified (a
//! site without its certificate files answers with a self-signed one); the chain a server sent
//! is returned for tests that check which certificate is served.

use super::{PATIENCE, Reserved};
use bytes::{Buf, Bytes};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// A loopback port held for TCP and for UDP while the value lives, that the proxy can bind for
/// both. A UDP port that was merely free a moment ago could go to a socket of a test running
/// alongside (a QUIC client's) before the proxy binds it, and the proxy would exit at startup.
/// A socket bound to the port on the wildcard address with SO_REUSEPORT holds it: no other
/// socket is given the port, the proxy still binds it on 127.0.0.1, and datagrams to 127.0.0.1
/// go to the proxy's sockets, whose address is the closer match, never to this one.
pub fn reserve_udp() -> Reserved {
    loop {
        let mut port = Reserved::new();
        let any = SocketAddr::from((std::net::Ipv4Addr::UNSPECIFIED, port.addr.port()));
        let Ok(hold) = reusable_udp(any) else {
            continue;
        };
        // On macOS a socket already bound to 127.0.0.1 does not keep the hold from binding.
        if reusable_udp(port.addr).is_ok() {
            port.udp = Some(hold);
            return port;
        }
    }
}

/// A UDP socket bound to `addr` with SO_REUSEADDR and SO_REUSEPORT, as the proxy binds its own.
fn reusable_udp(addr: SocketAddr) -> io::Result<socket2::Socket> {
    use socket2::{Domain, Protocol, Socket, Type};
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_reuse_address(true)?;
    socket.set_reuse_port(true)?;
    socket.bind(&addr.into())?;
    Ok(socket)
}

/// The certificate chain `addr` serves for `host`, from a full TLS handshake.
pub fn served_chain(addr: SocketAddr, host: &str) -> Vec<CertificateDer<'static>> {
    let io = TlsStream::connect_blocking(addr, host, &[b"http/1.1"]);
    io.tls
        .peer_certificates()
        .expect("the server sent certificates")
        .to_vec()
}

/// A status and a body.
#[derive(Debug)]
pub struct Reply {
    pub status: u16,
    pub body: Vec<u8>,
}

impl Reply {
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

/// A status, the response's fields and its body.
#[derive(Debug)]
pub struct Fetched {
    pub status: u16,
    pub headers: http::HeaderMap,
    pub body: Vec<u8>,
}

impl Fetched {
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

/// One `GET` over HTTP/1.1 on TLS, on a connection of its own; the response must carry a
/// Content-Length.
pub fn h1_tls_get(addr: SocketAddr, host: &str, path: &str) -> io::Result<Reply> {
    let mut io = TlsStream::connect_blocking_checked(addr, host, &[b"http/1.1"])?;
    io.write_all(
        format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").as_bytes(),
    )?;
    io.flush()?;
    read_h1_response(&mut io)
}

/// One HTTP/1.1 response with a Content-Length from `io`.
pub fn read_h1_response(io: &mut impl Read) -> io::Result<Reply> {
    let mut raw = Vec::new();
    let mut chunk = [0u8; 16384];
    let end = loop {
        if let Some(i) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
        match io.read(&mut chunk)? {
            0 => return Err(io::ErrorKind::UnexpectedEof.into()),
            n => raw.extend_from_slice(&chunk[..n]),
        }
    };
    let head = String::from_utf8_lossy(&raw[..end]).into_owned();
    let status = head
        .split(' ')
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| io::Error::other(format!("not a status line: {head}")))?;
    let length: usize = super::header(&head, "content-length")
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| io::Error::other(format!("no Content-Length: {head}")))?;
    let mut body = raw.split_off(end);
    while body.len() < length {
        match io.read(&mut chunk)? {
            0 => return Err(io::ErrorKind::UnexpectedEof.into()),
            n => body.extend_from_slice(&chunk[..n]),
        }
    }
    body.truncate(length);
    Ok(Reply { status, body })
}

/// An HTTP/2 connection; its connection task runs on the caller's tokio runtime.
pub struct H2 {
    pub send: h2::client::SendRequest<Bytes>,
    host: String,
    pub done: tokio::task::JoinHandle<Result<(), h2::Error>>,
}

impl H2 {
    pub async fn connect(addr: SocketAddr, host: &str) -> io::Result<H2> {
        let io = TlsStream::connect_tokio(addr, host, &[b"h2"])?;
        if io.tls.alpn_protocol() != Some(b"h2") {
            return Err(io::Error::other("ALPN did not choose h2"));
        }
        let (send, conn) = h2::client::handshake(io).await.map_err(io::Error::other)?;
        Ok(H2 {
            send,
            host: host.to_owned(),
            done: tokio::spawn(conn),
        })
    }

    /// Sends `GET path`; the returned future reads the whole response.
    pub async fn start_get(
        &mut self,
        path: &str,
    ) -> Result<impl Future<Output = Result<Reply, h2::Error>> + use<>, h2::Error> {
        std::future::poll_fn(|cx| self.send.poll_ready(cx)).await?;
        let request = http::Request::get(format!("https://{}{path}", self.host))
            .body(())
            .unwrap();
        let (response, _) = self.send.send_request(request, true)?;
        Ok(async move {
            let (parts, mut recv) = response.await?.into_parts();
            let mut body = Vec::new();
            while let Some(data) = recv.data().await {
                let data = data?;
                let _ = recv.flow_control().release_capacity(data.len());
                body.extend_from_slice(&data);
            }
            Ok(Reply {
                status: parts.status.as_u16(),
                body,
            })
        })
    }

    pub async fn get(&mut self, path: &str) -> Result<Reply, h2::Error> {
        self.start_get(path).await?.await
    }

    /// Sends `request` with no body and reads the whole response. A stream the server resets
    /// is an error, wherever the reset came.
    pub async fn fetch(&mut self, request: http::Request<()>) -> Result<Fetched, h2::Error> {
        self.fetch_interim(request, |_| {}).await
    }

    /// [`H2::fetch`], handing `interim` each interim (1xx) response as it arrives, ahead of
    /// the final one.
    pub async fn fetch_interim(
        &mut self,
        request: http::Request<()>,
        mut interim: impl FnMut(http::response::Parts),
    ) -> Result<Fetched, h2::Error> {
        std::future::poll_fn(|cx| self.send.poll_ready(cx)).await?;
        let (mut response, _) = self.send.send_request(request, true)?;
        while let Some(early) = std::future::poll_fn(|cx| response.poll_informational(cx)).await {
            interim(early?.into_parts().0);
        }
        let (parts, mut recv) = response.await?.into_parts();
        let mut body = Vec::new();
        while let Some(data) = recv.data().await {
            let data = data?;
            let _ = recv.flow_control().release_capacity(data.len());
            body.extend_from_slice(&data);
        }
        Ok(Fetched {
            status: parts.status.as_u16(),
            headers: parts.headers,
            body,
        })
    }

    /// Opens a POST to `path`, whose body the caller sends. `length` declares the body's length.
    pub async fn start_post(
        &mut self,
        path: &str,
        length: Option<usize>,
    ) -> Result<(h2::client::ResponseFuture, h2::SendStream<Bytes>), h2::Error> {
        std::future::poll_fn(|cx| self.send.poll_ready(cx)).await?;
        self.send.send_request(post(self.uri(path), length), false)
    }

    /// POSTs `body` and reads the whole response. A server may answer before it has the whole
    /// body, so a body cut short is not an error.
    pub async fn post(
        &mut self,
        path: &str,
        body: &[u8],
        declared: bool,
    ) -> Result<Reply, h2::Error> {
        let (response, mut send) = self
            .start_post(path, declared.then_some(body.len()))
            .await?;
        let _ = send.send_data(Bytes::copy_from_slice(body), true);
        read_h2(response).await
    }

    /// `https://host/path` on this connection's host.
    pub fn uri(&self, path: &str) -> String {
        format!("https://{}{path}", self.host)
    }
}

/// An HTTP/3 connection on a UDP socket of its own.
pub struct H3 {
    send: h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    pub endpoint: quinn::Endpoint,
    authority: String,
    /// Resolves with the error that ended the connection.
    pub closed: tokio::task::JoinHandle<h3::error::ConnectionError>,
}

impl H3 {
    pub async fn connect(addr: SocketAddr, host: &str) -> Result<H3, String> {
        let mut crypto = rustls::ClientConfig::builder_with_provider(provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AnyCert(provider())))
            .with_no_client_auth();
        crypto.alpn_protocols = vec![b"h3".to_vec()];
        let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(crypto).unwrap();
        let mut endpoint =
            quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).map_err(|e| e.to_string())?;
        endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(crypto)));
        let quic = endpoint
            .connect(addr, host)
            .map_err(|e| e.to_string())?
            .await
            .map_err(|e| e.to_string())?;
        let (mut driver, send) = h3::client::new(h3_quinn::Connection::new(quic))
            .await
            .map_err(|e| e.to_string())?;
        let closed =
            tokio::spawn(async move { std::future::poll_fn(|cx| driver.poll_close(cx)).await });
        Ok(H3 {
            send,
            endpoint,
            authority: format!("{host}:{}", addr.port()),
            closed,
        })
    }

    /// Sends `GET path`; the returned future reads the whole response.
    pub async fn start_get(
        &mut self,
        path: &str,
    ) -> Result<impl Future<Output = Result<Reply, String>> + use<>, String> {
        let request = http::Request::get(format!("https://{}{path}", self.authority))
            .body(())
            .unwrap();
        let mut stream = self
            .send
            .send_request(request)
            .await
            .map_err(|e| e.to_string())?;
        stream.finish().await.map_err(|e| e.to_string())?;
        Ok(async move {
            let response = stream.recv_response().await.map_err(|e| e.to_string())?;
            let mut body = Vec::new();
            while let Some(mut data) = stream.recv_data().await.map_err(|e| e.to_string())? {
                body.extend_from_slice(&data.copy_to_bytes(data.remaining()));
            }
            Ok(Reply {
                status: response.status().as_u16(),
                body,
            })
        })
    }

    pub async fn get(&mut self, path: &str) -> Result<Reply, String> {
        self.start_get(path).await?.await
    }

    /// Sends `request` with no body and reads the whole response.
    pub async fn fetch(&mut self, request: http::Request<()>) -> Result<Fetched, String> {
        self.fetch_interim(request, |_| {}).await
    }

    /// [`H3::fetch`], handing `interim` each interim (1xx) response as it arrives, ahead of
    /// the final one.
    pub async fn fetch_interim(
        &mut self,
        request: http::Request<()>,
        mut interim: impl FnMut(http::response::Parts),
    ) -> Result<Fetched, String> {
        let mut stream = self
            .send
            .send_request(request)
            .await
            .map_err(|e| e.to_string())?;
        stream.finish().await.map_err(|e| e.to_string())?;
        let response = loop {
            let response = stream.recv_response().await.map_err(|e| e.to_string())?;
            if !response.status().is_informational() {
                break response;
            }
            interim(response.into_parts().0);
        };
        let mut body = Vec::new();
        while let Some(mut data) = stream.recv_data().await.map_err(|e| e.to_string())? {
            body.extend_from_slice(&data.copy_to_bytes(data.remaining()));
        }
        Ok(Fetched {
            status: response.status().as_u16(),
            headers: response.headers().clone(),
            body,
        })
    }

    /// [`H2::post`] over HTTP/3.
    pub async fn post(&mut self, path: &str, body: &[u8], declared: bool) -> Result<Reply, String> {
        let request = post(self.uri(path), declared.then_some(body.len()));
        let mut stream = self
            .send
            .send_request(request)
            .await
            .map_err(|e| e.to_string())?;
        if stream.send_data(Bytes::copy_from_slice(body)).await.is_ok() {
            let _ = stream.finish().await;
        }
        let response = stream.recv_response().await.map_err(|e| e.to_string())?;
        let mut body = Vec::new();
        while let Some(mut data) = stream.recv_data().await.map_err(|e| e.to_string())? {
            body.extend_from_slice(&data.copy_to_bytes(data.remaining()));
        }
        Ok(Reply {
            status: response.status().as_u16(),
            body,
        })
    }

    /// `https://host:port/path` on this connection's authority.
    pub fn uri(&self, path: &str) -> String {
        format!("https://{}{path}", self.authority)
    }
}

fn post(uri: String, length: Option<usize>) -> http::Request<()> {
    let mut request = http::Request::post(uri);
    if let Some(length) = length {
        request = request.header("content-length", length);
    }
    request.body(()).unwrap()
}

/// The whole response of an HTTP/2 request.
pub async fn read_h2(response: h2::client::ResponseFuture) -> Result<Reply, h2::Error> {
    let (parts, mut recv) = response.await?.into_parts();
    let mut body = Vec::new();
    while let Some(data) = recv.data().await {
        let data = data?;
        let _ = recv.flow_control().release_capacity(data.len());
        body.extend_from_slice(&data);
    }
    Ok(Reply {
        status: parts.status.as_u16(),
        body,
    })
}

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

pub fn client_config(alpn: &[&[u8]]) -> Arc<rustls::ClientConfig> {
    client_config_for(alpn, rustls::DEFAULT_VERSIONS)
}

/// [`client_config`] for a client that offers only `versions`.
pub fn client_config_for(
    alpn: &[&[u8]],
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> Arc<rustls::ClientConfig> {
    let mut config = rustls::ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(versions)
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AnyCert(provider())))
        .with_no_client_auth();
    config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    Arc::new(config)
}

/// A rustls client connection over a TCP socket: blocking for HTTP/1.1, and through tokio's
/// traits for the `h2` client.
pub struct TlsStream<S> {
    pub sock: S,
    pub tls: rustls::ClientConnection,
}

impl TlsStream<TcpStream> {
    pub fn connect_blocking(addr: SocketAddr, host: &str, alpn: &[&[u8]]) -> TlsStream<TcpStream> {
        TlsStream::connect_blocking_checked(addr, host, alpn).expect("a TLS handshake")
    }

    pub fn connect_blocking_checked(
        addr: SocketAddr,
        host: &str,
        alpn: &[&[u8]],
    ) -> io::Result<TlsStream<TcpStream>> {
        let name = ServerName::try_from(host.to_owned()).unwrap();
        let mut tls = rustls::ClientConnection::new(client_config(alpn), name).unwrap();
        let mut sock = TcpStream::connect(addr)?;
        sock.set_read_timeout(Some(PATIENCE))?;
        while tls.is_handshaking() {
            tls.complete_io(&mut sock)?;
        }
        Ok(TlsStream { sock, tls })
    }
}

impl Read for TlsStream<TcpStream> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        rustls::Stream::new(&mut self.tls, &mut self.sock).read(buf)
    }
}

impl Write for TlsStream<TcpStream> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        rustls::Stream::new(&mut self.tls, &mut self.sock).write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        rustls::Stream::new(&mut self.tls, &mut self.sock).flush()
    }
}

impl TlsStream<tokio::net::TcpStream> {
    /// Handshakes blocking, then hands the socket to tokio.
    pub fn connect_tokio(
        addr: SocketAddr,
        host: &str,
        alpn: &[&[u8]],
    ) -> io::Result<TlsStream<tokio::net::TcpStream>> {
        let TlsStream { sock, tls } = TlsStream::connect_blocking_checked(addr, host, alpn)?;
        sock.set_nonblocking(true)?;
        Ok(TlsStream {
            sock: tokio::net::TcpStream::from_std(sock)?,
            tls,
        })
    }

    /// Writes out every record rustls has ready.
    fn poll_send(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.tls.wants_write() {
            let mut io = Polled {
                sock: &mut self.sock,
                cx,
            };
            match self.tls.write_tls(&mut io) {
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Poll::Pending,
                Err(e) => return Poll::Ready(Err(e)),
            }
        }
        Poll::Ready(Ok(()))
    }
}

/// A tokio socket as `Read + Write` for rustls, inside a poll: not ready is `WouldBlock`.
struct Polled<'a, 'b> {
    sock: &'a mut tokio::net::TcpStream,
    cx: &'a mut Context<'b>,
}

impl Read for Polled<'_, '_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let mut buf = ReadBuf::new(buf);
        match Pin::new(&mut *self.sock).poll_read(self.cx, &mut buf) {
            Poll::Ready(Ok(())) => Ok(buf.filled().len()),
            Poll::Ready(Err(e)) => Err(e),
            Poll::Pending => Err(io::ErrorKind::WouldBlock.into()),
        }
    }
}

impl Write for Polled<'_, '_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match Pin::new(&mut *self.sock).poll_write(self.cx, buf) {
            Poll::Ready(result) => result,
            Poll::Pending => Err(io::ErrorKind::WouldBlock.into()),
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl AsyncRead for TlsStream<tokio::net::TcpStream> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            match this.tls.reader().read(buf.initialize_unfilled()) {
                Ok(n) => {
                    buf.advance(n);
                    return Poll::Ready(Ok(()));
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Poll::Ready(Ok(())),
                Err(e) => return Poll::Ready(Err(e)),
            }
            if let Poll::Ready(Err(e)) = this.poll_send(cx) {
                return Poll::Ready(Err(e));
            }
            let mut io = Polled {
                sock: &mut this.sock,
                cx,
            };
            match this.tls.read_tls(&mut io) {
                Ok(0) => return Poll::Ready(Ok(())),
                Ok(_) => {
                    this.tls.process_new_packets().map_err(io::Error::other)?;
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Poll::Pending,
                Err(e) => return Poll::Ready(Err(e)),
            }
        }
    }
}

impl AsyncWrite for TlsStream<tokio::net::TcpStream> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        loop {
            let n = this.tls.writer().write(buf)?;
            if n > 0 {
                if let Poll::Ready(Err(e)) = this.poll_send(cx) {
                    return Poll::Ready(Err(e));
                }
                return Poll::Ready(Ok(n));
            }
            ready!(this.poll_send(cx))?;
        }
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().poll_send(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.tls.send_close_notify();
        ready!(this.poll_send(cx))?;
        Pin::new(&mut this.sock).poll_shutdown(cx)
    }
}

#[derive(Debug)]
struct AnyCert(Arc<rustls::crypto::CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for AnyCert {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}
