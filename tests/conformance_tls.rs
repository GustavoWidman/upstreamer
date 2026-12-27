//! The TLS server through a socket, held to RFC 8446 (TLS 1.3), RFC 5246 (TLS 1.2), RFC 8996,
//! RFC 6066 (server names), RFC 7301 (ALPN), RFC 5746, RFC 7627, RFC 9113 §9.2 and RFC 9325:
//! the evidence for the TLS rows of `docs/conformance/tls-acme.md`. Each test names the
//! sections whose requirements it holds the server to.
//!
//! Most tests drive the server with a rustls client. Where a client must offer what rustls
//! never offers (an old version, a CBC or static-RSA suite, compression, a name in capitals,
//! with a trailing dot or an IP address), the test writes the ClientHello itself and reads the
//! server's first flight, which TLS 1.2 sends in the clear. Where a client must send a record
//! rustls never sends, the test takes the traffic keys from a rustls client after its
//! handshake and seals the record itself.

mod support;

use aws_lc_rs::aead::{AES_128_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, SupportedKxGroup, aws_lc_rs as provider};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    AlertDescription, ClientConfig, ClientConnection, ConnectionTrafficSecrets,
    DigitallySignedStruct, Error, HandshakeKind, ProtocolVersion, SignatureScheme,
    SupportedCipherSuite, SupportedProtocolVersion,
};
use serde_json::{Value, json};
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use support::{PATIENCE, Proxy, Reserved};

use provider::cipher_suite::{
    TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
    TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
    TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384, TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
    TLS13_AES_128_GCM_SHA256, TLS13_AES_256_GCM_SHA384, TLS13_CHACHA20_POLY1305_SHA256,
};
use provider::kx_group::{SECP256R1, SECP384R1, X25519};

const TLS12: &[&SupportedProtocolVersion] = &[&rustls::version::TLS12];
const TLS13: &[&SupportedProtocolVersion] = &[&rustls::version::TLS13];
const BOTH: &[&SupportedProtocolVersion] = &[&rustls::version::TLS13, &rustls::version::TLS12];

/// A certificate made for one name, with its key, written where a site's `tls` names them.
struct Pair {
    der: CertificateDer<'static>,
}

/// The proxy serving four TLS sites from certificate files: `a.test` and `rsa.test` (an RSA
/// key), `*.wild.test`, and `x.wild.test` inside the wildcard. Each answers `site <name>`.
struct Server {
    addr: SocketAddr,
    a: Pair,
    rsa: Pair,
    wild: Pair,
    x: Pair,
    _proxy: Proxy,
    _port: Reserved,
    _dir: tempfile::TempDir,
}

impl Server {
    fn start() -> Server {
        Server::start_in(&[])
    }

    /// Starts the proxy with `env` added to its environment.
    fn start_in(env: &[(&str, &std::path::Path)]) -> Server {
        let dir = tempfile::tempdir().unwrap();
        let port = Reserved::new();
        let mut sites = Vec::new();
        let mut make = |site: &str, host: &str, rsa: bool| {
            let key = match rsa {
                true => rcgen::KeyPair::generate_rsa_for(
                    &rcgen::PKCS_RSA_SHA256,
                    rcgen::RsaKeySize::_2048,
                ),
                false => rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256),
            }
            .unwrap();
            let cert = rcgen::CertificateParams::new(vec![host.to_owned()])
                .unwrap()
                .self_signed(&key)
                .unwrap();
            let (cert_path, key_path) = (
                dir.path().join(format!("{site}.crt")),
                dir.path().join(format!("{site}.key")),
            );
            std::fs::write(&cert_path, pem("CERTIFICATE", cert.der())).unwrap();
            std::fs::write(&key_path, pem("PRIVATE KEY", &key.serialize_der())).unwrap();
            sites.push(json!({
                "name": site,
                "hosts": [host],
                "tls": {
                    "cert": cert_path,
                    "key": key_path,
                    "redirectHttp": false,
                    "http3": false,
                },
                "routes": [{ "respond": { "body": format!("site {site}") } }],
            }));
            Pair {
                der: cert.der().clone(),
            }
        };
        let a = make("a", "a.test", false);
        let rsa = make("rsa", "rsa.test", true);
        let wild = make("wild", "*.wild.test", false);
        let x = make("x", "x.wild.test", false);
        let proxy = Proxy::start_in(
            Value::Array(sites),
            json!({ "listen": { "http": [], "https": [port.addr] } }),
            env,
        );
        Server {
            addr: port.addr,
            a,
            rsa,
            wild,
            x,
            _proxy: proxy,
            _port: port,
            _dir: dir,
        }
    }
}

/// A PEM block (RFC 7468).
fn pem(label: &str, der: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut body = String::new();
    for chunk in der.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |n, (i, &b)| n | u32::from(b) << (16 - 8 * i));
        for i in 0..4 {
            body.push(match i <= chunk.len() {
                true => ALPHABET[(n >> (18 - 6 * i) & 63) as usize] as char,
                false => '=',
            });
        }
    }
    let lines: Vec<&str> = body
        .as_bytes()
        .chunks(64)
        .map(|l| std::str::from_utf8(l).unwrap())
        .collect();
    format!(
        "-----BEGIN {label}-----\n{}\n-----END {label}-----\n",
        lines.join("\n")
    )
}

/// What a rustls client offers. Empty lists keep rustls's defaults.
#[derive(Default)]
struct Offer {
    versions: &'static [&'static SupportedProtocolVersion],
    suites: Vec<SupportedCipherSuite>,
    groups: Vec<&'static dyn SupportedKxGroup>,
    alpn: Vec<&'static [u8]>,
    /// Keep the traffic keys extractable after the handshake.
    extract: bool,
}

impl Offer {
    fn config(&self) -> Arc<ClientConfig> {
        let mut provider = provider::default_provider();
        if !self.suites.is_empty() {
            provider.cipher_suites = self.suites.clone();
        }
        if !self.groups.is_empty() {
            provider.kx_groups = self.groups.clone();
        }
        let provider = Arc::new(provider);
        let versions = match self.versions.is_empty() {
            true => BOTH,
            false => self.versions,
        };
        let mut config = ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(versions)
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AnyCert(provider)))
            .with_no_client_auth();
        config.alpn_protocols = self.alpn.iter().map(|p| p.to_vec()).collect();
        config.enable_secret_extraction = self.extract;
        Arc::new(config)
    }
}

/// A finished client handshake over its socket.
struct Conn {
    sock: TcpStream,
    tls: ClientConnection,
}

/// A handshake with `name` as SNI; the error rustls reports when the server refuses it (a
/// received alert is `Error::AlertReceived`).
fn handshake(addr: SocketAddr, name: &str, config: Arc<ClientConfig>) -> Result<Conn, Error> {
    let server_name = ServerName::try_from(name.to_owned()).unwrap();
    let mut tls = ClientConnection::new(config, server_name).unwrap();
    let mut sock = TcpStream::connect(addr).unwrap();
    sock.set_read_timeout(Some(PATIENCE)).unwrap();
    while tls.is_handshaking() {
        if let Err(e) = tls.complete_io(&mut sock) {
            let message = e.to_string();
            return Err(e
                .into_inner()
                .and_then(|inner| inner.downcast::<Error>().ok())
                .map(|e| *e)
                .unwrap_or(Error::General(message)));
        }
    }
    Ok(Conn { sock, tls })
}

impl Conn {
    /// `GET /` with `Connection: close`; the whole response.
    fn get(&mut self, host: &str) -> String {
        let mut stream = rustls::Stream::new(&mut self.tls, &mut self.sock);
        write!(
            stream,
            "GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
        )
        .unwrap();
        let mut response = Vec::new();
        stream.read_to_end(&mut response).unwrap();
        String::from_utf8(response).unwrap()
    }

    fn leaf(&self) -> CertificateDer<'static> {
        self.tls.peer_certificates().unwrap()[0].clone()
    }
}

/// The body a site answers `GET /` with, over a fresh handshake that offers `offer`.
fn served(addr: SocketAddr, name: &str, offer: &Offer) -> String {
    let mut conn = handshake(addr, name, offer.config()).unwrap();
    let response = conn.get(name);
    assert!(response.starts_with("HTTP/1.1 200 "), "{response}");
    response.rsplit("\r\n\r\n").next().unwrap().to_owned()
}

/// A socket that keeps a copy of every byte read from it.
struct Tap {
    sock: TcpStream,
    read: Vec<u8>,
}

impl Read for Tap {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.sock.read(buf)?;
        self.read.extend_from_slice(&buf[..n]);
        Ok(n)
    }
}

impl Write for Tap {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.sock.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.sock.flush()
    }
}

/// The ServerHello a rustls client with `config` gets for `name`, read off the wire.
fn server_hello(addr: SocketAddr, name: &str, config: Arc<ClientConfig>) -> ServerHello {
    let server_name = ServerName::try_from(name.to_owned()).unwrap();
    let mut tls = ClientConnection::new(config, server_name).unwrap();
    let mut tap = Tap {
        sock: TcpStream::connect(addr).unwrap(),
        read: Vec::new(),
    };
    tap.sock.set_read_timeout(Some(PATIENCE)).unwrap();
    while tls.is_handshaking() {
        tls.complete_io(&mut tap).unwrap();
    }
    let (kind, record) = read_record(&mut &tap.read[..]).unwrap();
    assert_eq!((kind, record[0]), (HANDSHAKE, 2), "a ServerHello first");
    ServerHello::parse(&record[4..])
}

/// A TLS 1.2 (or older) ClientHello, written by hand.
struct Hello {
    /// `client_version`, and the version of the record that carries the hello.
    version: u16,
    suites: Vec<u16>,
    compression: Vec<u8>,
    /// The `server_name` extension's one host name, if any.
    name: Option<&'static str>,
    alpn: Vec<&'static [u8]>,
    extended_master_secret: bool,
}

/// The suites a TLS 1.2 client of ECDSA and RSA servers offers.
const ECDHE_AES_128_GCM: [u16; 2] = [0xc02b, 0xc02f];

impl Hello {
    fn tls12(name: &'static str) -> Hello {
        Hello {
            version: 0x0303,
            suites: ECDHE_AES_128_GCM.to_vec(),
            compression: vec![0],
            name: Some(name),
            alpn: Vec::new(),
            extended_master_secret: false,
        }
    }

    /// The handshake message, without its record.
    fn message(&self) -> Vec<u8> {
        let mut extensions = Vec::new();
        let mut extension = |kind: u16, data: &[u8]| {
            extensions.extend_from_slice(&kind.to_be_bytes());
            extensions.extend_from_slice(&(data.len() as u16).to_be_bytes());
            extensions.extend_from_slice(data);
        };
        if let Some(name) = self.name {
            let mut data = ((name.len() + 3) as u16).to_be_bytes().to_vec();
            data.push(0);
            data.extend_from_slice(&(name.len() as u16).to_be_bytes());
            data.extend_from_slice(name.as_bytes());
            extension(0, &data);
        }
        // supported_groups: x25519, secp256r1; ec_point_formats: uncompressed.
        extension(10, &[0, 4, 0, 29, 0, 23]);
        extension(11, &[1, 0]);
        // signature_algorithms: ECDSA P-256, RSA-PSS and PKCS #1 with SHA-256.
        extension(13, &[0, 6, 4, 3, 8, 4, 4, 1]);
        if !self.alpn.is_empty() {
            let list: Vec<u8> = self
                .alpn
                .iter()
                .flat_map(|p| std::iter::once(p.len() as u8).chain(p.iter().copied()))
                .collect();
            let mut data = (list.len() as u16).to_be_bytes().to_vec();
            data.extend_from_slice(&list);
            extension(16, &data);
        }
        if self.extended_master_secret {
            extension(23, &[]);
        }
        let mut body = self.version.to_be_bytes().to_vec();
        body.extend((0..32u8).map(|i| i.wrapping_mul(37)));
        body.push(0);
        body.extend_from_slice(&((self.suites.len() * 2) as u16).to_be_bytes());
        for suite in &self.suites {
            body.extend_from_slice(&suite.to_be_bytes());
        }
        body.push(self.compression.len() as u8);
        body.extend_from_slice(&self.compression);
        body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        body.extend_from_slice(&extensions);
        let mut message = vec![1];
        message.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        message.extend_from_slice(&body);
        message
    }

    /// Sends the hello on a fresh connection and reads the server's answer: its first flight
    /// up to ServerHelloDone, or the alert that refuses the hello.
    fn send(&self, addr: SocketAddr) -> Answer {
        let message = self.message();
        let mut record = vec![22];
        record.extend_from_slice(&self.version.min(0x0301).to_be_bytes());
        record.extend_from_slice(&(message.len() as u16).to_be_bytes());
        record.extend_from_slice(&message);
        let mut sock = TcpStream::connect(addr).unwrap();
        sock.set_read_timeout(Some(PATIENCE)).unwrap();
        sock.write_all(&record).unwrap();
        let mut handshake = Vec::new();
        let mut hello: Option<ServerHello> = None;
        loop {
            let Some((kind, payload)) = read_record(&mut sock) else {
                panic!("the server closed without an alert or its hello");
            };
            match kind {
                21 => return Answer::Alert(payload[0], payload[1]),
                22 => handshake.extend_from_slice(&payload),
                other => panic!("a record of type {other} in the server's first flight"),
            }
            while handshake.len() >= 4 {
                let len = u32::from_be_bytes([0, handshake[1], handshake[2], handshake[3]]);
                let end = 4 + len as usize;
                if handshake.len() < end {
                    break;
                }
                let body = handshake[4..end].to_vec();
                if let Some(hello) = hello.as_mut() {
                    hello.messages.push(handshake[0]);
                }
                match handshake[0] {
                    2 => hello = Some(ServerHello::parse(&body)),
                    11 => {
                        let hello = hello.as_mut().expect("the certificate after the hello");
                        let len = u32::from_be_bytes([0, body[3], body[4], body[5]]) as usize;
                        hello.leaf = Some(CertificateDer::from(body[6..6 + len].to_vec()));
                    }
                    14 => return Answer::Hello(hello.expect("ServerHello first")),
                    _ => {}
                }
                handshake.drain(..end);
            }
        }
    }
}

/// One TLS record off `sock`: its type and payload; `None` at the end of the stream.
fn read_record(sock: &mut impl Read) -> Option<(u8, Vec<u8>)> {
    let mut header = [0u8; 5];
    match sock.read_exact(&mut header) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return None,
        Err(e) if e.kind() == io::ErrorKind::ConnectionReset => return None,
        Err(e) => panic!("reading a record: {e}"),
    }
    let mut payload = vec![0; usize::from(u16::from_be_bytes([header[3], header[4]]))];
    sock.read_exact(&mut payload).unwrap();
    Some((header[0], payload))
}

#[derive(Debug)]
enum Answer {
    /// Level and description.
    Alert(u8, u8),
    Hello(ServerHello),
}

impl Answer {
    fn hello(self) -> ServerHello {
        match self {
            Answer::Hello(hello) => hello,
            Answer::Alert(level, description) => {
                panic!("refused with alert {description} at level {level}")
            }
        }
    }
}

#[derive(Debug)]
struct ServerHello {
    version: u16,
    random: [u8; 32],
    suite: u16,
    compression: u8,
    extensions: Vec<(u16, Vec<u8>)>,
    leaf: Option<CertificateDer<'static>>,
    /// The type of each handshake message of the flight after the ServerHello.
    messages: Vec<u8>,
}

impl ServerHello {
    fn parse(body: &[u8]) -> ServerHello {
        let version = u16::from_be_bytes([body[0], body[1]]);
        let random = body[2..34].try_into().unwrap();
        let rest = &body[35 + usize::from(body[34])..];
        let suite = u16::from_be_bytes([rest[0], rest[1]]);
        let compression = rest[2];
        let mut extensions = Vec::new();
        let mut list = &rest[5..];
        while !list.is_empty() {
            let kind = u16::from_be_bytes([list[0], list[1]]);
            let len = usize::from(u16::from_be_bytes([list[2], list[3]]));
            extensions.push((kind, list[4..4 + len].to_vec()));
            list = &list[4 + len..];
        }
        ServerHello {
            version,
            random,
            suite,
            compression,
            extensions,
            leaf: None,
            messages: Vec::new(),
        }
    }

    fn extension(&self, kind: u16) -> Option<&[u8]> {
        self.extensions
            .iter()
            .find(|(k, _)| *k == kind)
            .map(|(_, data)| &data[..])
    }
}

/// One direction of an AES-128-GCM connection, after a rustls handshake: seals what the
/// client sends or opens what the server sent, numbering records from where rustls stopped.
struct Direction {
    key: LessSafeKey,
    iv: [u8; 12],
    seq: u64,
    tls13: bool,
}

impl Direction {
    fn new((seq, secrets): (u64, ConnectionTrafficSecrets), tls13: bool) -> Direction {
        let ConnectionTrafficSecrets::Aes128Gcm { key, iv } = secrets else {
            panic!("the test forces AES-128-GCM");
        };
        Direction {
            key: LessSafeKey::new(UnboundKey::new(&AES_128_GCM, key.as_ref()).unwrap()),
            iv: iv.as_ref().try_into().unwrap(),
            seq,
            tls13,
        }
    }

    fn nonce(&self) -> [u8; 12] {
        let mut nonce = self.iv;
        for (n, s) in nonce[4..].iter_mut().zip(self.seq.to_be_bytes()) {
            *n ^= s;
        }
        nonce
    }

    /// A record of content type `kind` holding `content`; TLS 1.3 hides the type inside it
    /// (RFC 8446 §5.2), followed by `padding` zeros.
    fn seal(&mut self, kind: u8, content: &[u8], padding: usize) -> Vec<u8> {
        let nonce = self.nonce();
        let mut record;
        if self.tls13 {
            let mut inner = content.to_vec();
            inner.push(kind);
            inner.resize(inner.len() + padding, 0);
            record = vec![23, 3, 3];
            record.extend_from_slice(&((inner.len() + 16) as u16).to_be_bytes());
            let aad: [u8; 5] = record[..5].try_into().unwrap();
            self.key
                .seal_in_place_append_tag(
                    Nonce::assume_unique_for_key(nonce),
                    Aad::from(aad),
                    &mut inner,
                )
                .unwrap();
            record.extend_from_slice(&inner);
        } else {
            let mut aad = self.seq.to_be_bytes().to_vec();
            aad.extend_from_slice(&[kind, 3, 3]);
            aad.extend_from_slice(&(content.len() as u16).to_be_bytes());
            let mut body = content.to_vec();
            self.key
                .seal_in_place_append_tag(
                    Nonce::assume_unique_for_key(nonce),
                    Aad::from(aad),
                    &mut body,
                )
                .unwrap();
            record = vec![kind, 3, 3];
            record.extend_from_slice(&((8 + body.len()) as u16).to_be_bytes());
            record.extend_from_slice(&nonce[4..]);
            record.extend_from_slice(&body);
        }
        self.seq += 1;
        record
    }

    /// The content type and content of the next record the server sent.
    fn open(&mut self, sock: &mut impl Read) -> Option<(u8, Vec<u8>)> {
        let (outer, mut payload) = read_record(sock)?;
        let len = payload.len();
        let content = if self.tls13 {
            let aad = [outer, 3, 3, (len >> 8) as u8, len as u8];
            let nonce = Nonce::assume_unique_for_key(self.nonce());
            let inner = self
                .key
                .open_in_place(nonce, Aad::from(aad), &mut payload)
                .expect("a record the server sealed");
            let end = inner.iter().rposition(|&b| b != 0).unwrap();
            let kind = inner[end];
            let content = inner[..end].to_vec();
            (kind, content)
        } else {
            let mut nonce = self.iv;
            nonce[4..].copy_from_slice(&payload[..8]);
            let mut aad = self.seq.to_be_bytes().to_vec();
            aad.extend_from_slice(&[outer, 3, 3]);
            aad.extend_from_slice(&((len - 8 - 16) as u16).to_be_bytes());
            let plain = self
                .key
                .open_in_place(
                    Nonce::assume_unique_for_key(nonce),
                    Aad::from(aad),
                    &mut payload[8..],
                )
                .expect("a record the server sealed");
            (outer, plain.to_vec())
        };
        self.seq += 1;
        Some(content)
    }
}

/// A connection whose records the test seals and opens itself, after a rustls handshake with
/// AES-128-GCM in `versions`.
struct Raw {
    sock: TcpStream,
    send: Direction,
    receive: Direction,
}

impl Raw {
    fn connect(
        addr: SocketAddr,
        name: &str,
        versions: &'static [&'static SupportedProtocolVersion],
    ) -> Raw {
        let suite = match versions == TLS13 {
            true => TLS13_AES_128_GCM_SHA256,
            false => TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        };
        let offer = Offer {
            versions,
            suites: vec![suite],
            alpn: vec![b"http/1.1"],
            extract: true,
            ..Offer::default()
        };
        let Conn { sock, tls } = handshake(addr, name, offer.config()).unwrap();
        let tls13 = tls.protocol_version() == Some(ProtocolVersion::TLSv1_3);
        let secrets = tls.dangerous_extract_secrets().unwrap();
        Raw {
            sock,
            send: Direction::new(secrets.tx, tls13),
            receive: Direction::new(secrets.rx, tls13),
        }
    }

    fn send(&mut self, kind: u8, content: &[u8], padding: usize) {
        let record = self.send.seal(kind, content, padding);
        self.sock.write_all(&record).unwrap();
    }

    /// The records the server sends until it closes: content type and content of each.
    fn received(&mut self) -> Vec<(u8, Vec<u8>)> {
        std::iter::from_fn(|| self.receive.open(&mut self.sock)).collect()
    }

    /// The same, without the TLS 1.3 session ticket that leaves in front of the first record
    /// the server writes after its handshake.
    fn received_after_ticket(&mut self) -> Vec<(u8, Vec<u8>)> {
        let mut records = self.received();
        records.retain(|(kind, content)| !(*kind == HANDSHAKE && content.first() == Some(&4)));
        records
    }
}

#[derive(Debug)]
struct AnyCert(Arc<CryptoProvider>);

impl ServerCertVerifier for AnyCert {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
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
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

const ALERT: u8 = 21;
const HANDSHAKE: u8 = 22;
const APPLICATION_DATA: u8 = 23;
const FATAL: u8 = 2;

/// RFC 8996 §2, §3; RFC 9325 §3.1.1: SSL 3.0, TLS 1.0 and TLS 1.1 are never negotiated; a
/// hello that offers nothing newer is refused with "protocol_version".
#[test]
fn versions_before_tls_1_2_are_refused_with_protocol_version() {
    let server = Server::start();
    for version in [0x0300, 0x0301, 0x0302] {
        let hello = Hello {
            version,
            ..Hello::tls12("a.test")
        };
        let answer = hello.send(server.addr);
        assert!(
            matches!(answer, Answer::Alert(FATAL, 70)),
            "{version:#06x}: {answer:?}"
        );
    }
}

/// RFC 9325 §3.1.1: TLS 1.3 is preferred when both are offered. RFC 8446 §4.1.3: a TLS 1.3
/// server that negotiates TLS 1.2 sets the last eight bytes of its random to DOWNGRD\x01.
#[test]
fn tls_1_3_is_preferred_and_tls_1_2_carries_the_downgrade_sentinel() {
    let server = Server::start();
    let conn = handshake(server.addr, "a.test", Offer::default().config()).unwrap();
    assert_eq!(conn.tls.protocol_version(), Some(ProtocolVersion::TLSv1_3));

    let hello = Hello::tls12("a.test").send(server.addr).hello();
    assert_eq!(hello.version, 0x0303);
    assert!(ECDHE_AES_128_GCM.contains(&hello.suite), "{hello:?}");
    assert_eq!(&hello.random[24..], b"DOWNGRD\x01");
    assert_eq!(
        hello.messages,
        [11, 12, 14],
        "Certificate, ServerKeyExchange, ServerHelloDone: no CertificateRequest"
    );
}

/// RFC 8446 §9.1: TLS_AES_128_GCM_SHA256 (MUST), TLS_AES_256_GCM_SHA384 and
/// TLS_CHACHA20_POLY1305_SHA256 (SHOULD). RFC 9325 §4.2: the TLS 1.2 suites are ECDHE with
/// AES-GCM or ChaCha20-Poly1305, for ECDSA and RSA certificates alike.
#[test]
fn every_offered_suite_negotiates_and_serves() {
    let server = Server::start();
    let cases = [
        (TLS13, TLS13_AES_128_GCM_SHA256, "a.test"),
        (TLS13, TLS13_AES_256_GCM_SHA384, "a.test"),
        (TLS13, TLS13_CHACHA20_POLY1305_SHA256, "a.test"),
        (TLS13, TLS13_AES_128_GCM_SHA256, "rsa.test"),
        (TLS12, TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, "a.test"),
        (TLS12, TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, "a.test"),
        (
            TLS12,
            TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
            "a.test",
        ),
        (TLS12, TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, "rsa.test"),
        (TLS12, TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384, "rsa.test"),
        (
            TLS12,
            TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
            "rsa.test",
        ),
    ];
    for (versions, suite, name) in cases {
        let offer = Offer {
            versions,
            suites: vec![suite],
            ..Offer::default()
        };
        let mut conn = handshake(server.addr, name, offer.config())
            .unwrap_or_else(|e| panic!("{:?} with {name}: {e}", suite.suite()));
        assert_eq!(conn.tls.negotiated_cipher_suite(), Some(suite));
        let response = conn.get(name);
        assert!(response.starts_with("HTTP/1.1 200 "), "{response}");
    }
}

/// RFC 9325 §4.1: no NULL, RC4 or 3DES suite, nothing below 112 bits, no static RSA or
/// finite-field DH key exchange; §4.2: no CBC suite. RFC 9113 §9.2.2: none of the suites
/// HTTP/2 prohibits. A hello that offers only such suites is refused with "handshake_failure".
#[test]
fn suites_without_aead_or_forward_secrecy_are_refused() {
    let server = Server::start();
    let cases: [(&str, u16, &'static str); 9] = [
        ("RSA key transport with AES-GCM", 0x009c, "rsa.test"),
        ("finite-field DHE with AES-GCM", 0x009e, "rsa.test"),
        ("ECDHE-RSA with AES-CBC-SHA", 0xc013, "rsa.test"),
        ("ECDHE-RSA with AES-CBC-SHA256", 0xc027, "rsa.test"),
        ("ECDHE-ECDSA with AES-CBC-SHA", 0xc009, "a.test"),
        ("RSA with 3DES", 0x000a, "rsa.test"),
        ("ECDHE-RSA with RC4", 0xc011, "rsa.test"),
        ("RSA with NULL", 0x003b, "rsa.test"),
        ("ECDHE-ECDSA with NULL", 0xc006, "a.test"),
    ];
    for (what, suite, name) in cases {
        let hello = Hello {
            suites: vec![suite],
            ..Hello::tls12(name)
        };
        let answer = hello.send(server.addr);
        assert!(
            matches!(answer, Answer::Alert(FATAL, 40)),
            "{what}: {answer:?}"
        );
    }
}

/// RFC 9113 §9.2.2: HTTP/2 over TLS 1.2 is served with
/// TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 on P-256. RFC 8446 §9.1: key exchange on secp256r1
/// (MUST) and X25519 (SHOULD). RFC 9325 §4.2.1: both curves. P-384 as well, for
/// clients that require it.
#[test]
fn ecdhe_rsa_aes_128_gcm_on_p256_serves_http2_and_every_curve_negotiates() {
    let server = Server::start();
    let offer = Offer {
        versions: TLS12,
        suites: vec![TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
        groups: vec![SECP256R1],
        alpn: vec![b"h2"],
        ..Offer::default()
    };
    let mut conn = handshake(server.addr, "rsa.test", offer.config()).unwrap();
    assert_eq!(conn.tls.alpn_protocol(), Some(&b"h2"[..]));
    assert_eq!(
        conn.tls.negotiated_key_exchange_group().map(|g| g.name()),
        Some(SECP256R1.name())
    );
    // The connection preface, empty SETTINGS, and GET https://rsa.test/ in HPACK: :method GET,
    // :scheme https, :path / from the static table, :authority as a literal.
    let mut stream = rustls::Stream::new(&mut conn.tls, &mut conn.sock);
    let mut request = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\0\0\0\x04\0\0\0\0\0".to_vec();
    let block = b"\x82\x87\x84\x41\x08rsa.test";
    request.extend_from_slice(&[0, 0, block.len() as u8, 1, 5, 0, 0, 0, 1]);
    request.extend_from_slice(block);
    stream.write_all(&request).unwrap();
    loop {
        let mut header = [0u8; 9];
        stream.read_exact(&mut header).unwrap();
        let mut payload = vec![0; usize::from(header[1]) << 8 | usize::from(header[2])];
        stream.read_exact(&mut payload).unwrap();
        assert_ne!(header[3], 7, "GOAWAY: {payload:?}");
        if header[3] == 1 && header[8] == 1 {
            assert_eq!(payload.first(), Some(&0x88), "the response is :status 200");
            break;
        }
    }
    for versions in [TLS12, TLS13] {
        for group in [SECP256R1, X25519, SECP384R1] {
            let offer = Offer {
                versions,
                groups: vec![group],
                ..Offer::default()
            };
            assert_eq!(served(server.addr, "a.test", &offer), "site a");
        }
    }
}

/// RFC 9325 §4.2.1 says a server SHOULD prefer the stronger suite a client offers; upstreamer
/// prefers AES-128-GCM over AES-256-GCM and ChaCha20-Poly1305 whatever the client's order, for
/// the handshake cost of SHA-384 (a deviation the ledger gives the reason for).
#[test]
fn the_server_prefers_aes_128_gcm_over_the_clients_order() {
    let server = Server::start();
    for (versions, offered, chosen) in [
        (
            TLS13,
            vec![
                TLS13_AES_256_GCM_SHA384,
                TLS13_CHACHA20_POLY1305_SHA256,
                TLS13_AES_128_GCM_SHA256,
            ],
            TLS13_AES_128_GCM_SHA256,
        ),
        (
            TLS12,
            vec![
                TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
                TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
                TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
            ],
            TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        ),
    ] {
        let offer = Offer {
            versions,
            suites: offered,
            ..Offer::default()
        };
        let conn = handshake(server.addr, "a.test", offer.config()).unwrap();
        assert_eq!(conn.tls.negotiated_cipher_suite(), Some(chosen));
    }
}

/// RFC 9113 §9.2.1: a deployment of HTTP/2 over TLS 1.2 MUST disable compression; RFC 9325
/// §3.3. The null method is chosen when a client offers DEFLATE too, and a hello without it is
/// refused.
#[test]
fn compression_is_never_negotiated() {
    let server = Server::start();
    let hello = Hello {
        compression: vec![1, 0],
        ..Hello::tls12("a.test")
    };
    assert_eq!(hello.send(server.addr).hello().compression, 0);
    let hello = Hello {
        compression: vec![1],
        ..Hello::tls12("a.test")
    };
    let answer = hello.send(server.addr);
    assert!(matches!(answer, Answer::Alert(FATAL, 47)), "{answer:?}");
}

/// RFC 5746 §3.6: a server that receives TLS_EMPTY_RENEGOTIATION_INFO_SCSV answers with an
/// empty renegotiation_info. RFC 7627 §5.1, RFC 9325 §3.5: the extended master secret is used
/// when the client offers it.
#[test]
fn tls_1_2_acknowledges_secure_renegotiation_and_the_extended_master_secret() {
    let server = Server::start();
    let mut suites = ECDHE_AES_128_GCM.to_vec();
    suites.push(0x00ff);
    let hello = Hello {
        suites,
        extended_master_secret: true,
        ..Hello::tls12("a.test")
    };
    let hello = hello.send(server.addr).hello();
    assert_eq!(hello.extension(0xff01), Some(&[0u8][..]), "{hello:?}");
    assert_eq!(hello.extension(23), Some(&[][..]), "{hello:?}");
}

/// RFC 9113 §9.2.1: renegotiation is disabled and treated as an error that ends the
/// connection; RFC 5746 §4.4: legacy renegotiation is not permitted. A ClientHello after the
/// TLS 1.2 handshake draws a fatal "unexpected_message" and the close.
#[test]
fn a_renegotiation_is_refused_with_a_fatal_alert() {
    let server = Server::start();
    let mut raw = Raw::connect(server.addr, "a.test", TLS12);
    raw.send(HANDSHAKE, &Hello::tls12("a.test").message(), 0);
    assert_eq!(raw.received_after_ticket(), vec![(ALERT, vec![FATAL, 10])]);
}

/// RFC 6066 §3, RFC 9325 §3.7: the certificate is chosen by the name the client sends, an
/// exact name before a wildcard, and a wildcard covers one label. RFC 9113 §9.2: SNI is
/// supported.
#[test]
fn the_certificate_is_chosen_by_name_exact_before_wildcard() {
    let server = Server::start();
    let leaf = |name| {
        handshake(server.addr, name, Offer::default().config())
            .unwrap()
            .leaf()
    };
    assert_eq!(leaf("a.test"), server.a.der);
    assert_eq!(leaf("rsa.test"), server.rsa.der);
    assert_eq!(leaf("x.wild.test"), server.x.der);
    assert_eq!(leaf("y.wild.test"), server.wild.der);
    for name in ["wild.test", "z.y.wild.test", "b.test"] {
        assert!(
            handshake(server.addr, name, Offer::default().config()).is_err(),
            "{name} has no certificate"
        );
    }
}

/// RFC 6066 §3 and RFC 4343: a name in the server_name extension is matched without regard to
/// case, and a trailing dot (which RFC 6066 does not allow, and some clients send) is ignored.
/// A server that chose the certificate by the name "SHALL include an extension of type
/// server_name in the (extended) server hello", empty.
#[test]
fn a_name_matches_whatever_its_case_and_a_trailing_dot() {
    let server = Server::start();
    for (name, expected) in [
        ("A.TEST", &server.a.der),
        ("a.test.", &server.a.der),
        ("X.Wild.Test.", &server.x.der),
        ("Y.WILD.TEST", &server.wild.der),
    ] {
        let hello = Hello::tls12(name).send(server.addr).hello();
        assert_eq!(hello.leaf.as_ref(), Some(expected), "{name}");
        assert_eq!(
            hello.extension(0),
            Some(&[][..]),
            "{name}: the ServerHello acknowledges server_name, empty (RFC 6066 §3)"
        );
    }
}

/// RFC 6066 §3: "Literal IPv4 and IPv6 addresses are not permitted in HostName." A hello that
/// names an address is answered as one that names nothing: refused, since every certificate is
/// chosen by name.
#[test]
fn an_address_as_the_name_is_refused_like_no_name() {
    let server = Server::start();
    for name in [None, Some("127.0.0.1")] {
        let hello = Hello {
            name,
            ..Hello::tls12("a.test")
        };
        let answer = hello.send(server.addr);
        assert!(
            matches!(answer, Answer::Alert(FATAL, _)),
            "{name:?}: {answer:?}"
        );
    }
}

/// RFC 7301 §3.2: the server picks the protocol by its own preference (h2, then http/1.1)
/// among those the client offers; without ALPN the connection is HTTP/1.1; with no protocol in
/// common the handshake fails with "no_application_protocol" (RFC 9325 §3.8). `acme-tls/1` is
/// one such protocol for a server without in-process ACME.
#[test]
fn alpn_prefers_h2_and_refuses_a_client_with_no_protocol_in_common() {
    let server = Server::start();
    let protocol = |alpn: Vec<&'static [u8]>| {
        let offer = Offer {
            alpn,
            ..Offer::default()
        };
        handshake(server.addr, "a.test", offer.config())
            .map(|c| c.tls.alpn_protocol().map(<[u8]>::to_vec))
    };
    assert_eq!(protocol(vec![b"http/1.1", b"h2"]), Ok(Some(b"h2".to_vec())));
    assert_eq!(protocol(vec![b"h2"]), Ok(Some(b"h2".to_vec())));
    assert_eq!(protocol(vec![b"http/1.1"]), Ok(Some(b"http/1.1".to_vec())));
    assert_eq!(protocol(vec![]), Ok(None));
    for alpn in [&b"spdy/3"[..], b"acme-tls/1", b"h3"] {
        assert_eq!(
            protocol(vec![alpn]),
            Err(Error::AlertReceived(
                AlertDescription::NoApplicationProtocol
            )),
            "{}",
            String::from_utf8_lossy(alpn)
        );
    }
    let offer = Offer {
        alpn: vec![b"http/1.1"],
        ..Offer::default()
    };
    assert_eq!(served(server.addr, "a.test", &offer), "site a");
    assert_eq!(served(server.addr, "a.test", &Offer::default()), "site a");
}

/// RFC 8446 §2.2, §4.6.1, RFC 5077: sessions resume from stateless tickets on TLS 1.3 and TLS
/// 1.2. RFC 6066 §3: "When resuming a session, the server MUST NOT include a server_name
/// extension in the server hello", and "A server that implements this extension MUST NOT
/// accept the request to resume the session if the server_name extension contains a different
/// name": a ticket from one site is offered for another and the handshake is a full one.
#[test]
fn sessions_resume_only_for_the_name_they_were_made_for() {
    let server = Server::start();
    for versions in [TLS13, TLS12] {
        let config = Offer {
            versions,
            ..Offer::default()
        }
        .config();
        let mut first = handshake(server.addr, "a.test", config.clone()).unwrap();
        assert_eq!(first.get("a.test").lines().next(), Some("HTTP/1.1 200 OK"));
        let mut again = handshake(server.addr, "a.test", config.clone()).unwrap();
        assert_eq!(again.tls.handshake_kind(), Some(HandshakeKind::Resumed));
        assert!(again.get("a.test").ends_with("site a"));
        if versions == TLS12 {
            let hello = server_hello(server.addr, "a.test", config.clone());
            assert_eq!(
                hello.extension(0),
                None,
                "a resumed session's ServerHello carries no server_name"
            );
        }

        let mut config = (*config).clone();
        config.resumption = rustls::client::Resumption::store(Arc::new(AnyName::default()));
        let config = Arc::new(config);
        let mut issued = handshake(server.addr, "a.test", config.clone()).unwrap();
        issued.get("a.test");
        let other = handshake(server.addr, "x.wild.test", config).unwrap();
        assert_eq!(
            other.tls.handshake_kind(),
            Some(HandshakeKind::Full),
            "{versions:?}: a ticket for a.test resumed x.wild.test"
        );
        assert_eq!(other.leaf(), server.x.der);
    }
}

/// A session store that offers whatever ticket it holds, for any server name.
#[derive(Debug, Default)]
struct AnyName {
    tls12: std::sync::Mutex<Option<rustls::client::Tls12ClientSessionValue>>,
    tls13: std::sync::Mutex<Vec<rustls::client::Tls13ClientSessionValue>>,
}

impl rustls::client::ClientSessionStore for AnyName {
    fn set_kx_hint(&self, _: ServerName<'static>, _: rustls::NamedGroup) {}
    fn kx_hint(&self, _: &ServerName<'_>) -> Option<rustls::NamedGroup> {
        None
    }
    fn set_tls12_session(
        &self,
        _: ServerName<'static>,
        value: rustls::client::Tls12ClientSessionValue,
    ) {
        *self.tls12.lock().unwrap() = Some(value);
    }
    fn tls12_session(&self, _: &ServerName<'_>) -> Option<rustls::client::Tls12ClientSessionValue> {
        self.tls12.lock().unwrap().clone()
    }
    fn remove_tls12_session(&self, _: &ServerName<'static>) {}
    fn insert_tls13_ticket(
        &self,
        _: ServerName<'static>,
        value: rustls::client::Tls13ClientSessionValue,
    ) {
        self.tls13.lock().unwrap().push(value);
    }
    fn take_tls13_ticket(
        &self,
        _: &ServerName<'static>,
    ) -> Option<rustls::client::Tls13ClientSessionValue> {
        self.tls13.lock().unwrap().pop()
    }
}

/// RFC 8446 §4.6.1: "Servers MUST NOT use any value greater than 604800 seconds (7 days)" as a
/// ticket's lifetime; RFC 9325 §3.4: tickets live half as long as the key that seals them (12
/// of 24 hours). RFC 8446 §4.2.10, RFC 8470: no ticket carries the early_data extension, so no
/// request arrives in 0-RTT. The ticket leaves with the first response.
#[test]
fn a_tls_1_3_ticket_lives_twelve_hours_and_allows_no_early_data() {
    let server = Server::start();
    let mut raw = Raw::connect(server.addr, "a.test", TLS13);
    raw.send(
        APPLICATION_DATA,
        b"GET / HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\r\n",
        0,
    );
    let records = raw.received();
    let tickets: Vec<&Vec<u8>> = records
        .iter()
        .filter(|(kind, content)| *kind == HANDSHAKE && content[0] == 4)
        .map(|(_, content)| content)
        .collect();
    assert_eq!(tickets.len(), 1, "one ticket per handshake");
    let ticket = tickets[0];
    let lifetime = u32::from_be_bytes(ticket[4..8].try_into().unwrap());
    assert_eq!(lifetime, 12 * 3600);
    let nonce_end = 13 + usize::from(ticket[12]);
    let ticket_end = nonce_end
        + 2
        + usize::from(u16::from_be_bytes([
            ticket[nonce_end],
            ticket[nonce_end + 1],
        ]));
    assert_eq!(
        &ticket[ticket_end..],
        &[0, 0],
        "a ticket without extensions"
    );
    let data: Vec<u8> = records
        .iter()
        .filter(|(kind, _)| *kind == APPLICATION_DATA)
        .flat_map(|(_, content)| content.clone())
        .collect();
    assert!(String::from_utf8_lossy(&data).ends_with("site a"));
    assert_eq!(
        records.last(),
        Some(&(ALERT, vec![1, 0])),
        "close_notify last"
    );
}

/// RFC 8446 §4.6.3: a KeyUpdate that requests an update is answered with a KeyUpdate before
/// the server's next application data, and the connection goes on under the new keys both
/// ways. The client's receive sequence restarts at the server's KeyUpdate, so after one
/// response under the new keys it is one, where it would be three (ticket and two responses)
/// without it.
#[test]
fn a_key_update_is_answered_and_both_directions_move_to_new_keys() {
    let server = Server::start();
    let offer = Offer {
        versions: TLS13,
        alpn: vec![b"http/1.1"],
        extract: true,
        ..Offer::default()
    };
    let mut conn = handshake(server.addr, "a.test", offer.config()).unwrap();
    let exchange = |conn: &mut Conn| {
        let mut stream = rustls::Stream::new(&mut conn.tls, &mut conn.sock);
        stream
            .write_all(b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n")
            .unwrap();
        let mut response = Vec::new();
        let mut chunk = [0u8; 4096];
        while !response.ends_with(b"site a") {
            let n = stream.read(&mut chunk).unwrap();
            assert!(n > 0, "{:?}", String::from_utf8_lossy(&response));
            response.extend_from_slice(&chunk[..n]);
        }
    };
    exchange(&mut conn);
    conn.tls.refresh_traffic_keys().unwrap();
    exchange(&mut conn);
    let secrets = conn.tls.dangerous_extract_secrets().unwrap();
    assert!(
        secrets.rx.0 < 3,
        "the server's records did not restart their count at a KeyUpdate: {}",
        secrets.rx.0
    );
}

/// RFC 8446 §5.2: a record that fails to decrypt is answered with "bad_record_mac"; one longer
/// than 2^14 + 256 bytes with "record_overflow". §5.4: a record with no non-zero byte in its
/// plaintext, and §5: a record of a type the server does not expect (an unknown one, or
/// change_cipher_spec after the handshake), with "unexpected_message". RFC 5246 §6.2.3 and
/// §7.2.2 bound TLS 1.2 the same way. Each ends the connection after the alert.
/// The proxy takes its TLS 1.3 traffic secrets through the hook a key log file is written
/// from, and writes them nowhere: the variable that makes a TLS library log its keys to a file
/// means nothing to it.
#[test]
fn sslkeylogfile_in_the_environment_gets_no_key() {
    let dir = tempfile::tempdir().unwrap();
    let keys = dir.path().join("keys");
    let server = Server::start_in(&[("SSLKEYLOGFILE", &keys)]);
    for versions in [TLS13, TLS12] {
        let offer = Offer {
            versions,
            ..Offer::default()
        };
        assert_eq!(served(server.addr, "a.test", &offer), "site a");
    }
    assert!(!keys.exists(), "the proxy wrote {}", keys.display());
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
}

#[test]
fn malformed_records_end_the_connection_with_the_alert_the_rfc_names() {
    let server = Server::start();
    let tampered = |raw: &mut Raw| {
        let mut record = raw.send.seal(APPLICATION_DATA, b"GET / HTTP/1.1\r\n", 0);
        let last = record.len() - 1;
        record[last] ^= 1;
        raw.sock.write_all(&record).unwrap();
    };
    let oversized = |raw: &mut Raw| {
        let content = vec![b'a'; (1 << 14) + 1];
        raw.send(APPLICATION_DATA, &content, 0);
    };
    let padded_over = |raw: &mut Raw| raw.send(APPLICATION_DATA, b"a", (1 << 14) + 1);
    let header_over = |raw: &mut Raw| raw.sock.write_all(&[23, 3, 3, 0xff, 0xff]).unwrap();
    let no_type = |raw: &mut Raw| {
        let record = raw.send.seal(0, b"", 16);
        raw.sock.write_all(&record).unwrap();
    };
    let unknown_type = |raw: &mut Raw| raw.send(99, b"x", 0);
    let change_cipher_spec = |raw: &mut Raw| raw.sock.write_all(&[20, 3, 3, 0, 1, 1]).unwrap();
    type Case = (
        &'static str,
        &'static [&'static SupportedProtocolVersion],
        fn(&mut Raw),
        u8,
    );
    let cases: [Case; 10] = [
        ("tampered", TLS13, tampered, 20),
        ("tampered", TLS12, tampered, 20),
        ("2^14 + 1 bytes of content", TLS13, oversized, 22),
        ("2^14 + 1 bytes of content", TLS12, oversized, 22),
        (
            "an inner plaintext over 2^14 + 1 bytes",
            TLS13,
            padded_over,
            22,
        ),
        ("a record of 65535 bytes", TLS13, header_over, 22),
        ("no content type", TLS13, no_type, 10),
        ("an unknown content type", TLS13, unknown_type, 10),
        ("an unknown content type", TLS12, unknown_type, 10),
        (
            "change_cipher_spec after the handshake",
            TLS13,
            change_cipher_spec,
            10,
        ),
    ];
    for (what, versions, send, alert) in cases {
        let mut raw = Raw::connect(server.addr, "a.test", versions);
        send(&mut raw);
        assert_eq!(
            raw.received_after_ticket(),
            vec![(ALERT, vec![FATAL, alert])],
            "{what} over {versions:?}"
        );
    }
}

/// RFC 6066 §3, RFC 9325 §3.7: a server that does not recognize the name a client sends
/// SHOULD fail the handshake with a fatal "unrecognized_name". RFC 8446 §9.2: a server that
/// requires the server_name extension SHOULD refuse a hello without one with
/// "missing_extension"; a hello that names an address names nothing (RFC 6066 §3).
#[test]
fn an_unknown_name_draws_unrecognized_name_and_no_name_missing_extension() {
    let server = Server::start();
    for name in ["b.test", "wild.test", "z.y.wild.test"] {
        assert_eq!(
            handshake(server.addr, name, Offer::default().config()).err(),
            Some(Error::AlertReceived(AlertDescription::UnrecognisedName)),
            "{name}"
        );
    }
    let mut config = (*Offer::default().config()).clone();
    config.enable_sni = false;
    assert_eq!(
        handshake(server.addr, "a.test", Arc::new(config)).err(),
        Some(Error::AlertReceived(AlertDescription::MissingExtension)),
        "a TLS 1.3 hello without server_name"
    );
    for (name, alert) in [(Some("b.test"), 112), (None, 109), (Some("127.0.0.1"), 109)] {
        let hello = Hello {
            name,
            ..Hello::tls12("a.test")
        };
        let answer = hello.send(server.addr);
        assert!(
            matches!(answer, Answer::Alert(FATAL, a) if a == alert),
            "{name:?}: {answer:?}"
        );
    }
}
