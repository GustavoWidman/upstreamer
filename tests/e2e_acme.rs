//! In-process ACME through the real binary.
//!
//! Without a CA: what a site with `tls.acme` serves before any issuance (a self-signed
//! certificate, the HTTP->HTTPS redirect, 404 for unknown tokens).
//!
//! Against pebble, the ACME test server, with its DNS server (pebble-challtestsrv) resolving
//! every name to 127.0.0.1: HTTP-01 and TLS-ALPN-01 issuance, the issued chain served without
//! a restart, a name whose validation fails beside them, the state directory kept across a
//! restart, and renewal two thirds into a certificate's life. Pebble rejects a tenth of the
//! nonces, so the client's `badNonce` retry runs too. These tests look for `pebble` and
//! `pebble-challtestsrv` in `$PEBBLE` (a directory) or on `PATH`, and say they skipped when
//! neither has them: `PEBBLE=$(nix build --print-out-paths nixpkgs#pebble)/bin cargo test
//! --test e2e_acme`.
//!
//! Against a scripted CA that answers finalize with an order still processing: the client
//! fetches the order again no sooner than the CA's `Retry-After`.

mod support;

use rustls::RootCertStore;
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::ServerCertVerifier;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};
use support::clients::{h1_tls_get, served_chain};
use support::{PATIENCE, Reserved};

/// How long issuance may take: pebble validates at once, and a failed order is retried a minute later.
const ISSUANCE: Duration = Duration::from_secs(90);

/// A running `upstreamer run` with its own http and https addresses, stopped when dropped.
struct Upstreamer {
    child: Child,
    /// Kept open so the proxy's notifications have a receiver.
    _notify: UnixDatagram,
    http: SocketAddr,
    https: SocketAddr,
    ports: Option<(Reserved, Reserved)>,
    /// The lines the proxy logged, which are also passed on to the test's stderr.
    logged: Arc<Mutex<Vec<String>>>,
}

impl Upstreamer {
    /// `sites` on fresh loopback ports, with the state directory `state`; `trust` is the CA
    /// bundle the ACME client verifies the CA's server with.
    fn start(
        sites: Value,
        state: &Path,
        trust: Option<&Path>,
        ports: Option<(Reserved, Reserved)>,
    ) -> Upstreamer {
        let (http_port, https_port) = ports.unwrap_or_else(|| (Reserved::new(), Reserved::new()));
        let config = state.join("config.json");
        let doc = json!({
            "version": 1,
            "workers": 2,
            "http3": false,
            "listen": { "http": [http_port.addr], "https": [https_port.addr] },
            "timeouts": { "shutdown": "1s" },
            "acme": { "stateDirectory": state },
            "sites": sites,
        });
        std::fs::write(&config, doc.to_string()).unwrap();
        let notify_path = state.join("notify");
        let _ = std::fs::remove_file(&notify_path);
        let notify = UnixDatagram::bind(&notify_path).unwrap();
        notify.set_read_timeout(Some(PATIENCE)).unwrap();
        let mut command = Command::new(env!("CARGO_BIN_EXE_upstreamer"));
        command
            .arg("run")
            .arg(&config)
            .env("NOTIFY_SOCKET", &notify_path)
            .stdin(Stdio::null());
        if let Some(trust) = trust {
            command.env("SSL_CERT_FILE", trust);
        }
        let mut child = command
            .stderr(Stdio::piped())
            .spawn()
            .expect("the upstreamer binary starts");
        let logged = Arc::new(Mutex::new(Vec::new()));
        let (stderr, lines) = (child.stderr.take().unwrap(), logged.clone());
        std::thread::spawn(move || {
            for line in BufReader::new(stderr).lines() {
                let Ok(line) = line else { return };
                eprintln!("{line}");
                lines.lock().unwrap().push(line);
            }
        });
        let mut buf = [0u8; 4096];
        let n = notify.recv(&mut buf).expect("upstreamer becomes ready");
        assert!(
            buf[..n].starts_with(b"READY=1"),
            "{}",
            String::from_utf8_lossy(&buf[..n])
        );
        Upstreamer {
            child,
            _notify: notify,
            http: http_port.addr,
            https: https_port.addr,
            ports: Some((http_port, https_port)),
            logged,
        }
    }

    /// Stops the process and hands back its ports, for a restart on the same addresses.
    fn stop(mut self) -> (Reserved, Reserved) {
        self.terminate();
        self.ports.take().unwrap()
    }

    fn terminate(&mut self) {
        // SAFETY: signals the child this test started and has not waited for.
        unsafe { libc::kill(self.child.id() as i32, libc::SIGTERM) };
        let _ = self.child.wait();
    }

    /// The leaf certificate served for `name`.
    fn leaf(&self, name: &str) -> CertificateDer<'static> {
        served_chain(self.https, name).remove(0)
    }

    /// The lines the proxy logged so far.
    fn logged(&self) -> Vec<String> {
        self.logged.lock().unwrap().clone()
    }

    /// Waits until the proxy logs a line that contains `text`.
    fn wait_log(&self, text: &str) {
        let deadline = Instant::now() + PATIENCE;
        while !self.logged.lock().unwrap().iter().any(|l| l.contains(text)) {
            assert!(Instant::now() < deadline, "the proxy never logged {text:?}");
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

impl Drop for Upstreamer {
    fn drop(&mut self) {
        if matches!(self.child.try_wait(), Ok(None)) {
            self.terminate();
        }
    }
}

fn site(name: &str, hosts: &[&str], acme: Value) -> Value {
    json!({
        "name": name,
        "hosts": hosts,
        "tls": { "acme": acme },
        "routes": [{ "respond": { "body": format!("site {name}") } }],
    })
}

/// A raw HTTP/1.1 request on the http address; the status line and the whole response.
fn http_get(addr: SocketAddr, host: &str, path: &str) -> String {
    let mut sock = TcpStream::connect(addr).unwrap();
    sock.set_read_timeout(Some(PATIENCE)).unwrap();
    // One write: a head sent in pieces waits on Nagle and the server's delayed ACK.
    let head = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    sock.write_all(head.as_bytes()).unwrap();
    let mut response = String::new();
    sock.read_to_string(&mut response).unwrap();
    response
}

fn is_self_signed(leaf: &CertificateDer<'_>) -> bool {
    let (issuer, subject) = issuer_and_subject(leaf);
    issuer == subject
}

/// The next DER element of `input`, taken off it: its tag, its contents, and the whole element.
fn next<'a>(input: &mut &'a [u8]) -> (u8, &'a [u8], &'a [u8]) {
    let tag = input[0];
    let (len, header) = match input[1] {
        n if n < 0x80 => (usize::from(n), 2),
        n => {
            let count = usize::from(n & 0x7f);
            let len = input[2..2 + count]
                .iter()
                .fold(0, |l, &b| l << 8 | usize::from(b));
            (len, 2 + count)
        }
    };
    let whole = &input[..header + len];
    let body = &input[header..header + len];
    *input = &input[header + len..];
    (tag, body, whole)
}

/// The issuer and subject Names of a DER certificate (RFC 5280 section 4.1).
fn issuer_and_subject(der: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let mut input = der;
    let (_, mut cert, _) = next(&mut input);
    let (_, mut tbs, _) = next(&mut cert);
    if tbs[0] == 0xa0 {
        next(&mut tbs);
    }
    next(&mut tbs); // serial
    next(&mut tbs); // signature algorithm
    let (_, _, issuer) = next(&mut tbs);
    next(&mut tbs); // validity
    let (_, _, subject) = next(&mut tbs);
    (issuer.to_vec(), subject.to_vec())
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

fn roots(certs: &[CertificateDer<'static>]) -> RootCertStore {
    let mut roots = RootCertStore::empty();
    roots.add_parsable_certificates(certs.iter().cloned());
    roots
}

#[test]
fn before_issuance_a_site_serves_a_self_signed_certificate_and_the_redirect() {
    let state = tempfile::tempdir().unwrap();
    // A CA that never answers: issuance fails and is retried a minute later.
    let unreachable = support::closed_addr();
    let acme =
        json!({ "email": "ops@example.com", "directory": format!("https://{unreachable}/dir") });
    let proxy = Upstreamer::start(
        json!([site("a", &["a.test"], acme)]),
        state.path(),
        None,
        None,
    );

    let leaf = proxy.leaf("a.test");
    assert!(
        is_self_signed(&leaf),
        "self-signed until the first issuance"
    );
    let reply = h1_tls_get(proxy.https, "a.test", "/").unwrap();
    assert_eq!((reply.status, reply.text()), (200, "site a".to_owned()));

    let token = http_get(
        proxy.http,
        "a.test",
        "/.well-known/acme-challenge/evaGxfADs6pSRb2LAv9IZf17Dt3juxGJ-PCt92wr-oA",
    );
    assert!(
        token.starts_with("HTTP/1.1 404 "),
        "no validation is pending: {token}"
    );
    let other = http_get(proxy.http, "a.test", "/page?q=1");
    assert!(other.starts_with("HTTP/1.1 308 "), "{other}");
    assert!(
        other.contains(&format!(
            "location: https://a.test:{}/page?q=1",
            proxy.https.port()
        )),
        "{other}"
    );
}

/// RFC 8737 §4: "The "acme-tls/1" protocol MUST only be used for validating ACME tls-alpn-01
/// challenges", and §5: a server does not agree to it without understanding it. With no
/// validation pending for the name, a hello the server would answer with acme-tls/1 is refused
/// with "no_application_protocol" (RFC 7301 §3.2) instead of completing with the site's own
/// certificate; h2 and HTTP/1.1 are served as before.
#[test]
fn acme_tls_1_is_negotiated_only_for_a_pending_validation() {
    let state = tempfile::tempdir().unwrap();
    let unreachable = support::closed_addr();
    let acme = json!({
        "email": "ops@example.com",
        "directory": format!("https://{unreachable}/dir"),
        "challenge": "tls-alpn-01",
    });
    let proxy = Upstreamer::start(
        json!([site("a", &["a.test"], acme)]),
        state.path(),
        None,
        None,
    );
    for alpn in [&[&b"acme-tls/1"[..]][..], &[b"acme-tls/1", b"spdy/3"]] {
        let config = support::clients::client_config(alpn);
        let name = ServerName::try_from("a.test").unwrap();
        let mut tls = rustls::ClientConnection::new(config, name).unwrap();
        let mut sock = TcpStream::connect(proxy.https).unwrap();
        sock.set_read_timeout(Some(PATIENCE)).unwrap();
        let mut refused = None;
        while tls.is_handshaking() && refused.is_none() {
            refused = tls.complete_io(&mut sock).err();
        }
        let refused = refused
            .and_then(|e| e.into_inner())
            .and_then(|e| e.downcast::<rustls::Error>().ok());
        assert_eq!(
            refused.map(|e| *e),
            Some(rustls::Error::AlertReceived(
                rustls::AlertDescription::NoApplicationProtocol
            )),
            "{:?}: the handshake negotiated {:?}",
            alpn.iter()
                .map(|p| String::from_utf8_lossy(p))
                .collect::<Vec<_>>(),
            tls.alpn_protocol().map(String::from_utf8_lossy)
        );
    }
    let reply = h1_tls_get(proxy.https, "a.test", "/").unwrap();
    assert_eq!((reply.status, reply.text()), (200, "site a".to_owned()));
}

/// The HTTPS identity of a CA under test: a fresh root, written to `root` for the proxy to
/// trust, and a certificate it signs for `localhost` and 127.0.0.1.
struct FrontEnd {
    root: PathBuf,
    issuer: rcgen::CertifiedIssuer<'static, rcgen::KeyPair>,
    cert: CertificateDer<'static>,
    key: rcgen::KeyPair,
}

impl FrontEnd {
    fn new(dir: &Path) -> FrontEnd {
        let mut ca = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca.distinguished_name
            .push(rcgen::DnType::CommonName, "test WFE root");
        let issuer =
            rcgen::CertifiedIssuer::self_signed(ca, rcgen::KeyPair::generate().unwrap()).unwrap();
        let key = rcgen::KeyPair::generate().unwrap();
        let cert =
            rcgen::CertificateParams::new(vec!["localhost".to_owned(), "127.0.0.1".to_owned()])
                .unwrap()
                .signed_by(&key, &issuer)
                .unwrap();
        let root = dir.join("wfe-root.pem");
        std::fs::write(&root, pem("CERTIFICATE", issuer.der())).unwrap();
        FrontEnd {
            root,
            issuer,
            cert: cert.der().clone(),
            key,
        }
    }
}

/// pebble and pebble-challtestsrv, killed when dropped.
struct Pebble {
    children: Vec<Child>,
    /// The ACME directory URL.
    directory: String,
    /// The root that signs pebble's own HTTPS certificate, which the proxy must trust.
    wfe_root: PathBuf,
    /// The root that signs the certificates pebble issues.
    issuer_root: CertificateDer<'static>,
    dns_management: SocketAddr,
    _dir: tempfile::TempDir,
}

/// The directory holding `pebble` and `pebble-challtestsrv`, if any.
fn pebble_bin() -> Option<PathBuf> {
    let dirs = std::env::var_os("PEBBLE")
        .into_iter()
        .chain(std::env::var_os("PATH"))
        .flat_map(|paths| std::env::split_paths(&paths).collect::<Vec<_>>());
    dirs.into_iter()
        .find(|d| d.join("pebble").is_file() && d.join("pebble-challtestsrv").is_file())
}

/// `N` loopback addresses that were free a moment ago, for programs that bind their own. All
/// are bound before any is released: one released before the next is chosen can be chosen again.
fn free_ports<const N: usize>() -> [SocketAddr; N] {
    let listeners: Vec<TcpListener> = (0..N)
        .map(|_| TcpListener::bind("127.0.0.1:0").unwrap())
        .collect();
    std::array::from_fn(|i| listeners[i].local_addr().unwrap())
}

/// A GET over TLS from `client`; `None` when nothing holding a certificate it trusts answers at
/// `addr`.
fn https_get(client: &Arc<rustls::ClientConfig>, addr: SocketAddr, path: &str) -> Option<String> {
    let mut sock = TcpStream::connect(addr).ok()?;
    sock.set_read_timeout(Some(PATIENCE)).unwrap();
    let name = ServerName::try_from("localhost").unwrap();
    let mut tls = rustls::ClientConnection::new(client.clone(), name).unwrap();
    let mut stream = rustls::Stream::new(&mut tls, &mut sock);
    // pebble's ACME endpoints refuse a request without a User-Agent (RFC 8555 section 6.1).
    let head = format!(
        "GET {path} HTTP/1.1\r\nHost: localhost\r\nUser-Agent: e2e_acme\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(head.as_bytes()).ok()?;
    let mut response = Vec::new();
    let _ = stream.read_to_end(&mut response);
    let response = String::from_utf8_lossy(&response).into_owned();
    let (head, body) = response.split_once("\r\n\r\n")?;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    Some(body.to_owned())
}

/// How many times a test starts pebble and its DNS server on fresh ports before it gives up.
const STARTS: usize = 5;

impl Pebble {
    /// Validates on the proxy's `http` and `https` ports and issues certificates valid for
    /// `validity` seconds. `None` when pebble is not installed.
    ///
    /// Both programs bind ports chosen a moment before they start, and another program, or a
    /// [`Reserved`] port of a test alongside, can take one in between: pebble then exits, and
    /// pebble-challtestsrv goes on without that listener. Both say "address already in use",
    /// and both start again on fresh ports.
    fn start(http: SocketAddr, https: SocketAddr, validity: u64) -> Option<Pebble> {
        let Some(bin) = pebble_bin() else {
            eprintln!("skipped: no pebble and pebble-challtestsrv in $PEBBLE or on PATH");
            return None;
        };
        let mut output = String::new();
        for _ in 0..STARTS {
            match Pebble::launch(&bin, http, https, validity) {
                Ok(pebble) => return Some(pebble),
                Err(said) => output = said,
            }
        }
        panic!("a port pebble was given was taken at each of {STARTS} starts:\n{output}");
    }

    /// Starts both programs and waits until all four of their listeners accept connections,
    /// pebble's with its own certificate; `Err` with what they printed when one could not bind.
    fn launch(
        bin: &Path,
        http: SocketAddr,
        https: SocketAddr,
        validity: u64,
    ) -> Result<Pebble, String> {
        let dir = tempfile::tempdir().unwrap();
        let wfe = FrontEnd::new(dir.path());
        std::fs::write(dir.path().join("wfe.pem"), pem("CERTIFICATE", &wfe.cert)).unwrap();
        std::fs::write(
            dir.path().join("wfe.key"),
            pem("PRIVATE KEY", &wfe.key.serialize_der()),
        )
        .unwrap();

        let [listen, management, dns, dns_management] = free_ports();
        let config = json!({ "pebble": {
            "listenAddress": listen,
            "managementListenAddress": management,
            "certificate": dir.path().join("wfe.pem"),
            "privateKey": dir.path().join("wfe.key"),
            "httpPort": http.port(),
            "tlsPort": https.port(),
            "ocspResponderURL": "",
            "externalAccountBindingRequired": false,
            "strict": true,
            "retryAfter": { "authz": 1, "order": 1 },
            "profiles": { "default": { "description": "test", "validityPeriod": validity } },
        }});
        let config_path = dir.path().join("pebble.json");
        std::fs::write(&config_path, config.to_string()).unwrap();

        let output = dir.path().join("output");
        let log = || {
            let file = std::fs::File::options()
                .create(true)
                .append(true)
                .open(&output)
                .unwrap();
            Stdio::from(file)
        };
        let dns_server = Command::new(bin.join("pebble-challtestsrv"))
            .args([
                "-dnsserver",
                &dns.to_string(),
                "-management",
                &dns_management.to_string(),
            ])
            .args(["-defaultIPv4", "127.0.0.1", "-defaultIPv6", ""])
            .args(["-http01", "", "-https01", "", "-tlsalpn01", "", "-doh", ""])
            .stdout(log())
            .stderr(log())
            .spawn()
            .unwrap();
        let pebble = Command::new(bin.join("pebble"))
            .arg("-config")
            .arg(&config_path)
            .args(["-dnsserver", &dns.to_string()])
            .env("PEBBLE_VA_NOSLEEP", "1")
            .env("PEBBLE_WFE_NONCEREJECT", "10")
            .env("PEBBLE_AUTHZREUSE", "0")
            .stdout(log())
            .stderr(log())
            .spawn()
            .unwrap();
        let mut client = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots(&[wfe.issuer.der().clone()]))
        .with_no_client_auth();
        client.alpn_protocols = vec![b"http/1.1".to_vec()];
        let client = Arc::new(client);
        let mut pebble = Pebble {
            children: vec![dns_server, pebble],
            directory: format!("https://localhost:{}/dir", listen.port()),
            wfe_root: wfe.root,
            issuer_root: CertificateDer::from(Vec::new()),
            dns_management,
            _dir: dir,
        };
        let deadline = Instant::now() + PATIENCE;
        loop {
            let exited = pebble
                .children
                .iter_mut()
                .any(|child| matches!(child.try_wait(), Ok(Some(_))));
            let said = std::fs::read_to_string(&output).unwrap();
            if said.contains("address already in use") {
                return Err(said);
            }
            assert!(!exited, "pebble exited at startup:\n{said}");
            assert!(Instant::now() < deadline, "pebble never listened:\n{said}");
            if TcpStream::connect(dns).is_ok()
                && TcpStream::connect(dns_management).is_ok()
                && https_get(&client, listen, "/dir").is_some()
                && let Some(root) = https_get(&client, management, "/roots/0")
            {
                pebble.issuer_root = CertificateDer::from_pem_slice(root.as_bytes()).unwrap();
                return Ok(pebble);
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// Makes the DNS server answer `name` with an address nothing listens on.
    fn misdirect(&self, name: &str) {
        let body = json!({ "host": format!("{name}."), "addresses": ["127.0.0.2"] }).to_string();
        let mut sock = TcpStream::connect(self.dns_management).unwrap();
        let request = format!(
            "POST /add-a HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        sock.write_all(request.as_bytes()).unwrap();
        let mut response = String::new();
        sock.read_to_string(&mut response).unwrap();
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    }

    fn acme(&self, challenge: &str) -> Value {
        json!({ "email": "ops@example.com", "directory": self.directory, "challenge": challenge })
    }

    /// Whether `leaf` (served for `name`) chains to the root pebble issues under.
    fn issued(&self, name: &str, chain: &[CertificateDer<'static>]) -> bool {
        let verifier = WebPkiServerVerifier::builder_with_provider(
            Arc::new(roots(std::slice::from_ref(&self.issuer_root))),
            Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
        )
        .build()
        .unwrap();
        verifier
            .verify_server_cert(
                &chain[0],
                &chain[1..],
                &ServerName::try_from(name.to_owned()).unwrap(),
                &[],
                UnixTime::now(),
            )
            .is_ok()
    }

    /// Waits until `proxy` serves `name` a chain pebble issued, other than `not`.
    fn wait_issued(
        &self,
        proxy: &Upstreamer,
        name: &str,
        not: Option<&CertificateDer<'_>>,
    ) -> CertificateDer<'static> {
        let deadline = Instant::now() + ISSUANCE;
        loop {
            let chain = served_chain(proxy.https, name);
            if self.issued(name, &chain) && Some(&chain[0]) != not {
                return chain[0].clone();
            }
            assert!(
                Instant::now() < deadline,
                "{name}: no certificate from pebble in {ISSUANCE:?}"
            );
            std::thread::sleep(Duration::from_millis(200));
        }
    }
}

impl Drop for Pebble {
    fn drop(&mut self) {
        for child in &mut self.children {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn mode(path: &Path) -> u32 {
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

#[test]
fn http01_and_tls_alpn01_issue_and_the_state_directory_survives_a_restart() {
    let ports = (Reserved::new(), Reserved::new());
    let Some(pebble) = Pebble::start(ports.0.addr, ports.1.addr, 90 * 86_400) else {
        return;
    };
    pebble.misdirect("unreachable.test");
    let state = tempfile::tempdir().unwrap();
    let sites = json!([
        site("web", &["web.test", "www.web.test"], pebble.acme("http-01")),
        site("alpn", &["alpn.test"], pebble.acme("tls-alpn-01")),
        site("down", &["unreachable.test"], pebble.acme("http-01")),
    ]);
    let proxy = Upstreamer::start(
        sites.clone(),
        state.path(),
        Some(&pebble.wfe_root),
        Some(ports),
    );

    let web = pebble.wait_issued(&proxy, "web.test", None);
    assert_eq!(
        proxy.leaf("www.web.test"),
        web,
        "one certificate for the site's names"
    );
    let alpn = pebble.wait_issued(&proxy, "alpn.test", None);
    let reply = h1_tls_get(proxy.https, "alpn.test", "/").unwrap();
    assert_eq!((reply.status, reply.text()), (200, "site alpn".to_owned()));
    assert!(
        is_self_signed(&proxy.leaf("unreachable.test")),
        "a name pebble cannot validate keeps its self-signed certificate"
    );
    let reply = h1_tls_get(proxy.https, "unreachable.test", "/").unwrap();
    assert_eq!(reply.text(), "site down");

    let ca_dir = state.path().join(format!(
        "acme/localhost_{}_dir",
        pebble
            .directory
            .trim_end_matches("/dir")
            .rsplit(':')
            .next()
            .unwrap()
    ));
    let pair = ca_dir.join("certificates/web.test");
    for private in [
        pair.join("key.pem"),
        ca_dir.join("accounts/ops@example.com.pem"),
    ] {
        assert_eq!(mode(&private), 0o600, "{}", private.display());
    }
    for dir in [state.path().join("acme"), ca_dir.clone(), pair.clone()] {
        assert_eq!(mode(&dir), 0o700, "{}", dir.display());
    }

    let ports = proxy.stop();
    let proxy = Upstreamer::start(sites, state.path(), Some(&pebble.wfe_root), Some(ports));
    assert_eq!(
        proxy.leaf("web.test"),
        web,
        "served from the state directory at startup"
    );
    assert_eq!(proxy.leaf("alpn.test"), alpn);
}

#[test]
fn a_certificate_is_renewed_two_thirds_into_its_life() {
    let ports = (Reserved::new(), Reserved::new());
    let Some(pebble) = Pebble::start(ports.0.addr, ports.1.addr, 12) else {
        return;
    };
    let state = tempfile::tempdir().unwrap();
    let sites = json!([site("short", &["short.test"], pebble.acme("tls-alpn-01"))]);
    let proxy = Upstreamer::start(sites, state.path(), Some(&pebble.wfe_root), Some(ports));
    let first = pebble.wait_issued(&proxy, "short.test", None);
    let issued_at = Instant::now();
    let second = pebble.wait_issued(&proxy, "short.test", Some(&first));
    let after = issued_at.elapsed();
    assert!(
        after >= Duration::from_secs(5) && after < Duration::from_secs(12),
        "renewed {after:?} after the first issuance, about 8s into a 12s life"
    );
    assert_ne!(first, second);
}

/// How the scripted CA departs from issuing at once for an account already authorized.
#[derive(Default)]
struct Script {
    /// The authorization starts pending with an http-01 challenge, which the CA validates
    /// [`VALIDATION_DELAY`] after the client answers it, by fetching the token from this
    /// address (the proxy's http listener) and comparing the body with the key authorization.
    validate_http01: Option<SocketAddr>,
    /// The same with a tls-alpn-01 challenge, validated by a handshake with this address (the
    /// proxy's https listener).
    validate_tls_alpn01: Option<SocketAddr>,
    /// How long an order stays processing after finalize.
    issuing: Duration,
    /// The Retry-After of a processing order; by default the seconds of `issuing`.
    retry_after: Option<String>,
    /// How long an issued certificate is valid from the moment it is issued; by default a year.
    validity: Option<Duration>,
    /// Appended to the chain the CA serves.
    chain_extra: String,
    /// Answers to newOrder before the CA accepts one, in order.
    order_refusals: Vec<Refusal>,
    /// The Replay-Nonce of the newAccount response, in place of a fresh one.
    account_nonce: Option<&'static str>,
}

impl Script {
    fn validation(&self) -> Option<Validation> {
        match (self.validate_http01, self.validate_tls_alpn01) {
            (Some(addr), _) => Some(Validation::Http01(addr)),
            (_, Some(addr)) => Some(Validation::TlsAlpn01(addr)),
            (None, None) => None,
        }
    }
}

/// How the scripted CA validates the authorization, and at which address.
#[derive(Clone, Copy)]
enum Validation {
    Http01(SocketAddr),
    TlsAlpn01(SocketAddr),
}

impl Validation {
    /// Validates `name` for the key authorization `expected`: whether it holds, and what the
    /// CA saw.
    fn run(self, name: &str, expected: &str) -> (bool, String) {
        match self {
            Validation::Http01(addr) => {
                let response =
                    http_get(addr, name, &format!("/.well-known/acme-challenge/{TOKEN}"));
                let valid = response.starts_with("HTTP/1.1 200 ")
                    && response.ends_with(&format!("\r\n\r\n{expected}"));
                (valid, response)
            }
            // RFC 8737 section 3: ALPN with acme-tls/1 alone, and the name as SNI.
            Validation::TlsAlpn01(addr) => {
                let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
                    rustls::crypto::aws_lc_rs::default_provider(),
                ))
                .with_safe_default_protocol_versions()
                .unwrap()
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(NoCheck))
                .with_no_client_auth();
                config.alpn_protocols = vec![b"acme-tls/1".to_vec()];
                let config = Arc::new(config);
                let server = ServerName::try_from(name.to_owned()).unwrap();
                let mut tls = rustls::ClientConnection::new(config, server).unwrap();
                let mut sock = TcpStream::connect(addr).unwrap();
                sock.set_read_timeout(Some(PATIENCE)).unwrap();
                while tls.is_handshaking() {
                    if let Err(e) = tls.complete_io(&mut sock) {
                        return (false, format!("the handshake failed: {e}"));
                    }
                }
                let protocol = tls.alpn_protocol().map(String::from_utf8_lossy);
                let protocol = protocol.map(|p| p.into_owned());
                let leaf = tls.peer_certificates().unwrap()[0].clone();
                let digest =
                    aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, expected.as_bytes());
                let mut identifier = None;
                let mut names = Vec::new();
                for (oid, critical, value) in extensions(&leaf) {
                    match &oid[..] {
                        [0x2b, 6, 1, 5, 5, 7, 1, 0x1f] => {
                            identifier = Some(critical && value[2..] == *digest.as_ref());
                        }
                        [0x55, 0x1d, 0x11] => {
                            let mut list = &value[..];
                            let (_, mut entries, _) = next(&mut list);
                            while !entries.is_empty() {
                                let (tag, entry, _) = next(&mut entries);
                                names.push(format!("{tag:#x} {}", String::from_utf8_lossy(entry)));
                            }
                        }
                        _ => {}
                    }
                }
                // The proxy closes at once: two seconds is long enough to tell.
                sock.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
                let mut byte = [0u8; 1];
                let closed = match rustls::Stream::new(&mut tls, &mut sock).read(&mut byte) {
                    Ok(n) => n == 0,
                    Err(e) => !matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ),
                };
                let valid = protocol.as_deref() == Some("acme-tls/1")
                    && names == [format!("0x82 {name}")]
                    && identifier == Some(true)
                    && closed;
                let seen = format!(
                    "protocol {protocol:?}, subjectAltName {names:?}, a critical acmeIdentifier \
                     with the digest {identifier:?}, closed after the handshake {closed}"
                );
                (valid, seen)
            }
        }
    }
}

/// A verifier that checks nothing, signatures included: a TLS-ALPN-01 certificate is
/// self-signed and its critical acmeIdentifier extension is one certificate parsers refuse,
/// and RFC 8737 section 4 requires no valid signature.
#[derive(Debug)]
struct NoCheck;

impl ServerCertVerifier for NoCheck {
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
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// The extensions of a DER certificate (RFC 5280 section 4.1): the OID, whether critical, and
/// the extnValue's contents of each.
fn extensions(der: &[u8]) -> Vec<(Vec<u8>, bool, Vec<u8>)> {
    let mut input = der;
    let (_, mut cert, _) = next(&mut input);
    let (_, mut tbs, _) = next(&mut cert);
    let mut found = Vec::new();
    while !tbs.is_empty() {
        let (tag, mut body, _) = next(&mut tbs);
        if tag != 0xa3 {
            continue;
        }
        let (_, mut list, _) = next(&mut body);
        while !list.is_empty() {
            let (_, mut extension, _) = next(&mut list);
            let (_, oid, _) = next(&mut extension);
            let (tag, mut value, _) = next(&mut extension);
            let critical = tag == 0x01 && value == [0xff];
            if tag == 0x01 {
                value = next(&mut extension).1;
            }
            found.push((oid.to_vec(), critical, value.to_vec()));
        }
    }
    found
}

/// An error answer: status line, extra fields, the problem type, and the Replay-Nonce.
struct Refusal {
    status: &'static str,
    fields: String,
    kind: &'static str,
    nonce: Option<&'static str>,
}

/// How long after the client answers the challenge the CA fetches the token.
const VALIDATION_DELAY: Duration = Duration::from_secs(2);
/// The token of the scripted CA's http-01 challenge.
const TOKEN: &str = "LoqXcYV8q5ONbJQxbmR7SCTNo3tiAXDfowyjxAjEuX0";

/// A scripted ACME CA for one name, over HTTPS on `localhost`: an account, orders numbered
/// from 1, one authorization for the name, finalize, and the chain of the certificate it signs
/// for the request's key, each as [`Script`] says.
struct ScriptedCa {
    name: &'static str,
    /// The `challenge` of the sites that get certificates from it.
    challenge: &'static str,
    directory: String,
    /// The root of its HTTPS certificate, which the proxy must trust.
    root: PathBuf,
    /// The root of the certificates it issues.
    issuer: CertificateDer<'static>,
    log: Arc<Mutex<CaLog>>,
    _dir: tempfile::TempDir,
}

/// What the scripted CA saw and did.
#[derive(Default)]
struct CaLog {
    requests: Vec<Seen>,
    /// The Replay-Nonce of every answer, in order.
    nonces: Vec<String>,
    orders: Vec<OrderLog>,
    /// The account's public JWK, from the newAccount request.
    jwk: Option<Value>,
    authorization: Authz,
    /// When the client answered the challenge.
    answered: Option<Instant>,
    /// When the CA asked for the answer (the token, or the validation handshake), and what it
    /// saw.
    validations: Vec<(Instant, String)>,
    /// Chains served.
    downloads: usize,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Authz {
    Pending,
    Validating,
    #[default]
    Valid,
    Invalid,
}

/// One request as the CA read it: when, the request line's method and path, the head, and
/// the protected header and payload of its JWS (POST only).
struct Seen {
    at: Instant,
    method: String,
    path: String,
    head: String,
    protected: Value,
    payload: Option<Vec<u8>>,
}

#[derive(Default)]
struct OrderLog {
    finalized: Option<Instant>,
    /// Every fetch of the order after finalize.
    fetched: Vec<Instant>,
    issued: Option<CertificateDer<'static>>,
    /// The public key of the finalize request's CSR.
    key: Vec<u8>,
}

/// The scripted CA's answers, shared by its connections.
struct Ca {
    base: String,
    name: &'static str,
    issuer: rcgen::CertifiedIssuer<'static, rcgen::KeyPair>,
    nonces: AtomicU64,
    script: Mutex<Script>,
    log: Arc<Mutex<CaLog>>,
}

/// An answer: status line, extra fields, body, and the Replay-Nonce when not a fresh one.
struct Reply {
    status: &'static str,
    fields: String,
    body: String,
    nonce: Option<String>,
}

fn reply(status: &'static str, fields: String, body: String) -> Reply {
    Reply {
        status,
        fields,
        body,
        nonce: None,
    }
}

impl ScriptedCa {
    fn start(name: &'static str, script: Script) -> ScriptedCa {
        let dir = tempfile::tempdir().unwrap();
        let front = FrontEnd::new(dir.path());
        let key = PrivateKeyDer::Pkcs8(front.key.serialize_der().into());
        let tls = Arc::new(
            rustls::ServerConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![front.cert], key)
            .unwrap(),
        );
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let base = format!("https://localhost:{port}");
        let log = Arc::new(Mutex::new(CaLog {
            authorization: match script.validation() {
                Some(_) => Authz::Pending,
                None => Authz::Valid,
            },
            ..CaLog::default()
        }));
        let issuer = front.issuer.der().clone();
        let challenge = match script.validation() {
            Some(Validation::TlsAlpn01(_)) => "tls-alpn-01",
            _ => "http-01",
        };
        let ca = Arc::new(Ca {
            base: base.clone(),
            name,
            issuer: front.issuer,
            nonces: AtomicU64::new(0),
            script: Mutex::new(script),
            log: log.clone(),
        });
        std::thread::spawn(move || {
            for sock in listener.incoming() {
                let Ok(sock) = sock else { return };
                let (ca, tls) = (ca.clone(), tls.clone());
                std::thread::spawn(move || ca.serve(sock, tls));
            }
        });
        ScriptedCa {
            name,
            challenge,
            directory: format!("{base}/dir"),
            root: front.root,
            issuer,
            log,
            _dir: dir,
        }
    }

    fn log(&self) -> std::sync::MutexGuard<'_, CaLog> {
        self.log.lock().unwrap()
    }

    fn acme(&self) -> Value {
        json!({
            "email": "ops@example.com",
            "directory": self.directory,
            "challenge": self.challenge,
        })
    }

    /// The certificate of order `n` (from 1), once the CA has issued it.
    fn issued(&self, n: usize) -> Option<CertificateDer<'static>> {
        self.log().orders.get(n - 1)?.issued.clone()
    }

    /// Waits until `proxy` serves the certificate of order `n`.
    fn wait_served(&self, proxy: &Upstreamer, n: usize) {
        let deadline = Instant::now() + PATIENCE;
        loop {
            if self
                .issued(n)
                .is_some_and(|cert| proxy.leaf(self.name) == cert)
            {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "the certificate of order {n} is not served"
            );
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    /// The directory the proxy keeps this CA's account and certificates in, under `state`.
    fn state(&self, state: &Path) -> PathBuf {
        let port = self
            .directory
            .trim_end_matches("/dir")
            .rsplit(':')
            .next()
            .unwrap();
        state.join(format!("acme/localhost_{port}_dir"))
    }
}

impl Ca {
    /// Answers the one request of a connection (the proxy closes each after one) and closes it.
    fn serve(&self, sock: TcpStream, tls: Arc<rustls::ServerConfig>) {
        sock.set_read_timeout(Some(PATIENCE)).unwrap();
        let conn = rustls::ServerConnection::new(tls).unwrap();
        let mut reader = BufReader::new(rustls::StreamOwned::new(conn, sock));
        let mut head = String::new();
        while !head.ends_with("\r\n\r\n") {
            match reader.read_line(&mut head) {
                Ok(0) | Err(_) => return,
                Ok(_) => {}
            }
        }
        let length = support::header(&head, "content-length").map_or(0, |n| n.parse().unwrap());
        let mut body = vec![0; length];
        if reader.read_exact(&mut body).is_err() {
            return;
        }
        let mut words = head.split(' ');
        let (method, path) = (words.next().unwrap(), words.next().unwrap());
        let (protected, payload) = match method {
            "POST" => {
                let jws: Value = serde_json::from_slice(&body).unwrap();
                let protected = base64url(jws["protected"].as_str().unwrap());
                (
                    serde_json::from_slice(&protected).unwrap(),
                    Some(base64url(jws["payload"].as_str().unwrap())),
                )
            }
            _ => (Value::Null, None),
        };
        let reply = self.answer(method, path, &protected, payload.as_deref());
        let nonce = reply
            .nonce
            .unwrap_or_else(|| format!("n{}", self.nonces.fetch_add(1, Ordering::Relaxed)));
        {
            let mut log = self.log.lock().unwrap();
            log.requests.push(Seen {
                at: Instant::now(),
                method: method.to_owned(),
                path: path.to_owned(),
                head: head.clone(),
                protected,
                payload,
            });
            log.nonces.push(nonce.clone());
        }
        let stream = reader.get_mut();
        let _ = write!(
            stream,
            "HTTP/1.1 {}\r\nreplay-nonce: {nonce}\r\ncontent-length: {}\r\n\
             connection: close\r\n{}\r\n{}",
            reply.status,
            reply.body.len(),
            reply.fields,
            reply.body
        );
        stream.conn.send_close_notify();
        let _ = stream.flush();
    }

    fn order(&self, n: usize, log: &CaLog) -> Value {
        let base = &self.base;
        let state = &log.orders[n - 1];
        let status = match (state.finalized, log.authorization) {
            (Some(at), _) if at.elapsed() < self.script.lock().unwrap().issuing => "processing",
            (Some(_), _) => "valid",
            (None, Authz::Valid) => "ready",
            (None, Authz::Invalid) => "invalid",
            (None, _) => "pending",
        };
        let mut order = json!({
            "status": status,
            "identifiers": [{ "type": "dns", "value": self.name }],
            "authorizations": [format!("{base}/authz/1")],
            "finalize": format!("{base}/finalize/{n}"),
        });
        if status == "valid" {
            order["certificate"] = json!(format!("{base}/cert/{n}"));
        }
        order
    }

    fn challenge(&self) -> &'static str {
        match self.script.lock().unwrap().validation() {
            Some(Validation::TlsAlpn01(_)) => "tls-alpn-01",
            _ => "http-01",
        }
    }

    fn processing(&self) -> String {
        let script = self.script.lock().unwrap();
        let wait = script
            .retry_after
            .clone()
            .unwrap_or_else(|| script.issuing.as_secs().to_string());
        format!("retry-after: {wait}\r\n")
    }

    fn answer(&self, method: &str, path: &str, protected: &Value, payload: Option<&[u8]>) -> Reply {
        let base = &self.base;
        let number = |prefix: &str| -> Option<usize> { path.strip_prefix(prefix)?.parse().ok() };
        let mut log = self.log.lock().unwrap();
        match (method, path) {
            ("GET", "/dir") => {
                let directory = json!({
                    "newNonce": format!("{base}/nonce"),
                    "newAccount": format!("{base}/account"),
                    "newOrder": format!("{base}/order"),
                });
                reply("200 OK", String::new(), directory.to_string())
            }
            ("HEAD", "/nonce") => reply("200 OK", String::new(), String::new()),
            ("POST", "/account") => {
                log.jwk = Some(protected["jwk"].clone());
                let location = format!("location: {base}/account/1\r\n");
                let account = json!({ "status": "valid" });
                let mut answer = reply("201 Created", location, account.to_string());
                answer.nonce = self.script.lock().unwrap().account_nonce.map(Into::into);
                answer
            }
            ("POST", "/order") => {
                let refusal = {
                    let mut script = self.script.lock().unwrap();
                    (!script.order_refusals.is_empty()).then(|| script.order_refusals.remove(0))
                };
                if let Some(refusal) = refusal {
                    let problem = json!({ "type": refusal.kind, "detail": "scripted" });
                    return Reply {
                        status: refusal.status,
                        fields: format!(
                            "content-type: application/problem+json\r\n{}",
                            refusal.fields
                        ),
                        body: problem.to_string(),
                        nonce: refusal.nonce.map(Into::into),
                    };
                }
                log.orders.push(OrderLog::default());
                let n = log.orders.len();
                let location = format!("location: {base}/order/{n}\r\n");
                reply("201 Created", location, self.order(n, &log).to_string())
            }
            ("POST", "/authz/1") => {
                let status = match log.authorization {
                    Authz::Pending => "pending",
                    Authz::Validating => "pending",
                    Authz::Valid => "valid",
                    Authz::Invalid => "invalid",
                };
                let challenge_status = match log.authorization {
                    Authz::Pending => "pending",
                    Authz::Validating => "processing",
                    Authz::Valid => "valid",
                    Authz::Invalid => "invalid",
                };
                let authorization = json!({
                    "status": status,
                    "identifier": { "type": "dns", "value": self.name },
                    "challenges": [{
                        "type": self.challenge(),
                        "url": format!("{base}/chall/1"),
                        "token": TOKEN,
                        "status": challenge_status,
                    }],
                });
                reply("200 OK", String::new(), authorization.to_string())
            }
            ("POST", "/chall/1") => {
                if log.authorization == Authz::Pending {
                    log.authorization = Authz::Validating;
                    log.answered = Some(Instant::now());
                    let validation = self.script.lock().unwrap().validation().unwrap();
                    let expected = key_authorization(log.jwk.as_ref().unwrap());
                    let (name, log) = (self.name, self.log.clone());
                    std::thread::spawn(move || {
                        std::thread::sleep(VALIDATION_DELAY);
                        let asked = Instant::now();
                        let (valid, seen) = validation.run(name, &expected);
                        let mut log = log.lock().unwrap();
                        log.authorization = match valid {
                            true => Authz::Valid,
                            false => Authz::Invalid,
                        };
                        log.validations.push((asked, seen));
                    });
                }
                let challenge = json!({ "type": self.challenge(), "url": format!("{base}/chall/1"),
                    "token": TOKEN, "status": "processing" });
                reply("200 OK", String::new(), challenge.to_string())
            }
            ("POST", _) if number("/finalize/").is_some() => {
                let n = number("/finalize/").unwrap();
                let csr = csr_of(payload.unwrap());
                let (cert, key) = self.issue(&csr);
                let order = &mut log.orders[n - 1];
                order.issued = Some(cert);
                order.key = key;
                order.finalized = Some(Instant::now());
                let body = self.order(n, &log).to_string();
                reply("200 OK", self.processing(), body)
            }
            ("POST", _) if number("/order/").is_some() => {
                let n = number("/order/").unwrap();
                if log.orders[n - 1].finalized.is_some() {
                    log.orders[n - 1].fetched.push(Instant::now());
                }
                let order = self.order(n, &log);
                let fields = match order["status"] == "processing" {
                    true => self.processing(),
                    false => String::new(),
                };
                reply("200 OK", fields, order.to_string())
            }
            ("POST", _) if number("/cert/").is_some() => {
                let n = number("/cert/").unwrap();
                log.downloads += 1;
                let leaf = log.orders[n - 1].issued.clone().unwrap();
                let chain = pem("CERTIFICATE", &leaf)
                    + &pem("CERTIFICATE", self.issuer.der())
                    + &self.script.lock().unwrap().chain_extra;
                reply("200 OK", String::new(), chain)
            }
            _ => reply("404 Not Found", String::new(), String::new()),
        }
    }

    /// A certificate for the name and the key of `csr`, a PKCS #10 request (RFC 2986) for a
    /// P-256 key, which is what the proxy sends; and that key's point.
    fn issue(&self, csr: &[u8]) -> (CertificateDer<'static>, Vec<u8>) {
        let mut input = csr;
        let (_, mut request, _) = next(&mut input);
        let (_, mut info, _) = next(&mut request);
        next(&mut info); // version
        next(&mut info); // subject
        let (_, mut key_info, _) = next(&mut info);
        next(&mut key_info); // algorithm
        let (_, bits, _) = next(&mut key_info);
        let key = P256(bits[1..].to_vec());
        let mut params = rcgen::CertificateParams::new(vec![self.name.to_owned()]).unwrap();
        if let Some(validity) = self.script.lock().unwrap().validity {
            let now = std::time::SystemTime::now();
            params.not_before = now.into();
            params.not_after = (now + validity).into();
        }
        let cert = params.signed_by(&key, &self.issuer).unwrap().der().clone();
        (cert, key.0)
    }
}

/// The key authorization of [`TOKEN`] for the account whose public key is `jwk` (RFC 8555
/// section 8.1): the token, a dot, and the base64url SHA-256 of the key's canonical JWK (RFC
/// 7638).
fn key_authorization(jwk: &Value) -> String {
    let canonical = format!(
        r#"{{"crv":"{}","kty":"{}","x":"{}","y":"{}"}}"#,
        jwk["crv"].as_str().unwrap(),
        jwk["kty"].as_str().unwrap(),
        jwk["x"].as_str().unwrap(),
        jwk["y"].as_str().unwrap()
    );
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, canonical.as_bytes());
    format!("{TOKEN}.{}", base64url_encode(digest.as_ref()))
}

/// A P-256 public key: the point of its SubjectPublicKeyInfo.
struct P256(Vec<u8>);

impl rcgen::PublicKeyData for P256 {
    fn der_bytes(&self) -> &[u8] {
        &self.0
    }
    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        &rcgen::PKCS_ECDSA_P256_SHA256
    }
}

/// The CSR of a finalize request's payload: its `csr` (RFC 8555 section 7.4).
fn csr_of(payload: &[u8]) -> Vec<u8> {
    let payload: Value = serde_json::from_slice(payload).unwrap();
    base64url(payload["csr"].as_str().unwrap())
}

/// Decodes unpadded base64url (RFC 4648 section 5).
fn base64url(text: &str) -> Vec<u8> {
    let mut bytes = Vec::new();
    let (mut bits, mut held) = (0u32, 0);
    for c in text.bytes() {
        let value = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => panic!("{:?} is not base64url", c as char),
        };
        bits = bits << 6 | u32::from(value);
        held += 6;
        if held >= 8 {
            held -= 8;
            bytes.push((bits >> held) as u8);
        }
    }
    bytes
}

/// Unpadded base64url (RFC 4648 section 5).
fn base64url_encode(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |n, (i, &b)| n | u32::from(b) << (16 - 8 * i));
        for i in 0..=chunk.len() {
            out.push(ALPHABET[(n >> (18 - 6 * i) & 63) as usize] as char);
        }
    }
    out
}

/// The proxy with one site for `a.test` that gets its certificate from `ca`.
fn proxy_of(ca: &ScriptedCa, state: &Path, ports: Option<(Reserved, Reserved)>) -> Upstreamer {
    Upstreamer::start(
        json!([site("a", &["a.test"], ca.acme())]),
        state,
        Some(&ca.root),
        ports,
    )
}

#[test]
fn an_order_the_ca_is_still_issuing_is_fetched_again_only_when_the_ca_said() {
    let issuing = Duration::from_secs(2);
    let ca = ScriptedCa::start(
        "a.test",
        Script {
            issuing,
            ..Script::default()
        },
    );
    let state = tempfile::tempdir().unwrap();
    let proxy = proxy_of(&ca, state.path(), None);
    ca.wait_served(&proxy, 1);
    let log = ca.log();
    let order = &log.orders[0];
    let first = order.fetched[0].duration_since(order.finalized.unwrap());
    assert!(
        first >= issuing,
        "the order was fetched {first:?} after finalize answered that it is processing, with \
         Retry-After {issuing:?}"
    );
}

/// RFC 8555 §6.1: a User-Agent on every request. §6.2: every POST is a flattened JWS sent as
/// application/jose+json, signed ES256 (never "none" or a MAC), with the nonce and the exact
/// URL in its protected header, and the JWK in the newAccount request only, the account URL
/// (`kid`) in every other. §6.3: fetches are POST-as-GET with an empty payload. §6.5: every
/// nonce is one the CA gave, used once. §7.3: the account's contact is one mailto URI. §7.4:
/// the order names the site's names as dns identifiers. §11.1: the certificate's key is not
/// the account key.
#[test]
fn requests_are_signed_and_sent_as_rfc_8555_asks() {
    let ca = ScriptedCa::start("a.test", Script::default());
    let state = tempfile::tempdir().unwrap();
    let proxy = proxy_of(&ca, state.path(), None);
    ca.wait_served(&proxy, 1);
    let log = ca.log();
    let mut used = Vec::new();
    for seen in &log.requests {
        let what = format!("{} {}", seen.method, seen.path);
        let agent = support::header(&seen.head, "user-agent").unwrap_or_default();
        assert!(agent.starts_with("upstreamer/"), "{what}: {agent:?}");
        if seen.method != "POST" {
            assert!(matches!(&*what, "GET /dir" | "HEAD /nonce"), "{what}");
            continue;
        }
        assert_eq!(
            support::header(&seen.head, "content-type"),
            Some("application/jose+json"),
            "{what}"
        );
        let protected = &seen.protected;
        assert_eq!(protected["alg"], "ES256", "{what}");
        assert_eq!(
            protected["url"],
            format!("{}{}", ca.directory.trim_end_matches("/dir"), seen.path),
            "{what}"
        );
        let nonce = protected["nonce"].as_str().unwrap().to_owned();
        assert!(
            log.nonces.contains(&nonce),
            "{what}: nonce {nonce} was never given"
        );
        assert!(!used.contains(&nonce), "{what}: nonce {nonce} used twice");
        used.push(nonce);
        let payload = seen.payload.as_deref().unwrap();
        match &*seen.path {
            "/account" => {
                assert!(protected.get("kid").is_none(), "{what}");
                assert_eq!(protected["jwk"]["kty"], "EC");
                let account: Value = serde_json::from_slice(payload).unwrap();
                assert_eq!(account["contact"], json!(["mailto:ops@example.com"]));
                assert_eq!(account["termsOfServiceAgreed"], true);
            }
            path => {
                assert!(protected.get("jwk").is_none(), "{what}");
                assert_eq!(
                    protected["kid"],
                    format!("{}/account/1", ca.directory.trim_end_matches("/dir"))
                );
                if path == "/order" {
                    let order: Value = serde_json::from_slice(payload).unwrap();
                    assert_eq!(
                        order["identifiers"],
                        json!([{ "type": "dns", "value": "a.test" }])
                    );
                } else if !path.starts_with("/finalize/") {
                    assert_eq!(payload, b"", "{what} is a POST-as-GET");
                }
            }
        }
    }
    let jwk = log.jwk.as_ref().unwrap();
    let account_point = [
        &[4][..],
        &base64url(jwk["x"].as_str().unwrap()),
        &base64url(jwk["y"].as_str().unwrap()),
    ]
    .concat();
    assert_ne!(
        log.orders[0].key, account_point,
        "the certificate's key is the account key"
    );
}

/// RFC 8555 §11.4: "If anything other than a certificate is found (i.e., if the string
/// "-----BEGIN" is ever followed by anything other than "CERTIFICATE"), then the client MUST
/// reject the file as invalid." A chain with a private key after its certificates is neither
/// written nor served: the site keeps its self-signed certificate.
#[test]
fn a_chain_with_anything_but_certificates_is_rejected() {
    let planted = rcgen::KeyPair::generate().unwrap();
    let ca = ScriptedCa::start(
        "a.test",
        Script {
            chain_extra: pem("PRIVATE KEY", &planted.serialize_der()),
            ..Script::default()
        },
    );
    let state = tempfile::tempdir().unwrap();
    let proxy = proxy_of(&ca, state.path(), None);
    let deadline = Instant::now() + PATIENCE;
    while !proxy
        .logged()
        .iter()
        .any(|l| l.contains("retrying in") || l.contains("issued the"))
    {
        assert!(
            Instant::now() < deadline,
            "the order neither failed nor succeeded"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(ca.log().downloads, 1);
    assert!(
        is_self_signed(&proxy.leaf("a.test")),
        "the chain with a private key in it is served"
    );
    let chain = ca
        .state(state.path())
        .join("certificates/a.test/fullchain.pem");
    assert!(!chain.exists(), "{} was written", chain.display());
}

/// RFC 8555 §6.5: a request refused with badNonce is sent again with the nonce the refusal
/// carried. §6.5.1: "Clients MUST ignore invalid Replay-Nonce values": one that is not
/// base64url is never sent back.
#[test]
fn a_bad_nonce_is_retried_with_the_refusals_nonce_and_an_invalid_one_is_ignored() {
    let ca = ScriptedCa::start(
        "a.test",
        Script {
            account_nonce: Some("not+base64url="),
            order_refusals: vec![Refusal {
                status: "400 Bad Request",
                fields: String::new(),
                kind: "urn:ietf:params:acme:error:badNonce",
                nonce: Some("from-the-refusal"),
            }],
            ..Script::default()
        },
    );
    let state = tempfile::tempdir().unwrap();
    let proxy = proxy_of(&ca, state.path(), None);
    ca.wait_served(&proxy, 1);
    let log = ca.log();
    let nonces: Vec<&str> = log
        .requests
        .iter()
        .filter_map(|seen| seen.protected["nonce"].as_str())
        .collect();
    assert!(!nonces.contains(&"not+base64url="), "{nonces:?}");
    let orders: Vec<&Seen> = log.requests.iter().filter(|s| s.path == "/order").collect();
    assert_eq!(orders.len(), 2, "one refused, one accepted");
    assert_eq!(orders[1].protected["nonce"], "from-the-refusal");
}

/// RFC 8555 §6.1: "ACME clients SHOULD send an Accept-Language header field in accordance
/// with [RFC7231] to enable localization of error messages."
#[test]
fn every_request_to_the_ca_carries_accept_language() {
    let ca = ScriptedCa::start("a.test", Script::default());
    let state = tempfile::tempdir().unwrap();
    let proxy = proxy_of(&ca, state.path(), None);
    ca.wait_served(&proxy, 1);
    for seen in &ca.log().requests {
        assert_eq!(
            support::header(&seen.head, "accept-language"),
            Some("en"),
            "{} {}",
            seen.method,
            seen.path
        );
    }
}

/// RFC 8555 §6.6: a rateLimited error carries the Retry-After after which the request may
/// succeed; the next order waits that long, longer than the client's own backoff. §6.7: the
/// problem document's type is in the log.
#[test]
fn a_rate_limited_order_is_retried_when_the_ca_says() {
    let ca = ScriptedCa::start(
        "a.test",
        Script {
            order_refusals: vec![Refusal {
                status: "429 Too Many Requests",
                fields: "retry-after: 7200\r\n".into(),
                kind: "urn:ietf:params:acme:error:rateLimited",
                nonce: None,
            }],
            ..Script::default()
        },
    );
    let state = tempfile::tempdir().unwrap();
    let proxy = proxy_of(&ca, state.path(), None);
    proxy.wait_log("urn:ietf:params:acme:error:rateLimited");
    proxy.wait_log("retrying in 7200s");
}

/// RFC 8555 §7.4: an order still processing is fetched again "after the time given in the
/// Retry-After header field", however long that is.
#[test]
fn an_order_is_fetched_again_no_sooner_than_a_long_retry_after() {
    let issuing = Duration::from_secs(11);
    let ca = ScriptedCa::start(
        "a.test",
        Script {
            issuing,
            ..Script::default()
        },
    );
    let state = tempfile::tempdir().unwrap();
    let proxy = proxy_of(&ca, state.path(), None);
    let deadline = Instant::now() + issuing + PATIENCE;
    while ca.log().orders.first().is_none_or(|o| o.fetched.is_empty()) {
        assert!(
            Instant::now() < deadline,
            "the order was never fetched again"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    let log = ca.log();
    let order = &log.orders[0];
    let first = order.fetched[0].duration_since(order.finalized.unwrap());
    assert!(
        first >= issuing,
        "the order was fetched {first:?} after finalize, with Retry-After {issuing:?}"
    );
    drop(log);
    ca.wait_served(&proxy, 1);
}

/// RFC 9110 §10.2.3: Retry-After is a number of seconds or an HTTP-date, and RFC 8555 §6.6 and
/// §7.4 use both forms alike: a processing order is fetched again no sooner than the date, and
/// a rateLimited order is retried at it.
#[test]
fn a_retry_after_given_as_a_date_is_followed() {
    let ca = ScriptedCa::start(
        "a.test",
        Script {
            issuing: Duration::from_secs(3),
            retry_after: Some(http_date(SystemTime::now() + Duration::from_secs(6))),
            ..Script::default()
        },
    );
    let state = tempfile::tempdir().unwrap();
    let proxy = proxy_of(&ca, state.path(), None);
    ca.wait_served(&proxy, 1);
    let log = ca.log();
    let order = &log.orders[0];
    let first = order.fetched[0].duration_since(order.finalized.unwrap());
    assert!(
        first >= Duration::from_secs(2),
        "the order was fetched {first:?} after finalize, with a Retry-After date at least 2s on"
    );
    drop(log);
    drop(proxy);

    let ca = ScriptedCa::start(
        "a.test",
        Script {
            order_refusals: vec![Refusal {
                status: "429 Too Many Requests",
                fields: format!(
                    "retry-after: {}\r\n",
                    http_date(SystemTime::now() + Duration::from_secs(7200))
                ),
                kind: "urn:ietf:params:acme:error:rateLimited",
                nonce: None,
            }],
            ..Script::default()
        },
    );
    let state = tempfile::tempdir().unwrap();
    let proxy = proxy_of(&ca, state.path(), None);
    proxy.wait_log("retrying in ");
    let line = proxy
        .logged
        .lock()
        .unwrap()
        .iter()
        .find(|l| l.contains("retrying in "))
        .cloned()
        .unwrap();
    let wait: u64 = line
        .rsplit("retrying in ")
        .next()
        .and_then(|w| w.strip_suffix('s'))
        .and_then(|w| w.parse().ok())
        .unwrap_or_else(|| panic!("{line}"));
    assert!((7000..=7200).contains(&wait), "{line}");
}

/// An IMF-fixdate (RFC 9110 §5.6.7).
fn http_date(at: SystemTime) -> String {
    const DAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let secs = at.duration_since(SystemTime::UNIX_EPOCH).unwrap().as_secs() as i64;
    let days = secs.div_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    let time = secs.rem_euclid(86_400);
    format!(
        "{}, {day:02} {} {year} {:02}:{:02}:{:02} GMT",
        DAYS[days.rem_euclid(7) as usize],
        MONTHS[month as usize - 1],
        time / 3600,
        time / 60 % 60,
        time % 60
    )
}

/// RFC 8555 §8.3: the token is answered at /.well-known/acme-challenge/<token> on the http
/// listener with the key authorization, while the validation runs, and withdrawn once it is
/// done (the client SHOULD de-provision it).
#[test]
fn an_http01_token_is_answered_while_its_validation_runs_and_withdrawn_after() {
    let ports = (Reserved::new(), Reserved::new());
    let ca = ScriptedCa::start(
        "a.test",
        Script {
            validate_http01: Some(ports.0.addr),
            ..Script::default()
        },
    );
    let state = tempfile::tempdir().unwrap();
    let proxy = proxy_of(&ca, state.path(), Some(ports));
    ca.wait_served(&proxy, 1);
    let validations = ca.log().validations.clone();
    assert_eq!(validations.len(), 1);
    assert!(
        validations[0]
            .1
            .contains("content-type: application/octet-stream\r\n"),
        "{}",
        validations[0].1
    );
    let answered = ca
        .log()
        .requests
        .iter()
        .find(|s| s.path == "/chall/1")
        .unwrap()
        .at;
    assert!(
        answered <= validations[0].0,
        "the token was fetched before the challenge was answered"
    );
    let after = http_get(
        proxy.http,
        "a.test",
        &format!("/.well-known/acme-challenge/{TOKEN}"),
    );
    assert!(after.starts_with("HTTP/1.1 404 "), "{after}");
}

/// RFC 8737 §3: the validation certificate answers a handshake that negotiates acme-tls/1 with
/// the name as SNI, names that name alone, and carries the critical acmeIdentifier extension
/// with the SHA-256 of the key authorization. §4: "Once the handshake is completed, the client
/// MUST NOT exchange any further data with the server and MUST immediately close the
/// connection."
#[test]
fn a_tls_alpn01_validation_gets_its_certificate_and_ends_with_the_handshake() {
    let ports = (Reserved::new(), Reserved::new());
    let ca = ScriptedCa::start(
        "a.test",
        Script {
            validate_tls_alpn01: Some(ports.1.addr),
            ..Script::default()
        },
    );
    let state = tempfile::tempdir().unwrap();
    let proxy = proxy_of(&ca, state.path(), Some(ports));
    let deadline = Instant::now() + PATIENCE;
    while ca.log().validations.is_empty() {
        assert!(Instant::now() < deadline, "the CA never validated");
        std::thread::sleep(Duration::from_millis(100));
    }
    let log = ca.log();
    assert_eq!(log.authorization, Authz::Valid, "{}", log.validations[0].1);
    drop(log);
    ca.wait_served(&proxy, 1);
}

/// RFC 8555 §7.5.1: "For challenges where the client can tell when the server has validated
/// the challenge (e.g., by seeing an HTTP or DNS request from the server), the client SHOULD
/// NOT begin polling until it has seen the validation request from the server." The
/// authorization is not fetched between the answer to the challenge and the CA's request for
/// the token, which comes two seconds later.
#[test]
fn the_authorization_is_polled_only_once_the_ca_has_asked_for_the_token() {
    let ports = (Reserved::new(), Reserved::new());
    let ca = ScriptedCa::start(
        "a.test",
        Script {
            validate_http01: Some(ports.0.addr),
            ..Script::default()
        },
    );
    let state = tempfile::tempdir().unwrap();
    let proxy = proxy_of(&ca, state.path(), Some(ports));
    ca.wait_served(&proxy, 1);
    let log = ca.log();
    let answered = log.answered.unwrap();
    let asked = log.validations[0].0;
    let early: Vec<Duration> = log
        .requests
        .iter()
        .filter(|s| s.path == "/authz/1" && s.at > answered && s.at < asked)
        .map(|s| s.at - answered)
        .collect();
    assert!(
        early.is_empty(),
        "the authorization was fetched {early:?} after the challenge was answered, before the \
         CA asked for the token {:?} after",
        asked - answered
    );
}

/// RFC 8555 §7.4.2, §9.1: the chain downloaded as application/pem-certificate-chain is served
/// as it came, the leaf and the CA's certificate, without a restart. The account key and the
/// certificate's key are readable by the owner only.
#[test]
fn the_downloaded_chain_is_served_whole_and_the_keys_kept_private() {
    let ca = ScriptedCa::start("a.test", Script::default());
    let state = tempfile::tempdir().unwrap();
    let proxy = proxy_of(&ca, state.path(), None);
    ca.wait_served(&proxy, 1);
    assert_eq!(
        served_chain(proxy.https, "a.test"),
        vec![ca.issued(1).unwrap(), ca.issuer.clone()]
    );
    let dir = ca.state(state.path());
    for private in [
        dir.join("certificates/a.test/key.pem"),
        dir.join("accounts/ops@example.com.pem"),
    ] {
        assert_eq!(mode(&private), 0o600, "{}", private.display());
    }
}

/// A renewal whose chain cannot be written leaves the pair on disk as it was, so the restarted
/// proxy serves the certificate the site had rather than a self-signed one: the new key is not
/// put in place before its chain can be.
#[test]
fn a_renewal_that_cannot_write_its_chain_leaves_the_pair_on_disk_whole() {
    let ca = ScriptedCa::start(
        "a.test",
        Script {
            validity: Some(Duration::from_secs(9)),
            ..Script::default()
        },
    );
    let state = tempfile::tempdir().unwrap();
    let proxy = proxy_of(&ca, state.path(), None);
    ca.wait_served(&proxy, 1);
    let first = ca.issued(1).unwrap();
    let pair = ca.state(state.path()).join("certificates/a.test");
    // The chain's temporary file cannot be made where a directory stands.
    std::fs::create_dir(pair.join(".fullchain.pem.new")).unwrap();
    let deadline = Instant::now() + PATIENCE;
    while ca.log().downloads < 2 {
        assert!(Instant::now() < deadline, "no renewal in {PATIENCE:?}");
        std::thread::sleep(Duration::from_millis(100));
    }
    proxy.wait_log("retrying in");
    let ports = proxy.stop();
    let proxy = proxy_of(&ca, state.path(), Some(ports));
    let leaf = proxy.leaf("a.test");
    assert!(
        leaf == first,
        "after a restart the site serves {}, not the certificate it had",
        match is_self_signed(&leaf) {
            true => "a self-signed certificate",
            false => "another certificate",
        }
    );
}
