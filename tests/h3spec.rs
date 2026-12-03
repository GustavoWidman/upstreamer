//! h3spec (kazu-yamamoto/h3spec), the QUIC and HTTP/3 conformance suite, against the real
//! binary: every case, on a site the proxy answers itself.
//!
//! h3spec is taken from `H3SPEC`, else from `PATH`. Without it the test skips, unless
//! `UPSTREAMER_REQUIRE_H3SPEC` is set, as CI sets it where h3spec is packaged.

mod support;

use serde_json::json;
use std::net::{SocketAddr, UdpSocket};
use std::process::{Command, Stdio};
use support::{Proxy, Reserved};

/// Cases (by title, as h3spec prints them) that may fail, each with what the proxy does
/// instead and why. A listed case that passes fails the test, so the list holds only what
/// still differs.
const EXCLUDED: &[(&str, &str)] = &[
    (
        "MUST send missing_extension TLS alert if only the draft quic_transport_parameters extension (0xffa5) is included [TLS 8.2]",
        "rustls reads the transport parameters from the draft codepoint when the RFC 9001 one \
         is absent, whatever the QUIC version; quinn validates them as usual",
    ),
    (
        "MUST send H3_MESSAGE_ERROR if a pseudo-header is duplicated [HTTP/3 4.3.1]",
        "h3 0.0.8 keeps the last of a repeated pseudo-header (RFC 9114 section 4.3.1: \
         malformed)",
    ),
    (
        "MUST send H3_MESSAGE_ERROR if pseudo-header fields exist after fields [HTTP/3 4.3]",
        "h3 0.0.8 does not check the order of pseudo-headers and fields (RFC 9114 section \
         4.3: malformed)",
    ),
    (
        "MUST treat a request with connection as malformed [HTTP/3 4.2]",
        "served, the field dropped as hop-by-hop (RFC 9114 section 4.2: malformed)",
    ),
    (
        "MUST treat a request with keep-alive as malformed [HTTP/3 4.2]",
        "served, the field dropped as hop-by-hop (RFC 9114 section 4.2: malformed)",
    ),
    (
        "MUST treat a request with proxy-connection as malformed [HTTP/3 4.2]",
        "served, the field dropped as hop-by-hop (RFC 9114 section 4.2: malformed)",
    ),
    (
        "MUST treat a request with transfer-encoding as malformed [HTTP/3 4.2]",
        "served, the field dropped as hop-by-hop (RFC 9114 section 4.2: malformed)",
    ),
    (
        "MUST treat a request with upgrade as malformed [HTTP/3 4.2]",
        "served, the field dropped as hop-by-hop (RFC 9114 section 4.2: malformed)",
    ),
    (
        "MUST treat a request with te as malformed [HTTP/3 4.2]",
        "served, the field dropped as hop-by-hop (RFC 9114 section 4.2: malformed)",
    ),
    (
        "MUST send H3_FRAME_ERROR if a SETTINGS frame stops mid-parameter [HTTP/3 7.1]",
        "h3 0.0.8 closes the connection with H3_SETTINGS_ERROR",
    ),
    (
        "treats a repeated setting identifier as an error whatever its value [HTTP/3 7.2.4]",
        "RFC 9114 section 7.2.4 lets a receiver treat a repeated identifier as an error (MAY); \
         h3 0.0.8 takes the last value",
    ),
    (
        "MUST send H3_FRAME_UNEXPECTED if CANCEL_PUSH is received in a request stream [HTTP/3 7.2.3]",
        "h3 0.0.8 closes the connection with H3_FRAME_ERROR",
    ),
    (
        "MUST send H3_ID_ERROR if CANCEL_PUSH names a push ID not allowed [HTTP/3 7.2.3]",
        "h3 0.0.8 never pushes and ignores CANCEL_PUSH",
    ),
    (
        "MUST send H3_ID_ERROR if MAX_PUSH_ID goes down [HTTP/3 7.2.7]",
        "h3 0.0.8 never pushes and ignores MAX_PUSH_ID",
    ),
    (
        "MUST send H3_FRAME_ERROR if MAX_PUSH_ID has octets after its push ID [HTTP/3 7.1]",
        "h3 0.0.8 reads the push ID and ignores the rest of the frame",
    ),
    (
        "MUST NOT buffer an over-long frame on a control stream [HTTP/3 7.1]",
        "h3 0.0.8 buffers a frame other than DATA until its declared length has arrived, \
         however long",
    ),
    (
        "MUST send QPACK_ENCODER_STREAM_ERROR if a new dynamic table capacity value exceeds the limit [QPACK 4.3.1]",
        "h3 0.0.8 never reads the peer's encoder stream: it offers no dynamic table",
    ),
    (
        "MUST send H3_STREAM_CREATION_ERROR if a client opens a push stream [HTTP/3 6.2.2]",
        "h3 0.0.8 drops a push stream from a client",
    ),
    (
        "MUST send H3_CLOSED_CRITICAL_STREAM if an encoder stream is closed [QPACK 4.2]",
        "h3 0.0.8 never reads the peer's encoder stream, so never sees it end",
    ),
    (
        "MUST send H3_CLOSED_CRITICAL_STREAM if a decoder stream is closed [QPACK 4.2]",
        "h3 0.0.8 never reads the peer's decoder stream, so never sees it end",
    ),
    (
        "MUST send H3_CLOSED_CRITICAL_STREAM if an encoder stream ends inside an instruction [QPACK 4.2]",
        "h3 0.0.8 never reads the peer's encoder stream, so never sees it end",
    ),
    (
        "MUST send QPACK_DECODER_STREAM_ERROR if Insert Count Increment is 0 [QPACK 4.4.3]",
        "h3 0.0.8 never reads the peer's decoder stream",
    ),
];

/// Cases h3spec cannot run against the proxy, and why. A listed case that runs fails the
/// test.
const PENDING: &[(&str, &str)] = &[(
    "MUST send PROTOCOL_VIOLATION if CRYPTO in 0-RTT is received [TLS 8.3]",
    "the proxy's session tickets allow no early data, so no client can send 0-RTT",
)];

/// h3spec waits this long for each expected error before it fails the case.
const CASE_TIMEOUT_MS: &str = "3000";

fn h3spec() -> Option<String> {
    if let Ok(path) = std::env::var("H3SPEC") {
        return Some(path);
    }
    let found = Command::new("h3spec")
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    found.then(|| "h3spec".to_owned())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Outcome {
    Passed,
    Failed,
    Pending,
}

/// One case from h3spec's report.
#[derive(Debug, PartialEq, Eq)]
struct Case {
    title: String,
    outcome: Outcome,
}

/// The cases of h3spec's report: hspec prints each as an indented line, its title followed by
/// the outcome in brackets, `✔`, `✘` or `‐`, or `v`, `x` and `-` on output that is not UTF-8.
fn cases(report: &str) -> Vec<Case> {
    report
        .lines()
        .filter_map(|line| {
            let title = line.strip_prefix("  ")?;
            let (title, mark) = title.rsplit_once(" [")?;
            let outcome = match mark {
                "✔]" | "v]" => Outcome::Passed,
                "✘]" | "x]" => Outcome::Failed,
                "‐]" | "-]" => Outcome::Pending,
                _ => return None,
            };
            Some(Case {
                title: title.to_owned(),
                outcome,
            })
        })
        .collect()
}

#[test]
fn reports_list_each_case_with_its_outcome() {
    let report = "\
QUIC servers
  MUST send FLOW_CONTROL_ERROR if a STREAM frame with a large offset is received [Transport 4.1] [✔]
  MUST send PROTOCOL_VIOLATION if CRYPTO in 0-RTT is received [TLS 8.3] [‐]
    # PENDING: 0-RTT is not possible. Use \"h3spec -s 0-RTT\" next time.
HTTP/3 servers
  MUST accept TE with trailers [HTTP/3 4.2] [v]
  treats a repeated setting identifier as an error whatever its value [HTTP/3 7.2.4] [x]

Failures:

  HTTP3Error.hs:226:21:
  1) HTTP/3 servers treats a repeated setting identifier as an error whatever its value [HTTP/3 7.2.4]
       did not get expected exception: QUICException

  To rerun use: --match \"/HTTP/3 servers/treats a repeated setting identifier [HTTP/3 7.2.4]/\"

2 examples, 1 failure, 1 pending
";
    let case = |title: &str, outcome| Case {
        title: title.to_owned(),
        outcome,
    };
    assert_eq!(
        cases(report),
        [
            case(
                "MUST send FLOW_CONTROL_ERROR if a STREAM frame with a large offset is received [Transport 4.1]",
                Outcome::Passed
            ),
            case(
                "MUST send PROTOCOL_VIOLATION if CRYPTO in 0-RTT is received [TLS 8.3]",
                Outcome::Pending
            ),
            case("MUST accept TE with trailers [HTTP/3 4.2]", Outcome::Passed),
            case(
                "treats a repeated setting identifier as an error whatever its value [HTTP/3 7.2.4]",
                Outcome::Failed
            ),
        ]
    );
}

/// Runs every h3spec case against `localhost` on `port` and returns the report's cases.
fn run(h3spec: &str, port: u16) -> Vec<Case> {
    let output = Command::new(h3spec)
        .args(["localhost", &port.to_string()])
        .args(["--no-validate", "--timeout", CASE_TIMEOUT_MS])
        .output()
        .expect("h3spec starts");
    let log = String::from_utf8_lossy(&output.stdout);
    let cases = cases(&log);
    for section in ["QUIC servers", "HTTP/3 servers"] {
        assert!(
            log.lines().any(|line| line == section),
            "h3spec ran no case of {section:?}:\n{log}"
        );
    }
    let failed = cases.iter().any(|c| c.outcome == Outcome::Failed);
    assert_eq!(
        output.status.success(),
        !failed,
        "h3spec's exit status and report disagree:\n{log}"
    );
    cases
}

/// The cases whose outcome differs from [`EXCLUDED`] and [`PENDING`].
fn unexpected(cases: &[Case]) -> Vec<String> {
    let listed = |list: &[(&str, &str)], title: &str| list.iter().any(|(t, _)| *t == title);
    let mut found: Vec<_> = cases
        .iter()
        .filter_map(|c| {
            let expected = if listed(EXCLUDED, &c.title) {
                Outcome::Failed
            } else if listed(PENDING, &c.title) {
                Outcome::Pending
            } else {
                Outcome::Passed
            };
            (c.outcome != expected).then(|| format!("{:?}: {}", c.outcome, c.title))
        })
        .collect();
    found.extend(
        EXCLUDED
            .iter()
            .chain(PENDING)
            .filter(|(title, _)| !cases.iter().any(|c| c.title == *title))
            .map(|(title, _)| format!("listed, and h3spec has no such case: {title}")),
    );
    found
}

/// A loopback port free for UDP on 127.0.0.1 and, where the host has IPv6, on ::1, held for
/// TCP on 127.0.0.1 while the value lives. h3spec connects to the first address `localhost`
/// resolves to, which may be either.
fn reserve() -> (Reserved, Vec<SocketAddr>) {
    loop {
        let port = Reserved::new();
        let v6 = SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, port.addr.port()));
        let has_v6 = UdpSocket::bind((std::net::Ipv6Addr::LOCALHOST, 0)).is_ok();
        if UdpSocket::bind(port.addr).is_err() || (has_v6 && UdpSocket::bind(v6).is_err()) {
            continue;
        }
        let mut addrs = vec![port.addr];
        if has_v6 {
            addrs.push(v6);
        }
        return (port, addrs);
    }
}

#[test]
fn h3spec_passes() {
    let Some(h3spec) = h3spec() else {
        assert!(
            std::env::var_os("UPSTREAMER_REQUIRE_H3SPEC").is_none(),
            "h3spec is required and not found"
        );
        eprintln!("h3spec not found; skipping the HTTP/3 conformance suite");
        return;
    };
    let (port, addrs) = reserve();
    // h3spec sends `localhost` as the SNI; the proxy refuses a handshake without one.
    let sites = json!([{
        "name": "h3spec",
        "hosts": ["localhost"],
        "listen": addrs,
        "tls": {
            "cert": "/nonexistent/fullchain.pem",
            "key": "/nonexistent/key.pem",
            "redirectHttp": false,
            "http3": true,
        },
        "routes": [{ "respond": { "body": "h3spec" } }],
    }]);
    let _proxy = Proxy::start(sites);
    let cases = run(&h3spec, port.addr.port());
    let problems = unexpected(&cases);
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}
