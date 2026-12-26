//! What the tests of auth steps share: origins that note what they are told, and requests that go
//! to the proxy over every protocol.

use super::clients::{Fetched, H2, H3, reserve_udp};
use super::{Origin, Proxy, Request, Reserved, Response};
use base64ct::{Base64Bcrypt, Encoding};
use serde_json::{Value, json};
use std::sync::{Arc, Mutex};

pub const HOST: &str = "auth.test";

/// A server that notes the requests it gets.
pub struct Noting {
    pub origin: Origin,
    pub seen: Arc<Mutex<Vec<Request>>>,
}

impl Noting {
    pub fn answering(answer: impl Fn(&Request) -> Vec<u8> + Send + Sync + 'static) -> Noting {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let origin = Origin::answering({
            let seen = seen.clone();
            move |request| {
                seen.lock().unwrap().push(request.clone());
                answer(request)
            }
        });
        Noting { origin, seen }
    }

    /// An origin whose responses are the heads it got.
    pub fn echo() -> Noting {
        Noting::answering(|request| answer("200 OK", "", &request.head))
    }

    pub fn url(&self) -> String {
        self.origin.url()
    }

    pub fn count(&self) -> usize {
        self.seen.lock().unwrap().len()
    }

    pub fn last(&self) -> Request {
        self.seen.lock().unwrap().last().expect("a request").clone()
    }
}

/// A response with `lines` (separated by `\n`) and a Content-Length.
pub fn answer(status: &str, lines: &str, body: &str) -> Vec<u8> {
    let mut out = format!("HTTP/1.1 {status}\r\n");
    for line in lines.lines() {
        out.push_str(line);
        out.push_str("\r\n");
    }
    if !status.starts_with("204") {
        out.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    format!("{out}\r\n{body}").into_bytes()
}

/// Every value of the field `name` in a head.
pub fn values<'a>(head: &'a str, name: &str) -> Vec<&'a str> {
    let fields = head.lines().skip(1).filter_map(|line| line.split_once(':'));
    fields
        .filter(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.trim())
        .collect()
}

/// The proxy serving one site over HTTP/1.1 on `proxy.addr`, and over HTTP/2 and HTTP/3 on
/// `port`.
pub struct Everywhere {
    pub proxy: Proxy,
    pub port: Reserved,
}

pub fn everywhere(routes: Value, errors: Value) -> Everywhere {
    let port = reserve_udp();
    let sites = json!([
        { "name": "plain", "hosts": ["*"], "routes": routes, "errors": errors },
        {
            "name": HOST,
            "hosts": [HOST],
            "listen": [port.addr],
            "tls": {
                "cert": "/nonexistent/auth.crt",
                "key": "/nonexistent/auth.key",
                "redirectHttp": false,
                "http3": true,
            },
            "routes": routes,
            "errors": errors,
        },
    ]);
    Everywhere {
        proxy: Proxy::start(sites),
        port,
    }
}

impl Everywhere {
    /// The answers to one request without a body, over HTTP/1.1, HTTP/2 and HTTP/3.
    pub async fn fetch(&self, method: &str, path: &str, lines: &str) -> Vec<Fetched> {
        let old = ask(&self.proxy, method, path, lines);
        let mut headers = http::HeaderMap::new();
        for line in old.head.lines().skip(1).filter(|line| !line.is_empty()) {
            let (name, value) = line.split_once(':').unwrap();
            headers.append(
                http::HeaderName::try_from(name).unwrap(),
                value.trim().parse().unwrap(),
            );
        }
        let old = Fetched {
            status: old.status,
            headers,
            body: old.body,
        };
        let request = |uri: String| {
            let mut request = http::Request::builder().method(method).uri(uri);
            for line in lines.lines() {
                let (name, value) = line.split_once(':').unwrap();
                request = request.header(name, value.trim());
            }
            request.body(()).unwrap()
        };
        let mut h2 = H2::connect(self.port.addr, HOST).await.unwrap();
        let mut h3 = H3::connect(self.port.addr, HOST).await.unwrap();
        let (a, b) = (request(h2.uri(path)), request(h3.uri(path)));
        vec![old, h2.fetch(a).await.unwrap(), h3.fetch(b).await.unwrap()]
    }
}

/// One request on a connection of its own.
pub fn ask(proxy: &Proxy, method: &str, path: &str, lines: &str) -> Response {
    let mut client = proxy.client();
    let lines: String = lines.lines().map(|line| format!("{line}\r\n")).collect();
    let host = match lines.starts_with("Host:") {
        true => "",
        false => "Host: test\r\n",
    };
    let request = format!("{method} {path} HTTP/1.1\r\n{host}{lines}\r\n");
    client.send(request.as_bytes()).unwrap();
    client.response(method == "HEAD").expect("a response")
}

pub fn get(proxy: &Proxy, path: &str, lines: &str) -> Response {
    ask(proxy, "GET", path, lines)
}

/// The bcrypt hash of `password`.
pub fn hash(cost: u32, password: &str) -> String {
    let salt = *b"salt of 16 bytes";
    let made = bcrypt::bcrypt(cost, salt, format!("{password}\0").as_bytes());
    let code = |bytes: &[u8]| Base64Bcrypt::encode_string(bytes);
    format!("$2b${cost:02}${}{}", code(&salt), code(&made[..23]))
}

/// The request line that logs `name` in with `password`.
pub fn login(name: &str, password: &str) -> String {
    let coded = super::base64(format!("{name}:{password}").as_bytes());
    format!("Authorization: Basic {coded}")
}
