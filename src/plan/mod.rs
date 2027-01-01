pub(crate) mod compile;
pub(crate) mod cond;
pub(crate) mod host;
pub(crate) mod load;
pub(crate) mod template;

pub(crate) use load::{check, load};

pub(crate) use cond::Cond;
pub(crate) use host::HostIndex;
pub(crate) use template::Template;

use crate::auth::password::Hash;
use crate::config::forward::ProxyProtocol;
use crate::encode::{Encoding, EncodingSet};
use crate::exchange::{ASpan, Exchange};
use crate::msg::{Fields, HeaderName, Status, fold, spells};
use smallvec::SmallVec;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct SiteId(pub u16);
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct VarId(pub u16);
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct RegexId(pub u16);
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct LogId(pub u16);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct OriginId(pub u16);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct PoolId(pub u16);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct SourceId(pub u16);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct LimitId(pub u16);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub(crate) struct RouteSlot(pub u16);

#[derive(Debug)]
pub(crate) struct Plan {
    pub generation: u64,
    pub workers: Option<u16>,
    pub listeners: Box<[ListenerSpec]>,
    pub sites: Box<[SitePlan]>,
    pub tcp: Box<[TcpPlan]>,
    pub udp: Box<[UdpPlan]>,
    pub origins: Box<[OriginSpec]>,
    pub pools: Box<[PoolPlan]>,
    pub sources: Box<[SourceSpec]>,
    pub limits: Box<[LimitSpec]>,
    pub cache: Option<StoreSpec>,
    pub routes: Box<[RouteLabel]>,
    pub metrics: bool,
    pub trust: Option<crate::trust::TrustPlan>,
    pub logins: bool,
    pub identity: Option<crate::auth::Identity>,
    pub request_edits: Box<[Box<[u8]>]>,
    pub acme: Box<[crate::acme::AcmePlan]>,
    pub regexes: Box<[regex_automata::meta::Regex]>,
    pub var_count: u16,
    #[cfg(test)]
    pub var_names: Box<[Box<str>]>,
    pub certs: Box<[CertSource]>,
    pub access_logs: Box<[PathBuf]>,
    pub server: ServerParams,
    pub user_sites: u16,
}

#[derive(Debug, Clone)]
pub(crate) struct ServerParams {
    pub header_timeout: Duration,
    pub keep_alive: Duration,
    pub shutdown: Duration,
    pub max_head_bytes: u32,
    pub max_header_fields: u16,
    pub max_streams: u32,
    pub max_h3_streams: u32,
    pub max_body: Option<u64>,
}

impl Default for ServerParams {
    fn default() -> Self {
        ServerParams {
            header_timeout: Duration::from_secs(10),
            keep_alive: Duration::from_secs(75),
            shutdown: Duration::from_secs(10),
            max_head_bytes: 32 * 1024,
            max_header_fields: 100,
            max_streams: 250,
            // 250 make no page faster over HTTP/3, and large ones slower on a local network.
            max_h3_streams: 128,
            max_body: None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum ListenerKind {
    Http,
    Https,
    Quic,
    Tcp,
    Udp,
}

#[derive(Debug)]
pub(crate) struct ListenerSpec {
    pub key: ListenerKey,
    pub hosts: HostIndex,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct ListenerKey {
    pub addr: SocketAddr,
    pub kind: ListenerKind,
}

#[derive(Debug)]
pub(crate) struct CertSource {
    pub cert: PathBuf,
    pub key: PathBuf,
    pub names: Box<[Box<str>]>,
}

#[derive(Debug)]
pub(crate) struct SitePlan {
    pub headers: Box<[HeaderOp]>,
    pub routes: Block,
    pub errors: Box<[ErrorRoutePlan]>,
    pub guarded: bool,
    pub passwords: bool,
    pub alt_svc: Box<[(u16, Box<[u8]>)]>,
    pub hsts: Option<Box<[u8]>>,
    pub observe: Option<Observe>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Observe {
    pub log: Option<LogId>,
    pub metrics: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RouteLabel {
    pub site: Box<str>,
    pub route: Box<str>,
}

#[derive(Debug)]
pub(crate) struct ErrorRoutePlan {
    pub statuses: SmallVec<Status, 4>,
    pub routes: Block,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BlockKind {
    Seq,
    First,
}

#[derive(Debug)]
pub(crate) struct Block {
    pub kind: BlockKind,
    pub steps: Box<[Step]>,
}

#[derive(Debug)]
pub(crate) struct Step {
    pub when: Option<Cond>,
    pub action: Action,
}

#[derive(Debug)]
pub(crate) enum Action {
    Set(Box<[(VarId, Template)]>),
    Rewrite(Template),
    StripPrefix(Box<[u8]>),
    TryFiles(FileProbe),
    ResponseHeaders(Box<[HeaderOp]>),
    RequestHeaders(Box<[HeaderOp]>),
    Encode(EncodingSet),
    Block(Block),
    Limit(LimitPlan),
    MaxBody(Option<u64>),
    Auth(Box<AuthPlan>),
    Answer(Terminal, Option<RouteSlot>),
}

#[derive(Debug)]
pub(crate) enum Terminal {
    Proxy(ProxyPlan),
    Cached(Arc<CachedProxy>),
    Files(FilesPlan),
    Respond {
        status: Option<Status>,
        body: Template,
    },
    Redirect {
        status: Status,
        to: Template,
    },
    Error(Status),
    Metrics,
    AcmeChallenge,
}

#[derive(Debug)]
pub(crate) struct AuthPlan {
    pub at: Box<[u16]>,
    pub route: RouteSlot,
    pub check: Check,
}

#[derive(Debug)]
pub(crate) enum Check {
    Forward(ForwardPlan),
    Basic(BasicPlan),
}

impl AuthPlan {
    pub fn only_checks(&self) -> bool {
        match &self.check {
            Check::Forward(plan) => plan.copies.is_empty(),
            Check::Basic(plan) => plan.user_header.is_none() && plan.forward_authorization,
        }
    }
}

#[derive(Debug)]
pub(crate) struct ForwardPlan {
    pub proxy: ProxyPlan,
    pub target: Box<[u8]>,
    pub host: Box<[u8]>,
    pub headers: Box<[HeaderOp]>,
    pub copies: Box<[CopyPlan]>,
    pub user: Option<HeaderName>,
    pub errors: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct CopyPlan {
    pub from: HeaderName,
    pub to: HeaderName,
}

#[derive(Debug)]
pub(crate) struct BasicPlan {
    pub users: Box<[User]>,
    pub challenge: Box<[u8]>,
    pub user_header: Option<HeaderName>,
    pub forward_authorization: bool,
}

#[derive(Debug)]
pub(crate) struct User {
    pub name: Box<str>,
    pub hash: Arc<Hash>,
}

#[derive(Debug)]
pub(crate) struct LimitPlan {
    pub table: LimitId,
    pub key: KeyPlan,
    pub interval: u64,
    pub tolerance: u64,
    pub route: RouteSlot,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct LimitSpec {
    pub site: Box<str>,
    pub step: Box<str>,
    pub key: Box<str>,
    pub slots: u32,
    pub unit_shift: u8,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum KeyPlan {
    RemoteHost,
    RemoteNet,
    Header(HeaderName),
    Const(u64),
    Template(Template),
}

#[derive(Debug)]
pub(crate) struct HeaderOp {
    pub name: HeaderName,
    pub value: Option<Template>,
    pub source: Option<Box<[u8]>>,
}

/// The directory a step looks for files in. The config names it, and a value of the request can
/// name a directory below it (`/srv/sites/{query.user}`), never one above.
#[derive(Debug)]
pub(crate) struct Root {
    template: Template,
    parents: usize,
}

impl Root {
    pub fn new(template: Template) -> Root {
        let written = template.with_each_placeholder_as(b"x");
        Root {
            parents: parents(&written),
            template,
        }
    }

    pub fn as_const(&self) -> Option<&[u8]> {
        self.template.as_const()
    }

    /// `None` when a value made a `..` that the config does not have.
    pub fn expand(&self, ex: &mut Exchange) -> Option<ASpan> {
        let root = self.template.expand(ex);
        let climbs = self.as_const().is_none() && parents(ex.arena.get(root)) > self.parents;
        (!climbs).then_some(root)
    }
}

fn parents(path: &[u8]) -> usize {
    path.split(|&b| b == b'/').filter(|s| s == b"..").count()
}

#[derive(Debug)]
pub(crate) struct FileProbe {
    pub root: Root,
    pub paths: Box<[Template]>,
}

#[derive(Debug)]
pub(crate) struct ProxyPlan {
    pub to: Target,
    pub headers: Box<[HeaderOp]>,
    pub dial_timeout: Duration,
    pub response_header_timeout: Option<Duration>,
    pub tunnel_idle: Option<Duration>,
    pub early_hints: bool,
    pub http2: bool,
    pub forwarding: Forwarding,
}

#[derive(Debug)]
pub(crate) struct CachedProxy {
    pub proxy: ProxyPlan,
    pub cache: CachePlan,
}

#[derive(Debug)]
pub(crate) struct CachePlan {
    pub step: [u8; 32],
    pub ttl: Box<[(u16, u32)]>,
    pub stale_while_revalidate: u32,
    pub stale_if_error: u32,
    pub by: Box<[Template]>,
    /// The request fields that the values of `by` can come from.
    pub read: Box<[HeaderName]>,
    pub keyed: Box<[usize]>,
    pub told: bool,
    pub written: Box<[HeaderName]>,
    pub cookies: bool,
    pub max_object: usize,
    pub slice: Option<u64>,
    pub status_header: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct StoreSpec {
    pub size: usize,
    pub disk: Option<DiskSpec>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DiskSpec {
    pub path: PathBuf,
    pub memory: usize,
}

/// After `ops` edited a request, drops the fields it had `received` before under another spelling
/// of a name they edit. A server that folds names would read one of those as the edited field.
pub(crate) fn drop_respelled(ops: &[HeaderOp], fields: &mut Fields, received: usize) {
    if ops.is_empty() {
        return;
    }
    let bit = |name: &[u8]| 1u64 << (name.len() % 64);
    let lengths = ops.iter().fold(0, |set, op| set | bit(&op.name.name));
    let Fields { buf, table, .. } = fields;
    for field in table[..received].iter_mut().filter(|field| field.live) {
        let name = field.name.get(buf);
        if lengths & bit(name) != 0 {
            field.live = !ops.iter().any(|op| spells(name, &op.name.name));
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Forwarding {
    pub forwarded_for: bool,
    pub forwarded_proto: bool,
    pub forwarded_host: bool,
    pub chain: bool,
    pub client: u16,
}

/// Fields that name the client's address. After X-Real-IP and Forwarded come those that
/// origins or their libraries read before X-Real-IP, or without reading it, so a client must
/// not choose their value.
pub(crate) const CLIENT_FIELDS: [&str; 10] = [
    "x-real-ip",
    "forwarded",
    "cf-connecting-ip",
    "true-client-ip",
    "x-client-ip",
    "client-ip",
    "fastly-client-ip",
    "x-cluster-client-ip",
    "x-forwarded",
    "forwarded-for",
];
pub(crate) const X_REAL_IP: usize = 0;
pub(crate) const FORWARDED: usize = 1;

pub(crate) fn client_field(name: &[u8]) -> Option<usize> {
    let candidates: &[usize] = match name.len() {
        9 => &[0, 1, 5],
        11 => &[4, 8],
        13 => &[9],
        14 => &[3],
        16 => &[2, 6],
        19 => &[7],
        _ => return None,
    };
    candidates
        .iter()
        .copied()
        .find(|&i| CLIENT_FIELDS[i].as_bytes() == name)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Written {
    ForwardedFor,
    ForwardedProto,
    ForwardedHost,
    Client(usize),
}

/// The field a proxy step writes that `name`, lowercase, is another spelling of. A server that
/// hands fields to its application as CGI variables (`HTTP_X_FORWARDED_FOR`) writes one byte for
/// all that are neither letters nor digits, so the application would read such a field from the
/// client as the one the step wrote (the class of CVE-2015-0219). Most names have no byte but
/// letters, digits and `-`. The lengths and first bytes of the written names settle nearly all
/// of those, one scan the rest.
pub(crate) fn respelled(name: &[u8]) -> Option<Written> {
    const LENGTHS: u32 =
        1 << 9 | 1 << 11 | 1 << 13 | 1 << 14 | 1 << 15 | 1 << 16 | 1 << 17 | 1 << 19;
    let plain = |&b: &u8| b == b'-' || b.is_ascii_alphanumeric();
    if name.len() >= 32
        || LENGTHS & 1 << name.len() == 0
        || !matches!(name[0], b'c' | b'f' | b't' | b'x')
        || name.iter().all(plain)
    {
        return None;
    }
    let mut dashed = [0u8; 19];
    let dashed = &mut dashed[..name.len()];
    for (to, &from) in dashed.iter_mut().zip(name) {
        *to = fold(from);
    }
    match &*dashed {
        b"x-forwarded-for" => Some(Written::ForwardedFor),
        b"x-forwarded-proto" => Some(Written::ForwardedProto),
        b"x-forwarded-host" => Some(Written::ForwardedHost),
        dashed => client_field(dashed).map(Written::Client),
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct TcpPlan {
    pub name: Arc<str>,
    pub listen: Box<[SocketAddr]>,
    pub to: Target,
    pub dial_timeout: Duration,
    pub idle: Option<Duration>,
    pub proxy_protocol: Option<ProxyProtocol>,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct UdpPlan {
    pub name: Arc<str>,
    pub listen: Box<[SocketAddr]>,
    pub to: Target,
    pub idle: Duration,
    /// How many clients can have a session at once, over all cores.
    pub max_sessions: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Target {
    Origin(OriginId),
    Pool(PoolId),
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct PoolPlan {
    pub members: MembersPlan,
    pub balance: BalancePlan,
    pub retries: u8,
    pub fail_statuses: StatusSet,
    pub passive: Option<PassivePlan>,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum MembersPlan {
    Static(Box<[(OriginId, u16)]>),
    Discovered(SourceId),
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum BalancePlan {
    RoundRobin,
    LeastRequests,
    P2c,
    Hash(KeyPlan),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PassivePlan {
    pub max_fails: u8,
    pub cooldown: u32,
}

#[derive(Debug, Clone)]
pub(crate) struct OriginSpec {
    pub host: Box<str>,
    pub port: u16,
    pub addr: OriginAddr,
    pub tls: Option<UpstreamTls>,
    pub protocol: OriginProtocol,
    pub idle: Duration,
    pub probe: Option<ProbePlan>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum OriginProtocol {
    Http1,
    Http2,
    Tcp,
    Udp,
}

impl OriginProtocol {
    pub fn http(http2: bool) -> OriginProtocol {
        match http2 {
            true => OriginProtocol::Http2,
            false => OriginProtocol::Http1,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct OriginKey {
    pub https: bool,
    pub host: Box<str>,
    pub port: u16,
    pub server_name: Option<Box<str>>,
    pub verify: bool,
    pub protocol: OriginProtocol,
}

impl OriginSpec {
    pub fn key(&self) -> OriginKey {
        OriginKey {
            https: self.tls.is_some(),
            host: self.host.clone(),
            port: self.port,
            server_name: self.tls.as_ref().and_then(|t| t.server_name.clone()),
            verify: self.tls.as_ref().is_none_or(|t| t.verify),
            protocol: self.protocol,
        }
    }

    pub fn authority(&self) -> String {
        let default_port = if self.tls.is_some() { 443 } else { 80 };
        match (self.host.contains(':'), self.port == default_port) {
            (true, true) => format!("[{}]", self.host),
            (true, false) => format!("[{}]:{}", self.host, self.port),
            (false, true) => self.host.to_string(),
            (false, false) => format!("{}:{}", self.host, self.port),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct ProbePlan {
    pub request: Box<[u8]>,
    pub interval: Duration,
    pub timeout: Duration,
    pub expect: StatusSet,
    pub healthy_after: u8,
    pub unhealthy_after: u8,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub(crate) struct StatusSet([u64; 8]);

impl StatusSet {
    pub fn insert(&mut self, code: u16) -> Option<()> {
        let bit = usize::from(code.checked_sub(100).filter(|&b| b < 500)?);
        self.0[bit / 64] |= 1 << (bit % 64);
        Some(())
    }
    pub fn contains(&self, status: Status) -> bool {
        let Some(bit) = status.code().checked_sub(100).filter(|&b| b < 500) else {
            return false;
        };
        let bit = usize::from(bit);
        self.0[bit / 64] & (1 << (bit % 64)) != 0
    }
}

#[derive(Debug, PartialEq, Eq, Hash)]
#[cfg_attr(
    not(any(test, feature = "kubernetes")),
    expect(dead_code, reason = "a build without the feature refuses the source")
)]
pub(crate) enum SourceSpec {
    Kubernetes(KubeSource),
}

#[derive(Debug, PartialEq, Eq, Hash)]
pub(crate) struct KubeSource {
    pub watch: Arc<KubeWatch>,
    pub https: bool,
    pub server_name: Option<Box<str>>,
    pub verify: bool,
    pub http2: bool,
    pub idle: Duration,
    pub probe: Option<ProbePlan>,
    pub label: Box<str>,
}

#[derive(Debug, PartialEq, Eq, Hash)]
pub(crate) struct KubeWatch {
    pub namespace: Box<str>,
    pub select: KubeSelect,
    pub port: KubePort,
}

#[derive(Debug, PartialEq, Eq, Hash)]
#[cfg_attr(
    not(any(test, feature = "kubernetes")),
    expect(dead_code, reason = "a build without the feature refuses the source")
)]
pub(crate) enum KubeSelect {
    Service(Box<str>),
    Labels(Box<str>),
}

#[derive(Debug, PartialEq, Eq, Hash)]
#[cfg_attr(
    not(any(test, feature = "kubernetes")),
    expect(dead_code, reason = "a build without the feature refuses the source")
)]
pub(crate) enum KubePort {
    Number(u16),
    Name(Box<str>),
}

#[derive(Debug, Clone)]
pub(crate) enum OriginAddr {
    Ip(SocketAddr),
    Name,
}

#[derive(Debug, Clone)]
pub(crate) struct UpstreamTls {
    pub server_name: Option<Box<str>>,
    pub verify: bool,
}

#[derive(Debug)]
pub(crate) struct FilesPlan {
    pub root: Root,
    pub precompressed: SmallVec<Encoding, 3>,
    pub etag_sidecar: Option<Box<[u8]>>,
    pub index: Box<[Box<[u8]>]>,
}

/// A config problem, with the JSON pointer of the value that caused it.
#[derive(Debug, Clone)]
pub struct Diagnostic {
    pub(crate) file: Option<PathBuf>,
    pub(crate) pointer: String,
    pub(crate) site: Option<String>,
    pub(crate) step: Option<String>,
    pub(crate) message: String,
    pub(crate) severity: Severity,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Severity {
    Error,
    Warning,
}

impl Diagnostic {
    pub(crate) fn error(
        file: Option<&Path>,
        pointer: impl Into<String>,
        message: impl Into<String>,
    ) -> Diagnostic {
        Diagnostic {
            file: file.map(Path::to_path_buf),
            pointer: pointer.into(),
            site: None,
            step: None,
            message: message.into(),
            severity: Severity::Error,
        }
    }

    /// Whether the config is unusable because of this (warnings never fail a check).
    pub fn is_error(&self) -> bool {
        self.severity == Severity::Error
    }
}

impl std::fmt::Display for Diagnostic {
    /// `<file>:<pointer>: <site>/<step>: <message>`, leaving out the parts that are unknown.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.severity == Severity::Warning {
            f.write_str("warning: ")?;
        }
        if let Some(file) = &self.file {
            write!(f, "{}", file.display())?;
            if !self.pointer.is_empty() {
                write!(f, ":{}", self.pointer)?;
            }
            f.write_str(": ")?;
        } else if !self.pointer.is_empty() {
            write!(f, "{}: ", self.pointer)?;
        }
        match (&self.site, &self.step) {
            (Some(site), Some(step)) => write!(f, "{site}/{step}: ")?,
            (Some(site), None) => write!(f, "{site}: ")?,
            (None, Some(step)) => write!(f, "{step}: ")?,
            (None, None) => {}
        }
        f.write_str(&self.message)
    }
}

impl Plan {
    pub fn site_for(&self, listener: &ListenerKey, host: &[u8]) -> Option<(SiteId, &SitePlan)> {
        let spec = self.listeners.iter().find(|l| l.key == *listener)?;
        let id = spec.hosts.lookup(host)?;
        Some((id, &self.sites[id.0 as usize]))
    }

    pub fn tcp_at(&self, addr: SocketAddr) -> Option<&TcpPlan> {
        self.tcp.iter().find(|plan| plan.listen.contains(&addr))
    }

    pub fn udp_at(&self, addr: SocketAddr) -> Option<(usize, &UdpPlan)> {
        let mut plans = self.udp.iter().enumerate();
        plans.find(|(_, plan)| plan.listen.contains(&addr))
    }

    /// The name of each forward.
    pub fn forwards(&self) -> impl Iterator<Item = &Arc<str>> {
        let tcp = self.tcp.iter().map(|plan| &plan.name);
        tcp.chain(self.udp.iter().map(|plan| &plan.name))
    }
}

#[cfg(test)]
mod tests {
    use super::{CLIENT_FIELDS, Written, client_field, respelled};

    #[test]
    fn every_client_field_is_found_by_its_name_and_no_other_name_is() {
        for (i, name) in CLIENT_FIELDS.iter().enumerate() {
            assert_eq!(client_field(name.as_bytes()), Some(i), "{name}");
        }
        for name in [
            "x-forwarded-for",
            "user-agent",
            "x-real-ipx",
            "forwarde",
            "fastly-client-iq",
            "",
        ] {
            assert_eq!(client_field(name.as_bytes()), None, "{name}");
        }
    }

    #[test]
    fn another_spelling_names_the_field_it_would_be_read_as() {
        for (i, name) in CLIENT_FIELDS.iter().enumerate() {
            if name.contains('-') {
                for byte in ["_", ".", "~"] {
                    let spelt = name.replace('-', byte);
                    assert_eq!(
                        respelled(spelt.as_bytes()),
                        Some(Written::Client(i)),
                        "{spelt}"
                    );
                }
                let one = name.replacen('-', "_", 1);
                assert_eq!(respelled(one.as_bytes()), Some(Written::Client(i)), "{one}");
            }
            assert_eq!(
                respelled(name.as_bytes()),
                None,
                "{name} is the name itself"
            );
        }
        for (spelt, written) in [
            ("x_forwarded_for", Written::ForwardedFor),
            ("x-forwarded_for", Written::ForwardedFor),
            ("x_forwarded_proto", Written::ForwardedProto),
            ("x_forwarded-host", Written::ForwardedHost),
            ("x.forwarded_for", Written::ForwardedFor),
        ] {
            assert_eq!(respelled(spelt.as_bytes()), Some(written), "{spelt}");
        }
        for name in [
            "x-forwarded-for",
            "x_forwarded_fo",
            "x_forwarded_port",
            "x_real_ipx",
            "x_request_id",
            "_",
            "",
            "a_name_longer_than_any_field_a_step_writes",
        ] {
            assert_eq!(respelled(name.as_bytes()), None, "{name}");
        }
    }
}
