mod der;
pub(crate) mod http;
mod jws;
mod order;
#[cfg(feature = "internals")]
pub use order::harness;
mod store;

use crate::body::Body;
use crate::config::acme::Challenge;
use crate::exchange::Exchange;
use crate::log::{info, warning};
use crate::msg::{Known, Status};
use crate::pipeline::Response;
use crate::plan::Plan;
use crate::runtime::CoreSnapshot;
use bytes::Bytes;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::ClientHello;
use rustls::sign::CertifiedKey;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime};
use tokio::sync::{Notify, mpsc};

pub(crate) const ALPN: &[u8] = b"acme-tls/1";

const HTTP01_PREFIX: &[u8] = b"/.well-known/acme-challenge/";

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AcmePlan {
    pub names: Box<[Box<str>]>,
    pub email: Box<str>,
    pub directory: http::Url,
    pub challenge: Challenge,
    pub account_key: PathBuf,
    pub cert: PathBuf,
    pub key: PathBuf,
}

impl AcmePlan {
    pub fn answers_http01(&self) -> bool {
        self.challenge == Challenge::Http01
    }
}

#[derive(Debug, Default)]
pub(crate) struct Challenges {
    http01: Mutex<HashMap<Box<str>, Published<Bytes>>>,
    tls_alpn01: Mutex<HashMap<Box<str>, Published<Arc<CertifiedKey>>>>,
}

#[derive(Debug)]
struct Published<T> {
    answer: T,
    asked: Arc<Notify>,
}

impl<T: Clone> Published<T> {
    fn give(&self) -> T {
        self.asked.notify_one();
        self.answer.clone()
    }
}

fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Challenges {
    pub fn tls_alpn(&self, hello: &ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let mut offered = hello.alpn()?;
        if offered.next()? != ALPN || offered.next().is_some() {
            return None;
        }
        let name = hello.server_name()?;
        locked(&self.tls_alpn01).get(name).map(Published::give)
    }

    fn key_authorization(&self, token: &[u8]) -> Option<Bytes> {
        let token = std::str::from_utf8(token).ok()?;
        locked(&self.http01).get(token).map(Published::give)
    }

    fn answer(
        &self,
        kind: Challenge,
        name: &str,
        token: &str,
        key_authorization: &str,
    ) -> Result<Answer<'_>, String> {
        let asked = Arc::new(Notify::new());
        let key = match kind {
            Challenge::Http01 => {
                let answer = Bytes::copy_from_slice(key_authorization.as_bytes());
                let published = Published {
                    answer,
                    asked: asked.clone(),
                };
                locked(&self.http01).insert(token.into(), published);
                AnswerKey::Token(token.into())
            }
            Challenge::TlsAlpn01 => {
                let answer = alpn_certificate(name, key_authorization)?;
                let published = Published {
                    answer,
                    asked: asked.clone(),
                };
                locked(&self.tls_alpn01).insert(name.into(), published);
                AnswerKey::Name(name.into())
            }
        };
        Ok(Answer {
            challenges: self,
            key,
            asked,
        })
    }
}

struct Answer<'a> {
    challenges: &'a Challenges,
    key: AnswerKey,
    asked: Arc<Notify>,
}

impl Answer<'_> {
    async fn asked(&self) {
        self.asked.notified().await;
    }
}

enum AnswerKey {
    Token(Box<str>),
    Name(Box<str>),
}

impl Drop for Answer<'_> {
    fn drop(&mut self) {
        match &self.key {
            AnswerKey::Token(token) => {
                locked(&self.challenges.http01).remove(token);
            }
            AnswerKey::Name(name) => {
                locked(&self.challenges.tls_alpn01).remove(name);
            }
        }
    }
}

fn alpn_certificate(name: &str, key_authorization: &str) -> Result<Arc<CertifiedKey>, String> {
    let fail = |e: &dyn std::fmt::Display| format!("the TLS-ALPN-01 certificate for {name}: {e}");
    let key_pair =
        rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).map_err(|e| fail(&e))?;
    let mut params = rcgen::CertificateParams::new(vec![name.to_owned()]).map_err(|e| fail(&e))?;
    params.distinguished_name = rcgen::DistinguishedName::new();
    let digest =
        aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, key_authorization.as_bytes());
    params.custom_extensions = vec![rcgen::CustomExtension::new_acme_identifier(digest.as_ref())];
    let cert = params.self_signed(&key_pair).map_err(|e| fail(&e))?;
    let key = PrivateKeyDer::Pkcs8(key_pair.serialize_der().into());
    let signing = rustls::crypto::aws_lc_rs::default_provider()
        .key_provider
        .load_private_key(key)
        .map_err(|e| fail(&e))?;
    Ok(Arc::new(CertifiedKey::new(
        vec![cert.der().clone()],
        signing,
    )))
}

pub(crate) fn http01(snap: &CoreSnapshot, ex: &mut Exchange) -> Result<Response, Status> {
    let challenges = snap.acme.as_deref().ok_or(Status::NOT_FOUND)?;
    let token = ex
        .req
        .path()
        .as_bytes()
        .strip_prefix(HTTP01_PREFIX)
        .ok_or(Status::NOT_FOUND)?;
    let body = challenges
        .key_authorization(token)
        .ok_or(Status::NOT_FOUND)?;
    let mut head = ex.response_head(Status::OK);
    head.fields
        .append_known(Known::ContentType, b"application/octet-stream");
    Ok(Response {
        head,
        body: Body::Bytes(body),
        upgrade: None,
        local: true,
        original: None,
    })
}

#[derive(Debug)]
pub(crate) enum Event {
    Issued,
}

pub(crate) struct Manager {
    challenges: Arc<Challenges>,
    tasks: Vec<Task>,
    issued: mpsc::UnboundedSender<()>,
    events: mpsc::UnboundedReceiver<()>,
}

struct Task {
    plan: AcmePlan,
    handle: tokio::task::AbortHandle,
}

impl Drop for Task {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

impl Manager {
    pub fn new() -> Manager {
        let (issued, events) = mpsc::unbounded_channel();
        Manager {
            challenges: Arc::default(),
            tasks: Vec::new(),
            issued,
            events,
        }
    }

    pub fn set_plan(&mut self, plan: &Plan) {
        self.tasks.retain(|t| plan.acme.contains(&t.plan));
        for wanted in plan.acme.iter() {
            if self.tasks.iter().any(|t| t.plan == *wanted) {
                continue;
            }
            let task = tokio::spawn(keep(
                wanted.clone(),
                self.challenges.clone(),
                self.issued.clone(),
            ));
            self.tasks.push(Task {
                plan: wanted.clone(),
                handle: task.abort_handle(),
            });
        }
    }

    pub fn challenges(&self, plan: &Plan) -> Option<Arc<Challenges>> {
        (!plan.acme.is_empty()).then(|| self.challenges.clone())
    }

    pub async fn recv(&mut self) -> Event {
        match self.events.recv().await {
            Some(()) => Event::Issued,
            None => std::future::pending().await,
        }
    }
}

const RECHECK: Duration = Duration::from_secs(3600);
const FIRST_RETRY: Duration = Duration::from_secs(60);
const LAST_RETRY: Duration = Duration::from_secs(6 * 3600);
const LONGEST_RETRY_AFTER: Duration = Duration::from_secs(24 * 3600);

async fn keep(plan: AcmePlan, challenges: Arc<Challenges>, issued: mpsc::UnboundedSender<()>) {
    let http = http::Client::new();
    let jitter = random_unit();
    let name = &plan.names[0];
    let mut failures = 0;
    let mut just_issued = false;
    loop {
        let why = match due(&plan, jitter, SystemTime::now()) {
            Due::At(when) => {
                just_issued = false;
                let wait = when
                    .duration_since(SystemTime::now())
                    .unwrap_or_default()
                    .min(RECHECK);
                tokio::time::sleep(wait).await;
                continue;
            }
            Due::Now(why) => why,
        };
        let result = match just_issued {
            true => Err(order::Failure::from(
                "the certificate the CA issued is already due for renewal".to_owned(),
            )),
            false => {
                info!(
                    "acme: ordering a certificate for {} ({why})",
                    plan.names.join(", ")
                );
                obtain(&http, &plan, &challenges).await
            }
        };
        match result {
            Ok(()) => {
                info!("acme: issued the certificate for {}", plan.names.join(", "));
                failures = 0;
                just_issued = true;
                let _ = issued.send(());
            }
            Err(failure) => {
                just_issued = false;
                failures += 1;
                let delay = backoff(failures, failure.retry_after);
                warning!(
                    "acme: {name}: {}; retrying in {}s",
                    failure.message,
                    delay.as_secs()
                );
                tokio::time::sleep(delay).await;
            }
        }
    }
}

async fn obtain(
    http: &http::Client,
    plan: &AcmePlan,
    challenges: &Challenges,
) -> Result<(), order::Failure> {
    let key = account_key(&plan.account_key)?;
    let issued = order::issue(http, &key, plan, challenges).await?;
    let files = [
        (&*plan.key, issued.key_pem.as_bytes()),
        (&*plan.cert, &issued.chain_pem[..]),
    ];
    store::write_private_all(&files).map_err(|e| {
        format!(
            "writing {} and {}: {e}",
            plan.key.display(),
            plan.cert.display()
        )
    })?;
    Ok(())
}

fn account_key(path: &std::path::Path) -> Result<jws::AccountKey, String> {
    let at = |e: &dyn std::fmt::Display| format!("account key {}: {e}", path.display());
    match store::read(path).map_err(|e| at(&e))? {
        Some(pem) => {
            let der = PrivateKeyDer::from_pem_slice(&pem).map_err(|e| at(&e))?;
            jws::AccountKey::from_pkcs8(der.secret_der()).map_err(|e| at(&e))
        }
        None => {
            let (key, der) = jws::AccountKey::generate()?;
            store::write_private(path, store::pem("PRIVATE KEY", &der).as_bytes())
                .map_err(|e| at(&e))?;
            Ok(key)
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Due {
    Now(&'static str),
    At(SystemTime),
}

fn due(plan: &AcmePlan, jitter: f64, now: SystemTime) -> Due {
    let Some(leaf) = on_disk(plan) else {
        return Due::Now("no usable certificate in the state directory");
    };
    let mut names: Vec<&str> = leaf.names.iter().map(|n| &**n).collect();
    let mut wanted: Vec<&str> = plan.names.iter().map(|n| &**n).collect();
    names.sort_unstable();
    names.dedup();
    wanted.sort_unstable();
    if names != wanted {
        return Due::Now("the certificate names other hosts than the site");
    }
    match renew_at(&leaf, jitter) {
        at if at <= now => Due::Now("renewal"),
        at => Due::At(at),
    }
}

fn on_disk(plan: &AcmePlan) -> Option<der::Leaf> {
    let chain_pem = store::read(&plan.cert).ok()??;
    let key_pem = store::read(&plan.key).ok()??;
    let chain = CertificateDer::pem_slice_iter(&chain_pem)
        .collect::<Result<Vec<_>, _>>()
        .ok()?;
    let leaf = der::leaf(chain.first()?)?;
    let key = PrivateKeyDer::from_pem_slice(&key_pem).ok()?;
    CertifiedKey::from_der(chain, key, &rustls::crypto::aws_lc_rs::default_provider()).ok()?;
    Some(leaf)
}

fn renew_at(leaf: &der::Leaf, jitter: f64) -> SystemTime {
    let lifetime = leaf
        .not_after
        .duration_since(leaf.not_before)
        .unwrap_or_default();
    leaf.not_before + lifetime * 2 / 3 - (lifetime / 30).mul_f64(jitter)
}

fn backoff(failures: u32, retry_after: Option<Duration>) -> Duration {
    let doubled = FIRST_RETRY.saturating_mul(1 << failures.saturating_sub(1).min(16));
    let ours = doubled.min(LAST_RETRY);
    retry_after.map_or(ours, |theirs| theirs.min(LONGEST_RETRY_AFTER).max(ours))
}

fn random_unit() -> f64 {
    use aws_lc_rs::rand::SecureRandom;
    let mut bytes = [0u8; 8];
    let _ = aws_lc_rs::rand::SystemRandom::new().fill(&mut bytes);
    (u64::from_le_bytes(bytes) >> 11) as f64 / (1u64 << 53) as f64
}

#[cfg(test)]
mod tests;
