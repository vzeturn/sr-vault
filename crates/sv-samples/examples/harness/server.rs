//! The vault as the samples see it: sign-in and read over REST, GetSecretValue for AWS clients, with TLS from its own CA.
//! The shapes are those of sv-server. Beside it a system that wants an API key or a client certificate, and two
//! addresses for the tests to rotate a secret or to break it.
use crate::cases::{Case, Trap, Values, random};
use crate::databases::Databases;
use crate::pki::{Pair, Pki};
use crate::{Result, say, sigv4};
use axum::body::Bytes;
use axum::extract::{Extension, State as Shared};
use axum::http::{HeaderMap, Method, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use hyper_util::rt::TokioIo;
use hyper_util::service::TowerToHyperService;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert, WebPkiClientVerifier};
use rustls::sign::CertifiedKey;
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

pub const PORT: u16 = 8443;
/// The names of this server in the test network. Only the first is right.
pub const NAMES: [&str; 3] = ["vault.test", "stranger.test", "wrongname.test"];
pub const ROLE_ID: &str = "made-up-role";
/// Needs to be escaped in JSON.
pub const SECRET_ID: &str = r#"made"up\secret'id$"#;
pub const KEY_ID: &str = "made-up-key-id";
pub const KEY: &str = "made/up+key/made/up+key/made/up+key/made";

struct Entry {
    case: Arc<Case>,
    current: usize,
    /// The version that the other system accepts. None: a key that the vault does not know.
    accepted: Option<usize>,
    reads: usize,
}

pub struct State {
    /// By the name of the secret.
    entries: Mutex<HashMap<String, Entry>>,
    tokens: Mutex<HashSet<String>>,
    strangers: AtomicUsize,
    databases: Arc<Databases>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl State {
    pub fn new(cases: &[Arc<Case>], databases: Arc<Databases>) -> Self {
        let entry = |c: &Arc<Case>| Entry {
            case: c.clone(),
            current: 0,
            accepted: Some(0),
            reads: 0,
        };
        Self {
            entries: Mutex::new(cases.iter().map(|c| (c.name.clone(), entry(c))).collect()),
            tokens: Mutex::default(),
            strangers: AtomicUsize::new(0),
            databases,
        }
    }
    pub fn reads(&self, c: &Case) -> usize {
        lock(&self.entries).get(&c.name).map_or(0, |e| e.reads)
    }
    /// Requests of clients that did not check the certificate.
    pub fn requests_to_strangers(&self) -> usize {
        self.strangers.load(SeqCst)
    }
    fn read(&self, name: &str) -> Result<(String, usize, Values), StatusCode> {
        let mut all = lock(&self.entries);
        let e = all.get_mut(name).ok_or(StatusCode::NOT_FOUND)?;
        e.reads += 1;
        if e.case.trap == Some(Trap::Denied) {
            return Err(StatusCode::FORBIDDEN);
        }
        Ok((
            name.to_owned(),
            e.current + 1,
            e.case.values[e.current].clone(),
        ))
    }
    fn accepted(&self, key: &str) -> Option<(usize, Values)> {
        let all = lock(&self.entries);
        let e = all.values().find(|e| e.case.key() == key)?;
        e.accepted.map(|v| (v + 1, e.case.values[v].clone()))
    }
    async fn control(&self, what: &str, key: &str) -> Result<()> {
        let case = lock(&self.entries)
            .values()
            .find(|e| e.case.key() == key)
            .map(|e| e.case.clone());
        let case = case.ok_or("no such case")?;
        let version = if what == "rotate" { 1 } else { 2 };
        self.databases
            .change(&case, &case.passwords[version])
            .await?;
        if let Some(e) = lock(&self.entries).get_mut(&case.name) {
            e.accepted = (what == "rotate").then_some(1);
            if what == "rotate" {
                e.current = 1;
            }
        }
        Ok(())
    }
}

/// The certificate of the client, in DER.
#[derive(Clone)]
struct Peer(Option<Vec<u8>>);

fn fail(status: StatusCode, code: &str) -> Response {
    (
        status,
        Json(json!({ "code": code, "message": "made up", "request_id": "0" })),
    )
        .into_response()
}

async fn handle(
    Shared(s): Shared<Arc<State>>,
    Extension(peer): Extension<Peer>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let text = |h: &str| {
        headers
            .get(h)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_owned()
    };
    if !text("host").starts_with("vault.test") {
        s.strangers.fetch_add(1, SeqCst);
        return fail(StatusCode::MISDIRECTED_REQUEST, "misdirected");
    }
    let path = uri.path();
    if method == Method::POST && path == "/" {
        return aws(&s, &headers, &body);
    }
    if method == Method::POST && path == "/api/v1/auth/machine" {
        let given: Value = serde_json::from_slice(&body).unwrap_or_default();
        if given != json!({ "role_id": ROLE_ID, "secret_id": SECRET_ID })
            || !text("content-type").starts_with("application/json")
        {
            return fail(StatusCode::UNAUTHORIZED, "unauthorized");
        }
        let Ok(token) = random() else {
            return fail(StatusCode::INTERNAL_SERVER_ERROR, "internal");
        };
        lock(&s.tokens).insert(token.clone());
        return Json(json!({ "token": token, "expires_at": 4_102_444_800_000_u64 }))
            .into_response();
    }
    if let (&Method::GET, Some(name)) = (&method, path.strip_prefix("/api/v1/app/secrets/")) {
        let token = text("authorization");
        if !token
            .strip_prefix("Bearer ")
            .is_some_and(|t| lock(&s.tokens).contains(t))
        {
            return fail(StatusCode::UNAUTHORIZED, "unauthorized");
        }
        return match decode(name)
            .ok_or(StatusCode::BAD_REQUEST)
            .and_then(|n| s.read(&n))
        {
            Ok((name, version, values)) => {
                Json(json!({ "name": name, "version": version, "values": values })).into_response()
            }
            Err(status) => fail(status, "refused"),
        };
    }
    if let Some(key) = path.strip_prefix("/demo/api/") {
        return match s.accepted(key) {
            Some((v, values)) if values.get("api_key") == Some(&text("x-api-key")) => {
                format!("hello {v}").into_response()
            }
            _ => fail(StatusCode::UNAUTHORIZED, "unauthorized"),
        };
    }
    if let Some(key) = path.strip_prefix("/demo/cert/") {
        let given = peer.0.unwrap_or_default();
        let is = |v: usize| {
            let name = format!("demo-client-{v}");
            given
                .windows(name.len())
                .any(|w| w == name.as_bytes())
                .then_some(name)
        };
        return match s.accepted(key).and_then(|(v, _)| is(v)) {
            Some(name) => name.into_response(),
            None => fail(StatusCode::UNAUTHORIZED, "unauthorized"),
        };
    }
    for what in ["rotate", "break"] {
        if let Some(key) = path.strip_prefix(&format!("/control/{what}/")) {
            return match s.control(what, key).await {
                Ok(()) => StatusCode::NO_CONTENT.into_response(),
                Err(e) => {
                    say(&format!("{what} {key}: {e}"));
                    fail(StatusCode::INTERNAL_SERVER_ERROR, "internal")
                }
            };
        }
    }
    fail(StatusCode::NOT_FOUND, "not_found")
}

/// The answers of sv-server: a value with one field "SecretString" is the text itself, any other an object.
fn aws(s: &State, headers: &HeaderMap, body: &[u8]) -> Response {
    let refuse = |kind: &str| {
        let type_ = [(header::CONTENT_TYPE, "application/x-amz-json-1.1")];
        let text = json!({ "__type": kind, "Message": "made up" }).to_string();
        (StatusCode::BAD_REQUEST, type_, text).into_response()
    };
    if !sigv4::valid(headers, body, KEY_ID, KEY) {
        return refuse("InvalidSignatureException");
    }
    let target = headers.get("x-amz-target").and_then(|v| v.to_str().ok());
    let input: Value = serde_json::from_slice(body).unwrap_or_default();
    let (Some("secretsmanager.GetSecretValue"), Some(name)) = (target, input["SecretId"].as_str())
    else {
        return refuse("InvalidParameterException");
    };
    match s.read(name) {
        Ok((name, version, values)) => {
            let text = match values.get("SecretString") {
                Some(t) if values.len() == 1 => t.clone(),
                _ => json!(values).to_string(),
            };
            let answer = json!({
                "ARN": "arn:aws:secretsmanager:us-east-1:000000000000:secret:made-up", "Name": name, "SecretString": text,
                "VersionId": format!("00000000-0000-0000-0000-00000000000{version}"), "VersionStages": ["AWSCURRENT"],
                "CreatedDate": 1_782_864_000.0
            });
            (
                [(header::CONTENT_TYPE, "application/x-amz-json-1.1")],
                answer.to_string(),
            )
                .into_response()
        }
        Err(StatusCode::FORBIDDEN) => refuse("AccessDeniedException"),
        Err(_) => refuse("ResourceNotFoundException"),
    }
}

/// %XX in an address.
fn decode(text: &str) -> Option<String> {
    let mut out = Vec::new();
    let mut rest = text.as_bytes();
    while let Some((&b, tail)) = rest.split_first() {
        rest = tail;
        if b == b'%' {
            out.push(u8::from_str_radix(std::str::from_utf8(tail.get(..2)?).ok()?, 16).ok()?);
            rest = tail.get(2..)?;
        } else {
            out.push(b);
        }
    }
    String::from_utf8(out).ok()
}

#[derive(Debug)]
struct ByName {
    vault: Arc<CertifiedKey>,
    stranger: Arc<CertifiedKey>,
}
impl ResolvesServerCert for ByName {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(match hello.server_name() {
            Some("stranger.test") => self.stranger.clone(),
            _ => self.vault.clone(),
        })
    }
}

fn certified(p: &Pair) -> Result<Arc<CertifiedKey>> {
    let chain =
        CertificateDer::pem_slice_iter(p.certificate.as_bytes()).collect::<Result<_, _>>()?;
    let key = PrivateKeyDer::from_pem_slice(p.key.as_bytes())?;
    let key = rustls::crypto::aws_lc_rs::sign::any_supported_type(&key)?;
    Ok(Arc::new(CertifiedKey::new(chain, key)))
}

pub async fn start(pki: &Pki, state: Arc<State>) -> Result<()> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from_pem_slice(pki.ca.as_bytes())?)?;
    let clients = WebPkiClientVerifier::builder_with_provider(roots.into(), provider.clone())
        .allow_unauthenticated()
        .build()?;
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_client_cert_verifier(clients)
        .with_cert_resolver(Arc::new(ByName {
            vault: certified(&pki.vault)?,
            stranger: certified(&pki.stranger)?,
        }));
    let tls = TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind(("0.0.0.0", PORT)).await?;
    // The revocation list of the CA is public, and the clients of all systems ask for it without TLS.
    let list = pki.revocations.clone();
    let lists = Router::new().route("/ca.crl", get(async move || list));
    let plain = TcpListener::bind(("0.0.0.0", 80)).await?;
    tokio::spawn(async move { axum::serve(plain, lists).await });
    let routes = Router::new().fallback(handle).with_state(state);
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let (tls, routes) = (tls.clone(), routes.clone());
            tokio::spawn(async move {
                // Clients that do not trust the certificate stop here.
                let Ok(stream) = tls.accept(tcp).await else {
                    return;
                };
                let peer = stream
                    .get_ref()
                    .1
                    .peer_certificates()
                    .and_then(|c| c.first())
                    .map(|c| c.to_vec());
                let service = TowerToHyperService::new(routes.layer(Extension(Peer(peer))));
                let served = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service);
                // A client may close the connection at any time.
                drop(served.await);
            });
        }
    });
    Ok(())
}
