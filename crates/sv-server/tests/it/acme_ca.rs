//! An ACME server in this process, as far as the vault needs one. It checks the external account binding, looks at the
//! vault's answer to the challenge on the vault's own port and issues from a test CA.
use aws_lc_rs::{digest, hmac};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use http_body_util::{BodyExt as _, Full};
use hyper::body::{Bytes, Incoming};
use hyper::service::service_fn;
use hyper::{Method, Request, Response};
use hyper_util::rt::TokioIo;
use rcgen::{
    BasicConstraints, CertificateParams, CertificateSigningRequestParams, DnType,
    ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::aws_lc_rs::default_provider;
use rustls::pki_types::{
    CertificateDer, CertificateSigningRequestDer, PrivateKeyDer, ServerName, UnixTime,
};
use rustls::{ClientConfig, DigitallySignedStruct, ServerConfig, SignatureScheme};
use serde_json::{Value, json};
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;
use sv_auth::Clock as _;
use sv_auth::clock::ManualClock;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;
use tokio_rustls::{TlsAcceptor, TlsConnector};

pub const TLS_ALPN: &[u8] = b"acme-tls/1";
const DAY: i64 = 86_400_000;

#[derive(Clone, Copy, Default, PartialEq)]
pub enum Mode {
    #[default]
    Good,
    Refuse,
    CannotValidate,
    Elsewhere,
    MissingName,
    OtherKey,
    Ended,
}

#[derive(Default)]
pub struct State {
    pub mode: Mode,
    /// Keeps the vault waiting inside the challenge, until `go`.
    pub hold: bool,
    pub lifetime_days: i64,
    /// Where the vault is asked for its answer. None: the question waits.
    pub vault: Option<SocketAddr>,
    /// Key id and key of the external account binding that a new account needs.
    pub eab: Option<(String, Vec<u8>)>,
    pub requests: usize,
    pub accounts: usize,
    /// The names of every order.
    pub orders: Vec<Vec<String>>,
    /// The leaf of every certificate that was issued.
    pub issued: Vec<Vec<u8>>,
    thumbprint: String,
    valid: Vec<bool>,
    chain: Option<String>,
}

pub struct Ca {
    pub url: String,
    pub pem: String,
    pub state: Mutex<State>,
    pub reached: Notify,
    pub go: Notify,
    issuer: Issuer<'static, KeyPair>,
    clock: Arc<ManualClock>,
}

/// A certificate of a CA, and what signs with it.
pub fn authority() -> (String, Issuer<'static, KeyPair>) {
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params
        .distinguished_name
        .push(DnType::CommonName, "Test ACME CA");
    let key = KeyPair::generate().unwrap();
    let pem = params.self_signed(&key).unwrap().pem();
    (pem, Issuer::new(params, key))
}

impl Ca {
    pub async fn start(clock: Arc<ManualClock>, vault: SocketAddr) -> Arc<Self> {
        let (pem, issuer) = authority();
        let key = KeyPair::generate().unwrap();
        let mut server = CertificateParams::new(vec!["127.0.0.1".into()]).unwrap();
        server.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let cert = server.signed_by(&key, &issuer).unwrap();
        let tls = ServerConfig::builder_with_provider(Arc::new(default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.der().clone()],
                PrivateKeyDer::try_from(key.serialize_der()).unwrap(),
            )
            .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let ca = Arc::new(Self {
            url: format!("https://{address}/directory"),
            pem,
            state: Mutex::new(State {
                lifetime_days: 90,
                vault: Some(vault),
                ..State::default()
            }),
            reached: Notify::new(),
            go: Notify::new(),
            issuer,
            clock,
        });
        let (served, acceptor) = (ca.clone(), TlsAcceptor::from(Arc::new(tls)));
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let (ca, acceptor) = (served.clone(), acceptor.clone());
                tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let service = service_fn(move |r| {
                        let ca = ca.clone();
                        async move { Ok::<_, Infallible>(ca.answer(r).await) }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(tls), service)
                        .await;
                });
            }
        });
        ca
    }

    pub fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap()
    }
    pub fn orders(&self) -> usize {
        self.state().orders.len()
    }
    pub fn last_issued(&self) -> Vec<u8> {
        self.state().issued.last().unwrap().clone()
    }

    async fn answer(&self, request: Request<Incoming>) -> Response<Full<Bytes>> {
        let path = request.uri().path().to_owned();
        let method = request.method().clone();
        let body = request.into_body().collect().await.unwrap().to_bytes();
        self.state().requests += 1;
        let base = self.url.trim_end_matches("/directory").to_owned();
        let at = |p: String| format!("{base}{p}");
        if method == Method::GET && path == "/directory" {
            let directory = json!({ "newNonce": at("/nonce".into()), "newAccount": at("/account".into()),
                "newOrder": at("/order".into()) });
            return reply(200, None, directory.to_string());
        }
        if path == "/nonce" {
            return reply(200, None, String::new());
        }
        let jws: Value = serde_json::from_slice(&body).unwrap_or_default();
        let part = |v: &Value| -> Value {
            let bytes = B64.decode(v.as_str().unwrap_or_default()).unwrap();
            serde_json::from_slice(&bytes).unwrap_or_default()
        };
        let (header, payload) = (part(&jws["protected"]), part(&jws["payload"]));
        let parts: Vec<&str> = path.trim_start_matches('/').split('/').collect();
        match parts.as_slice() {
            ["account"] => self.account(&header, &payload, at("/account".into())),
            ["account", ..] => reply(200, None, json!({ "status": "valid" }).to_string()),
            ["order"] => self.new_order(&payload, &at),
            ["order", n] => self.order(n.parse().unwrap(), &at),
            ["authz", n, i] => self.authz(n.parse().unwrap(), i.parse().unwrap(), &at),
            ["challenge", n, i] => {
                let (n, i): (usize, usize) = (n.parse().unwrap(), i.parse().unwrap());
                self.challenge(n, i).await;
                let url = at(format!("/challenge/{n}/{i}"));
                let status = json!({ "type": "tls-alpn-01", "url": url, "token": token(n, i), "status": "processing" });
                reply(200, None, status.to_string())
            }
            ["finalize", n] => {
                self.issue(payload["csr"].as_str().unwrap());
                self.order(n.parse().unwrap(), &at)
            }
            ["certificate", _] => reply(200, None, self.state().chain.clone().unwrap()),
            _ => problem(404, "malformed"),
        }
    }

    fn account(&self, header: &Value, payload: &Value, url: String) -> Response<Full<Bytes>> {
        let mut state = self.state();
        if let Some((id, key)) = &state.eab {
            let binding = &payload["externalAccountBinding"];
            let text = |name: &str| binding[name].as_str().unwrap_or_default().to_owned();
            let head: Value =
                serde_json::from_slice(&B64.decode(text("protected")).unwrap_or_default())
                    .unwrap_or_default();
            let signed = format!("{}.{}", text("protected"), text("payload"));
            let key = hmac::Key::new(hmac::HMAC_SHA256, key);
            let tag = B64.decode(text("signature")).unwrap_or_default();
            if head["kid"] != id.as_str() || hmac::verify(&key, signed.as_bytes(), &tag).is_err() {
                return problem(401, "unauthorized");
            }
        }
        let jwk = &header["jwk"];
        let of = |name: &str| jwk[name].as_str().unwrap().to_owned();
        let canonical = format!(
            r#"{{"crv":"{}","kty":"EC","x":"{}","y":"{}"}}"#,
            of("crv"),
            of("x"),
            of("y")
        );
        state.thumbprint = B64.encode(sha256(canonical.as_bytes()));
        state.accounts += 1;
        reply(201, Some(url), json!({ "status": "valid" }).to_string())
    }

    fn new_order(&self, payload: &Value, at: &dyn Fn(String) -> String) -> Response<Full<Bytes>> {
        let names = payload["identifiers"].as_array().unwrap();
        let names: Vec<String> = names
            .iter()
            .map(|n| n["value"].as_str().unwrap().to_owned())
            .collect();
        let n = {
            let mut state = self.state();
            state.valid = vec![false; names.len()];
            state.chain = None;
            state.orders.push(names);
            if state.mode == Mode::Refuse {
                return problem(403, "rejectedIdentifier");
            }
            state.orders.len() - 1
        };
        let mut answer = self.order(n, at);
        *answer.status_mut() = hyper::StatusCode::CREATED;
        let url = at(format!("/order/{n}")).parse().unwrap();
        answer.headers_mut().insert("location", url);
        answer
    }

    fn order(&self, n: usize, at: &dyn Fn(String) -> String) -> Response<Full<Bytes>> {
        let state = self.state();
        let count = state.orders[n].len();
        let elsewhere = state.mode == Mode::Elsewhere;
        let authorizations: Vec<String> = (0..count)
            .map(|i| match elsewhere {
                true => format!("https://192.0.2.9/authz/{n}/{i}"),
                false => at(format!("/authz/{n}/{i}")),
            })
            .collect();
        let status = if state.chain.is_some() {
            "valid"
        } else if state.valid.iter().all(|v| *v) {
            "ready"
        } else if state.mode == Mode::CannotValidate {
            "invalid"
        } else {
            "pending"
        };
        let mut order = json!({ "status": status, "authorizations": authorizations,
            "finalize": at(format!("/finalize/{n}")) });
        if state.chain.is_some() {
            order["certificate"] = json!(at(format!("/certificate/{n}")));
        }
        reply(200, None, order.to_string())
    }

    fn authz(&self, n: usize, i: usize, at: &dyn Fn(String) -> String) -> Response<Full<Bytes>> {
        let state = self.state();
        let url = at(format!("/challenge/{n}/{i}"));
        let authz = json!({ "status": "pending",
            "identifier": { "type": "dns", "value": state.orders[n][i] },
            "challenges": [{ "type": "tls-alpn-01", "url": url, "token": token(n, i), "status": "pending" }] });
        reply(200, None, authz.to_string())
    }

    /// Asks the vault for its answer, as RFC 8737 says.
    async fn challenge(&self, n: usize, i: usize) {
        let vault = loop {
            if let Some(vault) = self.state().vault {
                break vault;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        };
        let (name, thumbprint, mode) = {
            let state = self.state();
            (
                state.orders[n][i].clone(),
                state.thumbprint.clone(),
                state.mode,
            )
        };
        let expected = sha256(format!("{}.{thumbprint}", token(n, i)).as_bytes());
        let seen = probe(vault, &name, &[TLS_ALPN]).await;
        let right = seen.is_some_and(|s| {
            s.alpn == TLS_ALPN && acme_digest(&s.leaf).as_deref() == Some(expected.as_slice())
        });
        self.state().valid[i] = right && mode != Mode::CannotValidate;
        if self.state().hold {
            self.reached.notify_one();
            self.go.notified().await;
        }
    }

    fn issue(&self, csr: &str) {
        let der = CertificateSigningRequestDer::from(B64.decode(csr).unwrap());
        let mut request = CertificateSigningRequestParams::from_der(&der).unwrap();
        let mut state = self.state();
        let now = self.clock.now_ms();
        let time = |ms: i64| rcgen::date_time_ymd(1970, 1, 1) + Duration::from_millis(ms as u64);
        let mut end = now + state.lifetime_days * DAY;
        if state.mode == Mode::Ended {
            end = now - 1_000;
        }
        request.params.not_before = time(now - 60_000);
        request.params.not_after = time(end);
        request.params.is_ca = IsCa::NoCa;
        request.params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        if state.mode == Mode::MissingName {
            request.params.subject_alt_names.truncate(1);
        }
        let cert = if state.mode == Mode::OtherKey {
            let other = KeyPair::generate().unwrap();
            request.params.signed_by(&other, &self.issuer).unwrap()
        } else {
            request.signed_by(&self.issuer).unwrap()
        };
        state.issued.push(cert.der().to_vec());
        state.chain = Some(format!("{}{}", cert.pem(), self.pem));
    }
}

fn token(n: usize, i: usize) -> String {
    format!("token-{n}-{i}-of-the-test-server")
}

fn sha256(data: &[u8]) -> Vec<u8> {
    digest::digest(&digest::SHA256, data).as_ref().to_vec()
}

fn reply(status: u16, location: Option<String>, body: String) -> Response<Full<Bytes>> {
    let mut r = Response::builder()
        .status(status)
        .header("replay-nonce", "bm9uY2U");
    if let Some(location) = location {
        r = r.header("location", location);
    }
    r.body(Full::new(Bytes::from(body))).unwrap()
}

fn problem(status: u16, kind: &str) -> Response<Full<Bytes>> {
    let body = json!({ "type": format!("urn:ietf:params:acme:error:{kind}"), "status": status,
        "detail": "words of the server that the vault does not repeat" });
    reply(status, None, body.to_string())
}

/// What a server shows to a client that trusts anything.
pub struct Seen {
    pub alpn: Vec<u8>,
    pub leaf: Vec<u8>,
}

/// None: no TLS connection came to be.
pub async fn probe(to: SocketAddr, name: &str, alpn: &[&[u8]]) -> Option<Seen> {
    let mut config = ClientConfig::builder_with_provider(Arc::new(default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Any))
        .with_no_client_auth();
    config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    let tcp = TcpStream::connect(to).await.ok()?;
    let name = ServerName::try_from(name.to_owned()).ok()?;
    let tls = TlsConnector::from(Arc::new(config))
        .connect(name, tcp)
        .await
        .ok()?;
    let (_, connection) = tls.get_ref();
    Some(Seen {
        alpn: connection.alpn_protocol().unwrap_or_default().to_vec(),
        leaf: connection.peer_certificates()?.first()?.to_vec(),
    })
}

/// The acmeIdentifier extension of a certificate, without its DER head.
pub fn acme_digest(leaf: &[u8]) -> Option<Vec<u8>> {
    let (_, cert) = x509_parser::parse_x509_certificate(leaf).ok()?;
    let extension = cert
        .extensions()
        .iter()
        .find(|e| e.oid.to_id_string() == "1.3.6.1.5.5.7.1.31")?;
    assert!(extension.critical);
    extension.value.strip_prefix(&[4, 32]).map(<[u8]>::to_vec)
}

/// Trust in the handshake is not what these tests look at.
#[derive(Debug)]
struct Any;

impl ServerCertVerifier for Any {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}
