//! Sign-in with a signed token: the key list of the issuer is pasted in the settings of the machine, or read from
//! its HTTPS address with the CA that was pasted beside it (ADR 0008). Nothing else is believed, and no other
//! address is asked: a redirect is an error.

use crate::setup::wait;
use crate::syslog;
use http_body_util::{BodyExt as _, Empty, Limited};
use hyper::body::Bytes;
use hyper_util::rt::TokioIo;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use sv_auth::clock::Clock;
use sv_auth::machine::{Keys, MAX_JWKS_BYTES, MachineIdentity, Machines, token_key_id};
use sv_auth::{AuthError, Refusal};
use sv_types::admin::JwtTrust;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::pki_types::ServerName;

/// A list that is older is read again before it is used.
const FRESH_MS: i64 = 60 * 60_000;
/// The address is asked at most once in this time, so nobody can make the vault call it over and over.
const AGAIN_MS: i64 = 60_000;
/// For the whole of one reading.
const LIMIT: Duration = Duration::from_secs(5);

#[derive(Default)]
struct Held {
    /// Address and CA the rest belongs to.
    from: (String, String),
    keys: Option<(Arc<Keys>, i64)>,
    asked: Option<i64>,
}

#[derive(Default)]
pub(crate) struct IssuerKeys(Mutex<HashMap<String, Arc<Mutex<Held>>>>);

impl IssuerKeys {
    /// Every refusal looks the same to the caller; the reason goes to the audit.
    pub(crate) fn sign_in(
        &self,
        machines: &Machines,
        clock: &dyn Clock,
        by: (&str, &str),
        token: &str,
        ip: IpAddr,
    ) -> Result<MachineIdentity, AuthError> {
        let (id, trust) = machines.token_trust(by.0, by.1, ip)?;
        let keys = if trust.jwks_url.is_empty() {
            Arc::new(Keys::read(&trust.jwks)?)
        } else {
            self.fetched(&id, &trust, &token_key_id(token)?, clock.now_ms())?
        };
        machines.check_token(&id, &trust, &keys, token, ip)
    }

    fn entry(&self, machine: &str) -> Arc<Mutex<Held>> {
        let mut all = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        Arc::clone(all.entry(machine.to_owned()).or_default())
    }

    fn fetched(
        &self,
        machine: &str,
        trust: &JwtTrust,
        kid: &str,
        now: i64,
    ) -> Result<Arc<Keys>, AuthError> {
        let entry = self.entry(machine);
        // Held during the reading: a second sign-in of this machine waits for the same list.
        let mut held = entry.lock().unwrap_or_else(PoisonError::into_inner);
        let from = (trust.jwks_url.clone(), trust.ca.clone());
        if held.from != from {
            *held = Held {
                from,
                ..Held::default()
            };
        }
        let fresh = |held: &Held| {
            held.keys
                .as_ref()
                .filter(|(_, at)| now.saturating_sub(*at) < FRESH_MS)
                .map(|(keys, _)| Arc::clone(keys))
        };
        if let Some(keys) = fresh(&held).filter(|k| k.has(kid)) {
            return Ok(keys);
        }
        if held.asked.is_none_or(|t| now.saturating_sub(t) >= AGAIN_MS) {
            held.asked = Some(now);
            match wait(read(&trust.jwks_url, &trust.ca)) {
                Ok(keys) => held.keys = Some((Arc::new(keys), now)),
                // The address is not secret, and nothing of the token is in it.
                Err(why) => tracing::warn!(machine, why, "the keys of an issuer could not be read"),
            }
        }
        fresh(&held).ok_or_else(|| Refusal::TokenKeysUnavailable.into())
    }
}

async fn read(address: &str, ca: &str) -> Result<Keys, &'static str> {
    let text = tokio::time::timeout(LIMIT, get(address, ca))
        .await
        .map_err(|_| "too slow")??;
    Keys::read(&text).map_err(|_| "no usable key list")
}

/// One GET over TLS that trusts only the pasted CA. No redirect is followed.
async fn get(address: &str, ca: &str) -> Result<String, &'static str> {
    let address = url::Url::parse(address).map_err(|_| "address")?;
    if address.scheme() != "https" {
        return Err("address");
    }
    let host = address.host_str().ok_or("address")?;
    let bare = host.trim_matches(['[', ']']);
    let port = address.port_or_known_default().ok_or("address")?;
    let name = ServerName::try_from(bare.to_owned()).map_err(|_| "address")?;
    let config = syslog::tls(ca).ok_or("CA certificate")?;
    let tcp = TcpStream::connect((bare, port))
        .await
        .map_err(|_| "no connection")?;
    let stream = TlsConnector::from(config)
        .connect(name, tcp)
        .await
        .map_err(|_| "TLS")?;
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .map_err(|_| "HTTP")?;
    let path = &address[url::Position::BeforePath..url::Position::AfterQuery];
    let request = hyper::Request::get(path)
        .header("host", format!("{host}:{port}"))
        .header("accept", "application/json")
        .header("user-agent", "sr-vault")
        .body(Empty::<Bytes>::new())
        .map_err(|_| "address")?;
    let answer = async {
        let response = sender.send_request(request).await.map_err(|_| "HTTP")?;
        if response.status() != hyper::StatusCode::OK {
            return Err("not the answer 200");
        }
        let body = Limited::new(response.into_body(), MAX_JWKS_BYTES)
            .collect()
            .await
            .map_err(|_| "too long")?;
        String::from_utf8(body.to_bytes().to_vec()).map_err(|_| "no text")
    };
    let drive = async {
        let _ = connection.await;
        // The answer may still be on its way out of the buffer: the reader decides.
        std::future::pending::<()>().await;
    };
    tokio::select! {
        result = answer => result,
        () = drive => Err("HTTP"),
    }
}

#[cfg(test)]
mod tests;
