//! One order at the ACME server: the account, a challenge for every name, a new key and the certificate.
use super::http::{Client, Trouble};
use super::{ACCOUNT, Job, Reason};
use crate::certificate;
use crate::state::App;
use instant_acme::{
    Account, AccountCredentials, AuthorizationStatus, ChallengeType, Error, ExternalAccountKey,
    Identifier, NewAccount, NewOrder, OrderStatus, RetryPolicy,
};
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, CertificateSigningRequestDer};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;
use sv_types::{CsrRequest, TimeMs};
use zeroize::Zeroizing;

/// More than any real chain has.
const CHAIN: usize = 10;

/// A certificate that passed all checks, with its key.
pub struct Issued {
    pub pem: Zeroizing<String>,
    pub not_before: TimeMs,
    pub not_after: TimeMs,
}

/// The account of this vault at one server. The file holds its private key.
#[derive(Serialize, Deserialize)]
struct Stored {
    directory: String,
    eab_key_id: String,
    email: String,
    credentials: AccountCredentials,
}

/// The kind of problem that a server told, without its words: they are not ours to repeat.
fn kind(problem: Option<&str>) -> String {
    let kind = problem.unwrap_or_default();
    let kind = kind
        .strip_prefix("urn:ietf:params:acme:error:")
        .unwrap_or("");
    let plain = kind.chars().filter(char::is_ascii_alphabetic);
    plain.take(40).collect()
}

fn why(error: Error, refused: &'static str) -> Reason {
    let code = match error {
        Error::Api(p) => {
            return Reason {
                code: refused,
                problem: kind(p.r#type.as_deref()),
            };
        }
        Error::Other(e) => match e.downcast_ref::<Trouble>() {
            Some(Trouble::Unreachable) => "unreachable",
            Some(Trouble::Trust) => "trust",
            Some(Trouble::Elsewhere) => "elsewhere",
            None => "other",
        },
        Error::Timeout(_) => "timeout",
        Error::Unsupported(_) => refused,
        _ => "other",
    };
    Reason::new(code)
}

pub async fn run(app: &Arc<App>, job: &Job) -> Result<Issued, Reason> {
    if let Some(code) = job.blocked {
        return Err(Reason::new(code));
    }
    let account = account(app, job).await?;
    let identifiers: Vec<Identifier> = job
        .names
        .iter()
        .map(|n| match n.parse::<IpAddr>() {
            Ok(ip) => Identifier::Ip(ip),
            Err(_) => Identifier::Dns(n.clone()),
        })
        .collect();
    let mut order = match account.new_order(&NewOrder::new(&identifiers)).await {
        Ok(order) => order,
        Err(e) => {
            let reason = why(e, "refused");
            // The server does not know this account any more: the next attempt makes a new one.
            if reason.problem == "accountDoesNotExist" || reason.problem == "unauthorized" {
                forget_account(app);
            }
            return Err(reason);
        }
    };

    // Held until the server has looked: an order that ends here in any way takes its answers back.
    let mut open = Vec::new();
    let mut authorizations = order.authorizations();
    while let Some(next) = authorizations.next().await {
        let mut authorization = next.map_err(|e| why(e, "refused"))?;
        match authorization.status {
            AuthorizationStatus::Valid => continue,
            AuthorizationStatus::Pending => {}
            _ => return Err(Reason::new("challenge")),
        }
        let mut challenge = authorization
            .challenge(ChallengeType::TlsAlpn01)
            .ok_or_else(|| Reason::new("no_tls_alpn"))?;
        let name = crate::address::tidy(&challenge.identifier().to_string());
        if !job.names.contains(&name) {
            return Err(Reason::new("refused"));
        }
        let digest = challenge.key_authorization().digest();
        let answer = app
            .acme
            .challenges
            .open(app.tls.provider(), &name, digest.as_ref())
            .map_err(|e| {
                tracing::error!(error = %e, "the answer to a challenge cannot be made");
                Reason::new("other")
            })?;
        open.push(answer);
        challenge
            .set_ready()
            .await
            .map_err(|e| why(e, "challenge"))?;
    }

    let patient = RetryPolicy::new()
        .initial_delay(Duration::from_millis(500))
        .backoff(1.5)
        .timeout(Duration::from_secs(90));
    let status = order.poll_ready(&patient).await;
    let status = status.map_err(|e| why(e, "challenge"))?;
    drop(open);
    if status != OrderStatus::Ready {
        let told = order.state().error.as_ref();
        return Err(Reason {
            code: "challenge",
            problem: kind(told.and_then(|p| p.r#type.as_deref())),
        });
    }

    let (csr, key) = new_key(&job.names).await?;
    order
        .finalize_csr(&csr)
        .await
        .map_err(|e| why(e, "refused"))?;
    let chain = order.poll_certificate(&patient).await;
    let chain = chain.map_err(|e| why(e, "refused"))?;
    usable(app, &chain, &key, &job.names).ok_or_else(|| Reason::new("certificate"))
}

async fn account(app: &Arc<App>, job: &Job) -> Result<Account, Reason> {
    let settings = &job.settings;
    let client = Client::new(
        app.tls.provider(),
        &settings.directory_url,
        &settings.ca_pem,
    )
    .map_err(|_| Reason::new("settings"))?;
    let builder = Account::builder_with_http(Box::new(client));
    let file = app.tls.dir().join(ACCOUNT);
    let stored = crate::tls::read_private(&file)
        .ok()
        .and_then(|text| serde_json::from_str::<Stored>(&text).ok())
        .filter(|s| s.directory == settings.directory_url && s.eab_key_id == settings.eab_key_id);
    let contact = format!("mailto:{}", settings.email);
    let contacts: &[&str] = if settings.email.is_empty() {
        &[]
    } else {
        &[contact.as_str()]
    };
    if let Some(mut stored) = stored {
        let again: AccountCredentials = serde_json::to_vec(&stored.credentials)
            .map(Zeroizing::new)
            .and_then(|text| serde_json::from_slice(&text))
            .map_err(|_| Reason::new("files"))?;
        let account = builder.from_credentials(again).await;
        let account = account.map_err(|e| why(e, "account"))?;
        if stored.email != settings.email && account.update_contacts(contacts).await.is_ok() {
            stored.email.clone_from(&settings.email);
            keep(&file, &stored)?;
        }
        return Ok(account);
    }
    let binding = job
        .binding_key
        .as_ref()
        .map(|key| ExternalAccountKey::new(settings.eab_key_id.clone(), key));
    let new = NewAccount {
        contact: contacts,
        terms_of_service_agreed: true,
        only_return_existing: false,
    };
    let (account, credentials) = builder
        .create(&new, settings.directory_url.clone(), binding.as_ref())
        .await
        .map_err(|e| why(e, "account"))?;
    keep(
        &file,
        &Stored {
            directory: settings.directory_url.clone(),
            eab_key_id: settings.eab_key_id.clone(),
            email: settings.email.clone(),
            credentials,
        },
    )?;
    Ok(account)
}

fn keep(file: &std::path::Path, account: &Stored) -> Result<(), Reason> {
    let text = serde_json::to_vec(account).map_err(|_| Reason::new("files"))?;
    crate::tls::write_private(file, &Zeroizing::new(text)).map_err(|e| {
        tracing::error!(kind = %e.kind(), "the ACME account cannot be written");
        Reason::new("files")
    })
}

fn forget_account(app: &App) {
    if let Err(e) = crate::setup::remove(&app.tls.dir().join(ACCOUNT)) {
        tracing::warn!(kind = %e.kind(), "the ACME account stays");
    }
}

/// A key for this certificate only, and the request for it. The same kind as for the company CA.
async fn new_key(
    names: &[String],
) -> Result<(CertificateSigningRequestDer<'static>, Zeroizing<String>), Reason> {
    let first = names.first().filter(|n| n.len() <= 64);
    let input = CsrRequest {
        common_name: first.map_or_else(|| "SR Vault".to_owned(), Clone::clone),
        names: names.to_vec(),
    };
    let made = tokio::task::spawn_blocking(move || certificate::request(&input)).await;
    let (pem, key) = made
        .ok()
        .and_then(Result::ok)
        .ok_or_else(|| Reason::new("other"))?;
    let der = CertificateSigningRequestDer::from_pem_slice(pem.as_bytes())
        .map_err(|_| Reason::new("other"))?;
    Ok((der, key))
}

/// The key is made here. One that came with the answer would be known to the server, and is never used.
fn only_certificates(chain: &str) -> bool {
    let blocks = chain.matches("-----BEGIN ").count();
    blocks == chain.matches("-----BEGIN CERTIFICATE-----").count()
}

/// Only a certificate that browsers will take, for this key and all of these names, replaces the one in use.
fn usable(app: &App, chain: &str, key: &str, names: &[String]) -> Option<Issued> {
    let certs: Vec<CertificateDer<'_>> = CertificateDer::pem_slice_iter(chain.as_bytes())
        .collect::<Result<_, _>>()
        .ok()?;
    if certs.is_empty() || certs.len() > CHAIN || !only_certificates(chain) {
        return None;
    }
    let pem = Zeroizing::new(format!("{}\n{key}", chain.trim_end()));
    crate::tls::load(app.tls.provider(), &pem).ok()?;
    let leaf = crate::tls::parse(&certs[0]).ok()?;
    certificate::check_leaf(&leaf, app.now() / 1000).ok()?;
    let have: Vec<String> = crate::tls::names_of(&leaf)
        .iter()
        .map(|n| crate::address::tidy(n))
        .collect();
    if !names.iter().all(|n| have.contains(n)) {
        return None;
    }
    Some(Issued {
        not_before: leaf.validity().not_before.timestamp() * 1000,
        not_after: leaf.validity().not_after.timestamp() * 1000,
        pem,
    })
}

#[cfg(test)]
mod tests {
    use super::{kind, only_certificates};

    #[test]
    fn an_answer_with_another_block_than_certificates_is_refused() {
        let one = "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n";
        assert!(only_certificates(&one.repeat(3)));
        for kind in ["PRIVATE", "EC PRIVATE", "RSA PRIVATE"] {
            let more = one.replace("CERTIFICATE", &format!("{kind} KEY"));
            assert!(!only_certificates(&format!("{one}{more}")), "{kind}");
            assert!(!only_certificates(&format!("{more}{one}")), "{kind}");
        }
    }

    #[test]
    fn only_the_kind_of_a_problem_is_kept() {
        assert_eq!(
            kind(Some("urn:ietf:params:acme:error:rateLimited")),
            "rateLimited"
        );
        assert_eq!(kind(Some("the password is <hunter2>")), "");
        assert_eq!(kind(None), "");
        let long = format!("urn:ietf:params:acme:error:{}\n<x>", "a".repeat(100));
        assert_eq!(kind(Some(&long)).len(), 40);
    }
}
