//! The certificate that the vault itself shows: name, chain, expiry. No network.
use crate::checks::{Bench, now_ms, tls};
use crate::facts::{Check, Fact, Fault, Observation};
use rustls::RootCertStore;
use rustls::client::{verify_server_cert_signed_by_trust_anchor, verify_server_name};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::server::ParsedCertificate;
use std::time::Duration;
use x509_parser::prelude::{FromDer, X509Certificate};

const DAY: i64 = 86_400;

struct Findings {
    name: bool,
    trusted: bool,
    self_issued: bool,
    days: i64,
}

fn look(
    chain: &[CertificateDer<'_>],
    name: &str,
    roots: &RootCertStore,
) -> Result<Findings, Fault> {
    let (first, others) = chain.split_first().ok_or(Fault::CaInvalid)?;
    let (_, x509) = X509Certificate::from_der(first).map_err(|_| Fault::CaInvalid)?;
    let parsed = ParsedCertificate::try_from(first).map_err(|_| Fault::CaInvalid)?;
    let (start, end) = (
        x509.validity().not_before.timestamp(),
        x509.validity().not_after.timestamp(),
    );
    let now = now_ms() / 1000;
    // The chain is judged within the dates of the certificate; the expiry is a point of its own.
    let at = u64::try_from(now.min(end - 1).max(start)).unwrap_or(0);
    let algorithms = tls::provider().signature_verification_algorithms.all;
    let chain = verify_server_cert_signed_by_trust_anchor(
        &parsed,
        roots,
        others,
        UnixTime::since_unix_epoch(Duration::from_secs(at)),
        algorithms,
    );
    let name = ServerName::try_from(name).is_ok_and(|n| verify_server_name(&parsed, &n).is_ok());
    Ok(Findings {
        name,
        trusted: chain.is_ok(),
        self_issued: x509.subject().as_raw() == x509.issuer().as_raw(),
        // Not valid yet is as bad as not valid any more.
        days: if now < start {
            -1
        } else {
            (end - now).div_euclid(DAY)
        },
    })
}

pub(crate) fn own(
    b: &Bench,
    chain_pem: &str,
    name: &str,
    ca_pem: Option<&str>,
) -> Vec<Observation> {
    let chain: Result<Vec<_>, _> = CertificateDer::pem_slice_iter(chain_pem.as_bytes()).collect();
    let found = chain.map_err(|_| Fault::CaInvalid).and_then(|chain| {
        // A CA text that cannot be read trusts nothing.
        let roots = ca_pem
            .and_then(|c| tls::roots(c).ok())
            .unwrap_or_else(RootCertStore::empty);
        let found = look(&chain, name, &roots)?;
        Ok((found, chain.first().and_then(|c| tls::describe(c))))
    });
    match found {
        Ok((f, cert)) => {
            let mut chain = b.fact(Fact::CertChain {
                trusted: f.trusted,
                self_issued: f.self_issued,
            });
            chain.cert = cert;
            vec![
                chain,
                b.fact(Fact::CertName { matches: f.name }),
                b.fact(Fact::CertExpiry { days: f.days }),
            ]
        }
        Err(fault) => [Check::CertChain, Check::CertName, Check::CertExpiry]
            .into_iter()
            .map(|c| b.fault(c, fault))
            .collect(),
    }
}
