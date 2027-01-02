//! TLS as the vault really uses it: chain, name and dates are checked against the CA that was entered,
//! and nothing is sent when they are wrong. The certificate is kept, so that a person can see it.
use crate::checks::capped::Full;
use crate::checks::target::Host;
use crate::checks::wire::io_fault;
use crate::checks::{STEP, within};
use crate::facts::{CertSeen, Fault};
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, aws_lc_rs};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, Error, RootCertStore, SignatureScheme,
};
use std::io;
use std::sync::{Arc, Mutex, PoisonError};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use x509_parser::prelude::{FromDer, GeneralName, X509Certificate};

/// The CA certificates that were entered.
pub(crate) fn roots(pem: &str) -> Result<RootCertStore, Fault> {
    let mut roots = RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(pem.as_bytes()) {
        let cert = cert.map_err(|_| Fault::CaInvalid)?;
        roots.add(cert).map_err(|_| Fault::CaInvalid)?;
    }
    if roots.is_empty() {
        return Err(Fault::CaInvalid);
    }
    Ok(roots)
}

pub(crate) fn provider() -> Arc<CryptoProvider> {
    Arc::new(aws_lc_rs::default_provider())
}

/// Text of a certificate for people: no control or direction signs, not longer than a line.
pub(crate) fn clean(text: &str) -> String {
    let hidden = |c: char| {
        c.is_control()
            || matches!(c, '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}')
    };
    let mut out: String = text.chars().filter(|c| !hidden(*c)).take(160).collect();
    if text.chars().count() > 160 {
        out.push_str("...");
    }
    out
}

pub(crate) fn describe(der: &[u8]) -> Option<CertSeen> {
    let (_, cert) = X509Certificate::from_der(der).ok()?;
    let names = cert
        .subject_alternative_name()
        .ok()
        .flatten()
        .map(|san| {
            san.value
                .general_names
                .iter()
                .filter_map(|n| match n {
                    GeneralName::DNSName(n) => Some(clean(n)),
                    GeneralName::IPAddress(b) => ip_text(b),
                    _ => None,
                })
                .take(20)
                .collect()
        })
        .unwrap_or_default();
    let digest = ::aws_lc_rs::digest::digest(&::aws_lc_rs::digest::SHA256, der);
    let hex: Vec<String> = digest.as_ref().iter().map(|b| format!("{b:02x}")).collect();
    Some(CertSeen {
        subject: clean(&cert.subject().to_string()),
        issuer: clean(&cert.issuer().to_string()),
        names,
        not_after: cert.validity().not_after.timestamp().saturating_mul(1000),
        fingerprint_sha256: hex.join(":"),
    })
}

fn ip_text(bytes: &[u8]) -> Option<String> {
    if let Ok(v4) = <[u8; 4]>::try_from(bytes) {
        return Some(std::net::Ipv4Addr::from(v4).to_string());
    }
    let v6 = <[u8; 16]>::try_from(bytes).ok()?;
    Some(std::net::Ipv6Addr::from(v6).to_string())
}

pub(crate) fn certificate_fault(e: &Error) -> Option<Fault> {
    use CertificateError as C;
    let Error::InvalidCertificate(c) = e else {
        return None;
    };
    Some(match c {
        C::Expired | C::ExpiredContext { .. } => Fault::TlsExpired,
        C::NotValidYet | C::NotValidYetContext { .. } => Fault::TlsNotYetValid,
        C::NotValidForName | C::NotValidForNameContext { .. } => Fault::TlsWrongName,
        _ => Fault::TlsNotTrusted,
    })
}

#[derive(Debug, Default)]
struct Shown {
    cert: Option<CertSeen>,
    fault: Option<Fault>,
}

/// Decides like rustls itself and remembers what it saw.
#[derive(Debug)]
struct Recorder {
    /// None: no CA was entered, so nothing is trusted.
    inner: Option<Arc<WebPkiServerVerifier>>,
    provider: Arc<CryptoProvider>,
    shown: Arc<Mutex<Shown>>,
}

impl ServerCertVerifier for Recorder {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let result = match &self.inner {
            Some(v) => v.verify_server_cert(end_entity, intermediates, name, ocsp, now),
            None => Err(CertificateError::UnknownIssuer.into()),
        };
        let mut shown = self.shown.lock().unwrap_or_else(PoisonError::into_inner);
        shown.cert = describe(end_entity);
        shown.fault = result.as_ref().err().and_then(certificate_fault);
        result
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        let algorithms = &self.provider.signature_verification_algorithms;
        rustls::crypto::verify_tls12_signature(message, cert, dss, algorithms)
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        let algorithms = &self.provider.signature_verification_algorithms;
        rustls::crypto::verify_tls13_signature(message, cert, dss, algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

pub(crate) async fn handshake<S>(
    stream: S,
    full: &Full,
    host: &Host,
    roots: Option<RootCertStore>,
) -> (Result<TlsStream<S>, Fault>, Option<CertSeen>)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let shown = Arc::new(Mutex::new(Shown::default()));
    let work = async {
        let (config, name) = client(host, roots, shown.clone())?;
        TlsConnector::from(Arc::new(config))
            .connect(name, stream)
            .await
            .map_err(|e| full.or(handshake_fault(&e)))
    };
    let result = within(STEP, work).await;
    let mut shown = shown.lock().unwrap_or_else(PoisonError::into_inner);
    let result = match shown.fault {
        Some(f) => Err(f),
        None => result,
    };
    (result, shown.cert.take())
}

fn client(
    host: &Host,
    roots: Option<RootCertStore>,
    shown: Arc<Mutex<Shown>>,
) -> Result<(ClientConfig, ServerName<'static>), Fault> {
    let provider = provider();
    let inner = roots
        .map(|r| WebPkiServerVerifier::builder_with_provider(Arc::new(r), provider.clone()).build())
        .transpose()
        .map_err(|_| Fault::CaInvalid)?;
    let recorder = Recorder {
        inner,
        provider: provider.clone(),
        shown,
    };
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|_| Fault::Internal)?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(recorder))
        .with_no_client_auth();
    let name = ServerName::try_from(host.to_string()).map_err(|_| Fault::AddressInvalid)?;
    Ok((config, name))
}

fn handshake_fault(e: &io::Error) -> Fault {
    match e.get_ref().and_then(|e| e.downcast_ref::<Error>()) {
        Some(Error::InvalidMessage(_) | Error::InappropriateMessage { .. }) => Fault::BadAnswer,
        Some(_) => Fault::TlsFailed,
        None => io_fault(e),
    }
}
