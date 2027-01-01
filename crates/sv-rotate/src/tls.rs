//! TLS to rotation targets. A target is trusted by its CA or by the fingerprint of its
//! certificate. There is no setting that accepts any certificate, and the public CAs of the
//! operating system are not used.
use crate::driver::{CertificateInfo, DriverError, Presented, Target, is_invisible};
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms, aws_lc_rs};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName, SubjectPublicKeyInfoDer, UnixTime};
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, Error as TlsError, PeerMisbehaved,
    RootCertStore, SignatureScheme, SupportedProtocolVersion,
};
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpStream, lookup_host};
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use x509_parser::extensions::GeneralName;

/// PEM of one or more CA certificates. The host name is checked too.
pub const OPT_CA: &str = "tls_ca_pem";
/// SHA-256 of the server certificate in hex, colons allowed; several with commas. The fingerprint
/// alone decides then: name and dates are not looked at, so it cannot be combined with a CA. For
/// servers with a self-signed certificate. "host:port=FINGERPRINT" counts for that instance only;
/// several fingerprints for several instances need this form.
pub const OPT_FINGERPRINT: &str = "tls_fingerprint_sha256";
/// Name in the certificate when it is not the host name.
pub const OPT_SERVER_NAME: &str = "tls_server_name";
pub const OPTIONS: [&str; 3] = [OPT_CA, OPT_FINGERPRINT, OPT_SERVER_NAME];

/// For every target that does not need an older protocol.
pub const VERSIONS: &[&SupportedProtocolVersion] =
    &[&rustls::version::TLS13, &rustls::version::TLS12];

pub struct TlsTrust {
    config: Arc<ClientConfig>,
    name: ServerName<'static>,
}

impl TlsTrust {
    pub fn new(
        target: &Target,
        versions: &[&'static SupportedProtocolVersion],
    ) -> Result<Self, DriverError> {
        let provider = Arc::new(aws_lc_rs::default_provider());
        let both = [OPT_CA, OPT_SERVER_NAME]
            .iter()
            .any(|o| target.option(o).is_some());
        if both && target.option(OPT_FINGERPRINT).is_some() {
            return Err(DriverError::config(
                "a pinned fingerprint does not look at a CA or a server name; set one or the other",
            ));
        }
        let verifier: Arc<dyn ServerCertVerifier> =
            match (target.option(OPT_FINGERPRINT), target.option(OPT_CA)) {
                (Some(pins), _) => Arc::new(Pinned {
                    pins: pins_for(target, pins)?,
                    algorithms: provider.signature_verification_algorithms,
                }),
                (None, Some(pem)) => WebPkiServerVerifier::builder_with_provider(
                    Arc::new(parse_roots(pem)?),
                    provider.clone(),
                )
                .build()
                .map_err(|_| DriverError::config("the CA certificate cannot be used"))?,
                (None, None) => {
                    return Err(DriverError::config(
                        "the target needs its CA certificate or the fingerprint of its certificate",
                    ));
                }
            };
        Self::with_verifier(target, versions, provider, verifier)
    }

    fn with_verifier(
        target: &Target,
        versions: &[&'static SupportedProtocolVersion],
        provider: Arc<CryptoProvider>,
        verifier: Arc<dyn ServerCertVerifier>,
    ) -> Result<Self, DriverError> {
        let name = target.option(OPT_SERVER_NAME).unwrap_or(&target.host);
        let name = ServerName::try_from(name.to_owned())
            .map_err(|_| DriverError::config("the TLS server name is not valid"))?;
        let config = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(versions)
            .map_err(|_| DriverError::config("the TLS versions cannot be used"))?
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth();
        Ok(Self {
            config: Arc::new(config),
            name,
        })
    }

    /// For a library that does the handshake itself: the same verifier and the name it checks.
    pub(crate) fn client(&self) -> (Arc<ClientConfig>, ServerName<'static>) {
        (self.config.clone(), self.name.clone())
    }

    /// Nothing secret was sent when this fails.
    pub async fn connect<S>(&self, stream: S) -> Result<TlsStream<S>, DriverError>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        TlsConnector::from(self.config.clone())
            .connect(self.name.clone(), stream)
            .await
            .map_err(|e| handshake_error(&e))
    }
}

pub(crate) fn handshake_error(e: &std::io::Error) -> DriverError {
    let tls = e.get_ref().and_then(|e| e.downcast_ref::<TlsError>());
    match tls {
        Some(TlsError::InvalidCertificate(CertificateError::ApplicationVerificationFailure)) => {
            DriverError::refused(
                "tls_not_trusted",
                "the certificate of the target is not trusted: it does not have the pinned \
                 fingerprint",
            )
        }
        Some(TlsError::InvalidCertificate(c)) => DriverError::refused(
            "tls_not_trusted",
            format!("the certificate of the target is not trusted: {c}"),
        ),
        _ => DriverError::unreachable(format!("TLS failed: {e}")),
    }
}

/// "TLSv1_2 TLS13_AES_256_GCM_SHA384" for the pre-check.
pub fn session_text<S>(stream: &TlsStream<S>) -> String {
    let (_, c) = stream.get_ref();
    match (c.protocol_version(), c.negotiated_cipher_suite()) {
        (Some(v), Some(s)) => format!("{v:?} {:?}", s.suite()),
        _ => "TLS".to_owned(),
    }
}

/// Addresses that lead back to the vault or to nobody.
pub fn leads_back(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(a) => {
            a.is_loopback()
                || a.is_unspecified()
                || a.is_link_local()
                || a.is_multicast()
                || a.is_broadcast()
        }
        IpAddr::V6(a) => {
            a.is_loopback()
                || a.is_unspecified()
                || a.is_multicast()
                || (a.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

/// The name is asked once and the connection goes to an address that was looked at: the next answer for the same
/// name may lead elsewhere.
pub async fn dial(target: &Target, limit: Duration) -> Result<TcpStream, DriverError> {
    let connect = async {
        let host = (target.host.as_str(), target.port);
        let (bad, good): (Vec<SocketAddr>, Vec<SocketAddr>) = lookup_host(host)
            .await?
            .partition(|a| !target.local && leads_back(a.ip()));
        if good.is_empty() && !bad.is_empty() {
            return Ok(None);
        }
        TcpStream::connect(good.as_slice()).await.map(Some)
    };
    match tokio::time::timeout(limit, connect).await {
        Ok(Ok(Some(stream))) => {
            stream.set_nodelay(true).ok();
            Ok(stream)
        }
        Ok(Ok(None)) => Err(DriverError::config(
            "the host name leads back to the vault or to no server",
        )),
        Ok(Err(e)) => Err(DriverError::unreachable(format!("no connection: {e}"))),
        Err(_) => Err(DriverError::unreachable("no connection: time-out")),
    }
}

fn parse_roots(pem: &str) -> Result<RootCertStore, DriverError> {
    let bad = || DriverError::config("the CA certificate is not valid PEM");
    let mut roots = RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(pem.as_bytes()) {
        roots
            .add(cert.map_err(|_| bad())?)
            .map_err(|_| DriverError::config("the CA certificate cannot be used"))?;
    }
    if roots.is_empty() {
        return Err(bad());
    }
    Ok(roots)
}

/// Who the CA certificates of a PEM file say they are, for the person who decides about the file. Every certificate
/// of it is named or at least counted: each one is trusted.
pub fn ca_subjects(pem: &str) -> Option<String> {
    const SHOWN: usize = 5;
    let all: Vec<String> = CertificateDer::pem_slice_iter(pem.as_bytes())
        .map(|c| certificate_info(&c.ok()?).map(|i| i.subject))
        .collect::<Option<_>>()?;
    let more = all.len().saturating_sub(SHOWN);
    let mut out = all.get(..SHOWN).unwrap_or(&all).join("; ");
    if more > 0 {
        out.push_str(&format!("; +{more}"));
    }
    (!all.is_empty()).then_some(out)
}

/// With several instances the certificate of one must not be good for another one. One fingerprint
/// without a name is the same certificate everywhere.
pub fn check_pins(instances: &[Target]) -> Result<(), DriverError> {
    let open = |t: &Target| {
        let pins = t.option(OPT_FINGERPRINT).unwrap_or_default();
        let pins = pins.split([',', '\n']);
        pins.filter(|p| !p.trim().is_empty() && !p.contains('='))
            .count()
    };
    if instances.len() > 1 && instances.iter().any(|t| open(t) > 1) {
        return Err(DriverError::config(
            "several instances have several fingerprints; write host:port=FINGERPRINT for each",
        ));
    }
    Ok(())
}

/// The pins that count for this instance.
fn pins_for(target: &Target, text: &str) -> Result<Vec<[u8; 32]>, DriverError> {
    let mut pins = Vec::new();
    for one in text.split([',', '\n']).map(str::trim) {
        match one.split_once('=') {
            // A mistake in any entry is an error, also in one for another instance.
            Some((name, pin)) => {
                let pin = parse_pins(pin)?;
                let name = name.trim().to_ascii_lowercase();
                if name == target.instance || name == target.host {
                    pins.extend(pin);
                }
            }
            None if one.is_empty() => {}
            None => pins.extend(parse_pins(one)?),
        }
    }
    if pins.is_empty() {
        return Err(DriverError::config(
            "there is no certificate fingerprint for this instance",
        ));
    }
    Ok(pins)
}

fn parse_pins(text: &str) -> Result<Vec<[u8; 32]>, DriverError> {
    let bad = || DriverError::config("the certificate fingerprint must be SHA-256 in hex");
    let mut pins = Vec::new();
    for one in text.split([',', '\n']).map(str::trim) {
        if one.is_empty() {
            continue;
        }
        let digits: Vec<u8> = one
            .chars()
            .filter(|c| !matches!(c, ':' | ' '))
            .map(|c| c.to_digit(16).and_then(|d| u8::try_from(d).ok()))
            .collect::<Option<_>>()
            .ok_or_else(bad)?;
        if digits.len() != 64 {
            return Err(bad());
        }
        let mut pin = [0u8; 32];
        for (byte, pair) in pin.iter_mut().zip(digits.chunks(2)) {
            *byte = pair.iter().fold(0, |a, d| a * 16 + d);
        }
        pins.push(pin);
    }
    if pins.is_empty() {
        return Err(bad());
    }
    Ok(pins)
}

fn sha256(cert: &[u8]) -> [u8; 32] {
    let digest = ::aws_lc_rs::digest::digest(&::aws_lc_rs::digest::SHA256, cert);
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_ref());
    out
}

/// Lower-case hex with colons, as OpenSSL and browsers show it.
pub fn fingerprint(cert: &[u8]) -> String {
    let hex: Vec<String> = sha256(cert).iter().map(|b| format!("{b:02x}")).collect();
    hex.join(":")
}

/// A text of the target for an administrator: no signs that hide or turn anything, and short.
pub(crate) fn plain(text: &str) -> String {
    let clean = text.chars().filter(|c| !is_invisible(*c));
    clean.take(200).collect()
}

fn certificate_info(cert: &[u8]) -> Option<CertificateInfo> {
    let (_, c) = x509_parser::parse_x509_certificate(cert).ok()?;
    let names = c.subject_alternative_name().ok().flatten();
    let names = names.map_or(&[][..], |n| &n.value.general_names);
    let ms = |t: &x509_parser::time::ASN1Time| t.timestamp().saturating_mul(1000);
    Some(CertificateInfo {
        subject: plain(&c.subject().to_string()),
        issuer: plain(&c.issuer().to_string()),
        names: names
            .iter()
            .filter_map(|n| match n {
                GeneralName::DNSName(n) => Some(plain(n)),
                GeneralName::IPAddress(ip) => match ip.len() {
                    4 => <[u8; 4]>::try_from(*ip)
                        .ok()
                        .map(|b| IpAddr::from(b).to_string()),
                    _ => <[u8; 16]>::try_from(*ip)
                        .ok()
                        .map(|b| IpAddr::from(b).to_string()),
                },
                _ => None,
            })
            .take(50)
            .collect(),
        valid_from: ms(&c.validity().not_before),
        valid_until: ms(&c.validity().not_after),
        self_signed: c.subject().as_raw() == c.issuer().as_raw(),
    })
}

/// Accepts exactly the pinned certificates. The handshake signature is still checked, so the
/// server must own the key. Also takes the X.509 v1 certificates that old servers make.
struct Pinned {
    pins: Vec<[u8; 32]>,
    algorithms: WebPkiSupportedAlgorithms,
}
impl fmt::Debug for Pinned {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Pinned")
    }
}

fn public_key(cert: &CertificateDer<'_>) -> Result<SubjectPublicKeyInfoDer<'static>, TlsError> {
    let bad = TlsError::InvalidCertificate(CertificateError::BadEncoding);
    match x509_parser::parse_x509_certificate(cert) {
        Ok((_, c)) => Ok(SubjectPublicKeyInfoDer::from(c.public_key().raw.to_vec())),
        Err(_) => Err(bad),
    }
}

impl ServerCertVerifier for Pinned {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        if self.pins.contains(&sha256(end_entity)) {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(TlsError::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        let spki = public_key(cert)?;
        let bad = || TlsError::InvalidCertificate(CertificateError::BadSignature);
        let key = webpki::RawPublicKeyEntity::try_from(&spki).map_err(|_| bad())?;
        let algorithms = self
            .algorithms
            .mapping
            .iter()
            .find(|(s, _)| *s == dss.scheme)
            .map(|(_, a)| *a)
            .ok_or(PeerMisbehaved::SignedHandshakeWithUnadvertisedSigScheme)?;
        algorithms
            .iter()
            .any(|a| key.verify_signature(*a, message, dss.signature()).is_ok())
            .then(HandshakeSignatureValid::assertion)
            .ok_or_else(bad)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls13_signature_with_raw_key(
            message,
            &public_key(cert)?,
            dss,
            &self.algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

/// Reads the certificate and always ends the handshake, so no session can come out of it.
/// An admin compares the fingerprint with the one on the server before saving it.
#[derive(Debug)]
struct Peek {
    seen: Mutex<Option<(String, Option<CertificateInfo>)>>,
    schemes: Vec<SignatureScheme>,
}
impl ServerCertVerifier for Peek {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        *self.seen.lock().unwrap_or_else(PoisonError::into_inner) =
            Some((fingerprint(end_entity), certificate_info(end_entity)));
        Err(TlsError::General("fingerprint read".into()))
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Err(TlsError::General("fingerprint read".into()))
    }
    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Err(TlsError::General("fingerprint read".into()))
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.schemes.clone()
    }
}

/// The certificate a server shows on this stream. Nothing else is sent.
pub async fn peek<S>(
    target: &Target,
    stream: S,
    versions: &[&'static SupportedProtocolVersion],
) -> Result<Presented, DriverError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let provider = Arc::new(aws_lc_rs::default_provider());
    let peek = Arc::new(Peek {
        seen: Mutex::new(None),
        schemes: provider
            .signature_verification_algorithms
            .supported_schemes(),
    });
    let trust = TlsTrust::with_verifier(target, versions, provider, peek.clone())?;
    let result = trust.connect(stream).await;
    let seen = peek
        .seen
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .take();
    match (seen, result) {
        (Some((fingerprint, certificate)), _) => Ok(Presented {
            instance: target.instance.clone(),
            fingerprint,
            version: None,
            certificate,
        }),
        (None, Err(e)) => Err(e),
        (None, Ok(_)) => Err(DriverError::unreachable("the server showed no certificate")),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    /// Whoever answers at an address chooses these texts, and an administrator reads them.
    #[test]
    fn a_certificate_is_shown_without_hidden_signs() {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut p = rcgen::CertificateParams::new(vec!["db.example.test".to_owned()]).unwrap();
        let name = format!("db\u{202e}\n\u{0}\u{200b}{}", "x".repeat(5000));
        p.distinguished_name.push(rcgen::DnType::CommonName, name);
        p.not_before = rcgen::date_time_ymd(2026, 1, 2);
        p.not_after = rcgen::date_time_ymd(2026, 1, 3);
        let cert = p.self_signed(&key).unwrap();
        let seen = certificate_info(cert.der()).unwrap();
        assert!(seen.subject.starts_with("CN=dbx"), "{:?}", seen.subject);
        assert_eq!(seen.subject.chars().count(), 200);
        assert_eq!(seen.names, ["db.example.test"]);
        assert_eq!(seen.valid_until - seen.valid_from, 86_400_000);
        assert!(seen.self_signed);
        assert!(certificate_info(b"no certificate").is_none());
    }

    /// A second certificate in the file is trusted too, so it may not go unseen.
    #[test]
    fn attack_every_ca_of_a_file_is_named_or_counted() {
        let one = |name: &str| {
            let key = rcgen::KeyPair::generate().unwrap();
            let mut p = rcgen::CertificateParams::new(Vec::new()).unwrap();
            p.distinguished_name = rcgen::DistinguishedName::new();
            p.distinguished_name.push(rcgen::DnType::CommonName, name);
            p.self_signed(&key).unwrap().pem()
        };
        let two = one("Good CA") + &one("Other CA");
        assert_eq!(ca_subjects(&two).unwrap(), "CN=Good CA; CN=Other CA");
        let many: String = (0..7).map(|n| one(&format!("CA {n}"))).collect();
        assert!(ca_subjects(&many).unwrap().ends_with("CN=CA 4; +2"));
        assert!(ca_subjects("no certificate").is_none());
    }

    /// A name says nothing about where it leads: the address counts, and only a test may connect to itself.
    #[tokio::test]
    async fn attack_a_name_that_leads_back_to_the_vault() {
        let open = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let port = open.local_addr().unwrap().port();
        let limit = Duration::from_secs(5);
        for host in ["localhost", "127.0.0.1", "::ffff:127.0.0.1"] {
            let mut target = Target::one(host, port, &std::collections::BTreeMap::new()).unwrap();
            let refused = dial(&target, limit).await.unwrap_err();
            assert_eq!(refused.code, "config", "{host}: {refused:?}");
            target.local = true;
            dial(&target, limit).await.unwrap();
        }
        for host in ["169.254.169.254", "0.0.0.0", "::1", "fe80::1", "224.0.0.1"] {
            let target = Target::one(host, port, &std::collections::BTreeMap::new()).unwrap();
            let refused = dial(&target, Duration::from_millis(300)).await.unwrap_err();
            assert_eq!(refused.code, "config", "{host}: {refused:?}");
        }
    }
}
