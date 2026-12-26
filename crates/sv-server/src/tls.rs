//! TLS (SPEC D7 and section 11): an internal CA made at the first start, a server certificate that can be exchanged
//! while the server runs, and the two TLS configurations.
//!
//! The keys are files with mode 0600 on the encrypted data partition: the server has to speak TLS while the vault
//! is still sealed.
use crate::certificate;
use crate::error::Fail;
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose,
};
use rustls::client::danger::HandshakeSignatureValid;
use rustls::crypto::{CryptoProvider, aws_lc_rs};
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::{DigitallySignedStruct, DistinguishedName, ServerConfig, SignatureScheme};
use std::fs;
use std::io::Write as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock};
use sv_types::{TlsImport, TlsInfo};
use time::{Duration, OffsetDateTime};
use x509_parser::prelude::{FromDer as _, GeneralName, X509Certificate};
use zeroize::Zeroizing;

const CA_DAYS: i64 = 3650;
const LEAF_DAYS: i64 = 397;
/// A certificate of the internal CA is made again this long before its end.
const RENEW_DAYS: i64 = 30;

#[derive(Debug, thiserror::Error)]
pub enum TlsError {
    #[error("certificate file: {0}")]
    Io(#[from] std::io::Error),
    #[error("certificate: {0}")]
    Make(#[from] rcgen::Error),
    #[error("TLS: {0}")]
    Rustls(#[from] rustls::Error),
    #[error("certificate: {0}")]
    Wrong(&'static str),
}

impl From<TlsError> for Fail {
    fn from(e: TlsError) -> Self {
        tracing::error!(error = %e, "the certificate cannot be used");
        match e {
            TlsError::Io(e) => crate::dispatch::disk(e),
            _ => Self::internal(),
        }
    }
}

#[derive(Debug)]
struct Current(RwLock<Arc<CertifiedKey>>);
impl ResolvesServerCert for Current {
    fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.get())
    }
}
impl Current {
    fn get(&self) -> Arc<CertifiedKey> {
        Arc::clone(&self.0.read().unwrap_or_else(PoisonError::into_inner))
    }
}

pub struct TlsState {
    dir: PathBuf,
    provider: Arc<CryptoProvider>,
    current: Arc<Current>,
    /// One change of files at a time.
    changing: Mutex<()>,
}

/// Written to a new file, synced and then renamed: after a crash there is the old or the new content.
pub fn write_private(path: &Path, content: &[u8]) -> std::io::Result<()> {
    let dir = path.parent().unwrap_or(Path::new("."));
    let mut new = tempfile::Builder::new()
        .prefix(".new-")
        .permissions(std::os::unix::fs::PermissionsExt::from_mode(0o600))
        .tempfile_in(dir)?;
    new.write_all(content)?;
    new.as_file().sync_all()?;
    new.persist(path).map_err(|e| e.error)?;
    fs::File::open(dir)?.sync_all()
}

/// Makes a folder that only this user can open.
pub fn private_dir(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt as _;
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
}

/// For files that must stay secret: refuses one that others can read.
fn read_private(path: &Path) -> Result<Zeroizing<String>, TlsError> {
    use std::io::Read as _;
    use std::os::unix::fs::PermissionsExt as _;
    let mut f = fs::OpenOptions::new()
        .read(true)
        .custom_flags(0)
        .open(path)?;
    if f.metadata()?.permissions().mode() & 0o077 != 0 {
        return Err(TlsError::Wrong("a key file is readable for others"));
    }
    let mut text = Zeroizing::new(String::new());
    f.read_to_string(&mut text)?;
    Ok(text)
}

pub(crate) fn names_of(cert: &X509Certificate<'_>) -> Vec<String> {
    let Ok(Some(ext)) = cert.subject_alternative_name() else {
        return Vec::new();
    };
    ext.value
        .general_names
        .iter()
        .filter_map(|n| match n {
            GeneralName::DNSName(d) => Some((*d).to_owned()),
            GeneralName::IPAddress(b) => match b.len() {
                4 => <[u8; 4]>::try_from(*b)
                    .ok()
                    .map(|b| std::net::Ipv4Addr::from(b).to_string()),
                16 => <[u8; 16]>::try_from(*b)
                    .ok()
                    .map(|b| std::net::Ipv6Addr::from(b).to_string()),
                _ => None,
            },
            _ => None,
        })
        .collect()
}

pub(crate) fn parse(der: &[u8]) -> Result<X509Certificate<'_>, TlsError> {
    X509Certificate::from_der(der)
        .map(|(_, c)| c)
        .map_err(|_| TlsError::Wrong("not a certificate"))
}

impl TlsState {
    /// Loads the certificate, or makes the CA and a certificate at the first start. A certificate of the internal
    /// CA is made again when the names have changed or it ends soon.
    pub fn open(data_dir: &Path, names: &[String]) -> Result<Self, TlsError> {
        let dir = data_dir.join("tls");
        private_dir(&dir)?;
        let provider = Arc::new(aws_lc_rs::default_provider());
        let bundle = dir.join("server.pem");
        if !bundle.exists() {
            write_private(&bundle, issue(&dir, names)?.as_bytes())?;
        }
        let first = load(&provider, &read_private(&bundle)?)?;
        let state = Self {
            dir,
            provider,
            current: Arc::new(Current(RwLock::new(Arc::new(first)))),
            changing: Mutex::new(()),
        };
        state.refresh(names)?;
        Ok(state)
    }

    fn bundle(&self) -> PathBuf {
        self.dir.join("server.pem")
    }

    /// Certificate of the internal CA, for the people who install it on their computers.
    pub fn ca_pem(&self) -> std::io::Result<String> {
        fs::read_to_string(self.dir.join("ca.pem"))
    }

    /// The key of a request for a certificate. It waits here for the answer of the CA and never leaves.
    fn request_key(&self) -> PathBuf {
        self.dir.join("request.key")
    }

    pub fn keep_request_key(&self, pem: &str) -> std::io::Result<()> {
        let _one = self.one();
        write_private(&self.request_key(), pem.as_bytes())
    }

    fn one(&self) -> MutexGuard<'_, ()> {
        self.changing.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Exchanges the certificate for one from outside. `record` writes the audit when everything about it is fine; if
    /// it fails, nothing changes.
    pub fn import(
        &self,
        input: &TlsImport,
        record: impl FnOnce(&TlsInfo) -> Result<(), Fail>,
    ) -> Result<TlsInfo, Fail> {
        let _one = self.one();
        let waiting = match read_private(&self.request_key()) {
            Ok(pem) => Some(pem),
            Err(TlsError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(e.into()),
        };
        let waiting = waiting.as_ref().map(|p| p.as_str());
        let bundle = certificate::read(&self.provider, input, waiting)?;
        let new = load(&self.provider, &bundle.pem)?;
        let info = self.describe(&new)?;
        record(&info)?;
        self.store(&bundle.pem, new)?;
        if bundle.of_request
            && let Err(e) = crate::setup::remove(&self.request_key())
        {
            tracing::warn!(kind = %e.kind(), "the key of an answered request stays");
        }
        Ok(info)
    }

    /// Call at the start, when the names change and once a day.
    pub fn refresh(&self, names: &[String]) -> Result<bool, TlsError> {
        // From the first look to the last write, or an import in between would be lost.
        let _one = self.one();
        let info = self.info()?;
        if !info.self_issued {
            return Ok(false);
        }
        let mut have = info.names;
        let mut want: Vec<String> = names.iter().map(|n| n.to_lowercase()).collect();
        have.sort();
        want.sort();
        want.dedup();
        let left = info.not_after - OffsetDateTime::now_utc().unix_timestamp() * 1000;
        if have == want && left > RENEW_DAYS * 86_400_000 {
            return Ok(false);
        }
        let bundle = issue(&self.dir, names)?;
        self.store(&bundle, load(&self.provider, &bundle)?)?;
        Ok(true)
    }

    /// Checks a certificate chain with its key (PEM), stores it and uses it for the next connection. Open
    /// connections go on. A bad one changes nothing.
    pub fn install(&self, pem: &str) -> Result<(), TlsError> {
        let _one = self.one();
        self.store(pem, load(&self.provider, pem)?)
    }

    fn store(&self, pem: &str, new: CertifiedKey) -> Result<(), TlsError> {
        write_private(&self.bundle(), pem.as_bytes())?;
        self.set(new);
        Ok(())
    }

    /// Reads the file again, for a change made by another program (SIGHUP).
    pub fn reload(&self) -> Result<(), TlsError> {
        let _one = self.one();
        self.set(load(&self.provider, &read_private(&self.bundle())?)?);
        Ok(())
    }

    fn set(&self, new: CertifiedKey) {
        *self
            .current
            .0
            .write()
            .unwrap_or_else(PoisonError::into_inner) = Arc::new(new);
    }

    pub fn info(&self) -> Result<TlsInfo, TlsError> {
        self.describe(&self.current.get())
    }

    fn describe(&self, key: &CertifiedKey) -> Result<TlsInfo, TlsError> {
        let der = key.cert.first().ok_or(TlsError::Wrong("empty chain"))?;
        let cert = parse(der)?;
        let own = match self.ca_pem() {
            Ok(pem) => {
                let ca = CertificateDer::from_pem_slice(pem.as_bytes())
                    .map_err(|_| TlsError::Wrong("ca.pem"))?;
                let ca = parse(&ca)?;
                ca.subject() == cert.issuer()
            }
            Err(_) => false,
        };
        Ok(TlsInfo {
            subject: cert.subject().to_string(),
            issuer: cert.issuer().to_string(),
            names: names_of(&cert),
            not_after: cert.validity().not_after.timestamp() * 1000,
            fingerprint_sha256: sv_auth::crypto::sha256_hex(der),
            self_issued: own,
        })
    }

    /// Only TLS 1.3 and 1.2 with ECDHE and AEAD exist in this provider; X25519MLKEM768 is preferred.
    pub fn server_config(&self, client_certificates: bool) -> Result<Arc<ServerConfig>, TlsError> {
        let builder = ServerConfig::builder_with_provider(Arc::clone(&self.provider))
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])?;
        let builder = if client_certificates {
            builder.with_client_cert_verifier(Arc::new(AnyClientKey(Arc::clone(&self.provider))))
        } else {
            builder.with_no_client_auth()
        };
        let mut config = builder.with_cert_resolver(self.current.clone());
        config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        config.ticketer = aws_lc_rs::Ticketer::new()?;
        Ok(Arc::new(config))
    }
}

/// Chain and key in one text. Fails when they do not belong together.
fn load(provider: &CryptoProvider, pem: &str) -> Result<CertifiedKey, TlsError> {
    let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(pem.as_bytes())
        .collect::<Result<_, _>>()
        .map_err(|_| TlsError::Wrong("the certificate is not valid PEM"))?;
    if chain.is_empty() {
        return Err(TlsError::Wrong("no certificate found"));
    }
    let key = PrivateKeyDer::from_pem_slice(pem.as_bytes())
        .map_err(|_| TlsError::Wrong("no private key found"))?;
    for c in &chain {
        parse(c)?;
    }
    Ok(CertifiedKey::from_der(chain, key, provider)?)
}

/// A server certificate from the internal CA. Makes the CA when there is none.
fn issue(dir: &Path, names: &[String]) -> Result<Zeroizing<String>, TlsError> {
    let now = OffsetDateTime::now_utc();
    let (ca_file, key_file) = (dir.join("ca.pem"), dir.join("ca.key"));
    if !ca_file.exists() || !key_file.exists() {
        let key = KeyPair::generate()?;
        let mut p = CertificateParams::new(Vec::new())?;
        // The number tells the CAs of two installations apart.
        let mark = uuid::Uuid::new_v4().simple().to_string();
        p.distinguished_name.push(
            DnType::CommonName,
            format!("SR Vault internal CA {}", &mark[..8]),
        );
        p.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        p.not_before = now - Duration::days(1);
        p.not_after = now + Duration::days(CA_DAYS);
        let cert = p.self_signed(&key)?;
        // The key first: a CA certificate without its key is made again.
        write_private(&key_file, Zeroizing::new(key.serialize_pem()).as_bytes())?;
        write_private(&ca_file, cert.pem().as_bytes())?;
    }
    let ca_pem = fs::read_to_string(&ca_file)?;
    let ca_key = KeyPair::from_pem(&read_private(&key_file)?)?;
    let issuer = Issuer::from_ca_cert_pem(&ca_pem, ca_key)?;

    let mut names: Vec<String> = names.iter().map(|n| n.to_lowercase()).collect();
    names.sort();
    names.dedup();
    let key = KeyPair::generate()?;
    let mut p = CertificateParams::new(names.clone())?;
    let first = names.first().ok_or(TlsError::Wrong("no server name"))?;
    p.distinguished_name
        .push(DnType::CommonName, first.as_str());
    p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    p.use_authority_key_identifier_extension = true;
    p.not_before = now - Duration::days(1);
    p.not_after = now + Duration::days(LEAF_DAYS);
    let cert = p.signed_by(&key, &issuer)?;
    let key = Zeroizing::new(key.serialize_pem());
    Ok(Zeroizing::new(format!("{}{ca_pem}{}", cert.pem(), *key)))
}

/// Accepts every client certificate whose private key the client proves to have. Who it is decides the list of
/// machines, by the fingerprint of the certificate ([`sv_auth::machine::Machines::check_certificate`]).
#[derive(Debug)]
struct AnyClientKey(Arc<CryptoProvider>);

impl ClientCertVerifier for AnyClientKey {
    fn client_auth_mandatory(&self) -> bool {
        false
    }
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }
    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        parse(end_entity)
            .map(|_| ClientCertVerified::assertion())
            .map_err(|_| rustls::CertificateError::BadEncoding.into())
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let algorithms = &self.0.signature_verification_algorithms;
        rustls::crypto::verify_tls12_signature(message, cert, dss, algorithms)
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let algorithms = &self.0.signature_verification_algorithms;
        rustls::crypto::verify_tls13_signature(message, cert, dss, algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use std::os::unix::fs::PermissionsExt as _;

    fn list(n: &[&str]) -> Vec<String> {
        n.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn first_start_makes_a_ca_and_the_next_one_keeps_it() {
        let dir = tempfile::tempdir().unwrap();
        let names = list(&["vault.corp.example", "10.0.0.20", "2001:db8::1"]);
        let a = TlsState::open(dir.path(), &names).unwrap();
        let first = a.info().unwrap();
        assert!(first.self_issued);
        assert_eq!(first.names.len(), 3);
        let b = TlsState::open(dir.path(), &names).unwrap();
        assert_eq!(b.info().unwrap(), first);
        for f in fs::read_dir(dir.path().join("tls")).unwrap() {
            let mode = f.unwrap().metadata().unwrap().permissions().mode();
            assert_eq!(mode & 0o077, 0);
        }
    }

    #[test]
    fn a_new_name_gives_a_new_certificate_of_the_same_ca() {
        let dir = tempfile::tempdir().unwrap();
        let t = TlsState::open(dir.path(), &list(&["one.example"])).unwrap();
        let (ca, old) = (t.ca_pem().unwrap(), t.info().unwrap());
        assert!(!t.refresh(&list(&["ONE.example"])).unwrap());
        assert!(t.refresh(&list(&["two.example", "10.0.0.9"])).unwrap());
        let new = t.info().unwrap();
        assert_ne!(new.fingerprint_sha256, old.fingerprint_sha256);
        assert_eq!(new.issuer, old.issuer);
        assert_eq!(t.ca_pem().unwrap(), ca);
    }

    #[test]
    fn a_bad_certificate_changes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let t = TlsState::open(dir.path(), &list(&["one.example"])).unwrap();
        let before = (t.info().unwrap(), fs::read(t.bundle()).unwrap());
        let other = tempfile::tempdir().unwrap();
        let foreign = TlsState::open(other.path(), &list(&["x.example"])).unwrap();
        let foreign_pem = fs::read_to_string(foreign.bundle()).unwrap();
        let own_pem = fs::read_to_string(t.bundle()).unwrap();
        let cert_only = foreign_pem.split("-----BEGIN PRIVATE").next().unwrap();
        let own_key = &own_pem[own_pem.find("-----BEGIN PRIVATE").unwrap()..];
        for bad in ["", "rubbish", cert_only, &format!("{cert_only}{own_key}")] {
            assert!(t.install(bad).is_err());
        }
        assert_eq!((t.info().unwrap(), fs::read(t.bundle()).unwrap()), before);
        // A foreign certificate with its own key is taken, and is not made again by the daily check.
        t.install(&foreign_pem).unwrap();
        assert!(!t.info().unwrap().self_issued);
        assert!(!t.refresh(&list(&["one.example"])).unwrap());
    }

    #[test]
    fn a_key_file_that_others_can_read_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let names = list(&["one.example"]);
        let t = TlsState::open(dir.path(), &names).unwrap();
        fs::set_permissions(t.bundle(), fs::Permissions::from_mode(0o644)).unwrap();
        assert!(t.reload().is_err());
        assert!(TlsState::open(dir.path(), &names).is_err());
    }
}
