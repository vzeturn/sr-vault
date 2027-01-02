//! TLS (SPEC D7 and section 11): an internal CA made at the first start, a server certificate that can be exchanged
//! while the server runs, and the two TLS configurations.
//!
//! The keys are files with mode 0600 on the encrypted data partition: the server has to speak TLS while the vault
//! is still sealed.
use crate::address::Address;
use crate::certificate;
use crate::config::Config;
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
use sv_types::{TlsImport, TlsInfo, VaultAddress};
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
    /// How people reach the server.
    pub address: Address,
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
pub(crate) fn read_private(path: &Path) -> Result<Zeroizing<String>, TlsError> {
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
    /// CA is made again when the names have changed, when it ends soon, or when it is not valid yet.
    pub fn open(config: &Config) -> Result<Self, TlsError> {
        Self::open_at(config, OffsetDateTime::now_utc())
    }

    fn open_at(config: &Config, now: OffsetDateTime) -> Result<Self, TlsError> {
        let dir = config.data_dir.join("tls");
        private_dir(&dir)?;
        let address = Address::open(&dir);
        let (names, sure) = address.wanted(config);
        let names = names.as_slice();
        let provider = Arc::new(aws_lc_rs::default_provider());
        let bundle = dir.join("server.pem");
        if !bundle.exists() {
            write_private(&bundle, issue(&dir, names, now)?.as_bytes())?;
        }
        let first = load(&provider, &read_private(&bundle)?)?;
        let state = Self {
            dir,
            provider,
            current: Arc::new(Current(RwLock::new(Arc::new(first)))),
            address,
            changing: Mutex::new(()),
        };
        if !state.replace_one_from_the_future(names, now)? {
            state.refresh_at(names, sure, now)?;
        }
        Ok(state)
    }

    /// A certificate that was made while the clock of the machine was ahead opens in no browser until the right
    /// time has caught up with it. Only [`Self::open`] looks for this: in the running server a clock that was set
    /// back by mistake must not change the CA that people have installed.
    fn replace_one_from_the_future(
        &self,
        names: &[String],
        now: OffsetDateTime,
    ) -> Result<bool, TlsError> {
        let _one = self.one();
        if !self.info()?.self_issued {
            return Ok(false);
        }
        let ca_ahead = CertificateDer::from_pem_slice(self.ca_pem()?.as_bytes())
            .map_err(|_| TlsError::Wrong("ca.pem"))
            .and_then(|ca| is_ahead(&ca, now))?;
        // The chain holds the CA too: it is a former one when the server was stopped between the two files.
        let mut ahead = ca_ahead;
        for c in &self.current.get().cert {
            ahead |= is_ahead(c, now)?;
        }
        if !ahead {
            return Ok(false);
        }
        if ca_ahead {
            date_ca_anew(&self.dir, now)?;
        }
        self.issue_and_use(names, now)?;
        tracing::warn!("the certificate was not valid yet and was made again");
        Ok(true)
    }

    fn issue_and_use(&self, names: &[String], now: OffsetDateTime) -> Result<(), TlsError> {
        let bundle = issue(&self.dir, names, now)?;
        self.store(&bundle, load(&self.provider, &bundle)?)
    }

    fn bundle(&self) -> PathBuf {
        self.dir.join("server.pem")
    }

    /// The folder of the certificate files. Only this user can open it.
    pub(crate) fn dir(&self) -> &Path {
        &self.dir
    }

    pub(crate) fn provider(&self) -> &Arc<CryptoProvider> {
        &self.provider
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
    pub fn refresh(&self, config: &Config) -> Result<bool, TlsError> {
        let (names, sure) = self.address.wanted(config);
        self.refresh_at(&names, sure, OffsetDateTime::now_utc())
    }

    /// Takes a new address: from the next connection on the certificate of the internal CA holds it. One from outside
    /// stays. `record` writes the audit; if it fails, nothing changes.
    pub fn set_address(
        &self,
        new: VaultAddress,
        config: &Config,
        record: impl FnOnce() -> Result<(), Fail>,
    ) -> Result<TlsInfo, Fail> {
        let _one = self.one();
        record()?;
        self.address.set(new).map_err(crate::dispatch::disk)?;
        if self.info()?.self_issued {
            let (mut names, sure) = self.address.wanted(config);
            if !sure {
                // The machine does not know its own address in this moment, so nothing is taken out.
                let have = self.info()?.names;
                names.extend(
                    have.into_iter()
                        .filter(|n| !names.contains(n))
                        .collect::<Vec<_>>(),
                );
            }
            self.issue_and_use(&names, OffsetDateTime::now_utc())?;
        }
        Ok(self.info()?)
    }

    fn refresh_at(
        &self,
        names: &[String],
        sure: bool,
        now: OffsetDateTime,
    ) -> Result<bool, TlsError> {
        // From the first look to the last write, or an import in between would be lost.
        let _one = self.one();
        let info = self.info()?;
        if !info.self_issued {
            return Ok(false);
        }
        let mut have = info.names;
        let mut want: Vec<String> = names.to_vec();
        if !sure {
            want.extend(have.iter().filter(|n| !names.contains(n)).cloned());
        }
        let whole = want.clone();
        let names = whole.as_slice();
        have.sort();
        want.sort();
        want.dedup();
        let left = info.not_after - now.unix_timestamp() * 1000;
        if have == want && left > RENEW_DAYS * 86_400_000 {
            return Ok(false);
        }
        self.issue_and_use(names, now)?;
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

    /// The certificate chain that the server shows, without any key.
    #[must_use]
    pub fn chain_pem(&self) -> String {
        use base64::Engine as _;
        self.current
            .get()
            .cert
            .iter()
            .map(|der| {
                let text = base64::engine::general_purpose::STANDARD.encode(der);
                let lines: Vec<&str> = text
                    .as_bytes()
                    .chunks(64)
                    .filter_map(|c| std::str::from_utf8(c).ok())
                    .collect();
                format!(
                    "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
                    lines.join("\n")
                )
            })
            .collect()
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
pub(crate) fn load(provider: &CryptoProvider, pem: &str) -> Result<CertifiedKey, TlsError> {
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

fn is_ahead(der: &[u8], now: OffsetDateTime) -> Result<bool, TlsError> {
    Ok(parse(der)?.validity().not_before.timestamp() > now.unix_timestamp())
}

fn ca_certificate(name: &str, key: &KeyPair, now: OffsetDateTime) -> Result<String, TlsError> {
    let mut p = CertificateParams::new(Vec::new())?;
    p.distinguished_name.push(DnType::CommonName, name);
    p.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    // Two certificates of one name must differ in the number, or browsers refuse the second. rcgen would take the
    // number from the key, which stays the same in `date_ca_anew`.
    p.serial_number = Some(uuid::Uuid::new_v4().into_bytes().to_vec().into());
    p.not_before = now - Duration::days(1);
    p.not_after = now + Duration::days(CA_DAYS);
    Ok(p.self_signed(key)?.pem())
}

/// The CA with the dates of now. Name and key stay: who has installed the former one goes on trusting this server.
fn date_ca_anew(dir: &Path, now: OffsetDateTime) -> Result<(), TlsError> {
    let ca_file = dir.join("ca.pem");
    let old = fs::read_to_string(&ca_file)?;
    let old =
        CertificateDer::from_pem_slice(old.as_bytes()).map_err(|_| TlsError::Wrong("ca.pem"))?;
    let old = parse(&old)?;
    let name = old
        .subject()
        .iter_common_name()
        .next()
        .and_then(|n| n.as_str().ok())
        .ok_or(TlsError::Wrong("ca.pem has no name"))?;
    let key = KeyPair::from_pem(&read_private(&dir.join("ca.key"))?)?;
    write_private(&ca_file, ca_certificate(name, &key, now)?.as_bytes())?;
    Ok(())
}

/// A server certificate from the internal CA. Makes the CA when there is none.
fn issue(dir: &Path, names: &[String], now: OffsetDateTime) -> Result<Zeroizing<String>, TlsError> {
    let (ca_file, key_file) = (dir.join("ca.pem"), dir.join("ca.key"));
    if !ca_file.exists() || !key_file.exists() {
        let key = KeyPair::generate()?;
        // The number tells the CAs of two installations apart.
        let mark = uuid::Uuid::new_v4().simple().to_string();
        let cert = ca_certificate(&format!("SR Vault internal CA {}", &mark[..8]), &key, now)?;
        // The key first: a CA certificate without its key is made again.
        write_private(&key_file, Zeroizing::new(key.serialize_pem()).as_bytes())?;
        write_private(&ca_file, cert.as_bytes())?;
    }
    let ca_pem = fs::read_to_string(&ca_file)?;
    let ca_key = KeyPair::from_pem(&read_private(&key_file)?)?;
    let issuer = Issuer::from_ca_cert_pem(&ca_pem, ca_key)?;

    let key = KeyPair::generate()?;
    let mut p = CertificateParams::new(names.to_vec())?;
    let first = names.first().ok_or(TlsError::Wrong("no server name"))?;
    // A common name has at most 64 letters; browsers read only the list of names.
    let first = if first.len() > 64 { "SR Vault" } else { first };
    p.distinguished_name.push(DnType::CommonName, first);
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
