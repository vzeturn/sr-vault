//! Certificates and SSH keys, new for each run.
use crate::Result;
use rcgen::{
    BasicConstraints, CertificateParams, CertificateRevocationListParams, CertifiedIssuer,
    CrlDistributionPoint, DnType, ExtendedKeyUsagePurpose, IsCa, KeyIdMethod, KeyPair,
    KeyUsagePurpose, PKCS_RSA_SHA256, RsaKeySize, SerialNumber,
};
use std::fs;
use std::path::Path;
use std::process::Command;

pub struct Pair {
    pub certificate: String,
    pub key: String,
}

pub struct Ssh {
    pub private_key: String,
    /// The key itself in Base64, as in authorized_keys.
    pub public: String,
}

pub struct Pki {
    pub ca: String,
    pub vault: Pair,
    /// Has the right name, but nobody trusts who signed it.
    pub stranger: Pair,
    pub clients: [Pair; 2],
    pub ssh: [Ssh; 2],
    /// The empty revocation list of our CA, at [`REVOCATIONS`].
    pub revocations: Vec<u8>,
}

/// Where a certificate says that the list is.
pub const REVOCATIONS: &str = "http://vault.test/ca.crl";

type Ca = CertifiedIssuer<'static, KeyPair>;

/// RSA: SQL Server and .NET Framework take it everywhere.
fn key() -> Result<KeyPair> {
    Ok(KeyPair::generate_rsa_for(
        &PKCS_RSA_SHA256,
        RsaKeySize::_2048,
    )?)
}

fn ca(name: &str) -> Result<Ca> {
    let mut p = CertificateParams::default();
    p.distinguished_name.push(DnType::CommonName, name);
    p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    Ok(CertifiedIssuer::self_signed(p, key()?)?)
}

fn issue(ca: &Ca, name: &str, usage: ExtendedKeyUsagePurpose, list: bool) -> Result<Pair> {
    let mut p = CertificateParams::new(vec![name.to_owned()])?;
    if list {
        p.crl_distribution_points = vec![CrlDistributionPoint {
            uris: vec![REVOCATIONS.to_owned()],
        }];
    }
    p.distinguished_name.push(DnType::CommonName, name);
    p.key_usages = vec![
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::KeyEncipherment,
    ];
    p.extended_key_usages = vec![usage];
    p.use_authority_key_identifier_extension = true;
    // rcgen lets a certificate last from 1975 to 4096; some clients refuse that.
    p.not_before = rcgen::date_time_ymd(2026, 1, 1);
    p.not_after = rcgen::date_time_ymd(2036, 1, 1);
    let key = key()?;
    let made = p.signed_by(&key, ca)?;
    Ok(Pair {
        certificate: made.pem(),
        key: key.serialize_pem(),
    })
}

fn revocations(ca: &Ca) -> Result<Vec<u8>> {
    let list = CertificateRevocationListParams {
        this_update: rcgen::date_time_ymd(2026, 1, 1),
        next_update: rcgen::date_time_ymd(2036, 1, 1),
        crl_number: SerialNumber::from(1),
        issuing_distribution_point: None,
        revoked_certs: Vec::new(),
        key_identifier_method: KeyIdMethod::Sha256,
    };
    Ok(list.signed_by(ca)?.der().to_vec())
}

fn ssh(dir: &Path, name: &str) -> Result<Ssh> {
    let file = dir.join(name);
    let made = Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-C", "made up", "-f"])
        .arg(&file)
        .status()?;
    if !made.success() {
        return Err("ssh-keygen failed".into());
    }
    let public = fs::read_to_string(file.with_extension("pub"))?;
    let public = public.split(' ').nth(1).ok_or("no public key")?.to_owned();
    Ok(Ssh {
        private_key: fs::read_to_string(file)?,
        public,
    })
}

impl Pki {
    /// `list`: the certificates of the databases name a revocation list.
    pub fn new(dir: &Path, list: bool) -> Result<Self> {
        if dir.exists() {
            fs::remove_dir_all(dir)?;
        }
        fs::create_dir_all(dir)?;
        let server = ExtendedKeyUsagePurpose::ServerAuth;
        let client = ExtendedKeyUsagePurpose::ClientAuth;
        let (ours, other) = (ca("Made-up CA")?, ca("Made-up stranger")?);
        for name in ["postgres", "mysql", "mssql"] {
            let pair = issue(&ours, &format!("{name}.test"), server.clone(), list)?;
            fs::write(dir.join(format!("{name}.pem")), &pair.certificate)?;
            fs::write(dir.join(format!("{name}.key")), &pair.key)?;
        }
        fs::write(dir.join("ca.pem"), ours.pem())?;
        Ok(Self {
            ca: ours.pem(),
            vault: issue(&ours, "vault.test", server.clone(), false)?,
            stranger: issue(&other, "stranger.test", server, false)?,
            clients: [
                issue(&ours, "demo-client-1", client.clone(), false)?,
                issue(&ours, "demo-client-2", client, false)?,
            ],
            ssh: [ssh(dir, "ssh1")?, ssh(dir, "ssh2")?],
            revocations: revocations(&ours)?,
        })
    }
}
