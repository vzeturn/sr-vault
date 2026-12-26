//! Certificates from outside for this server (docs/tests/sv-server.md, Q): PEM or PFX with a key, or PEM for the key of a
//! request that was made here. Everything is checked before it replaces the one in use.
use crate::error::Fail;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use p12_keystore::{Pkcs12Archive, Pkcs12Limits};
use rcgen::{CertificateParams, DnType, KeyPair, PKCS_RSA_SHA256, RsaKeySize};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::sign::CertifiedKey;
use std::net::IpAddr;
use sv_types::{CsrRequest, TlsImport};
use time::OffsetDateTime;
use x509_parser::prelude::X509Certificate;
use x509_parser::public_key::PublicKey;
use zeroize::{Zeroize as _, Zeroizing};

/// More than any real chain has.
const CHAIN: usize = 10;
const NAMES: usize = 50;
/// MD2, MD5 and SHA-1, which no browser takes.
const WEAK: [&str; 5] = [
    "1.2.840.113549.1.1.2",
    "1.2.840.113549.1.1.4",
    "1.2.840.113549.1.1.5",
    "1.2.840.10040.4.3",
    "1.2.840.10045.4.1",
];

/// An import with its key and password, which go when it goes.
pub struct Import(pub TlsImport);
impl Drop for Import {
    fn drop(&mut self) {
        let i = &mut self.0;
        for text in [
            &mut i.private_key_pem,
            &mut i.certificate_pem,
            &mut i.pfx_base64,
            &mut i.pfx_password,
        ] {
            text.zeroize();
        }
    }
}

/// What the import gives: chain and key in one text, and whether the key is that of the request.
pub struct Bundle {
    pub pem: Zeroizing<String>,
    pub of_request: bool,
}

fn no(why: &'static str) -> Fail {
    Fail::invalid_because(why)
}

fn given(text: &Option<String>) -> Option<&str> {
    text.as_deref().map(str::trim).filter(|t| !t.is_empty())
}

type Parts = (Vec<CertificateDer<'static>>, Option<PrivateKeyDer<'static>>);

fn from_pfx(file: &str, password: &str) -> Result<Parts, Fail> {
    let text = Zeroizing::new(file.split_whitespace().collect::<String>());
    let data = STANDARD.decode(text.as_bytes());
    let data = Zeroizing::new(data.map_err(|_| no("The PFX file is not valid base64."))?);
    // The file chooses how much work its password costs. The limits of the library hold that back.
    let limits = Pkcs12Limits::default().allow_scrypt(false);
    let archive = Pkcs12Archive::from_pkcs12_with_limits(&data, password, &limits)
        .map_err(|_| no("The PFX file cannot be opened. Check the file and its password."))?;
    if archive.keys.len() != 1 {
        return Err(no("The PFX file has to hold exactly one private key."));
    }
    let certs = archive
        .certs
        .iter()
        .map(|c| CertificateDer::from(c.cert.as_der().to_vec()));
    let key = Zeroizing::new(archive.keys[0].key.as_der().to_vec());
    let key = PrivateKeyDer::try_from(key.as_slice()).map(|k| k.clone_key());
    let key = key.map_err(|_| no("The private key in the PFX file is of an unknown kind."))?;
    Ok((certs.collect(), Some(key)))
}

fn from_pem(chain: &str, key: Option<&str>) -> Result<Parts, Fail> {
    let certs = CertificateDer::pem_slice_iter(chain.as_bytes()).collect::<Result<Vec<_>, _>>();
    let certs = certs.map_err(|_| no("The certificate is not valid PEM."))?;
    let both = [key.unwrap_or_default(), chain];
    if both
        .iter()
        .any(|t| t.contains("ENCRYPTED PRIVATE KEY") || t.contains(",ENCRYPTED"))
    {
        return Err(no(
            "The private key has a password. Import it as a PFX file.",
        ));
    }
    // Many tools write both into one file.
    let key = key.or_else(|| chain.contains("PRIVATE KEY-----").then_some(chain));
    let key = key
        .map(|k| PrivateKeyDer::from_pem_slice(k.as_bytes()))
        .transpose();
    Ok((
        certs,
        key.map_err(|_| no("The private key is not valid PEM."))?,
    ))
}

fn parse<'a>(der: &'a CertificateDer<'_>) -> Result<X509Certificate<'a>, Fail> {
    crate::tls::parse(der).map_err(|_| no("One of the certificates cannot be read."))
}

/// Would browsers and applications take this one?
fn check_leaf(cert: &X509Certificate<'_>, now: i64) -> Result<(), Fail> {
    let valid = cert.validity();
    if valid.not_after.timestamp() <= now {
        return Err(no("The certificate has ended."));
    }
    if valid.not_before.timestamp() > now {
        return Err(no("The certificate is not valid yet."));
    }
    if cert.is_ca() {
        return Err(no("This is the certificate of a CA, not of a server."));
    }
    if crate::tls::names_of(cert).is_empty() {
        return Err(no(
            "The certificate holds no server name (subject alternative name).",
        ));
    }
    let usage = cert
        .extended_key_usage()
        .map_err(|_| no("The certificate cannot be read."))?;
    if usage.is_some_and(|u| !u.value.server_auth && !u.value.any) {
        return Err(no(
            "The certificate is not meant for a server (TLS web server authentication).",
        ));
    }
    if WEAK.contains(&cert.signature_algorithm.algorithm.to_id_string().as_str()) {
        return Err(no(
            "The certificate is signed with SHA-1 or MD5. Ask for one with SHA-256.",
        ));
    }
    if let Ok(PublicKey::RSA(k)) = cert.public_key().parsed()
        && k.key_size() < 2048
    {
        return Err(no(
            "The key of the certificate is too short. RSA needs 2048 bits.",
        ));
    }
    Ok(())
}

/// The certificate of the server first, then who issued it, and so on. Certificates that do not belong to it are left
/// out.
fn ordered(
    all: &[CertificateDer<'static>],
    leaf: usize,
) -> Result<Vec<CertificateDer<'static>>, Fail> {
    let mut out = vec![all[leaf].clone()];
    while out.len() < all.len() {
        let issuer = parse(&out[out.len() - 1])?.issuer().as_raw().to_vec();
        let mut next = None;
        for c in all.iter().filter(|c| !out.contains(c)) {
            if parse(c)?.subject().as_raw() == issuer {
                next = Some(c.clone());
                break;
            }
        }
        match next {
            Some(c) => out.push(c),
            None => break,
        }
    }
    Ok(out)
}

fn pem_of(kind: &str, der: &[u8]) -> Zeroizing<String> {
    // Reserved at once: a text that grows leaves copies behind.
    let mut out = Zeroizing::new(String::with_capacity(der.len() * 3 / 2 + 200));
    out.push_str(&format!("-----BEGIN {kind}-----\n"));
    // 48 bytes are 64 letters.
    for line in der.chunks(48) {
        STANDARD.encode_string(line, &mut out);
        out.push('\n');
    }
    out.push_str(&format!("-----END {kind}-----\n"));
    out
}

pub fn read(
    provider: &CryptoProvider,
    input: &TlsImport,
    request_key: Option<&str>,
) -> Result<Bundle, Fail> {
    let (chain, pfx) = (given(&input.certificate_pem), given(&input.pfx_base64));
    let own_key = given(&input.private_key_pem);
    let (certs, key) = match (chain, pfx) {
        (Some(chain), None) => from_pem(chain, own_key)?,
        (None, Some(file)) if own_key.is_none() => {
            from_pfx(file, input.pfx_password.as_deref().unwrap_or_default())?
        }
        _ => return Err(no("Give either a certificate in PEM or a PFX file.")),
    };
    if certs.is_empty() || certs.len() > CHAIN {
        return Err(no("Between 1 and 10 certificates."));
    }
    let of_request = key.is_none();
    let key = match (key, request_key) {
        (Some(k), _) => k,
        (None, Some(pem)) => {
            PrivateKeyDer::from_pem_slice(pem.as_bytes()).map_err(|_| Fail::internal())?
        }
        (None, None) => {
            return Err(no(
                "No request waits for a certificate. Give the private key too.",
            ));
        }
    };
    let fits = |c: &CertificateDer<'static>| {
        CertifiedKey::from_der(vec![c.clone()], key.clone_key(), provider).is_ok()
    };
    let leaf = certs.iter().position(fits);
    let leaf = leaf.ok_or_else(|| match of_request {
        true => no("The certificate does not belong to the last request made here."),
        false => no("The private key does not belong to the certificate."),
    })?;
    check_leaf(
        &parse(&certs[leaf])?,
        OffsetDateTime::now_utc().unix_timestamp(),
    )?;
    let kind = match &key {
        PrivateKeyDer::Pkcs1(_) => "RSA PRIVATE KEY",
        PrivateKeyDer::Sec1(_) => "EC PRIVATE KEY",
        _ => "PRIVATE KEY",
    };
    let mut parts = Vec::new();
    for c in ordered(&certs, leaf)? {
        parts.push(pem_of("CERTIFICATE", &c));
    }
    parts.push(pem_of(kind, key.secret_der()));
    let mut pem = Zeroizing::new(String::with_capacity(parts.iter().map(|p| p.len()).sum()));
    parts.iter().for_each(|p| pem.push_str(p));
    Ok(Bundle { pem, of_request })
}

/// As browsers and CAs take it: an address, or a name of letters, digits and hyphens, perhaps with one star in front.
fn good_name(name: &str) -> bool {
    let label = |l: &str| {
        (1..=63).contains(&l.len())
            && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            && !l.starts_with('-')
            && !l.ends_with('-')
    };
    let rest = name.strip_prefix("*.").unwrap_or(name);
    name.parse::<IpAddr>().is_ok() || (name.len() <= 253 && rest.split('.').all(label))
}

/// A request with a new key. RSA, because the usual templates of a company CA refuse the shorter keys of elliptic
/// curves.
pub fn request(input: &CsrRequest) -> Result<(String, Zeroizing<String>), Fail> {
    let names = input.names.iter().map(|n| n.trim().to_lowercase());
    let mut names: Vec<String> = names.filter(|n| !n.is_empty()).collect();
    names.dedup();
    if names.is_empty() || names.len() > NAMES || !names.iter().all(|n| good_name(n)) {
        return Err(no(
            "Between 1 and 50 names or addresses, without scheme, port or path.",
        ));
    }
    let common = match input.common_name.trim() {
        "" => names[0].clone(),
        given => given.to_owned(),
    };
    if common.chars().count() > 64 || common.chars().any(char::is_control) {
        return Err(no("The common name has at most 64 characters."));
    }
    let made = || -> Result<_, rcgen::Error> {
        let key = KeyPair::generate_rsa_for(&PKCS_RSA_SHA256, RsaKeySize::_3072)?;
        let mut p = CertificateParams::new(names)?;
        p.distinguished_name.push(DnType::CommonName, common);
        let request = p.serialize_request(&key)?.pem()?;
        Ok((request, Zeroizing::new(key.serialize_pem())))
    };
    made().map_err(|e| {
        tracing::error!(error = %e, "the request for a certificate cannot be made");
        Fail::internal()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_of_a_request_are_names() {
        for good in [
            "vault.corp.example",
            "10.0.0.20",
            "2001:db8::1",
            "*.corp.example",
            "vault",
        ] {
            assert!(good_name(good), "{good}");
        }
        let long = "a".repeat(64);
        for bad in [
            "",
            "*",
            "a..b",
            "https://vault",
            "vault:443",
            "a b",
            "-a",
            "a-",
            "*.*.a",
            "x\u{e9}",
            "a,DNS:b",
            &long,
        ] {
            assert!(!good_name(bad), "{bad}");
        }
    }
}
