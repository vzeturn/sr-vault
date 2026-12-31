//! The answer to the challenge tls-alpn-01 (RFC 8737): a certificate that proves control of a name. It is shown only
//! to a caller that asks for exactly this protocol and that name, and only while an order is open.
use crate::tls::TlsError;
use rcgen::{CertificateParams, CustomExtension, KeyPair};
use rustls::ServerConfig;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::ClientHello;
use rustls::sign::{CertifiedKey, SingleCertAndKey};
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

pub const ALPN: &[u8] = b"acme-tls/1";

type List = Arc<Mutex<BTreeMap<String, Arc<ServerConfig>>>>;

#[derive(Default)]
pub struct Challenges(List);

/// The challenge is answered as long as this is held: an order that ends in whatever way takes it back.
pub struct Open {
    list: List,
    name: String,
}

impl Drop for Open {
    fn drop(&mut self) {
        lock(&self.list).remove(&self.name);
    }
}

fn lock(list: &List) -> MutexGuard<'_, BTreeMap<String, Arc<ServerConfig>>> {
    list.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The name that a validator asks for in the handshake. An address has none, so RFC 8738 takes its reverse name.
#[must_use]
pub fn asked_name(identifier: &str) -> String {
    match identifier.parse::<IpAddr>() {
        Ok(IpAddr::V4(a)) => {
            let [a, b, c, d] = a.octets();
            format!("{d}.{c}.{b}.{a}.in-addr.arpa")
        }
        Ok(IpAddr::V6(a)) => {
            let nibbles = a.octets();
            let nibbles = nibbles
                .iter()
                .rev()
                .flat_map(|o| [o & 0x0f, o >> 4])
                .map(|n| format!("{n:x}."));
            format!("{}ip6.arpa", nibbles.collect::<String>())
        }
        Err(_) => identifier.to_ascii_lowercase(),
    }
}

impl Challenges {
    #[must_use]
    pub fn any(&self) -> bool {
        !lock(&self.0).is_empty()
    }

    /// `digest` is the SHA-256 of the key authorization. The key of this certificate lives in memory only.
    pub fn open(
        &self,
        provider: &Arc<CryptoProvider>,
        identifier: &str,
        digest: &[u8],
    ) -> Result<Open, TlsError> {
        if digest.len() != 32 {
            return Err(TlsError::Wrong("the digest of a challenge"));
        }
        let key = KeyPair::generate()?;
        let mut p = CertificateParams::new(vec![identifier.to_owned()])?;
        p.custom_extensions = vec![CustomExtension::new_acme_identifier(digest)];
        let cert = p.self_signed(&key)?.der().clone();
        // Not `from_der`: it refuses the critical extension that this certificate is made for.
        let secret = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
        let signer = provider.key_provider.load_private_key(secret)?;
        let certified = CertifiedKey::new(vec![cert], signer);
        let mut config = ServerConfig::builder_with_provider(Arc::clone(provider))
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])?
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(SingleCertAndKey::from(certified)));
        config.alpn_protocols = vec![ALPN.to_vec()];
        let name = asked_name(identifier);
        lock(&self.0).insert(name.clone(), Arc::new(config));
        Ok(Open {
            list: Arc::clone(&self.0),
            name,
        })
    }

    /// The settings of a connection that asks for an open challenge. None for every other one.
    #[must_use]
    pub fn answer(&self, hello: &ClientHello<'_>) -> Option<Arc<ServerConfig>> {
        let mut protocols = hello.alpn()?;
        if protocols.next() != Some(ALPN) || protocols.next().is_some() {
            return None;
        }
        let name = hello.server_name()?.to_ascii_lowercase();
        lock(&self.0).get(&name).cloned()
    }
}

#[cfg(test)]
mod tests {
    use super::asked_name;

    #[test]
    fn an_address_is_asked_by_its_reverse_name() {
        assert_eq!(asked_name("Vault.Example.com"), "vault.example.com");
        assert_eq!(asked_name("192.0.2.7"), "7.2.0.192.in-addr.arpa");
        let six = asked_name("2001:db8::1");
        assert!(six.starts_with("1.0.0.0.") && six.ends_with(".8.b.d.0.1.0.0.2.ip6.arpa"));
        assert_eq!(six.split('.').count(), 34);
    }
}
