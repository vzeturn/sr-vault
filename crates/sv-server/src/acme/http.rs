//! The HTTP connection to the ACME server. Only the host and port of the directory are ever contacted, only over TLS,
//! and only a certificate under the CA that the owner pasted is trusted.
use bytes::Bytes;
use http_body_util::Limited;
use hyper::header::{HOST, HeaderValue};
use hyper::{Request, Uri};
use hyper_util::rt::TokioIo;
use instant_acme::{BodyWrapper, BytesResponse, Error, HttpClient};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

/// For the connection and the head of the answer. The whole order has its own limit.
const ANSWER: Duration = Duration::from_secs(20);
/// A chain of certificates is a few kilobytes.
const BODY: usize = 1024 * 1024;
/// More than a company chain of CAs has.
const ROOTS: usize = 10;

#[derive(Debug, Clone, Copy, thiserror::Error)]
pub enum Trouble {
    #[error("the ACME server cannot be reached")]
    Unreachable,
    #[error("the certificate of the ACME server is not trusted")]
    Trust,
    #[error("the ACME server points to another server")]
    Elsewhere,
}

fn told(t: Trouble) -> Error {
    Error::Other(Box::new(t))
}

/// Scheme, host and port of a directory address that can be used. No user, no fragment.
#[must_use]
pub fn directory(url: &str) -> Option<(String, u16)> {
    if url.len() > 2000 || url.parse::<Uri>().is_err() {
        return None;
    }
    let url = url::Url::parse(url).ok()?;
    let plain = url.scheme() == "https"
        && url.username().is_empty()
        && url.password().is_none()
        && url.fragment().is_none();
    let host = crate::address::tidy(url.host_str()?);
    let port = url.port_or_known_default().filter(|p| *p != 0)?;
    (plain && !host.is_empty()).then_some((host, port))
}

/// The CA certificates of a PEM text. None when there is none or one of them cannot be an anchor of trust.
#[must_use]
pub fn roots(pem: &str) -> Option<RootCertStore> {
    let mut out = RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(pem.as_bytes()) {
        out.add(cert.ok()?).ok()?;
        if out.len() > ROOTS {
            return None;
        }
    }
    (!out.is_empty()).then_some(out)
}

#[derive(Clone)]
pub struct Client {
    host: String,
    port: u16,
    tls: TlsConnector,
}

impl Client {
    pub fn new(
        provider: &Arc<CryptoProvider>,
        url: &str,
        ca_pem: &str,
    ) -> Result<Self, rustls::Error> {
        let none = || rustls::Error::General("the ACME settings cannot be used".into());
        let (host, port) = directory(url).ok_or_else(none)?;
        let roots = roots(ca_pem).ok_or_else(none)?;
        let mut config = ClientConfig::builder_with_provider(Arc::clone(provider))
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Self {
            host,
            port,
            tls: TlsConnector::from(Arc::new(config)),
        })
    }

    async fn send(self, mut request: Request<BodyWrapper<Bytes>>) -> Result<BytesResponse, Error> {
        let uri = request.uri();
        let same = uri.scheme_str() == Some("https")
            && uri.host().map(crate::address::tidy).as_ref() == Some(&self.host)
            && uri.port_u16().unwrap_or(443) == self.port;
        if !same {
            return Err(told(Trouble::Elsewhere));
        }
        let authority = uri.authority().map_or("", |a| a.as_str());
        let authority = HeaderValue::from_str(authority).map_err(|_| told(Trouble::Unreachable))?;
        let path = uri.path_and_query().map_or("/", |p| p.as_str());
        *request.uri_mut() = path.parse().map_err(|_| told(Trouble::Unreachable))?;
        request.headers_mut().insert(HOST, authority);

        let name = ServerName::try_from(self.host.clone()).map_err(|_| told(Trouble::Trust))?;
        let tcp = TcpStream::connect((self.host.as_str(), self.port))
            .await
            .map_err(|_| told(Trouble::Unreachable))?;
        let tls = self
            .tls
            .connect(name, tcp)
            .await
            .map_err(|e| told(of_handshake(&e)))?;
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
            .await
            .map_err(|_| told(Trouble::Unreachable))?;
        // Ends when the answer is read and the sender is gone.
        tokio::spawn(async move {
            if let Err(e) = connection.await {
                tracing::debug!(error = %e, "a connection to the ACME server ended");
            }
        });
        let answer = sender
            .send_request(request)
            .await
            .map_err(|_| told(Trouble::Unreachable))?;
        Ok(BytesResponse::from(
            answer.map(|body| Limited::new(body, BODY)),
        ))
    }
}

fn of_handshake(e: &io::Error) -> Trouble {
    match e.get_ref().and_then(|e| e.downcast_ref::<rustls::Error>()) {
        Some(rustls::Error::InvalidCertificate(_)) => Trouble::Trust,
        _ => Trouble::Unreachable,
    }
}

impl HttpClient for Client {
    fn request(
        &self,
        request: Request<BodyWrapper<Bytes>>,
    ) -> Pin<Box<dyn Future<Output = Result<BytesResponse, Error>> + Send>> {
        let client = self.clone();
        Box::pin(async move {
            timeout(ANSWER, client.send(request))
                .await
                .unwrap_or_else(|_| Err(told(Trouble::Unreachable)))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{directory, roots};

    #[test]
    fn only_a_plain_https_address_is_a_directory() {
        assert_eq!(
            directory("https://ca.example.com/acme/directory"),
            Some(("ca.example.com".to_owned(), 443))
        );
        assert_eq!(
            directory("https://[2001:db8::1]:9000/dir"),
            Some(("2001:db8::1".to_owned(), 9000))
        );
        for bad in [
            "",
            "ca.example.com",
            "http://ca.example.com/dir",
            "https://user@ca.example.com/dir",
            "https://user:pass@ca.example.com/dir",
            "https://ca.example.com:0/dir",
            "https://ca.example.com/dir#x",
            "file:///etc/hosts",
        ] {
            assert_eq!(directory(bad), None, "{bad}");
        }
    }

    #[test]
    fn a_text_without_a_certificate_is_no_trust() {
        assert!(roots("").is_none());
        assert!(roots("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n").is_none());
    }
}
