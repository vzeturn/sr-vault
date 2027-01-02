//! Small HTTPS client for 127.0.0.1 only: health, seal state, one unseal share and the fingerprint of the certificate.
//! The certificate is not checked against a CA, because its fingerprint is what the console shows. Port 443 on the loopback
//! address can only be opened by sr-vaultd (CAP_NET_BIND_SERVICE).
use crate::secret::SecretText;
use crate::until::{LOOK, Until};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, aws_lc_rs, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, IpAddr, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, SignatureScheme, StreamOwned};
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};
use zeroize::Zeroize;

/// The cookie under which the server collects the shares of one person. The console has to bring it back, as a browser does.
const SHARE_SET: &str = "__Host-sv-shares";

const PORT: u16 = 443;
const MAX_ANSWER: u64 = 64 * 1024;

#[derive(Debug)]
struct Loopback(Arc<CryptoProvider>);

impl ServerCertVerifier for Loopback {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

pub struct Answer {
    pub status: u16,
    pub body: Vec<u8>,
    /// SHA-256 of the certificate, upper case hex with colons.
    pub fingerprint: String,
    /// The share-set cookie of the answer, as `name=value`.
    pub share_set: Option<SecretText>,
}

pub fn fingerprint(der: &[u8]) -> String {
    let d = ::aws_lc_rs::digest::digest(&::aws_lc_rs::digest::SHA256, der);
    d.as_ref()
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

/// For what a person at the console has asked for.
const ACTION: Duration = Duration::from_secs(20);

pub(crate) fn call(
    port: u16,
    method: &str,
    path: &str,
    cookie: Option<&SecretText>,
    body: &[u8],
) -> io::Result<Answer> {
    call_within(ACTION, port, method, path, cookie, body)
}

/// `within`: from the connection to the last byte, however slowly they come.
fn call_within(
    within: Duration,
    port: u16,
    method: &str,
    path: &str,
    cookie: Option<&SecretText>,
    body: &[u8],
) -> io::Result<Answer> {
    let provider = Arc::new(aws_lc_rs::default_provider());
    let config = ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(io::Error::other)?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Loopback(provider)))
        .with_no_client_auth();
    let end = Instant::now() + within;
    let tcp = TcpStream::connect_timeout(
        &SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
        within.min(Duration::from_secs(3)),
    )?;
    let name = ServerName::IpAddress(IpAddr::from(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST)));
    let mut tls = StreamOwned::new(
        ClientConnection::new(Arc::new(config), name).map_err(io::Error::other)?,
        Until::new(tcp, end),
    );
    let mut head = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
        body.len()
    );
    if let Some(c) = cookie {
        head.push_str("Cookie: ");
        head.push_str(c.expose());
        head.push_str("\r\n");
    }
    head.push_str("\r\n");
    let sent = tls.write_all(head.as_bytes());
    head.zeroize();
    sent?;
    tls.write_all(body)?;
    tls.flush()?;
    let mut raw = Vec::new();
    match (&mut tls).take(MAX_ANSWER).read_to_end(&mut raw) {
        // Many servers close without close_notify; a cut answer fails later in the parser.
        Err(e) if e.kind() != io::ErrorKind::UnexpectedEof => return Err(e),
        _ => {}
    }
    let print = tls
        .conn
        .peer_certificates()
        .and_then(|c| c.first())
        .map(|c| fingerprint(c))
        .unwrap_or_default();
    let (status, body) = parse(&raw).ok_or_else(|| io::Error::other("bad HTTP answer"))?;
    Ok(Answer {
        status,
        body,
        fingerprint: print,
        share_set: share_set(&raw),
    })
}

fn share_set(raw: &[u8]) -> Option<SecretText> {
    let end = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    std::str::from_utf8(&raw[..end])
        .ok()?
        .lines()
        .filter_map(|l| l.split_once(':'))
        .filter(|(name, _)| name.eq_ignore_ascii_case("set-cookie"))
        .filter_map(|(_, v)| v.split(';').next().map(str::trim))
        .find(|pair| {
            pair.split_once('=').is_some_and(|(name, value)| {
                name == SHARE_SET
                    && !value.is_empty()
                    && value.bytes().all(|b| b.is_ascii_graphic())
            })
        })
        .map(|pair| SecretText::new(pair.to_owned()))
}

fn parse(raw: &[u8]) -> Option<(u16, Vec<u8>)> {
    let end = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = std::str::from_utf8(&raw[..end]).ok()?.to_ascii_lowercase();
    let status = head.strip_prefix("http/1.1 ")?.get(..3)?.parse().ok()?;
    let mut rest = &raw[end + 4..];
    if !head
        .lines()
        .any(|l| l.starts_with("transfer-encoding:") && l.contains("chunked"))
    {
        return Some((status, rest.to_vec()));
    }
    let mut body = Vec::new();
    loop {
        let line = rest.windows(2).position(|w| w == b"\r\n")?;
        let size = usize::from_str_radix(
            std::str::from_utf8(&rest[..line])
                .ok()?
                .split(';')
                .next()?
                .trim(),
            16,
        )
        .ok()?;
        rest = &rest[line + 2..];
        if size == 0 {
            return Some((status, body));
        }
        body.extend(rest.get(..size)?);
        rest = rest.get(size.checked_add(2)?..)?;
    }
}

const HEALTH: Duration = Duration::from_secs(5);

pub fn healthy() -> bool {
    call_within(HEALTH, PORT, "GET", "/api/v1/health", None, b"").is_ok_and(|a| a.status == 200)
}

/// Seal state and certificate fingerprint of the running server.
pub fn vault_status() -> io::Result<(sv_types::Status, String)> {
    status_at(PORT)
}

fn status_at(port: u16) -> io::Result<(sv_types::Status, String)> {
    let a = call_within(LOOK, port, "GET", "/api/v1/status", None, b"")?;
    if a.status != 200 {
        return Err(io::Error::other(format!("HTTP {}", a.status)));
    }
    Ok((serde_json::from_slice(&a.body)?, a.fingerprint))
}

/// Sends `{"share": "..."}` to POST /api/v1/unseal. True when the server took it.
pub fn unseal(share: &SecretText, set: &mut Option<SecretText>) -> io::Result<bool> {
    unseal_at(PORT, share, set)
}

fn unseal_at(port: u16, share: &SecretText, set: &mut Option<SecretText>) -> io::Result<bool> {
    #[derive(serde::Serialize)]
    struct Body<'a> {
        share: &'a str,
    }
    let mut body = serde_json::to_vec(&Body {
        share: share.expose(),
    })?;
    let r = call(port, "POST", "/api/v1/unseal", set.as_ref(), &body);
    body.zeroize();
    let r = r?;
    // A share that was not taken comes without the cookie; the set that is there stays.
    if let Some(new) = r.share_set {
        *set = Some(new);
    }
    Ok(r.status < 300)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The connection is taken and nothing ever comes back.
    #[test]
    fn a_server_that_hangs_is_given_up_in_time_for_the_menu() {
        let hangs = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let since = Instant::now();
        assert!(status_at(hangs.local_addr().unwrap().port()).is_err());
        assert!(since.elapsed() < Duration::from_secs(5));
    }
}
