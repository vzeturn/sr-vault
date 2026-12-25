//! Small HTTPS client for 127.0.0.1 only: health, seal state, one unseal share and the fingerprint of the certificate.
//! The certificate is not checked against a CA, because its fingerprint is what the console shows. Port 443 on the loopback
//! address can only be opened by sr-vaultd (CAP_NET_BIND_SERVICE).
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, aws_lc_rs, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, IpAddr, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, SignatureScheme, StreamOwned};
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::Duration;
use zeroize::Zeroize;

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
}

pub fn fingerprint(der: &[u8]) -> String {
    let d = ::aws_lc_rs::digest::digest(&::aws_lc_rs::digest::SHA256, der);
    d.as_ref()
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

fn call(port: u16, method: &str, path: &str, body: &[u8]) -> io::Result<Answer> {
    let provider = Arc::new(aws_lc_rs::default_provider());
    let config = ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(io::Error::other)?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Loopback(provider)))
        .with_no_client_auth();
    let tcp = TcpStream::connect_timeout(
        &SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
        Duration::from_secs(3),
    )?;
    tcp.set_read_timeout(Some(Duration::from_secs(5)))?;
    tcp.set_write_timeout(Some(Duration::from_secs(5)))?;
    let name = ServerName::IpAddress(IpAddr::from(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST)));
    let mut tls = StreamOwned::new(
        ClientConnection::new(Arc::new(config), name).map_err(io::Error::other)?,
        tcp,
    );
    let head = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    tls.write_all(head.as_bytes())?;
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
    })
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

pub fn healthy() -> bool {
    call(PORT, "GET", "/api/v1/health", b"").is_ok_and(|a| a.status == 200)
}

/// Seal state and certificate fingerprint of the running server.
pub fn vault_status() -> io::Result<(sv_types::Status, String)> {
    let a = call(PORT, "GET", "/api/v1/status", b"")?;
    if a.status != 200 {
        return Err(io::Error::other(format!("HTTP {}", a.status)));
    }
    Ok((serde_json::from_slice(&a.body)?, a.fingerprint))
}

/// Sends `{"share": "..."}` to POST /api/v1/unseal. True when the server took it.
pub fn unseal(share: &crate::secret::SecretText) -> io::Result<bool> {
    #[derive(serde::Serialize)]
    struct Body<'a> {
        share: &'a str,
    }
    let mut body = serde_json::to_vec(&Body {
        share: share.expose(),
    })?;
    let r = call(PORT, "POST", "/api/v1/unseal", &body);
    body.zeroize();
    Ok(r?.status < 300)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn answers() {
        assert_eq!(
            parse(b"HTTP/1.1 200 OK\r\nA: b\r\n\r\nhi"),
            Some((200, b"hi".to_vec()))
        );
        assert_eq!(
            parse(b"HTTP/1.1 503 X\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhi\r\n0\r\n\r\n"),
            Some((503, b"hi".to_vec()))
        );
        for bad in [
            &b""[..],
            b"HTTP/1.1 200",
            b"HTTP/1.1 2\r\n\r\n",
            b"HTTP/1.1 200 X\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffffffff\r\nhi",
        ] {
            assert_eq!(parse(bad), None);
        }
    }

    #[test]
    fn tls_round_trip() {
        let k = rcgen::generate_simple_self_signed(vec!["vault".into()]).unwrap();
        let der = k.cert.der().clone();
        let config =
            rustls::ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(
                    vec![der.clone()],
                    rustls::pki_types::PrivatePkcs8KeyDer::from(k.signing_key.serialize_der())
                        .into(),
                )
                .unwrap();
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let t = std::thread::spawn(move || {
            let (s, _) = l.accept().unwrap();
            let mut s =
                StreamOwned::new(rustls::ServerConnection::new(Arc::new(config)).unwrap(), s);
            let mut b = [0u8; 2048];
            let mut got = Vec::new();
            while !got.ends_with(b"body") {
                let n = s.read(&mut b).unwrap();
                got.extend(&b[..n]);
            }
            s.write_all(b"HTTP/1.1 201 Created\r\n\r\n{}").unwrap();
            s.conn.send_close_notify();
            s.flush().unwrap();
        });
        let a = call(port, "POST", "/x", b"body").unwrap();
        t.join().unwrap();
        assert_eq!(
            (a.status, a.body.as_slice(), a.fingerprint),
            (201, &b"{}"[..], fingerprint(&der))
        );
        assert!(call(port, "GET", "/", b"").is_err());
    }
}
