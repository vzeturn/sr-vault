//! A made-up server that speaks the first messages of the protocol.
use super::*;
use crate::secret::Secret;
use rustls::ServerConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::collections::BTreeMap;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

const PASSWORD: &str = "made-up-password-7";

fn certificate(algorithm: &'static rcgen::SignatureAlgorithm) -> (Vec<u8>, Vec<u8>) {
    let key = rcgen::KeyPair::generate_for(algorithm).unwrap();
    let params = rcgen::CertificateParams::new(vec!["db.example.test".to_owned()]).unwrap();
    let cert = params.self_signed(&key).unwrap();
    (cert.der().to_vec(), key.serialize_der())
}

#[derive(Clone, Copy)]
enum Fake {
    NoTls,
    /// The authentication request after the startup message, as (kind, more bytes).
    Asks(u32, &'static [u8]),
}

/// Runs one sign-in against the made-up server: the error, and every byte the server got after TLS (or after
/// its "no").
async fn against(fake: Fake, pin_other: bool) -> (DriverError, Vec<u8>) {
    let (cert, key) = certificate(&rcgen::PKCS_ECDSA_P256_SHA256);
    let mut print = tls::fingerprint(&cert);
    if pin_other {
        print = tls::fingerprint(b"another certificate");
    }
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(cert)],
            PrivateKeyDer::from(PrivatePkcs8KeyDer::from(key)),
        )
        .unwrap();
    let server = tokio::spawn(async move {
        let (mut tcp, _) = listener.accept().await.unwrap();
        let mut hello = [0u8; 8];
        tcp.read_exact(&mut hello).await.unwrap();
        assert_eq!(hello, SSL_REQUEST);
        let mut got = Vec::new();
        let Fake::Asks(kind, more) = fake else {
            tcp.write_all(b"N").await.unwrap();
            tcp.read_to_end(&mut got).await.ok();
            return got;
        };
        tcp.write_all(b"S").await.unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let Ok(mut tls) = acceptor.accept(tcp).await else {
            return got;
        };
        let Ok(length) = tls.read_u32().await else {
            return got;
        };
        let mut startup = vec![0; length as usize - 4];
        tls.read_exact(&mut startup).await.unwrap();
        tls.write_u8(b'R').await.unwrap();
        tls.write_u32(8 + more.len() as u32).await.unwrap();
        tls.write_u32(kind).await.unwrap();
        tls.write_all(more).await.unwrap();
        tls.flush().await.unwrap();
        got = startup;
        tls.read_to_end(&mut got).await.ok();
        got
    });
    let target = Target {
        instance: "pg".into(),
        host: "127.0.0.1".into(),
        port,
        options: BTreeMap::from([(tls::OPT_FINGERPRINT.to_owned(), print)]),
        local: true,
    };
    let login = Login {
        username: "app".into(),
        password: Secret::new(PASSWORD),
    };
    let result = connect(&target, &login, "postgres", Duration::from_secs(5)).await;
    let error = result.err().expect("no session with a made-up server");
    (error, server.await.unwrap())
}

fn holds(bytes: &[u8], text: &str) -> bool {
    bytes.windows(text.len()).any(|w| w == text.as_bytes())
}

#[tokio::test]
async fn attack_a_server_asks_for_a_weaker_sign_in() {
    // 3: clear text, 5: md5 with a salt, 0: trust, 7: GSSAPI, 10: SASL without the bound mechanism.
    for (kind, more) in [
        (3, &b""[..]),
        (5, &b"salt"[..]),
        (0, &b""[..]),
        (7, &b""[..]),
        (10, &b"SCRAM-SHA-256\0\0"[..]),
    ] {
        let (error, got) = against(Fake::Asks(kind, more), false).await;
        assert_eq!(error.code, "password_not_checked", "{kind}: {error}");
        assert!(holds(&got, "app") && !holds(&got, PASSWORD), "{kind}");
        // Nothing of a password answer: at most the goodbye.
        assert!(!holds(&got, "md5") && !holds(&got, "SCRAM"), "{kind}");
    }
}

#[tokio::test]
async fn attack_a_server_without_tls() {
    let (error, got) = against(Fake::NoTls, false).await;
    assert_eq!(error.code, "tls_not_offered", "{error}");
    assert!(got.is_empty(), "{got:?}");
}

#[tokio::test]
async fn attack_a_wrong_certificate_before_any_sign_in() {
    let (error, got) = against(Fake::Asks(3, b""), true).await;
    assert_eq!(error.code, "tls_not_trusted", "{error}");
    assert!(got.is_empty(), "{got:?}");
}

#[test]
fn the_binding_of_a_certificate_follows_its_signature() {
    let (p256, _) = certificate(&rcgen::PKCS_ECDSA_P256_SHA256);
    let (p384, _) = certificate(&rcgen::PKCS_ECDSA_P384_SHA384);
    let (ed, _) = certificate(&rcgen::PKCS_ED25519);
    assert_eq!(end_point_hash(&p256).map(|h| h.len()), Some(32));
    assert_eq!(end_point_hash(&p384).map(|h| h.len()), Some(48));
    assert_eq!(end_point_hash(&ed), None);
    assert_eq!(end_point_hash(b"no certificate"), None);
}

/// A change that waits ends at the server while the vault still listens.
#[test]
fn the_server_gives_up_first() {
    let seconds = |name: &str| -> u64 {
        let (_, rest) = OPTIONS.split_once(name).unwrap();
        let (number, _) = rest.split_once('s').unwrap();
        number.parse().unwrap()
    };
    let ours = crate::driver::Timeouts::default().command.as_secs();
    let (lock, whole) = (seconds("lock_timeout="), seconds("statement_timeout="));
    assert!(0 < lock && lock < whole && whole < ours);
}
