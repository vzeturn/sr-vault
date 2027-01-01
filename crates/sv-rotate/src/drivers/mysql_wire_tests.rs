//! A made-up server that speaks the first messages of the protocol.
use super::*;
use crate::secret::Secret;
use rustls::ServerConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::collections::BTreeMap;
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

const MADE_UP: &str = "made-up-Value-1.for-a-test";

/// A greeting of protocol 10 with a nonce of twenty bytes.
fn greeting_of(capabilities: u32, plugin: &str) -> Vec<u8> {
    let mut out = vec![10];
    out.extend_from_slice(b"8.4.0\0");
    out.extend_from_slice(&7u32.to_le_bytes());
    out.extend_from_slice(b"abcdefgh\0");
    out.extend_from_slice(&capabilities.to_le_bytes()[..2]);
    out.extend_from_slice(&[UTF8MB4, 2, 0]);
    out.extend_from_slice(&capabilities.to_le_bytes()[2..]);
    out.push(21);
    out.extend_from_slice(&[0; 10]);
    out.extend_from_slice(b"ijklmnopqrst\0");
    out.extend_from_slice(plugin.as_bytes());
    out.push(0);
    out
}

fn packet(sequence: u8, body: &[u8]) -> Vec<u8> {
    let mut out = (body.len() as u32).to_le_bytes()[..3].to_vec();
    out.push(sequence);
    out.extend_from_slice(body);
    out
}

#[derive(Default)]
struct Got {
    /// Bytes of the client as they came over the wire before TLS.
    clear: Vec<u8>,
    /// Bytes of the client inside TLS.
    inside: Vec<u8>,
}

/// Runs one sign-in against the made-up server. `answers` are the packets it sends after each packet
/// of the client inside TLS.
async fn against(
    capabilities: u32,
    plugin: &str,
    answers: Vec<Vec<u8>>,
    pin_other: bool,
) -> (Result<(), DriverError>, Got) {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let cert = rcgen::CertificateParams::new(vec!["db.example.test".to_owned()])
        .unwrap()
        .self_signed(&key)
        .unwrap()
        .der()
        .to_vec();
    let print = if pin_other {
        tls::fingerprint(b"another certificate")
    } else {
        tls::fingerprint(&cert)
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(cert)],
            PrivateKeyDer::from(PrivatePkcs8KeyDer::from(key.serialize_der())),
        )
        .unwrap();
    let hello = packet(0, &greeting_of(capabilities, plugin));
    let server = tokio::spawn(async move {
        let mut got = Got::default();
        let (mut tcp, _) = listener.accept().await.unwrap();
        tcp.write_all(&hello).await.unwrap();
        let mut request = [0u8; 36];
        if capabilities & SSL == 0 || tcp.read_exact(&mut request).await.is_err() {
            tcp.read_to_end(&mut got.clear).await.ok();
            return got;
        }
        got.clear = request.to_vec();
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let Ok(mut tls) = acceptor.accept(tcp).await else {
            return got;
        };
        let mut sequence = 3;
        for answer in answers {
            let Ok((_, body)) = read_packet(&mut tls).await else {
                return got;
            };
            got.inside.extend_from_slice(&body);
            tls.write_all(&packet(sequence, &answer)).await.unwrap();
            tls.flush().await.unwrap();
            sequence = sequence.wrapping_add(2);
        }
        tls.read_to_end(&mut got.inside).await.ok();
        got
    });
    let target = Target {
        instance: "my".into(),
        host: "127.0.0.1".into(),
        port,
        options: BTreeMap::from([(tls::OPT_FINGERPRINT.to_owned(), print)]),
        local: true,
    };
    let login = Login::new("app", Secret::new(MADE_UP));
    let result = connect(&target, "app", &login, Duration::from_secs(5)).await;
    let result = result.map(drop);
    (result, server.await.unwrap())
}

fn holds(bytes: &[u8], part: &[u8]) -> bool {
    bytes.windows(part.len()).any(|w| w == part)
}

#[tokio::test]
async fn attack_no_tls_means_nothing_is_sent() {
    let (result, got) = against(NEEDED, CACHING_SHA2, vec![], false).await;
    assert_eq!(result.err().unwrap().code, "tls_not_offered");
    assert!(got.clear.is_empty() && got.inside.is_empty());
}

#[tokio::test]
async fn attack_a_wrong_certificate_gets_no_sign_in() {
    let (result, got) = against(CAPABILITIES, CACHING_SHA2, vec![vec![OK]], true).await;
    assert_eq!(result.err().unwrap().code, "tls_not_trusted");
    // The request for TLS and nothing else: no name, no hash, no password.
    assert_eq!(got.clear, packet(1, &client_head()));
    assert!(got.inside.is_empty());
}

#[tokio::test]
async fn the_password_itself_goes_once_and_only_inside_tls() {
    let (result, got) = against(
        CAPABILITIES,
        CACHING_SHA2,
        vec![vec![MORE, 4], vec![OK, 0, 0]],
        false,
    )
    .await;
    result.unwrap();
    assert!(!holds(&got.clear, b"app") && !holds(&got.clear, MADE_UP.as_bytes()));
    assert!(holds(&got.inside, MADE_UP.as_bytes()));
}

#[tokio::test]
async fn attack_other_sign_in_plugins_get_nothing() {
    let switch = |plugin: &str| {
        let mut out = vec![EOF];
        out.extend_from_slice(plugin.as_bytes());
        out.push(0);
        out.extend_from_slice(b"abcdefghijklmnopqrst\0");
        out
    };
    let cases: [(&str, Vec<Vec<u8>>); 5] = [
        (CACHING_SHA2, vec![switch("mysql_clear_password")]),
        (NATIVE, vec![switch("auth_gssapi_client")]),
        // Asking for the password itself belongs to caching_sha2_password only.
        (NATIVE, vec![vec![MORE, 4]]),
        (CACHING_SHA2, vec![vec![MORE, 4], vec![MORE, 4]]),
        (CACHING_SHA2, vec![switch(NATIVE), switch(CACHING_SHA2)]),
    ];
    for (number, (plugin, answers)) in cases.into_iter().enumerate() {
        let sends_whole = number == 3;
        let (result, got) = against(CAPABILITIES, plugin, answers, false).await;
        assert_eq!(
            result.err().unwrap().code,
            "password_not_checked",
            "{number}"
        );
        let whole = got
            .inside
            .windows(MADE_UP.len())
            .filter(|w| *w == MADE_UP.as_bytes())
            .count();
        assert_eq!(whole, usize::from(sends_whole), "{number}");
    }
}

#[tokio::test]
async fn attack_a_sign_in_error_does_not_repeat_the_password() {
    let mut error = vec![ERR, 0x28, 0x04, b'#'];
    error.extend_from_slice(b"08004");
    error.extend_from_slice(MADE_UP.as_bytes());
    let (result, _) = against(CAPABILITIES, CACHING_SHA2, vec![error], false).await;
    assert!(!result.err().unwrap().message.contains(MADE_UP));
}

#[tokio::test]
async fn attack_packets_are_bounded() {
    for head in [
        [0xff, 0xff, 0xff, 0],
        [0x01, 0x00, 0x01, 0],
        [0, 0, 0, 0],
        // Says ten bytes, sends none.
        [10, 0, 0, 0],
    ] {
        let mut bytes = &head[..];
        assert!(read_packet(&mut bytes).await.is_err(), "{head:?}");
    }
    let whole = greeting_of(CAPABILITIES, CACHING_SHA2);
    assert_eq!(greeting(&whole).unwrap().nonce, b"abcdefghijklmnopqrst");
    // Cut at every place: an answer or none, never a panic.
    for end in 0..whole.len() {
        let _ = greeting(&whole[..end]);
    }
    assert_eq!(row(&[1, b'a', 0xfb], 2), Some(vec![Some("a".into()), None]));
    for (body, columns) in [
        (&[5, b'a'][..], 1),
        (&[1, b'a', b'b'][..], 1),
        (
            &[0xfe, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff][..],
            1,
        ),
        (&[1, 0xc0][..], 1),
        (&[][..], 1),
    ] {
        assert_eq!(row(body, columns), None, "{body:?}");
    }
    assert_eq!(server_error(&[ERR]), (0, String::new()));
}

#[test]
fn what_the_two_plugins_compute() {
    // PASSWORD('password'), as every MySQL and MariaDB tells it.
    let hex: String = native_stage2("password")
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect();
    assert_eq!(hex, "2470C0C06DEE42FD1618BB99005ADCA2EC9D1E19");
    assert_eq!(scramble(NATIVE, MADE_UP, b"n").unwrap().len(), 20);
    assert_eq!(scramble(CACHING_SHA2, MADE_UP, b"n").unwrap().len(), 32);
    assert!(scramble("mysql_clear_password", MADE_UP, b"n").is_none());
}

/// A server that answers the first statement with `first`. Gives what the client sent in all.
async fn after(first: &[u8], limit: Duration) -> (Result<Vec<Row>, QueryError>, usize, usize) {
    let (ours, mut theirs) = tokio::io::duplex(256 * 1024);
    let mut conn = Conn::new(ours, String::new());
    theirs.write_all(first).await.unwrap();
    tokio::time::timeout(limit, conn.query("SHOW REPLICA STATUS"))
        .await
        .ok();
    // The late answer comes now.
    theirs
        .write_all(&packet(1, b"\xff\xcb\x04#42000no right"))
        .await
        .unwrap();
    let second = conn.query("ALTER USER x").await;
    drop(conn);
    let mut sent = Vec::new();
    theirs.read_to_end(&mut sent).await.unwrap();
    let alters = sent.windows(5).filter(|w| w == b"ALTER").count();
    (second, alters, sent.len())
}

#[tokio::test]
async fn attack_a_late_answer_is_not_taken_for_the_next_one() {
    // No answer in time; a first packet that breaks off; a column count without columns.
    for first in [&[][..], &[9, 0, 0, 1][..], &packet(1, &[1])[..]] {
        let (second, alters, sent) = after(first, Duration::from_millis(50)).await;
        assert!(matches!(second, Err(QueryError::Lost(_))), "{first:?}");
        assert!(alters == 0 && sent > 0, "{first:?}");
    }
    // An error that came whole leaves the connection as it was.
    let whole = packet(1, b"\xff\xcb\x04#42000no right");
    let (second, alters, _) = after(&whole, Duration::from_secs(5)).await;
    assert!(matches!(second, Err(QueryError::Server { code: 1227, .. })));
    assert_eq!(alters, 1);
}
