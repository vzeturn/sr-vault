//! K1 to K4 of docs/tests/sv-server.md: the key list at an address, against a TLS server of this test.

use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};

struct Issuer {
    address: String,
    ca: String,
    asked: Arc<AtomicUsize>,
    /// Status line and body of the next answers.
    answer: Arc<Mutex<(String, String)>>,
}

fn list(kids: &[&str]) -> String {
    let key = |kid: &&str| {
        format!(
            r#"{{"kty":"OKP","crv":"Ed25519","kid":"{kid}","x":"{}"}}"#,
            "A".repeat(43)
        )
    };
    let all: Vec<_> = kids.iter().map(key).collect();
    format!(r#"{{"keys":[{}]}}"#, all.join(","))
}

async fn issuer(body: String) -> Issuer {
    let made = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_owned()]).unwrap();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(made.signing_key.serialize_der()));
    let provider = Arc::new(tokio_rustls::rustls::crypto::aws_lc_rs::default_provider());
    let config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![made.cert.der().clone()], key)
        .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let asked = Arc::new(AtomicUsize::new(0));
    let answer = Arc::new(Mutex::new(("200 OK".to_owned(), body)));
    let (count, what) = (Arc::clone(&asked), Arc::clone(&answer));
    let acceptor = TlsAcceptor::from(Arc::new(config));
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let Ok(mut tls) = acceptor.accept(tcp).await else {
                continue;
            };
            count.fetch_add(1, Ordering::SeqCst);
            let _ = tls.read(&mut [0; 2048]).await;
            let (status, body) = what.lock().unwrap().clone();
            let text = format!(
                "HTTP/1.1 {status}\r\nlocation: /other\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = tls.write_all(text.as_bytes()).await;
            let _ = tls.shutdown().await;
        }
    });
    Issuer {
        address: format!("https://127.0.0.1:{port}/jwks"),
        ca: made.cert.pem(),
        asked,
        answer,
    }
}

impl Issuer {
    fn trust(&self) -> JwtTrust {
        JwtTrust {
            jwks_url: self.address.clone(),
            ca: self.ca.clone(),
            ..JwtTrust::default()
        }
    }

    fn says(&self, status: &str, body: &str) {
        *self.answer.lock().unwrap() = (status.to_owned(), body.to_owned());
    }

    fn times(&self) -> usize {
        self.asked.load(Ordering::SeqCst)
    }
}

async fn ask(held: &Arc<IssuerKeys>, trust: JwtTrust, kid: &'static str, now: i64) -> Option<bool> {
    let held = Arc::clone(held);
    let found = move || held.fetched("m1", &trust, kid, now);
    match tokio::task::spawn_blocking(found).await.unwrap() {
        Ok(keys) => Some(keys.has(kid)),
        Err(AuthError::Refused(Refusal::TokenKeysUnavailable)) => None,
        Err(other) => panic!("{other:?}"),
    }
}

/// K1, K2
#[tokio::test(flavor = "multi_thread")]
async fn kept_for_an_hour_and_read_again_for_a_new_key_once_a_minute() {
    let there = issuer(list(&["k1"])).await;
    let held = Arc::new(IssuerKeys::default());
    assert_eq!(ask(&held, there.trust(), "k1", 0).await, Some(true));
    assert_eq!(
        ask(&held, there.trust(), "k1", FRESH_MS - 1).await,
        Some(true)
    );
    assert_eq!(there.times(), 1);
    // The key was turned. Within a minute of the last reading the address is not asked.
    let held = Arc::new(IssuerKeys::default());
    assert_eq!(ask(&held, there.trust(), "k1", 0).await, Some(true));
    there.says("200 OK", &list(&["k2"]));
    assert_eq!(
        ask(&held, there.trust(), "k2", AGAIN_MS - 1).await,
        Some(false)
    );
    assert_eq!(there.times(), 2);
    assert_eq!(ask(&held, there.trust(), "k2", AGAIN_MS).await, Some(true));
    assert_eq!(there.times(), 3);
}

/// K3
#[tokio::test(flavor = "multi_thread")]
async fn no_redirect_no_other_ca_no_long_answer_no_plain_http() {
    let there = issuer(list(&["k1"])).await;
    let other = issuer(list(&["k1"])).await;
    let new = || Arc::new(IssuerKeys::default());
    let mut wrong = there.trust();
    wrong.ca = other.ca.clone();
    assert_eq!(ask(&new(), wrong, "k1", 0).await, None);
    assert_eq!(there.times(), 0);
    let mut plain = there.trust();
    plain.jwks_url = plain.jwks_url.replace("https:", "http:");
    assert_eq!(ask(&new(), plain, "k1", 0).await, None);
    there.says("302 Found", &list(&["k1"]));
    assert_eq!(ask(&new(), there.trust(), "k1", 0).await, None);
    assert_eq!(there.times(), 1);
    there.says("200 OK", &" ".repeat(MAX_JWKS_BYTES + 1));
    assert_eq!(ask(&new(), there.trust(), "k1", 0).await, None);
    there.says("200 OK", "not a key list");
    assert_eq!(ask(&new(), there.trust(), "k1", 0).await, None);
}

/// K4
#[tokio::test(flavor = "multi_thread")]
async fn an_old_list_is_not_used_and_a_changed_address_forgets_it() {
    let there = issuer(list(&["k1"])).await;
    let held = Arc::new(IssuerKeys::default());
    assert_eq!(ask(&held, there.trust(), "k1", 0).await, Some(true));
    there.says("500 Internal Server Error", "");
    assert_eq!(
        ask(&held, there.trust(), "k1", FRESH_MS - 1).await,
        Some(true)
    );
    assert_eq!(ask(&held, there.trust(), "k1", FRESH_MS).await, None);
    assert_eq!(there.times(), 2);
    let held = Arc::new(IssuerKeys::default());
    there.says("200 OK", &list(&["k1"]));
    assert_eq!(ask(&held, there.trust(), "k1", 0).await, Some(true));
    let other = issuer(list(&["k9"])).await;
    assert_eq!(ask(&held, other.trust(), "k1", 1).await, Some(false));
}
