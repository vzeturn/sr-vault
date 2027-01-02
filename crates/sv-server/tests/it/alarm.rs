//! Warnings that nobody is there to see. Cases WA1 to WA6 of docs/tests/sv-server.md.
use crate::support::Server;
use serde_json::{Value, json};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use sv_core::Context;
use sv_server::alarm::{ACTION, look, name};
use sv_types::{Severity, Warning};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};

const HOUR: i64 = 3_600_000;
const DAY: i64 = 24 * HOUR;
const DASHBOARD: &str = "/api/v1/dashboard";

/// The codes of the warnings that were told, in order.
fn told(s: &Server) -> Vec<String> {
    let all = s
        .app()
        .vault
        .audit_since(&Context::system("test"), 0, 10_000);
    let all = all.unwrap().into_iter().filter(|r| r.action == ACTION);
    all.map(|r| r.target_id.unwrap_or_default()).collect()
}

/// How severe the warnings with this code were when they were told.
fn severities(s: &Server, code: &str) -> Vec<String> {
    let all = s
        .app()
        .vault
        .audit_since(&Context::system("test"), 0, 10_000);
    let of = |r: sv_types::AuditRecord| r.details.get("severity").cloned().unwrap_or_default();
    all.unwrap()
        .into_iter()
        .filter(|r| r.action == ACTION && r.target_id.as_deref() == Some(code))
        .map(of)
        .collect()
}

fn times(s: &Server, code: &str) -> usize {
    told(s).iter().filter(|c| *c == code).count()
}

/// The certificate of the vault ends in so many days.
fn days_before_the_end(s: &Server, days: i64) {
    let end = s.app().tls.info().unwrap().not_after;
    s.clock.advance(end - s.now() - days * DAY);
}

/// A log server of the company: everything that it got, and its CA.
async fn log_server() -> (Value, Arc<Mutex<String>>) {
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
    let got = Arc::new(Mutex::new(String::new()));
    let all = Arc::clone(&got);
    let acceptor = TlsAcceptor::from(Arc::new(config));
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let Ok(mut tls) = acceptor.accept(tcp).await else {
                continue;
            };
            let mut data = Vec::new();
            if tls.read_to_end(&mut data).await.is_ok() {
                all.lock()
                    .unwrap()
                    .push_str(&String::from_utf8_lossy(&data));
                let _ = tls.shutdown().await;
            }
        }
    });
    let settings = json!({
        "enabled": true, "host": "127.0.0.1", "port": port, "ca_pem": made.cert.pem(),
    });
    (settings, got)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_certificate_near_its_end_reaches_the_log_server_once_with_nobody_signed_in() {
    let s = Server::start().await;
    let owner = s.owner().await;
    let (settings, got) = log_server().await;
    owner.step_up(&s).await;
    owner
        .put("/api/v1/settings/syslog", &settings)
        .await
        .is(200);
    look(s.app());
    assert_eq!(times(&s, "tls_expiring"), 0);

    // Nobody signs in any more, and the certificate comes near its end.
    days_before_the_end(&s, 10);
    for _ in 0..3 {
        look(s.app());
        s.clock.advance(HOUR);
    }
    assert_eq!(times(&s, "tls_expiring"), 1);

    let (stop, stopped) = tokio::sync::watch::channel(false);
    let running = tokio::spawn(sv_server::syslog::run(Arc::clone(s.app()), stopped));
    s.app().forwarder.changed();
    let last = || {
        let head = s
            .app()
            .vault
            .audit_since(&Context::system("test"), 0, 10_000);
        head.unwrap().last().unwrap().hash.clone()
    };
    for _ in 0..200 {
        if got.lock().unwrap().contains(&last()) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let text = got.lock().unwrap().clone();
    assert!(text.contains(&last()), "not everything arrived");
    assert_eq!(text.matches("tls_expiring").count(), 1, "{text}");
    let _ = stop.send(true);
    let _ = running.await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_same_warning_is_told_once_and_once_more_when_it_becomes_critical() {
    let s = Server::start().await;
    s.owner().await;
    days_before_the_end(&s, 15);
    look(s.app());
    let first = told(&s);
    assert!(first.contains(&"tls_expiring".to_owned()), "{first:?}");
    // Up to seven days and eight hours before the end.
    for _ in 0..23 {
        s.clock.advance(8 * HOUR);
        look(s.app());
    }
    assert_eq!(times(&s, "tls_expiring"), 1);
    for _ in 0..15 {
        s.clock.advance(8 * HOUR);
        look(s.app());
    }
    assert_eq!(severities(&s, "tls_expiring"), ["warning", "critical"]);
}

#[test]
fn only_the_numbers_of_the_text_are_the_same_warning() {
    let of = |severity, message: &str| {
        name(&Warning {
            severity,
            code: "machine_secret_ending".into(),
            message: message.into(),
        })
    };
    let normal = |message: &str| of(Severity::Warning, message);
    let first = normal("The secret id of the machine 101 ends in 9 days.");
    assert_eq!(
        first,
        normal("The secret id of the machine 101 ends in 8 days.")
    );
    assert_ne!(
        first,
        normal("The secret id of the machine 102 ends in 9 days.")
    );
    for end in ["ends in 9 days.", "ends within a day.", "has ended."] {
        assert_ne!(
            normal(&format!("The secret id of the machine Kiosk 1 {end}")),
            normal(&format!("The secret id of the machine Kiosk 2 {end}")),
        );
    }
    let critical = of(
        Severity::Critical,
        "The secret id of the machine 101 ends in 7 days.",
    );
    assert_ne!(first, critical);
}

#[tokio::test(flavor = "multi_thread")]
async fn one_that_comes_back_after_a_day_is_told_again_and_within_a_day_not() {
    let s = Server::start().await;
    s.owner().await;
    let backups = &s.app().backups;
    backups.set_failed(Some(s.now()));
    look(s.app());
    assert_eq!(times(&s, "backup_failed"), 1);
    for (away, expected) in [(2 * HOUR, 1), (DAY + HOUR, 2)] {
        backups.set_failed(None);
        s.clock.advance(away);
        look(s.app());
        backups.set_failed(Some(s.now()));
        look(s.app());
        assert_eq!(times(&s, "backup_failed"), expected);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_sealed_vault_and_one_in_its_setup_tell_nothing() {
    let s = Server::start().await;
    look(s.app());
    let shares = s.init().await;
    look(s.app());
    assert!(told(&s).is_empty(), "the shares are not confirmed");
    s.shares("/api/v1/init/confirm", &shares[..3]).await;
    s.app().vault.seal(&Context::system("test")).unwrap();
    look(s.app());
    assert!(s.app().vault.status().sealed);
    s.shares("/api/v1/unseal", &shares[..3]).await;
    assert!(told(&s).is_empty(), "the vault was sealed");
    // There was something to tell.
    look(s.app());
    assert!(!told(&s).is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_vault_without_a_copy_outside_says_so_until_one_is_set() {
    let s = Server::start().await;
    let owner = s.owner().await;
    let codes = async || {
        let seen = owner.get(DASHBOARD).await.is(200).json();
        let all = seen["warnings"].as_array().unwrap().clone();
        all.iter()
            .map(|w| w["code"].as_str().unwrap().to_owned())
            .collect::<Vec<_>>()
    };
    assert!(codes().await.contains(&"copy_off".to_owned()));
    owner.step_up(&s).await;
    let mut body = crate::outside::target("files.example.test", "in");
    owner.put("/api/v1/outside", &body).await.is(200);
    assert!(!codes().await.contains(&"copy_off".to_owned()));
    body["enabled"] = json!(false);
    owner.put("/api/v1/outside", &body).await.is(200);
    assert!(codes().await.contains(&"copy_off".to_owned()));
}
