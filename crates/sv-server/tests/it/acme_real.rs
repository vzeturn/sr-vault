//! The same vault against a real ACME server: Pebble in a throw-away container. It needs Docker on Linux,
//! because the container uses the network of the host: Pebble checks the challenge on 127.0.0.1.

use crate::acme_ca::probe;
use crate::samples::World;
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
use serde_json::json;
use std::net::SocketAddr;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
use std::time::Duration;
use sv_core::Context;
use sv_server::acme;
use sv_types::AcmeInput;
use tokio::net::{TcpListener, TcpStream};

const IMAGE: &str = "ghcr.io/letsencrypt/pebble@sha256:c156cabea562e43ed0060bddc03539c07de40e311b52c6b0e5ea710a496e56b8";
const NAME: &str = "vault.example.com";

/// The port that Pebble checks. It leads to the vault while `open`.
struct Door {
    port: u16,
    open: Arc<AtomicBool>,
    passed: Arc<AtomicUsize>,
}

async fn door(vault: SocketAddr) -> Door {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let open = Arc::new(AtomicBool::new(true));
    let passed = Arc::new(AtomicUsize::new(0));
    let (is_open, count) = (open.clone(), passed.clone());
    tokio::spawn(async move {
        while let Ok((mut from, _)) = listener.accept().await {
            if !is_open.load(SeqCst) {
                continue;
            }
            count.fetch_add(1, SeqCst);
            tokio::spawn(async move {
                if let Ok(mut to) = TcpStream::connect(vault).await {
                    let _ = tokio::io::copy_bidirectional(&mut from, &mut to).await;
                }
            });
        }
    });
    Door { port, open, passed }
}

/// The container. Gone when the test ends, and its log is shown when the test fails.
struct Pebble {
    name: String,
    url: String,
    ca_pem: String,
    _files: tempfile::TempDir,
}

impl Drop for Pebble {
    fn drop(&mut self) {
        if std::thread::panicking() {
            let _ = Command::new("docker").args(["logs", &self.name]).status();
        }
        let _ = Command::new("docker")
            .args(["rm", "-f", &self.name])
            .output();
    }
}

fn free_port() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

async fn pebble(checked_port: u16) -> Pebble {
    // The certificate of Pebble's own HTTPS, from a CA made for this run.
    let ca_key = KeyPair::generate().unwrap();
    let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_pem = ca.self_signed(&ca_key).unwrap().pem();
    let key = KeyPair::generate().unwrap();
    let cert = CertificateParams::new(vec!["127.0.0.1".to_owned()])
        .unwrap()
        .signed_by(&key, &Issuer::new(ca, ca_key))
        .unwrap();
    let (api, management) = (free_port(), free_port());
    let files = tempfile::tempdir().unwrap();
    let config = json!({ "pebble": {
        "listenAddress": format!("127.0.0.1:{api}"),
        "managementListenAddress": format!("127.0.0.1:{management}"),
        "certificate": "/work/cert.pem",
        "privateKey": "/work/key.pem",
        "httpPort": free_port(),
        "tlsPort": checked_port,
        "ocspResponderURL": "",
        "externalAccountBindingRequired": false,
    }});
    for (file, text) in [
        ("cert.pem", cert.pem()),
        ("key.pem", key.serialize_pem()),
        ("pebble.json", config.to_string()),
    ] {
        std::fs::write(files.path().join(file), text).unwrap();
    }
    let name = format!("sv-acme-pebble-{}", std::process::id());
    let pebble = Pebble {
        name: name.clone(),
        url: format!("https://127.0.0.1:{api}/dir"),
        ca_pem,
        _files: files,
    };
    let volume = format!("{}:/work:ro", pebble._files.path().display());
    let status = Command::new("docker")
        .args(["run", "-d", "--name", &name, "--network", "host"])
        .args(["--add-host", &format!("{NAME}:127.0.0.1"), "-v", &volume])
        // No pause, no made-up bad nonce, and every order is checked again.
        .args([
            "-e",
            "PEBBLE_VA_NOSLEEP=1",
            "-e",
            "PEBBLE_WFE_NONCEREJECT=0",
        ])
        .args(["-e", "PEBBLE_AUTHZREUSE=0"])
        .args([IMAGE, "-config", "/work/pebble.json"])
        .status()
        .expect("docker");
    assert!(status.success(), "Pebble did not start");
    for _ in 0..300 {
        if TcpStream::connect(("127.0.0.1", api)).await.is_ok() {
            return pebble;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("Pebble does not listen");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs Docker"]
async fn a_real_acme_server_issues_renews_and_a_refused_challenge_changes_nothing() {
    let w = World::new().await;
    w.owner.step_up(&w.s).await;
    let address = json!({ "url": format!("https://{NAME}"), "names": [] });
    w.owner.put("/api/v1/tls/address", &address).await.is(200);
    let vault = w.s.running.address;
    let served = || async move { probe(vault, NAME, &[b"http/1.1"]).await.unwrap().leaf };
    let door = door(vault).await;
    let pebble = pebble(door.port).await;
    let before = served().await;

    let input = AcmeInput {
        directory_url: pebble.url.clone(),
        email: "it@example.com".into(),
        eab_key_id: String::new(),
        eab_hmac_key: String::new(),
        ca_pem: pebble.ca_pem.clone(),
    };
    // As a handler runs: saving waits for the firewall step.
    tokio::task::block_in_place(|| acme::save(w.s.app(), &Context::system("test"), &input))
        .unwrap();

    // First issue.
    acme::turn(w.s.app()).await;
    let state = acme::state(w.s.app());
    assert_eq!(state.error, "", "{}", state.problem);
    assert!(state.in_use);
    let first = served().await;
    assert_ne!(first, before);
    let (_, cert) = x509_parser::parse_x509_certificate(&first).unwrap();
    assert!(cert.issuer().to_string().contains("Pebble"));
    let checks = door.passed.load(SeqCst);
    assert!(checks > 0);

    // Renewal, when the clock says so.
    // Pebble takes an old check once in a hundred orders, also when it is told never to: then the next one is looked at.
    let mut state = state;
    for _ in 0..3 {
        w.s.clock.set(state.next_order.unwrap());
        acme::turn(w.s.app()).await;
        state = acme::state(w.s.app());
        assert_eq!(state.error, "", "{}", state.problem);
        if door.passed.load(SeqCst) > checks {
            break;
        }
    }
    let mut kept = served().await;
    assert_ne!(kept, first);
    assert!(door.passed.load(SeqCst) > checks);

    // The challenge cannot be checked: the certificate stays.
    door.open.store(false, SeqCst);
    for _ in 0..3 {
        w.s.clock.set(state.next_order.unwrap());
        acme::turn(w.s.app()).await;
        state = acme::state(w.s.app());
        if !state.error.is_empty() {
            break;
        }
        kept = served().await;
    }
    assert_eq!(state.error, "challenge", "{}", state.problem);
    assert!(state.failing_since.is_some());
    assert_eq!(served().await, kept);
}
