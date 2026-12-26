//! Forwarding of the audit (docs/tests/sv-server.md, Y). The log server here is made for the test.
use crate::samples::{World, input, syslog};
use crate::support::{OWNER, Server};
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
use rustls::ServerConfig;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use serde_json::{Value, json};
use std::sync::atomic::{AtomicU8, Ordering::SeqCst};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use sv_core::{AuditEvent, Context};
use sv_types::{ChainReport, ChainState, Dashboard, Outcome};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

const SET: &str = "/api/v1/settings/syslog";
const GOOD: u8 = 0;
/// Reads everything and keeps the connection open.
const SILENT: u8 = 1;
/// Closes in the middle.
const BREAKS: u8 = 2;

pub(crate) struct LogServer {
    port: u16,
    ca: String,
    pub(crate) lines: Arc<Mutex<Vec<String>>>,
    mode: Arc<AtomicU8>,
}

/// CA, and a certificate for the name with its key.
fn made_up(name: &str) -> (String, String) {
    let key = KeyPair::generate().unwrap();
    let mut p = CertificateParams::new(Vec::new()).unwrap();
    p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca = p.self_signed(&key).unwrap().pem();
    let issuer = Issuer::new(p, key);
    let key = KeyPair::generate().unwrap();
    let leaf = CertificateParams::new(vec![name.to_owned()]).unwrap();
    let leaf = leaf.signed_by(&key, &issuer).unwrap();
    (ca, leaf.pem() + &key.serialize_pem())
}

/// Octet counting of RFC 5425.
fn split(mut data: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    while let Some(at) = data.iter().position(|b| *b == b' ') {
        let len: usize = std::str::from_utf8(&data[..at]).unwrap().parse().unwrap();
        let Some(text) = data.get(at + 1..at + 1 + len) else {
            break;
        };
        out.push(String::from_utf8(text.to_vec()).unwrap());
        data = &data[at + 1 + len..];
    }
    out
}

impl LogServer {
    pub(crate) async fn start(name: &str) -> Self {
        let (ca, pem) = made_up(name);
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from_pem_slice(pem.as_bytes()).unwrap()],
                PrivateKeyDer::from_pem_slice(pem.as_bytes()).unwrap(),
            )
            .unwrap();
        let tls = TlsAcceptor::from(Arc::new(config));
        let to = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let me = Self {
            port: to.local_addr().unwrap().port(),
            ca,
            lines: Arc::default(),
            mode: Arc::default(),
        };
        let (lines, mode) = (me.lines.clone(), me.mode.clone());
        tokio::spawn(async move {
            while let Ok((tcp, _)) = to.accept().await {
                let (tls, lines, mode) = (tls.clone(), lines.clone(), mode.load(SeqCst));
                tokio::spawn(async move {
                    let Ok(mut s) = tls.accept(tcp).await else {
                        return;
                    };
                    let mut data = Vec::new();
                    if mode == BREAKS {
                        let mut few = [0; 100];
                        let _ = s.read(&mut few).await;
                        return;
                    }
                    if s.read_to_end(&mut data).await.is_ok() {
                        lines.lock().unwrap().extend(split(&data));
                    }
                    if mode == SILENT {
                        tokio::time::sleep(Duration::from_secs(60)).await;
                    }
                    let _ = s.shutdown().await;
                });
            }
        });
        me
    }
    fn settings(&self) -> Value {
        syslog(self.port, &self.ca)
    }
    /// The numbers of the records that arrived, in the order of their arrival.
    pub(crate) fn seqs(&self) -> Vec<u64> {
        let all = self.lines.lock().unwrap();
        all.iter()
            .filter_map(|l| content(l)["seq"].as_u64())
            .collect()
    }
    pub(crate) async fn until(&self, seq: u64) {
        let start = Instant::now();
        while self.seqs().last().is_none_or(|s| *s < seq) {
            assert!(
                start.elapsed().as_secs() < 30,
                "{seq} did not arrive: {:?}",
                self.seqs().last()
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}
pub(crate) fn content(line: &str) -> Value {
    serde_json::from_str(line.split_once("] ").unwrap_or(("", "null")).1).unwrap()
}
pub(crate) fn head(s: &Server) -> u64 {
    s.app().vault.audit_head().unwrap().seq
}
pub(crate) async fn switch_on(w: &World, log: &LogServer) {
    let o = w.owner.step_up(&w.s).await;
    o.put(SET, &log.settings()).await.is(200);
}
pub(crate) async fn codes(w: &World) -> Vec<String> {
    let d: Dashboard = w.owner.get("/api/v1/dashboard").await.is(200).to();
    d.warnings.into_iter().map(|w| w.code).collect()
}
async fn chain(p: &crate::people::Person) -> ChainReport {
    p.get("/api/v1/audit/verify").await.is(200).to()
}

/// Y1, Y6, Y8.
#[tokio::test(flavor = "multi_thread")]
async fn every_record_arrives_once_and_in_order() {
    let w = World::new().await;
    let log = LogServer::start("localhost").await;
    assert!(codes(&w).await.contains(&"syslog_off".to_owned()));
    assert_eq!(chain(&w.owner).await.state, ChainState::NotCompared);
    let r = w
        .owner
        .step_up(&w.s)
        .await
        .post(&format!("{SET}/test"), &log.settings())
        .await;
    assert_eq!(r.is(200).json()["ok"], true);
    assert!(log.lines.lock().unwrap()[0].contains(" test - {\"test\""));
    switch_on(&w, &log).await;
    log.until(head(&w.s)).await;
    w.owner
        .post("/api/v1/secrets", &input("erp/new"))
        .await
        .is(200);
    let end = head(&w.s);
    log.until(end).await;
    assert_eq!(log.seqs(), (1..=end).collect::<Vec<_>>());
    // Forwarding writes nothing into the chain, so it comes to rest.
    tokio::time::sleep(Duration::from_millis(2500)).await;
    assert_eq!((head(&w.s), log.seqs().len() as u64), (end, end));
    assert!(codes(&w).await.iter().all(|c| !c.starts_with("syslog")));
    assert_eq!(chain(&w.owner).await.state, ChainState::Complete);
}

/// Y2.
#[tokio::test(flavor = "multi_thread")]
async fn a_server_that_is_not_ours_gets_nothing() {
    let w = World::new().await;
    let (wrong_name, right) = (
        LogServer::start("other.example").await,
        LogServer::start("localhost").await,
    );
    let mut wrong_ca = right.settings();
    wrong_ca["ca_pem"] = json!(wrong_name.ca);
    let o = w.owner.step_up(&w.s).await;
    for bad in [wrong_name.settings(), wrong_ca] {
        let r = o.post(&format!("{SET}/test"), &bad).await.is(200).json();
        assert!(
            r["ok"] == false && r["message"].as_str().unwrap().contains("certificate"),
            "{r}"
        );
        o.put(SET, &bad).await.is(200);
        tokio::time::sleep(Duration::from_millis(1500)).await;
    }
    assert!(wrong_name.lines.lock().unwrap().is_empty() && right.lines.lock().unwrap().is_empty());
    assert!(codes(&w).await.contains(&"syslog_down".to_owned()));
    let mut none = right.settings();
    none["ca_pem"] = json!("");
    o.put(SET, &none).await.fails(400, "invalid");
}

/// Y3, Y4.
#[tokio::test(flavor = "multi_thread")]
async fn a_bad_log_server_holds_nothing_up_and_nothing_gets_lost() {
    let w = World::new().await;
    let log = LogServer::start("localhost").await;
    let record = || {
        let e = AuditEvent::new("test.speed", Outcome::Success);
        w.s.app().vault.record(&Context::system("test"), e).unwrap();
    };
    log.mode.store(SILENT, SeqCst);
    switch_on(&w, &log).await;
    log.until(1).await;
    // While the forwarder waits for the answer that never comes, records go on at once.
    let start = Instant::now();
    (0..200).for_each(|_| record());
    assert!(start.elapsed().as_secs() < 5, "{:?}", start.elapsed());
    let start = Instant::now();
    while !codes(&w).await.contains(&"syslog_down".to_owned()) {
        assert!(start.elapsed().as_secs() < 30);
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    // Not confirmed, so the check of the chain does not rely on it.
    assert_eq!(chain(&w.owner).await.state, ChainState::NotCompared);
    let taken = log.seqs().len();
    log.mode.store(BREAKS, SeqCst);
    switch_on(&w, &log).await;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    log.mode.store(GOOD, SeqCst);
    switch_on(&w, &log).await;
    let end = head(&w.s);
    log.until(end).await;
    // Sent again from the first one that was not confirmed.
    let again = log.seqs().split_off(taken);
    assert_eq!(again, (1..=again.len() as u64).collect::<Vec<_>>());
    assert!(again.len() as u64 >= end);
}

/// Y5, Y6: the files of a stopped server are changed by hand.
#[tokio::test(flavor = "multi_thread")]
async fn it_goes_on_after_a_restart_and_finds_an_old_copy_of_the_database() {
    let log = LogServer::start("localhost").await;
    let s = Server::start().await;
    let code = s.setup_code();
    let shares = s.set_up().await;
    let owner = s
        .enrol("local", OWNER, crate::support::PASSWORD, &code)
        .await;
    let put = owner.step_up(&s).await.put(SET, &log.settings()).await;
    put.is(200);
    log.until(head(&s)).await;
    let s = s.again().await;
    let db = sv_server::setup::vault_file(&s.app().config.data_dir);
    s.shares("/api/v1/unseal", &shares[..3]).await;
    let end = head(&s);
    log.until(end).await;
    assert_eq!(log.seqs(), (1..=end).collect::<Vec<_>>());
    let client = crate::people::Person {
        client: crate::support::Client::new(
            s.running.address,
            &s.app().tls.ca_pem().unwrap(),
            None,
        )
        .with("cookie", owner.client.header("cookie"))
        .with("x-csrf-token", owner.client.header("x-csrf-token")),
        ..owner.clone()
    };
    assert_eq!(chain(&client).await.state, ChainState::Complete);

    // The old copy: everything after it is gone.
    let config = s.running.app.config.clone();
    let hooks = s.running.app.hooks.clone();
    let Server {
        running,
        clock,
        dir,
    } = s;
    running.stop().await;
    let old = std::fs::read(&db).unwrap();
    let s = Server {
        running: sv_server::start(config.clone(), hooks.clone())
            .await
            .unwrap(),
        clock,
        dir,
    };
    s.shares("/api/v1/unseal", &shares[..3]).await;
    let e = AuditEvent::new("test.hidden", Outcome::Success);
    s.app().vault.record(&Context::system("test"), e).unwrap();
    log.until(head(&s)).await;
    // The mark is written after the server has the records.
    tokio::time::sleep(Duration::from_millis(500)).await;
    let Server {
        running,
        clock,
        dir,
    } = s;
    running.stop().await;
    std::fs::write(&db, old).unwrap();
    let s = Server {
        running: sv_server::start(config, hooks).await.unwrap(),
        clock,
        dir,
    };
    s.shares("/api/v1/unseal", &shares[..3]).await;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let client = s.client();
    let c = client
        .with("cookie", owner.client.header("cookie"))
        .with("x-csrf-token", owner.client.header("x-csrf-token"));
    let d: Dashboard = c.get("/api/v1/dashboard").await.is(200).to();
    assert!(d.warnings.iter().any(|w| w.code == "chain_broken"));
    // The records of the other chain were forwarded and confirmed since. That does not make it the right one.
    log.until(head(&s)).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    for _ in 0..2 {
        let report: ChainReport = c.get("/api/v1/audit/verify").await.is(200).to();
        assert_eq!(report.state, ChainState::Damaged);
        let d: Dashboard = c.get("/api/v1/dashboard").await.is(200).to();
        assert!(d.warnings.iter().any(|w| w.code == "chain_broken"));
    }
}
