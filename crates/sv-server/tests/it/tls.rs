//! The certificate from outside (docs/tests/sv-server.md, Q). The CAs here are made for the test.
use crate::people::Person;
use crate::support::{Client, Reply, Server};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use p12_keystore::{Certificate, KeyStore, KeyStoreEntry, PrivateKeyChain};
use rcgen::{
    BasicConstraints, CertificateParams, CertificateSigningRequestParams, DnType,
    ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, PKCS_RSA_SHA256, RsaKeySize,
};
use serde_json::{Value, json};
use std::os::unix::fs::PermissionsExt as _;
use sv_types::{CsrAnswer, TlsInfo};
use time::{Duration, OffsetDateTime};

const TLS: &str = "/api/v1/tls";
const CSR: &str = "/api/v1/tls/csr";
const IMPORT: &str = "/api/v1/tls/import";

struct Ca {
    pem: String,
    der: Vec<u8>,
    issuer: Issuer<'static, KeyPair>,
}
/// A CA of its own, or one below `above`.
fn ca(name: &str, above: Option<&Ca>) -> Ca {
    let key = KeyPair::generate().unwrap();
    let mut p = CertificateParams::new(Vec::new()).unwrap();
    p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    p.distinguished_name.push(DnType::CommonName, name);
    let made = match above {
        Some(a) => p.signed_by(&key, &a.issuer).unwrap(),
        None => p.self_signed(&key).unwrap(),
    };
    Ca {
        pem: made.pem(),
        der: made.der().to_vec(),
        issuer: Issuer::new(p, key),
    }
}
fn params() -> CertificateParams {
    let mut p = CertificateParams::new(vec!["localhost".to_owned()]).unwrap();
    p.distinguished_name.push(DnType::CommonName, "the vault");
    p
}
impl Ca {
    /// Certificate and key as PEM.
    fn leaf(&self, p: &CertificateParams) -> (String, String) {
        let key = KeyPair::generate().unwrap();
        let leaf = p.signed_by(&key, &self.issuer).unwrap();
        (leaf.pem(), key.serialize_pem())
    }
}
fn pem(cert: &str, key: Option<&str>) -> Value {
    json!({ "certificate_pem": cert, "private_key_pem": key, "pfx_base64": null, "pfx_password": null })
}
/// The text of a key without its head: what may never be seen anywhere.
fn body(key: &str) -> String {
    key.lines().nth(1).unwrap().to_owned()
}
async fn refused(o: &Person, input: &Value, part: &str) {
    let r = o.post(IMPORT, input).await.fails(400, "invalid");
    assert!(r.text().contains(part), "{part}: {}", r.text());
}
async fn meets(s: &Server, ca: &str) -> bool {
    let c = Client::new(s.client().address, ca, None);
    c.tls(false).await.is_ok()
}
fn mode(s: &Server, name: &str) -> Option<u32> {
    let path = s.app().config.data_dir.join("tls").join(name);
    Some(std::fs::metadata(path).ok()?.permissions().mode() & 0o777)
}

/// Q1, Q2.
#[tokio::test(flavor = "multi_thread")]
async fn a_request_is_answered_and_its_key_never_leaves() {
    let s = Server::start().await;
    let o = s.owner().await;
    let first: TlsInfo = o.get(TLS).await.is(200).to();
    assert!(first.self_issued && first.names.contains(&"localhost".to_owned()));
    let internal = o.get("/api/v1/tls/ca").await.is(200).text();
    assert!(internal.contains("BEGIN CERTIFICATE") && !internal.contains("PRIVATE"));

    o.step_up(&s).await;
    for bad in [
        json!({ "common_name": "", "names": [] }),
        json!({ "common_name": "", "names": ["https://vault.example"] }),
        json!({ "common_name": "x".repeat(65), "names": ["vault.example"] }),
    ] {
        o.post(CSR, &bad).await.fails(400, "invalid");
    }
    assert!(mode(&s, "request.key").is_none());
    let ask = json!({ "common_name": "vault", "names": ["localhost", "10.0.0.20"] });
    let old: CsrAnswer = o.post(CSR, &ask).await.is(200).to();
    let r = o.post(CSR, &ask).await.is(200);
    let new: CsrAnswer = r.to();
    assert!(!r.text().contains("PRIVATE"));
    assert_eq!(mode(&s, "request.key"), Some(0o600));
    let request_key =
        std::fs::read_to_string(s.app().config.data_dir.join("tls/request.key")).unwrap();

    let company = ca("company", None);
    let sign = |csr: &str| {
        let p = CertificateSigningRequestParams::from_pem(csr).unwrap();
        p.signed_by(&company.issuer).unwrap().pem()
    };
    // Only the last request counts.
    refused(&o, &pem(&sign(&old.csr_pem), None), "last request").await;
    assert!(!meets(&s, &company.pem).await);
    let done = o
        .post(IMPORT, &pem(&sign(&new.csr_pem), None))
        .await
        .is(200);
    let info: TlsInfo = done.to();
    assert!(!info.self_issued && info.names.contains(&"10.0.0.20".to_owned()));
    assert!(meets(&s, &company.pem).await && !meets(&s, &internal).await);
    // The key is used up and in no answer, and the audit says what is in use now.
    assert_eq!(mode(&s, "request.key"), None);
    assert_eq!(mode(&s, "server.pem"), Some(0o600));
    let c = Client::new(s.client().address, &company.pem, None);
    let o = Person {
        client: Client {
            headers: o.client.headers.clone(),
            ..c
        },
        ..o
    };
    let shown: TlsInfo = o.get(TLS).await.is(200).to();
    assert_eq!(shown.fingerprint_sha256, info.fingerprint_sha256);
    refused(&o, &pem(&sign(&new.csr_pem), None), "No request waits").await;
    let audit = format!("{:?}{:?}", s.audit("tls.import"), s.audit("tls.csr"));
    assert!(audit.contains(&info.fingerprint_sha256));
    let get = o.get("/api/v1/tls/ca").await.text();
    for text in [&audit, &done.text(), &get, &o.get(TLS).await.text()] {
        assert!(!text.contains(&body(&request_key)) && !text.contains("PRIVATE"));
    }
    // It is still there after a restart, and the daily look leaves it alone.
    let s = s.again().await;
    s.app().tls.refresh(&["other.example".into()]).unwrap();
    assert!(meets(&s, &company.pem).await);
}

/// Q3, Q4.
#[tokio::test(flavor = "multi_thread")]
async fn a_certificate_nobody_would_take_changes_nothing() {
    let s = Server::start().await;
    let o = s.owner().await;
    o.step_up(&s).await;
    let before: TlsInfo = o.get(TLS).await.is(200).to();
    let company = ca("company", None);
    let now = OffsetDateTime::now_utc();
    let with = |change: &dyn Fn(&mut CertificateParams)| {
        let mut p = params();
        change(&mut p);
        let (cert, key) = company.leaf(&p);
        pem(&cert, Some(&key))
    };
    let ended = with(&|p| {
        p.not_before = now - Duration::days(9);
        p.not_after = now - Duration::days(1);
    });
    refused(&o, &ended, "has ended").await;
    refused(
        &o,
        &with(&|p| p.not_before = now + Duration::days(1)),
        "not valid yet",
    )
    .await;
    let is_ca = with(&|p| p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained));
    refused(&o, &is_ca, "of a CA").await;
    refused(
        &o,
        &with(&|p| p.subject_alt_names.clear()),
        "no server name",
    )
    .await;
    let client = with(&|p| p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth]);
    refused(&o, &client, "not meant for a server").await;

    let (cert, key) = company.leaf(&params());
    let foreign = company.leaf(&params()).1;
    refused(&o, &pem(&cert, Some(&foreign)), "does not belong").await;
    refused(&o, &pem(&cert, None), "No request waits").await;
    refused(&o, &pem("rubbish", Some(&key)), "1 and 10").await;
    refused(&o, &pem(&cert, Some("rubbish")), "private key is not valid").await;
    let locked = key.replace("PRIVATE KEY", "ENCRYPTED PRIVATE KEY");
    refused(&o, &pem(&cert, Some(&locked)), "PFX").await;
    refused(&o, &pem(&cert.repeat(11), Some(&key)), "1 and 10").await;
    refused(&o, &pem("", None), "either").await;
    let mut both = pem(&cert, Some(&key));
    both["pfx_base64"] = json!("AAAA");
    refused(&o, &both, "either").await;

    // The same certificate, but said to be signed with SHA-1: the last byte of the name of the algorithm.
    let rsa = KeyPair::generate_rsa_for(&PKCS_RSA_SHA256, RsaKeySize::_2048).unwrap();
    let mut der = params().self_signed(&rsa).unwrap().der().to_vec();
    let sha256 = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
    for at in 0..der.len() - sha256.len() {
        if der[at..].starts_with(&sha256) {
            der[at + sha256.len() - 1] = 5;
        }
    }
    let text = STANDARD.encode(&der);
    let weak = format!("-----BEGIN CERTIFICATE-----\n{text}\n-----END CERTIFICATE-----\n");
    refused(&o, &pem(&weak, Some(&rsa.serialize_pem())), "SHA-1").await;

    let after: TlsInfo = o.get(TLS).await.is(200).to();
    assert_eq!(before, after);
    // A record for each refusal would be easy to flood; a success would be a lie.
    assert!(
        s.audit("tls.import")
            .iter()
            .all(|r| r.outcome != sv_types::Outcome::Success)
    );
}

fn pfx(chain: &[&[u8]], key: &KeyPair, password: &str) -> String {
    let certs = chain.iter().map(|c| Certificate::from_der(c).unwrap());
    let chain = PrivateKeyChain::new(
        b"1".to_vec(),
        key.serialize_der(),
        certs.collect::<Vec<_>>(),
    );
    let mut store = KeyStore::new();
    store.add_entry("vault", KeyStoreEntry::PrivateKeyChain(chain));
    STANDARD.encode(store.writer(password).write().unwrap())
}

/// Q5.
#[tokio::test(flavor = "multi_thread")]
async fn a_pfx_brings_its_chain_in_the_right_order() {
    let s = Server::start().await;
    let o = s.owner().await;
    o.step_up(&s).await;
    let root = ca("root", None);
    let middle = ca("middle", Some(&root));
    let stranger = ca("stranger", None);
    let key = KeyPair::generate().unwrap();
    let leaf = params().signed_by(&key, &middle.issuer).unwrap();
    let import = |file: &str, password: &str| json!({ "certificate_pem": null, "private_key_pem": null, "pfx_base64": file, "pfx_password": password });
    let file = pfx(&[leaf.der(), &middle.der], &key, "made up");
    refused(&o, &import(&file, "wrong"), "cannot be opened").await;
    refused(&o, &import("AAAA", ""), "cannot be opened").await;
    refused(&o, &import("%%%", ""), "base64").await;
    let r: Reply = o.post(IMPORT, &import(&file, "made up")).await.is(200);
    assert!(!r.text().contains("made up"));
    // A client that knows only the root needs the one in the middle from us.
    assert!(meets(&s, &root.pem).await);

    // PEM in any order, with one that does not belong to it, and all in one text.
    let (cert, key) = middle.leaf(&params());
    let mixed = [stranger.pem.as_str(), &middle.pem, &key, &cert].concat();
    let c = Client::new(s.client().address, &root.pem, None);
    let o = Person {
        client: Client {
            headers: o.client.headers.clone(),
            ..c
        },
        ..o
    };
    o.post(IMPORT, &pem(&mixed, None)).await.is(200);
    let kept = std::fs::read_to_string(s.app().config.data_dir.join("tls/server.pem")).unwrap();
    assert_eq!(kept.matches("BEGIN CERTIFICATE").count(), 2);
    assert!(meets(&s, &root.pem).await && !meets(&s, &stranger.pem).await);
}

/// Q6: the daily look of the internal CA at the same moment.
#[tokio::test(flavor = "multi_thread")]
async fn the_daily_look_does_not_undo_an_import() {
    let company = ca("company", None);
    let (cert, key) = company.leaf(&params());
    for n in 0..30 {
        let dir = tempfile::tempdir().unwrap();
        let names = vec!["localhost".to_owned()];
        let tls = sv_server::tls::TlsState::open(dir.path(), &names).unwrap();
        let input = serde_json::from_value(pem(&cert, Some(&key))).unwrap();
        std::thread::scope(|scope| {
            scope.spawn(|| tls.refresh(&["new.example".into()]).unwrap());
            std::thread::sleep(std::time::Duration::from_micros(n * 30));
            tls.import(&input, |_| Ok(())).unwrap();
        });
        assert!(!tls.info().unwrap().self_issued, "round {n}");
        tls.reload().unwrap();
        assert!(!tls.info().unwrap().self_issued, "round {n}");
    }
}
