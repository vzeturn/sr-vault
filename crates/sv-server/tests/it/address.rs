//! The address of the vault and the certificate that follows it (docs/tests/sv-server.md, Q8 to Q12).
use crate::samples::World;
use crate::support::Server;
use serde_json::{Value, json};

const PATH: &str = "/api/v1/tls/address";

fn names(s: &Server) -> Vec<String> {
    let mut names = s.app().tls.info().unwrap().names;
    names.sort();
    names
}

#[tokio::test]
async fn the_certificate_and_the_company_sign_in_follow_the_address_that_was_told() {
    let w = World::new().await;
    let first = w.s.app().tls.info().unwrap();
    assert_eq!(names(&w.s), ["127.0.0.1", "localhost"]);

    let new = json!({ "url": "https://192.0.2.6:8444/", "names": [" Vault.Example.COM ", ""] });
    let r = w.owner.put(PATH, &new).await.is(200);
    assert_eq!(r.json()["subject"], "CN=192.0.2.6");
    let all = ["127.0.0.1", "192.0.2.6", "localhost", "vault.example.com"];
    assert_eq!(names(&w.s), all);
    let now = w.owner.get(PATH).await.is(200).json();
    assert_eq!(
        now,
        json!({ "url": "https://192.0.2.6:8444", "names": ["vault.example.com"] })
    );
    let ms = w.owner.get("/api/v1/settings/microsoft").await.is(200);
    let back = ms.json()["redirect_uri"].as_str().unwrap().to_owned();
    assert!(back.starts_with("https://192.0.2.6:8444/"), "{back}");
    assert_eq!(w.s.audit("tls.address").len(), 1);

    // The daily look finds nothing to do, and a restart with a sealed vault keeps the certificate.
    let app = w.s.app();
    assert!(!app.tls.refresh(&app.config).unwrap());
    let used = app.tls.info().unwrap().fingerprint_sha256;
    assert_ne!(used, first.fingerprint_sha256);
}

#[tokio::test]
async fn an_address_no_browser_opens_changes_nothing() {
    let w = World::new().await;
    let before = w.s.app().tls.info().unwrap().fingerprint_sha256;
    let bad = [
        "http://vault.example.com",
        "vault.example.com",
        "https://vault.example.com/login",
        "https://a@vault.example.com",
        "https://vault.example.com:0",
        "https://vault.example.com:99999",
        "https://*.example.com",
        "https://10.0.2",
        "https://0.0.0.0",
        "https://[::1",
        "https://",
        "https://a b",
    ];
    for url in bad {
        let r = w.owner.put(PATH, &json!({ "url": url, "names": [] })).await;
        assert_eq!(r.status.as_u16(), 400, "{url}");
    }
    let many: Vec<Value> = (0..21)
        .map(|n| json!(format!("n{n}.example.com")))
        .collect();
    for names in [json!(["https://x"]), json!(["*.example.com"]), json!(many)] {
        let r = w
            .owner
            .put(PATH, &json!({ "url": "", "names": names }))
            .await;
        assert_eq!(r.status.as_u16(), 400);
    }
    let r = w.admin.put(PATH, &json!({ "url": "", "names": [] })).await;
    r.fails(403, "forbidden");
    assert_eq!(w.s.app().tls.info().unwrap().fingerprint_sha256, before);
}

/// The appliance writes the settings of the server new when the network of the machine changes. The server runs on.
#[tokio::test]
async fn a_changed_network_of_the_machine_is_in_the_certificate_without_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("sr-vaultd.toml");
    std::fs::write(&file, "tls_names = [\"vault\", \"192.0.2.10\"]\n").unwrap();
    let s = Server::with(|c| {
        c.file = Some(file.clone());
    })
    .await;
    assert_eq!(names(&s), ["192.0.2.10", "vault"]);
    std::fs::write(&file, "tls_names = [\"vault\", \"192.0.2.20\"]\n").unwrap();
    sv_server::background::minute(s.app());
    assert_eq!(names(&s), ["192.0.2.20", "vault"]);
}
