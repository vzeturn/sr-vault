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
        // Browsers write these in another way, or refuse them.
        "https://0x7f.1",
        "https://vault.10",
        "https://xn--a.example",
        "https://[::ffff:10.0.0.1]",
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

/// The network goes over to DHCP, the file breaks, the file is gone: names and the flag for the own address are read
/// together, and without a good file the ones of the start count.
#[tokio::test]
async fn names_and_own_address_come_from_the_same_look_at_the_file() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("sr-vaultd.toml");
    std::fs::write(&file, "tls_names = [\"vault\", \"192.0.2.10\"]\n").unwrap();
    let s = Server::with(|c| {
        c.file = Some(file.clone());
        c.tls_names = vec!["vault".into(), "192.0.2.10".into()];
    })
    .await;
    let dhcp = "tls_names = [\"vault2\"]\ntls_own_address = true\n";
    std::fs::write(&file, dhcp).unwrap();
    let app = s.app();
    let mut after_a_restart = app.config.clone();
    after_a_restart.tls_names = vec!["vault2".into()];
    after_a_restart.tls_own_address = true;
    let wanted = app.tls.address.wanted(&app.config);
    assert_eq!(wanted, app.tls.address.wanted(&after_a_restart));
    assert_eq!(app.tls.address.origin(&app.config), "https://vault2");

    std::fs::write(&file, "tls_names = [\n").unwrap();
    let start = ["vault", "192.0.2.10"];
    assert_eq!(app.tls.address.wanted(&app.config).0, start);
    std::fs::remove_file(&file).unwrap();
    assert_eq!(app.tls.address.wanted(&app.config).0, start);
}

const MS: &str = "/api/v1/settings/microsoft";

fn ms(on: bool, label: &str) -> Value {
    json!({
        "enabled": on, "label": label, "fetch_keys": false, "redirect_uri": "",
        "tenant_id": "11111111-2222-4333-8444-555555555555",
        "client_id": "21111111-2222-4333-8444-555555555555",
    })
}

/// The redirect address inside an address of Microsoft.
fn sent(url: &str) -> String {
    let url = url::Url::parse(url).unwrap();
    let mut all = url.query_pairs();
    let found = all.find(|(k, _)| k == "redirect_uri").unwrap().1;
    found.trim_end_matches("/signin/microsoft").to_owned()
}

async fn trial_sends(w: &World) -> String {
    let start = "/api/v1/settings/microsoft/test/start";
    let r = w.owner.post(start, &json!({})).await.is(200);
    sent(r.json()["url"].as_str().unwrap())
}

async fn people_send(w: &World) -> String {
    let r = w.s.client().get("/api/v1/auth/microsoft/start").await;
    sent(r.header("location"))
}

/// Notes a passed test for this address, as the end of a test sign-in does.
fn pass(w: &World, origin: &str) {
    let mut of = ms(false, "x");
    of["redirect_uri"] = json!(format!("{origin}/signin/microsoft"));
    let proof = json!({ "of": of, "at": w.s.now() });
    let event = sv_core::AuditEvent::new("settings.test", sv_types::Outcome::Success);
    let ctx = sv_core::Context::system("test");
    sv_server::settings::put(&w.s.app().vault, &ctx, "microsoft-test", &proof, event).unwrap();
}

/// A new address must not send people to Microsoft with an address that nobody registered or tested, not at once and
/// not at a later save or restart.
#[tokio::test]
async fn people_go_on_with_the_tested_address_until_the_new_one_has_passed() {
    let (old, new) = ("https://old.example.com", "https://new.example.com");
    let w = World::new().await;
    w.owner.step_up(&w.s).await;
    w.admin.step_up(&w.s).await;
    let mut saml = w.owner.get("/api/v1/settings/saml").await.is(200).json();
    saml["enabled"] = json!(false);
    w.owner.put("/api/v1/settings/saml", &saml).await.is(200);
    w.owner.put(MS, &ms(false, "x")).await.is(200);

    // Off: the test tries what the page shows.
    let to = |url: &str| json!({ "url": url, "names": [] });
    w.owner.put(PATH, &to(old)).await.is(200);
    assert_eq!(trial_sends(&w).await, old);
    pass(&w, old);
    w.owner.put(MS, &ms(true, "x")).await.is(200);
    assert_eq!(people_send(&w).await, old);

    // On: a new address moves nobody, neither the save of another label nor new services.
    w.owner.put(PATH, &to(new)).await.is(200);
    let both = |s: &Server| {
        let all = names(s);
        ["old.example.com", "new.example.com"].map(|n| all.iter().any(|a| a == n))
    };
    assert_eq!(both(&w.s), [true, true], "people come back to the old one");
    let r = w.admin.put(MS, &ms(true, "y")).await.is(200).json();
    assert_eq!(r["redirect_uri"], format!("{old}/signin/microsoft"));
    assert_eq!(r["next_redirect_uri"], format!("{new}/signin/microsoft"));
    assert_eq!(r["test_valid_until"], Value::Null);
    w.s.app().reload_auth().unwrap();
    assert_eq!(people_send(&w).await, old);

    // The test tries the new one, and only after it has passed a save moves people.
    assert_eq!(trial_sends(&w).await, new);
    assert_eq!(people_send(&w).await, old);
    pass(&w, new);
    assert_eq!(people_send(&w).await, old);
    let r = w.admin.put(MS, &ms(true, "y")).await.is(200).json();
    assert_eq!(r["next_redirect_uri"], Value::Null);
    assert_eq!(people_send(&w).await, new);
    w.owner.put(PATH, &to(new)).await.is(200);
    assert_eq!(both(&w.s), [false, true]);

    // SAML has its own address: it stays in the certificate as long as SAML is on.
    w.owner.put(MS, &ms(false, "y")).await.is(200);
    saml["enabled"] = json!(true);
    saml["acs_url"] = json!(format!("{new}/api/v1/auth/saml/acs"));
    w.owner.put("/api/v1/settings/saml", &saml).await.is(200);
    w.owner.put(PATH, &to(old)).await.is(200);
    assert_eq!(both(&w.s), [true, true]);
}

/// The audit never says that an address was changed when it was not.
#[cfg(unix)]
#[tokio::test]
async fn an_address_that_cannot_be_kept_is_recorded_as_a_failure() {
    use std::os::unix::fs::PermissionsExt;
    let w = World::new().await;
    let dir = w.s.app().config.data_dir.join("tls");
    let mode = |m| std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(m)).unwrap();
    mode(0o500);
    let to = json!({ "url": "https://vault.example.com", "names": [] });
    let r = w.owner.put(PATH, &to).await;
    mode(0o700);
    assert_eq!(r.status.as_u16(), 500);
    assert_eq!(w.s.app().tls.address.get().url, "");
    let all = w.s.audit("tls.address");
    assert_eq!(all.len(), 2);
    assert!(all.iter().any(|a| a.outcome == sv_types::Outcome::Failure));
}
