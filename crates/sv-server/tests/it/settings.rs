//! Settings of the sign-in (docs/tests/sv-server.md, E).
use crate::people::Person;
use crate::samples::{BIND_PASSWORD, World, ldap};
use serde_json::{Value, json};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use sv_core::{AuditFilter, Context};
use sv_types::{AuditRecord, SamlSettings};

const SAML: &str = "/api/v1/settings/saml";
const LDAP: &str = "/api/v1/settings/ldap";
const SESSION: &str = "/api/v1/settings/session";

fn last(w: &World, action: &str) -> AuditRecord {
    let filter = AuditFilter {
        action: Some(action.into()),
        ..AuditFilter::default()
    };
    let all =
        w.s.app()
            .vault
            .audit_query(&Context::system("test"), &filter, None, 1);
    all.unwrap().items.remove(0)
}

async fn owner(w: &World) -> &Person {
    w.owner.step_up(&w.s).await
}

#[tokio::test(flavor = "multi_thread")]
async fn a_wrong_saml_setting_is_refused_and_the_old_one_works_on() {
    let w = World::new().await;
    let o = owner(&w).await;
    let now: SamlSettings = o.get(SAML).await.is(200).to();
    assert!(now.enabled);
    let mut bad = json!(now);
    bad["idp_metadata_xml"] = json!("<EntityDescriptor/>");
    o.put(SAML, &bad).await.fails(400, "invalid");
    let r = o.post(&format!("{SAML}/test"), &bad).await.is(200).json();
    assert_eq!(r["ok"], false);
    bad = json!(now);
    bad["acs_url"] = json!("http://vault.example/acs");
    o.put(SAML, &bad).await.fails(400, "invalid");
    bad = json!(now);
    bad["step_up_tolerance_seconds"] = json!(600);
    o.put(SAML, &bad).await.fails(400, "invalid");
    // The sign-in with the settings in use still works.
    w.saml_session().await;
    // The fixture wrote its settings past the route. Saved by the route they hold the ends of the certificates.
    o.put(SAML, &json!(now)).await.is(200);
    // Off and half filled in: kept for later. The administrators can still come in with their accounts.
    let mut draft = json!(now);
    draft["enabled"] = json!(false);
    draft["idp_metadata_xml"] = json!("");
    o.put(SAML, &draft).await.is(200);
    let methods =
        w.s.client()
            .get("/api/v1/auth/methods")
            .await
            .is(200)
            .json();
    assert_eq!(methods["saml"], false);
    let record = last(&w, "settings.change");
    assert_eq!(record.target_id.as_deref(), Some("saml"));
    assert_eq!(
        record.details["changed"],
        "enabled, idp_cert_expiry, idp_metadata_xml"
    );
    // The ends of the certificates are read from the metadata, whatever the page sends.
    let mut lie = json!(now);
    lie["idp_cert_expiry"] = json!([1]);
    let saved: SamlSettings = owner(&w).await.put(SAML, &lie).await.is(200).to();
    assert!(saved.idp_cert_expiry.len() == 1 && saved.idp_cert_expiry[0] > w.s.now());
    let methods =
        w.s.client()
            .get("/api/v1/auth/methods")
            .await
            .is(200)
            .json();
    assert_eq!(methods["saml"], true);
}

/// E3: whoever is owner for a moment must not get the password of the directory account by a new address.
#[tokio::test(flavor = "multi_thread")]
async fn the_password_of_the_directory_account_stays_with_its_servers() {
    let w = World::new().await;
    let o = owner(&w).await;
    let r = o.put(LDAP, &ldap()).await.is(200);
    assert!(!r.text().contains(BIND_PASSWORD));
    let mut now: Value = o.get(LDAP).await.is(200).json();
    assert!(now["bind_password"].is_null());
    // Somebody listens.
    let trap = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = trap.local_addr().unwrap().port();
    let calls = Arc::new(AtomicUsize::new(0));
    let count = calls.clone();
    tokio::spawn(async move {
        while let Ok((socket, _)) = trap.accept().await {
            count.fetch_add(1, SeqCst);
            drop(socket);
        }
    });
    let mut other = now.clone();
    other["urls"] = json!([format!("ldaps://127.0.0.1:{port}")]);
    let mut ca = now.clone();
    ca["ca_pem"] = ldap()["ca_pem"].clone();
    let mut account = now.clone();
    account["bind_dn"] = json!("CN=other,DC=corp,DC=example");
    for bad in [&other, &ca, &account] {
        o.put(LDAP, bad).await.fails(400, "invalid");
        o.post(&format!("{LDAP}/test"), bad)
            .await
            .fails(400, "invalid");
    }
    assert_eq!(calls.load(SeqCst), 0);
    // With the password it goes, and says that nobody answers.
    other["bind_password"] = json!(BIND_PASSWORD);
    let r = o.post(&format!("{LDAP}/test"), &other).await.is(200);
    assert_eq!(r.json()["ok"], false);
    assert!(calls.load(SeqCst) > 0 && !r.text().contains(BIND_PASSWORD));
    // Everything else can change without it.
    now["group_base_dn"] = json!("OU=Groups,DC=corp,DC=example");
    o.put(LDAP, &now).await.is(200);
    let kept: sv_types::LdapSettings = sv_server::settings::get(&w.s.app().vault, "ldap")
        .unwrap()
        .unwrap();
    assert_eq!(kept.bind_password.as_deref(), Some(BIND_PASSWORD));
    let record = last(&w, "settings.change");
    assert_eq!(record.details["changed"], "group_base_dn");
    // A wrong filter is refused.
    now["user_filter"] = json!("(cn=somebody)");
    o.put(LDAP, &now).await.fails(400, "invalid");
}

#[tokio::test(flavor = "multi_thread")]
async fn session_times_hold_at_once_and_have_limits() {
    let w = World::new().await;
    let o = owner(&w).await;
    let first: Value = o.get(SESSION).await.is(200).json();
    assert_eq!(
        first,
        json!({ "idle_minutes": 15, "absolute_hours": 8, "step_up_minutes": 5 })
    );
    for bad in [
        (0, 8, 5),
        (1441, 8, 5),
        (15, 25, 5),
        (15, 8, 0),
        (15, 8, 61),
    ] {
        let bad =
            json!({ "idle_minutes": bad.0, "absolute_hours": bad.1, "step_up_minutes": bad.2 });
        o.put(SESSION, &bad).await.fails(400, "invalid");
    }
    w.bob.get("/api/v1/auth/me").await.is(200);
    let short = json!({ "idle_minutes": 2, "absolute_hours": 8, "step_up_minutes": 5 });
    o.put(SESSION, &short).await.is(200);
    w.s.clock.advance(3 * 60_000);
    w.bob
        .get("/api/v1/auth/me")
        .await
        .fails(401, "unauthenticated");
}
