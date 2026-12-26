//! Settings of the sign-in (docs/tests/sv-server.md, E).
use crate::people::Person;
use crate::samples::{BIND_PASSWORD, World, ldap, syslog};
use serde_json::{Value, json};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use sv_core::{AuditFilter, Context};
use sv_server::routes::{self, Access};
use sv_types::{AuditRecord, SamlSettings, SystemRole};
use tokio::io::AsyncWriteExt as _;

const SAML: &str = "/api/v1/settings/saml";
const LDAP: &str = "/api/v1/settings/ldap";
const SYSLOG: &str = "/api/v1/settings/syslog";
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

/// E1, K11, Q7: who may read and change the settings of this machine. A route of these groups that is missing here fails.
#[test]
fn settings_open_only_for_the_roles_that_are_written_here() {
    use SystemRole::{Admin, Auditor, Operator, Owner};
    const ONE: &[SystemRole] = &[Owner];
    const TWO: &[SystemRole] = &[Owner, Admin];
    const READ: &[SystemRole] = &[Owner, Admin, Auditor];
    const STATE: &[SystemRole] = &[Owner, Admin, Operator, Auditor];
    const MAKE: &[SystemRole] = &[Owner, Admin, Operator];
    // Method, path, roles, fresh second factor.
    let want = [
        ("GET", "settings/saml", READ, false),
        ("PUT", "settings/saml", ONE, true),
        ("POST", "settings/saml/test", ONE, true),
        ("GET", "settings/sso", READ, false),
        ("PUT", "settings/sso", ONE, true),
        ("GET", "settings/ldap", READ, false),
        ("PUT", "settings/ldap", ONE, true),
        ("POST", "settings/ldap/test", ONE, true),
        ("GET", "settings/session", READ, false),
        ("PUT", "settings/session", TWO, true),
        ("GET", "settings/syslog", READ, false),
        ("PUT", "settings/syslog", ONE, true),
        ("POST", "settings/syslog/test", ONE, true),
        ("GET", "settings/microsoft", READ, false),
        ("PUT", "settings/microsoft", TWO, true),
        ("POST", "settings/microsoft/test/start", TWO, true),
        ("POST", "settings/microsoft/test/redeem", TWO, false),
        ("POST", "settings/microsoft/test/finish", TWO, false),
        ("GET", "settings/backup", STATE, false),
        ("PUT", "settings/backup", TWO, true),
        ("PUT", "settings/brand", TWO, false),
        ("DELETE", "settings/brand", TWO, false),
        ("PUT", "settings/brand/assets/{slot}", TWO, false),
        ("DELETE", "settings/brand/assets/{slot}", TWO, false),
        ("GET", "tls", READ, false),
        ("POST", "tls/csr", TWO, true),
        ("POST", "tls/import", TWO, true),
        ("GET", "backups", STATE, false),
        ("POST", "backup", MAKE, true),
        ("GET", "backups/{id}/file", TWO, true),
        ("POST", "restore", ONE, true),
        ("POST", "restore/reviewed", ONE, true),
        ("DELETE", "restore", ONE, true),
    ];
    let groups = ["settings", "tls", "backup", "backups", "restore"];
    // Open to everybody or to every person by design: the state of a restore, its shares, a new machine, the public CA.
    let open = [
        "GET restore",
        "POST restore/shares",
        "POST restore/new",
        "GET tls/ca",
    ];
    let mut seen = 0;
    for r in routes::all() {
        let Some(path) = r.path.strip_prefix("/api/v1/") else {
            continue;
        };
        let name = format!("{} {path}", r.method);
        let group = path.split('/').next().unwrap();
        if !groups.contains(&group) || open.contains(&name.as_str()) {
            continue;
        }
        let found = want
            .iter()
            .find(|w| (w.0, w.1) == (r.method.as_str(), path));
        let (_, _, roles, step_up) = found.unwrap_or_else(|| panic!("{name} is not in this list"));
        let Access::Roles(have) = r.access else {
            panic!("{name} asks for no role");
        };
        let set = |s: &[SystemRole]| {
            let mut s: Vec<String> = s.iter().map(|r| format!("{r:?}")).collect();
            s.sort();
            s
        };
        assert_eq!((set(have), r.step_up), (set(roles), *step_up), "{name}");
        seen += 1;
    }
    assert_eq!(seen, want.len());
}

/// E6: a test route is no window into the network. Whatever answers there, its words do not come back, and nothing is
/// asked before the setting has everything a real one needs.
#[tokio::test(flavor = "multi_thread")]
async fn a_test_shows_nothing_of_what_the_other_side_says() {
    const WORDS: &str = "planted-banner-of-an-inner-service";
    let w = World::new().await;
    let o = owner(&w).await;
    let to = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = to.local_addr().unwrap().port();
    let asked = Arc::new(AtomicUsize::new(0));
    let count = asked.clone();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = to.accept().await {
            count.fetch_add(1, SeqCst);
            tokio::spawn(async move {
                let text = format!("HTTP/1.1 200 OK\r\nServer: {WORDS}\r\n\r\n{WORDS}");
                let _ = s.write_all(text.as_bytes()).await;
                let _ = s.shutdown().await;
            });
        }
    });
    let ca = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let test = async |path: &str, body: &Value| {
        let r = o.post(&format!("{path}/test"), body).await.is(200);
        assert!(!r.text().contains(WORDS), "{path}: {}", r.text());
        assert_eq!(r.json()["ok"], false, "{path}");
        let record = last(&w, "settings.test");
        assert!(!format!("{record:?}").contains(WORDS), "{path}");
    };
    let mut log = syslog(port, "");
    test(SYSLOG, &log).await;
    assert_eq!(asked.load(SeqCst), 0);
    log["ca_pem"] = json!(ca.cert.pem());
    test(SYSLOG, &log).await;
    assert_eq!(asked.load(SeqCst), 1);
    // The settings themselves belong to nobody but the owner, so nobody else can point the vault somewhere.
    for p in [&w.admin, &w.operator, &w.auditor, &w.bob] {
        p.step_up(&w.s).await;
        let r = p.post(&format!("{SYSLOG}/test"), &log).await;
        r.fails(403, "forbidden");
        let r = p.post(&format!("{LDAP}/test"), &ldap()).await;
        r.fails(403, "forbidden");
    }
    assert_eq!(asked.load(SeqCst), 1);
}
