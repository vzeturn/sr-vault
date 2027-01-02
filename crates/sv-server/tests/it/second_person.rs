//! Changes that wait for a second person. Cases CC6 to CC8, CC11 and SP6 to SP12 of docs/tests/sv-server.md.
use crate::config_changes::{
    BRAND, CHANGES, SECOND, SESSION, WAITING, decide, idle, items, restore, session,
};
use crate::people::{Person, directory_says};
use crate::rotation::login;
use crate::samples::World;
use crate::support::{OWNER, PASSWORD, Server};
use redb::ReadableTable as _;
use serde_json::{Value, json};
use sv_core::{AuditEvent, Context, KvOp, SecretBytes};
use sv_types::{Capability, Outcome, SubjectKind, SystemRole};

const LOGO: &str = "/api/v1/settings/brand/assets/logo-light";
const SERVICES: &str = "/api/v1/services";
const DENIED: &str = "/api/v1/rotation/denied";

fn picture(colour: &str) -> String {
    format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\"><rect width=\"9\" height=\"9\" fill=\"#{colour}\"/></svg>"
    )
}

fn yes() -> Value {
    json!({ "approve": true })
}

/// A world with the switch on. The person is an owner; the administrator of the world can approve.
async fn two(name: &str) -> (World, Person) {
    let w = World::new().await;
    let eve = w.s.person(name).await;
    w.s.give_role(&eve, SystemRole::Owner);
    eve.step_up(&w.s).await;
    w.admin.step_up(&w.s).await;
    eve.put(SECOND, &json!({ "required": true })).await.is(200);
    (w, eve)
}

fn service(w: &World) -> Value {
    json!({"name": "made-up", "driver": "mssql", "version": "2022", "way": "rotation_account",
        "instances": [{"host": "db.example.test", "port": 1433, "named_instance": null}], "options": {},
        "admin_secret": login(&w.s, "sql/admin", "made_up_admin"),
        "trial_secret": login(&w.s, "sql/trial", "made_up_trial"), "revision": 0})
}

/// SP1: two administrators could switch it on with nobody left to ask for the way back.
#[tokio::test(flavor = "multi_thread")]
async fn one_of_the_two_is_an_owner() {
    let w = World::new().await;
    let carol = w.s.person("sp-carol").await;
    w.s.give_role(&carol, SystemRole::Admin);
    w.owner.step_up(&w.s).await;
    let on = json!({ "required": true });
    // The owner of this world is a local account, not known to be another person than the two.
    w.owner.put(SECOND, &on).await.fails(409, "conflict");
    w.s.give_role(&carol, SystemRole::Owner);
    w.owner.put(SECOND, &on).await.is(200);
}

/// SP6: the role of the person who asked counts as it is now, and what nobody can tell gives nothing.
#[tokio::test(flavor = "multi_thread")]
async fn who_lost_the_role_changes_nothing() {
    let (w, _) = two("sp-owner-6").await;
    let group = (
        SubjectKind::LdapGroup,
        "cn=sp-gina-group,dc=corp,dc=example",
    );
    w.s.put_grant(group, "", &[], Some(SystemRole::Admin));
    let gina = w.s.person("sp-gina").await;
    gina.step_up(&w.s).await;
    let before = idle(&w.admin).await;
    let held = gina.put(SESSION, &session(33)).await.is(202).json();
    for now in [Some([].as_slice()), None] {
        directory_says("sp-gina", now);
        let r = w.admin.post(&decide(&held), &yes()).await;
        r.fails(409, "conflict");
        assert_eq!(idle(&w.admin).await, before);
    }
    directory_says("sp-gina", Some(&["cn=sp-gina-group,dc=corp,dc=example"]));
    w.admin.post(&decide(&held), &yes()).await.is(200);
    assert_eq!(idle(&w.admin).await, 33);
}

/// SP7: a service decides where passwords are sent, so a new one and its trust wait as well.
#[tokio::test(flavor = "multi_thread")]
async fn a_new_service_waits_with_its_trust() {
    let (w, eve) = two("sp-owner-7").await;
    for p in [&eve, &w.admin] {
        w.s.give(p, "sql", &[Capability::List, Capability::Reveal]);
    }
    let mut input = service(&w);
    let held = eve.post(SERVICES, &input).await.is(202).json();
    assert_eq!(held["what"], "service_new:made-up");
    let shown = held.to_string();
    assert!(
        !shown.contains(input["admin_secret"].as_str().unwrap()),
        "{shown}"
    );
    assert!(items(&eve, SERVICES).await.is_empty());
    eve.post(&decide(&held), &yes())
        .await
        .fails(403, "own_request");
    let made = w.admin.post(&decide(&held), &yes()).await.is(200).json();
    assert_eq!(items(&eve, SERVICES).await.len(), 1);
    let one = format!("{SERVICES}/{}", made["id"].as_str().unwrap());

    // An update waits; meanwhile the service gets a new revision by something that is no setting.
    input["version"] = json!("2019");
    input["revision"] = made["revision"].clone();
    let update = eve.put(&one, &input).await.is(202).json();
    let ca = rcgen::generate_simple_self_signed(vec!["db.example.test".into()]).unwrap();
    let pem = ca.cert.pem();
    let trust = json!({"instance": "db.example.test:1433", "fingerprint": null, "ca_pem": pem});
    let held = eve
        .post(&format!("{one}/trust"), &trust)
        .await
        .is(202)
        .json();
    // The second person sees whose certificate the file is, not what the server shows.
    let shown = held.to_string();
    assert!(shown.contains("CN=rcgen self signed cert"), "{shown}");
    assert_eq!(eve.get(&one).await.is(200).json()["trust"], json!([]));
    w.admin.post(&decide(&held), &yes()).await.is(200);
    let now = eve.get(&one).await.is(200).json();
    assert_eq!(now["trust"].as_array().unwrap().len(), 1, "{now}");
    assert!(now["revision"].as_u64() > made["revision"].as_u64());
    w.admin.post(&decide(&update), &yes()).await.is(200);
    assert_eq!(eve.get(&one).await.is(200).json()["version"], "2019");

    // None of the first two can be put back: there is nothing to save.
    for c in items(&eve, CHANGES).await {
        let what = c["what"].as_str().unwrap().to_owned();
        if what.starts_with("service_") {
            eve.post(&restore(&c), &json!({}))
                .await
                .fails(409, "conflict");
        }
    }
}

/// SP7, SP11: the accounts that are never changed; a put back that waits is no put back yet.
#[tokio::test(flavor = "multi_thread")]
async fn the_kept_out_accounts_wait() {
    let (w, eve) = two("sp-owner-11").await;
    let names = json!({ "denied_accounts": ["kept_out"] });
    let held = eve.put(DENIED, &names).await.is(202).json();
    let none = json!({ "denied_accounts": [] });
    assert_eq!(eve.get(DENIED).await.is(200).json(), none);
    w.admin.post(&decide(&held), &yes()).await.is(200);
    assert_eq!(eve.get(DENIED).await.is(200).json(), names);

    let all = items(&eve, CHANGES).await;
    assert_eq!(all[0]["what"], "denied_accounts");
    let back = eve.post(&restore(&all[0]), &json!({})).await.is(202).json();
    assert!(w.s.audit("settings.restore").is_empty());
    assert_eq!(eve.get(DENIED).await.is(200).json(), names);
    w.admin.post(&decide(&back), &yes()).await.is(200);
    assert_eq!(eve.get(DENIED).await.is(200).json(), none);
}

/// SP8: pictures. What is approved is what was uploaded, and nothing of it stays behind.
#[tokio::test(flavor = "multi_thread")]
async fn a_picture_waits() {
    let (w, eve) = two("sp-owner-8").await;
    let file = "/brand/logo-light.svg";
    let held = eve.upload(LOGO, picture("112233")).await.is(202).json();
    assert_eq!(held["what"], "brand_file:logo_light");
    eve.get(file).await.is(404);
    let kept = || {
        w.s.app()
            .vault
            .kv_list("config_waiting_file", None, 10)
            .unwrap()
    };
    assert_eq!(kept().len(), 1);
    w.admin.post(&decide(&held), &yes()).await.is(200);
    assert!(eve.get(file).await.is(200).text().contains("112233"));
    assert!(kept().is_empty());
    let all = items(&eve, CHANGES).await;
    eve.post(&restore(&all[0]), &json!({}))
        .await
        .fails(409, "conflict");

    // Back to the delivered look names the picture that goes; another picture since then: not applied.
    let reset = eve.delete(BRAND).await.is(202).json();
    let pictures = reset["before"]["pictures"].as_str().unwrap();
    assert!(
        pictures.contains("logo-light.svg") && pictures.contains("sha256:"),
        "{pictures}"
    );
    let other = eve.upload(LOGO, picture("445566")).await.is(202).json();
    w.admin.post(&decide(&other), &yes()).await.is(200);
    w.admin
        .post(&decide(&reset), &yes())
        .await
        .fails(409, "conflict");
    assert!(eve.get(file).await.is(200).text().contains("445566"));

    // A refused one leaves no file.
    let gone = eve.delete(LOGO).await.is(202).json();
    w.admin.post(&decide(&gone), &yes()).await.is(200);
    eve.get(file).await.is(404);
    let last = eve.upload(LOGO, picture("778899")).await.is(202).json();
    w.admin
        .post(&decide(&last), &json!({ "approve": false }))
        .await
        .is(200);
    assert!(kept().is_empty());
}

/// SP9: the store forgets what nobody decided, with the password in it.
#[tokio::test(flavor = "multi_thread")]
async fn what_nobody_decided_is_wiped() {
    let (w, eve) = two("sp-owner-9").await;
    eve.put(SESSION, &session(34)).await.is(202);
    eve.upload(LOGO, picture("112233")).await.is(202);
    w.s.clock.advance(7 * 24 * 3_600_000 + 1);
    let vault = &w.s.app().vault;
    vault.kv_purge_expired().unwrap();
    for collection in ["config_waiting", "config_waiting_file"] {
        assert!(vault.kv_list(collection, None, 10).unwrap().is_empty());
    }
}

/// SP10: an owner chooses the registration at Microsoft; the second person can be an administrator.
#[tokio::test(flavor = "multi_thread")]
async fn an_administrator_approves_what_an_owner_chose() {
    let (w, eve) = two("sp-owner-10").await;
    let at = "/api/v1/settings/microsoft";
    let body = json!({ "enabled": false, "label": "x", "fetch_keys": false, "redirect_uri": "",
        "tenant_id": "11111111-2222-4333-8444-555555555555",
        "client_id": "21111111-2222-4333-8444-555555555555" });
    w.admin.put(at, &body).await.is(403);
    let held = eve.put(at, &body).await.is(202).json();
    w.admin.post(&decide(&held), &yes()).await.is(200);
    let now = eve.get(at).await.is(200).json().to_string();
    assert!(now.contains("21111111-2222"), "{now}");
}

/// SP12: a check that an owner did stays good when an administrator only approves the new address.
#[tokio::test(flavor = "multi_thread")]
async fn the_one_who_asked_counts_for_a_moved_service() {
    let (w, eve) = two("sp-owner-12").await;
    let carl = w.s.person("sp-carl").await;
    w.s.give_role(&carl, SystemRole::Admin);
    carl.step_up(&w.s).await;
    for p in [&eve, &w.admin, &carl] {
        w.s.give(p, "sql", &[Capability::List, Capability::Reveal]);
    }
    let mut input = service(&w);
    let held = eve.post(SERVICES, &input).await.is(202).json();
    let made = w.admin.post(&decide(&held), &yes()).await.is(200).json();
    let id = made["id"].as_str().unwrap();
    let vault = &w.s.app().vault;
    let row = || -> Value {
        let item = vault.kv_get("service", id).unwrap().unwrap();
        serde_json::from_slice(item.value.expose()).unwrap()
    };
    let mut checked = row();
    checked["last_check"] = json!(w.s.now());
    let epoch = checked["epoch"].as_u64().unwrap();
    store(&w, "service", id, &checked.to_string());
    for (who, other, port, more) in [(&eve, &w.admin, 1434, 0), (&carl, &eve, 1435, 1)] {
        input["instances"][0]["port"] = json!(port);
        let one = format!("{SERVICES}/{id}");
        input["revision"] = who.get(&one).await.is(200).json()["revision"].clone();
        let held = who.put(&one, &input).await.is(202).json();
        other.post(&decide(&held), &yes()).await.is(200);
        assert_eq!(row()["epoch"], epoch + more, "{port}");
    }
}

fn store(w: &World, collection: &str, key: &str, value: &str) {
    let op = KvOp::Put {
        collection: collection.into(),
        key: key.into(),
        value: SecretBytes::new(value.as_bytes().to_vec()),
        expires_at: None,
        expected: None,
    };
    let event = AuditEvent::new("test", Outcome::Success);
    let ctx = Context::system("test");
    w.s.app()
        .vault
        .kv_write(&ctx, vec![op], vec![event])
        .unwrap();
}

/// CC6: a record that this version cannot read stops neither the list nor the next change.
#[tokio::test(flavor = "multi_thread")]
async fn an_unreadable_record_stops_nothing() {
    let w = World::new().await;
    w.owner.step_up(&w.s).await;
    w.owner.put(SESSION, &session(20)).await.is(200);
    store(&w, "config_changes", "000000000900-x", "{\"change\": 7}");
    store(&w, "config_waiting", "000000000901-x", "{\"change\": 7}");
    w.owner.put(SESSION, &session(25)).await.is(200);
    let all = items(&w.owner, CHANGES).await;
    assert_eq!(all.len(), 2);
    assert!(items(&w.owner, WAITING).await.is_empty());
    w.owner.post(&restore(&all[0]), &json!({})).await.is(200);
    assert_eq!(idle(&w.owner).await, 20);
}

/// Longer than any other record of these tests: the keys in the file tell nothing.
const LONG: usize = 9_000;

/// One byte of the longest record, changed while no process has the file.
fn damage_waiting(data: &std::path::Path) {
    let db = redb::Database::open(data.join("vault.redb")).unwrap();
    let kv: redb::TableDefinition<&[u8], &[u8]> = redb::TableDefinition::new("kv");
    let txn = db.begin_write().unwrap();
    let mut table = txn.open_table(kv).unwrap();
    let rows: Vec<_> = table
        .iter()
        .unwrap()
        .map(|r| r.unwrap())
        .map(|(k, v)| (k.value().to_vec(), v.value().to_vec()))
        .filter(|(_, v)| v.len() > LONG)
        .collect();
    assert_eq!(rows.len(), 1);
    for (key, mut row) in rows {
        let at = row.len() / 2;
        row[at] ^= 1;
        table.insert(key.as_slice(), row.as_slice()).unwrap();
    }
    drop(table);
    txn.commit().unwrap();
}

/// CC11: the front page opens beside a damaged change that waits, and names the damage.
#[tokio::test(flavor = "multi_thread")]
async fn a_damaged_waiting_change_leaves_the_front_page() {
    let s = Server::start().await;
    let code = s.setup_code();
    let shares = s.set_up().await;
    let owner = s.enrol("local", OWNER, PASSWORD, &code).await;
    let ctx = Context::system("test");
    let op = KvOp::Put {
        collection: "config_waiting".into(),
        key: "000000000901-x".into(),
        value: SecretBytes::new(vec![b' '; LONG]),
        expires_at: None,
        expected: None,
    };
    let event = AuditEvent::new("test", Outcome::Success);
    s.app().vault.kv_write(&ctx, vec![op], vec![event]).unwrap();
    let s = s.again_after(damage_waiting).await;
    s.shares("/api/v1/unseal", &shares[..3]).await;
    s.clock.advance(60_000);
    let r = s.sign_in("local", OWNER, PASSWORD, &owner).await;
    let owner = Person::from(&s.client(), &r.is(200), owner.totp.clone());
    let seen = owner.get("/api/v1/dashboard").await.is(200).json();
    let codes: Vec<_> = seen["warnings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|w| &w["code"])
        .collect();
    assert!(codes.contains(&&json!("record_damaged")), "{codes:?}");
}

/// CC7: a long value is kept as its hash, and the setting is saved all the same.
#[tokio::test(flavor = "multi_thread")]
async fn long_metadata_is_saved() {
    let w = World::new().await;
    w.owner.step_up(&w.s).await;
    let mut saml = serde_json::to_value(w.idp.settings()).unwrap();
    let xml = saml["idp_metadata_xml"].as_str().unwrap().to_owned();
    for n in 1..3 {
        let note = format!("<!--{}-->", "made up ".repeat(n * 30_000));
        let at = xml.rfind("</").unwrap();
        saml["idp_metadata_xml"] = json!(format!("{}{note}{}", &xml[..at], &xml[at..]));
        w.owner.put("/api/v1/settings/saml", &saml).await.is(200);
    }
    let all = items(&w.owner, CHANGES).await;
    let (before, after) = (
        &all[0]["before"]["idp_metadata_xml"],
        &all[0]["after"]["idp_metadata_xml"],
    );
    assert!(
        before.as_str().unwrap().starts_with("\"sha256:"),
        "{before}"
    );
    assert_ne!(before, after);
    w.owner
        .post(&restore(&all[0]), &json!({}))
        .await
        .fails(409, "conflict");
}
