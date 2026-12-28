//! Lasting rows that are damaged or gone (docs/tests/sv-server.md, Lost rows). Each test really changes the file.
use crate::entra::{SETTINGS as MICROSOFT, START, settings};
use crate::people::{DIRECTORY_PASSWORD, Person, ldap_id};
use crate::recovery::{
    CONFIRM, LIST, METHODS, REMOVE, SAML_START, decide, list, off, recover, start,
};
use crate::samples::{Disk, World, brand, ldap, on_disk, syslog};
use crate::support::{OWNER, PASSWORD, Server};
use crate::withdrawals::moved;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use sv_auth::store::Table;
use sv_core::{AuditEvent, Context, KvOp, SecretBytes};
use sv_server::authstore::collection;
use sv_types::{Outcome, SystemRole};

pub const KV: redb::TableDefinition<&[u8], &[u8]> = redb::TableDefinition::new("kv");
const SAML: &str = "/api/v1/settings/saml";
const SESSION: &str = "/api/v1/settings/session";
const SYSLOG: &str = "/api/v1/settings/syslog";
const FIRST_PAGE: &str = "/api/v1/dashboard";
const ME: &str = "/api/v1/auth/me";

pub fn open(disk: &Disk) -> redb::Database {
    redb::Database::builder()
        .create_with_backend(disk.clone())
        .unwrap()
}
pub fn rows(disk: &Disk) -> BTreeMap<Vec<u8>, Vec<u8>> {
    use redb::{ReadableDatabase as _, ReadableTable as _};
    let db = open(disk);
    let tx = db.begin_read().unwrap();
    let table = tx.open_table(KV).unwrap();
    let rows = table.iter().unwrap().map(|r| {
        let (k, v) = r.unwrap();
        (k.value().to_vec(), v.value().to_vec())
    });
    rows.collect()
}

/// The lasting row is taken out of the file, or one bit of it is wrong. The vault is open again after it.
pub async fn lose(
    s: Server,
    disk: &Disk,
    shares: &[String],
    row: (&str, &str),
    gone: bool,
) -> Server {
    let (collection, key) = row;
    let now = s.now();
    let old = s.app().vault.kv_get(collection, key).unwrap();
    let value = old.map_or(b"{}".to_vec(), |i| i.value.expose().to_vec());
    s.running.stop().await;
    let before = rows(disk);
    // Its place in the file is known only to the core: it is the row that changes when it is written again.
    let s = start(disk, now, shares).await;
    let op = KvOp::Put {
        collection: collection.into(),
        key: key.into(),
        value: SecretBytes::new(value),
        expires_at: None,
        expected: None,
    };
    let vault = &s.app().vault;
    vault
        .kv_write(&Context::system("test"), vec![op], vec![])
        .unwrap();
    // Nothing of the last work of the server reaches the disk: it would end the note of a withdrawal.
    disk.fail();
    s.running.stop().await;
    disk.repair();
    let mut new = rows(disk);
    new.retain(|k, v| before.get(k) != Some(v));
    assert_eq!(new.len(), 1, "{collection}: one row is written");
    let (k, mut v) = new.pop_first().unwrap();
    {
        let db = open(disk);
        let tx = db.begin_write().unwrap();
        let mut table = tx.open_table(KV).unwrap();
        if gone {
            table.remove(k.as_slice()).unwrap();
        } else {
            *v.last_mut().unwrap() ^= 1;
            table.insert(k.as_slice(), v.as_slice()).unwrap();
        }
        drop(table);
        tx.commit().unwrap();
    }
    let s = start(disk, now, shares).await;
    assert_eq!(s.app().vault.status().recovery, None);
    s
}

/// A vault of a file with its owner.
struct Rig {
    s: Server,
    disk: Disk,
    shares: Vec<String>,
    owner: Person,
}
impl Rig {
    async fn new() -> Self {
        let disk = Disk::default();
        let s = on_disk(&disk).await;
        let code = s.setup_code();
        let shares = s.set_up().await;
        let owner = s.enrol("local", OWNER, PASSWORD, &code).await;
        Self {
            s,
            disk,
            shares,
            owner,
        }
    }
    async fn lose(self, collection: &str, key: &str, gone: bool) -> Self {
        let s = lose(self.s, &self.disk, &self.shares, (collection, key), gone).await;
        let owner = again(&self.owner, &s);
        Self { s, owner, ..self }
    }
    /// A setting as the server keeps it.
    fn set(&self, name: &str, value: &Value) {
        let event = AuditEvent::new("settings.test", Outcome::Success);
        let vault = &self.s.app().vault;
        sv_server::settings::put(vault, &Context::system("test"), name, value, event).unwrap();
    }
}

/// The same session at the server that runs now.
fn again(p: &Person, s: &Server) -> Person {
    Person {
        client: moved(&p.client, s),
        ..p.clone()
    }
}
/// The emergency account signs in with its password and its second factor.
async fn owner_of(s: &Server, p: &Person) -> Person {
    let r = s.sign_in("local", OWNER, PASSWORD, p).await.is(200);
    Person::from(&s.client(), &r, p.totp.clone())
}
async fn methods(s: &Server) -> Value {
    s.client().get(METHODS).await.is(200).json()
}
async fn warnings(p: &Person) -> BTreeMap<String, String> {
    let page = p.get(FIRST_PAGE).await.is(200).json();
    let all = page["warnings"].as_array().unwrap();
    let text = |v: &Value| v.as_str().unwrap().to_owned();
    all.iter()
        .map(|w| (text(&w["code"]), text(&w["message"])))
        .collect()
}
async fn minute(s: &Server) {
    let app = s.app().clone();
    tokio::task::spawn_blocking(move || sv_server::background::minute(&app))
        .await
        .unwrap();
}
fn has(list: &Value, name: &str) -> bool {
    list.as_array().unwrap().iter().any(|v| v == name)
}

/// LR1
#[tokio::test(flavor = "multi_thread")]
async fn a_lost_saml_setting_leaves_the_local_sign_in() {
    for gone in [true, false] {
        let w = World::new().await;
        let before = w.owner.get(SAML).await.is(200).json();
        assert_eq!(methods(&w.s).await["saml"], true);

        let s = lose(w.s, &w.disk, &w.shares, ("settings", "saml"), gone).await;
        let now = methods(&s).await;
        assert_eq!(now["saml"], false);
        assert!(has(&now["off_after_recovery"], "saml"), "{now}");
        let r = s.client().get(SAML_START).await;
        r.fails(503, "off_after_recovery");

        let owner = owner_of(&s, &w.owner).await;
        assert!(warnings(&owner).await.contains_key("settings_lost"));
        owner.get(SAML).await.is(200);
        owner.step_up(&s).await;
        owner.put(SAML, &before).await.is(200);
        let now = methods(&s).await;
        assert_eq!(now["saml"], true);
        assert!(!has(&now["off_after_recovery"], "saml"), "{now}");
        assert!(!warnings(&owner).await.contains_key("settings_lost"));
        s.running.stop().await;
    }
}

/// LR2
#[tokio::test(flavor = "multi_thread")]
async fn a_lost_ldap_setting_switches_the_directory_off() {
    let r = Rig::new().await;
    r.set("ldap", &ldap());
    r.s.app().reload_auth().unwrap();
    r.s.person("bob").await;
    assert_eq!(methods(&r.s).await["ldap"], true);

    let r = r.lose("settings", "ldap", false).await;
    let now = methods(&r.s).await;
    assert_eq!(now["ldap"], false);
    assert!(has(&now["off_after_recovery"], "ldap"), "{now}");
    let first = r.s.password("ldap", "bob", DIRECTORY_PASSWORD).await;
    assert!(first.status.as_u16() >= 400, "{}", first.text());
    owner_of(&r.s, &r.owner).await;
    r.s.running.stop().await;
}

/// LR3
#[tokio::test(flavor = "multi_thread")]
async fn lost_settings_of_microsoft_or_saml_keep_microsoft_off() {
    let w = World::new().await;
    let s = lose(w.s, &w.disk, &w.shares, ("settings", "microsoft"), true).await;
    let now = methods(&s).await;
    assert_eq!(now["microsoft"], false);
    assert!(has(&now["off_after_recovery"], "microsoft"), "{now}");
    let r = s.client().get(START).await;
    r.fails(503, "off_after_recovery");
    let owner = owner_of(&s, &w.owner).await;
    owner.step_up(&s).await;
    owner.put(MICROSOFT, &settings(false)).await.is(200);
    assert!(!has(&off(&s).await, "microsoft"));

    // Was SAML on? Nobody knows, and both at once are not allowed.
    let s = lose(s, &w.disk, &w.shares, ("settings", "saml"), false).await;
    let owner = owner_of(&s, &w.owner).await;
    owner.step_up(&s).await;
    let r = owner.put(MICROSOFT, &settings(true)).await;
    assert_eq!(r.status, 409);
    assert!(
        r.text().contains("SAML settings are damaged"),
        "{}",
        r.text()
    );
    assert_eq!(methods(&s).await["microsoft"], false);
    s.running.stop().await;
}

/// LR4
#[tokio::test(flavor = "multi_thread")]
async fn a_lost_sso_setting_sends_nobody_on_without_a_click() {
    let w = World::new().await;
    let s = lose(w.s, &w.disk, &w.shares, ("settings", "sso"), true).await;
    let now = methods(&s).await;
    assert_eq!(
        (&now["saml"], &now["auto_sign_in"]),
        (&json!(true), &json!(false))
    );
    owner_of(&s, &w.owner).await;
    s.running.stop().await;
}

/// LR5
#[tokio::test(flavor = "multi_thread")]
async fn lost_times_of_the_sessions_are_the_strictest_ones() {
    let r = Rig::new().await;
    r.set(
        "session",
        &json!({ "idle_minutes": 10, "absolute_hours": 2, "step_up_minutes": 5 }),
    );
    let r = r.lose("settings", "session", false).await;
    let owner = owner_of(&r.s, &r.owner).await;
    r.s.clock.advance(4 * 60_000);
    owner.get(ME).await.is(200);
    r.s.clock.advance(6 * 60_000);
    owner.get(ME).await.is(401);

    let owner = owner_of(&r.s, &r.owner).await;
    owner.step_up(&r.s).await;
    let new = json!({ "idle_minutes": 10, "absolute_hours": 2, "step_up_minutes": 5 });
    owner.put(SESSION, &new).await.is(200);
    r.s.clock.advance(6 * 60_000);
    owner.get(ME).await.is(200);
    r.s.running.stop().await;
}

/// LR6
#[tokio::test(flavor = "multi_thread")]
async fn a_lost_syslog_setting_is_not_a_forwarding_that_is_off() {
    let r = Rig::new().await;
    r.set("syslog", &syslog(1, ""));
    let r = r.lose("settings", "syslog", true).await;
    let all = warnings(&r.owner).await;
    assert!(!all.contains_key("syslog_off"), "{all:?}");
    let down = all.get("syslog_down").expect("the forwarding is down");
    assert!(down.contains("damaged"), "{down}");

    r.owner.step_up(&r.s).await;
    let mut new = syslog(1, "");
    new["enabled"] = json!(false);
    r.owner.put(SYSLOG, &new).await.is(200);
    let all = warnings(&r.owner).await;
    assert!(all.contains_key("syslog_off"), "{all:?}");
    r.s.running.stop().await;
}

/// LR7
#[tokio::test(flavor = "multi_thread")]
async fn a_lost_setting_of_the_backup_still_makes_one_every_day() {
    let r = Rig::new().await;
    r.set(
        "backup",
        &json!({ "enabled": false, "hour": 3, "minute": 0, "keep": 2 }),
    );
    let r = r.lose("settings", "backup", true).await;
    let now = sv_server::schedule::settings(r.s.app()).unwrap();
    assert!(now.enabled);
    assert_eq!(now.keep, 60, "as few as possible are removed");
    r.s.running.stop().await;
}

/// LR8, and LR9 for it.
#[tokio::test(flavor = "multi_thread")]
async fn a_lost_brand_stops_nothing() {
    let r = Rig::new().await;
    r.owner.step_up(&r.s).await;
    let set = "/api/v1/settings/brand";
    r.owner.put(set, &brand("#112233")).await.is(200);
    let r = r.lose("settings", "brand", false).await;
    let key = "logo-light.svg";
    let r = r.lose("brand", key, false).await;
    r.s.client().get("/api/v1/brand").await.is(200);
    let owner = owner_of(&r.s, &r.owner).await;
    let all = list(&owner).await;
    assert!(
        all.iter()
            .any(|i| i["kind"] == "brand" && i["lost"] == true && i["name"] == key),
        "{all:?}"
    );
    r.s.running.stop().await;
}

/// LR9
#[tokio::test(flavor = "multi_thread")]
async fn a_lost_row_can_be_removed_and_not_confirmed() {
    let r = Rig::new().await;
    r.set("ldap", &ldap());
    let r = r.lose("settings", "ldap", true).await;
    let all = list(&r.owner).await;
    assert_eq!(all.len(), 1, "{all:?}");
    let one = &all[0];
    assert_eq!(
        (&one["kind"], &one["name"], &one["lost"]),
        (&json!("setting"), &json!("ldap"), &json!(true))
    );
    let id = [one["id"].as_str().unwrap().to_owned()];
    let done = decide(&r.s, &r.owner, CONFIRM, &id).await.is(200).json();
    assert_eq!(done[0]["done"], false, "{done}");
    assert!(has(&off(&r.s).await, "ldap"));
    let done = decide(&r.s, &r.owner, REMOVE, &id).await.is(200).json();
    assert_eq!(done[0]["done"], true, "{done}");
    assert_eq!(list(&r.owner).await.len(), 0);
    assert_eq!(off(&r.s).await, json!([]));
    r.s.running.stop().await;
}

/// LR10
#[tokio::test(flavor = "multi_thread")]
async fn a_lost_account_or_machine_leaves_the_pages_that_repair_it() {
    for (table, machines) in [(Table::Machine, false), (Table::LocalAccount, true)] {
        let r = Rig::new().await;
        let r = r.lose(&collection(table), "x", true).await;
        // Its own record is whole, so the owner gets in although the list is not.
        let owner = owner_of(&r.s, &r.owner).await;
        let page = owner.get(FIRST_PAGE).await.is(200).json();
        assert_eq!(page["machines"].is_null(), !machines, "{page}");
        assert!(warnings(&owner).await.contains_key("record_damaged"));
        let all = owner.get(LIST).await.is(200).json();
        assert_eq!(all["items"][0]["lost"], true, "{all}");
        r.s.running.stop().await;
    }
}

/// LR11
#[tokio::test(flavor = "multi_thread")]
async fn a_list_of_accounts_that_is_not_whole_lets_the_shares_decide() {
    let r = Rig::new().await;
    let name = "new.owner";
    let password = "a made up password of the new owner";
    let no = recover(&r.s, &r.shares[..3], name, password).await;
    assert!(no["recovered"].is_null(), "an owner can sign in");
    let accounts = collection(Table::LocalAccount);
    let mine = r.s.app().vault.kv_list(&accounts, None, 10).unwrap();
    // The lost account of somebody else says nothing about this owner, who still gets in.
    let r = r.lose(&accounts, "x", false).await;
    let no = recover(&r.s, &r.shares[..3], name, password).await;
    assert!(no["recovered"].is_null(), "an owner can sign in");
    owner_of(&r.s, &r.owner).await;
    // His own one does.
    let r = r.lose(&accounts, &mine[0].key, false).await;
    // Too few shares change nothing.
    let no = recover(&r.s, &r.shares[..2], name, password).await;
    assert!(no["recovered"].is_null());
    let yes = recover(&r.s, &r.shares[..3], name, password).await;
    assert!(
        !yes["recovered"].is_null(),
        "{} {}",
        yes["code"],
        yes["message"]
    );
    r.s.running.stop().await;
}

/// LR12
#[tokio::test(flavor = "multi_thread")]
async fn a_lost_note_of_a_withdrawal_ends_every_session_once() {
    for gone in [true, false] {
        let r = Rig::new().await;
        let bob = r.s.person("bob").await;
        let r = r.lose("withdrawals", "x", gone).await;
        minute(&r.s).await;
        r.owner.get(ME).await.is(401);
        again(&bob, &r.s).get(ME).await.is(401);
        assert_eq!(r.s.audit("sessions.end_all").len(), 1);

        let owner = owner_of(&r.s, &r.owner).await;
        minute(&r.s).await;
        owner.get(ME).await.is(200);
        assert_eq!(r.s.audit("sessions.end_all").len(), 1);
        r.s.running.stop().await;
    }
}

/// LR13
#[tokio::test(flavor = "multi_thread")]
async fn a_role_is_taken_while_a_link_of_a_person_is_lost() {
    let r = Rig::new().await;
    let bob = r.s.person("bob").await;
    let role = r.s.give_role(&bob, SystemRole::Admin);
    let link = sv_auth::crypto::sha256_hex(bob.id.as_bytes());
    let r = r.lose(&collection(Table::PersonLink), &link, true).await;
    r.owner.step_up(&r.s).await;
    let gone = r.owner.delete(&format!("/api/v1/grants/{}", role.id)).await;
    assert!(gone.status.is_success(), "{}", gone.text());
    // Bob may have a session by another account, and the link that says so is the lost one.
    again(&bob, &r.s).get(ME).await.is(401);
    r.owner.get(ME).await.is(401);
    assert_eq!(r.s.audit("sessions.end_all").len(), 1);
    r.s.running.stop().await;
}

/// LR14
#[tokio::test(flavor = "multi_thread")]
async fn a_lost_second_factor_is_not_enrolled_again_with_the_password_alone() {
    let factors = |s: &Server| -> Vec<String> {
        let rows = s.app().vault.kv_list(&collection(Table::Totp), None, 10);
        rows.unwrap().into_iter().map(|i| i.key).collect()
    };
    for gone in [true, false] {
        let r = Rig::new().await;
        let of_owner = factors(&r.s).pop().unwrap();
        r.s.person("bob").await;
        let mut both = factors(&r.s);
        both.retain(|k| *k != of_owner);
        let of_bob = both.pop().unwrap();

        let r = r.lose(&collection(Table::Totp), &of_bob, gone).await;
        let first = r.s.password("ldap", "bob", DIRECTORY_PASSWORD).await;
        assert!(first.status.as_u16() >= 400, "{}", first.text());
        assert!(first.json()["ticket"].is_null());
        // Nobody else is kept out, and the emergency account has no way around its own.
        owner_of(&r.s, &r.owner).await;
        let r = r.lose(&collection(Table::Totp), &of_owner, gone).await;
        let first = r.s.password("local", OWNER, PASSWORD).await;
        assert!(first.status.as_u16() >= 400, "{}", first.text());
        assert!(first.json()["ticket"].is_null());

        // The way back: an administrator removes what is left of it and gives a new code.
        let ctx = Context::system("test");
        let vault = &r.s.app().vault;
        for row in vault.unproven_collection(&ctx).unwrap() {
            vault.remove_unproven_row(&ctx, &row.id).unwrap();
        }
        r.s.person("bob").await;
        assert!(
            r.s.app()
                .auth()
                .unwrap()
                .sign_in
                .totp()
                .is_enrolled(&ldap_id("bob"))
                .unwrap()
        );
        r.s.running.stop().await;
    }
}
