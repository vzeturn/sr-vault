//! One record of the sign-in part is damaged in the file of the vault (docs/tests/sv-auth.md, Lost records): what the
//! pages say, and the way back through the owner.
use crate::people::{DIRECTORY_PASSWORD, Person, ldap_id};
use crate::recovery::{lose_the_head, off, recover};
use crate::samples::{Disk, World, on_disk};
use crate::support::{OWNER, PASSWORD, Reply, Server};
use hyper::Method;
use redb::{
    ReadableDatabase as _, ReadableTable as _, StorageBackend as _, backends::InMemoryBackend,
};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use sv_auth::store::Table;
use sv_core::{Context, Error, KvItem, KvOp};
use sv_server::{authstore::collection, state::lasting};
use sv_types::{SubjectKind, SystemRole};

const KV: redb::TableDefinition<&[u8], &[u8]> = redb::TableDefinition::new("kv");
const LIST: &str = "/api/v1/recovery/unproven";
const REMOVE: &str = "/api/v1/recovery/remove";
const CONFIRM: &str = "/api/v1/recovery/confirm";
/// The entry that says that a record is gone and nobody knows which one.
const MARK: &str = "may-be-lost";
const CODES: &str = "/api/v1/auth/enrol-codes";
const DASHBOARD: &str = "/api/v1/dashboard";
const DAMAGED: &str = "record_damaged";
const DAY_MS: i64 = 86_400_000;

/// The rows in the file, read from a copy of it, because the server still uses it.
fn rows(disk: &Disk) -> BTreeMap<Vec<u8>, Vec<u8>> {
    let mut all = vec![0; usize::try_from(disk.len().unwrap()).unwrap()];
    disk.read(0, &mut all).unwrap();
    let copy = InMemoryBackend::new();
    copy.set_len(all.len() as u64).unwrap();
    copy.write(0, &all).unwrap();
    let db = redb::Database::builder().create_with_backend(copy).unwrap();
    let table = db.begin_read().unwrap().open_table(KV).unwrap();
    let rows = table.iter().unwrap().map(|r| r.unwrap());
    rows.map(|(k, v)| (k.value().to_vec(), v.value().to_vec()))
        .collect()
}

/// Where a row is in the file: the one that changes when the same content is written again.
pub fn place_of(s: &Server, disk: &Disk, name: &str, is: impl Fn(&KvItem) -> bool) -> Vec<u8> {
    let vault = &s.app().vault;
    let mut of = vault.kv_list(name, None, 1000).unwrap();
    of.retain(is);
    assert_eq!(of.len(), 1, "{name}");
    let item = of.remove(0);
    let before = rows(disk);
    let again = KvOp::Put {
        collection: name.into(),
        key: item.key,
        value: item.value,
        expires_at: item.expires_at,
        expected: Some(item.revision),
    };
    vault
        .kv_write(&Context::system("test"), vec![again], vec![])
        .unwrap();
    let mut changed = rows(disk);
    changed.retain(|k, v| before.get(k) != Some(v));
    assert_eq!(changed.len(), 1);
    changed.into_keys().next().unwrap()
}
/// The record of the sign-in part that names `about`.
pub fn place(s: &Server, disk: &Disk, table: Table, about: &str) -> Vec<u8> {
    let has = |v: &[u8]| v.windows(about.len()).any(|w| w == about.as_bytes());
    place_of(s, disk, &collection(table), |i| has(i.value.expose()))
}

/// The records of before are exported and removed. A row that is damaged after this has no name any more.
fn forget(s: &Server) {
    let (vault, ctx) = (&s.app().vault, Context::system("test"));
    let through = vault.audit_head().unwrap().seq;
    vault
        .audit_export(&ctx, through, &mut std::io::sink())
        .unwrap();
    s.clock.set(s.now() + 8 * DAY_MS);
    vault.audit_prune(&ctx, through, 7 * DAY_MS).unwrap();
}

/// The server stops, one bit of each record turns over, and it starts again. The vault is open.
pub async fn damage(s: Server, disk: &Disk, shares: &[String], places: &[Vec<u8>]) -> Server {
    let now = s.now();
    s.running.stop().await;
    {
        let db = redb::Database::builder()
            .create_with_backend(disk.clone())
            .unwrap();
        let tx = db.begin_write().unwrap();
        let mut kv = tx.open_table(KV).unwrap();
        for place in places {
            let old = kv
                .get(place.as_slice())
                .unwrap()
                .map(|v| v.value().to_vec());
            let mut value = old.unwrap();
            *value.last_mut().unwrap() ^= 1;
            kv.insert(place.as_slice(), value.as_slice()).unwrap();
        }
        drop(kv);
        tx.commit().unwrap();
    }
    let s = on_disk(disk).await;
    s.clock.set(now);
    let last = s.shares("/api/v1/unseal", &shares[..3]).await;
    assert_eq!(last.json()["sealed"], false, "{}", last.text());
    s
}

async fn owner(s: &Server, old: &Person) -> Person {
    let r = s.sign_in("local", OWNER, PASSWORD, old).await.is(200);
    Person::from(&s.client(), &r, old.totp.clone())
}

/// The owner removes everything that the page shows, which is as many as were damaged.
async fn remove_all(s: &Server, o: &Person, n: usize) {
    let r = o.get(LIST).await.is(200).json();
    let ids: Vec<_> = r["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| &i["id"])
        .collect();
    assert_eq!(ids.len(), n, "{r}");
    o.step_up(s).await;
    let done = o.post(REMOVE, &json!({ "ids": ids })).await.is(200).json();
    let done = done.as_array().unwrap();
    assert!(
        done.len() == n && done.iter().all(|d| d["done"] == true),
        "{done:?}"
    );
}

/// S1
#[tokio::test(flavor = "multi_thread")]
async fn a_lost_second_factor_is_not_a_new_enrolment() {
    let w = World::new().await;
    let bob = ldap_id("bob");
    let place = place(&w.s, &w.disk, Table::Totp, &bob);
    let s = damage(w.s, &w.disk, &w.shares, &[place]).await;
    let password = || s.password("ldap", "bob", DIRECTORY_PASSWORD);

    password().await.fails(409, DAMAGED);
    s.password("ldap", "bob", "a wrong one")
        .await
        .fails(401, "bad_credentials");
    let admin = s.new_session("admin", &w.admin).await;
    admin.step_up(&s).await;
    let ask = json!({ "username": bob });
    admin.post(CODES, &ask).await.fails(409, DAMAGED);
    password().await.fails(409, DAMAGED);

    // The way back: an owner removes the record, and only then an administrator can give a new code.
    let o = owner(&s, &w.owner).await;
    remove_all(&s, &o, 1).await;
    let first = password().await.is(200).json();
    assert_eq!(first["enrolled"], false);
    let without = json!({ "ticket": first["ticket"], "enrol_code": "" });
    let r: Reply = s.client().post("/api/v1/auth/totp/enrol", &without).await;
    assert!(r.status.is_client_error(), "{}", r.text());
    admin.step_up(&s).await;
    let code = admin.post(CODES, &ask).await.is(200).json();
    let code = code["code"].as_str().unwrap();
    let new = s.enrol("ldap", "bob", DIRECTORY_PASSWORD, code).await;
    assert_eq!(new.id, bob);
}

/// S2
#[tokio::test(flavor = "multi_thread")]
async fn a_page_with_a_lost_record_says_so() {
    let w = World::new().await;
    let link = w
        .sample(&Method::POST, "/api/v1/people/link")
        .await
        .unwrap();
    let link: Value = serde_json::from_slice(&link.body).unwrap();
    let o = &w.owner;
    o.step_up(&w.s).await;
    o.post("/api/v1/people/link", &link).await.is(200);
    let places = [
        place(&w.s, &w.disk, Table::LocalAccount, "second.owner"),
        place(&w.s, &w.disk, Table::Machine, "erp-app"),
        place(
            &w.s,
            &w.disk,
            Table::PersonLink,
            link["saml"].as_str().unwrap(),
        ),
    ];
    let pages = [
        "/api/v1/local-accounts",
        "/api/v1/machines",
        "/api/v1/people",
    ];
    for page in pages {
        o.get(page).await.is(200);
    }
    let before = o.get(DASHBOARD).await.is(200).json();
    assert!(before["machines"].is_number());

    let s = damage(w.s, &w.disk, &w.shares, &places).await;
    let o = owner(&s, &w.owner).await;
    for page in pages {
        let r = o.get(page).await.fails(409, DAMAGED);
        assert!(!r.text().contains("erp-app"), "{}", r.text());
    }
    // The first page still opens. It has no number for the machines, and says why.
    let warns = |d: &Value| {
        let all = d["warnings"].as_array().unwrap();
        all.iter().any(|w| w["code"] == DAMAGED)
    };
    let d = o.get(DASHBOARD).await.is(200).json();
    assert!(d["machines"].is_null() && warns(&d), "{d}");

    remove_all(&s, &o, places.len()).await;
    for page in pages {
        o.get(page).await.is(200);
    }
    let d = o.get(DASHBOARD).await.is(200).json();
    assert!(d["machines"].is_number() && !warns(&d), "{d}");
}

/// Where a setting is in the file.
fn setting(s: &Server, disk: &Disk, key: &str) -> Vec<u8> {
    place_of(s, disk, "settings", |i| i.key == key)
}

const NEXT: &str = "next.owner";
const NEXT_PASSWORD: &str = "a made up password of the next owner";

/// Reader: one wrong bit in the settings of one way to sign in. The break-glass owner still gets in.
#[tokio::test(flavor = "multi_thread")]
async fn reader_a_lost_setting_leaves_the_break_glass_way() {
    let w = World::new().await;
    let place = setting(&w.s, &w.disk, "saml");
    let s = damage(w.s, &w.disk, &w.shares, &[place]).await;
    let r = s.password("local", OWNER, PASSWORD).await;
    println!("password of the owner: {} {}", r.status, r.json()["code"]);
    let c = recover(&s, &w.shares[..3], NEXT, NEXT_PASSWORD).await;
    println!("console with the shares: {}", c["code"]);
    assert_eq!(r.status.as_u16(), 200);
}

/// Reader: the same, and the vault needs a recovery.
#[tokio::test(flavor = "multi_thread")]
async fn reader_a_recovery_with_a_lost_setting_gives_an_owner() {
    let w = World::new().await;
    let place = setting(&w.s, &w.disk, "saml");
    let s = damage(w.s, &w.disk, &w.shares, &[place]).await;
    let s = lose_the_head(s, &w.disk, &w.shares).await;
    for n in 0..2 {
        let c = recover(&s, &w.shares[..3], NEXT, NEXT_PASSWORD).await;
        println!("try {n}: {} {}", c["code"], c["recovered"].is_object());
        if c["recovered"].is_object() {
            return;
        }
    }
    let r = s.password("local", NEXT, NEXT_PASSWORD).await;
    panic!("no owner; password: {} {}", r.status, r.json()["code"]);
}

/// Reader: the only owner, and his account or his second factor is the lost record.
async fn sole_owner(table: Table) {
    let disk = Disk::default();
    let s = on_disk(&disk).await;
    let code = s.setup_code();
    let shares = s.set_up().await;
    let p = s.enrol("local", OWNER, PASSWORD, &code).await;
    let about = if table == Table::Totp { &p.id } else { OWNER };
    let place = place(&s, &disk, table, about);
    let s = damage(s, &disk, &shares, &[place]).await;
    let r = s.password("local", OWNER, PASSWORD).await;
    println!("password of the owner: {} {}", r.status, r.json()["code"]);
    assert_ne!(r.status.as_u16(), 200);
    let none = recover(&s, &shares[..1], NEXT, NEXT_PASSWORD).await;
    println!("console with one share: {}", none["code"]);
    assert!(!none["recovered"].is_object());
    let c = recover(&s, &shares[..3], NEXT, NEXT_PASSWORD).await;
    println!("console with the shares: {}", c["code"]);
    assert!(c["recovered"].is_object(), "the shares do not help");
}
#[tokio::test(flavor = "multi_thread")]
async fn reader_the_shares_help_an_only_owner_without_his_account() {
    sole_owner(Table::LocalAccount).await;
}
#[tokio::test(flavor = "multi_thread")]
async fn reader_the_shares_help_an_only_owner_without_his_factor() {
    sole_owner(Table::Totp).await;
}

/// LR11: the only break-glass owner loses the account. The other owner came through SAML, which is not set up any more:
/// nobody can sign in as an owner, so the shares have to decide.
#[tokio::test(flavor = "multi_thread")]
async fn an_owner_of_a_way_that_is_off_does_not_close_the_recovery() {
    let disk = Disk::default();
    let s = on_disk(&disk).await;
    let code = s.setup_code();
    let shares = s.set_up().await;
    s.enrol("local", OWNER, PASSWORD, &code).await;
    let old = (SubjectKind::User, "saml:https://idp.test|a1");
    s.put_grant(old, "", &[], Some(SystemRole::Owner));
    let place = place(&s, &disk, Table::LocalAccount, OWNER);
    let s = damage(s, &disk, &shares, &[place]).await;
    let r = s.password("local", OWNER, PASSWORD).await;
    assert_ne!(r.status.as_u16(), 200);
    let c = recover(&s, &shares[..3], NEXT, NEXT_PASSWORD).await;
    assert!(
        c["recovered"].is_object(),
        "no owner can sign in, and the shares are refused: {}",
        c["code"]
    );
}

/// LR15
#[tokio::test(flavor = "multi_thread")]
async fn a_damaged_row_without_a_name_leaves_the_break_glass_way() {
    let w = World::new().await;
    let bob = ldap_id("bob");
    let of_bob = |i: &KvItem| {
        i.value
            .expose()
            .windows(bob.len())
            .any(|v| v == bob.as_bytes())
    };
    let place = place_of(&w.s, &w.disk, "people", of_bob);
    assert_eq!(off(&w.s).await, json!([]));
    forget(&w.s);
    let s = damage(w.s, &w.disk, &w.shares, &[place]).await;

    // Nobody can say which setting is lost, so no way that was never set up counts as "not set up".
    // The settings of the others are there and are read.
    assert_eq!(off(&s).await, json!(["ldap"]));
    // The same in each collection of lasting rows, also where there never was one.
    for name in lasting() {
        let r = s.app().vault.kv_get(&name, "none").map(|i| i.is_some());
        assert_eq!(r, Err(Error::Integrity), "{name}");
    }
    let c = recover(&s, &w.shares[..3], NEXT, NEXT_PASSWORD).await;
    assert!(!c["recovered"].is_object(), "an owner can sign in");
    let o = owner(&s, &w.owner).await;
    let d = o.get(DASHBOARD).await.is(200).json();
    let warnings = d["warnings"].as_array().unwrap();
    assert!(warnings.iter().any(|w| w["code"] == DAMAGED), "{d}");
    let all = o.get(LIST).await.is(200).json();
    assert_eq!(all["items"][0]["lost"], true, "{all}");
    remove_all(&s, &o, 1).await;
    assert_eq!(off(&s).await, json!([]));
    s.password("ldap", "bob", DIRECTORY_PASSWORD).await.is(200);
}

/// LR16: what the shares give is an owner who really gets in, also under the name of before.
#[tokio::test(flavor = "multi_thread")]
async fn the_owner_of_the_shares_gets_in_whatever_row_is_lost() {
    for (table, unnamed, name) in [
        (Table::LocalAccount, false, OWNER),
        (Table::LocalAccount, true, OWNER),
        (Table::Totp, true, NEXT),
    ] {
        let disk = Disk::default();
        let s = on_disk(&disk).await;
        let code = s.setup_code();
        let shares = s.set_up().await;
        let p = s.enrol("local", OWNER, PASSWORD, &code).await;
        let about = if table == Table::Totp { &p.id } else { OWNER };
        let place = place(&s, &disk, table, about);
        if unnamed {
            forget(&s);
        }
        let s = damage(s, &disk, &shares, &[place]).await;
        let c = recover(&s, &shares[..2], name, NEXT_PASSWORD).await;
        assert!(!c["recovered"].is_object());
        let c = recover(&s, &shares[..3], name, NEXT_PASSWORD).await;
        let code = c["recovered"]["enrol_code"].as_str();
        let code = code.unwrap_or_else(|| panic!("{table:?} {unnamed} {name}: {}", c["code"]));
        let o = s.enrol("local", name, NEXT_PASSWORD, code).await;
        let d = o.get(DASHBOARD).await.is(200).json();
        // The password of before opens nothing.
        s.password("local", OWNER, PASSWORD).await.is(401);

        // LR17: that a record without a name is gone is not forgotten with it.
        let marks = |all: &Value| {
            let items = all["items"].as_array().unwrap().clone();
            items.into_iter().filter(|i| i["id"] == MARK).count()
        };
        let all = o.get(LIST).await.is(200).json();
        assert_eq!(marks(&all), usize::from(unnamed), "{all}");
        let ways = off(&s).await;
        let never_set = ways.as_array().unwrap().contains(&json!("microsoft"));
        assert_eq!(never_set, unnamed, "{ways}");
        if !unnamed {
            continue;
        }
        let warnings = d["warnings"].as_array().unwrap();
        assert!(warnings.iter().any(|w| w["code"] == DAMAGED), "{d}");
        o.step_up(&s).await;
        let ask = json!({ "ids": [MARK] });
        let r = o.post(CONFIRM, &ask).await.is(200).json();
        assert_eq!(r[0]["code"], DAMAGED, "{r}");
        let r = o.post(REMOVE, &ask).await.is(200).json();
        assert_eq!(r[0]["done"], true, "{r}");
        let all = o.get(LIST).await.is(200).json();
        assert_eq!(marks(&all), 0, "{all}");
        assert_eq!(off(&s).await, json!([]));
    }
}
