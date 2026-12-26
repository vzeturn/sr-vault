//! One record of the sign-in part is damaged in the file of the vault (docs/tests/sv-auth.md, Lost records): what the
//! pages say, and the way back through the owner.
use crate::people::{DIRECTORY_PASSWORD, Person, ldap_id};
use crate::samples::{Disk, World, on_disk};
use crate::support::{OWNER, PASSWORD, Reply, Server};
use hyper::Method;
use redb::{
    ReadableDatabase as _, ReadableTable as _, StorageBackend as _, backends::InMemoryBackend,
};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use sv_auth::store::Table;
use sv_core::{Context, KvOp};
use sv_server::authstore::collection;

const KV: redb::TableDefinition<&[u8], &[u8]> = redb::TableDefinition::new("kv");
const LIST: &str = "/api/v1/recovery/unproven";
const REMOVE: &str = "/api/v1/recovery/remove";
const CODES: &str = "/api/v1/auth/enrol-codes";
const DASHBOARD: &str = "/api/v1/dashboard";
const DAMAGED: &str = "record_damaged";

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

/// Where the record that names `about` is in the file: the one row that changes when the same content is written again.
fn place(s: &Server, disk: &Disk, table: Table, about: &str) -> Vec<u8> {
    let (vault, name) = (&s.app().vault, collection(table));
    let has = |v: &[u8]| v.windows(about.len()).any(|w| w == about.as_bytes());
    let mut of = vault.kv_list(&name, None, 1000).unwrap();
    of.retain(|i| has(i.value.expose()));
    assert_eq!(of.len(), 1, "{name}: {about}");
    let item = of.remove(0);
    let before = rows(disk);
    let again = KvOp::Put {
        collection: name,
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

/// The server stops, one bit of each record turns over, and it starts again. The vault is open.
async fn damage(s: Server, disk: &Disk, shares: &[String], places: &[Vec<u8>]) -> Server {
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
    let code = code["enrol_code"].as_str().unwrap();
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
