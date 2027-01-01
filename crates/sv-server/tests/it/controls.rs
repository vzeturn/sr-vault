//! The controls that the vault runs itself. Cases V1 to V11 of docs/tests/sv-server.md.
use crate::samples::World;
use crate::support::{Reply, Server};
use hyper::Method;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use sv_core::Context;

const DRILLS: &str = "/api/v1/drills";
const SHARES: &str = "/api/v1/restore/shares";
const DASHBOARD: &str = "/api/v1/dashboard";

async fn warnings(w: &World) -> Vec<String> {
    let seen = w.owner.get(DASHBOARD).await.is(200).json();
    let all = seen["warnings"].as_array().unwrap();
    all.iter()
        .map(|x| x["code"].as_str().unwrap().to_owned())
        .collect()
}

fn events(w: &World, action: &str) -> usize {
    let all =
        w.s.app()
            .vault
            .audit_since(&Context::system("test"), 0, 10_000);
    all.unwrap().iter().filter(|r| r.action == action).count()
}

#[tokio::test]
async fn the_chain_is_checked_once_a_day_and_an_old_check_is_a_warning() {
    let w = World::new().await;
    let seen = w.owner.get("/api/v1/audit/check").await.is(200).json();
    assert_eq!(
        (seen["last"].is_null(), &seen["stale"]),
        (true, &json!(true))
    );
    assert!(warnings(&w).await.contains(&"chain_unchecked".to_owned()));

    let before = events(&w, "audit.verify");
    sv_server::controls::look(w.s.app());
    sv_server::controls::look(w.s.app());
    assert_eq!(events(&w, "audit.verify"), before + 1);
    let seen = w.owner.get("/api/v1/audit/check").await.is(200).json();
    assert_eq!(seen["last"]["ok"], true);
    assert_eq!(seen["stale"], false);
    assert!(!warnings(&w).await.contains(&"chain_unchecked".to_owned()));
    let first = w.owner.get(DASHBOARD).await.is(200).json();
    assert_eq!(first["chain_check"]["ok"], true);

    w.admin.get("/api/v1/audit/check").await.is(403);
    w.bob.get("/api/v1/audit/check").await.is(403);
    w.s.client().get("/api/v1/audit/check").await.is(401);

    w.s.clock.advance(49 * 3_600_000);
    assert!(sv_server::controls::state(w.s.app()).stale);
}

/// A vault with a backup, and the owner fresh enough to start a drill.
async fn backed_up() -> (World, PathBuf) {
    let w = World::new().await;
    w.owner.step_up(&w.s).await;
    let made = w
        .owner
        .post("/api/v1/backup", &json!({}))
        .await
        .is(200)
        .json();
    let name = format!("{}.svbak", made["id"].as_str().unwrap());
    let file = w.s.app().config.backups().join(name);
    (w, file)
}

/// A secret with a made-up value.
fn secret(w: &World, name: &str, require_approval: bool) {
    let input = sv_types::SecretInput {
        name: name.into(),
        kind: sv_types::SecretKind::Login,
        sensitivity: sv_types::Sensitivity::Normal,
        description: String::new(),
        tags: Default::default(),
        expires_at: None,
        require_reason: false,
        require_approval,
        values: Some([("password".to_owned(), "made-up-value".to_owned())].into()),
    };
    let vault = &w.s.app().vault;
    vault
        .create_secret(&Context::system("test"), input, None)
        .unwrap();
}

/// Three shares for a drill from one browser. The answer to the last one.
pub async fn drill_shares(w: &World) -> Reply {
    let (mut c, mut last) = (w.s.client(), None);
    for (n, share) in w.shares[..3].iter().enumerate() {
        let body = json!({ "share": share, "drill": true });
        let r = c.post(SHARES, &body).await;
        if n < 2 {
            let seen = crate::people::cookie(&r);
            c = w.s.client().with("cookie", &seen);
        }
        last = Some(r);
    }
    last.unwrap()
}

async fn start(w: &World) -> Reply {
    w.owner.step_up(&w.s).await;
    w.owner.post(DRILLS, &json!({})).await
}

fn files_of(dir: &Path) -> usize {
    std::fs::read_dir(dir).map_or(0, |all| all.count())
}

/// Nothing of a drill, and nothing of a restore.
fn nothing_left(s: &Server) {
    let data = &s.app().config.data_dir;
    assert_eq!(files_of(&data.join("drill")), 0);
    assert!(!sv_server::setup::waiting_file(data).exists());
    assert!(!sv_server::setup::fresh_file(data).exists());
}

async fn drills(w: &World) -> Value {
    w.owner.get(DRILLS).await.is(200).json()
}

#[tokio::test]
async fn a_drill_counts_what_the_backup_holds_and_changes_nothing() {
    let w = World::new().await;
    secret(&w, "erp/db", false);
    w.owner.step_up(&w.s).await;
    let made = w
        .owner
        .post("/api/v1/backup", &json!({}))
        .await
        .is(200)
        .json();
    let name = format!("{}.svbak", made["id"].as_str().unwrap());
    let file = w.s.app().config.backups().join(name);
    let backup = std::fs::read(&file).unwrap();
    let before = w.owner.get(DASHBOARD).await.is(200).json()["secrets"].clone();

    w.owner.post(DRILLS, &json!({})).await.is(200);
    let seen = w.s.client().get("/api/v1/restore").await.is(200).json();
    assert_eq!(
        (&seen["waiting"], &seen["drill"]),
        (&json!(true), &json!(true))
    );
    let done = drill_shares(&w).await.json();
    assert_eq!(done["waiting"], false);
    assert_eq!(done["done"], false);

    let list = drills(&w).await;
    let r = &list["records"][0];
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(
        (&r["secrets"], &r["versions"]),
        (&json!(1), &json!(1)),
        "{r}"
    );
    assert!(r["accounts"].as_u64().unwrap() >= 1, "{r}");
    assert!(!list.to_string().contains("made-up-value"));
    assert!(r["grants"].as_u64().unwrap() >= 3, "{r}");
    assert!(r["audit_records"].as_u64().unwrap() > 0, "{r}");
    assert_eq!(events(&w, "backup.drill"), 1);
    assert_eq!(std::fs::read(&file).unwrap(), backup);
    let after = w.owner.get(DASHBOARD).await.is(200).json()["secrets"].clone();
    assert_eq!(after, before);
    assert!(!w.s.app().vault.status().sealed);
    nothing_left(&w.s);
}

#[tokio::test]
async fn only_an_owner_with_a_second_factor_starts_a_drill() {
    let (w, _) = backed_up().await;
    w.admin.step_up(&w.s).await;
    w.admin.post(DRILLS, &json!({})).await.is(403);
    w.bob.step_up(&w.s).await;
    w.bob.post(DRILLS, &json!({})).await.is(403);
    w.s.client().post(DRILLS, &json!({})).await.is(401);
    w.admin.get(DRILLS).await.is(403);
    w.s.clock.advance(6 * 60_000);
    w.owner.post(DRILLS, &json!({})).await.is(403);
    nothing_left(&w.s);

    let none = World::new().await;
    start(&none).await.is(409);
}

#[tokio::test]
async fn one_drill_at_a_time_and_never_in_place_of_a_restore() {
    let (w, file) = backed_up().await;
    start(&w).await.is(200);
    start(&w).await.is(409);
    w.owner.delete("/api/v1/restore").await.is(204);
    nothing_left(&w.s);

    let bytes = std::fs::read(&file).unwrap();
    let sent = w.owner.client.send(Method::POST, "/api/v1/restore", bytes);
    sent.await.is(200);
    start(&w).await.is(409);
    let seen = w.s.client().get("/api/v1/restore").await.is(200).json();
    assert_eq!(
        (&seen["waiting"], &seen["drill"]),
        (&json!(true), &json!(false))
    );
    assert_eq!(files_of(&w.s.app().config.data_dir.join("drill")), 0);
}

#[tokio::test]
async fn a_wrong_share_a_damaged_file_and_too_little_room() {
    let (w, file) = backed_up().await;
    start(&w).await.is(200);
    let r =
        w.s.client()
            .post(SHARES, &json!({ "share": "made-up", "drill": true }))
            .await;
    assert!(r.status.is_client_error());
    let seen = w.s.client().get("/api/v1/restore").await.is(200).json();
    assert_eq!(seen["waiting"], true);
    w.owner.delete("/api/v1/restore").await.is(204);

    let good = std::fs::read(&file).unwrap();
    let mut bad = good.clone();
    let at = bad.len() - 40;
    bad[at] ^= 1;
    std::fs::write(&file, &bad).unwrap();
    start(&w).await.is(200);
    drill_shares(&w).await;
    let r = drills(&w).await["records"][0].clone();
    assert_eq!(
        (&r["ok"], &r["why"]),
        (&json!(false), &json!("The backup is damaged."))
    );
    nothing_left(&w.s);

    std::fs::write(&file, &good).unwrap();
    start(&w).await.is(200);
    // A file with a hole: long, and no room on the disk is used.
    let open = std::fs::OpenOptions::new().write(true).open(&file).unwrap();
    open.set_len(1 << 43).unwrap();
    drill_shares(&w).await;
    let r = drills(&w).await["records"][0].clone();
    assert_eq!(r["why"], "There is too little room for the drill.", "{r}");
    nothing_left(&w.s);
}

#[tokio::test]
async fn a_sealed_vault_stops_a_drill_and_a_stopped_process_leaves_nothing() {
    let (w, _) = backed_up().await;
    start(&w).await.is(200);
    w.s.app().vault.seal(&Context::system("test")).unwrap();
    let body = json!({ "share": w.shares[0], "drill": true });
    let r = w.s.client().post(SHARES, &body).await;
    assert!(!r.status.is_success());
    assert_eq!(files_of(&w.s.app().config.data_dir.join("drill")), 0);

    let s = Server::start().await;
    s.set_up().await;
    let s = s
        .again_after(|data| {
            std::fs::create_dir_all(data.join("drill")).unwrap();
            std::fs::write(data.join("drill/vault.redb"), "left over").unwrap();
        })
        .await;
    nothing_left(&s);
}

#[tokio::test]
async fn a_drill_is_asked_for_by_the_schedule() {
    let (w, _) = backed_up().await;
    let put = "/api/v1/settings/drill";
    assert_eq!(drills(&w).await["every_days"], 0);
    assert!(!warnings(&w).await.contains(&"drill_overdue".to_owned()));
    w.owner.step_up(&w.s).await;
    w.owner.put(put, &json!({ "every_days": 7 })).await.is(400);
    w.owner.put(put, &json!({ "every_days": 30 })).await.is(200);
    assert!(warnings(&w).await.contains(&"drill_overdue".to_owned()));

    start(&w).await.is(200);
    drill_shares(&w).await;
    assert_eq!(drills(&w).await["overdue"], false);
    assert!(!warnings(&w).await.contains(&"drill_overdue".to_owned()));
    w.admin.step_up(&w.s).await;
    w.admin.put(put, &json!({ "every_days": 0 })).await.is(403);
    w.s.clock.advance(31 * 86_400_000);
    assert!(sv_server::drill::list(w.s.app()).unwrap().overdue);
}

fn has(table: &Value, who: &str, rule: &str) -> Option<Value> {
    let lines = table["lines"].as_array().unwrap();
    let found = lines
        .iter()
        .find(|l| l["person_id"] == who && l["rule"] == rule);
    found.cloned()
}

#[tokio::test]
async fn rights_that_should_not_be_in_one_hand_are_listed() {
    use sv_types::{Capability, SystemRole};
    let w = World::new().await;
    let table = || async { w.owner.get("/api/v1/separation").await.is(200).json() };
    let first = table().await;
    assert!(has(&first, &w.owner.id, "one_owner").is_some(), "{first}");
    assert!(
        has(&first, &w.admin.id, "services_approver").is_some(),
        "{first}"
    );
    assert!(has(&first, &w.admin.id, "admin_reads").is_none(), "{first}");
    assert!(has(&first, &w.owner.id, "owner_auditor").is_none());

    secret(&w, "erp/db", true);
    w.s.give(&w.admin, "erp", &[Capability::Reveal]);
    w.s.give_role(&w.owner, SystemRole::Auditor);
    let second = table().await;
    let line = has(&second, &w.admin.id, "admin_reads").unwrap();
    assert_eq!(line["detail"], "erp");
    assert!(line["kept_at"].is_null());
    assert!(has(&second, &w.owner.id, "owner_auditor").is_some());
    let own = has(&second, &w.admin.id, "own_requests").unwrap();
    assert_eq!(own["detail"], "erp/db");
    assert!(has(&second, &w.bob.id, "own_requests").is_none());

    w.admin.get("/api/v1/separation").await.is(403);
    w.bob.get("/api/v1/separation").await.is(403);
    w.s.client().get("/api/v1/separation").await.is(401);
}
