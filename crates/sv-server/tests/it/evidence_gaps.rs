//! What the evidence must not leave out, and what a drill must not do. Cases V12 to V16 of docs/tests/sv-server.md.
use crate::controls::drill_shares;
use crate::samples::World;
use crate::support::{OWNER, PASSWORD, Reply, Server};
use hyper::Method;
use redb::{ReadableDatabase, ReadableTable};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
use sv_core::{AuditAnchor, AuditEvent, Context};
use sv_server::state::App;
use sv_types::Outcome;

const EVIDENCE: &str = "/api/v1/evidence";
const DRILLS: &str = "/api/v1/drills";
const SHARES: &str = "/api/v1/restore/shares";
const RESTORE: &str = "/api/v1/restore";

fn period(s: &Server) -> Value {
    json!({ "from": s.now() - 30 * 86_400_000_i64, "to": s.now() })
}

/// The files of the evidence that the owner gets.
async fn evidence(w: &World) -> BTreeMap<String, String> {
    w.owner.step_up(&w.s).await;
    let reply = w.owner.post(EVIDENCE, &period(&w.s)).await.is(200);
    crate::evidence::open(&reply)
}

fn record(s: &Server, event: AuditEvent) {
    let ctx = Context::system("test");
    s.app().vault.record(&ctx, event).unwrap();
}

async fn backed_up(w: &World) -> std::path::PathBuf {
    w.owner.step_up(&w.s).await;
    let made = w.owner.post("/api/v1/backup", &json!({})).await.is(200);
    let name = format!("{}.svbak", made.json()["id"].as_str().unwrap());
    w.s.app().config.backups().join(name)
}

async fn start(w: &World) -> Reply {
    w.owner.step_up(&w.s).await;
    w.owner.post(DRILLS, &json!({})).await
}

async fn upload(w: &World, file: &Path) {
    w.owner.step_up(&w.s).await;
    let bytes = std::fs::read(file).unwrap();
    let sent = w.owner.client.send(Method::POST, RESTORE, bytes);
    sent.await.is(200);
}

async fn newest_drill(w: &World) -> Value {
    w.owner.get(DRILLS).await.is(200).json()["records"][0].clone()
}

/// One byte of one record of the audit, changed while no process has the file.
fn damage(data: &Path, seq: u64) {
    let db = redb::Database::open(data.join("vault.redb")).unwrap();
    let audit: redb::TableDefinition<&[u8], &[u8]> = redb::TableDefinition::new("audit");
    let key = seq.to_be_bytes();
    let txn = db.begin_read().unwrap();
    let table = txn.open_table(audit).unwrap();
    let mut row = table.get(key.as_slice()).unwrap().unwrap().value().to_vec();
    drop((table, txn));
    let at = row.len() / 2;
    row[at] ^= 1;
    let txn = db.begin_write().unwrap();
    let mut table = txn.open_table(audit).unwrap();
    table.insert(key.as_slice(), row.as_slice()).unwrap();
    drop(table);
    txn.commit().unwrap();
}

#[tokio::test]
async fn an_accepted_damaged_part_is_named_in_the_evidence() {
    let s = Server::start().await;
    let code = s.setup_code();
    let shares = s.set_up().await;
    let s = s.again_after(|data| damage(data, 2)).await;
    s.shares("/api/v1/unseal", &shares[..3]).await;
    let texts: Vec<&str> = shares[..3].iter().map(String::as_str).collect();
    let console = Context::system("test");
    let gaps = s.app().vault.audit_accept_damage(&console, &texts).unwrap();
    assert!(!gaps.is_empty());
    let owner = s.enrol("local", OWNER, PASSWORD, &code).await;
    owner.step_up(&s).await;
    let reply = owner.post(EVIDENCE, &period(&s)).await.is(200);
    let files = crate::evidence::open(&reply);
    let index = &files["index.html"];
    assert!(index.contains("Damaged or missing parts of the audit log"));
    let part = format!("<li>{} - {}", gaps[0].first, gaps[0].last);
    assert!(index.contains(&part), "{index}");
    assert!(files["chain_checks.csv"].contains("audit.accept_damage"));
}

#[tokio::test]
async fn every_record_goes_to_a_table_or_is_counted() {
    let w = World::new().await;
    for action in [
        "audit.differs",
        "audit.spool_lost",
        "audit.prune",
        "appliance.update.active",
        "appliance.network.change",
        "recovery.confirm",
        "recovery.remove",
        "approval.decide",
        "made.up.action",
        "made.up.action",
    ] {
        record(&w.s, AuditEvent::new(action, Outcome::Success));
    }
    let files = evidence(&w).await;
    for action in ["audit.differs", "audit.spool_lost", "audit.prune"] {
        assert!(files["chain_checks.csv"].contains(action), "{action}");
    }
    assert!(files["upgrades.csv"].contains("appliance.update.active"));
    for action in [
        "appliance.network.change",
        "recovery.confirm",
        "recovery.remove",
        "approval.decide",
    ] {
        assert!(files["changes.csv"].contains(action), "{action}");
    }
    assert!(files["index.html"].contains("made.up.action: 2"));
}

#[tokio::test]
async fn an_older_copy_gets_no_evidence_and_no_comparison_is_said() {
    let older = Arc::new(AtomicBool::new(false));
    let seen = Arc::clone(&older);
    let w = World::hooked(move |h| {
        h.outside_copy = Some(Arc::new(move |_: &App| {
            seen.load(SeqCst).then(|| AuditAnchor {
                seq: 1 << 40,
                hash: "00".repeat(32),
            })
        }));
    })
    .await;
    let files = evidence(&w).await;
    let index = &files["index.html"];
    assert!(index.contains("Check of the audit chain made for this file"));
    assert!(
        index.contains("not compared with a copy outside"),
        "{index}"
    );
    let last = w.owner.get("/api/v1/audit/check").await.is(200).json();
    assert_eq!(last["last"]["compared"], false);

    older.store(true, SeqCst);
    w.owner.step_up(&w.s).await;
    let reply = w.owner.post(EVIDENCE, &period(&w.s)).await;
    assert!(reply.text().contains("does not pass its check"));
    reply.fails(409, "conflict");
    let last = w.owner.get("/api/v1/audit/check").await.is(200).json();
    assert_eq!(last["last"]["ok"], false);
}

#[tokio::test]
async fn a_vault_sealed_while_the_copy_is_examined_stops_the_drill() {
    let asked = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&asked);
    let w = World::hooked(move |h| {
        h.examining = Some(Arc::new(move |app: &App| {
            if count.fetch_add(1, SeqCst) == 1 {
                app.vault.seal(&Context::system("test")).unwrap();
            }
        }));
    })
    .await;
    backed_up(&w).await;
    start(&w).await.is(200);
    drill_shares(&w).await;
    // Nothing more is asked once the vault is sealed.
    assert_eq!(asked.load(SeqCst), 2);
    assert_eq!(
        std::fs::read_dir(w.s.app().config.data_dir.join("drill")).map_or(0, |d| d.count()),
        0
    );
}

#[tokio::test]
async fn a_share_says_what_it_is_for() {
    let w = World::new().await;
    let file = backed_up(&w).await;
    start(&w).await.is(200);
    // Without the word it is meant for a restore.
    for body in [
        json!({ "share": w.shares[0] }),
        json!({ "share": w.shares[0], "drill": false }),
    ] {
        w.s.client()
            .post(SHARES, &body)
            .await
            .fails(409, "conflict");
    }
    let body = json!({ "share": w.shares[0], "drill": true });
    let seen = w.s.client().post(SHARES, &body).await.is(200).json();
    assert_eq!(seen["given"], 1);

    upload(&w, &file).await;
    w.s.client()
        .post(SHARES, &body)
        .await
        .fails(409, "conflict");
    let seen = w.s.client().get(RESTORE).await.is(200).json();
    assert_eq!(
        (&seen["waiting"], &seen["drill"]),
        (&json!(true), &json!(false))
    );
}

#[tokio::test]
async fn a_drill_that_ends_without_result_leaves_records() {
    let w = World::new().await;
    let file = backed_up(&w).await;
    let started = |w: &World| {
        let ctx = Context::system("test");
        let all = w.s.app().vault.audit_since(&ctx, 0, 10_000).unwrap();
        all.iter()
            .filter(|r| r.action == "backup.drill_start")
            .count()
    };
    start(&w).await.is(200);
    assert_eq!(started(&w), 1);
    w.owner.delete(RESTORE).await.is(204);
    assert_eq!(newest_drill(&w).await["why"], "The drill was cancelled.");

    start(&w).await.is(200);
    upload(&w, &file).await;
    assert_eq!(newest_drill(&w).await["why"], "A restore took its place.");

    w.owner.delete(RESTORE).await.is(204);
    start(&w).await.is(200);
    w.s.clock.advance(61 * 60_000);
    sv_server::restore::expire(w.s.app());
    let ctx = Context::system("test");
    let all = w.s.app().vault.audit_since(&ctx, 0, 10_000).unwrap();
    let last = all.iter().rfind(|r| r.action == "backup.drill").unwrap();
    assert_eq!(last.outcome, Outcome::Failure);
    assert_eq!(last.details["because"], "No shares came within an hour.");
    assert_eq!(started(&w), 3);
}

#[tokio::test]
async fn the_drills_of_the_evidence_come_from_the_audit() {
    let w = World::new().await;
    // A drill that the short list does not hold any more.
    let event = AuditEvent::new("backup.drill", Outcome::Success)
        .target("planted-older-drill", None)
        .detail("secrets", 7);
    record(&w.s, event);
    let files = evidence(&w).await;
    assert!(files["drills.csv"].contains("planted-older-drill"));
}

#[tokio::test]
async fn a_copy_that_cannot_be_removed_is_no_good_drill() {
    use std::os::unix::fs::PermissionsExt;
    let w = World::hooked(|h| {
        h.examining = Some(Arc::new(|app: &App| {
            let dir = app.config.data_dir.join("drill");
            let mode = std::fs::Permissions::from_mode(0o500);
            std::fs::set_permissions(dir, mode).unwrap();
        }));
    })
    .await;
    backed_up(&w).await;
    start(&w).await.is(200);
    drill_shares(&w).await;
    let r = newest_drill(&w).await;
    let dir = w.s.app().config.data_dir.join("drill");
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(
        (&r["ok"], &r["why"]),
        (
            &json!(false),
            &json!("The files of the drill cannot be removed.")
        )
    );
}

#[tokio::test]
async fn the_working_files_of_the_evidence_count_in_the_temporary_space() {
    let w = World::with(|c| c.temp_bytes = 1 << 20).await;
    w.owner.step_up(&w.s).await;
    let temp = Arc::clone(&w.s.app().temp);
    let held = temp.hold((1 << 20) - 1024).unwrap();
    let reply = w.owner.post(EVIDENCE, &period(&w.s)).await;
    assert!(!reply.status.is_success(), "{}", reply.status);
    drop(held);
    assert_eq!(temp.used(), 0);
    w.owner.post(EVIDENCE, &period(&w.s)).await.is(200);
    assert_eq!(temp.used(), 0);
}
