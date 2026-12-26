//! Backup and restore over the API (docs/tests/sv-server.md, K).
use crate::people::{Directory, Person, cookie};
use crate::samples::{VALUE, input};
use crate::support::{Client, OWNER, PASSWORD, Reply, Server};
use hyper::Method;
use hyper::body::Bytes;
use serde_json::json;
use std::sync::Arc;
use std::time::Duration;
use sv_core::{AuditFilter, Context, Options, Vault};
use sv_server::schedule;
use sv_types::admin::{BackupInfo, BackupSettings};
use sv_types::{
    Capability, ChainReport, ChainState, Dashboard, RestoreState, SecretMeta, Status, SystemRole,
};

pub const RESTORE: &str = "/api/v1/restore";
pub const NEW: &str = "/api/v1/restore/new";
pub const SHARES: &str = "/api/v1/restore/shares";

pub async fn with_secret() -> (Server, Vec<String>, Person, String) {
    let s = Server::with_hooks(
        |c| c.keep_backups = 2,
        |h| h.directory = Some(Arc::new(Directory)),
    )
    .await;
    let code = s.setup_code();
    let shares = s.set_up().await;
    let owner = s.enrol("local", OWNER, PASSWORD, &code).await;
    use Capability::{List, Manage, Reveal, Rotate, Write};
    s.give(&owner, "/", &[List, Reveal, Write, Rotate, Manage]);
    let r = owner
        .post("/api/v1/secrets", &input("erp/db"))
        .await
        .is(200);
    (s, shares, owner, r.to::<SecretMeta>().id)
}
pub async fn make(s: &Server, owner: &Person) -> (BackupInfo, Bytes) {
    owner.step_up(s).await;
    let info: BackupInfo = owner.post("/api/v1/backup", &json!({})).await.is(200).to();
    let file = owner
        .get(&format!("/api/v1/backups/{}/file", info.id))
        .await
        .is(200);
    (info, file.body)
}
pub async fn send(c: &Client, path: &str, file: &Bytes) -> Reply {
    c.send(Method::POST, path, file.clone()).await
}
fn actions(vault: &Vault) -> Vec<String> {
    let all = vault.audit_query(
        &Context::system("test"),
        &AuditFilter::default(),
        None,
        1000,
    );
    all.unwrap().items.into_iter().map(|r| r.action).collect()
}
pub async fn state(s: &Server) -> RestoreState {
    s.client().get(RESTORE).await.is(200).to()
}
/// Gives the shares as one browser, up to the end of the process, and starts it again.
pub async fn finish(s: Server, shares: &[String]) -> Server {
    let last: RestoreState = s.shares(SHARES, shares).await.to();
    assert!(last.done && !last.waiting && usize::from(last.given) == 0);
    let app = s.app().clone();
    let ends = app.restart.notified();
    tokio::time::timeout(Duration::from_secs(5), ends)
        .await
        .unwrap();
    assert!(app.vault.status().sealed);
    // The vault in this process is the old one, so nobody may open it again.
    let again = s
        .client()
        .post("/api/v1/unseal", &json!({ "share": shares[0] }))
        .await;
    again.fails(503, "restarting");
    if s.dir.path().join("data/setup-code").exists() {
        // The route looks first. This is somebody who was past that look.
        let input = json!({ "setup_code": s.setup_code(), "shares": 5, "threshold": 3, "auto_unseal": false,
            "owner_username": OWNER, "owner_password": PASSWORD });
        let input = serde_json::from_value(input).unwrap();
        let ctx = Context::system("test");
        let late = sv_server::setup::init(&app, &ctx, [127, 0, 0, 1].into(), &input);
        assert_eq!(late.err().unwrap().code, "restarting");
    }
    drop(app);
    let s = s.again().await;
    let status: Status = s.client().get("/api/v1/status").await.is(200).to();
    assert!(status.initialised && status.sealed);
    s
}

#[tokio::test(flavor = "multi_thread")]
async fn a_backup_is_made_listed_and_handed_out_unchanged() {
    let (s, _, owner, _) = with_secret().await;
    let old = |d: &Dashboard| d.warnings.iter().any(|w| w.code == "backup_old");
    assert!(old(&owner.get("/api/v1/dashboard").await.is(200).to()));
    let (info, file) = make(&s, &owner).await;
    assert!(!old(&owner.get("/api/v1/dashboard").await.is(200).to()));
    assert_eq!(info.bytes, file.len() as u64);
    assert_eq!(info.sha256, sv_auth::crypto::sha256_hex(&file));
    assert_eq!(info.created_by, OWNER);
    assert!(!file.windows(VALUE.len()).any(|w| w == VALUE.as_bytes()));
    // Two are kept.
    for _ in 0..2 {
        s.clock.advance(60_000);
        make(&s, &owner).await;
    }
    let all: Vec<BackupInfo> = owner.get("/api/v1/backups").await.is(200).to();
    assert!(all.len() == 2 && all.iter().all(|b| b.id != info.id));
    assert!(all[0].created_at > all[1].created_at);
    let dir = s.app().config.backups();
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 4);
    assert!(actions(&s.app().vault).contains(&"backup.remove".to_owned()));
    // Names from outside stay in the folder, and what a crash left behind is not a backup.
    std::fs::write(dir.join("part-x"), "half").unwrap();
    std::fs::write(dir.join(format!("{}.svbak", info.id)), "half").unwrap();
    // A whole backup, but outside.
    for end in ["svbak", "json"] {
        let from = dir.join(format!("{}.{end}", all[0].id));
        std::fs::copy(from, dir.join(format!("../outside.{end}"))).unwrap();
    }
    for id in [
        info.id.as_str(),
        "..%2Foutside",
        "..%2F..%2Fvault.redb",
        "%2e%2e",
        "x",
    ] {
        let r = owner.get(&format!("/api/v1/backups/{id}/file")).await;
        r.fails(404, "not_found");
    }
    s.clock.advance(8 * 24 * 3_600_000);
    let r = s.sign_in("local", OWNER, PASSWORD, &owner).await.is(200);
    make(&s, &Person::from(&s.client(), &r, owner.totp.clone())).await;
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 4);
}

/// K2, K4, K5.
#[tokio::test(flavor = "multi_thread")]
async fn a_backup_opens_on_a_new_machine() {
    let (s, shares, owner, id) = with_secret().await;
    let (info, file) = make(&s, &owner).await;
    let n = Server::start().await;
    let code = n.setup_code();
    let c = n.client();
    send(&c, NEW, &file).await.fails(403, "bad_setup_code");
    let wrong = c.with("x-setup-code", "AAAAA-AAAAA-AAAAA-AAAAA");
    send(&wrong, NEW, &file).await.fails(403, "bad_setup_code");
    let right = c.with("x-setup-code", code.trim());
    send(&right, NEW, &Bytes::from_static(b"no backup"))
        .await
        .fails(400, "invalid");
    let rest = json!({ "share": shares[0] });
    c.post(SHARES, &rest).await.fails(409, "conflict");
    assert!(!state(&n).await.waiting);

    // Cut, and changed at its end: only found with the shares, and the machine stays as it was.
    let cut = file.slice(..file.len() - 40);
    let mut changed = file.to_vec();
    *changed.last_mut().unwrap() ^= 1;
    for bad in [cut, changed.into()] {
        send(&right, NEW, &bad).await.is(200);
        let mut c = n.client();
        for share in &shares[..2] {
            c = n.client().with(
                "cookie",
                &cookie(&c.post(SHARES, &json!({ "share": share })).await.is(200)),
            );
        }
        let r = c.post(SHARES, &json!({ "share": shares[2] })).await;
        r.fails(400, "invalid");
        assert!(!state(&n).await.waiting);
        let status: Status = n.client().get("/api/v1/status").await.is(200).to();
        assert!(!status.initialised);
    }

    send(&right, NEW, &file).await.is(200);
    // Shares of another vault, typing errors, and a stranger who gives one of them twice.
    let other = Server::start().await.set_up().await;
    for bad in [other[0].as_str(), "SRV1-RUBBISH", ""] {
        c.post(SHARES, &json!({ "share": bad }))
            .await
            .fails(400, "bad_share");
    }
    let stranger = c.post(SHARES, &json!({ "share": shares[4] })).await.is(200);
    assert_eq!(stranger.to::<RestoreState>().given, 1);
    let stranger = n.client().with("cookie", &cookie(&stranger));
    stranger
        .post(SHARES, &json!({ "share": shares[4] }))
        .await
        .fails(400, "bad_share");
    let seen: RestoreState = stranger.get(RESTORE).await.is(200).to();
    assert!(seen.waiting && seen.given == 1);
    assert_eq!(state(&n).await.given, 0);

    let n = finish(n, &shares[..3]).await;
    assert!(!n.dir.path().join("data/setup-code").exists());
    n.shares("/api/v1/unseal", &shares[1..4]).await;
    // Sessions of the time of the backup are over.
    let old = n.client().with("cookie", owner.client.header("cookie"));
    old.get("/api/v1/auth/me")
        .await
        .fails(401, "unauthenticated");
    let again = Person {
        client: n.client(),
        ..owner.clone()
    };
    n.clock.advance(120_000);
    let r = n.sign_in("local", OWNER, PASSWORD, &again).await.is(200);
    let again = Person::from(&n.client(), &r, owner.totp.clone());
    let all = json!({ "fields": [], "reason": null, "version": null });
    let r = again
        .post(&format!("/api/v1/secrets/{id}/reveal"), &all)
        .await
        .is(200);
    assert!(r.text().contains(VALUE));
    let report: ChainReport = again.get("/api/v1/audit/verify").await.is(200).to();
    assert_eq!(report.state, ChainState::NotCompared);
    let found = actions(&n.app().vault);
    assert!(
        found.contains(&"backup.restored".to_owned())
            && found.contains(&"account.create".to_owned())
    );
    let _ = (info, s);
}

/// K3.
#[tokio::test(flavor = "multi_thread")]
async fn a_restore_over_a_vault_in_use_waits_for_the_shares() {
    let (s, shares, owner, id) = with_secret().await;
    let (_, file) = make(&s, &owner).await;
    owner
        .post("/api/v1/secrets", &input("erp/later"))
        .await
        .is(200);
    s.clock.advance(6 * 60_000);
    send(&owner.client, RESTORE, &file)
        .await
        .fails(403, "step_up_required");
    owner.step_up(&s).await;
    // The way of a new machine is closed.
    let c = s.client().with("x-setup-code", "AAAAA-AAAAA-AAAAA-AAAAA");
    send(&c, NEW, &file).await.fails(409, "conflict");

    send(&owner.client, RESTORE, &file).await.is(200);
    s.shares(SHARES, &shares[..2]).await;
    owner.get(&format!("/api/v1/secrets/{id}")).await.is(200);
    owner.delete(RESTORE).await.is(204);
    assert!(!state(&s).await.waiting);
    // Nobody came with shares for an hour.
    send(&owner.client, RESTORE, &file).await.is(200);
    s.clock.advance(61 * 60_000);
    assert!(!state(&s).await.waiting);
    let data = s.app().config.data_dir.clone();
    let count = |part: &str| {
        let all = std::fs::read_dir(&data).unwrap();
        all.filter(|e| {
            e.as_ref()
                .unwrap()
                .file_name()
                .to_string_lossy()
                .contains(part)
        })
        .count()
    };
    assert_eq!(count("restor") + count("upload"), 0);

    let r = s.sign_in("local", OWNER, PASSWORD, &owner).await.is(200);
    let owner = Person::from(&s.client(), &r, owner.totp.clone());
    owner.step_up(&s).await;
    std::fs::write(data.join("forwarded.json"), r#"{"seq":999999,"hash":"0"}"#).unwrap();
    send(&owner.client, RESTORE, &file).await.is(200);
    let s = finish(s, &shares[..3]).await;
    s.shares("/api/v1/unseal", &shares[..3]).await;
    s.clock.advance(120_000);
    let r = s.sign_in("local", OWNER, PASSWORD, &owner).await.is(200);
    let owner = Person::from(&s.client(), &r, owner.totp.clone());
    let list = owner.get("/api/v1/secrets").await.is(200).text();
    assert!(list.contains("erp/db") && !list.contains("erp/later"));
    let d: Dashboard = owner.get("/api/v1/dashboard").await.is(200).to();
    assert!(d.warnings.iter().all(|w| w.code != "chain_broken"));

    // The old one is whole, and says how it ended.
    assert_eq!(count("before-restore"), 1);
    let old = std::fs::read_dir(&data).unwrap().map(|e| e.unwrap().path());
    let mut old = old.filter(|p| p.to_string_lossy().contains("before-restore"));
    let old = Vault::open(&old.next().unwrap(), Options::default()).unwrap();
    let ctx = Context::system("test");
    shares[..3].iter().for_each(|x| {
        old.unseal_share(&ctx, x).unwrap();
    });
    let found = actions(&old);
    assert!(
        found.contains(&"backup.restore".to_owned()) && found.contains(&"vault.seal".to_owned())
    );
    assert_eq!(count("restored"), 0);
}

const DAILY: &str = "/api/v1/settings/backup";
pub const HOUR: i64 = 3_600_000;

pub async fn codes(p: &Person) -> Vec<String> {
    let d: Dashboard = p.get("/api/v1/dashboard").await.is(200).to();
    d.warnings.into_iter().map(|w| w.code).collect()
}
async fn list(p: &Person) -> Vec<BackupInfo> {
    p.get("/api/v1/backups").await.is(200).to()
}
/// The owner after some time, when the old session is over.
pub async fn later(s: &Server, owner: &Person, ms: i64) -> Person {
    s.clock.advance(ms);
    let r = s.sign_in("local", OWNER, PASSWORD, owner).await.is(200);
    Person::from(&s.client(), &r, owner.totp.clone())
}

/// K9, K10.
#[tokio::test(flavor = "multi_thread")]
async fn the_daily_backup_comes_by_itself_and_only_once() {
    let s = Server::start().await;
    let look = |s: &Server| schedule::look(s.app()).map(|r| r.map_err(|f| f.code));
    assert!(look(&s).is_none());
    let owner = s.owner().await;
    // It is on from the first day.
    let info = look(&s).unwrap().unwrap();
    assert!(look(&s).is_none());
    assert_eq!(s.audit("backup.create")[0].actor_display, "schedule");
    let path = format!("/api/v1/backups/{}/file", info.id);
    let file = owner.get(&path).await.is(200).body;
    assert_eq!(info.sha256, sv_auth::crypto::sha256_hex(&file));

    // The one that a person made stays, whatever the number of daily ones is.
    let (by_hand, _) = make(&s, &owner).await;
    let now = json!({ "enabled": true, "hour": 3, "minute": 30, "keep": 2 });
    owner.put(DAILY, &now).await.is(200);
    assert_eq!(owner.get(DAILY).await.is(200).json(), now);
    let mut owner = owner;
    let mut made = Vec::new();
    for _ in 0..3 {
        owner = later(&s, &owner, 24 * HOUR).await;
        made.push(look(&s).unwrap().unwrap().id);
        assert!(look(&s).is_none());
    }
    let there: Vec<String> = list(&owner).await.into_iter().map(|b| b.id).collect();
    assert_eq!(there.len(), 3);
    assert!(there.contains(&by_hand.id) && there.contains(&made[1]) && there.contains(&made[2]));

    // Off is allowed, and is said.
    assert!(!codes(&owner).await.contains(&"backup_off".to_owned()));
    let mut off = now;
    off["enabled"] = json!(false);
    owner.step_up(&s).await.put(DAILY, &off).await.is(200);
    let owner = later(&s, &owner, 24 * HOUR).await;
    assert!(look(&s).is_none());
    assert!(codes(&owner).await.contains(&"backup_off".to_owned()));
    // Nothing of a sealed vault can be read, so nothing is made and nothing counts as failed.
    owner.step_up(&s).await;
    let on: BackupSettings =
        serde_json::from_value(json!({ "enabled": true, "hour": 3, "minute": 30, "keep": 2 }))
            .unwrap();
    owner.put(DAILY, &json!(on)).await.is(200);
    owner.post("/api/v1/seal", &json!({})).await.is(200);
    assert!(look(&s).is_none());
}

/// K11.
#[tokio::test(flavor = "multi_thread")]
async fn a_daily_backup_that_fails_is_seen() {
    let s = Server::start().await;
    let owner = s.owner().await;
    let look = |s: &Server| schedule::look(s.app()).map(|r| r.map_err(|f| f.code));
    // A file is where the folder should be.
    let dir = s.app().config.backups();
    std::fs::remove_dir_all(&dir).ok();
    std::fs::write(&dir, "in the way").unwrap();
    assert!(look(&s).unwrap().is_err());
    let found = s.audit("backup.failed");
    assert!(found.len() == 1 && found[0].actor_display == "schedule");
    std::fs::remove_file(&dir).unwrap();
    assert!(codes(&owner).await.contains(&"backup_failed".to_owned()));
    // Not every minute.
    assert!(look(&s).is_none());
    s.clock.advance(HOUR);
    look(&s).unwrap().unwrap();
    let owner = later(&s, &owner, 0).await;
    assert!(!codes(&owner).await.contains(&"backup_failed".to_owned()));
}

/// K12.
#[tokio::test(flavor = "multi_thread")]
async fn a_full_disk_stops_backups_and_uploads_before_the_vault() {
    let (s, _, owner, _) = with_secret().await;
    let (_, file) = make(&s, &owner).await;
    let full = Server::with(|c| c.disk_reserve_mib = 1 << 40).await;
    let owner = full.owner().await;
    owner.step_up(&full).await;
    let r = owner.post("/api/v1/backup", &json!({})).await;
    r.fails(503, "disk_full");
    assert!(schedule::look(full.app()).unwrap().is_err());
    let r = send(&owner.client, RESTORE, &file).await;
    r.fails(503, "disk_full");
    assert!(!state(&full).await.waiting);
    let left = |dir: &std::path::Path| std::fs::read_dir(dir).map_or(0, Iterator::count);
    assert_eq!(left(&full.app().config.backups()), 0);
    // The vault itself goes on.
    use Capability::{List, Manage, Write};
    full.give(&owner, "/", &[List, Write, Manage]);
    let r = owner.post("/api/v1/secrets", &input("erp/db")).await;
    r.is(200);
}

/// K13: between the file and the last share somebody may lose the right to do this.
#[tokio::test(flavor = "multi_thread")]
async fn a_restore_ends_with_the_right_of_the_one_who_began_it() {
    let (s, shares, owner, _) = with_secret().await;
    let (_, file) = make(&s, &owner).await;
    let bob = s.person("bob").await;
    let role = s.give_role(&bob, SystemRole::Owner);
    bob.step_up(&s).await;
    send(&bob.client, RESTORE, &file).await.is(200);
    s.shares(SHARES, &shares[..2]).await;
    owner.step_up(&s).await;
    let path = format!("/api/v1/grants/{}", role.id);
    owner.delete(&path).await.is(204);
    let r = s
        .client()
        .post(SHARES, &json!({ "share": shares[2] }))
        .await;
    r.fails(403, "forbidden");
    assert!(!state(&s).await.waiting);

    // The file of somebody with the setup code, and then the machine is set up in the ordinary way.
    let n = Server::start().await;
    let c = n.client().with("x-setup-code", n.setup_code().trim());
    send(&c, NEW, &file).await.is(200);
    let own = n.set_up().await;
    let r = n
        .client()
        .post(SHARES, &json!({ "share": shares[0] }))
        .await;
    r.fails(409, "conflict");
    assert!(!state(&n).await.waiting);
    let n = n.again().await;
    n.shares("/api/v1/unseal", &own[..3]).await;
}

/// K14: who had lost a right since the backup has it again, and somebody has to know.
#[tokio::test(flavor = "multi_thread")]
async fn after_a_restore_the_dashboard_says_that_old_rights_are_back() {
    let (s, shares, owner, _) = with_secret().await;
    let (_, file) = make(&s, &owner).await;
    owner.step_up(&s).await;
    send(&owner.client, RESTORE, &file).await.is(200);
    let s = finish(s, &shares[..3]).await;
    s.shares("/api/v1/unseal", &shares[..3]).await;
    let owner = later(&s, &owner, 120_000).await;
    assert!(codes(&owner).await.contains(&"restored".to_owned()));
}

/// Reader, D-1: the vault was restored before the weekend and opened after it. Nobody has seen the warning yet.
#[tokio::test(flavor = "multi_thread")]
async fn reader_a_restore_is_told_also_when_the_vault_is_opened_a_day_later() {
    let (s, shares, owner, _) = with_secret().await;
    let (_, file) = make(&s, &owner).await;
    owner.step_up(&s).await;
    send(&owner.client, RESTORE, &file).await.is(200);
    let s = finish(s, &shares[..3]).await;
    s.clock.advance(25 * HOUR);
    s.shares("/api/v1/unseal", &shares[..3]).await;
    let owner = later(&s, &owner, 120_000).await;
    let codes = codes(&owner).await;
    assert!(codes.contains(&"restored".to_owned()), "{codes:?}");
}

/// Reader, D-2: a credential that was revoked because it leaked opens the vault again, and the warning has to name it.
#[tokio::test(flavor = "multi_thread")]
async fn reader_the_warning_names_credentials_that_are_valid_again() {
    let (s, shares, owner, _) = with_secret().await;
    owner.step_up(&s).await;
    let m = json!({ "name": "erp", "allowed_cidrs": ["127.0.0.0/8"], "cert_fingerprints": [],
        "token_ttl_secs": 3600, "enabled": true });
    let made = owner.post("/api/v1/machines", &m).await.is(200).json();
    let (id, c) = (&made["machine"]["id"], &made["credentials"]);
    let sign_in = json!({ "role_id": c["role_id"], "secret_id": c["secret_id"] });
    let (_, file) = make(&s, &owner).await;
    let path = format!("/api/v1/machines/{}", id.as_str().unwrap());
    owner.delete(&path).await;
    let try_it = async |s: &Server| s.client().post("/api/v1/auth/machine", &sign_in).await;
    assert_eq!(try_it(&s).await.status, 401);
    owner.step_up(&s).await;
    send(&owner.client, RESTORE, &file).await.is(200);
    let s = finish(s, &shares[..3]).await;
    s.shares("/api/v1/unseal", &shares[..3]).await;
    // Inherent to an old backup.
    assert_eq!(try_it(&s).await.status, 200);
    let owner = later(&s, &owner, 120_000).await;
    let d: Dashboard = owner.get("/api/v1/dashboard").await.is(200).to();
    let said = d.warnings.iter().find(|w| w.code == "restored").unwrap();
    assert!(said.message.contains("credential"), "{}", said.message);
}

/// Reader, D-3: one owner brings the backup of a vault of his own and its shares. The holders of this vault are not asked.
#[tokio::test(flavor = "multi_thread")]
async fn reader_one_owner_alone_does_not_replace_the_vault_with_a_foreign_one() {
    let (other, foreign, stranger, _) = with_secret().await;
    let (_, file) = make(&other, &stranger).await;
    let (s, _, owner, _) = with_secret().await;
    owner.step_up(&s).await;
    let r = send(&owner.client, RESTORE, &file).await;
    if r.status != 200 {
        return;
    }
    let last: RestoreState = s.shares(SHARES, &foreign[..3]).await.to();
    assert!(!last.done, "replaced without one share of this vault");
}
