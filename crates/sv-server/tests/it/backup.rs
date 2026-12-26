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
use sv_types::admin::BackupInfo;
use sv_types::{Capability, ChainReport, ChainState, Dashboard, RestoreState, SecretMeta, Status};

const RESTORE: &str = "/api/v1/restore";
const NEW: &str = "/api/v1/restore/new";
const SHARES: &str = "/api/v1/restore/shares";

async fn with_secret() -> (Server, Vec<String>, Person, String) {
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
async fn make(owner: &Person) -> (BackupInfo, Bytes) {
    let info: BackupInfo = owner.post("/api/v1/backup", &json!({})).await.is(200).to();
    let file = owner
        .get(&format!("/api/v1/backups/{}/file", info.id))
        .await
        .is(200);
    (info, file.body)
}
async fn send(c: &Client, path: &str, file: &Bytes) -> Reply {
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
async fn state(s: &Server) -> RestoreState {
    s.client().get(RESTORE).await.is(200).to()
}
/// Gives the shares as one browser, up to the end of the process, and starts it again.
async fn finish(s: Server, shares: &[String]) -> Server {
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
    let (info, file) = make(&owner).await;
    assert!(!old(&owner.get("/api/v1/dashboard").await.is(200).to()));
    assert_eq!(info.bytes, file.len() as u64);
    assert_eq!(info.sha256, sv_auth::crypto::sha256_hex(&file));
    assert_eq!(info.created_by, OWNER);
    assert!(!file.windows(VALUE.len()).any(|w| w == VALUE.as_bytes()));
    // Two are kept.
    for _ in 0..2 {
        s.clock.advance(60_000);
        make(&owner).await;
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
    for id in [info.id.as_str(), "..%2F..%2Fvault.redb", "%2e%2e", "x"] {
        let r = owner.get(&format!("/api/v1/backups/{id}/file")).await;
        r.fails(404, "not_found");
    }
    s.clock.advance(8 * 24 * 3_600_000);
    let r = s.sign_in("local", OWNER, PASSWORD, &owner).await.is(200);
    make(&Person::from(&s.client(), &r, owner.totp.clone())).await;
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 4);
}

/// K2, K4, K5.
#[tokio::test(flavor = "multi_thread")]
async fn a_backup_opens_on_a_new_machine() {
    let (s, shares, owner, id) = with_secret().await;
    let (info, file) = make(&owner).await;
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
    let (_, file) = make(&owner).await;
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
