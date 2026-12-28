//! What a restore needs, and what it leaves behind (docs/tests/sv-server.md, K17 to K23).
use crate::backup::{
    HOUR, NEW, RESTORE, SHARES, codes, finish, later, make, send, state, with_secret,
};
use crate::people::{DIRECTORY_PASSWORD, Directory, Person, cookie};
use crate::samples::{Disk, on_disk, open_notice};
use crate::support::{OWNER, PASSWORD, Reply, Server, hooks};
use hyper::body::Bytes;
use serde_json::json;
use std::sync::Arc;
use sv_core::{Context, ShareOptions};
use sv_types::{Dashboard, Outcome, RestoreState, SystemRole};

const REVIEWED: &str = "/api/v1/restore/reviewed";
const DONE: &str = "backup.restore_reviewed";

/// New shares in place of the old ones, all of them confirmed.
fn change_shares(s: &Server, shares: &[String]) -> Vec<String> {
    let (vault, ctx) = (&s.app().vault, Context::system("test"));
    let old: Vec<&str> = shares[..3].iter().map(String::as_str).collect();
    let new = vault.rekey_shares(&ctx, &old, ShareOptions::default());
    let new: Vec<String> = new.unwrap().iter().map(|x| x.expose().to_owned()).collect();
    for share in &new[..3] {
        vault.confirm_share(&ctx, share, None).unwrap();
    }
    new
}
/// The same server after another start, with its directory.
async fn restarted(s: Server) -> Server {
    let Server {
        running,
        clock,
        dir,
    } = s;
    let config = running.app.config.clone();
    running.stop().await;
    let mut hooks = hooks(&clock);
    hooks.directory = Some(Arc::new(Directory));
    let running = sv_server::start(config, hooks).await.unwrap();
    Server {
        running,
        clock,
        dir,
    }
}
/// The file with another head. Its content stays, so only the head can say what it says.
fn with_head(file: &Bytes, change: impl FnOnce(&mut serde_json::Value)) -> Bytes {
    let content = 12 + u32::from_be_bytes(file[8..12].try_into().unwrap()) as usize;
    let mut head = serde_json::from_slice(&file[12..content]).unwrap();
    change(&mut head);
    let head = serde_json::to_vec(&head).unwrap();
    let n = u32::try_from(head.len()).unwrap().to_be_bytes();
    [&file[..8], &n, &head, &file[content..]].concat().into()
}
fn refusals(s: &Server) -> usize {
    let all = s.audit("backup.restore");
    let said = all.iter().filter_map(|r| r.details.get("because"));
    said.filter(|b| *b == "other recovery shares").count()
}

/// K17.
#[tokio::test(flavor = "multi_thread")]
async fn a_backup_with_other_shares_is_not_taken_over_a_vault_in_use() {
    let (other, _, stranger, _) = with_secret().await;
    let (_, foreign) = make(&other, &stranger).await;
    let (s, shares, owner, _) = with_secret().await;
    let (_, before) = make(&s, &owner).await;
    let new = change_shares(&s, &shares);
    owner.step_up(&s).await;
    for (n, file) in [foreign, before].iter().enumerate() {
        let r = send(&owner.client, RESTORE, file).await;
        let said = r.text();
        assert!(said.contains("new machine"), "{said}");
        r.fails(409, "conflict");
        assert!(!state(&s).await.waiting);
        assert_eq!(refusals(&s), n + 1);
    }
    // The backup of the shares in use goes back.
    let (_, after) = make(&s, &owner).await;
    owner.step_up(&s).await;
    send(&owner.client, RESTORE, &after).await.is(200);
    let s = finish(s, &new[..3]).await;
    s.shares("/api/v1/unseal", &new[..3]).await;
}

/// K18.
#[tokio::test(flavor = "multi_thread")]
async fn a_forged_head_does_not_replace_the_vault() {
    let (other, foreign, stranger, _) = with_secret().await;
    let (_, file) = make(&other, &stranger).await;
    let (s, _, owner, _) = with_secret().await;
    let (_, ours) = make(&s, &owner).await;
    let mut real = serde_json::Value::Null;
    with_head(&ours, |h| real = h["seal"].clone());
    let ours = real;
    owner.step_up(&s).await;
    let id = with_head(&file, |h| h["seal"]["vault_id"] = ours["vault_id"].clone());
    let r = send(&owner.client, RESTORE, &id).await;
    r.fails(409, "conflict");
    // It names our share set too. Then its own shares are of no use, and nothing is replaced.
    let both = with_head(&file, |h| {
        for part in ["vault_id", "set_id"] {
            h["seal"][part] = ours[part].clone();
        }
    });
    send(&owner.client, RESTORE, &both).await.is(200);
    let r = s
        .client()
        .post(SHARES, &json!({ "share": foreign[0] }))
        .await;
    assert_ne!(r.status, 200);
    assert!(!s.app().vault.status().sealed);
}

/// K24.
#[tokio::test(flavor = "multi_thread")]
async fn a_second_file_takes_the_place_of_the_waiting_one() {
    let (a, shares_a, owner_a, _) = with_secret().await;
    let (_, wrong) = make(&a, &owner_a).await;
    let (b, shares_b, owner_b, _) = with_secret().await;
    let (_, right) = make(&b, &owner_b).await;
    let n = Server::start().await;
    let code = n.setup_code();
    let setup = n.client().with("x-setup-code", code.trim());
    send(&setup, NEW, &wrong).await.is(200);
    let one = json!({ "share": shares_a[0] });
    let r = n.client().post(SHARES, &one).await.is(200);
    let browser = n.client().with("cookie", &cookie(&r));
    let given = || async { browser.get(RESTORE).await.is(200).to::<RestoreState>() };
    assert_eq!(given().await.given, 1);
    send(&setup, NEW, &Bytes::from_static(b"no backup"))
        .await
        .fails(400, "invalid");
    assert_eq!(given().await.given, 1, "junk changes nothing");

    send(&setup, NEW, &right).await.is(200);
    let now = given().await;
    assert!(now.waiting && now.given == 0);
    let n = finish(n, &shares_b[..3]).await;
    n.shares("/api/v1/unseal", &shares_b[..3]).await;
}

/// K19.
#[tokio::test(flavor = "multi_thread")]
async fn shares_that_were_replaced_after_the_upload_do_not_restore() {
    let (s, shares, owner, _) = with_secret().await;
    let (_, file) = make(&s, &owner).await;
    owner.step_up(&s).await;
    send(&owner.client, RESTORE, &file).await.is(200);
    change_shares(&s, &shares);
    let r = s
        .client()
        .post(SHARES, &json!({ "share": shares[0] }))
        .await;
    r.fails(409, "conflict");
    assert!(!state(&s).await.waiting);
    assert_eq!(refusals(&s), 1);
    owner.get("/api/v1/dashboard").await.is(200);
}

async fn confirm(p: &Person) -> Reply {
    p.post(REVIEWED, &json!({})).await
}
async fn told(p: &Person) -> bool {
    codes(p).await.contains(&"restored".to_owned())
}

/// K20, K21, K22.
#[tokio::test(flavor = "multi_thread")]
async fn the_notice_of_a_restore_ends_only_with_an_owner() {
    let (s, shares, owner, _) = with_secret().await;
    let bob = s.person("bob").await;
    s.give_role(&bob, SystemRole::Admin);
    owner.step_up(&s).await;
    assert!(!told(&owner).await);
    confirm(&owner).await.fails(409, "conflict");
    let (_, file) = make(&s, &owner).await;
    owner.step_up(&s).await;
    send(&owner.client, RESTORE, &file).await.is(200);
    let s = finish(s, &shares[..3]).await;
    s.shares("/api/v1/unseal", &shares[..3]).await;
    let first = later(&s, &owner, 25 * HOUR).await;
    assert!(told(&first).await);
    // Another start changes nothing.
    let s = restarted(s).await;
    s.shares("/api/v1/unseal", &shares[..3]).await;
    let owner = later(&s, &owner, HOUR).await;
    let d: Dashboard = owner.get("/api/v1/dashboard").await.is(200).to();
    let said = d.warnings.iter().find(|w| w.code == "restored").unwrap();
    for part in [
        "people",
        "rights",
        "machine credentials",
        "approvals",
        "releases",
        "setup code",
    ] {
        assert!(said.message.contains(part), "{part}: {}", said.message);
    }

    // An administrator does not end it, nor an owner whose second factor was some time ago.
    let r = s.sign_in("ldap", "bob", DIRECTORY_PASSWORD, &bob).await;
    let bob = Person::from(&s.client(), &r.is(200), bob.totp.clone());
    bob.step_up(&s).await;
    assert_eq!(confirm(&bob).await.status, 403);
    s.clock.advance(10 * 60_000);
    confirm(&owner).await.fails(403, "step_up_required");
    assert!(told(&owner).await && s.audit(DONE).iter().all(|r| r.outcome != Outcome::Success));
    owner.step_up(&s).await;
    confirm(&owner).await.is(204);
    assert!(!told(&owner).await);
    confirm(&owner).await.fails(409, "conflict");
    let done = |s: &Server| {
        let all = s.audit(DONE);
        let mut all = all.into_iter().filter(|r| r.outcome == Outcome::Success);
        (all.next().map(|r| r.actor_display), all.count())
    };
    assert_eq!(done(&s), (Some(OWNER.to_owned()), 0));

    // The backup is one whose own notice is confirmed. The next restore opens a new one.
    let (_, file) = make(&s, &owner).await;
    owner.step_up(&s).await;
    send(&owner.client, RESTORE, &file).await.is(200);
    let s = finish(s, &shares[..3]).await;
    s.shares("/api/v1/unseal", &shares[..3]).await;
    let owner = later(&s, &owner, 120_000).await;
    assert!(told(&owner).await);
}

/// K20: a new machine has no other way to know.
#[tokio::test(flavor = "multi_thread")]
async fn the_notice_is_there_after_a_restore_on_a_new_machine() {
    let (old, shares, owner, _) = with_secret().await;
    let (_, file) = make(&old, &owner).await;
    let n = Server::start().await;
    let c = n.client().with("x-setup-code", n.setup_code().trim());
    send(&c, NEW, &file).await.is(200);
    let n = finish(n, &shares[..3]).await;
    n.clock.advance(25 * HOUR);
    n.shares("/api/v1/unseal", &shares[..3]).await;
    let owner = later(&n, &owner, 120_000).await;
    assert!(told(&owner).await);
}

/// K21.
#[tokio::test(flavor = "multi_thread")]
async fn a_confirmation_that_is_not_recorded_does_not_end_the_notice() {
    let disk = Disk::default();
    let mut s = on_disk(&disk).await;
    let code = s.setup_code();
    let shares = s.set_up().await;
    let first = s.enrol("local", OWNER, PASSWORD, &code).await;
    let recorded = |s: &Server| {
        let all = s.audit(DONE);
        all.iter().filter(|r| r.outcome == Outcome::Success).count()
    };
    for n in 1..60 {
        open_notice(&s);
        let before = recorded(&s);
        let owner = later(&s, &first, 120_000).await;
        owner.step_up(&s).await;
        assert!(told(&owner).await);
        disk.fail_at(n);
        let ended = confirm(&owner).await.status == 204;
        let now = s.now();
        s.running.stop().await;
        disk.repair();
        s = on_disk(&disk).await;
        s.clock.set(now);
        s.shares("/api/v1/unseal", &shares[..3]).await;
        let recorded = recorded(&s) > before;
        let open = sv_server::restore::review_is_open(s.app());
        assert_eq!(open, !recorded, "write {n}");
        if ended {
            assert!(recorded && n > 1, "write {n}");
            return;
        }
    }
    panic!("no write ended it");
}

/// K23.
#[tokio::test(flavor = "multi_thread")]
async fn a_download_needs_a_fresh_second_factor() {
    let (s, _, owner, _) = with_secret().await;
    let (info, _) = make(&s, &owner).await;
    let path = format!("/api/v1/backups/{}/file", info.id);
    s.clock.advance(10 * 60_000);
    owner.get(&path).await.fails(403, "step_up_required");
    owner.step_up(&s).await;
    owner.get(&path).await.is(200);
}
