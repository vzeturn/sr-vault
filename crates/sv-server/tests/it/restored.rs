//! What a restore needs (docs/tests/sv-server.md, K17 to K19).
use crate::backup::{RESTORE, SHARES, finish, make, send, state, with_secret};
use crate::support::Server;
use hyper::body::Bytes;
use serde_json::json;
use sv_core::{Context, ShareOptions};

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
