//! A right that is taken away ends what was begun with it, also when the storage fails or the server stops in between:
//! section "Withdrawals" of docs/tests/sv-server.md.
use crate::entra::{SETTINGS, settings};
use crate::microsoft::{ANN, Office};
use crate::people::{Person, ldap_id};
use crate::samples::{Disk, on_disk};
use crate::support::{Client, OWNER, PASSWORD, Server};
use hyper::Method;
use serde_json::{Value, json};
use sv_types::{SubjectKind, SystemRole};

const ME: &str = "/api/v1/auth/me";

/// What an administrator does, and whose sessions have to be over then.
struct Change {
    method: Method,
    path: String,
    body: Value,
    over: Vec<Client>,
}

impl Change {
    fn new(method: Method, path: &str, body: Value, over: &[&Person]) -> Self {
        Self {
            method,
            path: path.to_owned(),
            body,
            over: over.iter().map(|p| p.client.clone()).collect(),
        }
    }
    async fn send(&self, c: &Client) -> u16 {
        let r = c.json(self.method.clone(), &self.path, &self.body).await;
        r.status.as_u16()
    }
}

/// The same browser at the server after its start.
pub fn moved(c: &Client, s: &Server) -> Client {
    let mut new = s.client();
    new.headers = c.headers.clone();
    new
}

/// The process ends, and starts again on what reached the disk.
async fn start_again(s: Server, disk: &Disk, shares: &[String]) -> Server {
    let now = s.now();
    s.running.stop().await;
    disk.repair();
    let s = on_disk(disk).await;
    s.clock.set(now);
    s.shares("/api/v1/unseal", &shares[..3]).await;
    s
}

/// Lets the storage fail at every write of the change in turn. After the start and a second try, nothing may be open.
async fn at_every_write(prepare: impl AsyncFn(&Office) -> Change) {
    for n in 1..60 {
        let disk = Disk::default();
        let s = on_disk(&disk).await;
        let code = s.setup_code();
        let shares = s.set_up().await;
        let owner = s.enrol("local", OWNER, PASSWORD, &code).await;
        let o = Office::of(s, owner).await;
        let change = prepare(&o).await;
        for c in &change.over {
            c.get(ME).await.is(200);
        }
        o.owner.step_up(&o.s).await;
        disk.fail_at(n);
        let status = change.send(&o.owner.client).await;
        if status < 500 {
            // No write is left that could fail.
            assert!([200, 204].contains(&status), "{status}");
            assert!(n > 2, "the change needs several writes");
            return;
        }
        let s = start_again(o.s, &disk, &shares).await;
        let second = change.send(&moved(&o.owner.client, &s)).await;
        assert!([200, 204, 404].contains(&second), "write {n}: {second}");
        for (i, c) in change.over.iter().enumerate() {
            let status = moved(c, &s).get(ME).await.status;
            assert_eq!(status, 401, "write {n}, session {i}");
        }
        s.running.stop().await;
    }
    panic!("the change does not come to its end");
}

/// WD1
#[tokio::test(flavor = "multi_thread")]
async fn a_role_that_is_taken_away() {
    at_every_write(async |o| {
        let bob = o.s.person("bob").await;
        let role = Some(SystemRole::Admin);
        let grant = o.s.put_grant((SubjectKind::User, &bob.id), "", &[], role);
        let path = format!("/api/v1/grants/{}", grant.id);
        Change::new(Method::DELETE, &path, json!({}), &[&bob])
    })
    .await;
}

/// WD2
#[tokio::test(flavor = "multi_thread")]
async fn a_link_that_is_removed() {
    at_every_write(async |o| {
        let ann = o.s.person(ANN).await;
        o.switch_on().await;
        o.link(ANN, ANN, &ann).await.is(200);
        let there = o.signed_in(ANN).await;
        let body = json!({ "identity": there.id });
        Change::new(Method::POST, "/api/v1/people/unlink", body, &[&there])
    })
    .await;
}

/// WD3
#[tokio::test(flavor = "multi_thread")]
async fn an_emergency_account_that_is_deleted() {
    at_every_write(async |o| {
        let auth = o.s.app().auth().unwrap();
        let made = auth.local.create("second.owner", PASSWORD.into()).await;
        let made = made.unwrap().id;
        let id = sv_server::identity::local_id(&made);
        let code = auth.sign_in.issue_enrol_code(&id).unwrap();
        let second =
            o.s.enrol("local", "second.owner", PASSWORD, code.expose())
                .await;
        let path = format!("/api/v1/local-accounts/{made}");
        Change::new(Method::DELETE, &path, json!({}), &[&second])
    })
    .await;
}

/// WD4
#[tokio::test(flavor = "multi_thread")]
async fn a_second_factor_that_is_replaced() {
    at_every_write(async |o| {
        let bob = o.s.person("bob").await;
        let body = json!({ "username": "bob" });
        Change::new(Method::POST, "/api/v1/auth/enrol-codes", body, &[&bob])
    })
    .await;
}

/// WD5: nobody tries again, and the work of every minute ends it.
#[tokio::test(flavor = "multi_thread")]
async fn a_change_that_nobody_tries_again() {
    let mut open_before = 0;
    for n in 1..60 {
        let disk = Disk::default();
        let s = on_disk(&disk).await;
        let code = s.setup_code();
        let shares = s.set_up().await;
        let owner = s.enrol("local", OWNER, PASSWORD, &code).await;
        let bob = s.person("bob").await;
        s.give_role(&bob, SystemRole::Admin);
        owner.step_up(&s).await;
        let body = json!({ "username": "bob" });
        disk.fail_at(n);
        let path = "/api/v1/auth/enrol-codes";
        let status = owner.post(path, &body).await.status.as_u16();
        if status < 500 {
            assert_eq!(status, 200);
            assert!(open_before > 0, "no write was between the two");
            return;
        }
        let s = start_again(s, &disk, &shares).await;
        let auth = s.app().auth().unwrap();
        let gone = !auth.sign_in.totp().is_enrolled(&ldap_id("bob")).unwrap();
        let bob = moved(&bob.client, &s);
        if gone && bob.get(ME).await.status == 200 {
            open_before += 1;
        }
        let app = s.app().clone();
        tokio::task::spawn_blocking(move || sv_server::background::minute(&app))
            .await
            .unwrap();
        if gone {
            bob.get(ME).await.is(401);
        }
        s.running.stop().await;
    }
    panic!("the change does not come to its end");
}

/// WD7
#[tokio::test(flavor = "multi_thread")]
async fn a_change_that_is_refused_ends_nothing() {
    let o = Office::ready().await;
    let bob = o.s.person("bob").await;
    let grant = o.s.give_role(&bob, SystemRole::Owner);
    // An administrator takes nothing away from an owner.
    o.admin.step_up(&o.s).await;
    let path = format!("/api/v1/grants/{}", grant.id);
    let r = o.admin.delete(&path).await;
    assert!(r.status.is_client_error(), "{}", r.status);
    let app = o.s.app().clone();
    tokio::task::spawn_blocking(move || sv_server::background::minute(&app))
        .await
        .unwrap();
    bob.get(ME).await.is(200);

    // A change that came to its end is not repeated: who signs in after it stays.
    o.owner.step_up(&o.s).await;
    o.owner.delete(&path).await.is(204);
    bob.get(ME).await.is(401);
    let bob = o.s.new_session("bob", &bob).await;
    let app = o.s.app().clone();
    tokio::task::spawn_blocking(move || sv_server::background::minute(&app))
        .await
        .unwrap();
    bob.get(ME).await.is(200);
}

/// WD6: a sign-in that began before Microsoft was switched off ends after it.
#[tokio::test(flavor = "multi_thread")]
async fn a_sign_in_by_settings_that_are_gone() {
    let o = Office::open().await;
    let ann = o.s.person(ANN).await;
    o.link(ANN, ANN, &ann).await.is(200);
    let round = o.leave().await;
    let token = o.token(&round, ANN);
    // This is what a call holds that has begun.
    let before = o.s.app().auth().unwrap();
    o.owner.step_up(&o.s).await;
    o.owner.put(SETTINGS, &settings(false)).await.is(200);
    let browser = round.cookie.split('=').nth(1).unwrap();
    let done = before.sign_in.oidc_finish(&round.state, &token, browser);
    let sv_auth::signin::OidcOutcome::SignedIn { session, .. } = done.await.unwrap() else {
        panic!("not signed in");
    };
    let c =
        o.s.client()
            .with("cookie", &format!("__Host-sv={}", session.token.expose()));
    c.get(ME).await.is(200);
    drop(before);
    c.get(ME).await.is(401);
    ann.get(ME).await.is(200);
}
