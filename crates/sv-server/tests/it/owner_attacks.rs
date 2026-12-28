//! Attacks on the owner of a vault in use, and what the setup says of its secrets (docs/tests/sv-server.md, PA8, PA10,
//! PA12, PA16 and P12).
use crate::people::Person;
use crate::recovery::{NEW, NEW_PASSWORD, console, recover};
use crate::samples::World;
use crate::setting_up::*;
use crate::support::*;
use hyper::Method;
use serde_json::{Value, json};
use sv_auth::Secret;
use sv_core::{AuditFilter, Context};
use sv_types::admin::*;
use sv_types::recovery::{ConsoleRequest, RecoverRequest, Recovered, ResetOwnerRequest};
use sv_types::{Outcome, SubjectKind, SystemRole};

const ME: &str = "/api/v1/auth/me";
const ACCOUNTS: &str = "/api/v1/local-accounts";
const GRANTS: &str = "/api/v1/grants";

fn ask(shares: &[String], name: &str, password: &str) -> Value {
    json!({ "reset_owner": { "shares": shares, "owner_username": name, "owner_password": password } })
}
fn id(v: &Value) -> &str {
    v["id"].as_str().unwrap()
}

/// PA8: who has not all of it learns only that it was not right, and changes nothing.
#[tokio::test(flavor = "multi_thread")]
async fn the_console_gives_an_owner_only_to_the_shares() {
    let w = World::new().await;
    let auth = w.s.app().auth().unwrap();
    let password = Secret::new(PASSWORD.to_owned());
    let other = auth.local.create("a.keeper", password).await.unwrap();
    let keeper = sv_server::identity::local_id(&other.id);
    let role = Some(SystemRole::Admin);
    w.s.put_grant((SubjectKind::User, &keeper), "", &[], role);
    drop(auth);
    let foreign = Server::start().await.init().await;
    let good = &w.shares[..3];
    let mut damaged = good.to_vec();
    let last = damaged[0].pop().unwrap();
    damaged[0].push(if last == 'A' { 'B' } else { 'A' });
    let mixed = vec![good[0].clone(), good[1].clone(), foreign[2].clone()];
    let repeated = vec![good[0].clone(); 3];
    let tries: [(&[String], &str); 10] = [
        (&[], OWNER),
        (&good[..2], OWNER),
        (&damaged, OWNER),
        (&repeated, OWNER),
        (&foreign[..3], OWNER),
        (&mixed, OWNER),
        (good, "a.keeper"),
        (good, "ada"),
        (good, "nobody.here"),
        (&good[..2], "nobody.here"),
    ];
    let before = w.s.audit("owner.reset").len();
    let mut answers = Vec::new();
    for (shares, name) in &tries {
        let r = console(&w.s, ask(shares, name, OTHER_PASSWORD)).await;
        assert!(r["recovered"].is_null(), "{name}");
        answers.push((r["code"].clone(), r["message"].clone()));
    }
    let first = answers[0].clone();
    assert_eq!(first.0, "owner_not_proven");
    assert!(answers.iter().all(|a| *a == first), "{answers:?}");
    let seen = w.s.audit("owner.reset");
    assert_eq!(seen.len(), before + tries.len());
    assert!(seen.iter().all(|r| r.outcome == Outcome::Denied));

    // A password that nobody would take is refused too, with the right shares.
    let r = console(&w.s, ask(good, OWNER, "short")).await;
    assert_eq!(r["code"], "invalid");
    w.owner.get(ME).await.is(200);
    w.s.owner_again(OWNER, PASSWORD, &w.owner).await;
    w.s.password("local", "a.keeper", PASSWORD).await.is(200);
}

/// PA8: a sealed vault has to be opened first, and in the setup the setup code is the way.
#[tokio::test(flavor = "multi_thread")]
async fn the_console_says_when_an_owner_cannot_be_reset() {
    let s = Server::start().await;
    let r = console(&s, ask(&[], OWNER, OTHER_PASSWORD)).await;
    assert_eq!(r["code"], "not_initialised");
    let shares = s.set_up_open().await;
    let r = console(&s, ask(&shares[..3], OWNER, OTHER_PASSWORD)).await;
    assert_eq!(r["code"], "setup_not_finished");
    let s = s.again().await;
    let r = console(&s, ask(&shares[..3], OWNER, OTHER_PASSWORD)).await;
    assert_eq!(r["code"], "sealed");
}

/// PA10: the whole setup, right and wrong, and the way back of an owner. None of its secrets is in an answer to somebody
/// else or in the audit. They are given back: table.rs looks for them in the log.
pub async fn a_whole_setup() -> Vec<String> {
    let mut hidden = Vec::new();
    let (s, _machine) = Server::on_a_machine().await;
    let code = s.setup_code();
    let shares = s.set_up_open().await;
    hidden.push(code.clone());
    hidden.extend(shares.iter().cloned());
    let mut said = String::new();
    let wrong = "ZZZZZ-MADEU-PCODE-ZZZZZ";
    let first = s.enrol("local", OWNER, PASSWORD, &code).await;
    for route in [SETUP_OWNER, CLOCK, AGAIN, RESTART] {
        let r = s.client().post(route, &body_of(route, wrong, 1)).await;
        said += &r.fails(403, "bad_setup_code").text();
    }
    let short = "tooshrt";
    let body = new_owner_body(&code, OTHER, short);
    let r = s.client().post(SETUP_OWNER, &body).await;
    said += &r.fails(400, "invalid").text();
    let broken = format!("{{\"setup_code\":\"{code}\",\"owner_password\":\"{OTHER_PASSWORD}\"");
    let c = s.client().with("content-type", "application/json");
    let r = c.send(Method::POST, SETUP_OWNER, broken).await;
    said += &r.fails(400, "invalid").text();
    let body = new_owner_body(&code, OTHER, OTHER_PASSWORD);
    said += &s.client().post(SETUP_OWNER, &body).await.is(204).text();
    let owner = s.enrol("local", OTHER, OTHER_PASSWORD, &code).await;
    let time = s.now() + HOUR_MS;
    let r = s.client().post(CLOCK, &body_of(CLOCK, &code, time)).await;
    said += &r.is(204).text();
    let chain = |s: &Server| {
        let ctx = Context::system("test");
        let vault = &s.app().vault;
        let all = vault.audit_query(&ctx, &AuditFilter::default(), None, 1000);
        serde_json::to_string(&all.unwrap().items).unwrap()
    };
    said += &chain(&s);
    let s = s.reopened(&shares).await;
    let owner2 = s.owner_again(OTHER, OTHER_PASSWORD, &owner).await;
    owner2.post(FINISH, &Value::Null).await.is(204);
    let new = json!({ "username": "a.keeper", "display": "Made Up", "roles": ["admin"],
        "password": "a third made up password", "enabled": true });
    let made = owner2.post(ACCOUNTS, &new).await.is(200).json();
    let keeper = made["enrol_code"].as_str().unwrap().to_owned();
    said += &owner2.get(ACCOUNTS).await.is(200).text();

    let r = console(&s, ask(&shares[..2], OTHER, "a fourth made up password")).await;
    said += &r.to_string();
    let r = console(&s, ask(&shares[..3], OTHER, "a fourth made up password")).await;
    let back = r["recovered"]["enrol_code"].as_str().unwrap().to_owned();
    said += &chain(&s);
    let enrol = s
        .enrol("local", OTHER, "a fourth made up password", &back)
        .await;
    said += &chain(&s);
    said += &enrol.get("/api/v1/dashboard").await.is(200).text();
    hidden.extend([wrong, OTHER_PASSWORD, "a third made up password"].map(String::from));
    hidden.extend(["a fourth made up password".to_owned(), keeper, back]);
    hidden.extend([first.totp, owner.totp, enrol.totp]);
    for p in &hidden {
        assert!(
            p.len() > 7 && !said.contains(p.as_str()),
            "a secret is told"
        );
    }
    assert!(!said.contains(short));
    assert!(said.contains("setup.owner") && said.contains("owner.reset"));
    hidden
}

/// PA10: the text for finding faults names the type and nothing in it.
#[test]
fn debug_text_of_the_setup_has_no_content() {
    const MARK: &str = "made-up-mark";
    let m = || MARK.to_owned();
    let reset = || ResetOwnerRequest {
        shares: vec![m()],
        owner_username: m(),
        owner_password: m(),
    };
    let all = [
        format!(
            "{:?}",
            SetupOwnerRequest {
                setup_code: m(),
                owner_username: m(),
                owner_password: m()
            }
        ),
        format!(
            "{:?}",
            SetupClockRequest {
                setup_code: m(),
                time: 1
            }
        ),
        format!("{:?}", SetupCodeRequest { setup_code: m() }),
        format!(
            "{:?}",
            LocalAccountMade {
                id: m(),
                username: m(),
                enrol_code: m(),
                expires_at: 1
            }
        ),
        format!("{:?}", reset()),
        format!(
            "{:?}",
            ConsoleRequest {
                recover: Some(RecoverRequest {
                    shares: vec![m()],
                    owner_username: m(),
                    owner_password: m()
                }),
                reset_owner: Some(reset())
            }
        ),
        format!(
            "{:?}",
            Recovered {
                owner_username: m(),
                enrol_code: m(),
                off: 0
            }
        ),
    ];
    for text in all {
        assert!(!text.is_empty() && !text.contains(MARK), "{text}");
    }
}

/// PA12: another owner, who comes by a directory, cannot take the last way in that needs nothing but this machine.
#[tokio::test(flavor = "multi_thread")]
async fn the_last_owner_who_can_sign_in_stays() {
    let w = World::new().await;
    let role = Some(SystemRole::Owner);
    w.s.put_grant((SubjectKind::User, &w.admin.id), "", &[], role);
    let o: &Person = &w.admin;
    o.step_up(&w.s).await;
    let all = o.get(ACCOUNTS).await.is(200).json();
    let find = |name: &str| {
        let mut all = all["items"].as_array().unwrap().iter();
        all.find(|a| a["username"] == name).unwrap().clone()
    };
    let (first, second) = (find(OWNER), find("second.owner"));
    // While there are two, one may go.
    o.delete(&format!("{ACCOUNTS}/{}", id(&second)))
        .await
        .is(204);

    let path = format!("{ACCOUNTS}/{}", id(&first));
    let body = |roles: Value, enabled: bool| {
        json!({ "username": OWNER, "display": "Made Up", "roles": roles, "password": null,
            "enabled": enabled })
    };
    o.delete(&path).await.fails(409, "conflict");
    for (roles, enabled) in [
        (json!(["owner"]), false),
        (json!([]), true),
        (json!(["admin"]), true),
    ] {
        let r = o.put(&path, &body(roles, enabled)).await;
        r.fails(409, "conflict");
    }
    let factor = json!({ "username": OWNER });
    let r = o.post("/api/v1/auth/enrol-codes", &factor).await;
    r.fails(409, "conflict");

    let all = o.get(GRANTS).await.is(200).json();
    let mut all = all["items"].as_array().unwrap().iter();
    let mine = all.find(|g| g["subject"] == w.owner.id.as_str() && g["system_role"] == "owner");
    let grant = format!("{GRANTS}/{}", id(mine.unwrap()));
    let with = |role: &str, ends: Value| {
        json!({ "subject_kind": "user", "subject": w.owner.id, "subject_display": OWNER, "folder": "", "capabilities": [],
            "system_role": role, "expires_at": ends })
    };
    o.delete(&grant).await.fails(409, "conflict");
    for changed in [
        with("auditor", Value::Null),
        with("owner", json!(w.s.now() + HOUR_MS)),
    ] {
        o.put(&grant, &changed).await.fails(409, "conflict");
    }
    // Nothing of it was done.
    w.owner.get(ME).await.is(200);
    let owner = w.s.owner_again(OWNER, PASSWORD, &w.owner).await;
    let me = owner.get(ME).await.is(200).json();
    assert_eq!(me["roles"], json!(["owner"]));
}

/// PA16: an owner without a second factor cannot sign in, so he does not count as the one who stays.
#[tokio::test(flavor = "multi_thread")]
async fn an_owner_without_a_second_factor_is_no_way_in() {
    let w = World::new().await;
    w.s.put_grant(
        (SubjectKind::User, &w.admin.id),
        "",
        &[],
        Some(SystemRole::Owner),
    );
    let o: &Person = &w.admin;
    o.step_up(&w.s).await;
    let auth = w.s.app().auth().unwrap();
    let all = auth.local.list().unwrap();
    let named = |name: &str| all.iter().find(|a| a.username == name).unwrap().id.clone();
    let (first, second) = (named(OWNER), format!("local:{}", named("second.owner")));
    let totp = auth.sign_in.totp();
    assert!(totp.is_enrolled(&w.owner.id).unwrap() && !totp.is_enrolled(&second).unwrap());

    let path = format!("{ACCOUNTS}/{first}");
    let off = json!({ "username": OWNER, "display": "Made Up", "roles": ["owner"], "password": null,
        "enabled": false });
    let all = o.get(GRANTS).await.is(200).json();
    let mut all = all["items"].as_array().unwrap().iter();
    let mine = all.find(|g| g["subject"] == w.owner.id.as_str() && g["system_role"] == "owner");
    let grant = format!("{GRANTS}/{}", id(mine.unwrap()));
    o.delete(&path).await.fails(409, "conflict");
    o.put(&path, &off).await.fails(409, "conflict");
    o.delete(&grant).await.fails(409, "conflict");
    w.owner.get(ME).await.is(200);

    // With a factor the other one can sign in, and the first may go.
    let code = auth.sign_in.issue_enrol_code(&second).unwrap();
    w.s.enrol(
        "local",
        "second.owner",
        "another made up password",
        code.expose(),
    )
    .await;
    o.delete(&path).await.is(204);
}

/// P12: the role of the only owner ends by itself. That is no way in that lasts, so the shares name a new one, today as
/// after the end.
#[tokio::test(flavor = "multi_thread")]
async fn an_owner_whose_role_ends_does_not_bar_the_shares() {
    let w = World::new().await;
    let refused = recover(&w.s, &w.shares[..3], NEW, NEW_PASSWORD).await;
    assert_eq!(refused["code"], "conflict", "{}", refused["message"]);
    let system = Context::system("test");
    let vault = &w.s.app().vault;
    let all = vault.list_grants(&system).unwrap();
    let mut mine = all
        .into_iter()
        .find(|g| g.subject == w.owner.id && g.system_role == Some(SystemRole::Owner))
        .unwrap();
    mine.expires_at = Some(w.s.now() + HOUR_MS);
    vault.put_grant(&system, mine).unwrap();
    w.owner.get(ME).await.is(200);

    let done = recover(&w.s, &w.shares[..3], NEW, NEW_PASSWORD).await;
    let done = &done["recovered"];
    assert_eq!(done["owner_username"], NEW);
    let code = done["enrol_code"].as_str().unwrap();
    let owner = w.s.enrol("local", NEW, NEW_PASSWORD, code).await;
    let me = owner.get(ME).await.is(200).json();
    assert_eq!(me["roles"], json!(["owner"]));
}
