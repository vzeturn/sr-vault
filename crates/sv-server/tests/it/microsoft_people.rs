//! Links between Microsoft and the directory, the signing keys, and what ends when a role is taken away
//! (docs/tests/sv-server.md, Microsoft).
use crate::entra::*;
use crate::microsoft::{ANN, Office};
use crate::people::{DIRECTORY_PASSWORD, Person};
use crate::support::{PASSWORD, Reply};
use serde_json::{Value, json};
use sv_types::{Outcome, SystemRole};

const ME: &str = "/api/v1/auth/me";
const DAY: i64 = 24 * 3_600_000;
const BEA: &str = "bea@corp.example";
/// The name of Bea at Microsoft.
const B_BEA: &str = "b.bea@corp.example";

fn count(r: &Reply) -> usize {
    r.json()["items"].as_array().unwrap().len()
}

/// Bea comes from Microsoft with another name than the one in the directory.
async fn waiting(o: &Office) -> Person {
    let bea = o.s.person(BEA).await;
    let (_, second) = o.ask_link(B_BEA, BEA).await;
    assert_eq!(second["needs_administrator"], true);
    let r = o.link(B_BEA, BEA, &bea).await.is(200).json();
    assert_eq!(r["link"]["made"], false);
    assert_eq!(r["link"]["waits_until"], o.s.now() + 3 * DAY);
    bea
}

/// The record of a change did not find its write if it says that nothing changed. The alert comes right after the write:
/// a record that stands behind it was written by itself, and could be missing.
fn written_with_the_change(o: &Office, records: &[sv_types::AuditRecord], alert: &str) {
    for r in records {
        assert!(!r.details.contains_key("nothing_changed"), "{:?}", r.action);
    }
    let done = records.iter().filter(|r| r.outcome == Outcome::Success);
    let done = done.map(|r| r.seq).max();
    let told = o.s.audit(alert).iter().map(|r| r.seq).max();
    assert!(done.is_some() && done < told, "{alert}: {done:?} {told:?}");
}

fn decision(o: &Office, by: &Person, accept: bool, code: bool) -> Value {
    let mut d = json!({ "microsoft": oidc_id(B_BEA), "account": crate::people::ldap_id(BEA),
        "accept": accept });
    if code {
        d["code"] = json!(by.code(&o.s));
    }
    d
}

/// MS27 and MS28: whoever holds the password and the code of Bea alone cannot tie a strange Microsoft account to her.
#[tokio::test(flavor = "multi_thread")]
async fn a_link_with_another_name_waits_for_another_administrator() {
    let o = Office::open().await;
    let bea = waiting(&o).await;
    // Not linked yet: Microsoft alone opens nothing.
    assert!(o.come(B_BEA).await.is(200).json()["me"].is_null());
    let list = o.admin.get(LINKS).await.is(200).json();
    let one = &list["items"][0];
    assert_eq!(
        (&one["microsoft"], &one["microsoft_name"]),
        (&json!(oidc_id(B_BEA)), &json!(B_BEA))
    );
    assert_eq!(
        (&one["account"], &one["account_login"]),
        (&json!(bea.id), &json!(BEA))
    );

    // Bea is an administrator herself. She cannot confirm her own link.
    let role = o.s.give_role(&bea, SystemRole::Admin);
    bea.step_up(&o.s).await;
    let r = bea.post(LINKS, &decision(&o, &bea, true, true)).await;
    assert_eq!(r.status.as_u16(), 403, "{}", r.text());
    // The emergency account belongs to nobody, so nobody can say that it is somebody else.
    o.owner.step_up(&o.s).await;
    let r = o
        .owner
        .post(LINKS, &decision(&o, &o.owner, true, true))
        .await;
    assert_eq!(r.status.as_u16(), 403, "{}", r.text());
    // The administrator needs a code in this call, and gets only the pair that was on the screen.
    o.admin.step_up(&o.s).await;
    let r = o
        .admin
        .post(LINKS, &decision(&o, &o.admin, true, false))
        .await;
    assert!(r.status.as_u16() >= 400);
    for key in ["microsoft", "account"] {
        let mut other = decision(&o, &o.admin, true, true);
        other[key] = json!(crate::people::ldap_id("admin2"));
        let r = o.admin.post(LINKS, &other).await;
        assert!(r.status.as_u16() >= 400, "{key}");
    }
    assert_eq!(count(&o.admin.get(LINKS).await), 1);
    assert!(o.come(B_BEA).await.is(200).json()["me"].is_null());
    // With everything right it is made.
    o.admin.step_up(&o.s).await;
    let r = o
        .admin
        .post(LINKS, &decision(&o, &o.admin, true, true))
        .await;
    assert_eq!(count(&r.is(200)), 0);
    let there = o.signed_in(B_BEA).await;
    assert_eq!(there.id, oidc_id(B_BEA));
    let records = o.s.audit("auth.microsoft_link_decision");
    let good: Vec<_> = records
        .iter()
        .filter(|r| r.outcome == Outcome::Success)
        .collect();
    assert_eq!(good.len(), 1);
    assert_eq!(good[0].actor_id, o.admin.id);
    assert_eq!(good[0].target_id.as_deref(), Some(oidc_id(B_BEA).as_str()));
    assert!(
        records
            .iter()
            .filter(|r| r.outcome == Outcome::Denied)
            .count()
            >= 4
    );
    written_with_the_change(&o, &records, "auth.persons_linked");
    drop(role);
}

/// MS28: refused, forgotten, or asked for with an account that is locked meanwhile.
#[tokio::test(flavor = "multi_thread")]
async fn a_link_that_waits_can_be_refused_and_ends_by_itself() {
    let o = Office::open().await;
    let bea = waiting(&o).await;
    o.admin.step_up(&o.s).await;
    let no = decision(&o, &o.admin, false, false);
    let r = o.admin.post(LINKS, &no).await.is(200);
    assert_eq!(count(&r), 0);
    assert_eq!(o.s.audit("auth.link_refused").len(), 1);
    let records = o.s.audit("auth.microsoft_link_decision");
    assert_eq!(records.len(), 1);
    written_with_the_change(&o, &records, "auth.link_refused");
    o.admin.post(LINKS, &no).await.fails(404, "not_found");
    let yes = decision(&o, &o.admin, true, true);
    o.admin.post(LINKS, &yes).await.fails(404, "not_found");
    assert!(o.come(B_BEA).await.is(200).json()["me"].is_null());
    // Asked again, and nobody looks at it for three days.
    o.link(B_BEA, BEA, &bea).await.is(200);
    assert_eq!(count(&o.admin.get(LINKS).await), 1);
    o.s.clock.advance(3 * DAY + 1);
    let r =
        o.s.sign_in("ldap", "admin", DIRECTORY_PASSWORD, &o.admin)
            .await;
    let admin = Person::from(&o.s.client(), &r.is(200), o.admin.totp.clone());
    assert_eq!(count(&admin.get(LINKS).await), 0);
    admin.step_up(&o.s).await;
    let r = admin.post(LINKS, &decision(&o, &admin, true, true)).await;
    r.fails(404, "not_found");
}

/// Somebody who has the password of Ann and not her second factor gets nowhere, also with an account that has none yet.
#[tokio::test(flavor = "multi_thread")]
async fn a_link_without_a_second_factor_begins_with_the_code_of_an_administrator() {
    let o = Office::open().await;
    let (c, second) = o.ask_link(ANN, ANN).await;
    assert_eq!(second["enrolled"], false);
    const ENROL: &str = "/api/v1/auth/totp/enrol";
    let body = json!({ "ticket": second["ticket"], "enrol_code": "AAAA-BBBB-CCCC-DDDD" });
    let r = c.post(ENROL, &body).await;
    assert!(r.status.as_u16() >= 400 && !r.text().contains("secret_base32"));
    let auth = o.s.app().auth().unwrap();
    let code = auth
        .sign_in
        .issue_enrol_code(&crate::people::ldap_id(ANN))
        .unwrap();
    let (c, second) = o.ask_link(ANN, ANN).await;
    let body = json!({ "ticket": second["ticket"], "enrol_code": code.expose() });
    let begun = c.post(ENROL, &body).await.is(200).json();
    let secret = begun["secret_base32"].as_str().unwrap();
    let code = sv_auth::totp::code_for_tests(secret, o.s.now()).unwrap();
    let body = json!({ "ticket": begun["ticket"], "code": code });
    let r = c.post(TOTP, &body).await.is(200).json();
    assert_eq!(r["link"]["made"], true);
    o.signed_in(ANN).await;
}

// ----- Signing keys

/// MS31 and MS32: one report alone trusts nothing.
#[tokio::test(flavor = "multi_thread")]
async fn a_reported_key_opens_nothing_until_it_is_accepted() {
    let o = Office::open().await;
    o.ann().await;
    let new = Entra::new("key-2");
    let come = async || {
        let round = o.leave().await;
        o.finish(&round, &new.token(&round.claims(ANN, o.s.now())))
            .await
    };
    let both = json!({ "keys": [o.entra.entry(), new.entry()] });
    let r = o.admin.post(KEYS, &both).await.is(200);
    let key = new.of(&r);
    assert_eq!(
        (&key["state"], &key["reported_by"]),
        (&json!("reported"), &json!(["admin"]))
    );
    assert_eq!(o.entra.of(&r)["state"], "accepted");
    // The same administrator again does not make two.
    let r = o.admin.post(KEYS, &both).await.is(200);
    assert_eq!(new.of(&r)["state"], "reported");
    come().await.fails(403, "oidc_key_unknown");

    // The administrator is no owner: refused with a right code, on record, and the key stays as it was.
    o.admin.step_up(&o.s).await;
    let body =
        json!({ "fingerprint": key["fingerprint"], "accept": true, "code": o.admin.code(&o.s) });
    let r = o.admin.post(&format!("{KEYS}/key-2"), &body).await;
    let error = r.fails(403, "forbidden");
    assert!(error.text().contains("Only an owner"), "{}", error.text());
    let list = o.admin.get(KEYS).await;
    assert_eq!(new.of(&list)["state"], "reported");
    let records = o.s.audit("auth.microsoft_key_decision");
    assert!(
        records
            .iter()
            .any(|r| r.actor_id == o.admin.id && r.outcome == Outcome::Denied)
    );

    // Accepting: a code in this call, the key that was on the screen, under its own name.
    o.owner.step_up(&o.s).await;
    let path = format!("{KEYS}/key-2");
    let yes = |fingerprint: &Value, code: &str| json!({ "fingerprint": fingerprint, "accept": true, "code": code });
    let r = o.owner.post(&path, &yes(&key["fingerprint"], "")).await;
    assert!(r.status.as_u16() >= 400);
    let r = o
        .owner
        .post(&path, &yes(&key["fingerprint"], "000000"))
        .await;
    r.fails(401, "bad_code");
    let old = o.entra.of(&o.owner.get(KEYS).await);
    for (path, fingerprint) in [
        (path.as_str(), &old["fingerprint"]),
        (path.as_str(), &json!("00")),
        ("/api/v1/auth/microsoft/keys/key-1", &key["fingerprint"]),
        ("/api/v1/auth/microsoft/keys/key-3", &key["fingerprint"]),
    ] {
        let r = o
            .owner
            .post(path, &yes(fingerprint, &o.owner.code(&o.s)))
            .await;
        r.fails(404, "not_found");
    }
    come().await.fails(403, "oidc_key_unknown");
    o.owner.step_up(&o.s).await;
    let body = yes(&key["fingerprint"], &o.owner.code(&o.s));
    let r = o.owner.post(&path, &body).await.is(200);
    let key = new.of(&r);
    assert_eq!(
        (&key["state"], &key["accepted_by"]),
        (&json!("accepted"), &json!(["first.owner"]))
    );
    assert!(come().await.is(200).json()["me"].is_object());

    // Taken away, a report does not bring it back.
    let mut no = body.clone();
    (no["accept"], no["code"]) = (json!(false), json!(o.admin.code(&o.s)));
    o.admin.post(&path, &no).await.is(200);
    let r = o.owner.post(KEYS, &both).await.is(200);
    assert_eq!(new.of(&r)["state"], "removed");
    assert!(come().await.status.as_u16() >= 400);
    let records = o.s.audit("auth.microsoft_key_decision");
    assert!(records.iter().any(|r| r.actor_id == o.admin.id
        && r.outcome == Outcome::Success
        && r.target_name.as_deref() == Some("key-2")));
    written_with_the_change(&o, &records, "auth.signing_key_removed");
}

/// The enrolment of somebody who came from Microsoft without a second factor stands on the cookie alone. A foreign page
/// cannot begin it, and the try is on record under the name of the session.
#[tokio::test(flavor = "multi_thread")]
async fn an_enrolment_after_microsoft_needs_the_token_of_the_page() {
    let o = Office::open().await;
    let there = o.ann().await;
    let body = json!({ "ticket": "", "enrol_code": "AAAA-BBBB-CCCC-DDDD" });
    for c in [
        there.client.without("x-csrf-token"),
        there.client.with("x-csrf-token", "made-up"),
    ] {
        let r = c.post("/api/v1/auth/totp/enrol", &body).await;
        r.fails(403, "csrf");
    }
    let records = o.s.audit("auth.enrol");
    let csrf = records
        .iter()
        .filter(|r| r.outcome == Outcome::Denied && r.details["why"] == "csrf");
    assert_eq!(csrf.filter(|r| r.actor_id == there.id).count(), 2);
}

/// MS31: a session that came through Microsoft cannot vouch for a key of Microsoft.
#[tokio::test(flavor = "multi_thread")]
async fn a_session_of_microsoft_brings_no_key_in() {
    let o = Office::open().await;
    let there = o.ann().await;
    // The rights come over the group of the directory.
    let group = format!("cn={ANN}-group,dc=corp,dc=example");
    o.s.put_grant(
        (sv_types::SubjectKind::LdapGroup, &group),
        "",
        &[],
        Some(SystemRole::Admin),
    );
    there.get(ME).await.is(200);
    let new = Entra::new("key-2");
    let r = there.post(KEYS, &json!({ "keys": [new.entry()] })).await;
    r.fails(403, "vault_totp_required");
    assert_eq!(new.of(&o.owner.get(KEYS).await), Value::Null);
}

/// MS31a: the daily report of an open page is no use of the session. The person has gone home, and the session ends.
#[tokio::test(flavor = "multi_thread")]
async fn a_report_in_the_background_keeps_no_session_alive() {
    let quiet = format!("{KEYS}?quiet=1");
    let o = Office::ready().await;
    let list = json!({ "keys": [Entra::new("key-2").entry()] });
    o.owner.get(ME).await.is(200);
    for _ in 0..2 {
        o.s.clock.advance(6 * 60_000);
        o.owner.post(&quiet, &list).await.is(204);
    }
    o.s.clock.advance(4 * 60_000);
    o.owner.post(&quiet, &list).await.is(401);
    // The report itself counted.
    let admin = o.s.new_session("admin", &o.admin).await;
    let known = Entra::new("key-2").of(&admin.get(KEYS).await.is(200));
    assert_eq!(known["state"], "reported");
}

/// MS33: lists that are not from Microsoft, or not for this tenant.
#[tokio::test(flavor = "multi_thread")]
async fn wrong_key_lists_change_nothing() {
    let o = Office::ready().await;
    let new = Entra::new("key-2");
    let change = |key: &str, value: Value| {
        let mut e = new.entry();
        e[key] = value;
        json!({ "keys": [e] })
    };
    let mut bad = vec![
        json!({}),
        json!([]),
        json!({ "keys": "x" }),
        json!({ "keys": [] }),
        json!({ "keys": [1, "x", null] }),
        change("kid", json!("")),
        change("kid", json!("<script>")),
        change("e", json!("Aw")),
        change("n", json!("AAAA")),
        change("n", json!("***")),
        change("use", json!("enc")),
        change("kty", json!("EC")),
        change("alg", json!("HS256")),
        change("cloud_instance_name", json!("evil.example")),
        change(
            "issuer",
            json!("https://login.microsoftonline.com/bbbbbbbb-bbbb-4ccc-8ddd-eeeeeeeeeeee/v2.0"),
        ),
    ];
    // Two keys of one name.
    let mut twin = Entra::new("key-2").entry();
    twin["x5t"] = json!("other");
    bad.push(json!({ "keys": [new.entry(), twin] }));
    let before = o.owner.get(KEYS).await.is(200).json();
    for list in bad {
        let r = o.owner.post(KEYS, &list).await;
        assert_eq!(
            (r.status.as_u16(), r.code()),
            (400, "invalid".into()),
            "{list}"
        );
        assert_eq!(o.owner.get(KEYS).await.is(200).json(), before, "{list}");
    }
    // Three fields are enough for the page.
    let e = new.entry();
    let short = json!({ "keys": [{ "kid": e["kid"], "n": e["n"], "e": e["e"] }] });
    let r = o.owner.post(KEYS, &short).await.is(200);
    assert_eq!(new.of(&r)["state"], "reported");
}

// ----- Roles

/// MS34: whoever is no administrator any more leaves no report of a key behind, and no open session.
#[tokio::test(flavor = "multi_thread")]
async fn a_role_that_is_taken_away_ends_what_was_begun() {
    let o = Office::open().await;
    o.owner.step_up(&o.s).await;
    let grants = "/api/v1/grants";
    let mut roles = 0;
    for how in ["delete", "smaller role", "other subject", "group"] {
        roles += 1;
        let kid = format!("key-{}", roles + 1);
        let login = format!("helper{roles}");
        let p = o.s.person(&login).await;
        let subject = match how {
            "group" => ("ldap_group", format!("cn={login}-group,dc=corp,dc=example")),
            _ => ("user", p.id.clone()),
        };
        let grant = |subject: &str, role: Value| {
            json!({ "subject_kind": "user", "subject": subject, "subject_display": "", "folder": "",
                "capabilities": [], "system_role": role, "expires_at": null })
        };
        let mut first = grant(&subject.1, json!("admin"));
        first["subject_kind"] = json!(subject.0);
        o.owner.step_up(&o.s).await;
        let id = o.owner.post(grants, &first).await.is(200).json()["id"].clone();
        let path = format!("{grants}/{}", id.as_str().unwrap());
        let key = Entra::new(&kid);
        assert_eq!(key.report(&p).await["state"], "reported");
        // A change that is refused ends nothing.
        let mut nonsense = first.clone();
        nonsense["system_role"] = json!("emperor");
        assert!(o.owner.put(&path, &nonsense).await.status.as_u16() >= 400);
        p.get(ME).await.is(200);
        assert_eq!(key.of(&o.owner.get(KEYS).await)["state"], "reported");
        match how {
            "delete" | "group" => {
                o.owner.delete(&path).await.is(204);
            }
            "smaller role" => {
                let mut less = first.clone();
                less["system_role"] = json!("auditor");
                o.owner.put(&path, &less).await.is(200);
            }
            _ => {
                let to = grant(&o.admin.id, json!("admin"));
                o.owner.put(&path, &to).await.is(200);
            }
        }
        p.get(ME).await.fails(401, "unauthenticated");
        assert_eq!(key.of(&o.owner.get(KEYS).await), Value::Null, "{how}");
        o.owner.get(ME).await.is(200);
    }
}

/// MS34: the same for an emergency account whose role changes on its own page.
#[tokio::test(flavor = "multi_thread")]
async fn an_emergency_account_without_its_role_is_out() {
    const ACCOUNTS: &str = "/api/v1/local-accounts";
    let o = Office::open().await;
    o.owner.step_up(&o.s).await;
    let mut body = json!({ "username": "second.owner", "display": "", "roles": ["admin"],
        "password": PASSWORD, "enabled": true });
    let made = o.owner.post(ACCOUNTS, &body).await.is(200).json();
    let id = made["id"].as_str().unwrap().to_owned();
    let auth = o.s.app().auth().unwrap();
    let identity = sv_server::identity::local_id(&id);
    let code = auth.sign_in.issue_enrol_code(&identity).unwrap();
    let p =
        o.s.enrol("local", "second.owner", PASSWORD, code.expose())
            .await;
    let key = Entra::new("key-9");
    key.report(&p).await;
    let path = format!("{ACCOUNTS}/{id}");
    body["password"] = Value::Null;
    body["display"] = json!("Second");
    o.owner.step_up(&o.s).await;
    o.owner.put(&path, &body).await.is(200);
    p.get(ME).await.is(200);
    body["roles"] = json!(["auditor"]);
    o.owner.put(&path, &body).await.is(200);
    p.get(ME).await.fails(401, "unauthenticated");
    assert_eq!(key.of(&o.owner.get(KEYS).await), Value::Null);
}

/// Attack: an administrator makes a signing key, accepts it alone and signs a token in the name of an owner. Only an
/// owner decides what somebody proves an identity of an owner with (docs/SPEC.md).
#[tokio::test(flavor = "multi_thread")]
async fn an_administrator_does_not_become_an_owner_with_a_key_of_their_own() {
    const OWNERS: &str = "/api/v1/local-accounts";
    let o = Office::open().await;
    let ann = o.s.person(ANN).await;
    o.link(ANN, ANN, &ann).await.is(200);
    // The rights of a Microsoft sign-in are those of the Microsoft account.
    let there = o.signed_in(ANN).await;
    let _role = o.s.give_role(&there, SystemRole::Owner);
    // What only an owner may read, and the administrator may not.
    there.get(OWNERS).await.is(200);
    o.admin.get(OWNERS).await.is(403);

    let own = Entra::new("key-own");
    let key = own.report(&o.admin).await;
    o.admin.step_up(&o.s).await;
    let body = json!({ "fingerprint": key["fingerprint"], "accept": true,
        "code": o.admin.code(&o.s) });
    let accepted = o.admin.post(&format!("{KEYS}/key-own"), &body).await;
    let round = o.leave().await;
    let forged = own.token(&round.claims(ANN, o.s.now()));
    let r = o.finish(&round, &forged).await;
    assert!(
        r.json()["me"].is_null(),
        "accepted with {}, then signed in as the owner {}",
        accepted.status,
        r.json()["me"]["id"]
    );

    // An owner still brings a new key in, and the real sign-in goes on.
    let next = Entra::new("key-2");
    next.accept(&o.s, &o.owner).await;
    let round = o.leave().await;
    let token = next.token(&round.claims(ANN, o.s.now()));
    let r = o.finish(&round, &token).await.is(200);
    assert_eq!(r.json()["me"]["id"], oidc_id(ANN));
}

/// MS31b. Attack: an administrator saves the ids of an app registration of their own in the same tenant, whose signing key
/// they hold, and reports that key. An owner only presses "check this browser". Only an owner chooses the registration, and
/// its first key needs the typed code of an owner: two reports renew what an owner has accepted, they never begin it.
#[tokio::test(flavor = "multi_thread")]
async fn two_reports_never_bring_in_the_first_key_of_a_registration() {
    let o = Office::open().await;
    let eve = o.s.person("eve").await;
    let _role = o.s.give_role(&eve, SystemRole::Owner);
    let mut ids = settings(false);
    ids["client_id"] = json!("cccccccc-bbbb-4ccc-8ddd-eeeeeeeeeeee");
    o.admin.step_up(&o.s).await;
    o.admin.put(SETTINGS, &ids).await.fails(403, "forbidden");
    let mut tenant = settings(false);
    tenant["tenant_id"] = json!("cccccccc-bbbb-4ccc-8ddd-eeeeeeeeeeee");
    o.admin.put(SETTINGS, &tenant).await.fails(403, "forbidden");
    // The rest stays with the administrators.
    let mut label = settings(false);
    label["label"] = json!("Another name");
    o.admin.put(SETTINGS, &label).await.is(200);
    o.owner.step_up(&o.s).await;
    o.owner.put(SETTINGS, &ids).await.is(200);
    let own = Entra::new("key-own");
    let key = own.report(&o.admin).await;
    assert_eq!(key["state"], "reported");
    let key = own.report(&eve).await;
    assert_eq!(
        (&key["state"], &key["needs_owner"]),
        (&json!("reported"), &json!(true)),
        "nobody typed a code for the first key of this registration"
    );
}

/// MS31: two administrators report a key. It waits for an owner, the list says so, and an owner who reports it too
/// is enough.
#[tokio::test(flavor = "multi_thread")]
async fn two_administrators_wait_for_an_owner() {
    let o = Office::open().await;
    let cem = o.s.person("cem").await;
    let _role = o.s.give_role(&cem, SystemRole::Admin);
    let new = Entra::new("key-2");
    // Microsoft lists the old key and the new one for a while.
    let report = async |p: &Person| {
        let keys = json!({ "keys": [o.entra.entry(), new.entry()] });
        new.of(&p.post(KEYS, &keys).await.is(200))
    };
    let key = report(&o.admin).await;
    assert_eq!(key["needs_owner"], false);
    let key = report(&cem).await;
    assert_eq!(
        (&key["state"], &key["needs_owner"]),
        (&json!("reported"), &json!(true))
    );
    let round = o.leave().await;
    let token = new.token(&round.claims(ANN, o.s.now()));
    let r = o.finish(&round, &token).await;
    assert!(r.status.as_u16() >= 400);
    // An emergency account is proved to be nobody else, so its report is no second person.
    let key = report(&o.owner).await;
    assert_eq!(key["state"], "reported");
    let owner = o.s.person("eve").await;
    let _role = o.s.give_role(&owner, SystemRole::Owner);
    let key = report(&owner).await;
    assert_eq!(
        (&key["state"], &key["needs_owner"]),
        (&json!("accepted"), &json!(false))
    );
}

/// MS28a: refusing opens nothing, so an administrator may do it also when an owner is one of the two.
#[tokio::test(flavor = "multi_thread")]
async fn an_administrator_refuses_the_link_of_an_owner() {
    let o = Office::open().await;
    let bea = waiting(&o).await;
    let _role = o.s.give_role(&bea, SystemRole::Owner);
    o.admin.step_up(&o.s).await;
    let no = decision(&o, &o.admin, false, true);
    o.admin.post(LINKS, &no).await.is(200);
    assert!(o.come(B_BEA).await.is(200).json()["me"].is_null());
    let list = o.admin.get(LINKS).await.is(200).json();
    assert_eq!(list["items"], json!([]));
}

/// Attack: the directory account of Bea is an owner, and a Microsoft account with another name asks to be tied to it.
/// An administrator who is no owner must not decide that (docs/SPEC.md); linking by hand already asks this.
#[tokio::test(flavor = "multi_thread")]
async fn only_an_owner_confirms_the_link_to_an_account_of_an_owner() {
    let o = Office::open().await;
    let bea = waiting(&o).await;
    let _role = o.s.give_role(&bea, SystemRole::Owner);
    o.admin.step_up(&o.s).await;
    let r = o
        .admin
        .post(LINKS, &decision(&o, &o.admin, true, true))
        .await;
    assert_eq!(r.status.as_u16(), 403, "{}", r.text());
    assert!(o.come(B_BEA).await.is(200).json()["me"].is_null());
    assert!(r.text().contains("Only an owner"), "{}", r.text());

    // Another owner of the directory does.
    let ann = o.s.person(ANN).await;
    let _other = o.s.give_role(&ann, SystemRole::Owner);
    ann.step_up(&o.s).await;
    ann.post(LINKS, &decision(&o, &ann, true, true))
        .await
        .is(200);
    assert_eq!(o.signed_in(B_BEA).await.id, oidc_id(B_BEA));
}
