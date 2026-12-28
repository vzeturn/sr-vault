//! Grants, machines, break-glass accounts, linked accounts and the audit.
use crate::connections::eventually;
use crate::people::Person;
use crate::samples::{VALUE, World, input, machine_input};
use crate::support::{OWNER, PASSWORD};
use serde_json::{Value, json};
use sv_types::{Capability, Outcome, SystemRole};

fn grant(kind: &str, subject: &str, folder: &str, caps: &[&str], role: Option<&str>) -> Value {
    json!({ "subject_kind": kind, "subject": subject, "subject_display": "", "folder": folder,
        "capabilities": caps, "system_role": role, "expires_at": null })
}
fn id(v: &Value) -> String {
    v["id"].as_str().unwrap().to_owned()
}
async fn fresh<'a>(w: &World, p: &'a Person) -> &'a Person {
    p.step_up(&w.s).await
}

#[tokio::test(flavor = "multi_thread")]
async fn nobody_gives_more_than_they_have() {
    const ALL: &str = "/api/v1/grants";
    let w = World::new().await;
    let a = fresh(&w, &w.admin).await;
    // An administrator gives rights only where they manage, never a role and never to themself.
    a.post(ALL, &grant("user", "bob", "erp", &["reveal"], None))
        .await
        .is(200);
    for bad in [
        grant("user", "bob", "/", &["reveal"], None),
        grant("user", "bob", "crm", &["list"], None),
        grant("user", "bob", "", &[], Some("auditor")),
        grant("user", "admin", "erp", &["reveal"], None),
        grant(
            "ldap_group",
            "cn=admin-group,dc=corp,dc=example",
            "erp",
            &["reveal"],
            None,
        ),
    ] {
        a.post(ALL, &bad).await.fails(403, "forbidden");
    }
    let o = fresh(&w, &w.owner).await;
    // A name becomes the identity; an unknown one is refused.
    let g = o
        .post(ALL, &grant("user", "BOB", "crm", &["list"], None))
        .await
        .is(200)
        .json();
    assert_eq!(
        (&g["subject"], &g["subject_display"]),
        (&json!(w.bob.id), &json!("bob"))
    );
    o.post(ALL, &grant("user", "nobody.yet", "crm", &["list"], None))
        .await
        .fails(400, "invalid");
    o.post(ALL, &grant("machine", "no-machine", "crm", &["use"], None))
        .await
        .fails(400, "invalid");
    o.post(
        ALL,
        &grant("machine", &w.machine_id, "", &[], Some("owner")),
    )
    .await
    .fails(400, "invalid");
    o.post(ALL, &grant("user", "bob", "a b", &["list"], None))
        .await
        .fails(400, "invalid");
    // A group works before anybody of it has signed in, whatever the spelling.
    let g = o
        .post(
            ALL,
            &grant(
                "ldap_group",
                " CN=Bob-Group,DC=Corp,DC=example ",
                "crm",
                &["write"],
                None,
            ),
        )
        .await
        .is(200)
        .json();
    w.bob
        .post("/api/v1/secrets", &input("crm/by-group"))
        .await
        .is(200);
    let path = format!("{ALL}/{}", id(&g));
    let mut less = grant(
        "ldap_group",
        g["subject"].as_str().unwrap(),
        "crm",
        &["list"],
        None,
    );
    o.put(&path, &less).await.is(200);
    w.bob
        .post("/api/v1/secrets", &input("crm/two"))
        .await
        .fails(403, "forbidden");
    less["expires_at"] = json!(1);
    o.put(&path, &less).await.fails(400, "invalid");
    o.delete(&path).await.is(204);
    o.delete(&path).await.fails(404, "not_found");
    // The auditor reads them.
    w.auditor.get(ALL).await.is(200);
}

#[tokio::test(flavor = "multi_thread")]
async fn machines_and_who_may_touch_them() {
    const ALL: &str = "/api/v1/machines";
    let w = World::new().await;
    let o = fresh(&w, &w.owner).await;
    let r = o.post(ALL, &machine_input("web")).await.is(200).json();
    let (key, machine) = (&r["credentials"], &r["machine"]);
    assert!(key["secret_id"].as_str().unwrap().len() > 30);
    let list = o.get(ALL).await.is(200);
    assert!(!list.text().contains(key["secret_id"].as_str().unwrap()));
    o.post(ALL, &machine_input("WEB"))
        .await
        .fails(409, "conflict");
    let mut bad = machine_input("two");
    bad["allowed_cidrs"] = json!([]);
    o.post(ALL, &bad).await.fails(400, "invalid");
    let mut off = machine_input("switched-off");
    off["enabled"] = json!(false);
    let r = o.post(ALL, &off).await.is(200).json();
    assert_eq!(r["machine"]["enabled"], false);

    // The administrator manages "erp", so this machine is theirs; one that also reads "crm" is not.
    let a = fresh(&w, &w.admin).await;
    let path = format!("{ALL}/{}", w.machine_id);
    a.put(&path, &machine_input("erp-app")).await.is(200);
    // A right on everything is more than "erp", too.
    let all = grant("machine", &w.machine_id, "/", &["list"], None);
    let all = fresh(&w, &w.owner)
        .await
        .post("/api/v1/grants", &all)
        .await
        .is(200)
        .json();
    let a = fresh(&w, &w.admin).await;
    a.post(&format!("{path}/credentials"), &json!({}))
        .await
        .fails(403, "forbidden");
    let o = fresh(&w, &w.owner).await;
    o.delete(&format!("/api/v1/grants/{}", id(&all)))
        .await
        .is(204);
    let extra = grant("machine", &w.machine_id, "crm", &["use"], None);
    let extra = fresh(&w, &w.owner)
        .await
        .post("/api/v1/grants", &extra)
        .await
        .is(200)
        .json();
    let a = fresh(&w, &w.admin).await;
    a.post(&format!("{path}/credentials"), &json!({}))
        .await
        .fails(403, "forbidden");
    a.put(&path, &machine_input("erp-app"))
        .await
        .fails(403, "forbidden");
    a.delete(&path).await.fails(403, "forbidden");
    let refused = w.s.audit("machine.credentials");
    assert_eq!(
        (refused[0].outcome, refused[0].details["folder"].as_str()),
        (Outcome::Denied, "crm")
    );
    let o = fresh(&w, &w.owner).await;
    o.delete(&format!("/api/v1/grants/{}", id(&extra)))
        .await
        .is(204);

    // New credentials end the open tokens; deleting ends everything, grants too.
    const READ: &str = "/api/v1/app/secrets/erp/db";
    w.machine.get(READ).await.is(200);
    let r = o
        .post(&format!("{path}/credentials"), &json!({}))
        .await
        .is(200)
        .json();
    w.machine.get(READ).await.fails(403, "forbidden");
    let c = &r["credentials"];
    let sign_in = json!({ "role_id": c["role_id"], "secret_id": c["secret_id"] });
    let t =
        w.s.client()
            .post("/api/v1/auth/machine", &sign_in)
            .await
            .is(200)
            .json();
    let m = w.s.client().with(
        "authorization",
        &format!("Bearer {}", t["token"].as_str().unwrap()),
    );
    m.get(READ).await.is(200);
    o.delete(&path).await.is(204);
    m.get(READ).await.fails(401, "unauthenticated");
    let left = o.get("/api/v1/grants").await.json().to_string();
    assert!(!left.contains(&w.machine_id));
    o.put(&path, &machine_input("erp-app"))
        .await
        .fails(404, "not_found");
    assert!(machine["access_key_id"].is_string());
}

/// Reader: the same last way in, by the route of the grants. A group with the role is no way in while its directory is down,
/// and the step on the console says then that an owner can sign in.
#[tokio::test(flavor = "multi_thread")]
async fn the_last_way_in_stays_also_through_the_grants() {
    const ACCOUNTS: &str = "/api/v1/local-accounts";
    const GRANTS: &str = "/api/v1/grants";
    let w = World::new().await;
    let o = fresh(&w, &w.owner).await;
    let accounts = o.get(ACCOUNTS).await.is(200).json();
    let mut accounts = accounts["items"].as_array().unwrap().iter();
    let second = id(accounts.find(|a| a["username"] == "second.owner").unwrap());
    let group = "cn=nobody-is-in-it,dc=corp,dc=example";
    let by_group = grant("ldap_group", group, "", &[], Some("owner"));
    o.post(GRANTS, &by_group).await.is(200);
    let all = o.get(GRANTS).await.is(200).json();
    let role_of = |subject: &str| {
        let mut all = all["items"].as_array().unwrap().iter();
        all.find(|g| g["subject"] == subject && g["system_role"] == "owner")
            .unwrap()
            .clone()
    };
    // While there are two, one of them may lose the role.
    let other = role_of(&format!("local:{second}"));
    o.delete(&format!("{GRANTS}/{}", id(&other))).await.is(204);

    let mine = role_of(&w.owner.id);
    let path = format!("{GRANTS}/{}", id(&mine));
    let mut ends = grant("user", &w.owner.id, "", &[], Some("owner"));
    ends["expires_at"] = json!(w.s.now() + 3_600_000);
    o.put(&path, &ends).await.fails(409, "conflict");
    let less = grant("user", &w.owner.id, "", &[], Some("auditor"));
    o.put(&path, &less).await.fails(409, "conflict");
    o.delete(&path).await.fails(409, "conflict");
    let to = grant("user", &w.admin.id, "", &[], Some("owner"));
    o.put(&path, &to).await.fails(409, "conflict");
    let me = o.get("/api/v1/auth/me").await.is(200).json();
    assert_eq!(me["roles"], json!(["owner"]));

    // An administrator hears no more than that this is not theirs, and it is on record.
    let admin = fresh(&w, &w.admin).await;
    admin.delete(&path).await.fails(403, "forbidden");
    admin.put(&path, &ends).await.fails(403, "forbidden");
    let refused = w.s.audit("grant.delete");
    assert!(
        refused
            .iter()
            .any(|r| r.actor_id == w.admin.id && r.outcome == Outcome::Denied)
    );
}

/// The other side: while another emergency owner stays, each of these changes works. One that is switched off or whose
/// role ends by itself does not count as another.
#[tokio::test(flavor = "multi_thread")]
async fn an_emergency_owner_may_go_while_another_stays() {
    const ACCOUNTS: &str = "/api/v1/local-accounts";
    const GRANTS: &str = "/api/v1/grants";
    let w = World::new().await;
    let o = fresh(&w, &w.owner).await;
    let accounts = o.get(ACCOUNTS).await.is(200).json();
    let mut accounts = accounts["items"].as_array().unwrap().iter();
    let second = id(accounts.find(|a| a["username"] == "second.owner").unwrap());
    let second_id = format!("local:{second}");
    // An emergency owner without a second factor cannot sign in, and is no way in.
    let sign_in = &w.s.app().auth().unwrap().sign_in;
    let code = sign_in.issue_enrol_code(&second_id).unwrap();
    let password = "another made up password";
    w.s.enrol("local", "second.owner", password, code.expose())
        .await;
    let role_of = async |subject: &str| {
        let all = o.get(GRANTS).await.is(200).json();
        let mut all = all["items"].as_array().unwrap().iter();
        let found = all.find(|g| g["subject"] == subject && g["system_role"] == "owner");
        format!("{GRANTS}/{}", id(found.unwrap()))
    };
    let owner = |who: &str| grant("user", who, "", &[], Some("owner"));
    let mut ends = owner(&second_id);
    ends["expires_at"] = json!(w.s.now() + 3_600_000);
    let less = grant("user", &second_id, "", &[], Some("auditor"));
    let mine = role_of(&w.owner.id).await;

    let path = role_of(&second_id).await;
    o.put(&path, &ends).await.is(200);
    o.delete(&mine).await.fails(409, "conflict");
    // A role that ends anyway may change in every way, and gets back its place.
    o.put(&path, &owner(&second_id)).await.is(200);

    let account = |enabled: bool| json!({ "username": "second.owner", "display": "", "roles": ["owner"], "password": null, "enabled": enabled });
    let page = format!("{ACCOUNTS}/{second}");
    o.put(&page, &account(false)).await.is(200);
    o.delete(&mine).await.fails(409, "conflict");
    o.put(&page, &account(true)).await.is(200);

    for change in [Some(less), Some(owner(&w.admin.id)), None] {
        let path = role_of(&second_id).await;
        match &change {
            Some(to) => {
                o.put(&path, to).await.is(200);
            }
            None => {
                o.delete(&path).await.is(204);
            }
        }
        o.delete(&mine).await.fails(409, "conflict");
        o.post(GRANTS, &owner(&second_id)).await.is(200);
    }
    // With the other one back, the first may go.
    o.delete(&mine).await.is(204);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_last_way_in_stays() {
    const ALL: &str = "/api/v1/local-accounts";
    let w = World::new().await;
    let o = fresh(&w, &w.owner).await;
    let all = o.get(ALL).await.is(200).json();
    let find = |name: &str| {
        let mut all = all["items"].as_array().unwrap().iter();
        all.find(|a| a["username"] == name).unwrap().clone()
    };
    let (first, second) = (find(OWNER), find("second.owner"));
    assert_eq!(first["roles"], json!(["owner"]));
    assert_eq!(
        (&first["totp_enrolled"], &second["totp_enrolled"]),
        (&json!(true), &json!(false))
    );
    let me = format!("{ALL}/{}", id(&first));
    let other = format!("{ALL}/{}", id(&second));
    let body = |a: &Value, roles: Value, enabled: bool| json!({ "username": a["username"], "display": "Made Up", "roles": roles, "password": null, "enabled": enabled });
    // Not the own account, no new name, no short password.
    o.delete(&me).await.fails(409, "conflict");
    o.put(&me, &body(&first, json!(["owner"]), false))
        .await
        .fails(409, "conflict");
    let mut renamed = body(&second, json!(["owner"]), true);
    renamed["username"] = json!("somebody");
    o.put(&other, &renamed).await.fails(400, "invalid");
    let mut short = body(&second, json!(["owner"]), true);
    short["password"] = json!("short");
    o.put(&other, &short).await.fails(400, "invalid");
    // The second one may go, and then the first is the last.
    let r = o
        .put(&other, &body(&second, json!(["auditor"]), true))
        .await
        .is(200)
        .json();
    assert_eq!(r["roles"], json!(["auditor"]));
    o.put(&me, &body(&first, json!([]), true))
        .await
        .fails(409, "conflict");
    let r = o
        .put(&other, &body(&second, json!(["owner"]), false))
        .await
        .is(200)
        .json();
    assert_eq!(
        (&r["enabled"], &r["roles"]),
        (&json!(false), &json!(["owner"]))
    );
    o.put(&me, &body(&first, json!(["admin"]), true))
        .await
        .fails(409, "conflict");
    o.delete(&other).await.is(204);
    o.delete(&other).await.fails(404, "not_found");
    let left = o.get("/api/v1/grants").await.json().to_string();
    assert!(!left.contains(second["id"].as_str().unwrap()));

    // A new password ends the sessions of the account, also the own one.
    let mut new = body(&first, json!(["owner"]), true);
    new["password"] = json!("a third made up password");
    fresh(&w, &w.owner).await.put(&me, &new).await.is(200);
    w.owner
        .get("/api/v1/auth/me")
        .await
        .fails(401, "unauthenticated");
    w.s.password("local", OWNER, PASSWORD)
        .await
        .fails(401, "bad_credentials");
    w.s.password("local", OWNER, "a third made up password")
        .await
        .is(200);
}

#[tokio::test(flavor = "multi_thread")]
async fn two_owners_cannot_remove_each_other() {
    let w = World::new().await;
    let o = fresh(&w, &w.owner).await;
    let code = o
        .post(
            "/api/v1/auth/enrol-codes",
            &json!({ "username": "second.owner" }),
        )
        .await
        .is(200)
        .json();
    let code = code["code"].as_str().unwrap();
    let second =
        w.s.enrol("local", "second.owner", "another made up password", code)
            .await;
    w.s.give(&second, "/", &[Capability::List]);
    let path = |p: &Person| {
        format!(
            "/api/v1/local-accounts/{}",
            p.id.trim_start_matches("local:")
        )
    };
    let (a, b) = (path(&w.owner), path(&second));
    let (x, y) = tokio::join!(second.delete(&a), w.owner.delete(&b));
    let good = [&x, &y].iter().filter(|r| r.status == 204).count();
    assert_eq!(good, 1, "{} {}", x.text(), y.text());
}

#[tokio::test(flavor = "multi_thread")]
async fn accounts_are_linked_by_an_administrator_only() {
    let w = World::new().await;
    let call = w
        .sample(&hyper::Method::POST, "/api/v1/people/link")
        .await
        .unwrap();
    let link: Value = serde_json::from_slice(&call.body).unwrap();
    let o = fresh(&w, &w.owner).await;
    let swapped = json!({ "saml": link["ldap"], "ldap": link["saml"] });
    o.post("/api/v1/people/link", &swapped)
        .await
        .fails(400, "invalid");
    let own = json!({ "saml": link["saml"], "ldap": w.admin.id });
    let a = fresh(&w, &w.admin).await;
    a.post("/api/v1/people/link", &own)
        .await
        .fails(403, "link_not_allowed");
    // With an account of an owner this is for an owner.
    let role = w.s.give_role(&w.operator, SystemRole::Owner);
    let owners = json!({ "saml": link["saml"], "ldap": w.operator.id });
    a.post("/api/v1/people/link", &owners)
        .await
        .fails(403, "forbidden");
    let ctx = sv_core::Context::system("test");
    w.s.app().vault.delete_grant(&ctx, &role.id).unwrap();
    let r = a.post("/api/v1/people/link", &link).await.is(200).json();
    assert_eq!(r["identities"].as_array().unwrap().len(), 2);
    assert!(
        r["identities"]
            .as_array()
            .unwrap()
            .iter()
            .all(|i| i["linked"] == "administrator")
    );
    let people = a.get("/api/v1/people").await.is(200).json();
    let n = people["items"].as_array().unwrap().len();
    let undo = json!({ "identity": link["saml"] });
    a.post("/api/v1/people/unlink", &undo).await.is(204);
    a.post("/api/v1/people/unlink", &undo)
        .await
        .fails(404, "not_found");
    let people = a.get("/api/v1/people").await.is(200).json();
    assert_eq!(people["items"].as_array().unwrap().len(), n + 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_audit_can_be_searched_checked_and_taken_out() {
    let w = World::new().await;
    let show = json!({ "fields": [], "reason": "a look", "version": null });
    w.bob
        .post(&format!("/api/v1/secrets/{}/reveal", w.secret), &show)
        .await
        .is(200);
    let a = &w.auditor;
    let find = async |query: &str| {
        let r = a
            .get(&format!("/api/v1/audit?{query}"))
            .await
            .is(200)
            .json();
        r["items"].as_array().unwrap().clone()
    };
    let one = find("actor=bob&action=secret.reveal&outcome=success").await;
    assert_eq!(one.len(), 1);
    assert_eq!(
        (&one[0]["reason"], &one[0]["target_name"]),
        (&json!("a look"), &json!("erp/db"))
    );
    assert!(!one[0].to_string().contains(VALUE));
    assert_eq!(
        find(&format!("target={}&action=secret.reveal", w.secret))
            .await
            .len(),
        1
    );
    assert_eq!(find("target=ERP%2Fdb&action=secret.reveal").await.len(), 1);
    assert!(find("actor=nobody.here").await.is_empty());
    let t = w.s.now();
    assert!(find(&format!("from={}", t + 1)).await.is_empty());
    assert!(!find(&format!("to={t}")).await.is_empty());
    a.get("/api/v1/audit?outcome=maybe")
        .await
        .fails(400, "invalid");
    a.get("/api/v1/audit?from=yesterday")
        .await
        .fails(400, "invalid");
    // Pages meet without a gap.
    let r = a.get("/api/v1/audit?limit=5").await.is(200).json();
    let next = r["next_cursor"].as_str().unwrap();
    let r2 = a
        .get(&format!("/api/v1/audit?limit=5&cursor={next}"))
        .await
        .is(200)
        .json();
    let seq = |v: &Value, n: usize| v["items"][n]["seq"].as_u64().unwrap();
    assert_eq!(seq(&r, 4), seq(&r2, 0) + 1);

    let v = a.get("/api/v1/audit/verify").await.is(200).json();
    assert_eq!(
        (&v["state"], &v["compared_at"]),
        (&json!("not_compared"), &Value::Null)
    );

    // The whole chain, signed; and a list with a filter.
    let r = a.post("/api/v1/audit/export", &json!({})).await.is(200);
    let lines: Vec<Value> = r
        .text()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert!(lines[0]["public_key"].is_string());
    assert!(lines[lines.len() - 1]["signature"].is_string());
    assert_eq!(
        lines.len() as u64,
        lines[lines.len() - 1]["records"].as_u64().unwrap() + 2
    );
    // A person gets one file at a time, and the server gives the place back a moment after the last byte.
    eventually(|| w.s.app().temp.used() == 0).await;
    let filter = json!({ "actor": "bob", "action": "secret.reveal" });
    let r = a.post("/api/v1/audit/export", &filter).await.is(200);
    assert_eq!(r.text().lines().count(), 1);
    let done = &w.s.audit("audit.export")[0];
    assert_eq!(
        (
            done.details["records"].as_str(),
            done.details["filter_actor"].as_str()
        ),
        ("1", "bob")
    );
    a.post("/api/v1/audit/export", &json!({ "acter": "bob" }))
        .await
        .fails(400, "invalid");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_outside_copy_tells_an_old_file_from_the_newest() {
    use std::sync::{Arc, Mutex};
    use sv_core::AuditAnchor;
    let known: Arc<Mutex<Option<AuditAnchor>>> = Arc::default();
    let k = known.clone();
    let s = crate::support::Server::with_hooks(
        |_| {},
        |h| h.outside_copy = Some(Arc::new(move |_| k.lock().unwrap().clone())),
    )
    .await;
    let owner = s.owner().await;
    let mut head = s.app().vault.audit_head().unwrap();
    *known.lock().unwrap() = Some(head.clone());
    let v = owner.get("/api/v1/audit/verify").await.is(200).json();
    assert!(v["state"] != "damaged", "{v}");
    // The syslog server knows a later record than this file.
    head.seq += 1000;
    *known.lock().unwrap() = Some(head);
    let v = owner.get("/api/v1/audit/verify").await.is(200).json();
    assert_eq!(v["state"], "damaged");
}
