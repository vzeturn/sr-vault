//! The table of the rights (docs/tests/rights.md) and the routes of the server say the same.
use crate::samples::{World, ldap};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use sv_server::routes::{self, Access, Route};
use sv_types::SystemRole;

const PAGE: &str = include_str!("../../../../docs/tests/rights.md");
/// Shows only that a wrong role gets nothing. For a route that is open to an administrator this says nothing.
const WRONG_ROLE: &str = "no_route_opens_for_a_wrong_role";
const GRANTS: &str = "/api/v1/grants";

struct Row {
    action: String,
    who: String,
    fresh: String,
    why: String,
    test: String,
}

fn rows() -> Vec<Row> {
    let cells = |line: &str| -> Vec<String> {
        let line = line.trim_matches('|');
        line.split('|').map(|c| c.trim().replace('`', "")).collect()
    };
    let lines = PAGE.lines().filter(|l| l.starts_with('|'));
    let rows = lines.filter(|l| !l.starts_with("|--") && !l.starts_with("| Action "));
    let row = |line: &str| {
        let [action, who, fresh, why, test] = <[String; 5]>::try_from(cells(line)).unwrap();
        Row {
            action,
            who,
            fresh,
            why,
            test,
        }
    };
    rows.map(row).collect()
}

/// A row of the console or of an automatic step has no path.
fn of_a_route(row: &Row) -> bool {
    row.action.split_once(' ').is_some_and(|(method, path)| {
        path.starts_with('/') && method.chars().all(|c| c.is_ascii_uppercase())
    })
}

fn who(r: &Route) -> String {
    let roles = match r.access {
        Access::Open(_) => return "everybody".into(),
        Access::Person(_) => return "every person".into(),
        Access::Machine(_) => return "machine".into(),
        Access::Signed(_) => return "AWS key".into(),
        Access::Roles(roles) => roles,
    };
    let all = [
        (SystemRole::Owner, "owner"),
        (SystemRole::Admin, "administrator"),
        (SystemRole::Operator, "operator"),
        (SystemRole::Auditor, "auditor"),
    ];
    let named = all.iter().filter(|(role, _)| roles.contains(role));
    named.map(|(_, name)| *name).collect::<Vec<_>>().join(", ")
}

fn sources(dir: &Path, all: &mut String) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            sources(&path, all);
        } else if path.extension().is_some_and(|e| e == "rs") {
            all.push_str(&std::fs::read_to_string(&path).unwrap());
        }
    }
}

/// RT1. A new route without a row, another role, a missing fresh code and a test that is not there are all errors.
#[test]
fn the_table_of_rights_is_whole() {
    let mut wrong = Vec::new();
    let mut table = BTreeMap::new();
    let rows = rows();
    for row in rows.iter().filter(|r| of_a_route(r)) {
        if table.insert(row.action.clone(), row).is_some() {
            wrong.push(format!("{} is there twice", row.action));
        }
    }
    let mut routes = BTreeSet::new();
    for r in routes::all() {
        let name = format!("{} {}", r.method, r.path);
        let Some(row) = table.get(&name) else {
            wrong.push(format!("{name} has no row"));
            continue;
        };
        let (is, says) = (who(r), row.who.as_str());
        if is != says {
            wrong.push(format!(
                "{name}: open to \"{is}\", the page says \"{says}\""
            ));
        }
        if row.fresh != if r.step_up { "yes" } else { "no" } {
            wrong.push(format!("{name}: fresh code is {}", r.step_up));
        }
        let changes = r.method != hyper::Method::GET;
        if changes && is.contains("administrator") && row.test == WRONG_ROLE {
            wrong.push(format!(
                "{name} is open to an administrator and has no test of its own"
            ));
        }
        routes.insert(name);
    }
    for name in table.keys().filter(|n| !routes.contains(*n)) {
        wrong.push(format!("{name} is no route"));
    }
    let mut code = String::new();
    for part in ["", "../sv-auth", "../sv-appliance"] {
        sources(&Path::new(env!("CARGO_MANIFEST_DIR")).join(part), &mut code);
    }
    for row in &rows {
        if !code.contains(&format!("fn {}(", row.test)) {
            wrong.push(format!("{}: no test {}", row.action, row.test));
        }
        if row.why.is_empty() {
            wrong.push(format!("{} says no reason", row.action));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    assert!(rows.len() > routes.len(), "the console has rows too");
}

/// RT2. An administrator with a fresh code tries every way to a right of an owner. Nothing opens, and the owners stay.
#[tokio::test(flavor = "multi_thread")]
async fn an_administrator_reaches_no_right_of_an_owner() {
    let w = World::new().await;
    let eve = w.s.person("eve").await;
    let role = w.s.give_role(&eve, SystemRole::Owner);
    w.admin.step_up(&w.s).await;
    let owners = async || {
        let all = w.owner.get(GRANTS).await.is(200).json();
        let all = all["items"].as_array().unwrap().clone();
        let roles = all.into_iter().filter(|g| !g["system_role"].is_null());
        roles.collect::<Vec<Value>>()
    };
    let before = owners().await;
    let mine = before.iter().find(|g| g["subject"] == w.admin.id).unwrap();
    let grant = |who: &str| {
        json!({ "subject_kind": "user", "subject": who, "subject_display": "", "folder": "",
            "capabilities": [], "system_role": "owner", "expires_at": null })
    };
    let a = &w.admin;
    for who in [&a.id, &w.bob.id] {
        a.post(GRANTS, &grant(who)).await.fails(403, "forbidden");
        for old in [json!(role.id), mine["id"].clone()] {
            let path = format!("{GRANTS}/{}", old.as_str().unwrap());
            a.put(&path, &grant(who)).await.fails(403, "forbidden");
        }
    }
    let path = format!("{GRANTS}/{}", role.id);
    a.delete(&path).await.fails(403, "forbidden");
    let body = json!({ "username": eve.id });
    let r = a.post("/api/v1/auth/enrol-codes", &body).await;
    r.fails(403, "forbidden");
    let r = a.put("/api/v1/settings/ldap", &ldap()).await;
    r.fails(403, "forbidden");
    let saml = json!(w.idp.settings());
    let r = a.put("/api/v1/settings/saml", &saml).await;
    r.fails(403, "forbidden");
    assert_eq!(owners().await, before);
}
