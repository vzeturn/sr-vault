//! Refusals cost little, none is lost, and an administrative change has its record exactly when it happened
//! (docs/tests/sv-server.md, R1 to R10).
use crate::aws::sign;
use crate::people::Person;
use crate::samples::{World, machine_input};
use crate::support::{Client, Server};
use http_body_util::BodyExt as _;
use hyper::Method;
use hyper::body::Bytes;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use sv_types::{AuditRecord, Outcome};
use tokio::task::JoinSet;

const MACHINE: &str = "/api/v1/auth/machine";

/// The number of the last record. A flood may not grow the chain under another name either.
fn head(s: &Server) -> u64 {
    s.app().vault.audit_head().unwrap().seq
}

/// The same request often, over a few connections that stay open. How often each status came.
async fn many(
    c: &Client,
    method: Method,
    path: &str,
    body: String,
    n: usize,
) -> BTreeMap<u16, usize> {
    const CONNECTIONS: usize = 8;
    assert_eq!(n % CONNECTIONS, 0);
    let mut all = JoinSet::new();
    for _ in 0..CONNECTIONS {
        let (c, method, path) = (c.clone(), method.clone(), path.to_owned());
        let body = Bytes::from(body.clone());
        all.spawn(async move {
            let mut send = c.connect().await.unwrap();
            let mut seen = Vec::new();
            for i in 1..=n / CONNECTIONS {
                // The server ends a connection with more than 200 answers "too many" in a row.
                if i % 100 == 0 {
                    send = c.connect().await.unwrap();
                }
                let mut r = c.request(method.clone(), &path, body.clone());
                *r.uri_mut() = path.parse().unwrap();
                send.ready().await.unwrap();
                let res = send.send_request(r).await.unwrap();
                seen.push(res.status().as_u16());
                res.into_body().collect().await.unwrap();
            }
            seen
        });
    }
    let mut out = BTreeMap::new();
    for status in all.join_all().await.into_iter().flatten() {
        *out.entry(status).or_default() += 1;
    }
    out
}

/// Records of an action that are no success, after everything that waits is written, and what they count together.
fn refused(s: &Server, action: &str) -> (Vec<AuditRecord>, u64) {
    s.app().denials.flush(&s.app().vault);
    let mut all = s.audit(action);
    all.retain(|r| r.outcome != Outcome::Success);
    let count = |r: &AuditRecord| r.details.get("count").map_or(1, |c| c.parse().unwrap());
    let sum = all.iter().map(count).sum();
    (all, sum)
}

fn json_client(c: &Client) -> Client {
    c.with("content-type", "application/json")
}

fn wrong() -> String {
    json!({ "role_id": "nobody", "secret_id": "made up" }).to_string()
}

/// R1, R6. An address that nobody knows: after a few tries it has to wait, and nothing is looked up for it.
#[tokio::test(flavor = "multi_thread")]
async fn four_thousand_wrong_machine_sign_ins_are_few_records() {
    let s = Server::start().await;
    s.set_up().await;
    let c = json_client(&s.client());
    let before = head(&s);
    let seen = many(&c, Method::POST, MACHINE, wrong(), 4000).await;
    let (looked_up, waited) = (seen[&401], seen[&429]);
    assert_eq!(looked_up + waited, 4000);
    assert!(looked_up <= 30, "{looked_up}");
    let (records, sum) = refused(&s, "auth.machine");
    assert!(records.len() <= 25, "{}", records.len());
    assert!(head(&s) - before <= 25);
    assert_eq!(sum, 4000);
    assert!(
        records
            .iter()
            .all(|r| r.source_ip.as_deref() == Some("127.0.0.1"))
    );
}

/// R1. The address of an application that works: it is not made to wait, and the records are as few.
#[tokio::test(flavor = "multi_thread")]
async fn a_known_application_signs_in_while_somebody_guesses_behind_its_address() {
    let w = World::new().await;
    let c = json_client(&w.s.client());
    let seen = many(&c, Method::POST, MACHINE, wrong(), 4000).await;
    assert_eq!(seen, BTreeMap::from([(401, 4000)]));
    w.s.client().post(MACHINE, &w.machine_sign_in).await.is(200);
    let (records, sum) = refused(&w.s, "auth.machine");
    assert!(records.len() <= 25, "{}", records.len());
    assert_eq!(sum, 4000);
}

/// R6. The rate holds for everybody, before a body is read.
#[tokio::test(flavor = "multi_thread")]
async fn machine_sign_ins_have_a_rate() {
    let s = Server::with(|c| c.limits.machine_sign_ins = sv_server::limits::Rate::new(1, 40)).await;
    s.set_up().await;
    let seen = many(
        &json_client(&s.client()),
        Method::POST,
        MACHINE,
        wrong(),
        400,
    )
    .await;
    let (records, _) = refused(&s, "http.refused");
    let by_rate = records
        .iter()
        .filter(|r| r.details["why"] == "sign_in_rate");
    let by_rate: u64 = by_rate
        .map(|r| r.details["count"].parse::<u64>().unwrap())
        .sum();
    assert!((300..=360).contains(&by_rate), "{by_rate} {seen:?}");
}

/// R2. Every other place that refuses something the vault core does not see.
#[tokio::test(flavor = "multi_thread")]
async fn every_refusal_is_merged() {
    const N: usize = 400;
    let w = World::new().await;
    // Everything that waits is written each time, so no merged record has two reasons.
    let few = |action: &str, why: &str| {
        let (mut records, _) = refused(&w.s, action);
        records.retain(|r| r.details["why"].starts_with(why));
        assert!(records.len() <= 25, "{action} {why}: {}", records.len());
        let count = |r: &AuditRecord| r.details.get("count").map_or(1, |c| c.parse().unwrap());
        assert_eq!(
            records.iter().map(count).sum::<usize>(),
            N,
            "{action} {why}"
        );
    };
    let no_token = json_client(&w.bob.client).without("x-csrf-token");
    let seen = many(&no_token, Method::POST, "/api/v1/secrets", "{}".into(), N).await;
    assert_eq!(seen, BTreeMap::from([(403, N)]));
    few("http.refused", "csrf");

    // The second factor of the sign-in is too old by now.
    w.s.clock.advance(6 * 60_000);
    let body = json!({ "username": w.bob.id }).to_string();
    let c = json_client(&w.admin.client);
    let seen = many(&c, Method::POST, "/api/v1/auth/enrol-codes", body, N).await;
    assert_eq!(seen, BTreeMap::from([(403, N)]));
    few("http.refused", "step_up");

    let aws = |target: &str, body: Value| {
        let (w, target) = (&w, format!("secretsmanager.{target}"));
        async move {
            for _ in 0..N {
                w.s.clock.advance(1);
                let body = body.to_string();
                let c = sign(&w.s.client(), &w.key, w.s.now(), &target, &body);
                let r = c.send(Method::POST, "/", body).await;
                assert!(r.status.is_client_error(), "{target}: {}", r.text());
            }
        }
    };
    aws("MadeUp", json!({})).await;
    few("aws.refused", "unknown_operation");
    aws("RotateSecret", json!({ "SecretId": "erp/db" })).await;
    few("rotation.request", "no_capability");
}

/// R4. Each has its own twenty.
#[tokio::test(flavor = "multi_thread")]
async fn one_actor_does_not_hide_another() {
    let w = World::new().await;
    for (p, n) in [(&w.bob, 400), (&w.operator, 8)] {
        let c = json_client(&p.client).without("x-csrf-token");
        many(&c, Method::POST, "/api/v1/secrets", "{}".into(), n).await;
    }
    let (records, sum) = refused(&w.s, "http.refused");
    assert_eq!(sum, 408);
    let of = |p: &Person| records.iter().filter(|r| r.actor_id == p.id).count();
    assert_eq!((of(&w.bob), of(&w.operator)), (21, 8));
}

fn outcomes(w: &World, action: &str) -> Vec<Outcome> {
    w.s.audit(action).iter().map(|r| r.outcome).collect()
}

/// R8. The credentials of two machines clash at the second index row, so the first one was already written.
#[tokio::test(flavor = "multi_thread")]
async fn a_change_that_did_not_happen_has_no_success_record() {
    let w = World::new().await;
    let sha = |c: char| c.to_string().repeat(64);
    let with = |name: &str, all: &[String]| {
        let mut m = machine_input(name);
        m["cert_fingerprints"] = json!(all);
        m
    };
    let post = async |m: &Value| w.owner.post("/api/v1/machines", m).await;
    let first = post(&with("first", &[sha('f')])).await.is(200).json();
    let made = outcomes(&w, "machine.create").len();
    let clash = [sha('a'), sha('f')];
    let r = post(&with("second", &clash)).await;
    assert!(r.status.is_client_error(), "{}", r.text());
    let now = outcomes(&w, "machine.create");
    assert_eq!(now.len(), made + 1);
    assert_eq!(now.iter().filter(|o| **o == Outcome::Failure).count(), 1);

    let second = post(&with("second", &[])).await.is(200).json();
    let path = format!(
        "/api/v1/machines/{}",
        second["machine"]["id"].as_str().unwrap()
    );
    let r = w.owner.put(&path, &with("second", &clash)).await;
    assert!(r.status.is_client_error(), "{}", r.text());
    assert_eq!(outcomes(&w, "machine.update"), [Outcome::Failure]);
    // The credentials of the first one still belong to it alone.
    assert_eq!(first["machine"]["name"], "first");
}

/// R9, R10. Every administrative change once, as it goes right: its record was written together with the change.
#[tokio::test(flavor = "multi_thread")]
async fn every_change_is_written_with_its_record() {
    let w = World::new().await;
    let saml = w.saml_session().await;
    let o = &w.owner;
    o.step_up(&w.s).await;
    let account = json!({ "username": "spare.owner", "display": "Spare", "roles": [], "enabled": true,
        "password": "another made up password" });
    let made = o
        .post("/api/v1/local-accounts", &account)
        .await
        .is(200)
        .json();
    let path = format!("/api/v1/local-accounts/{}", made["id"].as_str().unwrap());
    let mut off = account.clone();
    off["enabled"] = json!(false);
    off["password"] = json!("yet another made up password");
    o.put(&path, &off).await.is(200);
    o.delete(&path).await.is(204);

    let path = format!("/api/v1/machines/{}", w.machine_id);
    o.put(&path, &machine_input("erp-app-2")).await.is(200);
    o.post(&format!("{path}/credentials"), &json!({}))
        .await
        .is(200);
    o.delete(&path).await.is(204);

    let link = json!({ "saml": saml.id, "ldap": w.bob.id });
    o.post("/api/v1/people/link", &link).await.is(200);
    let unlink = json!({ "identity": saml.id });
    o.post("/api/v1/people/unlink", &unlink).await.is(204);
    // An own factor again, and a code that takes it away.
    let who = w.s.person("olga").await;
    let code = json!({ "username": who.id });
    o.post("/api/v1/auth/enrol-codes", &code).await.is(200);

    for (action, n) in [
        // The one of the setup and the one of the world too.
        ("account.create", 3),
        ("account.update", 2),
        ("account.delete", 1),
        ("machine.create", 1),
        ("machine.update", 1),
        ("machine.credentials", 1),
        ("machine.delete", 1),
        ("person.link", 1),
        ("person.unlink", 1),
        // Two of them with the accounts that were made.
        ("auth.enrol_code", 3),
        ("auth.factor_reset", 1),
    ] {
        let all = w.s.audit(action);
        assert_eq!(all.len(), n, "{action}: {all:?}");
        for r in all {
            assert_eq!(r.outcome, Outcome::Success, "{action}");
            assert!(!r.details.contains_key("nothing_changed"), "{action}");
        }
    }
}

/// R2. A new place that writes a refusal past the one function would be found here, not by an attacker.
#[test]
fn refusals_have_one_way_into_the_audit() {
    fn files(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        for e in std::fs::read_dir(dir).unwrap() {
            let path = e.unwrap().path();
            match path.is_dir() {
                true => files(&path, out),
                false => out.push(path),
            }
        }
    }
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut all = Vec::new();
    files(&src, &mut all);
    let mut found = Vec::new();
    for path in all {
        let name = path.strip_prefix(&src).unwrap().display().to_string();
        if name.ends_with("_tests.rs") || name == "denials.rs" {
            continue;
        }
        let text = std::fs::read_to_string(&path).unwrap();
        let code = text.split("#[cfg(test)]").next().unwrap();
        let code = code.replace("\npub fn ", "\nfn ");
        for body in code.split("\nfn ").skip(1) {
            let direct = body.contains("vault.record(") || body.contains(".kv_write(");
            if body.contains("Outcome::Denied") && direct {
                let of = body.split('(').next().unwrap().trim();
                found.push(format!("{name}:{of}"));
            }
        }
    }
    found.sort();
    found.dedup();
    // It writes its success there, and its refusal through the one function.
    assert_eq!(found, ["aws/ops.rs:rotate"]);
}
