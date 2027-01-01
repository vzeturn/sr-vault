//! The evidence file of a period. Case V10 of docs/tests/sv-server.md.
use crate::samples::World;
use crate::support::Reply;
use aws_lc_rs::{digest, signature};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::process::Command;
use sv_core::{AuditEvent, Context};
use sv_types::{Outcome, SystemRole};

const EVIDENCE: &str = "/api/v1/evidence";
const DAY: i64 = 86_400_000;
const TABLES: [&str; 14] = [
    "access_reviews.csv",
    "backups.csv",
    "chain_checks.csv",
    "changes.csv",
    "controls.csv",
    "drills.csv",
    "grant_changes.csv",
    "people_roles.csv",
    "refusals.csv",
    "rotations.csv",
    "rotations_overdue.csv",
    "separation.csv",
    "sign_in_rules.csv",
    "upgrades.csv",
];

fn period(w: &World, from: i64, to: i64) -> Value {
    json!({ "from": w.s.now() + from * DAY, "to": w.s.now() + to * DAY })
}

fn record(w: &World, event: AuditEvent) {
    let ctx = Context::system("test");
    w.s.app().vault.record(&ctx, event).unwrap();
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(text: &str) -> Vec<u8> {
    let pairs = (0..text.len()).step_by(2);
    pairs
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

/// The files of the tar, as the tar of the system reads it.
pub fn open(reply: &Reply) -> BTreeMap<String, String> {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("evidence.tar");
    std::fs::write(&file, &reply.body).unwrap();
    let out = dir.path().join("out");
    std::fs::create_dir(&out).unwrap();
    let done = Command::new("tar")
        .arg("-xf")
        .arg(&file)
        .arg("-C")
        .arg(&out)
        .status()
        .unwrap();
    assert!(done.success());
    let mut folders = std::fs::read_dir(&out).unwrap();
    let folder = folders.next().unwrap().unwrap().path();
    assert!(folders.next().is_none());
    std::fs::read_dir(folder)
        .unwrap()
        .map(|f| {
            let f = f.unwrap();
            let name = f.file_name().into_string().unwrap();
            (name, std::fs::read_to_string(f.path()).unwrap())
        })
        .collect()
}

#[tokio::test]
async fn only_owners_and_auditors_with_a_second_factor_make_the_evidence() {
    let w = World::new().await;
    // Later than the second factor of the sign-in counts for.
    w.s.clock.advance(6 * 60_000);
    let asked = period(&w, -30, 0);
    w.owner
        .post(EVIDENCE, &asked)
        .await
        .fails(403, "step_up_required");
    w.admin.step_up(&w.s).await;
    w.admin.post(EVIDENCE, &asked).await.fails(403, "forbidden");
    w.bob.step_up(&w.s).await;
    w.bob.post(EVIDENCE, &asked).await.fails(403, "forbidden");
    let anonymous = w.s.client().post(EVIDENCE, &asked).await;
    assert!(anonymous.status == 401 || anonymous.status == 403);

    w.owner.step_up(&w.s).await;
    let machine = json!({ "name": "builder", "allowed_cidrs": ["127.0.0.0/8"],
        "cert_fingerprints": [], "token_ttl_secs": 3600, "enabled": true });
    let made = w
        .owner
        .post("/api/v1/machines", &machine)
        .await
        .is(200)
        .json();
    let login = w.s.client();
    let token = login
        .post("/api/v1/auth/machine", &made["credentials"])
        .await
        .is(200)
        .json();
    let bearer = format!("Bearer {}", token["token"].as_str().unwrap());
    let client = w.s.client().with("authorization", &bearer);
    // The token is a live one for a program, and is no session of a person.
    let read = client.get("/api/v1/app/secrets/erp/db").await;
    assert_ne!(read.status, 401);
    client
        .post(EVIDENCE, &asked)
        .await
        .fails(401, "unauthenticated");

    w.s.give_role(&w.bob, SystemRole::Auditor);
    w.bob.step_up(&w.s).await;
    w.bob.post(EVIDENCE, &asked).await.is(200);
}

#[tokio::test]
async fn a_period_that_cannot_be_is_refused() {
    let w = World::new().await;
    w.owner.step_up(&w.s).await;
    for (from, to) in [(2, 3), (-10, 3), (0, -1), (-401, 0)] {
        let asked = period(&w, from, to);
        w.owner.post(EVIDENCE, &asked).await.fails(400, "invalid");
    }
    w.owner
        .post(EVIDENCE, &json!({}))
        .await
        .fails(400, "invalid");
    w.owner.post(EVIDENCE, &period(&w, -400, 0)).await.is(200);
}

#[tokio::test]
async fn the_file_opens_with_tar_and_its_list_and_signature_are_right() {
    let w = World::new().await;
    w.owner.step_up(&w.s).await;
    let review = json!({ "title": "=1+1", "days": 14 });
    w.owner.post("/api/v1/reviews", &review).await.is(200);
    let event = AuditEvent::new("collection.create", Outcome::Success)
        .target("planted", Some("@SUM(1)"))
        .reason(Some("+cmd|calc"));
    record(&w, event);
    let secret = sv_types::SecretInput {
        name: "erp/evidence".into(),
        kind: sv_types::SecretKind::Login,
        sensitivity: sv_types::Sensitivity::Normal,
        description: String::new(),
        tags: Default::default(),
        expires_at: None,
        require_reason: false,
        require_approval: false,
        values: Some([("password".to_owned(), "made-up-value".to_owned())].into()),
    };
    let ctx = Context::system("test");
    let vault = &w.s.app().vault;
    vault.create_secret(&ctx, secret, None).unwrap();

    let reply = w.owner.post(EVIDENCE, &period(&w, -30, 0)).await;
    let reply = reply.is(200);
    assert_eq!(reply.header("content-type"), "application/x-tar");
    let files = open(&reply);
    let mut expected: Vec<&str> = TABLES.to_vec();
    expected.extend(["index.html", "SHA256SUMS", "SHA256SUMS.sig"]);
    expected.sort_unstable();
    let mut names: Vec<&str> = files.keys().map(String::as_str).collect();
    names.sort_unstable();
    assert_eq!(names, expected);

    let sha = |text: &str| hex(digest::digest(&digest::SHA256, text.as_bytes()).as_ref());
    let sums = &files["SHA256SUMS"];
    assert_eq!(sums.lines().count(), TABLES.len() + 1);
    for line in sums.lines() {
        let (sum, name) = line.split_once("  ").unwrap();
        assert_eq!(sum, sha(&files[name]), "{name}");
    }
    let signed: BTreeMap<&str, &str> = files["SHA256SUMS.sig"]
        .lines()
        .map(|l| l.split_once(' ').unwrap())
        .collect();
    assert_eq!(
        signed["public_key"],
        w.s.app().vault.audit_public_key().unwrap()
    );
    let message = format!("sv/v1/audit/evidence{}", sha(sums));
    assert_eq!(signed["message"], message);
    let key = unhex(signed["public_key"]);
    signature::UnparsedPublicKey::new(&signature::ED25519, key)
        .verify(message.as_bytes(), &unhex(signed["signature"]))
        .unwrap();

    assert!(files["access_reviews.csv"].contains("\"'=1+1\""));
    assert!(files["changes.csv"].contains("\"'@SUM(1)\""));
    assert!(files["changes.csv"].contains("\"'+cmd|calc\""));
    for (name, text) in &files {
        assert!(!text.contains("made-up-value"), "{name}");
        assert!(!text.contains(crate::support::PASSWORD), "{name}");
        for start in ["\"=", "\"+", "\"-", "\"@"] {
            let first = format!("\n{start}");
            let later = format!(",{start}");
            assert!(!text.contains(&first) && !text.contains(&later), "{name}");
        }
        for claim in ["certified", "compliant", "sox ready", "fips validated"] {
            assert!(!text.to_lowercase().contains(claim), "{name}");
        }
    }
    assert!(files["index.html"].contains("no statement of conformity"));
    // The vault is younger than the period: the file says so.
    assert!(files["index.html"].contains("This file shows nothing of the time before it."));
    // A table without data says so in words, what the vault does not know is said too.
    let none = "There is no data for this period.";
    assert!(files["drills.csv"].contains(none));
    assert!(files["upgrades.csv"].contains("does not record upgrades"));
    assert!(files["people_roles.csv"].contains("at a past date"));
    let all =
        w.s.app()
            .vault
            .audit_since(&Context::system("test"), 0, 10_000);
    let made = all
        .unwrap()
        .into_iter()
        .rfind(|r| r.action == "audit.evidence");
    let made = made.unwrap();
    assert_eq!(made.details["sha256"], sha(sums));

    let vi = w.owner.client.with("accept-language", "vi");
    let reply = vi.post(EVIDENCE, &period(&w, -30, 0)).await.is(200);
    assert!(open(&reply)["index.html"].contains("không phải chứng chỉ"));
}

#[tokio::test]
async fn one_file_at_a_time() {
    let w = World::new().await;
    w.owner.step_up(&w.s).await;
    let asked = period(&w, -30, 0);
    let held = sv_server::evidence::turn(w.s.app()).unwrap();
    w.owner.post(EVIDENCE, &asked).await.fails(409, "conflict");
    drop(held);
    w.owner.post(EVIDENCE, &asked).await.is(200);
    assert!(sv_server::evidence::turn(w.s.app()).is_some());
}

#[tokio::test]
async fn a_file_over_the_limit_is_refused_with_a_sentence() {
    let w = World::with(|c| c.temp_bytes = 1 << 20).await;
    w.owner.step_up(&w.s).await;
    for _ in 0..300 {
        let event = AuditEvent::new("collection.create", Outcome::Success);
        record(&w, event.detail("note", "x".repeat(1024)));
    }
    let reply = w.owner.post(EVIDENCE, &period(&w, -30, 0)).await;
    assert!(reply.text().contains("Choose a shorter period."));
    reply.fails(400, "invalid");
    assert!(sv_server::evidence::turn(w.s.app()).is_some());
}
