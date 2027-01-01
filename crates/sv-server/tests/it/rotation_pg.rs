//! Rotation against a real PostgreSQL. Run one at a time:
//! `cargo test -p sv-server --test it rotation_pg:: -- --ignored --nocapture --test-threads=1`
use crate::pg_bench::*;
use crate::sql_bench::{Bench, Held, held, password, ran, runs};
use serde_json::{Value, json};
use std::time::Duration;
use sv_core::Context;

const HOUR: i64 = 3_600_000;

async fn view(b: &Bench, id: &str) -> Value {
    let path = format!("/api/v1/secrets/{id}/rotation");
    b.owner.get(&path).await.is(200).json()
}

/// One run that must succeed: the new password signs in, the old one does not.
async fn changed(b: &Bench, id: &str) -> (Held, Duration) {
    let before = held(&b.s, id);
    let run = b.rotate(id).await;
    assert!(run.success, "{}", run.line);
    let now = held(&b.s, id);
    assert_ne!(before.password, now.password);
    assert!(now.pending.is_none());
    assert!(accepts(&now.username, &now.password), "new signs in");
    assert!(!accepts(&now.username, &before.password), "old is refused");
    (now, run.took)
}

#[tokio::test]
#[ignore = "needs the PostgreSQL container, see docs/rotation.md"]
async fn check_trial_and_rotate() {
    let number = version();
    let (b, check) = new().await;
    println!("RESULT pg.check server_version_num={number} check={check}");
    let id = rotating(&b, "app_one", None).await;
    let first = held(&b.s, &id);
    assert!(accepts("app_one", &first.password));
    let (_, took) = changed(&b, &id).await;
    let (_, again) = changed(&b, &id).await;
    assert!(!accepts("app_one", &first.password), "two rounds old");
    println!(
        "RESULT pg.single server_version_num={number} trial=ready new=accepted old=refused run_ms={},{}",
        took.as_millis(),
        again.as_millis()
    );
}

#[tokio::test]
#[ignore = "needs the PostgreSQL container, see docs/rotation.md"]
async fn two_accounts_in_turn() {
    let (mut b, _) = new().await;
    let two = rotating(&b, "app_two_a", Some("app_two_b")).await;
    let start = held(&b.s, &two);
    let run1 = b.rotate(&two).await;
    assert!(run1.success, "{}", run1.line);
    let turn1 = held(&b.s, &two);
    assert_eq!(turn1.username, "app_two_b");
    assert!(accepts("app_two_b", &turn1.password));
    assert!(accepts("app_two_a", &start.password), "old still good");

    let early = b.rotate(&two).await;
    assert!(
        !early.success && early.line.contains("too_recent"),
        "{}",
        early.line
    );
    assert!(accepts("app_two_a", &start.password), "old still good");

    b.s.clock.advance(13 * HOUR);
    b.sign_in_again().await;
    let run2 = b.rotate(&two).await;
    assert!(run2.success, "{}", run2.line);
    let turn2 = held(&b.s, &two);
    assert_eq!(turn2.username, "app_two_a");
    assert!(accepts("app_two_a", &turn2.password));
    assert!(!accepts("app_two_a", &start.password), "two rounds old");
    assert!(accepts("app_two_b", &turn1.password), "one round old");
    println!(
        "RESULT pg.alternating new=accepted old=accepted_until_next_round second_within_12h=too_recent run_ms={},{}",
        run1.took.as_millis(),
        run2.took.as_millis()
    );

    // Two at once: while the server still holds the change, no second run of the same secret.
    let one = rotating(&b, "app_one", None).await;
    let hold = Hold::new("app_one", 4);
    let before = runs(&b.s);
    b.ask(&one).await;
    let path = format!("/api/v1/secrets/{one}/rotate");
    let again = b.owner.post(&path, &json!({})).await;
    again.fails(409, "rotation_running");
    let run = ran(&b.s, before).await;
    hold.end();
    assert!(run.success, "{}", run.line);
    assert!(accepts("app_one", &held(&b.s, &one).password));
    println!("RESULT pg.two_at_once second=409_rotation_running runs=1");
}

/// The network is lost after the statement was sent: both values may be live.
#[tokio::test]
#[ignore = "needs the PostgreSQL container, see docs/rotation.md"]
async fn network_lost() {
    let (b, _) = new().await;
    let id = rotating(&b, "app_one", None).await;
    let first = held(&b.s, &id);

    // No connection before the statement: nothing is asked of the server.
    b.proxy.cut();
    let run = b.rotate(&id).await;
    b.proxy.restore();
    assert!(
        !run.success && run.line.contains("unreachable"),
        "{}",
        run.line
    );
    assert!(accepts("app_one", &first.password));
    println!("RESULT pg.unreachable success=false old=accepted problem=unreachable");

    let hold = Hold::new("app_one", 8);
    let before = runs(&b.s);
    b.ask(&id).await;
    change_is_under_way().await;
    b.proxy.cut();
    let run = ran(&b.s, before).await;
    assert!(!run.success, "{}", run.line);
    println!("RESULT pg.lost.run {}", run.line);
    // The hold ends, and the server commits what it was asked for.
    hold.end();
    tokio::time::sleep(Duration::from_secs(3)).await;
    let now = held(&b.s, &id);
    let current = accepts(&now.username, &now.password);
    let pending = now.pending.as_ref().is_some_and(|(u, p)| accepts(u, p));
    let shown = view(&b, &id).await;
    println!(
        "RESULT pg.lost current_accepted={current} pending_kept={} pending_accepted={pending} shown={}",
        now.pending.is_some(),
        shown["summary"]
    );
    assert!(now.pending.is_some(), "the new value is kept");
    assert!(current || pending, "the password in use is lost");
    assert!(
        shown["summary"]["last_error"].is_string(),
        "no warning: {shown}"
    );

    b.proxy.restore();
    let run = b.rotate(&id).await;
    assert!(run.success, "{}", run.line);
    let after = held(&b.s, &id);
    assert!(after.pending.is_none());
    assert!(accepts("app_one", &after.password));
    assert!(!accepts("app_one", &first.password));
    assert!(view(&b, &id).await["summary"]["last_error"].is_null());
    println!("RESULT pg.lost.retry success=true new=accepted old=refused");
}

/// Another certificate than the confirmed one: no sign-in message.
#[tokio::test]
#[ignore = "needs both PostgreSQL containers, see docs/rotation.md"]
async fn wrong_certificate() {
    let other = port_of(OTHER);
    let (b, _) = new().await;
    let id = rotating(&b, "app_one", None).await;
    let first = held(&b.s, &id);
    // The other server knows the same roles: only its certificate stands in the way.
    let ctx = Context::system("test");
    let read =
        b.s.app()
            .vault
            .list_secrets(&ctx, &sv_core::SecretFilter::default(), None, 100);
    let admin = read
        .unwrap()
        .items
        .into_iter()
        .find(|x| x.name == "sql/admin");
    let admin = held(&b.s, &admin.unwrap().id);
    make_role(OTHER, ADMIN, &admin.password, "CREATEROLE");
    make_role(OTHER, "app_one", &first.password, "");
    manages(OTHER, "app_one");
    let kept = "SELECT rolpassword FROM pg_authid WHERE rolname = 'app_one';";
    let verifier = pg_on(OTHER, kept);
    let signed_in = |name: &str| log_of(name).matches("application_name=SR Vault").count();
    let (here, there) = (signed_in(&server()), signed_in(OTHER));
    assert!(here > 0, "log_connections is off");

    b.proxy.point_at(other);
    let run = b.rotate(&id).await;
    assert!(!run.success, "{}", run.line);
    println!("RESULT pg.certificate.run {}", run.line);
    assert_eq!(pg_on(OTHER, kept), verifier, "the other server was changed");
    assert_eq!(
        signed_in(OTHER),
        there,
        "a sign-in reached the other server"
    );
    assert!(accepts("app_one", &first.password), "untouched");
    b.owner.step_up(&b.s).await;
    let path = format!("/api/v1/services/{}/probe", b.service);
    let seen = b.owner.post(&path, &json!({})).await.is(200).json();
    assert_eq!(seen[0]["changed"], true, "{seen}");
    println!("RESULT pg.certificate probe_changed=true other_sign_ins=0 other_unchanged=true");

    b.proxy.point_at(port_of(&server()));
    changed(&b, &id).await;
    println!("RESULT pg.certificate.retry success=true new=accepted old=refused");
}

/// A run that the server must not see a change of.
async fn refused(b: &Bench, id: &str, login: &str, password: &str, what: &str) {
    let run = b.rotate(id).await;
    assert!(!run.success, "{what}: {}", run.line);
    assert!(accepts(login, password), "{what}: untouched");
    let shown = view(b, id).await;
    assert!(
        shown["summary"]["last_error"].is_string(),
        "no warning: {shown}"
    );
    println!("RESULT pg.refused.{what} untouched=true {}", run.line);
}

#[tokio::test]
#[ignore = "needs the PostgreSQL container, see docs/rotation.md"]
async fn right_missing_and_protected_accounts() {
    let (b, _) = new().await;
    assert!(version() >= 160_000, "the ADMIN option counts from 16 on");
    let id = rotating(&b, "app_one", None).await;
    let first = held(&b.s, &id);

    pg(&format!("REVOKE app_one FROM {ADMIN};"));
    refused(&b, &id, "app_one", &first.password, "no_admin_option").await;
    manages(&server(), "app_one");
    pg(&format!("ALTER ROLE {ADMIN} NOCREATEROLE;"));
    refused(&b, &id, "app_one", &first.password, "no_createrole").await;
    pg(&format!("ALTER ROLE {ADMIN} CREATEROLE;"));

    // Made a superuser after it was attached.
    pg("ALTER ROLE app_one SUPERUSER;");
    refused(&b, &id, "app_one", &first.password, "superuser").await;
    pg("ALTER ROLE app_one NOSUPERUSER;");
    pg("GRANT pg_execute_server_program TO app_one;");
    refused(&b, &id, "app_one", &first.password, "runs_programs").await;
    pg("REVOKE pg_execute_server_program FROM app_one;");
    changed(&b, &id).await;
    println!("RESULT pg.refused.retry success=true new=accepted old=refused");
}

/// A role whose name has quotes, a semicolon, a comment mark and letters beyond ASCII.
#[tokio::test]
#[ignore = "needs the PostgreSQL container, see docs/rotation.md"]
async fn a_strange_name() {
    const NAME: &str = "Odd \"x\"; DROP ROLE sv_rot_trial; -- ' \\ quỳnh";
    let (b, _) = new().await;
    let id = rotating(&b, NAME, None).await;
    let (now, _) = changed(&b, &id).await;
    assert_eq!(now.username, NAME);
    let there = format!("SELECT count(*) FROM pg_roles WHERE rolname = '{TRIAL}';");
    assert_eq!(pg(&there), "1", "the name left its quotes");
    println!("RESULT pg.strange_name new=accepted old=refused other_roles=unchanged");
}

#[tokio::test]
#[ignore = "needs the PostgreSQL container, see docs/rotation.md"]
async fn no_password_in_the_server_log() {
    assert_eq!(
        pg("SHOW log_statement;"),
        "all",
        "the test would say nothing"
    );
    let (b, check) = new().await;
    let id = rotating(&b, "app_one", None).await;
    let first = held(&b.s, &id).password;
    let second = changed(&b, &id).await.0.password;
    let ctx = Context::system("test");
    let read =
        b.s.app()
            .vault
            .list_secrets(&ctx, &sv_core::SecretFilter::default(), None, 100);
    let mut passwords = vec![first, second];
    for item in read.unwrap().items {
        passwords.push(held(&b.s, &item.id).password);
    }
    // A change that the server itself refuses, so that its error log carries the statement.
    let hold = Hold::new("app_one", 30);
    let before = runs(&b.s);
    b.ask(&id).await;
    change_is_under_way().await;
    pg("SELECT pg_cancel_backend(pid) FROM pg_stat_activity \
        WHERE wait_event_type = 'Lock' AND query LIKE 'ALTER ROLE % PASSWORD %';");
    let run = ran(&b.s, before).await;
    assert!(!run.success, "{}", run.line);
    hold.end();
    let after = held(&b.s, &id);
    passwords.push(after.password.clone());
    passwords.extend(after.pending.map(|(_, p)| p));

    let log = log_of(&server());
    assert!(
        log.contains("ALTER ROLE \"app_one\" PASSWORD 'SCRAM-SHA-256$4096:"),
        "the statement of the vault is not in the log"
    );
    assert!(log.contains("canceling statement due to user request"));
    let said = format!("{check}{}", run.line);
    for (i, one) in passwords.iter().enumerate() {
        assert!(
            !log.contains(one),
            "password {i} is in the log of the server"
        );
        assert!(!said.contains(one), "password {i} is in an answer");
    }
    // The control of the search: a password sent as it is would have been found.
    let probe = password();
    pg(&format!("SELECT '{probe}';"));
    assert!(log_of(&server()).contains(&probe));
    println!(
        "RESULT pg.log log_statement=all passwords_searched={} found=0 verifier_statement=found",
        passwords.len()
    );
}
