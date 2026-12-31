//! Rotation against a real SQL Server. Run one at a time:
//! `cargo test -p sv-server --test it rotation_sql -- --ignored --nocapture --test-threads=1`
use crate::sql_bench::*;
use crate::support::{Server, config, hooks};
use serde_json::{Value, json};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};
use sv_auth::clock::ManualClock;
use sv_core::Context;
use sv_server::services::work;

const DAY: i64 = 86_400_000;
const HOUR: i64 = 3_600_000;

async fn view(b: &Bench, id: &str) -> Value {
    let path = format!("/api/v1/secrets/{id}/rotation");
    b.owner.get(&path).await.is(200).json()
}

/// Looks for due work, as the runner does every minute, and counts the runs it started.
async fn look(s: &Server) -> usize {
    let before = runs(s);
    let app = Arc::clone(s.app());
    let looked = tokio::task::spawn_blocking(move || work::look(&app).is_ok()).await;
    assert!(looked.unwrap());
    tokio::time::sleep(Duration::from_secs(8)).await;
    runs(s) - before
}

async fn unseal(s: &Server, shares: &[String]) {
    let r = s.shares("/api/v1/unseal", &shares[..3]).await;
    assert_eq!(r.json()["sealed"], false);
}

/// (a) By hand, both strategies.
#[tokio::test]
#[ignore = "needs the SQL Server container, see docs/rotation.md"]
async fn rotate_now() {
    let mut b = Bench::new().await;
    let one = b.rotating("app_one", None, Value::Null).await;
    let first = held(&b.s, &one);
    assert!(accepts("app_one", &first.password));
    let run = b.rotate(&one).await;
    assert!(run.success, "{}", run.line);
    let second = held(&b.s, &one);
    assert_ne!(first.password, second.password);
    assert!(accepts("app_one", &second.password), "new signs in");
    assert!(!accepts("app_one", &first.password), "old is refused");
    println!(
        "RESULT a.single new=accepted old=refused run_ms={}",
        run.took.as_millis()
    );

    let two = b
        .rotating("app_two_a", Some("app_two_b"), Value::Null)
        .await;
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
        "RESULT a.alternating new=accepted old=accepted_until_next_round second_within_12h=too_recent run_ms={},{}",
        run1.took.as_millis(),
        run2.took.as_millis()
    );

    // Two at once: while the server still holds the change, neither a person nor the runner starts
    // a second run of the same secret.
    slow_changes(3);
    let before = runs(&b.s);
    b.ask(&one).await;
    let path = format!("/api/v1/secrets/{one}/rotate");
    let again = b.owner.post(&path, &json!({})).await;
    again.fails(409, "rotation_running");
    assert_eq!(look(&b.s).await, 1, "only the run that was asked for");
    let run = ran(&b.s, before).await;
    clear_triggers();
    assert!(run.success, "{}", run.line);
    assert!(accepts("app_one", &held(&b.s, &one).password));
    println!("RESULT a.two_at_once second=409_rotation_running runs=1");
}

/// (b) On time, once, inside the allowed hours, also after a restart.
#[tokio::test]
#[ignore = "needs the SQL Server container, see docs/rotation.md"]
async fn by_schedule() {
    let mut b = Bench::new().await;
    let id = b.rotating("app_one", None, Value::Null).await;
    let first = held(&b.s, &id);
    assert_eq!(look(&b.s).await, 0, "not due yet");

    b.s.clock.advance(31 * DAY);
    let started = look(&b.s).await;
    assert_eq!(started, 1, "due: {}", first.summary);
    assert_eq!(look(&b.s).await, 0, "once");
    let second = held(&b.s, &id);
    assert_ne!(first.password, second.password);
    assert!(accepts("app_one", &second.password));
    assert!(!accepts("app_one", &first.password));
    println!("RESULT b.due runs=1 again=0");

    // Allowed hours that begin in two hours: the missed time waits for them.
    b.sign_in_again().await;
    b.s.clock.advance(31 * DAY);
    b.sign_in_again().await;
    let hour = ((b.s.now() / HOUR) % 24) as u8;
    let window = json!([(hour + 2) % 24, 1]);
    let config = json!({"driver": "mssql", "strategy": "single_user", "target_id": "",
        "interval_days": 1, "window": window, "password_length": 32, "after_reveal": false});
    let path = format!("/api/v1/secrets/{id}/rotation");
    b.owner.put(&path, &config).await.is(200);
    b.s.clock.advance(3 * DAY);
    let hour_now = ((b.s.now() / HOUR) % 24) as u8;
    assert_eq!(hour_now, hour);
    assert_eq!(look(&b.s).await, 0, "outside the hours");
    b.s.clock.advance(2 * HOUR);
    assert_eq!(look(&b.s).await, 1, "inside the hours");
    assert_eq!(look(&b.s).await, 0, "the missed times are not repeated");
    let third = held(&b.s, &id);
    assert!(accepts("app_one", &third.password));
    println!("RESULT b.window outside=0 inside=1 again=0");

    let Bench { s, shares, .. } = b;
    s.clock.advance(3 * DAY);
    let s = s.again_with(|_| {}, |h| h.local_services = true).await;
    unseal(&s, &shares).await;
    assert_eq!(look(&s).await, 1, "missed while stopped");
    assert_eq!(look(&s).await, 0);
    let fourth = held(&s, &id);
    assert_ne!(third.password, fourth.password);
    assert!(accepts("app_one", &fourth.password));
    println!("RESULT b.restart runs=1 again=0");
}

/// What must be true after any fault.
async fn after_fault(b: &Bench, id: &str, name: &str) -> Held {
    let now = held(&b.s, id);
    assert!(now.usable(), "the password in use is lost");
    let in_use = accepts(&now.username, &now.password);
    let pending = now.pending.as_ref().is_some_and(|(u, p)| accepts(u, p));
    let shown = view(b, id).await;
    println!(
        "RESULT {name} current_accepted={in_use} pending_kept={} pending_accepted={pending} shown={}",
        now.pending.is_some(),
        shown["summary"]
    );
    assert!(
        shown["summary"]["last_error"].is_string(),
        "no warning: {shown}"
    );
    now
}

async fn recovered(b: &Bench, id: &str, before: &str, name: &str) {
    let run = b.rotate(id).await;
    assert!(run.success, "{}", run.line);
    let now = held(&b.s, id);
    assert!(accepts(&now.username, &now.password));
    assert!(now.pending.is_none());
    assert!(!accepts(&now.username, before));
    assert!(view(b, id).await["summary"]["last_error"].is_null());
    println!(
        "RESULT {name}.retry success=true new=accepted old=refused run_ms={}",
        run.took.as_millis()
    );
}

/// (c) The network is lost while the server holds the change.
#[tokio::test]
#[ignore = "needs the SQL Server container, see docs/rotation.md"]
async fn network_lost() {
    let b = Bench::new().await;
    let id = b.rotating("app_one", None, Value::Null).await;
    let first = held(&b.s, &id);
    slow_changes(8);
    let before = runs(&b.s);
    b.ask(&id).await;
    change_is_under_way().await;
    b.proxy.cut();
    let run = ran(&b.s, before).await;
    assert!(!run.success, "{}", run.line);
    println!("RESULT c.run {}", run.line);
    // A change that was under way has committed or not by now.
    tokio::time::sleep(Duration::from_secs(10)).await;
    after_fault(&b, &id, "c").await;
    b.proxy.restore();
    clear_triggers();
    recovered(&b, &id, &first.password, "c").await;
}

#[derive(serde::Serialize, serde::Deserialize)]
struct Plan {
    data: std::path::PathBuf,
    now: i64,
    secret: String,
    shares: Vec<String>,
}

/// The vault of `vault_killed`, in its own process. Does nothing without a plan.
#[tokio::test]
#[ignore = "started by vault_killed"]
async fn vault_to_be_killed() {
    let Ok(path) = std::env::var("SV_ROT_PLAN") else {
        return;
    };
    let plan: Plan = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let mut c = config(&dir);
    c.data_dir = plan.data;
    let clock = Arc::new(ManualClock::new(plan.now));
    let mut h = hooks(&clock);
    h.local_services = true;
    let running = sv_server::start(c, h).await.unwrap();
    let s = Server {
        running,
        clock,
        dir,
    };
    unseal(&s, &plan.shares).await;
    let ctx = Context::system("test");
    assert!(work::start(s.app(), &ctx, &plan.secret).is_ok());
    tokio::time::sleep(Duration::from_secs(120)).await;
}

/// (d) The vault process is killed while the server holds the change, and started again.
#[tokio::test]
#[ignore = "needs the SQL Server container, see docs/rotation.md"]
async fn vault_killed() {
    let b = Bench::new().await;
    let id = b.rotating("app_one", None, Value::Null).await;
    let first = held(&b.s, &id);
    slow_changes(8);
    let Bench {
        s,
        owner,
        shares,
        proxy,
        service,
    } = b;
    let plan_dir = tempfile::tempdir().unwrap();
    let plan_file = plan_dir.path().join("plan.json");
    let now = s.now();
    let plan = Plan {
        data: s.running.app.config.data_dir.clone(),
        now,
        secret: id.clone(),
        shares: shares.clone(),
    };
    std::fs::write(&plan_file, serde_json::to_vec(&plan).unwrap()).unwrap();
    let kill_in_the_middle = |_: &std::path::Path| {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["rotation_sql::vault_to_be_killed", "--exact", "--ignored"])
            .env("SV_ROT_PLAN", &plan_file)
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let start = Instant::now();
        let held = "SELECT COUNT(*) FROM sys.dm_exec_requests WHERE wait_type = 'WAITFOR' AND session_id > 50";
        while sql(held).trim() == "0" {
            assert!(start.elapsed() < Duration::from_secs(90), "no change");
            assert!(child.try_wait().unwrap().is_none(), "the vault ended");
            std::thread::sleep(Duration::from_millis(100));
        }
        // SIGKILL: nothing is written any more.
        child.kill().unwrap();
        child.wait().unwrap();
    };
    let s = s
        .again_with(kill_in_the_middle, |h| h.local_services = true)
        .await;
    unseal(&s, &shares).await;
    tokio::time::sleep(Duration::from_secs(10)).await;
    let mut b = Bench {
        s,
        owner,
        shares,
        proxy,
        service,
    };
    b.sign_in_again().await;
    assert!(!b.s.audit("rotation.request").is_empty());
    assert_eq!(runs(&b.s), 1, "the stopped run is said once");
    let said = serde_json::to_string(&b.s.audit("rotation.run")[0]).unwrap();
    assert!(said.contains("interrupted"), "{said}");
    println!("RESULT d.audit {said}");
    after_fault(&b, &id, "d").await;
    clear_triggers();

    // Nobody asks: the runner finishes it.
    b.s.clock.advance(HOUR);
    look(&b.s).await;
    let start = Instant::now();
    while runs(&b.s) < 2 {
        assert!(start.elapsed() < Duration::from_secs(150), "not resumed");
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    let now = held(&b.s, &id);
    assert!(accepts("app_one", &now.password) && now.pending.is_none());
    assert!(!accepts("app_one", &first.password));
    b.sign_in_again().await;
    assert!(view(&b, &id).await["summary"]["last_error"].is_null());
    println!("RESULT d.resume by_runner=true new=accepted old=refused");
}

/// (e) The server refuses: no right, and a statement that is rolled back.
#[tokio::test]
#[ignore = "needs the SQL Server container, see docs/rotation.md"]
async fn server_refuses() {
    let b = Bench::new().await;
    let id = b.rotating("app_one", None, Value::Null).await;
    let first = held(&b.s, &id);

    sql(&format!("REVOKE ALTER ANY LOGIN FROM {ADMIN}"));
    let run = b.rotate(&id).await;
    assert!(!run.success, "{}", run.line);
    println!("RESULT e.no_right {}", run.line);
    after_fault(&b, &id, "e.no_right").await;
    assert!(accepts("app_one", &first.password), "untouched");
    sql(&format!("GRANT ALTER ANY LOGIN TO {ADMIN}"));

    sql("CREATE TRIGGER sv_rot_refuse ON ALL SERVER FOR ALTER_LOGIN AS ROLLBACK");
    let run = b.rotate(&id).await;
    assert!(!run.success, "{}", run.line);
    println!("RESULT e.rolled_back {}", run.line);
    after_fault(&b, &id, "e.rolled_back").await;
    assert!(accepts("app_one", &first.password), "untouched");
    clear_triggers();
    recovered(&b, &id, &first.password, "e").await;
}

/// (f) Another certificate than the confirmed one: nothing is sent.
#[tokio::test]
#[ignore = "needs both SQL Server containers, see docs/rotation.md"]
async fn wrong_certificate() {
    let other = port_of(OTHER);
    let b = Bench::new().await;
    let id = b.rotating("app_one", None, Value::Null).await;
    let first = held(&b.s, &id);
    // The other server knows the same logins: only its certificate stands in the way.
    let ctx = Context::system("test");
    let read =
        b.s.app()
            .vault
            .list_secrets(&ctx, &sv_core::SecretFilter::default(), None, 100);
    let admin_id = read.unwrap().items.into_iter();
    let admin_id = admin_id.into_iter().find(|x| x.name == "sql/admin");
    let admin = held(&b.s, &admin_id.unwrap().id);
    for (name, password) in [(ADMIN, &admin.password), ("app_one", &first.password)] {
        sql_on(
            OTHER,
            &format!(
                "IF SUSER_ID('{name}') IS NOT NULL DROP LOGIN [{name}]\nCREATE LOGIN [{name}] WITH PASSWORD = '{password}'"
            ),
        );
    }
    sql_on(
        OTHER,
        &format!("GRANT ALTER ANY LOGIN TO {ADMIN}\nGRANT VIEW SERVER STATE TO {ADMIN}"),
    );
    let hash =
        "SELECT CONVERT(varchar(200), password_hash, 1) FROM sys.sql_logins WHERE name = 'app_one'";
    let kept = sql_on(OTHER, hash);

    b.proxy.point_at(other);
    let run = b.rotate(&id).await;
    assert!(!run.success, "{}", run.line);
    println!("RESULT f.run {}", run.line);
    after_fault(&b, &id, "f").await;
    assert_eq!(
        sql_on(OTHER, hash),
        kept,
        "the other server was not changed"
    );
    assert!(accepts("app_one", &first.password), "untouched");
    b.owner.step_up(&b.s).await;
    let path = format!("/api/v1/services/{}/probe", b.service);
    let seen = b.owner.post(&path, &json!({})).await.is(200).json();
    assert_eq!(seen[0]["changed"], true, "{seen}");
    println!("RESULT f.probe changed=true other_server_unchanged=true");

    b.proxy.point_at(port_of(SQL));
    recovered(&b, &id, &first.password, "f").await;
}

/// A client that reads the secret from the vault before every connection.
#[derive(Default)]
struct Client {
    tries: u32,
    errors: u32,
}
impl Client {
    async fn connect(&mut self, b: &Bench, id: &str) {
        let path = format!("/api/v1/secrets/{id}/reveal");
        let body = json!({"fields": ["username", "password"], "reason": null, "version": null});
        let read = b.owner.post(&path, &body).await.is(200).json();
        let field = |f: &str| read["values"][f].as_str().unwrap().to_owned();
        let (user, password) = (field("username"), field("password"));
        let taken = tokio::task::spawn_blocking(move || accepts(&user, &password)).await;
        self.tries += 1;
        self.errors += u32::from(!taken.unwrap());
    }
}

async fn two_rotations(b: &mut Bench, id: &str) -> Client {
    let mut client = Client::default();
    for round in 0..2 {
        if round == 1 {
            b.s.clock.advance(13 * HOUR);
            b.sign_in_again().await;
        }
        for _ in 0..5 {
            client.connect(b, id).await;
        }
        let before = runs(&b.s);
        b.ask(id).await;
        while runs(&b.s) == before {
            client.connect(b, id).await;
        }
        let run = ran(&b.s, before).await;
        assert!(run.success, "{}", run.line);
        for _ in 0..5 {
            client.connect(b, id).await;
        }
    }
    client
}

/// (g) Connection errors of a client while two rotations run: with the server as it is, and with
/// each change held for three seconds, so that the client meets the middle of it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs the SQL Server container, see docs/rotation.md"]
async fn client_during_rotations() {
    let mut b = Bench::new().await;
    let two = b
        .rotating("app_two_a", Some("app_two_b"), Value::Null)
        .await;
    let one = b.rotating("app_one", None, Value::Null).await;
    for held in [0, 3] {
        if held > 0 {
            slow_changes(held);
            // Also for the alternating secret, which may not turn again at once.
            b.s.clock.advance(13 * HOUR);
            b.sign_in_again().await;
        }
        let turns = two_rotations(&mut b, &two).await;
        println!(
            "RESULT g.alternating held_s={held} tries={} errors={}",
            turns.tries, turns.errors
        );
        let single = two_rotations(&mut b, &one).await;
        println!(
            "RESULT g.single held_s={held} tries={} errors={}",
            single.tries, single.errors
        );
        assert_eq!(turns.errors, 0, "two accounts in turn lose no connection");
    }
    clear_triggers();
}
