//! When a rotation runs, set by a page and by an AWS client: one truth. Cases: rules of each kind, a rule that is no
//! rule, switched off and on again, off twice, off while a change is open, nothing set up, no right, an old server's
//! row. No server is reached.
use crate::people::Person;
use crate::rotation_open::Bench;
use crate::signer::{Key, sign};
use crate::support::{OWNER, PASSWORD};
use serde_json::{Value, json};
use sv_core::Context;
use sv_server::services::link;
use sv_types::{Capability, SubjectKind};

const MINUTE: i64 = 60_000;
const DAY: i64 = 86_400_000;

struct Client<'a> {
    b: &'a Bench,
    key: Key,
}
impl Client<'_> {
    /// Each call a little later: the same signed request is refused.
    async fn call(&self, op: &str, body: &Value) -> (u16, Value) {
        self.b.s.clock.advance(1000);
        let (target, body) = (format!("secretsmanager.{op}"), body.to_string());
        let c = sign(
            &self.b.s.client(),
            &self.key,
            self.b.s.now(),
            &target,
            &body,
        );
        let r = c.send(hyper::Method::POST, "/", body).await;
        (r.status.as_u16(), r.json())
    }
    async fn done(&self, op: &str, body: &Value) -> Value {
        let (status, v) = self.call(op, body).await;
        assert_eq!(status, 200, "{op} {body}: {v}");
        v
    }
    async fn fails(&self, op: &str, body: &Value, name: &str) {
        let (status, v) = self.call(op, body).await;
        assert_eq!(status, 400, "{op} {body}: {v}");
        assert!(v.to_string().contains(name), "{op} {body}: {v}");
    }
}
async fn client<'a>(b: &'a Bench, name: &str, may: &[Capability]) -> Client<'a> {
    let machine = json!({ "name": name, "allowed_cidrs": ["127.0.0.0/8"], "cert_fingerprints": [],
        "token_ttl_secs": 3600, "enabled": true });
    let made = b.owner.post("/api/v1/machines", &machine).await.is(200);
    let made = made.json();
    let who = made["machine"]["id"].as_str().unwrap();
    b.s.put_grant((SubjectKind::Machine, who), "sql", may, None);
    b.s.clock.advance(MINUTE);
    let key = Key::of(&made["credentials"]);
    Client { b, key }
}
fn plan(b: &Bench) -> Value {
    json!({"driver": "mssql", "strategy": "single_user", "target_id": b.service, "interval_days": 30,
        "window": [2, 3], "password_length": 32, "after_reveal": false})
}
const SECRET: &str = "sql/app_one";

#[tokio::test]
async fn an_aws_client_sets_when_the_rotation_runs() {
    let b = Bench::new().await;
    b.ready();
    let id = b.bound("app_one", 30);
    let path = format!("/api/v1/secrets/{id}/rotation");
    b.owner.put(&path, &plan(&b)).await.is(200);
    let c = client(&b, "ops", &[Capability::List, Capability::Rotate]).await;
    let one = json!({ "SecretId": SECRET });
    let seen = c.done("DescribeSecret", &one).await;
    assert_eq!(seen["RotationEnabled"], true);
    let rules = json!({ "AutomaticallyAfterDays": 30, "Duration": "3h" });
    assert_eq!(seen["RotationRules"], rules);

    for (rules, days) in [
        (json!({ "ScheduleExpression": "rate(10 days)" }), 10),
        (
            json!({ "ScheduleExpression": "cron(0 8 ? * SUN *)", "Duration": "2h" }),
            7,
        ),
        (
            json!({ "AutomaticallyAfterDays": 1000, "Duration": "4h" }),
            1000,
        ),
    ] {
        let ask = json!({ "SecretId": SECRET, "RotateImmediately": false, "RotationRules": rules });
        c.done("RotateSecret", &ask).await;
        let seen = c.done("DescribeSecret", &one).await;
        assert_eq!(
            (&seen["RotationEnabled"], &seen["RotationRules"]),
            (&json!(true), &rules)
        );
        let next = seen["NextRotationDate"].as_f64().unwrap() as i64 * 1000;
        assert!(
            next > b.s.now() && next <= b.s.now() + (days + 1) * DAY,
            "{seen}"
        );
        // The page reads the same, and the rest of the settings is as people left it.
        let page = b.owner.get(&path).await.is(200).json();
        let config = &page["config"];
        assert_eq!(config["interval_days"], days, "{page}");
        assert_eq!(
            (&config["password_length"], &config["paused"]),
            (&json!(32), &json!(false))
        );
        let list = c.done("ListSecrets", &json!({})).await;
        let row = list["SecretList"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["Name"] == SECRET);
        assert_eq!(row.unwrap()["RotationRules"], rules);
    }
    assert!(b.s.audit("rotation.run").is_empty(), "nothing has run");

    for rules in [
        json!({ "ScheduleExpression": "rate(3 hours)" }),
        json!({ "ScheduleExpression": "cron(0 8 * * *)" }),
        json!({ "ScheduleExpression": "rate(1 day)", "Duration": "25h" }),
        json!({ "ScheduleExpression": "rate(4 hours)", "Duration": "5h" }),
        json!({ "ScheduleExpression": "9".repeat(10_000) }),
        json!({ "AutomaticallyAfterDays": 10, "Duration": "0h" }),
    ] {
        let ask = json!({ "SecretId": SECRET, "RotateImmediately": false, "RotationRules": rules });
        c.fails("RotateSecret", &ask, "InvalidParameterException")
            .await;
    }
    let seen = c.done("DescribeSecret", &one).await;
    assert_eq!(seen["RotationRules"]["AutomaticallyAfterDays"], 1000);
}

#[tokio::test]
async fn an_aws_client_switches_the_rotation_off_and_on() {
    let b = Bench::new().await;
    b.ready();
    let id = b.bound("app_one", 30);
    let path = format!("/api/v1/secrets/{id}/rotation");
    b.owner.put(&path, &plan(&b)).await.is(200);
    let c = client(&b, "ops", &[Capability::List, Capability::Rotate]).await;
    let reader = client(&b, "reader", &[Capability::List]).await;
    let one = json!({ "SecretId": SECRET });
    reader
        .fails("CancelRotateSecret", &one, "AccessDeniedException")
        .await;
    assert!(b.s.audit("rotation.pause").is_empty());

    for _ in 0..2 {
        c.done("CancelRotateSecret", &one).await;
        let seen = c.done("DescribeSecret", &one).await;
        assert_eq!(seen["RotationEnabled"], false);
        assert!(seen.get("NextRotationDate").is_none(), "{seen}");
        assert_eq!(seen["RotationRules"]["AutomaticallyAfterDays"], 30);
    }
    let page = b.owner.get(&path).await.is(200).json();
    assert_eq!(page["config"]["paused"], true);

    // Long overdue, and still nothing by the timer.
    b.s.clock.advance(40 * DAY);
    tokio::time::sleep(std::time::Duration::from_secs(3)).await;
    assert!(b.s.audit("rotation.run").is_empty());
    let c = Client { b: &b, key: c.key };
    let again = json!({ "SecretId": SECRET, "RotateImmediately": false });
    c.done("RotateSecret", &again).await;
    let seen = c.done("DescribeSecret", &one).await;
    assert_eq!(seen["RotationEnabled"], true);

    // A page that is saved switches it on too, whatever it sends.
    c.done("CancelRotateSecret", &one).await;
    let r = b.s.sign_in("local", OWNER, PASSWORD, &b.owner).await;
    let owner = Person::from(&b.s.client(), &r.is(200), b.owner.totp.clone());
    owner.step_up(&b.s).await;
    let mut body = plan(&b);
    body["paused"] = json!(true);
    body["schedule"] = json!({ "expression": "cron(0 8 L * ? *)", "hours": null });
    owner.put(&path, &body).await.is(200);
    let page = owner.get(&path).await.is(200).json();
    assert_eq!(page["config"]["paused"], false);
    assert_eq!(
        page["config"]["schedule"]["expression"],
        "cron(0 8 L * ? *)"
    );
    body["schedule"]["expression"] = json!("cron(0 8 L * L *)");
    owner.put(&path, &body).await.is(400);
}

/// docs/tests/rotation.md, 34.
#[tokio::test]
async fn a_pause_on_a_stale_link_leaves_the_list_as_it_is() {
    let b = Bench::new().await;
    b.ready();
    let id = b.bound("app_one", 30);
    let path = format!("/api/v1/secrets/{id}/rotation");
    b.owner.put(&path, &plan(&b)).await.is(200);
    let app = b.s.app();
    let ctx = Context::system("test");
    let list = || {
        let all = app.vault.list_secrets(&ctx, &Default::default(), None, 100);
        all.unwrap().items.into_iter().find(|s| s.id == id)
    };
    let meta = list().unwrap();
    let (read, revision) = link::of(&app, &id).ok().flatten().unwrap();

    // Somebody else wrote the link after it was read.
    assert!(link::pause_read(&app, &ctx, &meta, (read.clone(), revision + 1)).is_err());
    assert!(!list().unwrap().rotation.unwrap().paused);
    assert!(b.s.audit("rotation.pause").is_empty());

    assert!(link::pause_read(&app, &ctx, &meta, (read, revision)).is_ok());
    assert!(list().unwrap().rotation.unwrap().paused);
}
