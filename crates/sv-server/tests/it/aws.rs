//! The endpoint for AWS SDKs (docs/tests/sv-server.md, W1 to W6). The signer here is written from the AWS documentation and
//! shares no code with the server; aws_sdk.rs asks the real tools.
use crate::samples::{VALUE, World, machine_input};
use crate::support::{Client, Reply, Server};
use aws_lc_rs::{digest, hmac};
use hyper::Method;
use serde_json::{Value, json};
use std::sync::atomic::{AtomicU32, Ordering::Relaxed};
use sv_auth::Clock as _;
use sv_core::{AuditFilter, Context};
use sv_server::aws::OPERATIONS;
use sv_server::routes::Audit;
use sv_types::{
    AuditRecord, Capability, Outcome, RotationDriver, RotationState, RotationSummary, SubjectKind,
};

/// The AWS key of a machine.
#[derive(Clone)]
pub struct Key {
    pub id: String,
    pub secret: String,
}
impl Key {
    pub fn of(credentials: &Value) -> Self {
        let text = |n: &str| credentials[n].as_str().unwrap().to_owned();
        Self {
            id: text("access_key_id"),
            secret: text("secret_access_key"),
        }
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}
fn sha(b: &[u8]) -> String {
    hex(digest::digest(&digest::SHA256, b).as_ref())
}

/// The headers of one signed request.
pub fn sign(c: &Client, key: &Key, now_ms: i64, target: &str, body: &str) -> Client {
    static COUNT: AtomicU32 = AtomicU32::new(0);
    let t = time::OffsetDateTime::from_unix_timestamp(now_ms / 1000).unwrap();
    let day = format!("{:04}{:02}{:02}", t.year(), u8::from(t.month()), t.day());
    let at = format!("{day}T{:02}{:02}{:02}Z", t.hour(), t.minute(), t.second());
    let id = COUNT.fetch_add(1, Relaxed).to_string();
    // Sorted by name.
    let headers = [
        ("amz-sdk-invocation-id", id.as_str()),
        ("content-type", "application/x-amz-json-1.1"),
        ("host", "localhost"),
        ("x-amz-date", &at),
        ("x-amz-target", target),
    ];
    let lines: String = headers.iter().map(|(k, v)| format!("{k}:{v}\n")).collect();
    let names = headers.map(|(k, _)| k).join(";");
    let request = format!("POST\n/\n\n{lines}\n{names}\n{}", sha(body.as_bytes()));
    let scope = format!("{day}/eu-central-1/secretsmanager/aws4_request");
    let text = format!(
        "AWS4-HMAC-SHA256\n{at}\n{scope}\n{}",
        sha(request.as_bytes())
    );
    let mut k = format!("AWS4{}", key.secret).into_bytes();
    for part in [
        &day,
        "eu-central-1",
        "secretsmanager",
        "aws4_request",
        &text,
    ] {
        let key = hmac::Key::new(hmac::HMAC_SHA256, &k);
        k = hmac::sign(&key, part.as_bytes()).as_ref().to_vec();
    }
    let auth = format!(
        "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={names}, Signature={}",
        key.id,
        hex(&k)
    );
    let c = headers.iter().fold(c.clone(), |c, (k, v)| c.with(k, v));
    c.with("authorization", &auth)
}

async fn call(s: &Server, key: &Key, op: &str, body: &Value) -> Reply {
    let (body, target) = (body.to_string(), format!("secretsmanager.{op}"));
    let c = sign(&s.client(), key, s.clock.now_ms(), &target, &body);
    c.send(Method::POST, "/", body).await
}
fn kind(r: &Reply) -> String {
    r.json()["__type"].as_str().unwrap_or_default().to_owned()
}
#[track_caller]
fn fails(r: &Reply, name: &str) {
    assert_eq!(
        (r.status.as_u16(), kind(r).as_str()),
        (400, name),
        "{}",
        r.text()
    );
    assert_eq!(r.header("content-type"), "application/x-amz-json-1.1");
    assert_eq!(r.header("x-amzn-requestid"), r.header("x-request-id"));
}
fn records(w: &World, id: &str) -> Vec<AuditRecord> {
    let filter = AuditFilter::default();
    let all =
        w.s.app()
            .vault
            .audit_query(&Context::system("test"), &filter, None, 1000);
    all.unwrap()
        .items
        .into_iter()
        .filter(|a| a.request_id == id)
        .collect()
}

/// The machine of the world may do everything in "erp" then, and erp/db has a rotation.
pub fn everything_in_erp(w: &World) {
    use Capability::{List, Manage, Rotate, Use, Write};
    let all = [List, Use, Write, Rotate, Manage];
    w.s.put_grant((SubjectKind::Machine, &w.machine_id), "erp", &all, None);
    let rotation = RotationSummary {
        driver: RotationDriver::Postgres,
        state: RotationState::Idle,
        last_success: None,
        next_run: None,
        last_error: None,
    };
    let ctx = Context::system("test");
    w.s.app()
        .vault
        .set_rotation(&ctx, &w.secret, Some(rotation))
        .unwrap();
}

/// The world with its keys and those of a second machine that may do nothing.
async fn world() -> (World, Key, Key) {
    let w = World::new().await;
    everything_in_erp(&w);
    let made = w
        .owner
        .post("/api/v1/machines", &machine_input("other"))
        .await
        .is(200)
        .json();
    let (key, other) = (w.key.clone(), Key::of(&made["credentials"]));
    (w, key, other)
}

/// A request for every operation that has to succeed.
fn sample(op: &str) -> Value {
    let db = json!({ "SecretId": "erp/db" });
    match op {
        "GetSecretValue"
        | "DescribeSecret"
        | "ListSecretVersionIds"
        | "DeleteSecret"
        | "RotateSecret" => db,
        "BatchGetSecretValue" => json!({ "SecretIdList": ["erp/db"] }),
        "ListSecrets" | "GetRandomPassword" => json!({}),
        "CreateSecret" => json!({ "Name": "erp/new", "SecretString": VALUE }),
        "PutSecretValue" | "UpdateSecret" => json!({ "SecretId": "erp/db", "SecretString": VALUE }),
        "RestoreSecret" => json!({ "SecretId": "erp/old" }),
        _ => panic!("{op} has no sample"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn every_operation_is_checked_and_recorded() {
    for o in OPERATIONS {
        let (w, key, other) = world().await;
        let body = sample(o.name);
        // No grant: nothing is shown, nothing is done, and the refusal is recorded.
        let r = call(&w.s, &other, o.name, &body).await;
        assert!(
            !r.text().contains("erp/db\"") || o.name == "BatchGetSecretValue",
            "{}",
            r.text()
        );
        assert!(!r.text().contains(VALUE), "{}", o.name);
        if !matches!(o.name, "ListSecrets" | "GetRandomPassword") {
            let inner = r.json()["Errors"][0]["ErrorCode"]
                .as_str()
                .map(str::to_owned);
            let why = inner.unwrap_or_else(|| kind(&r));
            assert!(
                ["AccessDeniedException", "ResourceNotFoundException"].contains(&why.as_str()),
                "{}: {}",
                o.name,
                r.text()
            );
            let found = records(&w, r.header("x-request-id"));
            assert!(
                found.iter().any(|a| a.outcome == Outcome::Denied),
                "{}",
                o.name
            );
        }

        let r = call(&w.s, &key, o.name, &body).await.is(200);
        let shows = matches!(o.name, "GetSecretValue" | "BatchGetSecretValue");
        assert_eq!(r.text().contains(VALUE), shows, "{}", o.name);
        let found = records(&w, r.header("x-request-id"));
        match o.audit {
            Audit::Record(action) => {
                let a = found
                    .iter()
                    .find(|a| a.action == action && a.outcome == Outcome::Success);
                let a = a.unwrap_or_else(|| panic!("{} left no record: {found:?}", o.name));
                assert_eq!(a.actor_id, w.machine_id);
                assert!(a.source_ip.is_some());
            }
            Audit::Read(_) => assert!(found.is_empty(), "{}: {found:?}", o.name),
        }

        // Without the audit no value leaves and no change is reported as done.
        if matches!(o.audit, Audit::Record(_)) {
            let (w, key, _) = world().await;
            w.disk.fail();
            let r = call(&w.s, &key, o.name, &body).await;
            assert_eq!(
                (r.status.as_u16(), kind(&r).as_str()),
                (503, "InternalServiceError"),
                "{}",
                o.name
            );
            assert!(!r.text().contains(VALUE));
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn wrong_signatures_have_the_names_of_aws() {
    let w = World::new().await;
    let (key, body, target) = (
        &w.key,
        r#"{"SecretId":"erp/db"}"#,
        "secretsmanager.GetSecretValue",
    );
    let now = w.s.clock.now_ms();
    let good = sign(&w.s.client(), key, now, target, body);
    let send = |c: Client, body: &'static str| async move { c.send(Method::POST, "/", body).await };
    assert_eq!(send(good.clone(), body).await.status, 200);
    // A read may come again with the same signature: SDKs repeat.
    assert_eq!(send(good.clone(), body).await.status, 200);

    fails(
        &send(good.without("authorization"), body).await,
        "MissingAuthenticationToken",
    );
    fails(
        &send(good.with("authorization", "AWS4-HMAC-SHA256 rubbish"), body).await,
        "IncompleteSignature",
    );
    fails(
        &send(good.clone(), r#"{"SecretId":"erp/dc"}"#).await,
        "InvalidSignatureException",
    );
    let other = good.with("x-amz-target", "secretsmanager.DeleteSecret");
    fails(&send(other, body).await, "InvalidSignatureException");
    let wrong = Key {
        secret: "x".repeat(40),
        ..key.clone()
    };
    fails(
        &send(sign(&w.s.client(), &wrong, now, target, body), body).await,
        "InvalidSignatureException",
    );
    let nobody = Key {
        id: "AKSVNOBODY".into(),
        ..key.clone()
    };
    let unknown = send(sign(&w.s.client(), &nobody, now, target, body), body).await;
    fails(&unknown, "InvalidSignatureException");
    for off in [-6 * 60_000, 6 * 60_000] {
        fails(
            &send(sign(&w.s.client(), key, now + off, target, body), body).await,
            "RequestExpired",
        );
    }

    // A change is done once for one signature.
    w.s.put_grant(
        (SubjectKind::Machine, &w.machine_id),
        "erp",
        &[Capability::Write],
        None,
    );
    let new = r#"{"Name":"erp/n","SecretString":"v"}"#;
    let c = sign(&w.s.client(), key, now, "secretsmanager.CreateSecret", new);
    assert_eq!(send(c.clone(), new).await.status, 200);
    // The name lets an SDK that repeats in the same second try again with a new signature.
    fails(&send(c, new).await, "ThrottlingException");

    // All refusals are counted in the audit.
    w.s.app().denials.flush(&w.s.app().vault);
    let filter = AuditFilter {
        action: Some("aws.refused".into()),
        ..AuditFilter::default()
    };
    let all =
        w.s.app()
            .vault
            .audit_query(&Context::system("test"), &filter, None, 100)
            .unwrap();
    let count: u32 = all
        .items
        .iter()
        .map(|a| a.details["count"].parse::<u32>().unwrap())
        .sum();
    assert_eq!(count, 9);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_machine_that_may_not_come_gets_nothing() {
    let w = World::new().await;
    let path = format!("/api/v1/machines/{}", w.machine_id);
    let body = sample("GetSecretValue");
    let get = || call(&w.s, &w.key, "GetSecretValue", &body);
    for change in [
        json!({ "enabled": false }),
        json!({ "allowed_cidrs": ["203.0.113.0/24"] }),
    ] {
        let mut m = machine_input("erp-app");
        assert_eq!(get().await.status, 200);
        for (k, v) in change.as_object().unwrap() {
            m[k] = v.clone();
        }
        w.owner.client.json(Method::PUT, &path, &m).await.is(200);
        fails(&get().await, "AccessDeniedException");
        w.owner
            .client
            .json(Method::PUT, &path, &machine_input("erp-app"))
            .await
            .is(200);
    }
    w.owner
        .post(&format!("{path}/credentials"), &json!({}))
        .await
        .is(200);
    fails(&get().await, "InvalidSignatureException");
}

#[tokio::test(flavor = "multi_thread")]
async fn wrong_requests_are_refused() {
    let (w, key, _) = world().await;
    let go = |op: &'static str, body: Value| {
        let (s, key) = (&w.s, &key);
        async move { call(s, key, op, &body).await }
    };
    for op in ["GetResourcePolicy", "TagResource", "getsecretvalue", ""] {
        let r = go(op, json!({ "SecretId": "erp/db" })).await;
        fails(&r, "UnknownOperationException");
        let found = records(&w, r.header("x-request-id"));
        assert_eq!(
            (found[0].action.as_str(), found[0].outcome),
            ("aws.refused", Outcome::Denied)
        );
    }
    const WRONG: &str = "InvalidParameterException";
    for (op, body) in [
        ("GetSecretValue", json!({})),
        ("GetSecretValue", json!({ "SecretId": 7 })),
        ("GetSecretValue", json!([])),
        (
            "CreateSecret",
            json!({ "Name": "erp/x", "KmsKeyId": "alias/a", "SecretString": "v" }),
        ),
        (
            "CreateSecret",
            json!({ "Name": "erp/x", "SecretString": "v", "SecretBinary": "YQ==" }),
        ),
        (
            "CreateSecret",
            json!({ "Name": "erp/x", "SecretBinary": "?" }),
        ),
        (
            "CreateSecret",
            json!({ "Name": "erp/x", "Tags": [{ "Key": "a", "Value": "1" }, { "Key": "a", "Value": "2" }] }),
        ),
        ("CreateSecret", json!({ "Name": "", "SecretString": "v" })),
        ("PutSecretValue", json!({ "SecretId": "erp/db" })),
        (
            "PutSecretValue",
            json!({ "SecretId": "erp/db", "SecretString": "v", "VersionStages": ["AWSOTHER"] }),
        ),
        (
            "DeleteSecret",
            json!({ "SecretId": "erp/db", "ForceDeleteWithoutRecovery": true }),
        ),
        (
            "DeleteSecret",
            json!({ "SecretId": "erp/db", "RecoveryWindowInDays": 3 }),
        ),
        (
            "RotateSecret",
            json!({ "SecretId": "erp/db", "RotationLambdaARN": "x" }),
        ),
        (
            "RotateSecret",
            json!({ "SecretId": "erp/db", "RotateImmediately": false }),
        ),
        ("ListSecrets", json!({ "MaxResults": 101 })),
        ("ListSecrets", json!({ "SortOrder": "up" })),
        (
            "ListSecrets",
            json!({ "Filters": [{ "Key": "owning-service", "Values": ["x"] }] }),
        ),
        ("BatchGetSecretValue", json!({})),
        (
            "BatchGetSecretValue",
            json!({ "SecretIdList": vec!["erp/db"; 21] }),
        ),
        ("GetRandomPassword", json!({ "PasswordLength": 5000 })),
    ] {
        let r = go(op, body.clone()).await;
        assert_eq!(
            (r.status.as_u16(), kind(&r).as_str()),
            (400, WRONG),
            "{op} {body}: {}",
            r.text()
        );
    }
    let bad = json!({ "SecretId": "erp/db", "NextToken": "x" });
    fails(
        &go("ListSecretVersionIds", bad).await,
        "InvalidNextTokenException",
    );
    // Nothing was changed by any of them.
    let list = go("ListSecrets", json!({ "IncludePlannedDeletion": true }))
        .await
        .json();
    assert_eq!(list["SecretList"].as_array().unwrap().len(), 2);

    let c = sign(
        &w.s.client(),
        &key,
        w.s.clock.now_ms(),
        "secretsmanager.GetSecretValue",
        "{",
    );
    fails(&c.send(Method::POST, "/", "{").await, WRONG);
    let form = c.with("content-type", "application/x-www-form-urlencoded");
    fails(&form.send(Method::POST, "/", "{").await, WRONG);
    // GET / is the page of the browser interface and no part of this endpoint.
    assert!(w.s.client().get("/").await.header("content-type") != "application/x-amz-json-1.1");
}

#[tokio::test(flavor = "multi_thread")]
async fn values_versions_and_names_work_like_aws() {
    let (w, key, _) = world().await;
    let go = |op: &'static str, body: Value| {
        let (s, key) = (&w.s, &key);
        async move { call(s, key, op, &body).await }
    };
    // Fields of the screen are one JSON text here.
    let db = go("GetSecretValue", json!({ "SecretId": "erp/db" }))
        .await
        .is(200)
        .json();
    let text: Value = serde_json::from_str(db["SecretString"].as_str().unwrap()).unwrap();
    assert_eq!(text, json!({ "username": "sql-app", "password": VALUE }));

    let (one, two) = (
        "11111111-1111-4111-8111-111111111111",
        "22222222-2222-4222-8222-222222222222",
    );
    let new = json!({ "Name": "erp/app", "SecretString": r#"{"username":"u","password":"p1"}"#, "ClientRequestToken": one,
        "Description": "of an SDK", "Tags": [{ "Key": "team", "Value": "blue" }] });
    let made = go("CreateSecret", new.clone()).await.is(200).json();
    assert_eq!(
        (made["Name"].as_str(), made["VersionId"].as_str()),
        (Some("erp/app"), Some(one))
    );
    let arn = made["ARN"].as_str().unwrap().to_owned();
    assert!(
        arn.starts_with("arn:aws:secretsmanager:eu-central-1:000000000000:secret:erp/app-"),
        "{arn}"
    );
    // The same again is the same; the token or the name with another value is not.
    assert_eq!(go("CreateSecret", new.clone()).await.is(200).json(), made);
    let mut other = new.clone();
    other["SecretString"] = json!("something else");
    fails(
        &go("CreateSecret", other.clone()).await,
        "ResourceExistsException",
    );
    other["ClientRequestToken"] = json!(two);
    fails(&go("CreateSecret", other).await, "ResourceExistsException");
    // On the screen it has its fields.
    let list = w.owner.get("/api/v1/secrets?q=app").await.is(200).json();
    assert_eq!(list["items"][0]["fields"], json!(["password", "username"]));
    assert_eq!(list["items"][0]["kind"], "login");

    let put = json!({ "SecretId": arn, "SecretString": "p2", "ClientRequestToken": two });
    let r = go("PutSecretValue", put.clone()).await.is(200).json();
    assert_eq!(
        (&r["VersionId"], &r["VersionStages"]),
        (&json!(two), &json!(["AWSCURRENT"]))
    );
    assert_eq!(
        go("PutSecretValue", put).await.is(200).json()["VersionId"],
        two
    );

    let get = |more: Value| {
        let mut body = json!({ "SecretId": "erp/app" });
        body.as_object_mut()
            .unwrap()
            .extend(more.as_object().unwrap().clone());
        go("GetSecretValue", body)
    };
    assert_eq!(get(json!({})).await.json()["SecretString"], "p2");
    let old = get(json!({ "VersionStage": "AWSPREVIOUS" })).await.json();
    assert_eq!(
        (&old["VersionId"], &old["VersionStages"]),
        (&json!(one), &json!(["AWSPREVIOUS"]))
    );
    assert_eq!(
        get(json!({ "VersionId": one })).await.json()["VersionId"],
        one
    );
    assert_eq!(
        get(json!({ "VersionId": one, "VersionStage": "AWSPREVIOUS" }))
            .await
            .status,
        200
    );
    fails(
        &get(json!({ "VersionId": one, "VersionStage": "AWSCURRENT" })).await,
        "InvalidRequestException",
    );
    fails(
        &get(json!({ "VersionStage": "AWSPENDING" })).await,
        "ResourceNotFoundException",
    );

    // Name, ARN and ARN without its last part; the ARN of an older secret with this name opens nothing.
    let (short, _) = arn.rsplit_once('-').unwrap();
    for id in ["erp/app", &arn, short] {
        let r = go("DescribeSecret", json!({ "SecretId": id }))
            .await
            .is(200)
            .json();
        assert_eq!(r["ARN"], arn);
        assert_eq!(
            r["VersionIdsToStages"],
            json!({ one: ["AWSPREVIOUS"], two: ["AWSCURRENT"] })
        );
        assert_eq!(r["Tags"], json!([{ "Key": "team", "Value": "blue" }]));
        assert_eq!(
            (&r["RotationEnabled"], &r["Description"]),
            (&json!(false), &json!("of an SDK"))
        );
        let now = w.s.clock.now_ms() as f64 / 1000.0;
        assert!((r["CreatedDate"].as_f64().unwrap() - now).abs() < 60.0);
    }
    let stale = format!("{short}-zzzzzz");
    fails(
        &go("GetSecretValue", json!({ "SecretId": stale })).await,
        "ResourceNotFoundException",
    );
    fails(
        &go("GetSecretValue", json!({ "SecretId": "crm/db" })).await,
        "ResourceNotFoundException",
    );

    let r = go(
        "UpdateSecret",
        json!({ "SecretId": "erp/app", "Description": "new", "SecretBinary": "AAEC" }),
    )
    .await;
    assert!(r.is(200).json()["VersionId"].is_string());
    let now = get(json!({})).await.json();
    assert_eq!(
        (&now["SecretBinary"], &now["SecretString"]),
        (&json!("AAEC"), &Value::Null)
    );
    let r = go(
        "UpdateSecret",
        json!({ "SecretId": "erp/app", "Description": "newer" }),
    )
    .await
    .is(200)
    .json();
    assert!(r.get("VersionId").is_none());

    // The version without a label is shown on request only, page by page.
    let ids = |more: Value| {
        let mut body = json!({ "SecretId": "erp/app" });
        body.as_object_mut()
            .unwrap()
            .extend(more.as_object().unwrap().clone());
        go("ListSecretVersionIds", body)
    };
    assert_eq!(
        ids(json!({})).await.json()["Versions"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    let first = ids(json!({ "IncludeDeprecated": true, "MaxResults": 2 }))
        .await
        .is(200)
        .json();
    assert_eq!(
        first["Versions"][0],
        json!({ "VersionId": one, "VersionStages": [], "CreatedDate": first["Versions"][0]["CreatedDate"] })
    );
    let rest =
        ids(json!({ "IncludeDeprecated": true, "MaxResults": 2, "NextToken": first["NextToken"] }))
            .await
            .json();
    assert_eq!(rest["Versions"].as_array().unwrap().len(), 1);
    assert!(rest.get("NextToken").is_none());

    // Deleted: not readable, the name stays taken, and it comes back.
    let gone = go(
        "DeleteSecret",
        json!({ "SecretId": "erp/app", "RecoveryWindowInDays": 7 }),
    )
    .await
    .is(200)
    .json();
    let days =
        (gone["DeletionDate"].as_f64().unwrap() - w.s.clock.now_ms() as f64 / 1000.0) / 86_400.0;
    assert!((29.9..30.1).contains(&days), "{days}");
    fails(&get(json!({})).await, "InvalidRequestException");
    let r = go("DescribeSecret", json!({ "SecretId": "erp/app" }))
        .await
        .is(200)
        .json();
    assert!(r["DeletedDate"].is_number());
    fails(
        &go(
            "PutSecretValue",
            json!({ "SecretId": "erp/app", "SecretString": "x" }),
        )
        .await,
        "InvalidRequestException",
    );
    go("RestoreSecret", json!({ "SecretId": "erp/app" }))
        .await
        .is(200);
    assert_eq!(get(json!({})).await.status, 200);
}

#[tokio::test(flavor = "multi_thread")]
async fn lists_and_batches_work_page_by_page() {
    let (w, key, _) = world().await;
    let go = |op: &'static str, body: Value| {
        let (s, key) = (&w.s, &key);
        async move { call(s, key, op, &body).await }
    };
    for n in 1..=5 {
        let new = json!({ "Name": format!("erp/s{n}"), "SecretString": format!("v{n}"), "Tags": [{ "Key": "n", "Value": n.to_string() }] });
        go("CreateSecret", new).await.is(200);
    }
    // Not visible for this machine.
    w.owner
        .post("/api/v1/secrets", &crate::samples::input("crm/s9"))
        .await
        .is(200);
    for (order, want) in [
        (
            "asc",
            ["erp/db", "erp/s1", "erp/s2", "erp/s3", "erp/s4", "erp/s5"],
        ),
        (
            "desc",
            ["erp/s5", "erp/s4", "erp/s3", "erp/s2", "erp/s1", "erp/db"],
        ),
    ] {
        let (mut seen, mut next, mut pages) = (Vec::new(), Value::Null, 0);
        loop {
            let r = go(
                "ListSecrets",
                json!({ "MaxResults": 2, "SortOrder": order, "NextToken": next }),
            )
            .await
            .is(200)
            .json();
            let names = r["SecretList"]
                .as_array()
                .unwrap()
                .iter()
                .map(|s| s["Name"].as_str().unwrap().to_owned());
            seen.extend(names);
            (next, pages) = (r["NextToken"].clone(), pages + 1);
            if next.is_null() {
                break;
            }
        }
        assert_eq!(
            (seen.iter().map(String::as_str).collect::<Vec<_>>(), pages),
            (want.to_vec(), 3)
        );
    }
    let all = go("ListSecrets", json!({ "IncludePlannedDeletion": true }))
        .await
        .json();
    assert_eq!(all["SecretList"].as_array().unwrap().len(), 7);
    let some = json!({ "Filters": [{ "Key": "name", "Values": ["erp/s"] }, { "Key": "tag-value", "Values": ["2", "3"] }] });
    let found = go("ListSecrets", some.clone()).await.json();
    assert_eq!(found["SecretList"].as_array().unwrap().len(), 2);
    assert!(found["SecretList"][0]["SecretVersionsToStages"].is_object());

    let r = go("BatchGetSecretValue", some).await.is(200).json();
    assert_eq!(
        (
            &r["SecretValues"][0]["SecretString"],
            &r["SecretValues"][1]["SecretString"]
        ),
        (&json!("v2"), &json!("v3"))
    );
    let page = json!({ "Filters": [{ "Key": "name", "Values": ["erp/s"] }], "MaxResults": 4 });
    let r = go("BatchGetSecretValue", page).await.is(200).json();
    assert_eq!(r["NextToken"], "erp/s4");
    let r = go(
        "BatchGetSecretValue",
        json!({ "SecretIdList": ["erp/s1", "crm/s9", "erp/old"] }),
    )
    .await
    .is(200)
    .json();
    assert_eq!(r["SecretValues"].as_array().unwrap().len(), 1);
    let errors: Vec<_> = r["Errors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| {
            (
                e["SecretId"].as_str().unwrap(),
                e["ErrorCode"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        errors,
        [
            ("crm/s9", "ResourceNotFoundException"),
            ("erp/old", "InvalidRequestException")
        ]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn only_a_rotation_that_was_set_up_starts() {
    let (w, key, _) = world().await;
    let go = |id: &'static str| {
        let (s, key) = (&w.s, &key);
        async move { call(s, key, "RotateSecret", &json!({ "SecretId": id })).await }
    };
    go("erp/db").await.is(200);
    call(
        &w.s,
        &key,
        "CreateSecret",
        &json!({ "Name": "erp/plain", "SecretString": "x" }),
    )
    .await
    .is(200);
    fails(&go("erp/plain").await, "InvalidRequestException");
}
