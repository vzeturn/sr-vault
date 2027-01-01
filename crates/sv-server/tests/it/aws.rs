//! The endpoint for AWS SDKs (docs/tests/sv-server.md, AP1 to AP4). The signer here is written from the AWS
//! documentation and shares no code with the server.
use crate::samples::World;
use crate::signer::{Key, sign};
use crate::support::{Client, Reply};
use hyper::Method;
use serde_json::{Value, json};
use sv_core::Context;
use sv_server::aws::{OPERATIONS, WRITE_AHEAD_MS};
use sv_server::services::{LINK, link::Link, put, read};
use sv_types::{Capability, RotationDriver, RotationState, RotationSummary, SubjectKind};

pub async fn call(w: &World, key: &Key, op: &str, body: &Value) -> Reply {
    let (body, target) = (body.to_string(), format!("secretsmanager.{op}"));
    let c = sign(&w.s.client(), key, w.s.now(), &target, &body);
    c.send(Method::POST, "/", body).await
}
/// The answer of a call that has to succeed.
pub async fn done(w: &World, key: &Key, op: &str, body: &Value) -> Value {
    let r = call(w, key, op, body).await;
    assert_eq!(r.status, 200, "{op} {body}: {}", r.text());
    r.json()
}
fn kind(r: &Reply) -> String {
    let t = r.json()["__type"].as_str().unwrap_or_default().to_owned();
    t.rsplit('#').next().unwrap_or_default().to_owned()
}
async fn fails(w: &World, key: &Key, op: &str, body: &Value, name: &str) {
    let r = call(w, key, op, body).await;
    assert_eq!(kind(&r), name, "{op} {body}: {}", r.text());
}

fn machine_input(name: &str) -> Value {
    json!({ "name": name, "allowed_cidrs": ["127.0.0.0/8"], "cert_fingerprints": [], "token_ttl_secs": 3600,
        "enabled": true })
}

/// A machine that signs in to both ways: its AWS key and its token for the API for applications.
pub struct App {
    pub id: String,
    pub key: Key,
    pub token: Client,
}
pub async fn machine(w: &World, name: &str, may: &[Capability]) -> App {
    let made = w.owner.post("/api/v1/machines", &machine_input(name)).await;
    let made = made.is(200).json();
    let id = made["machine"]["id"].as_str().unwrap().to_owned();
    w.s.put_grant((SubjectKind::Machine, &id), "erp", may, None);
    let c = &made["credentials"];
    let sign_in = json!({ "role_id": c["role_id"], "secret_id": c["secret_id"] });
    let r = w.s.client().post("/api/v1/auth/machine", &sign_in).await;
    let bearer = format!("Bearer {}", r.is(200).json()["token"].as_str().unwrap());
    let token = w.s.client().with("authorization", &bearer);
    App {
        id,
        key: Key::of(c),
        token,
    }
}

const SECRET: &str = "made up value for the tests";
/// "ops" may do everything in erp and made erp/db; "app" may read there.
pub async fn world() -> (World, App, App) {
    use Capability::{List, Manage, Reveal, Rotate, Use, Write};
    let w = World::new().await;
    let ops = machine(&w, "ops", &[List, Reveal, Use, Write, Rotate, Manage]).await;
    let app = machine(&w, "app", &[List, Use]).await;
    let made = json!({ "Name": "erp/db", "SecretString": SECRET });
    done(&w, &ops.key, "CreateSecret", &made).await;
    (w, ops, app)
}

fn deny(machine: &str, action: &str) -> String {
    let who = format!("arn:aws:iam::000000000000:user/{machine}");
    json!({ "Version": "2012-10-17", "Statement": [{ "Effect": "Deny", "Principal": { "AWS": who },
        "Action": action, "Resource": "*" }] })
    .to_string()
}

/// Every way to the value and to what is known of erp/db, for a machine that a policy refuses.
async fn gets_nothing(w: &World, app: &App, arn: &str) {
    let partial = &arn[..arn.rfind('-').unwrap()];
    for id in ["erp/db", arn, partial] {
        let body = json!({ "SecretId": id });
        for op in ["GetSecretValue", "DescribeSecret", "ListSecretVersionIds"] {
            fails(w, &app.key, op, &body, "AccessDeniedException").await;
        }
    }
    let ids = json!({ "SecretIdList": ["erp/db", arn] });
    let by = |key: &str, value: &str| json!({ "Filters": [{ "Key": key, "Values": [value] }] });
    for (body, names_it) in [
        (ids, true),
        (by("name", "erp/"), false),
        (by("name", "!zzz"), false),
        (by("tag-key", "env"), false),
        (by("tag-value", "prod"), false),
    ] {
        let r = done(w, &app.key, "BatchGetSecretValue", &body).await;
        assert!(!r.to_string().contains(SECRET), "{r}");
        assert_eq!(r["SecretValues"], json!([]), "{r}");
        // Found by a filter, its name would be news to the machine.
        assert_eq!(r.to_string().contains("erp/db"), names_it, "{body}: {r}");
    }
    let listed = done(w, &app.key, "ListSecrets", &json!({})).await;
    assert!(!listed.to_string().contains("erp/db"), "{listed}");
    let r = app.token.get("/api/v1/app/secrets/erp/db").await;
    assert!(!r.text().contains(SECRET));
    r.fails(403, "forbidden");
}

#[tokio::test]
async fn ap3_a_denied_machine_gets_nothing_on_any_way_also_under_a_new_name() {
    let (w, ops, app) = world().await;
    let body = json!({ "SecretId": "erp/db" });
    let shown = done(&w, &app.key, "GetSecretValue", &body).await;
    let arn = shown["ARN"].as_str().unwrap().to_owned();
    let read = app.token.get("/api/v1/app/secrets/erp/db").await.is(200);
    let seen = app.token.with("if-none-match", read.header("etag"));

    // A condition on a tag of the secret.
    let mut tagged: Value =
        serde_json::from_str(&deny("app", "secretsmanager:GetSecretValue")).unwrap();
    tagged["Statement"][0]["Condition"] =
        json!({ "StringEquals": { "secretsmanager:ResourceTag/env": "prod" } });
    let tagged = json!({ "SecretId": "erp/db", "ResourcePolicy": tagged.to_string() });
    done(&w, &ops.key, "PutResourcePolicy", &tagged).await;
    done(&w, &app.key, "GetSecretValue", &body).await;
    let tag = json!({ "SecretId": "erp/db", "Tags": [{ "Key": "env", "Value": "prod" }] });
    done(&w, &ops.key, "TagResource", &tag).await;
    fails(
        &w,
        &app.key,
        "GetSecretValue",
        &body,
        "AccessDeniedException",
    )
    .await;
    let policy = json!({ "SecretId": "erp/db", "ResourcePolicy": deny("app", "secretsmanager:*") });
    fails(
        &w,
        &app.key,
        "PutResourcePolicy",
        &policy,
        "AccessDeniedException",
    )
    .await;
    done(&w, &ops.key, "PutResourcePolicy", &policy).await;
    fails(
        &w,
        &app.key,
        "GetResourcePolicy",
        &body,
        "AccessDeniedException",
    )
    .await;
    gets_nothing(&w, &app, &arn).await;
    // Nothing changed, and still the answer is not "not modified".
    seen.get("/api/v1/app/secrets/erp/db")
        .await
        .fails(403, "forbidden");

    let path = format!("/api/v1/machines/{}", app.id);
    w.owner.put(&path, &machine_input("billing")).await.is(200);
    gets_nothing(&w, &app, &arn).await;
    // A new machine with the old name is refused as well.
    let second = machine(&w, "app", &[Capability::List, Capability::Use]).await;
    gets_nothing(&w, &second, &arn).await;
    // The others are not.
    done(&w, &ops.key, "GetSecretValue", &body).await;
}

#[tokio::test]
async fn ap2_version_stages_that_do_not_fit_are_refused_and_nothing_moves() {
    let (w, ops, _) = world().await;
    let first = done(
        &w,
        &ops.key,
        "GetSecretValue",
        &json!({ "SecretId": "erp/db" }),
    )
    .await;
    let first = first["VersionId"].as_str().unwrap();
    let put = json!({ "SecretId": "erp/db", "SecretString": "another made up value" });
    let second = done(&w, &ops.key, "PutSecretValue", &put).await;
    let second = second["VersionId"].as_str().unwrap();
    let stages = async || {
        let d = done(
            &w,
            &ops.key,
            "DescribeSecret",
            &json!({ "SecretId": "erp/db" }),
        )
        .await;
        d["VersionIdsToStages"].clone()
    };
    let before = stages().await;
    let unknown = "00000000-0000-4000-8000-000000000000";
    let stage = "UpdateSecretVersionStage";
    for (body, name) in [
        (
            json!({ "MoveToVersionId": first }),
            "InvalidParameterException",
        ),
        (
            json!({ "MoveToVersionId": first, "RemoveFromVersionId": first }),
            "InvalidParameterException",
        ),
        (
            json!({ "RemoveFromVersionId": second }),
            "InvalidParameterException",
        ),
        (
            json!({ "MoveToVersionId": unknown, "RemoveFromVersionId": second }),
            "ResourceNotFoundException",
        ),
    ] {
        let mut body = body;
        body["SecretId"] = json!("erp/db");
        body["VersionStage"] = json!("AWSCURRENT");
        fails(&w, &ops.key, stage, &body, name).await;
    }
    assert_eq!(stages().await, before);
}

#[tokio::test]
async fn ap1_every_operation_and_parameter_answers_and_names_its_errors() {
    let (w, ops, _) = world().await;
    let rotation = RotationSummary {
        driver: RotationDriver::Postgres,
        state: RotationState::Idle,
        last_success: None,
        next_run: None,
        last_error: None,
        rules: None,
        paused: false,
    };
    let ctx = Context::system("test");
    let found = done(
        &w,
        &ops.key,
        "DescribeSecret",
        &json!({ "SecretId": "erp/db" }),
    )
    .await;
    let id = found["ARN"].as_str().unwrap().to_owned();
    let vault = &w.s.app().vault;
    let all = vault
        .list_secrets(&ctx, &Default::default(), None, 100)
        .unwrap();
    let secret = all.items.iter().find(|s| s.name == "erp/db").unwrap();
    vault
        .set_rotation(&ctx, &secret.id, Some(rotation))
        .unwrap();

    let token = "11111111-1111-4111-8111-111111111111";
    let create = json!({ "Name": "erp/new", "ClientRequestToken": token, "Description": "d",
        "SecretString": SECRET, "Tags": [{ "Key": "team", "Value": "a" }], "KmsKeyId": "alias/aws/secretsmanager" });
    let made = done(&w, &ops.key, "CreateSecret", &create).await;
    // The same call again: the same answer; the same token for another value: refused.
    assert_eq!(
        done(&w, &ops.key, "CreateSecret", &create).await["VersionId"],
        made["VersionId"]
    );
    let mut other = create.clone();
    other["SecretString"] = json!("another made up value");
    fails(
        &w,
        &ops.key,
        "CreateSecret",
        &other,
        "ResourceExistsException",
    )
    .await;

    let foreign = json!({ "Name": "erp/other", "SecretString": SECRET, "KmsKeyId": "alias/other" });
    fails(&w, &ops.key, "CreateSecret", &foreign, "EncryptionFailure").await;

    let token = "22222222-2222-4222-8222-222222222222";
    let put = json!({ "SecretId": "erp/new", "ClientRequestToken": token, "SecretString": "second made up value",
        "VersionStages": ["AWSCURRENT", "blue"] });
    let first = done(&w, &ops.key, "PutSecretValue", &put).await;
    assert_eq!(
        done(&w, &ops.key, "PutSecretValue", &put).await["VersionId"],
        first["VersionId"]
    );
    let mut other = put.clone();
    other["SecretString"] = json!("another made up value");
    fails(
        &w,
        &ops.key,
        "PutSecretValue",
        &other,
        "ResourceExistsException",
    )
    .await;

    let policy = deny("app", "secretsmanager:GetSecretValue");
    let n = json!("erp/new");
    let mut used = vec!["CreateSecret", "PutSecretValue", "DescribeSecret"];
    for (op, body) in [
        (
            "GetSecretValue",
            json!({ "SecretId": n, "VersionId": token, "VersionStage": "blue" }),
        ),
        (
            "UpdateSecret",
            json!({ "SecretId": n, "ClientRequestToken": "33333333-3333-4333-8333-333333333333",
            "Description": "e", "SecretBinary": "bWFkZSB1cA==", "KmsKeyId": "alias/aws/secretsmanager" }),
        ),
        (
            "UpdateSecretVersionStage",
            json!({ "SecretId": n, "VersionStage": "blue",
            "RemoveFromVersionId": token }),
        ),
        (
            "TagResource",
            json!({ "SecretId": n, "Tags": [{ "Key": "env", "Value": "test" }] }),
        ),
        (
            "UntagResource",
            json!({ "SecretId": n, "TagKeys": ["env"] }),
        ),
        (
            "ListSecretVersionIds",
            json!({ "SecretId": n, "IncludeDeprecated": true, "MaxResults": 10 }),
        ),
        (
            "BatchGetSecretValue",
            json!({ "Filters": [{ "Key": "tag-key", "Values": ["team"] }], "MaxResults": 5 }),
        ),
        (
            "ListSecrets",
            json!({ "Filters": [{ "Key": "name", "Values": ["erp/"] }], "MaxResults": 1,
            "IncludePlannedDeletion": true, "SortOrder": "asc", "SortBy": "name" }),
        ),
        (
            "GetRandomPassword",
            json!({ "PasswordLength": 40, "ExcludePunctuation": true,
            "ExcludeNumbers": false, "IncludeSpace": false, "RequireEachIncludedType": true }),
        ),
        (
            "PutResourcePolicy",
            json!({ "SecretId": n, "ResourcePolicy": policy, "BlockPublicPolicy": true }),
        ),
        ("GetResourcePolicy", json!({ "SecretId": n })),
        (
            "ValidateResourcePolicy",
            json!({ "SecretId": n, "ResourcePolicy": policy }),
        ),
        (
            "ListResourcePolicies",
            json!({ "SecretId": n, "MaxResults": 5 }),
        ),
        ("DeleteResourcePolicy", json!({ "SecretId": n })),
        (
            "RotateSecret",
            json!({ "SecretId": id, "RotateImmediately": false,
            "RotationRules": { "ScheduleExpression": "rate(10 days)" } }),
        ),
        ("CancelRotateSecret", json!({ "SecretId": n })),
        (
            "DeleteSecret",
            json!({ "SecretId": n, "RecoveryWindowInDays": 7 }),
        ),
        ("RestoreSecret", json!({ "SecretId": n })),
    ] {
        done(&w, &ops.key, op, &body).await;
        used.push(op);
        // An unknown parameter is never passed over.
        let mut odd = body.clone();
        odd["Unknown"] = json!(1);
        fails(&w, &ops.key, op, &odd, "InvalidParameterException").await;
        // And a secret that is not there has the name of AWS.
        if body.get("SecretId").is_some() {
            let mut gone = body;
            gone["SecretId"] = json!("erp/none");
            fails(&w, &ops.key, op, &gone, "ResourceNotFoundException").await;
        }
    }
    for op in OPERATIONS {
        assert!(used.contains(&op.name), "{} is not tried", op.name);
    }
    // A rotation that was set up in the vault is not switched off from here.
    fails(
        &w,
        &ops.key,
        "CancelRotateSecret",
        &json!({ "SecretId": id }),
        "InvalidRequestException",
    )
    .await;
    // Without a force setting nothing is removed at once.
    let force = json!({ "SecretId": "erp/new", "ForceDeleteWithoutRecovery": true });
    fails(
        &w,
        &ops.key,
        "DeleteSecret",
        &force,
        "InvalidRequestException",
    )
    .await;
    for op in [
        "ReplicateSecretToRegions",
        "StopReplicationToReplica",
        "RemoveRegionsFromReplication",
    ] {
        fails(
            &w,
            &ops.key,
            op,
            &json!({ "SecretId": "erp/new" }),
            "UnknownOperationException",
        )
        .await;
    }
}

/// A deleted secret comes back without rotation, whoever deleted it: also one that was deleted before this rule.
#[tokio::test]
async fn deleted_and_restored_is_not_rotated() {
    let (w, ops, _) = world().await;
    let id = json!({ "SecretId": "erp/db" });
    let shown = done(&w, &ops.key, "DescribeSecret", &id).await;
    let vault = &w.s.app().vault;
    let system = Context::system("test");
    let all = vault
        .list_secrets(&system, &Default::default(), None, 100)
        .unwrap();
    let secret = all.items.iter().find(|s| s.name == "erp/db").unwrap();
    assert!(shown["ARN"].is_string());
    let rotated = || {
        let link: Link = serde_json::from_value(json!({"service": "made-up", "account": "app",
            "database": null, "checked_at": 1, "checked_version": 1, "epoch": 0, "denied": false,
            "held": false, "config": {"driver": "mssql", "strategy": "single_user",
            "target_id": "made-up", "interval_days": 30, "window": null, "password_length": 32,
            "after_reveal": false}, "managed_since": 1, "last_reveal": null}))
        .unwrap();
        let op = put(LINK, &secret.id, &link, None).unwrap();
        vault.kv_write(&system, vec![op], Vec::new()).unwrap();
    };
    let off = || {
        let row = read::<Link>(w.s.app(), LINK, &secret.id).unwrap().unwrap();
        row.0.config.is_none()
    };
    rotated();
    done(&w, &ops.key, "DeleteSecret", &id).await;
    assert!(off(), "deleted by the AWS API");
    rotated();
    done(&w, &ops.key, "RestoreSecret", &id).await;
    assert!(off(), "restored by the AWS API");
    done(&w, &ops.key, "DeleteSecret", &id).await;
    rotated();
    let page = format!("/api/v1/secrets/{}/restore", secret.id);
    w.owner.post(&page, &json!({})).await.is(200);
    assert!(off(), "restored on the page");
    // A call that changes nothing switches nothing off.
    rotated();
    call(&w, &ops.key, "RestoreSecret", &id).await;
    assert!(!off(), "it was not deleted");
}

#[tokio::test]
async fn ap4_a_write_signed_in_the_first_seconds_after_opening_is_refused() {
    let (w, ops, _) = world().await;
    let opened = w.s.app().auth().unwrap().opened_at();
    assert!(opened + WRITE_AHEAD_MS < w.s.now());
    // The key exchange of the server is the post-quantum one.
    let tls = w.s.client().tls(false).await.unwrap();
    let group = tls.get_ref().1.negotiated_key_exchange_group().unwrap();
    assert_eq!(group.name(), rustls::NamedGroup::X25519MLKEM768);
    for (op, body, name) in [
        (
            "PutSecretValue",
            json!({ "SecretId": "erp/db", "SecretString": "x" }),
            "ThrottlingException",
        ),
        ("GetSecretValue", json!({ "SecretId": "erp/db" }), ""),
    ] {
        let (body, target) = (body.to_string(), format!("secretsmanager.{op}"));
        let c = sign(&w.s.client(), &ops.key, opened + 10_000, &target, &body);
        assert_eq!(kind(&c.send(Method::POST, "/", body).await), name, "{op}");
    }
}
