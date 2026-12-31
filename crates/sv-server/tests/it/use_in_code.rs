//! "Use in code" (docs/tests/sv-samples.md, U and H2).
use crate::samples::World;
use crate::signer::{Key, sign};
use crate::support::Client;
use hyper::Method;
use serde_json::{Value, json};
use sv_samples::{Lang, Way};
use sv_types::Capability;

const ALL: &str = "/api/v1/secrets";
const VALUE: &str = "made up value 7f3a";

async fn made(w: &World, name: &str) -> String {
    let new = json!({ "name": name, "kind": "login", "sensitivity": "normal", "description": "", "tags": {},
        "expires_at": null, "require_reason": false, "require_approval": false,
        "values": { "username": "sql-app", "password": VALUE } });
    let r = w.owner.post(ALL, &new).await.is(200);
    r.json()["id"].as_str().unwrap().to_owned()
}
fn code(r: &Value) -> &str {
    r["code"].as_str().unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn ten_languages_hold_the_name_and_the_address_that_the_owner_told_and_no_value() {
    let w = World::new().await;
    let id = made(&w, "erp/db").await;
    w.owner.step_up(&w.s).await;
    let address = json!({ "url": "https://vault.corp.example:8443", "names": [] });
    w.owner.put("/api/v1/tls/address", &address).await.is(200);
    assert_eq!(Lang::ALL.len(), 10);
    for lang in Lang::ALL {
        for way in Way::ALL {
            let query = format!("lang={}&way={}&engine=postgres", lang.key(), way.key());
            // The name that the caller gives the server does not reach the code.
            let c = w.owner.client.with("host", "evil.example");
            let r = c.get(&format!("{ALL}/{id}/sample?{query}")).await.is(200);
            let text = r.text();
            assert!(
                !text.contains(VALUE) && !text.contains("sql-app") && !text.contains("evil"),
                "{query}"
            );
            let body = r.json();
            assert!(code(&body).contains("erp/db"), "{query}");
            assert!(
                code(&body).contains("https://vault.corp.example:8443"),
                "{query}"
            );
        }
    }
    for query in [
        "",
        "lang=python",
        "lang=cobol&way=rest",
        "lang=python&way=rest&engine=oracle",
    ] {
        let r = w.owner.get(&format!("{ALL}/{id}/sample?{query}")).await;
        r.fails(400, "invalid");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn only_who_may_see_the_secret_gets_the_code_and_no_value_counts_as_read() {
    let w = World::new().await;
    let id = made(&w, "crm/prod/db").await;
    let path = format!("{ALL}/{id}/sample?lang=go&way=rest");
    let seen = w.bob.get(&format!("{ALL}/{id}")).await;
    let refused = w.bob.get(&path).await;
    assert!(
        matches!(refused.status.as_u16(), 403 | 404),
        "{}",
        refused.text()
    );
    assert_eq!(refused.status, seen.status);
    assert!(!refused.text().contains("crm/prod"), "{}", refused.text());
    w.s.client().get(&path).await.fails(401, "unauthenticated");
    w.s.give(&w.bob, "crm", &[Capability::List]);
    let reads = w.s.audit("secret.reveal").len();
    w.bob.get(&path).await.is(200);
    assert_eq!(w.s.audit("secret.reveal").len(), reads);
}

/// What an application sends to sign in by REST.
fn names(credentials: &Value) -> Value {
    json!({ "role_id": credentials["role_id"], "secret_id": credentials["secret_id"] })
}

async fn app(w: &World, name: &str, from: &str, folder: &str) -> Value {
    let new = json!({ "name": name, "allowed_cidrs": [from], "cert_fingerprints": [],
        "token_ttl_secs": 900, "enabled": true });
    let app = w.owner.post("/api/v1/machines", &new).await.is(200).json();
    let grant = json!({ "subject_kind": "machine", "subject": app["machine"]["id"], "subject_display": "",
        "folder": folder, "capabilities": ["use"], "system_role": null, "expires_at": null });
    w.owner.post("/api/v1/grants", &grant).await.is(200);
    app["credentials"].clone()
}

#[tokio::test(flavor = "multi_thread")]
async fn who_manages_a_secret_sees_its_applications_and_no_others() {
    let w = World::new().await;
    let id = made(&w, "erp/db").await;
    made(&w, "erp/db-stock").await;
    w.owner.step_up(&w.s).await;
    let good = app(&w, "app-good", "127.0.0.0/8", "erp/db").await;
    let far = app(&w, "app-far", "192.0.2.0/24", "erp/db").await;
    let other = app(&w, "app-other", "127.0.0.0/8", "erp/db-stock").await;
    let c = w.s.client();
    let signed = c
        .post("/api/v1/auth/machine", &names(&good))
        .await
        .is(200)
        .json();
    c.post("/api/v1/auth/machine", &names(&far))
        .await
        .fails(401, "bad_credentials");
    c.post("/api/v1/auth/machine", &names(&other)).await.is(200);
    let c = c.with(
        "authorization",
        &format!("Bearer {}", signed["token"].as_str().unwrap()),
    );
    c.get("/api/v1/app/secrets/erp/db").await.is(200);
    c.get("/api/v1/app/secrets/erp/db-stock").await;
    let path = format!("{ALL}/{id}/uses");
    let r = w.owner.get(&path).await.is(200);
    let text = r.text();
    assert!(
        !text.contains("app-other") && !text.contains("db-stock"),
        "{text}"
    );
    assert!(!text.contains(good["role_id"].as_str().unwrap()), "{text}");
    let body = r.json();
    let readers: Vec<_> = body["readers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["name"].as_str().unwrap())
        .collect();
    assert_eq!(readers.len(), 2, "{readers:?}");
    let has = |who: &str, action: &str, outcome: &str, why: Option<&str>| {
        body["events"].as_array().unwrap().iter().any(|e| {
            e["who"] == who
                && e["action"] == action
                && e["outcome"] == outcome
                && e["why"].as_str() == why
        })
    };
    assert!(has("app-good", "auth.machine", "success", None), "{text}");
    assert!(has("app-good", "secret.use", "success", None), "{text}");
    assert!(
        has(
            "app-far",
            "auth.machine",
            "denied",
            Some("address_not_allowed")
        ),
        "{text}"
    );
    // Bob may read the secret, but not see who else does.
    w.bob.get(&path).await.fails(403, "forbidden");
    w.owner
        .get(&format!("{path}?from=x"))
        .await
        .fails(400, "invalid");
    let none = w
        .owner
        .get(&format!("{path}?from=99999999999999"))
        .await
        .is(200)
        .json();
    assert_eq!(none["events"].as_array().unwrap().len(), 0);
}

/// What an application gets by REST and by AWS.
async fn reads(w: &World, credentials: &Value, token: &Client, name: &str) -> [bool; 2] {
    let rest = token.get(&format!("/api/v1/app/secrets/{name}")).await;
    let body = json!({ "SecretId": name }).to_string();
    let (key, target) = (Key::of(credentials), "secretsmanager.GetSecretValue");
    let c = sign(&w.s.client(), &key, w.s.now(), target, &body);
    let aws = c.send(Method::POST, "/", body).await;
    [rest, aws].map(|r| {
        assert_eq!(
            r.status == 200,
            r.text().contains(VALUE),
            "{name}: {}",
            r.text()
        );
        r.status == 200
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn a_right_on_one_secret_opens_none_below_its_name() {
    let w = World::new().await;
    made(&w, "erp/db").await;
    made(&w, "erp/db/before").await;
    w.owner.step_up(&w.s).await;
    let one = app(&w, "app-one", "127.0.0.0/8", "#erp/db").await;
    let folder = app(&w, "app-folder", "127.0.0.0/8", "erp/db").await;
    made(&w, "erp/db/after").await;
    for (keys, below) in [(&one, false), (&folder, true)] {
        let signed =
            w.s.client()
                .post("/api/v1/auth/machine", &names(keys))
                .await;
        let bearer = format!(
            "Bearer {}",
            signed.is(200).json()["token"].as_str().unwrap()
        );
        let token = w.s.client().with("authorization", &bearer);
        assert_eq!(reads(&w, keys, &token, "erp/db").await, [true, true]);
        for name in ["erp/db/before", "erp/db/after"] {
            assert_eq!(
                reads(&w, keys, &token, name).await,
                [below, below],
                "{name}"
            );
        }
    }
    // A mark at another place is no folder.
    let grant = json!({ "subject_kind": "user", "subject": "u-1", "subject_display": "", "folder": "erp/#db",
        "capabilities": ["use"], "system_role": null, "expires_at": null });
    w.owner
        .post("/api/v1/grants", &grant)
        .await
        .fails(400, "invalid");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_refused_aws_key_shows_at_the_secret_of_its_application() {
    let w = World::new().await;
    let id = made(&w, "erp/db").await;
    made(&w, "erp/other").await;
    w.owner.step_up(&w.s).await;
    let good = app(&w, "app-aws", "127.0.0.0/8", "#erp/db").await;
    let far = app(&w, "app-far", "192.0.2.0/24", "#erp/db").await;
    let other = app(&w, "app-other", "127.0.0.0/8", "#erp/other").await;
    let body = json!({ "SecretId": "erp/db" }).to_string();
    for (keys, wrong) in [(&good, true), (&far, false), (&other, true)] {
        let mut key = Key::of(keys);
        if wrong {
            key.secret = "not-the-key".into();
        }
        let c = sign(
            &w.s.client(),
            &key,
            w.s.now(),
            "secretsmanager.GetSecretValue",
            &body,
        );
        let r = c.send(Method::POST, "/", body.clone()).await;
        assert_ne!(r.status, 200, "{}", r.text());
    }
    let r = w.owner.get(&format!("{ALL}/{id}/uses")).await.is(200);
    let text = r.text();
    let body = r.json();
    let seen: Vec<_> = body["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| {
            (
                e["who"].as_str().unwrap(),
                e["action"].as_str().unwrap(),
                e["why"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        seen,
        [
            ("app-far", "aws.refused", "address_not_allowed"),
            ("app-aws", "aws.refused", "sigv4_wrong")
        ],
        "{text}"
    );
    assert_eq!(body["more"], false);
    let ids: Vec<_> = body["readers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| &m["id"])
        .collect();
    assert!(ids.contains(&&body["events"][0]["who_id"]), "{text}");
    assert!(
        !text.contains(good["access_key_id"].as_str().unwrap()),
        "{text}"
    );
}

/// The test server of the harness stands in for this one: the same paths, the same names.
#[tokio::test(flavor = "multi_thread")]
async fn the_code_calls_what_this_server_has() {
    let w = World::new().await;
    let id = made(&w, "erp/db").await;
    let path = format!("{ALL}/{id}/sample?lang=python&way=rest");
    let body = w.owner.get(&path).await.is(200).json();
    for path in ["/api/v1/auth/machine", "/api/v1/app/secrets/"] {
        assert!(code(&body).contains(path), "{}", code(&body));
    }
    w.owner.step_up(&w.s).await;
    let new = json!({ "name": "app-1", "allowed_cidrs": ["127.0.0.0/8"], "cert_fingerprints": [],
        "token_ttl_secs": 900, "enabled": true });
    let app = w.owner.post("/api/v1/machines", &new).await.is(200).json();
    let grant = json!({ "subject_kind": "machine", "subject": app["machine"]["id"], "subject_display": "",
        "folder": "erp", "capabilities": ["use"], "system_role": null, "expires_at": null });
    w.owner.post("/api/v1/grants", &grant).await.is(200);
    let keys = json!({ "role_id": app["credentials"]["role_id"], "secret_id": app["credentials"]["secret_id"] });
    let signed =
        w.s.client()
            .post("/api/v1/auth/machine", &keys)
            .await
            .is(200)
            .json();
    let token = signed["token"].as_str().unwrap();
    let c =
        w.s.client()
            .with("authorization", &format!("Bearer {token}"));
    let read = c.get("/api/v1/app/secrets/erp/db").await.is(200).json();
    assert_eq!(read["values"]["password"], VALUE);
}
