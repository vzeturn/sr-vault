//! Cases MI1 to MI8 of docs/tests/sv-server.md, over real TLS.
use super::support::Server;
use crate::samples::World;
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair as _};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde_json::{Value, json};
use sv_core::Context;

const MACHINES: &str = "/api/v1/machines";
const SIGN_IN: &str = "/api/v1/auth/machine";

fn machine(name: &str, more: Value) -> Value {
    let mut new = json!({ "name": name, "allowed_cidrs": ["127.0.0.0/8"], "cert_fingerprints": [],
        "token_ttl_secs": 900, "enabled": true });
    for (k, v) in more.as_object().unwrap() {
        new[k] = v.clone();
    }
    new
}

async fn made(w: &World, name: &str, more: Value) -> (String, Value) {
    let new = w.owner.post(MACHINES, &machine(name, more)).await;
    let new = new.is(200).json();
    let id = new["machine"]["id"].as_str().unwrap().to_owned();
    (id, new["credentials"].clone())
}

fn names(role: &Value, secret: &Value) -> Value {
    json!({ "role_id": role, "secret_id": secret })
}

async fn sign_in(s: &Server, role: &Value, secret: &Value) -> super::support::Reply {
    s.client().post(SIGN_IN, &names(role, secret)).await
}

#[tokio::test(flavor = "multi_thread")]
async fn the_new_secret_of_a_machine_is_guarded() {
    let w = World::new().await;
    w.owner.step_up(&w.s).await;
    let (id, c) = made(&w, "ci", json!({ "secret_max_uses": 3 })).await;
    let path = format!("{MACHINES}/{id}/secret");
    let body = json!({ "overlap_hours": 1 });
    w.bob.post(&path, &body).await.fails(403, "forbidden");
    w.s.client()
        .post(&path, &body)
        .await
        .fails(401, "unauthenticated");
    let no_token = w.owner.client.without("x-csrf-token");
    no_token.post(&path, &body).await.fails(403, "csrf");
    w.s.clock.advance(11 * 60_000);
    w.owner
        .post(&path, &body)
        .await
        .fails(403, "step_up_required");
    w.owner.step_up(&w.s).await;
    let too_long = json!({ "overlap_hours": 25 });
    w.owner.post(&path, &too_long).await.fails(400, "invalid");
    sign_in(&w.s, &c["role_id"], &c["secret_id"]).await.is(200);

    let new = w.owner.post(&path, &body).await.is(200).json();
    assert_eq!(new["role_id"], c["role_id"]);
    assert!(new["previous_until"].as_i64().is_some());
    sign_in(&w.s, &c["role_id"], &c["secret_id"]).await.is(200);
    for _ in 0..3 {
        sign_in(&w.s, &c["role_id"], &new["secret_id"])
            .await
            .is(200);
    }
    let list = w.owner.get(MACHINES).await.is(200).json();
    let seen = &list["items"][0];
    assert_eq!(seen["secret_max_uses"], 3);
    assert_eq!(seen["secret_uses"], 3);
    assert_eq!(seen["secret_days"], 90);
    assert!(seen["secret_expires_at"].as_i64().is_some());
    // Past the limit: the same answer as a wrong secret, the reason only in the audit.
    sign_in(&w.s, &c["role_id"], &new["secret_id"])
        .await
        .fails(401, "bad_credentials");
    let audit = serde_json::to_string(&w.s.audit("auth.machine")).unwrap();
    assert!(audit.contains("secret_used_up"), "{audit}");
    assert!(!audit.contains(new["secret_id"].as_str().unwrap()));
}

const TOKEN_SIGN_IN: &str = "/api/v1/auth/machine/jwt";

/// MI4
#[tokio::test(flavor = "multi_thread")]
async fn a_machine_signs_in_with_a_signed_token() {
    let w = World::new().await;
    w.owner.step_up(&w.s).await;
    let key = Ed25519KeyPair::generate().unwrap();
    let b64 = |b: &[u8]| URL_SAFE_NO_PAD.encode(b);
    let jwks = json!({ "keys": [{ "kty": "OKP", "crv": "Ed25519", "kid": "k1",
        "x": b64(key.public_key().as_ref()) }] });
    let trust = json!({ "issuer": "https://issuer.example", "audience": "sr-vault",
        "claims": [{ "name": "sub", "value": "repo:example/app:*" }], "jwks": jwks.to_string() });
    let now = w.s.now() / 1000;
    let token = |audience: &str| {
        let head = b64(br#"{"alg":"EdDSA","kid":"k1"}"#);
        let claims = json!({ "iss": "https://issuer.example", "aud": audience,
            "sub": "repo:example/app:ref:refs/heads/main", "iat": now, "exp": now + 600 });
        let signed = format!("{head}.{}", b64(claims.to_string().as_bytes()));
        format!("{signed}.{}", b64(key.sign(signed.as_bytes()).as_ref()))
    };
    let (_, c) = made(&w, "ci", json!({ "jwt": trust })).await;
    made(&w, "plain", json!({})).await;
    let good = token("sr-vault");
    let ask = |body: Value| {
        let client = w.s.client();
        async move { client.post(TOKEN_SIGN_IN, &body).await }
    };
    for body in [
        json!({ "machine": "ci", "token": good }),
        json!({ "role_id": c["role_id"], "token": good }),
    ] {
        let session = ask(body).await.is(200).json();
        assert!(session["token"].as_str().is_some() && session["expires_in"] == 900);
    }
    let other = token("another-service");
    for body in [
        json!({ "machine": "ci", "role_id": c["role_id"], "token": good }),
        json!({ "token": good }),
        json!({ "machine": "ci", "token": other }),
        json!({ "machine": "plain", "token": good }),
        json!({ "machine": "nobody", "token": good }),
    ] {
        ask(body).await.fails(401, "bad_credentials");
    }
    let audit = serde_json::to_string(&w.s.audit("auth.machine")).unwrap();
    for why in ["token_audience", "token_not_trusted", "unknown_account"] {
        assert!(audit.contains(why), "{why}: {audit}");
    }
    for secret in [&good, &other] {
        let signature = secret.rsplit('.').next().unwrap();
        assert!(!audit.contains(signature));
    }
}

/// The head of a backup says the schema of the vault file in clear.
fn schema(s: &Server) -> u32 {
    let mut data = Vec::new();
    s.app()
        .vault
        .backup(&Context::system("test"), &mut data)
        .unwrap();
    let head = String::from_utf8_lossy(&data[..data.len().min(4096)]).into_owned();
    let after = head.split_once("\"schema\":").unwrap().1;
    let digits: String = after.chars().take_while(char::is_ascii_digit).collect();
    digits.parse().unwrap()
}

fn pasted() -> Value {
    let x = URL_SAFE_NO_PAD.encode(Ed25519KeyPair::generate().unwrap().public_key().as_ref());
    let jwks = json!({ "keys": [{ "kty": "OKP", "crv": "Ed25519", "kid": "k1", "x": x }] });
    json!({ "issuer": "https://issuer.example", "audience": "sr-vault", "jwks": jwks.to_string(),
        "claims": [{ "name": "sub", "value": "repo:example/app:*" }, { "name": "ref", "value": "refs/heads/main" }] })
}

/// MI5
#[tokio::test(flavor = "multi_thread")]
async fn only_limits_or_trust_close_the_file_for_the_version_before() {
    for more in [json!({}), json!({ "secret_days": 0, "jwt": pasted() })] {
        let w = World::new().await;
        w.owner.step_up(&w.s).await;
        let (_, c) = made(&w, "old", json!({ "secret_days": 0 })).await;
        let before = schema(&w.s);
        assert!(before < 3, "{before}");
        // The use of a machine without them raises nothing, nor does a stranger with a token.
        sign_in(&w.s, &c["role_id"], &c["secret_id"]).await.is(200);
        let stranger = json!({ "machine": "old", "token": "a.b.c" });
        let refused = w.s.client().post(TOKEN_SIGN_IN, &stranger).await;
        refused.fails(401, "bad_credentials");
        assert_eq!(schema(&w.s), before);
        made(&w, "new", more).await;
        assert_eq!(schema(&w.s), 3);
    }
}

/// MI6
#[tokio::test(flavor = "multi_thread")]
async fn the_audit_says_who_is_trusted() {
    let w = World::new().await;
    w.owner.step_up(&w.s).await;
    let trust = pasted();
    made(&w, "ci", json!({ "jwt": trust })).await;
    let audit = serde_json::to_string(&w.s.audit("machine.create")).unwrap();
    let jwks = trust["jwks"].as_str().unwrap();
    let print = sv_auth::crypto::sha256_hex(jwks.as_bytes());
    for part in ["sub=repo:example/app:*, ref=refs/heads/main", &print] {
        assert!(audit.contains(part), "{part}: {audit}");
    }
    assert!(!audit.contains("token_ca_sha256"), "{audit}");
    let ca = rcgen::generate_simple_self_signed(vec!["issuer.example".to_owned()]).unwrap();
    let ca = ca.cert.pem();
    let mut other = trust.clone();
    other["jwks"] = json!("");
    other["jwks_url"] = json!("https://issuer.example/jwks");
    other["ca"] = json!(ca);
    made(&w, "cd", json!({ "jwt": other })).await;
    let audit = serde_json::to_string(&w.s.audit("machine.create")).unwrap();
    assert!(audit.contains(&sv_auth::crypto::sha256_hex(ca.as_bytes())));
    // Long rules are cut in the audit text. The hash still shows a change of the last one.
    let long = format!("example/{}", "a".repeat(500));
    let mut many = trust.clone();
    many["claims"] = json!([{ "name": "repository", "value": long }, { "name": "workflow", "value": long },
        { "name": "ref", "value": "refs/heads/main" }]);
    made(&w, "cl", json!({ "jwt": many })).await;
    let audit = serde_json::to_string(&w.s.audit("machine.create")).unwrap();
    let rules = format!("repository={long}\nworkflow={long}\nref=refs/heads/main");
    assert!(audit.contains(&sv_auth::crypto::sha256_hex(rules.as_bytes())));
}

/// MI7
#[tokio::test(flavor = "multi_thread")]
async fn a_second_new_secret_waits_for_the_end_of_the_old_one() {
    let w = World::new().await;
    w.owner.step_up(&w.s).await;
    let (id, c) = made(&w, "ci", json!({})).await;
    let path = format!("{MACHINES}/{id}/secret");
    let body = json!({ "overlap_hours": 1 });
    let first = w.owner.post(&path, &body).await.is(200).json();
    let again = w.owner.post(&path, &body).await.fails(409, "conflict");
    assert!(again.text().contains("old secret id still works"));
    // Nothing changed.
    for secret in [&c["secret_id"], &first["secret_id"]] {
        sign_in(&w.s, &c["role_id"], secret).await.is(200);
    }
    let at_once = json!({ "overlap_hours": 0 });
    let last = w.owner.post(&path, &at_once).await.is(200).json();
    for secret in [&c["secret_id"], &first["secret_id"]] {
        sign_in(&w.s, &c["role_id"], secret)
            .await
            .fails(401, "bad_credentials");
    }
    sign_in(&w.s, &c["role_id"], &last["secret_id"])
        .await
        .is(200);
}

/// MI8
#[tokio::test(flavor = "multi_thread")]
async fn the_first_page_says_which_secret_ends_soon() {
    const DAY: i64 = 86_400_000;
    let w = World::new().await;
    w.owner.step_up(&w.s).await;
    let new = w.owner.post(MACHINES, &machine("ci", json!({}))).await;
    let new = new.is(200).json();
    let end = new["machine"]["secret_expires_at"].as_i64().unwrap();
    assert!((end - w.s.now() - 90 * DAY).abs() < DAY);
    made(&w, "near", json!({ "secret_days": 31 })).await;
    made(&w, "off", json!({ "secret_days": 2, "enabled": false })).await;
    made(&w, "free", json!({ "secret_days": 0 })).await;
    made(&w, "token", json!({ "secret_days": 1, "jwt": pasted() })).await;
    let warnings = || {
        let app = w.s.app();
        let list = app.auth().unwrap().machines.list().unwrap();
        sv_server::routes::dashboard::secret_ends(&list, w.s.now())
            .into_iter()
            .map(|w| w.message)
            .collect::<Vec<_>>()
    };
    assert_eq!(
        warnings(),
        ["The secret id of the machine token ends in 1 days."]
    );
    let page = w.owner.get("/api/v1/dashboard").await.is(200).text();
    assert!(page.contains("machine_secret_ending"), "{page}");
    w.s.clock.advance(2 * DAY);
    // The machine with a trusted issuer goes on without its secret.
    assert_eq!(
        warnings(),
        ["The secret id of the machine near ends in 29 days."]
    );
    w.s.clock.advance(29 * DAY);
    assert_eq!(warnings(), ["The secret id of the machine near has ended."]);
}
