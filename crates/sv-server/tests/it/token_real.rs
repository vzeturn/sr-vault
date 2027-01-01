//! Case MI9 of docs/tests/sv-server.md: a token signed by a real GitHub or a real Kubernetes.
//! `.github/workflows/real-tokens.yml` gets the token and the keys. No message here holds the token.
use crate::samples::World;
use serde_json::{Value, json};

const MACHINES: &str = "/api/v1/machines";
const SIGN_IN: &str = "/api/v1/auth/machine/jwt";

fn var(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("{name} is not set"))
}

fn file(name: &str) -> String {
    let text = std::fs::read_to_string(var(name));
    let text = text.unwrap_or_else(|_| panic!("the file of {name} cannot be read"));
    text.trim().to_owned()
}

/// The same token with one character in the middle of the signature changed.
fn changed(token: &str) -> String {
    let start = token.rfind('.').unwrap() + 1;
    let at = start + (token.len() - start) / 2;
    let other = if &token[at..=at] == "A" { "B" } else { "A" };
    format!("{}{other}{}", &token[..at], &token[at + 1..])
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs a token of a real issuer: TOKEN_FILE, TOKEN_JWKS, TOKEN_ISSUER, TOKEN_AUDIENCE, TOKEN_RULES"]
async fn a_real_token_signs_in() {
    let (token, jwks) = (file("TOKEN_FILE"), file("TOKEN_JWKS"));
    let (issuer, audience) = (var("TOKEN_ISSUER"), var("TOKEN_AUDIENCE"));
    let rules = var("TOKEN_RULES");
    let rules: Vec<(&str, &str)> = rules.lines().filter_map(|l| l.split_once('=')).collect();
    assert!(!rules.is_empty());
    let w = World::new().await;
    w.owner.step_up(&w.s).await;
    let trust = |issuer: &str, audience: &str, wrong: Option<usize>| {
        let claims: Vec<Value> = (0..rules.len())
            .map(|i| {
                let (name, value) = rules[i];
                let value = if wrong == Some(i) {
                    "somebody-else"
                } else {
                    value
                };
                json!({ "name": name.trim(), "value": value.trim() })
            })
            .collect();
        json!({ "issuer": issuer, "audience": audience, "jwks": jwks, "claims": claims })
    };
    let mut machines = vec![
        ("right".to_owned(), trust(&issuer, &audience, None)),
        (
            "other-issuer".to_owned(),
            trust("https://issuer.example", &audience, None),
        ),
        (
            "other-audience".to_owned(),
            trust(&issuer, "another-service", None),
        ),
    ];
    for i in 0..rules.len() {
        machines.push((
            format!("other-rule-{i}"),
            trust(&issuer, &audience, Some(i)),
        ));
    }
    for (name, jwt) in &machines {
        let new = json!({ "name": name, "allowed_cidrs": ["127.0.0.0/8"], "cert_fingerprints": [],
            "token_ttl_secs": 900, "enabled": true, "jwt": jwt });
        w.owner.post(MACHINES, &new).await.is(200);
    }
    let ask = |machine: &str, token: &str| {
        let (client, body) = (w.s.client(), json!({ "machine": machine, "token": token }));
        async move { client.post(SIGN_IN, &body).await }
    };
    let session: Value = ask("right", &token).await.is(200).json();
    assert!(session["token"].as_str().is_some() && session["expires_in"] == 900);
    for (machine, _) in &machines[1..] {
        ask(machine, &token).await.fails(401, "bad_credentials");
    }
    let bad = changed(&token);
    ask("right", &bad).await.fails(401, "bad_credentials");
    // A day later the token is over.
    w.s.clock.advance(25 * 3_600_000);
    ask("right", &token).await.fails(401, "bad_credentials");
    let audit = serde_json::to_string(&w.s.audit("auth.machine")).unwrap();
    let signature = token.rsplit('.').next().unwrap();
    assert!(!audit.contains(signature), "the audit holds the token");
}
