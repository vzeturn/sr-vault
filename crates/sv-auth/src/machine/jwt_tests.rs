//! Cases J1 to J12 of docs/tests/sv-auth.md. Keys are made for each run.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use super::jwt::check_trust;
use super::tests::{World, ip, world};
use super::*;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::rsa::KeySize;
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, Ed25519KeyPair, KeyPair, RSA_PKCS1_SHA256,
    RsaKeyPair,
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde_json::{Value, json};
use sv_types::admin::{ClaimRule, JwtTrust};

const NOW_S: i64 = 1_800_000_000;
const ISSUER: &str = "https://token.actions.githubusercontent.com";
const SUB: &str = "repo:example/app:ref:refs/heads/main";

enum Signer {
    Rsa(Box<RsaKeyPair>),
    Ec(Box<EcdsaKeyPair>),
    Ed(Box<Ed25519KeyPair>),
}

fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

impl Signer {
    fn rsa() -> Self {
        Self::Rsa(Box::new(RsaKeyPair::generate(KeySize::Rsa2048).unwrap()))
    }
    fn ec() -> Self {
        let key = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
        Self::Ec(Box::new(key))
    }
    fn ed() -> Self {
        Self::Ed(Box::new(Ed25519KeyPair::generate().unwrap()))
    }
    fn alg(&self) -> &'static str {
        match self {
            Self::Rsa(_) => "RS256",
            Self::Ec(_) => "ES256",
            Self::Ed(_) => "EdDSA",
        }
    }
    fn jwk(&self, kid: &str) -> Value {
        match self {
            Self::Rsa(k) => {
                let n = k.public_key().modulus().big_endian_without_leading_zero();
                json!({ "kty": "RSA", "use": "sig", "kid": kid, "n": b64(n), "e": "AQAB" })
            }
            Self::Ec(k) => {
                let point = k.public_key().as_ref();
                json!({ "kty": "EC", "crv": "P-256", "kid": kid, "x": b64(&point[1..33]), "y": b64(&point[33..]) })
            }
            Self::Ed(k) => {
                json!({ "kty": "OKP", "crv": "Ed25519", "kid": kid, "x": b64(k.public_key().as_ref()) })
            }
        }
    }
    fn sign(&self, message: &[u8]) -> Vec<u8> {
        let rng = SystemRandom::new();
        match self {
            Self::Rsa(k) => {
                let mut out = vec![0; k.public_modulus_len()];
                k.sign(&RSA_PKCS1_SHA256, &rng, message, &mut out).unwrap();
                out
            }
            Self::Ec(k) => k.sign(&rng, message).unwrap().as_ref().to_vec(),
            Self::Ed(k) => k.sign(message).as_ref().to_vec(),
        }
    }
    fn raw(&self, header: &str, claims: &str) -> String {
        let signed = format!("{}.{}", b64(header.as_bytes()), b64(claims.as_bytes()));
        let signature = b64(&self.sign(signed.as_bytes()));
        format!("{signed}.{signature}")
    }
    fn token(&self, kid: &str, claims: &Value) -> String {
        let header = json!({ "alg": self.alg(), "kid": kid, "typ": "JWT" });
        self.raw(&header.to_string(), &claims.to_string())
    }
}

fn claims() -> Value {
    json!({ "iss": ISSUER, "aud": "sr-vault", "sub": SUB, "repository": "example/app",
            "ref": "refs/heads/main", "iat": NOW_S, "nbf": NOW_S, "exp": NOW_S + 600, "jti": "1" })
}

fn with(name: &str, value: Value) -> Value {
    let mut all = claims();
    all[name] = value;
    all
}

fn without(name: &str) -> Value {
    let mut all = claims();
    all.as_object_mut().unwrap().remove(name);
    all
}

fn rule(name: &str, value: &str) -> ClaimRule {
    ClaimRule {
        name: name.to_owned(),
        value: value.to_owned(),
    }
}

fn jwks(keys: &[Value]) -> String {
    json!({ "keys": keys }).to_string()
}

fn trust(key: &Signer) -> JwtTrust {
    JwtTrust {
        issuer: ISSUER.to_owned(),
        audience: "sr-vault".to_owned(),
        claims: vec![rule("sub", "repo:example/app:*")],
        jwks: jwks(&[key.jwk("k1")]),
        jwks_url: String::new(),
        ca: String::new(),
    }
}

fn input(jwt: Option<JwtTrust>) -> MachineInput {
    MachineInput {
        name: "ci-build".to_owned(),
        allowed_cidrs: vec!["10.0.0.0/24".to_owned()],
        cert_fingerprints: vec![],
        token_ttl_secs: 900,
        secret_days: None,
        secret_max_uses: None,
        jwt,
    }
}

fn made(w: &World, t: &JwtTrust) -> String {
    w.machines.create(&input(Some(t.clone()))).unwrap().0.id
}

fn sign_in(w: &World, id: &str, t: &JwtTrust, token: &str) -> Result<MachineIdentity, AuthError> {
    let keys = Keys::read(&t.jwks).unwrap();
    w.machines.check_token(id, t, &keys, token, ip())
}

fn refusal(r: Result<MachineIdentity, AuthError>) -> Refusal {
    match r {
        Err(AuthError::Refused(why)) => why,
        Err(e) => panic!("{e}"),
        Ok(_) => panic!("signed in"),
    }
}

/// J1
#[test]
fn each_kind_of_key_signs_in() {
    for key in [Signer::rsa(), Signer::ec(), Signer::ed()] {
        let w = world();
        let t = trust(&key);
        let id = made(&w, &t);
        let who = sign_in(&w, &id, &t, &key.token("k1", &claims())).unwrap();
        assert_eq!(who.token_ttl_ms, 900_000);
        assert!(!who.temporary && who.valid_until.is_none());
        let seen = w.machines.get(&id).unwrap().unwrap();
        assert!(seen.last_used.is_some() && seen.secret_uses == 0);
        assert_eq!(seen.jwt.unwrap().issuer, ISSUER);
    }
}

/// J1: the machine is found by its role id or by its name, in any case of letters.
#[test]
fn a_machine_is_found_by_name_or_role_id() {
    let w = world();
    let t = trust(&Signer::ed());
    let (made, c) = w.machines.create(&input(Some(t.clone()))).unwrap();
    let role = c.role_id.as_str();
    for (role_id, name) in [(role, ""), ("", "ci-build"), ("", "CI-Build")] {
        let (found, seen) = w.machines.token_trust(role_id, name, ip()).unwrap();
        assert!(found == made.id && seen == t);
    }
    for (role_id, name) in [("", "nobody"), ("nobody", ""), ("", ""), (role, "ci-build")] {
        let unknown = w.machines.token_trust(role_id, name, ip());
        assert!(matches!(
            unknown,
            Err(AuthError::Refused(Refusal::UnknownAccount))
        ));
    }
}

/// J2
#[test]
fn issuer_audience_and_claims_must_fit() {
    let w = world();
    let key = Signer::ec();
    let mut t = trust(&key);
    t.claims.push(rule("ref", "refs/heads/main"));
    let id = made(&w, &t);
    let ask = |c: Value| sign_in(&w, &id, &t, &key.token("k1", &c));
    assert_eq!(
        refusal(ask(with("iss", json!("https://other.example")))),
        Refusal::TokenIssuer
    );
    assert_eq!(
        refusal(ask(with("iss", json!(format!("{ISSUER}/"))))),
        Refusal::TokenIssuer
    );
    assert_eq!(refusal(ask(without("iss"))), Refusal::TokenIssuer);
    for aud in [
        json!("sr-vault-2"),
        json!("sr"),
        json!(["other"]),
        json!(null),
        json!(7),
    ] {
        assert_eq!(refusal(ask(with("aud", aud))), Refusal::TokenAudience);
    }
    assert!(ask(with("aud", json!(["other", "sr-vault"]))).is_ok());
    for sub in [
        "repo:example/app-evil:x",
        "repo:example/ap",
        "xrepo:example/app:y",
    ] {
        assert_eq!(refusal(ask(with("sub", json!(sub)))), Refusal::TokenClaim);
    }
    assert_eq!(
        refusal(ask(with("sub", json!(["repo:example/app:x"])))),
        Refusal::TokenClaim
    );
    assert_eq!(refusal(ask(without("ref"))), Refusal::TokenClaim);
    assert_eq!(
        refusal(ask(with("ref", json!("refs/heads/main2")))),
        Refusal::TokenClaim
    );
    assert!(ask(claims()).is_ok());
}

/// J3
#[test]
fn the_key_fixes_the_algorithm() {
    let w = world();
    let (key, other) = (Signer::rsa(), Signer::rsa());
    let t = trust(&key);
    let id = made(&w, &t);
    let ask = |token: &str| refusal(sign_in(&w, &id, &t, token));
    let body = claims().to_string();
    for alg in ["none", "HS256", "HS512", "RS512", "PS256", "rs256"] {
        let header = json!({ "alg": alg, "kid": "k1" }).to_string();
        assert_eq!(
            ask(&key.raw(&header, &body)),
            Refusal::TokenAlgorithm,
            "{alg}"
        );
    }
    let unsigned = format!(
        "{}.{}.",
        b64(br#"{"alg":"none","kid":"k1"}"#),
        b64(body.as_bytes())
    );
    assert_eq!(ask(&unsigned), Refusal::TokenAlgorithm);
    // A known algorithm, but not that of the key.
    let header = json!({ "alg": "ES256", "kid": "k1" }).to_string();
    assert_eq!(
        ask(&Signer::ec().raw(&header, &body)),
        Refusal::TokenAlgorithm
    );
    let crit = json!({ "alg": "RS256", "kid": "k1", "crit": ["x"] }).to_string();
    assert_eq!(ask(&key.raw(&crit, &body)), Refusal::TokenAlgorithm);
    assert_eq!(ask(&other.token("k1", &claims())), Refusal::TokenSignature);
    assert_eq!(ask(&key.token("k2", &claims())), Refusal::TokenUnknownKey);
    let good = key.token("k1", &claims());
    let mut parts: Vec<&str> = good.split('.').collect();
    let changed = b64(with("sub", json!("repo:example/app:other"))
        .to_string()
        .as_bytes());
    parts[1] = &changed;
    assert_eq!(ask(&parts.join(".")), Refusal::TokenSignature);
    // A key or an address in the header is not looked at.
    let header = json!({ "alg": "RS256", "kid": "k1", "jwk": other.jwk("k1"), "jku": "https://x" });
    assert_eq!(
        ask(&other.raw(&header.to_string(), &body)),
        Refusal::TokenSignature
    );
}

/// J4
#[test]
fn times_are_checked_with_a_minute_of_difference() {
    let w = world();
    let key = Signer::ed();
    let t = trust(&key);
    let id = made(&w, &t);
    let ask = |c: Value| sign_in(&w, &id, &t, &key.token("k1", &c));
    assert_eq!(
        refusal(ask(with("exp", json!(NOW_S - 60)))),
        Refusal::TokenExpired
    );
    assert!(ask(with("exp", json!(NOW_S - 59))).is_ok());
    assert!(ask(with("nbf", json!(NOW_S + 60))).is_ok());
    assert_eq!(
        refusal(ask(with("nbf", json!(NOW_S + 61)))),
        Refusal::TokenNotYetValid
    );
    assert_eq!(
        refusal(ask(with("iat", json!(NOW_S + 61)))),
        Refusal::TokenNotYetValid
    );
    assert!(ask(without("nbf")).is_ok());
    assert!(ask(with("exp", json!(NOW_S + 86_400))).is_ok());
    assert_eq!(
        refusal(ask(with("exp", json!(NOW_S + 86_401)))),
        Refusal::TokenLifetime
    );
    assert!(ask(with("exp", json!(1_800_000_600.5))).is_ok());
    for bad in [without("exp"), without("iat"), with("exp", json!("soon"))] {
        assert_eq!(refusal(ask(bad)), Refusal::TokenMalformed);
    }
    assert_eq!(
        refusal(ask(with("exp", json!(i64::MAX)))),
        Refusal::TokenLifetime
    );
}

/// J5
#[test]
fn what_is_no_token_is_refused() {
    let w = world();
    let key = Signer::ed();
    let t = trust(&key);
    let id = made(&w, &t);
    let ask = |token: &str| refusal(sign_in(&w, &id, &t, token));
    let long = "a".repeat(17_000);
    for token in ["", "a", "a.b", "a.b.c.d", "!.!.!", long.as_str()] {
        let why = ask(token);
        assert_eq!(why, Refusal::TokenMalformed, "{}", token.len());
    }
    let header = json!({ "alg": "EdDSA", "kid": "k1" }).to_string();
    let twice = claims()
        .to_string()
        .replacen('{', r#"{"sub":"repo:other/x:y","#, 1);
    assert_eq!(ask(&key.raw(&header, &twice)), Refusal::TokenMalformed);
    assert_eq!(ask(&key.raw(&header, "[1]")), Refusal::TokenMalformed);
    let nameless = json!({ "alg": "EdDSA" }).to_string();
    assert_eq!(
        ask(&key.raw(&nameless, &claims().to_string())),
        Refusal::TokenMalformed
    );
}

/// J6
#[test]
fn the_rules_of_the_machine_still_hold() {
    let w = world();
    let key = Signer::ed();
    let t = trust(&key);
    let id = made(&w, &t);
    let token = key.token("k1", &claims());
    let keys = Keys::read(&t.jwks).unwrap();
    let outside = w
        .machines
        .check_token(&id, &t, &keys, &token, "10.9.0.1".parse().unwrap());
    assert_eq!(refusal(outside), Refusal::AddressNotAllowed);
    w.machines.update(&id, &input(None), false).unwrap();
    assert_eq!(
        refusal(sign_in(&w, &id, &t, &token)),
        Refusal::MachineDisabled
    );
    assert_eq!(
        refusal(sign_in(&w, "nobody", &t, &token)),
        Refusal::UnknownAccount
    );
}

/// J7: the trust of the record decides, not what was read before the keys were fetched.
#[test]
fn a_trust_that_changed_in_between_is_not_used() {
    let w = world();
    let key = Signer::ed();
    let t = trust(&key);
    let id = made(&w, &t);
    let mut new = t.clone();
    new.audience = "another".to_owned();
    w.machines.update(&id, &input(Some(new)), true).unwrap();
    let token = key.token("k1", &claims());
    assert_eq!(
        refusal(sign_in(&w, &id, &t, &token)),
        Refusal::TokenNotTrusted
    );
}

/// J8
#[test]
fn a_trust_that_lets_too_much_in_is_not_saved() {
    let w = world();
    let key = Signer::rsa();
    let good = trust(&key);
    let refused = |change: &dyn Fn(&mut JwtTrust)| {
        let mut t = good.clone();
        change(&mut t);
        let answer = w.machines.create(&input(Some(t)));
        assert!(matches!(answer, Err(AuthError::Config(_))));
    };
    refused(&|t| t.issuer.clear());
    refused(&|t| t.audience.clear());
    refused(&|t| t.claims.clear());
    refused(&|t| t.claims = vec![rule("ref", "refs/heads/main")]);
    for wide in [
        "*",
        "repo:*",
        "repo:example*",
        "system:serviceaccount:*",
        "/*",
        "r*",
    ] {
        refused(&|t| t.claims = vec![rule("sub", wide)]);
    }
    refused(&|t| t.claims.push(rule("", "x")));
    refused(&|t| t.claims.push(rule("ref", "")));
    refused(&|t| t.claims = vec![rule("sub", SUB); 17]);
    refused(&|t| t.jwks.clear());
    refused(&|t| t.jwks_url = "https://keys.example/jwks".to_owned());
    refused(&|t| t.ca = "x".to_owned());
    refused(&|t| t.jwks = "{}".to_owned());
    refused(&|t| t.jwks = jwks(&[json!({ "kty": "oct", "kid": "k1", "k": "c2VjcmV0" })]));
    refused(&|t| t.jwks = jwks(&[key.jwk("k1"), key.jwk("k1")]));
    let mut private = key.jwk("k1");
    private["d"] = json!("AAAA");
    refused(&|t| t.jwks = jwks(&[private.clone()]));
    let ca = rcgen::generate_simple_self_signed(vec!["keys.example".to_owned()])
        .unwrap()
        .cert
        .pem();
    let remote = |url: &str, ca: &str| {
        let mut t = good.clone();
        t.jwks.clear();
        (t.jwks_url, t.ca) = (url.to_owned(), ca.to_owned());
        check_trust(&t).is_ok()
    };
    assert!(remote("https://keys.example/jwks", &ca));
    assert!(!remote("http://keys.example/jwks", &ca));
    assert!(!remote("https://user:pw@keys.example/jwks", &ca));
    assert!(!remote("https://keys.example/jwks", ""));
    assert!(!remote(
        "https://keys.example/jwks",
        "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
    ));
    assert!(!remote("not an address", &ca));
    for narrow in [
        "project_path:group/app:*",
        "system:serviceaccount:ns:*",
        "repo:example/*",
    ] {
        let mut t = good.clone();
        t.claims = vec![rule("sub", narrow)];
        assert!(check_trust(&t).is_ok(), "{narrow}");
    }
    assert!(w.machines.list().unwrap().is_empty());
}

/// J9
#[test]
fn a_changed_trust_ends_the_tokens() {
    let w = world();
    let key = Signer::ed();
    let t = trust(&key);
    let id = made(&w, &t);
    let generation = || w.machines.by_id(&id).unwrap().unwrap().generation;
    let before = generation();
    // Absent is unchanged, and so is the same again.
    w.machines.update(&id, &input(None), true).unwrap();
    w.machines
        .update(&id, &input(Some(t.clone())), true)
        .unwrap();
    assert_eq!(generation(), before);
    let gone = w
        .machines
        .update(&id, &input(Some(JwtTrust::default())), true)
        .unwrap();
    assert!(gone.jwt.is_none() && generation() == before + 1);
    let token = key.token("k1", &claims());
    assert_eq!(
        refusal(sign_in(&w, &id, &t, &token)),
        Refusal::TokenNotTrusted
    );
    assert!(matches!(
        w.machines.token_trust("", "ci-build", ip()),
        Err(AuthError::Refused(Refusal::TokenNotTrusted))
    ));
}

/// J10
#[test]
fn a_record_from_before_has_no_token_sign_in() {
    let w = world();
    let (machine, _) = w.machines.create(&input(None)).unwrap();
    assert!(machine.jwt.is_none());
    let key = Signer::ed();
    let answer = sign_in(&w, &machine.id, &trust(&key), &key.token("k1", &claims()));
    assert_eq!(refusal(answer), Refusal::TokenNotTrusted);
}

/// J11: a caller who may not sign in does not make the vault ask for keys.
#[test]
fn the_place_is_checked_before_the_trust_is_given_out() {
    let w = world();
    let t = trust(&Signer::ed());
    let (made, c) = w.machines.create(&input(Some(t.clone()))).unwrap();
    let elsewhere = "192.0.2.9".parse().unwrap();
    for (role, name) in [(c.role_id.as_str(), ""), ("", "ci-build")] {
        let found = w.machines.token_trust(role, name, elsewhere);
        assert!(matches!(
            found,
            Err(AuthError::Refused(Refusal::AddressNotAllowed))
        ));
    }
    w.machines.update(&made.id, &input(Some(t)), false).unwrap();
    assert!(matches!(
        w.machines.token_trust("", "ci-build", ip()),
        Err(AuthError::Refused(Refusal::MachineDisabled))
    ));
}

/// J12: a customer of the same issuer can give himself a subject that names only a branch or an environment.
#[test]
fn a_subject_that_names_no_owner_is_not_saved() {
    let good = trust(&Signer::ed());
    let ok = |name: &str, value: &str| {
        let mut t = good.clone();
        t.claims = vec![rule(name, value)];
        check_trust(&t).is_ok()
    };
    for wide in [
        "repository_owner:*",
        "repository:*",
        "repository_id:*",
        "repo:/*",
        "repo::*",
        "repo:/x/*",
        "environment:*",
        "environment:prod:*",
        "environment:prod",
        "Environment:prod",
        " environment:prod",
        "run_id:1",
        "run_number:1",
        "run_attempt:1",
        "sha:b1946ac9",
        "actor_id:42",
        "job_workflow_ref:example/app/.github/workflows/x.yml@refs/heads/main",
        "job_workflow_sha:b1946ac9",
        "ref:*",
        "ref:refs/heads/*",
        "ref:refs/heads/main",
        "event_name:push:*",
        "job_workflow_ref:*",
        "context:*",
        "namespace_id:*",
        "system:serviceaccount::*",
        "system:serviceaccount:/*",
        "https://*",
    ] {
        assert!(!ok("sub", wide), "{wide}");
    }
    for wide in ["/*", ":*", "//*"] {
        assert!(!ok("repository", wide), "{wide}");
    }
    for narrow in [
        "repo:example/*",
        "repo:example/app:*",
        "repo:example/app:environment:prod",
        "repository_owner:example:*",
        "repository_id:42:*",
        "project_path:group/app:*",
        "system:serviceaccount:ns:*",
        "system:serviceaccount:ns:app",
        "b1946ac9",
    ] {
        assert!(ok("sub", narrow), "{narrow}");
    }
    assert!(ok("repository", "example/*") && ok("project_path", "group/sub/*"));
}
