//! A stand-in for Microsoft: signing keys made in this run and ID tokens written by hand. The vault never calls Microsoft,
//! so there is no address to bend: the tests play the browser, which carries the address, the token and the key list.
#![allow(dead_code)]
use crate::people::{Person, cookie, guid};
use crate::support::{Client, Reply, Server};
use aws_lc_rs::signature::{KeyPair as _, RsaKeyPair};
use aws_lc_rs::{encoding::AsDer as _, encoding::Pkcs8V1Der, rand, rsa, signature};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde_json::{Value, json};

pub const TENANT: &str = "11111111-2222-4333-8444-555555555555";
pub const CLIENT: &str = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
pub const SETTINGS: &str = "/api/v1/settings/microsoft";
pub const TEST_START: &str = "/api/v1/settings/microsoft/test/start";
pub const TEST_FINISH: &str = "/api/v1/settings/microsoft/test/finish";
pub const START: &str = "/api/v1/auth/microsoft/start";
pub const REDEEM: &str = "/api/v1/auth/microsoft/redeem";
pub const FINISH: &str = "/api/v1/auth/microsoft/finish";
pub const LINK: &str = "/api/v1/auth/microsoft/link";
pub const LINKS: &str = "/api/v1/auth/microsoft/links";
pub const KEYS: &str = "/api/v1/auth/microsoft/keys";
pub const TOTP: &str = "/api/v1/auth/totp";

pub fn settings(enabled: bool) -> Value {
    json!({ "enabled": enabled, "label": "Work account", "tenant_id": TENANT, "client_id": CLIENT })
}

fn b64(data: impl AsRef<[u8]>) -> String {
    URL_SAFE_NO_PAD.encode(data)
}

/// Identity of the Microsoft account with this name.
pub fn oidc_id(name: &str) -> String {
    format!("oidc:{TENANT}|{}", guid(name))
}

/// One key of Microsoft.
pub struct Entra {
    pub kid: String,
    pair: RsaKeyPair,
}

impl Entra {
    pub fn new(kid: &str) -> Self {
        let key = rsa::KeyPair::generate(rsa::KeySize::Rsa2048).unwrap();
        let der: Pkcs8V1Der<'_> = key.as_der().unwrap();
        Self {
            kid: kid.into(),
            pair: RsaKeyPair::from_pkcs8(der.as_ref()).unwrap(),
        }
    }
    /// The entry in the key list, as Microsoft writes it.
    pub fn entry(&self) -> Value {
        let key = self.pair.public_key();
        json!({ "kty": "RSA", "use": "sig", "kid": self.kid, "x5t": self.kid,
            "n": b64(key.modulus().big_endian_without_leading_zero()),
            "e": b64(key.exponent().big_endian_without_leading_zero()),
            "x5c": ["bWFkZSB1cA=="], "cloud_instance_name": "microsoftonline.com",
            "issuer": "https://login.microsoftonline.com/{tenantid}/v2.0" })
    }
    pub fn token(&self, claims: &Value) -> String {
        self.token_with("RS256", claims)
    }
    /// `alg` other than RS256: what an attacker would try.
    pub fn token_with(&self, alg: &str, claims: &Value) -> String {
        let header = json!({ "typ": "JWT", "alg": alg, "kid": self.kid });
        let signed = format!("{}.{}", b64(header.to_string()), b64(claims.to_string()));
        if alg == "none" {
            return format!("{signed}.");
        }
        let mut out = vec![0; self.pair.public_modulus_len()];
        let rng = rand::SystemRandom::new();
        self.pair
            .sign(
                &signature::RSA_PKCS1_SHA256,
                &rng,
                signed.as_bytes(),
                &mut out,
            )
            .unwrap();
        format!("{signed}.{}", b64(out))
    }
    /// The browser of an administrator reports the key, and the administrator accepts it.
    pub async fn accept(&self, s: &Server, p: &Person) {
        let key = self.report(p).await;
        p.step_up(s).await;
        let body = json!({ "fingerprint": key["fingerprint"], "accept": true, "code": p.code(s) });
        p.post(&format!("{KEYS}/{}", self.kid), &body).await.is(200);
    }
    /// What the vault knows of this key after a report.
    pub async fn report(&self, p: &Person) -> Value {
        let all = p.post(KEYS, &json!({ "keys": [self.entry()] })).await;
        self.of(&all.is(200))
    }
    pub fn of(&self, page: &Reply) -> Value {
        let page = page.json();
        let found = page["items"].as_array().unwrap().iter();
        found
            .filter(|k| k["kid"] == self.kid.as_str())
            .cloned()
            .next()
            .unwrap_or(Value::Null)
    }
}

/// An open request at Microsoft, as the browser knows it.
#[derive(Clone, Debug)]
pub struct Round {
    pub url: String,
    pub state: String,
    pub nonce: String,
    pub cookie: String,
}

impl Round {
    pub fn of(url: &str, r: &Reply) -> Self {
        let query = url.split_once('?').unwrap().1;
        Self {
            url: url.into(),
            state: crate::idp::part(query, "state"),
            nonce: crate::idp::part(query, "nonce"),
            cookie: cookie(r),
        }
    }
    /// The same browser.
    pub fn on(&self, c: &Client) -> Client {
        with_cookie(c, &self.cookie)
    }
    /// What Microsoft says about this account, if the sign-in went well.
    pub fn claims(&self, name: &str, now_ms: i64) -> Value {
        let at = now_ms / 1000 - 300;
        json!({ "aud": CLIENT, "iss": format!("https://login.microsoftonline.com/{TENANT}/v2.0"),
            "iat": at, "nbf": at, "exp": at + 3_900, "name": format!("Person {name}"),
            "preferred_username": name, "nonce": self.nonce, "oid": guid(name), "rh": "0.made-up.",
            "sub": guid(&format!("sub {name}")), "tid": TENANT, "uti": "made-up", "ver": "2.0" })
    }
}

/// Adds a cookie to the ones that the client has.
pub fn with_cookie(c: &Client, cookie: &str) -> Client {
    match c.header("cookie") {
        "" => c.with("cookie", cookie),
        old => c.with("cookie", &format!("{old}; {cookie}")),
    }
}

/// The browser goes to Microsoft.
pub async fn leave(c: &Client, query: &str) -> Round {
    let r = c.get(&format!("{START}{query}")).await.is(303);
    Round::of(r.header("location"), &r)
}

/// An administrator starts the test.
pub async fn leave_for_test(s: &Server, p: &Person) -> Round {
    p.step_up(s).await;
    let r = p.post(TEST_START, &json!({})).await.is(200);
    Round::of(r.json()["url"].as_str().unwrap(), &r)
}

/// The settings as if everything before them had been done, and SAML off.
pub fn switched_on(s: &Server) {
    let app = s.app();
    let ctx = sv_core::Context::system("test");
    for (name, value) in [("saml", Value::Null), ("microsoft", settings(true))] {
        let event = sv_core::AuditEvent::new("settings.test_setup", sv_types::Outcome::Success);
        let saved: Option<sv_types::SamlSettings> =
            sv_server::settings::get(&app.vault, "saml").unwrap();
        let value = match (name, saved) {
            ("saml", None) => continue,
            ("saml", Some(mut saml)) => {
                saml.enabled = false;
                json!(saml)
            }
            _ => value,
        };
        sv_server::settings::put(&app.vault, &ctx, name, &value, event).unwrap();
    }
    app.reload_auth().unwrap();
}
