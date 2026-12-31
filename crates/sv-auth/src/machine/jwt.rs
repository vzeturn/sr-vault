//! Sign-in of a machine with a signed token of Kubernetes, GitHub Actions or GitLab (ADR 0008).
//! Nothing in the token chooses how it is checked: the key of the trusted issuer fixes the algorithm, and a
//! key or address in the header is not looked at.

use super::{MachineIdentity, Machines, check_place};
use crate::error::{AuthError, Refusal};
use crate::oidc::{Header, split};
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_FIXED, ED25519, RSA_PKCS1_2048_8192_SHA256, RsaPublicKeyComponents,
    UnparsedPublicKey,
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use rustls::pki_types::{CertificateDer, pem::PemObject};
use serde::de::{Deserialize, Deserializer, Error as _, MapAccess, Visitor};
use serde_json::Value;
use std::net::IpAddr;
use sv_types::AuthMethod;
use sv_types::admin::JwtTrust;

/// Clock difference that is accepted.
pub const SKEW_MS: i64 = 60_000;
/// The longest life of a token that is accepted, from "iat" to "exp".
pub const MAX_LIFE_SECS: i64 = 24 * 60 * 60;
pub const MAX_TOKEN_BYTES: usize = 16 * 1024;
pub const MAX_JWKS_BYTES: usize = 256 * 1024;
const MAX_CA_BYTES: usize = 64 * 1024;
const MAX_KEYS: usize = 50;
const MAX_RULES: usize = 16;
const EXPONENT: &str = "AQAB";
/// Claims that say who runs. One of them must be in the rules: an issuer signs for all its customers.
const IDENTITY_CLAIMS: [&str; 9] = [
    "sub",
    "repository",
    "repository_id",
    "repository_owner",
    "repository_owner_id",
    "project_path",
    "project_id",
    "namespace_path",
    "namespace_id",
];
/// Words in a subject with the owner, the repository or the namespace after them.
const OWNER_WORDS: [&str; 9] = [
    "repo:",
    "repository:",
    "repository_id:",
    "repository_owner:",
    "repository_owner_id:",
    "project_path:",
    "project_id:",
    "namespace_path:",
    "system:serviceaccount:",
];
/// A subject that starts with one of these says how a job runs. Every customer of the issuer can have the same.
const NAMES_NOBODY: [&str; 21] = [
    "actor:",
    "actor_id:",
    "base_ref:",
    "context:",
    "environment:",
    "event_name:",
    "head_ref:",
    "job_workflow_ref:",
    "job_workflow_sha:",
    "ref:",
    "ref_name:",
    "ref_protected:",
    "ref_type:",
    "repository_visibility:",
    "run_attempt:",
    "run_id:",
    "run_number:",
    "runner_environment:",
    "sha:",
    "workflow:",
    "pull_request",
];

enum Material {
    Rsa { n: Vec<u8>, e: Vec<u8> },
    P256(Vec<u8>),
    Ed25519(Vec<u8>),
}

struct Key {
    kid: String,
    material: Material,
}

/// The usable public keys of an issuer.
pub struct Keys(Vec<Key>);

#[derive(serde::Deserialize)]
struct RawList {
    keys: Vec<Value>,
}

#[derive(serde::Deserialize)]
struct RawKey {
    kty: String,
    #[serde(rename = "use")]
    usage: Option<String>,
    alg: Option<String>,
    kid: String,
    crv: Option<String>,
    n: Option<String>,
    e: Option<String>,
    x: Option<String>,
    y: Option<String>,
}

fn good_name(text: &str, most: usize) -> bool {
    (1..=most).contains(&text.len()) && !text.chars().any(char::is_control)
}

fn number(text: &Option<String>, len: usize) -> Option<Vec<u8>> {
    let bytes = URL_SAFE_NO_PAD.decode(text.as_deref()?).ok()?;
    (bytes.len() == len).then_some(bytes)
}

impl RawKey {
    fn usable(self) -> Option<Key> {
        if self.usage.as_deref().is_some_and(|u| u != "sig") || !good_name(&self.kid, 256) {
            return None;
        }
        let alg_is = |want: &str| self.alg.as_deref().is_none_or(|a| a == want);
        let material = match (self.kty.as_str(), self.crv.as_deref()) {
            ("RSA", None) if alg_is("RS256") && self.e.as_deref() == Some(EXPONENT) => {
                let n = URL_SAFE_NO_PAD.decode(self.n.as_deref()?).ok()?;
                let good = (256..=1024).contains(&n.len()) && n.first()? & 0x80 != 0;
                Material::Rsa {
                    n: good.then_some(n)?,
                    e: URL_SAFE_NO_PAD.decode(EXPONENT).ok()?,
                }
            }
            ("EC", Some("P-256")) if alg_is("ES256") => {
                let mut point = vec![4];
                point.extend(number(&self.x, 32)?);
                point.extend(number(&self.y, 32)?);
                Material::P256(point)
            }
            ("OKP", Some("Ed25519")) if alg_is("EdDSA") => Material::Ed25519(number(&self.x, 32)?),
            _ => return None,
        };
        Some(Key {
            kid: self.kid,
            material,
        })
    }
}

fn refused(what: &str) -> AuthError {
    AuthError::Config(format!("token sign-in: {what}"))
}

impl Keys {
    /// A key list (JWKS). Keys of other kinds are left out; a list without a usable key is refused, and so is one with
    /// a private key in it.
    pub fn read(jwks: &str) -> Result<Self, AuthError> {
        let bad = || refused("the key list is not a JWKS with a usable key (RSA, P-256, Ed25519)");
        if jwks.len() > MAX_JWKS_BYTES {
            return Err(bad());
        }
        let raw: RawList = serde_json::from_str(jwks).map_err(|_| bad())?;
        if raw.keys.len() > MAX_KEYS {
            return Err(refused("too many keys"));
        }
        if raw.keys.iter().any(|k| k.get("d").is_some()) {
            return Err(refused(
                "the key list holds a private key; paste public keys only",
            ));
        }
        let mut keys: Vec<Key> = vec![];
        for one in raw.keys {
            let Some(key) = serde_json::from_value(one).ok().and_then(RawKey::usable) else {
                continue;
            };
            if keys.iter().any(|k| k.kid == key.kid) {
                return Err(refused("two keys have the same id"));
            }
            keys.push(key);
        }
        if keys.is_empty() {
            return Err(bad());
        }
        Ok(Self(keys))
    }

    #[must_use]
    pub fn has(&self, kid: &str) -> bool {
        self.0.iter().any(|k| k.kid == kid)
    }
}

impl Key {
    /// The algorithm follows from the key alone.
    fn alg(&self) -> &'static str {
        match self.material {
            Material::Rsa { .. } => "RS256",
            Material::P256(_) => "ES256",
            Material::Ed25519(_) => "EdDSA",
        }
    }

    fn verifies(&self, message: &[u8], signature: &[u8]) -> bool {
        match &self.material {
            Material::Rsa { n, e } => RsaPublicKeyComponents { n, e }
                .verify(&RSA_PKCS1_2048_8192_SHA256, message, signature)
                .is_ok(),
            Material::P256(point) => UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, point)
                .verify(message, signature)
                .is_ok(),
            Material::Ed25519(public) => UnparsedPublicKey::new(&ED25519, public)
                .verify(message, signature)
                .is_ok(),
        }
    }
}

struct Parsed<'a> {
    alg: String,
    kid: String,
    signed: &'a str,
    signature: Vec<u8>,
    claims: Vec<u8>,
}

fn parse(token: &str) -> Result<Parsed<'_>, Refusal> {
    let bad = Refusal::TokenMalformed;
    let parts = split(token, MAX_TOKEN_BYTES).ok_or(bad)?;
    let header: Header = serde_json::from_slice(&parts.header).map_err(|_| bad)?;
    let known = ["RS256", "ES256", "EdDSA"].contains(&header.alg.as_str());
    if !known || header.crit.is_some() {
        return Err(Refusal::TokenAlgorithm);
    }
    Ok(Parsed {
        alg: header.alg,
        kid: header.kid.filter(|k| good_name(k, 256)).ok_or(bad)?,
        signed: parts.signed,
        signature: parts.signature,
        claims: parts.claims,
    })
}

/// The key a token names, so the server can fetch the list again when it does not know it. Not checked yet.
pub fn key_id(token: &str) -> Result<String, AuthError> {
    Ok(parse(token)?.kid)
}

/// The claims of a token. A claim that comes twice is an error.
struct Claims(serde_json::Map<String, Value>);

impl<'de> Deserialize<'de> for Claims {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Once;
        impl<'de> Visitor<'de> for Once {
            type Value = Claims;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("claims")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Claims, A::Error> {
                let mut out = serde_json::Map::new();
                while let Some((name, value)) = map.next_entry::<String, Value>()? {
                    if out.insert(name, value).is_some() {
                        return Err(A::Error::custom("a claim twice"));
                    }
                }
                Ok(Claims(out))
            }
        }
        d.deserialize_map(Once)
    }
}

impl Claims {
    fn text(&self, name: &str) -> Option<&str> {
        self.0.get(name)?.as_str()
    }

    /// Whole seconds; a fraction is cut off.
    fn time(&self, name: &str) -> Result<Option<i64>, Refusal> {
        let Some(value) = self.0.get(name) else {
            return Ok(None);
        };
        #[allow(clippy::cast_possible_truncation)]
        let seconds = value
            .as_i64()
            .or_else(|| value.as_f64().map(|f| f.floor() as i64));
        seconds.map(Some).ok_or(Refusal::TokenMalformed)
    }

    fn for_audience(&self, audience: &str) -> bool {
        match self.0.get("aud") {
            Some(Value::String(one)) => one == audience,
            Some(Value::Array(many)) => many.iter().any(|a| a.as_str() == Some(audience)),
            _ => false,
        }
    }
}

/// A value ending in "*" is a beginning; every other value is the whole of it.
fn matches(rule: &str, value: &str) -> bool {
    match rule.strip_suffix('*') {
        Some(head) => !head.is_empty() && value.starts_with(head),
        None => rule == value,
    }
}

/// Says who runs, and not only which service signed. A beginning holds the whole name of the owner.
fn narrows(name: &str, value: &str) -> bool {
    if !IDENTITY_CLAIMS.contains(&name) {
        return false;
    }
    let subject = name == "sub";
    let Some(head) = value.strip_suffix('*') else {
        let plain = value.trim().to_lowercase();
        return !(subject && NAMES_NOBODY.iter().any(|w| plain.starts_with(w)));
    };
    let owner = if subject {
        OWNER_WORDS.iter().find_map(|w| head.strip_prefix(w))
    } else {
        Some(head)
    };
    // Something before the first "/" or ":", and one of them at the end.
    head.ends_with(['/', ':']) && owner.is_some_and(|o| o.find(['/', ':']).is_some_and(|at| at > 0))
}

/// Is this a trust that can be saved?
pub fn check_trust(trust: &JwtTrust) -> Result<(), AuthError> {
    if !good_name(&trust.issuer, 512) || !good_name(&trust.audience, 512) {
        return Err(refused("issuer and audience are needed"));
    }
    let rules = &trust.claims;
    let well_formed = rules.len() <= MAX_RULES
        && rules.iter().all(|r| {
            good_name(&r.name, 128) && good_name(&r.value, 512) && r.value.as_str() != "*"
        });
    if !well_formed {
        return Err(refused("1 to 16 claim rules, each with a name and a value"));
    }
    if !rules.iter().any(|r| narrows(&r.name, &r.value)) {
        return Err(refused(
            "a rule on the subject, repository, project or namespace is needed; a beginning names the owner and ends in / or : before the *",
        ));
    }
    match (trust.jwks.is_empty(), trust.jwks_url.is_empty()) {
        (false, true) if trust.ca.is_empty() => Keys::read(&trust.jwks).map(|_| ()),
        (true, false) => check_source(&trust.jwks_url, &trust.ca),
        _ => Err(refused(
            "either pasted keys, or an https address with its CA certificate",
        )),
    }
}

fn check_source(address: &str, ca: &str) -> Result<(), AuthError> {
    let good = address.len() <= 512
        && url::Url::parse(address).is_ok_and(|u| {
            u.scheme() == "https"
                && u.host_str().is_some_and(|h| !h.is_empty())
                && u.username().is_empty()
                && u.password().is_none()
                && u.fragment().is_none()
        });
    if !good {
        return Err(refused("the address of the keys is an https address"));
    }
    let mut roots = rustls::RootCertStore::empty();
    let all = CertificateDer::pem_slice_iter(ca.as_bytes())
        .all(|c| c.is_ok_and(|c| roots.add(c).is_ok()));
    if ca.len() > MAX_CA_BYTES || !all || roots.is_empty() {
        return Err(refused(
            "the CA certificate (PEM) of the key address is needed",
        ));
    }
    Ok(())
}

/// Signature first; only then is anything the token says believed.
pub(super) fn check_token(
    trust: &JwtTrust,
    keys: &Keys,
    token: &str,
    now: i64,
) -> Result<(), Refusal> {
    let token = parse(token)?;
    let key = keys
        .0
        .iter()
        .find(|k| k.kid == token.kid)
        .ok_or(Refusal::TokenUnknownKey)?;
    if key.alg() != token.alg {
        return Err(Refusal::TokenAlgorithm);
    }
    if !key.verifies(token.signed.as_bytes(), &token.signature) {
        return Err(Refusal::TokenSignature);
    }
    let claims: Claims =
        serde_json::from_slice(&token.claims).map_err(|_| Refusal::TokenMalformed)?;
    if claims.text("iss") != Some(trust.issuer.as_str()) {
        return Err(Refusal::TokenIssuer);
    }
    if !claims.for_audience(&trust.audience) {
        return Err(Refusal::TokenAudience);
    }
    check_times(&claims, now)?;
    let all = !trust.claims.is_empty()
        && trust
            .claims
            .iter()
            .all(|r| claims.text(&r.name).is_some_and(|v| matches(&r.value, v)));
    if !all {
        return Err(Refusal::TokenClaim);
    }
    Ok(())
}

fn check_times(claims: &Claims, now: i64) -> Result<(), Refusal> {
    let missing = Refusal::TokenMalformed;
    let exp = claims.time("exp")?.ok_or(missing)?;
    let iat = claims.time("iat")?.ok_or(missing)?;
    let nbf = claims.time("nbf")?.unwrap_or(iat);
    let ms = |seconds: i64| seconds.saturating_mul(1000);
    if ms(exp) <= now.saturating_sub(SKEW_MS) {
        return Err(Refusal::TokenExpired);
    }
    let soon = now.saturating_add(SKEW_MS);
    if ms(nbf) > soon || ms(iat) > soon {
        return Err(Refusal::TokenNotYetValid);
    }
    if exp.saturating_sub(iat) > MAX_LIFE_SECS {
        return Err(Refusal::TokenLifetime);
    }
    Ok(())
}

impl Machines {
    /// The machine that a token sign-in names, and what it trusts. Exactly one of the two is given.
    pub fn token_trust(
        &self,
        role_id: &str,
        name: &str,
        ip: IpAddr,
    ) -> Result<(String, JwtTrust), AuthError> {
        let index = match (role_id.is_empty(), name.is_empty()) {
            (false, true) => format!("role:{role_id}"),
            (true, false) => format!("name:{}", name.to_ascii_lowercase()),
            _ => return Err(Refusal::UnknownAccount.into()),
        };
        let found = self.lookup(&index, self.clock.now_ms())?;
        let r = found.ok_or(Refusal::UnknownAccount)?;
        // First of all: who may not sign in must not make the vault ask another server for keys.
        check_place(&r, ip)?;
        let trust = r.jwt.ok_or(Refusal::TokenNotTrusted)?;
        Ok((r.id, trust))
    }

    /// `seen` and `keys` are what the token is checked with: a change of the settings in between refuses it.
    pub fn check_token(
        &self,
        id: &str,
        seen: &JwtTrust,
        keys: &Keys,
        token: &str,
        ip: IpAddr,
    ) -> Result<MachineIdentity, AuthError> {
        let r = self.by_id(id)?.ok_or(Refusal::UnknownAccount)?;
        if r.jwt.as_ref() != Some(seen) {
            return Err(Refusal::TokenNotTrusted.into());
        }
        check_place(&r, ip)?;
        check_token(seen, keys, token, self.clock.now_ms())?;
        self.admit(&r, ip, AuthMethod::MachineToken, None, false)
    }
}
