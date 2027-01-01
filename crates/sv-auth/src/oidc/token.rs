//! ID token of Microsoft: compact JWS, RS256 only. Nothing in the token chooses how it is checked: the
//! algorithm is fixed, and a key or address in the header is not looked at.
use super::keys::is_key_id;
use crate::error::Refusal;
use crate::signin::Evidence;
use crate::signin::bounded;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::Deserialize;
use serde::de::IgnoredAny;
use serde_json::Value;
use uuid::Uuid;

/// Clock difference that is accepted.
pub const SKEW_MS: i64 = 120_000;
/// Microsoft dates its tokens back by five minutes, to help servers with a slow clock.
const DATED_BACK_MS: i64 = 5 * 60_000;
const MAX_TOKEN_BYTES: usize = 32 * 1024;
const MAX_ROLES: usize = 200;

#[derive(Deserialize)]
pub(crate) struct Header {
    pub(crate) alg: String,
    pub(crate) kid: Option<String>,
    /// Says that something must be understood before the token may be used.
    pub(crate) crit: Option<IgnoredAny>,
}

/// A compact JWS in its parts, decoded. Nothing is checked.
pub(crate) struct Parts<'a> {
    pub(crate) header: Vec<u8>,
    /// What was signed: the first two parts as they came.
    pub(crate) signed: &'a str,
    pub(crate) signature: Vec<u8>,
    pub(crate) claims: Vec<u8>,
}

/// None: longer than `max`, or not three parts of base64url.
pub(crate) fn split(token: &str, max: usize) -> Option<Parts<'_>> {
    let part = |text: &str| URL_SAFE_NO_PAD.decode(text).ok();
    if token.len() > max {
        return None;
    }
    let (signed, signature) = token.rsplit_once('.')?;
    // A dot more is no base64 and ends here.
    let (header, claims) = signed.split_once('.')?;
    Some(Parts {
        header: part(header)?,
        signed,
        signature: part(signature)?,
        claims: part(claims)?,
    })
}

/// A token in its parts. Not checked yet.
pub(super) struct Token<'a> {
    pub kid: String,
    /// What was signed: the first two parts as they came.
    pub signed: &'a str,
    pub signature: Vec<u8>,
    claims: Vec<u8>,
}

impl<'a> Token<'a> {
    pub(super) fn read(token: &'a str) -> Result<Self, Refusal> {
        let bad = Refusal::OidcMalformed;
        let parts = split(token, MAX_TOKEN_BYTES).ok_or(bad)?;
        let header: Header = serde_json::from_slice(&parts.header).map_err(|_| bad)?;
        if header.alg != "RS256" || header.crit.is_some() {
            return Err(Refusal::OidcAlgorithm);
        }
        Ok(Self {
            kid: header.kid.filter(|k| is_key_id(k)).ok_or(bad)?,
            signed: parts.signed,
            signature: parts.signature,
            claims: parts.claims,
        })
    }

    /// Call only after the signature was found good.
    pub(super) fn claims(&self) -> Result<Claims, Refusal> {
        serde_json::from_slice(&self.claims).map_err(|_| Refusal::OidcMalformed)
    }
}

/// Everything that decides is required. A claim that comes twice is an error.
#[derive(Deserialize)]
pub(super) struct Claims {
    iss: String,
    aud: String,
    tid: String,
    oid: String,
    ver: String,
    exp: i64,
    nbf: i64,
    iat: i64,
    pub nonce: Option<String>,
    /// For the screen only.
    pub name: Option<String>,
    pub preferred_username: Option<String>,
    #[serde(default)]
    roles: Vec<String>,
    // How the person signed in. Any shape is read, so that a wrong one is no proof and nothing else;
    // a claim that comes twice fails the whole token.
    #[serde(default)]
    amr: Value,
    #[serde(default)]
    acr: Value,
    #[serde(default)]
    acrs: Value,
}

pub(super) struct Expected<'a> {
    pub tenant: &'a Uuid,
    pub client: &'a Uuid,
    pub started_at: i64,
    pub now: i64,
}

impl Claims {
    /// Everything but the nonce. Returns the object id of the person.
    pub(super) fn check(&self, expected: &Expected<'_>) -> Result<Uuid, Refusal> {
        if self.ver != "2.0" {
            return Err(Refusal::OidcVersion);
        }
        if self.iss != super::issuer(expected.tenant) || self.tid != expected.tenant.to_string() {
            return Err(Refusal::OidcIssuer);
        }
        if self.aud != expected.client.to_string() {
            return Err(Refusal::OidcAudience);
        }
        let now = expected.now;
        let ms = |seconds: i64| seconds.saturating_mul(1000);
        if ms(self.nbf) > now + SKEW_MS || ms(self.iat) > now + SKEW_MS {
            return Err(Refusal::OidcNotYetValid);
        }
        // The nonce ties the token to the request already; this agrees with it.
        let earliest = expected.started_at - DATED_BACK_MS - SKEW_MS;
        if ms(self.exp) <= now - SKEW_MS || ms(self.iat) < earliest {
            return Err(Refusal::OidcExpired);
        }
        Uuid::try_parse(&self.oid)
            .ok()
            .filter(|id| !id.is_nil() && !id.is_max())
            .ok_or(Refusal::OidcMalformed)
    }

    /// To be asked only after the signature was verified, like everything here.
    pub(super) fn evidence(&self) -> Evidence {
        let list = |v: &Value| {
            let values = v.as_array().into_iter().flatten();
            bounded(values.map(Value::as_str))
        };
        let mut classes = list(&self.acrs);
        classes.extend(bounded(self.acr.as_str().map(Some).into_iter()));
        Evidence {
            multi_factor: list(&self.amr).iter().any(|method| method == "mfa"),
            classes,
        }
    }

    pub(super) fn app_roles(&self) -> Result<Vec<String>, Refusal> {
        let good = |r: &String| (1..=256).contains(&r.len()) && !r.chars().any(char::is_control);
        if self.roles.len() > MAX_ROLES || !self.roles.iter().all(good) {
            return Err(Refusal::OidcMalformed);
        }
        Ok(self.roles.clone())
    }
}
