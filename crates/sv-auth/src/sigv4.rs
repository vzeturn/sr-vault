//! Server side of AWS Signature Version 4 (header form) for the Secrets Manager compatible endpoint.
//!
//! The signature is computed again from the bytes that were received. The parts that decide what
//! happens (host, date, target, body) must be signed, else the request is refused.
use crate::clock::Clock;
use crate::crypto::{Secret, hex, hmac_sha256, same, sha256_hex};
use crate::error::{AuthError, Refusal};
use crate::machine::{MachineIdentity, Machines};
use crate::store::{Store, Table};
use std::fmt::Write as _;
use std::net::IpAddr;
use std::sync::Arc;
use zeroize::Zeroizing;

const ALGORITHM: &str = "AWS4-HMAC-SHA256";
const MAX_AUTH_HEADER: usize = 4096;
const MAX_HEADERS: usize = 100;

/// The request as it came in: path and query undecoded, every header line, the whole body.
#[derive(Clone, Copy)]
pub struct AwsRequest<'a> {
    pub method: &'a str,
    pub path: &'a str,
    /// Without the question mark.
    pub query: &'a str,
    pub headers: &'a [(&'a str, &'a [u8])],
    pub body: &'a [u8],
}

#[derive(Debug, Clone)]
pub struct SigV4Config {
    pub service: String,
    /// Regions a client may name. Empty: any, because the name has no meaning on this server.
    pub regions: Vec<String>,
    pub skew_ms: i64,
    /// Remove "." and ".." from the path before signing (every service but S3 does).
    pub normalize_path: bool,
}

impl Default for SigV4Config {
    fn default() -> Self {
        Self {
            service: "secretsmanager".into(),
            regions: Vec::new(),
            skew_ms: 5 * 60_000,
            normalize_path: true,
        }
    }
}

/// Decides whether a signature may come twice inside the time window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActionClass {
    /// Only reads. Two threads of one application may send the same read in the same second, and then
    /// both requests carry the same signature.
    Read,
    /// Everything else, unknown actions too.
    Change,
}

impl ActionClass {
    /// The class of an `X-Amz-Target` value.
    #[must_use]
    pub fn of(target: &str) -> Self {
        match target {
            "secretsmanager.GetSecretValue"
            | "secretsmanager.BatchGetSecretValue"
            | "secretsmanager.DescribeSecret"
            | "secretsmanager.ListSecrets"
            | "secretsmanager.ListSecretVersionIds" => Self::Read,
            _ => Self::Change,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigV4Refusal {
    /// No Authorization header.
    Missing,
    /// The header or a part of the request does not have the right form.
    Incomplete,
    /// A header that must be signed is not.
    NotSigned,
    /// Unknown key, wrong key, wrong session token and changed request look the same from outside.
    Wrong,
    /// Outside the time window. SDKs correct their clock on this answer.
    Skew,
    Replay,
}

#[derive(Debug, thiserror::Error)]
pub enum SigV4Error {
    #[error("signature refused ({0:?})")]
    Refused(SigV4Refusal),
    #[error(transparent)]
    Auth(#[from] AuthError),
}

impl SigV4Error {
    /// Value for `__type` in the AWS error answer.
    #[must_use]
    pub fn aws_code(&self) -> &'static str {
        match self {
            Self::Refused(SigV4Refusal::Missing) => "MissingAuthenticationToken",
            Self::Refused(SigV4Refusal::Incomplete | SigV4Refusal::NotSigned) => {
                "IncompleteSignature"
            }
            Self::Refused(SigV4Refusal::Skew) => "RequestExpired",
            Self::Refused(SigV4Refusal::Wrong | SigV4Refusal::Replay) => {
                "InvalidSignatureException"
            }
            Self::Auth(AuthError::Refused(_)) => "AccessDeniedException",
            Self::Auth(_) => "InternalServiceError",
        }
    }

    #[must_use]
    pub fn audit_reason(&self) -> &'static str {
        match self {
            Self::Refused(SigV4Refusal::Missing) => "sigv4_missing",
            Self::Refused(SigV4Refusal::Incomplete) => "sigv4_incomplete",
            Self::Refused(SigV4Refusal::NotSigned) => "sigv4_header_not_signed",
            Self::Refused(SigV4Refusal::Wrong) => "sigv4_wrong",
            Self::Refused(SigV4Refusal::Skew) => "sigv4_skew",
            Self::Refused(SigV4Refusal::Replay) => "sigv4_replay",
            Self::Auth(e) => e.audit_reason(),
        }
    }
}

type Res<T> = Result<T, SigV4Refusal>;
use SigV4Refusal::{Incomplete, NotSigned, Wrong};

/// Everything that is known before a key is needed.
pub(crate) struct Parsed<'a> {
    pub access_key_id: &'a str,
    pub signed_at: i64,
    pub signature: &'a str,
    pub session_token: Option<&'a str>,
    pub string_to_sign: String,
    date: &'a str,
    region: &'a str,
}

/// The one value of a header that must not come twice.
fn single<'a>(req: &AwsRequest<'a>, name: &str) -> Res<Option<&'a str>> {
    let mut found = None;
    for (n, v) in req.headers {
        if n.eq_ignore_ascii_case(name) {
            if found.is_some() {
                return Err(Incomplete);
            }
            found = Some(std::str::from_utf8(v).map_err(|_| Incomplete)?.trim());
        }
    }
    Ok(found)
}

/// "20150830T123600Z" to milliseconds.
fn parse_date(text: &str) -> Option<i64> {
    let b = text.as_bytes();
    let form = b.len() == 16
        && b.iter().enumerate().all(|(i, c)| match i {
            8 => *c == b'T',
            15 => *c == b'Z',
            _ => c.is_ascii_digit(),
        });
    if !form {
        return None;
    }
    let iso = format!(
        "{}-{}-{}T{}:{}:{}Z",
        &text[..4],
        &text[4..6],
        &text[6..8],
        &text[9..11],
        &text[11..13],
        &text[13..15]
    );
    let t: samael::Timestamp = iso.parse().ok()?;
    Some(t.as_millisecond())
}

fn encode_into(out: &mut String, bytes: &[u8], keep_slash: bool) {
    for &b in bytes {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) || (keep_slash && b == b'/') {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
}

fn percent_decode(text: &str) -> Res<Vec<u8>> {
    let b = text.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let digits = b.get(i + 1..i + 3).ok_or(Incomplete)?;
            let hi = char::from(digits[0]).to_digit(16).ok_or(Incomplete)?;
            let lo = char::from(digits[1]).to_digit(16).ok_or(Incomplete)?;
            out.push(u8::try_from(hi * 16 + lo).map_err(|_| Incomplete)?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    Ok(out)
}

fn canonical_path(path: &str, normalize: bool) -> String {
    let mut out = String::new();
    if normalize {
        let mut parts: Vec<&str> = Vec::new();
        for p in path.split('/') {
            match p {
                "" | "." => {}
                ".." => {
                    parts.pop();
                }
                p => parts.push(p),
            }
        }
        for p in &parts {
            out.push('/');
            encode_into(&mut out, p.as_bytes(), false);
        }
        let ends_open = ["/", "/.", "/.."].iter().any(|e| path.ends_with(e));
        if out.is_empty() || ends_open {
            out.push('/');
        }
    } else if path.is_empty() {
        out.push('/');
    } else {
        encode_into(&mut out, path.as_bytes(), true);
    }
    out
}

fn canonical_query(query: &str) -> Res<String> {
    let mut pairs = Vec::new();
    for part in query.split('&').filter(|p| !p.is_empty()) {
        let (k, v) = part.split_once('=').unwrap_or((part, ""));
        let (mut key, mut value) = (String::new(), String::new());
        encode_into(&mut key, &percent_decode(k)?, false);
        encode_into(&mut value, &percent_decode(v)?, false);
        pairs.push((key, value));
    }
    pairs.sort();
    let joined: Vec<_> = pairs.iter().map(|(k, v)| format!("{k}={v}")).collect();
    Ok(joined.join("&"))
}

/// Trimmed, runs of white space as one space.
fn canonical_value(raw: &[u8]) -> Res<String> {
    let text = std::str::from_utf8(raw).map_err(|_| Incomplete)?;
    Ok(text.split_ascii_whitespace().collect::<Vec<_>>().join(" "))
}

struct AuthHeader<'a> {
    credential: &'a str,
    signed_headers: &'a str,
    signature: &'a str,
}

fn parse_auth_header(text: &str) -> Res<AuthHeader<'_>> {
    if text.len() > MAX_AUTH_HEADER {
        return Err(Incomplete);
    }
    let rest = text.strip_prefix(ALGORITHM).ok_or(Incomplete)?;
    let rest = rest.strip_prefix(' ').ok_or(Incomplete)?;
    let (mut credential, mut signed, mut signature) = (None, None, None);
    for part in rest.split(',') {
        let (k, v) = part.trim().split_once('=').ok_or(Incomplete)?;
        let slot = match k {
            "Credential" => &mut credential,
            "SignedHeaders" => &mut signed,
            "Signature" => &mut signature,
            _ => return Err(Incomplete),
        };
        if v.is_empty() || slot.replace(v).is_some() {
            return Err(Incomplete);
        }
    }
    match (credential, signed, signature) {
        (Some(credential), Some(signed_headers), Some(signature)) => Ok(AuthHeader {
            credential,
            signed_headers,
            signature,
        }),
        _ => Err(Incomplete),
    }
}

/// Checks the list of signed headers and builds the header part of the canonical request.
fn canonical_headers(req: &AwsRequest<'_>, list: &str) -> Res<String> {
    let names: Vec<&str> = list.split(';').collect();
    let sorted = names.windows(2).all(|w| w[0] < w[1]);
    let lower = names
        .iter()
        .all(|n| !n.is_empty() && !n.bytes().any(|b| b.is_ascii_uppercase() || b <= b' '));
    if !sorted || !lower || req.headers.len() > MAX_HEADERS {
        return Err(Incomplete);
    }
    // The session token may stay unsigned (AWS allows it): it is compared with the stored one.
    let must = |n: &str| n == "host" || (n.starts_with("x-amz-") && n != "x-amz-security-token");
    let all_signed = req.headers.iter().all(|(n, _)| {
        let n = n.to_ascii_lowercase();
        !must(&n) || names.contains(&n.as_str())
    });
    if !names.contains(&"host") || !names.contains(&"x-amz-date") || !all_signed {
        return Err(NotSigned);
    }
    let mut out = String::new();
    for name in names {
        let values = req
            .headers
            .iter()
            .filter(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| canonical_value(v))
            .collect::<Res<Vec<_>>>()?;
        if values.is_empty() {
            return Err(Incomplete);
        }
        let _ = writeln!(out, "{name}:{}", values.join(","));
    }
    Ok(out)
}

pub(crate) fn parse<'a>(config: &SigV4Config, req: &AwsRequest<'a>) -> Res<Parsed<'a>> {
    let header = single(req, "authorization")?.ok_or(SigV4Refusal::Missing)?;
    let auth = parse_auth_header(header)?;
    // These decide who is asked for what, so they must be unique.
    for name in ["host", "x-amz-target", "content-type", "content-length"] {
        single(req, name)?;
    }
    let time = single(req, "x-amz-date")?.ok_or(Incomplete)?;
    let signed_at = parse_date(time).ok_or(Incomplete)?;
    let mut scope = auth.credential.split('/');
    let (Some(access_key_id), Some(date), Some(region), Some(service), Some("aws4_request"), None) = (
        scope.next(),
        scope.next(),
        scope.next(),
        scope.next(),
        scope.next(),
        scope.next(),
    ) else {
        return Err(Incomplete);
    };
    let region_known = config.regions.is_empty() || config.regions.iter().any(|r| r == region);
    let id_fine = (1..=128).contains(&access_key_id.len())
        && access_key_id.bytes().all(|b| b.is_ascii_alphanumeric());
    if !id_fine || time[..8] != *date || service != config.service || !region_known {
        return Err(Incomplete);
    }
    let is_hex =
        |s: &str| s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    if !is_hex(auth.signature) {
        return Err(Incomplete);
    }
    let body_hash = sha256_hex(req.body);
    if single(req, "x-amz-content-sha256")?.is_some_and(|h| h != body_hash) {
        return Err(Wrong);
    }
    let canonical_request = format!(
        "{}\n{}\n{}\n{}\n{}\n{}",
        req.method,
        canonical_path(req.path, config.normalize_path),
        canonical_query(req.query)?,
        canonical_headers(req, auth.signed_headers)?,
        auth.signed_headers,
        body_hash
    );
    let string_to_sign = format!(
        "{ALGORITHM}\n{time}\n{date}/{region}/{service}/aws4_request\n{}",
        sha256_hex(canonical_request.as_bytes())
    );
    Ok(Parsed {
        access_key_id,
        signed_at,
        signature: auth.signature,
        session_token: single(req, "x-amz-security-token")?,
        string_to_sign,
        date,
        region,
    })
}

pub(crate) fn signature(p: &Parsed<'_>, service: &str, secret: &Secret) -> String {
    let first = Zeroizing::new(format!("AWS4{}", secret.expose()));
    let mut key = hmac_sha256(first.as_bytes(), p.date.as_bytes());
    for part in [p.region, service, "aws4_request"] {
        key = hmac_sha256(key.as_slice(), part.as_bytes());
    }
    hex(hmac_sha256(key.as_slice(), p.string_to_sign.as_bytes()).as_slice())
}

pub struct SigV4 {
    config: SigV4Config,
    machines: Machines,
    replay: Arc<dyn Store>,
    clock: Arc<dyn Clock>,
    decoy: Secret,
}

impl SigV4 {
    /// `replay` remembers used signatures for a few minutes. A [`crate::store::MemoryStore`] is the
    /// usual choice, because every request writes one entry; a restart then opens the window again.
    pub fn new(
        config: SigV4Config,
        machines: Machines,
        replay: Arc<dyn Store>,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, AuthError> {
        Ok(Self {
            config,
            machines,
            replay,
            clock,
            decoy: crate::crypto::random_token()?,
        })
    }

    /// `class` is the class of the action that the server is going to run. A repeated signature is
    /// allowed only if the signed target is a read as well.
    pub fn authenticate(
        &self,
        req: &AwsRequest<'_>,
        ip: IpAddr,
        class: ActionClass,
    ) -> Result<MachineIdentity, SigV4Error> {
        let refuse = SigV4Error::Refused;
        let p = parse(&self.config, req).map_err(refuse)?;
        let now = self.clock.now_ms();
        if (now - p.signed_at).abs() > self.config.skew_ms {
            return Err(refuse(SigV4Refusal::Skew));
        }
        let key = self.machines.signing_key(p.access_key_id)?;
        let secret = key.as_ref().map_or(&self.decoy, |k| &k.secret_access_key);
        let expected = signature(&p, &self.config.service, secret);
        let right = same(expected.as_bytes(), p.signature.as_bytes());
        let Some(key) = key.filter(|_| right) else {
            return Err(refuse(Wrong));
        };
        let token_right = match (&key.session_token_hash, p.session_token) {
            (None, None) => true,
            (Some(h), Some(t)) => same(h.as_bytes(), sha256_hex(t.as_bytes()).as_bytes()),
            _ => false,
        };
        if !token_right {
            return Err(refuse(Wrong));
        }
        let who = self.machines.admit_signed(&key, ip)?;
        let target = single(req, "x-amz-target").map_err(refuse)?;
        if class == ActionClass::Read && target.map(ActionClass::of) == Some(ActionClass::Read) {
            return Ok(who);
        }
        // The last step, so a refused request does not use its signature up.
        let mark = format!("{}/{}", p.access_key_id, p.signature);
        let until = Some(p.signed_at + self.config.skew_ms + 1);
        let first = self
            .replay
            .insert_new(Table::AwsReplay, &mark, b"1", until, now)
            .map_err(AuthError::from)?;
        if !first {
            return Err(refuse(SigV4Refusal::Replay));
        }
        Ok(who)
    }
}

impl From<Refusal> for SigV4Error {
    fn from(value: Refusal) -> Self {
        Self::Auth(value.into())
    }
}

#[cfg(test)]
mod tests;
