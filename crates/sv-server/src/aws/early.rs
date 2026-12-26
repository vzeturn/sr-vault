//! What is known about a signed call from its head alone. It is looked at before one byte of the body is taken: a body
//! costs a place and memory, and whoever has no key gets neither.
//!
//! The signature covers the body, so it can only be checked at the end. Until then the form of the signature, its
//! time and the existence of the key are what a stranger cannot get past.
use super::{AwsFail, wrong_signature};
use crate::dispatch::Req;
use crate::error::Fail;
use crate::state::{App, Auth};
use axum::http::header;
use sv_auth::sigv4::{ActionClass, AwsRequest, SigV4Error, SigV4Refusal};
use time::{Date, Month, PrimitiveDateTime, Time};

/// As in `SigV4Config`: how far the clock of a client may be away.
const SKEW_MS: i64 = 5 * 60_000;
/// How far the time of a write may be ahead of the clock here, and so how long writes wait after the vault was opened.
///
/// Used signatures are forgotten when the vault is sealed. A write that was signed with a time of the future would be
/// good again after a quick seal and unseal; with this limit everything that was signed before is over after it.
pub const WRITE_AHEAD_MS: i64 = 30_000;

/// A body that nobody has: `authenticate` then goes through every check of the form and stops at the signature.
const NO_BODY: &[u8] = b"sr-vault: the head only";

/// The head as the check of the signature wants it.
pub(super) fn headers(req: &Req) -> Vec<(&str, &[u8])> {
    let mut all: Vec<(&str, &[u8])> = req
        .headers
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_bytes()))
        .collect();
    // HTTP/2 has the name of the server in the address.
    if !req.headers.contains_key(header::HOST)
        && let Some(host) = req.uri.authority()
    {
        all.push(("host", host.as_str().as_bytes()));
    }
    all
}

/// Counts the refusal in the audit chain and says it in the words of AWS.
pub(super) fn refused(app: &App, req: &Req, e: SigV4Error) -> AwsFail {
    app.denials.add(
        app.limiter.caller(req.ip).address(),
        "aws.refused",
        e.audit_reason(),
    );
    wrong_signature(e)
}

/// See [`crate::routes::Before`].
pub(super) fn check(app: &App, req: &Req) -> Result<(), Fail> {
    look(app, req).map_err(Fail::from)
}

fn look(app: &App, req: &Req) -> Result<(), AwsFail> {
    let auth = app.auth()?;
    let request = AwsRequest {
        method: req.method.as_str(),
        path: req.uri.path(),
        query: req.uri.query().unwrap_or_default(),
        headers: &headers(req),
        body: NO_BODY,
    };
    let refuse = |why| Err(refused(app, req, SigV4Error::Refused(why)));
    // As a read, so that it can never use a signature up.
    match auth.sigv4.authenticate(&request, req.ip, ActionClass::Read) {
        Err(SigV4Error::Refused(SigV4Refusal::Wrong)) => {}
        Err(e) => return Err(refused(app, req, e)),
        // Somebody signed exactly these bytes. The body that comes is another one.
        Ok(_) => return refuse(SigV4Refusal::Wrong),
    }
    // With a hash of the body in the head the check above ends before it comes to the time.
    let Some(signed_at) = signed_at(req) else {
        return refuse(SigV4Refusal::Incomplete);
    };
    if (app.now() - signed_at).abs() > SKEW_MS {
        return refuse(SigV4Refusal::Skew);
    }
    write_in_time(app, &auth, req)?;
    let id = key_id(req.header("authorization").unwrap_or_default());
    if !auth
        .knows_aws_key(id, app.now())
        .map_err(sv_auth::AuthError::from)
        .map_err(Fail::from)?
    {
        return refuse(SigV4Refusal::Wrong);
    }
    Ok(())
}

/// Refuses a write that could have been accepted before the vault was opened the last time. Called again with the
/// whole request, because the vault can be sealed and opened while a body is on its way.
pub(super) fn write_in_time(app: &App, auth: &Auth, req: &Req) -> Result<(), AwsFail> {
    let target = req.header("x-amz-target").unwrap_or_default();
    if ActionClass::of(target) == ActionClass::Read {
        return Ok(());
    }
    // Without a time `authenticate` refuses.
    let signed_at = signed_at(req).unwrap_or(i64::MIN);
    if signed_at > app.now() + WRITE_AHEAD_MS {
        return Err(refused(app, req, SigV4Error::Refused(SigV4Refusal::Skew)));
    }
    if signed_at <= auth.opened_at() + WRITE_AHEAD_MS {
        // SDKs send again with a new time after this answer.
        return Err(refused(app, req, SigV4Error::Refused(SigV4Refusal::Replay)));
    }
    Ok(())
}

fn key_id(authorization: &str) -> &str {
    let scope = authorization
        .split("Credential=")
        .nth(1)
        .unwrap_or_default();
    scope.split('/').next().unwrap_or_default()
}

/// "20150830T123600Z" in milliseconds.
fn signed_at(req: &Req) -> Option<i64> {
    parse_time(req.header("x-amz-date")?.trim())
}
fn parse_time(text: &str) -> Option<i64> {
    if text.len() != 16 || text.as_bytes().get(8) != Some(&b'T') || !text.ends_with('Z') {
        return None;
    }
    let number = |from: usize, to: usize| -> Option<u16> {
        let part = text.get(from..to)?;
        let digits = part.bytes().all(|b| b.is_ascii_digit());
        digits.then(|| part.parse().ok()).flatten()
    };
    let small = |from: usize| u8::try_from(number(from, from + 2)?).ok();
    let month = Month::try_from(small(4)?).ok()?;
    let day = Date::from_calendar_date(number(0, 4)?.into(), month, small(6)?).ok()?;
    let time = Time::from_hms(small(9)?, small(11)?, small(13)?).ok()?;
    let at = PrimitiveDateTime::new(day, time).assume_utc();
    at.unix_timestamp().checked_mul(1000)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_of_signatures() {
        assert_eq!(parse_time("19700102T000001Z"), Some(86_401_000));
        assert_eq!(parse_time("20150830T123600Z"), Some(1_440_938_160_000));
        for bad in [
            "",
            "20150830T123600",
            "20150830 123600Z",
            "20151330T123600Z",
            "20150230T123600Z",
            "20150830T253600Z",
            "+0150830T123600Z",
            "2015083éT12360Z",
        ] {
            assert_eq!(parse_time(bad), None, "{bad}");
        }
    }

    #[test]
    fn the_key_in_the_credential() {
        let text = "AWS4-HMAC-SHA256 Credential=AKIAX/20150830/eu/secretsmanager/aws4_request, Sig";
        assert_eq!(key_id(text), "AKIAX");
        assert_eq!(key_id("Credential="), "");
        assert_eq!(key_id("x"), "");
    }
}
