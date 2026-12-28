//! POST / for the SDKs of AWS Secrets Manager: applications change only the address and the key. Every request carries
//! an AWS signature (Version 4) of a machine; the rights are those of its grants, like in the API for applications.
use crate::dispatch::{Req, bucket};
use crate::error::Fail;
use crate::identity;
use crate::limits::Pool;
use crate::routes::{Access, Audit, Route};
use crate::state::App;
use crate::wipe;
use axum::http::{HeaderName, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Serialize;
use std::sync::Arc;
use std::time::Instant;
use sv_auth::AuthError;
use sv_auth::sigv4::{ActionClass, AwsRequest, SigV4Error, SigV4Refusal};
use sv_core::{AuditEvent, Context};
use sv_types::Outcome;

mod early;
mod list;
mod model;
mod ops;
mod password;

pub use early::WRITE_AHEAD_MS;

const JSON: &str = "application/x-amz-json-1.1";
/// A value has at most 64 KiB; the rest is for its encoding and the names around it.
pub const BODY: usize = 256 * 1024;

/// The record is that of the reading of a value. Every other operation is in [`OPERATIONS`].
pub static ROUTES: &[Route] = &[Route::post(
    "/",
    Access::Signed(
        "the signature of every request is checked, then sv-core checks the grants of the machine",
    ),
    "secret.use",
    run,
)
.json(BODY)
.before(early::check)
.pool(Pool::Machine)];

type Run = fn(&Arc<App>, &Call) -> Done;
type Done = Result<Response, AwsFail>;

pub struct Operation {
    pub name: &'static str,
    pub audit: Audit,
    run: Run,
}
const fn op(name: &'static str, audit: Audit, run: Run) -> Operation {
    Operation { name, audit, run }
}
const NO_VALUE: Audit = Audit::Read("shows no value");

/// Everything that this endpoint can do. Any other name is refused.
pub static OPERATIONS: &[Operation] = &[
    op("GetSecretValue", Audit::Record("secret.use"), ops::get),
    op(
        "BatchGetSecretValue",
        Audit::Record("secret.use"),
        list::batch_get,
    ),
    op("DescribeSecret", NO_VALUE, ops::describe),
    op("ListSecrets", NO_VALUE, list::list),
    op("ListSecretVersionIds", NO_VALUE, list::versions),
    op("CreateSecret", Audit::Record("secret.create"), ops::create),
    op(
        "PutSecretValue",
        Audit::Record("secret.put_version"),
        ops::put,
    ),
    op(
        "UpdateSecret",
        Audit::Record("secret.put_version"),
        ops::update,
    ),
    op("DeleteSecret", Audit::Record("secret.delete"), ops::delete),
    op(
        "RestoreSecret",
        Audit::Record("secret.restore"),
        ops::restore,
    ),
    op(
        "RotateSecret",
        Audit::Record("rotation.request"),
        ops::rotate,
    ),
    op(
        "GetRandomPassword",
        Audit::Read("a new random text that is stored nowhere"),
        password::make,
    ),
];

/// A request whose signature is right.
struct Call<'a> {
    ctx: Context,
    region: &'a str,
    body: &'a [u8],
}

/// An error with the names that the SDKs know. Texts are fixed: never a value or a name.
#[derive(Debug, Clone, PartialEq, Eq)]
struct AwsFail {
    status: StatusCode,
    kind: &'static str,
    message: std::borrow::Cow<'static, str>,
    retry_after: Option<u32>,
}

const DELETED: &str = "The secret is marked for deletion.";

impl AwsFail {
    const fn new(kind: &'static str, message: &'static str) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            kind,
            message: std::borrow::Cow::Borrowed(message),
            retry_after: None,
        }
    }
    const fn parameter(message: &'static str) -> Self {
        Self::new("InvalidParameterException", message)
    }
    const fn request(message: &'static str) -> Self {
        Self::new("InvalidRequestException", message)
    }
    const fn not_found() -> Self {
        Self::new(
            "ResourceNotFoundException",
            "Secrets Manager can't find the specified secret.",
        )
    }
    /// The server cannot do its work now. SDKs try again.
    fn is_ours(&self) -> bool {
        self.status.is_server_error()
    }

    fn answer(&self, request_id: &str) -> Response {
        #[derive(Serialize)]
        struct Text<'a> {
            #[serde(rename = "__type")]
            kind: &'static str,
            #[serde(rename = "Message")]
            message: &'a str,
        }
        let text = Text {
            kind: self.kind,
            message: &self.message,
        };
        let mut r = (self.status, reply(&text).unwrap_or_default()).into_response();
        let h = r.headers_mut();
        h.insert(header::CONTENT_TYPE, HeaderValue::from_static(JSON));
        if let Some(s) = self.retry_after {
            h.insert(header::RETRY_AFTER, HeaderValue::from(s));
        }
        request_header(&mut r, request_id);
        r
    }
}

impl From<&Fail> for AwsFail {
    fn from(f: &Fail) -> Self {
        let kind = match f.code {
            // Said in the words of AWS already, see [`early`]. Our own codes are written small.
            c if c.starts_with(|c: char| c.is_ascii_uppercase()) => c,
            "forbidden" => "AccessDeniedException",
            "not_found" => return Self::not_found(),
            "rate_limited" => "ThrottlingException",
            "conflict" | "shares_unconfirmed" | "setup_not_finished" => "InvalidRequestException",
            _ if f.status.is_server_error() => "InternalServiceError",
            _ => "InvalidParameterException",
        };
        let status = match f.status.is_server_error() {
            true => f.status,
            false => StatusCode::BAD_REQUEST,
        };
        Self {
            status,
            kind,
            message: f.message.clone(),
            retry_after: f.retry_after,
        }
    }
}
impl From<AwsFail> for Fail {
    fn from(f: AwsFail) -> Self {
        Self {
            status: f.status,
            code: f.kind,
            message: f.message,
            retry_after: f.retry_after,
        }
    }
}
impl From<Fail> for AwsFail {
    fn from(f: Fail) -> Self {
        Self::from(&f)
    }
}
impl From<sv_core::Error> for AwsFail {
    fn from(e: sv_core::Error) -> Self {
        use sv_core::Error::Conflict;
        const EXISTS: &str = "ResourceExistsException";
        match e {
            Conflict("the secret is deleted") => Self::request(DELETED),
            Conflict("the name is taken") => {
                Self::new(EXISTS, "A secret with this name exists already.")
            }
            Conflict("this token was used for other values") => Self::new(
                EXISTS,
                "This ClientRequestToken was used for another value.",
            ),
            other => Fail::from(other).into(),
        }
    }
}

/// A refusal in the form that AWS SDKs understand.
pub fn refuse(fail: &Fail, request_id: &str) -> Response {
    AwsFail::from(fail).answer(request_id)
}

fn request_header(r: &mut Response, id: &str) {
    if let Ok(v) = HeaderValue::from_str(id) {
        let name = HeaderName::from_static("x-amzn-requestid");
        r.headers_mut().insert(name, v);
    }
}

fn reply<T: Serialize>(value: &T) -> Result<axum::body::Body, Fail> {
    wipe::json(value).map_err(|_| Fail::internal())
}
fn ok<T: Serialize>(value: &T) -> Done {
    Ok(([(header::CONTENT_TYPE, JSON)], reply(value)?).into_response())
}

fn run(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let id = &req.ctx.request_id;
    let mut r = match signed(app, req) {
        Ok(r) => r,
        Err(f) => return Ok(f.answer(id)),
    };
    request_header(&mut r, id);
    Ok(r)
}

fn signed(app: &Arc<App>, req: &Req) -> Done {
    let auth = app.auth()?;
    let target = req.header("x-amz-target").unwrap_or_default();
    early::write_in_time(app, &auth, req)?;
    let request = AwsRequest {
        method: req.method.as_str(),
        path: req.uri.path(),
        query: req.uri.query().unwrap_or_default(),
        headers: &early::headers(req),
        body: &req.body,
    };
    let who = auth
        .sigv4
        .authenticate(&request, req.ip, ActionClass::of(target))
        .map_err(|e| early::refused(app, req, e))?;
    bucket(app, &who.principal, true)?;
    app.limiter.known.add(req.ip, Instant::now());
    let ctx = Context {
        actor: identity::actor(&who.principal),
        ..req.ctx.clone()
    };
    let name = target.strip_prefix("secretsmanager.").unwrap_or_default();
    let Some(op) = OPERATIONS.iter().find(|o| o.name == name) else {
        let event =
            AuditEvent::new("aws.refused", Outcome::Denied).detail("why", "unknown_operation");
        app.refused(&ctx, event);
        return Err(AwsFail::new(
            "UnknownOperationException",
            "This operation is not supported.",
        ));
    };
    let call = Call {
        ctx,
        region: region(req.header("authorization").unwrap_or_default()),
        body: &req.body,
    };
    (op.run)(app, &call)
}

fn wrong_signature(e: SigV4Error) -> AwsFail {
    let kind = e.aws_code();
    match e {
        SigV4Error::Auth(e) if !matches!(e, AuthError::Refused(_)) => Fail::from(e).into(),
        // An SDK that repeats a write in the same second sends the same signature. It repeats after this answer once
        // more, with a new time; "wrong signature" would make it give up.
        SigV4Error::Refused(SigV4Refusal::Replay) => AwsFail::new(
            "ThrottlingException",
            "This request was sent before. Send it again with a new signature.",
        ),
        _ => AwsFail::new(
            kind,
            match kind {
                "MissingAuthenticationToken" => "The request has no signature.",
                "IncompleteSignature" => {
                    "The signature or a part of the request that it needs is missing."
                }
                "RequestExpired" => {
                    "The time of the request is too far from the time of the server."
                }
                "AccessDeniedException" => "This key may not be used.",
                _ => "The signature or the key is wrong.",
            },
        ),
    }
}

/// The region that the client has signed for. It has no meaning here and comes back in the ARN.
fn region(authorization: &str) -> &str {
    let scope = authorization
        .split("Credential=")
        .nth(1)
        .unwrap_or_default();
    scope.split('/').nth(2).unwrap_or("local")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn errors_have_the_names_of_aws() {
        let of = |f: Fail| {
            let a = AwsFail::from(f);
            (a.status.as_u16(), a.kind)
        };
        assert_eq!(of(Fail::forbidden()), (400, "AccessDeniedException"));
        assert_eq!(of(Fail::not_found()), (400, "ResourceNotFoundException"));
        assert_eq!(of(Fail::sealed()), (503, "InternalServiceError"));
        assert_eq!(of(Fail::audit_unavailable()), (503, "InternalServiceError"));
        assert_eq!(of(Fail::internal()), (500, "InternalServiceError"));
        assert_eq!(of(Fail::too_large()), (400, "InvalidParameterException"));
        assert_eq!(AwsFail::from(Fail::overloaded()).retry_after, Some(1));
        let core = |e| AwsFail::from(e).kind;
        assert_eq!(
            core(sv_core::Error::Conflict("the name is taken")),
            "ResourceExistsException"
        );
        assert_eq!(
            core(sv_core::Error::Conflict("the secret is deleted")),
            "InvalidRequestException"
        );
        assert_eq!(core(sv_core::Error::Limited), "ThrottlingException");
    }

    #[test]
    fn the_region_comes_from_the_scope() {
        let a = "AWS4-HMAC-SHA256 Credential=AKSV1/20260101/eu-central-1/secretsmanager/aws4_request, X=1";
        assert_eq!(region(a), "eu-central-1");
        assert_eq!(region(""), "local");
    }

    #[test]
    fn every_reading_operation_is_known_to_the_signature_check() {
        for o in OPERATIONS {
            let read = ActionClass::of(&format!("secretsmanager.{}", o.name)) == ActionClass::Read;
            let shows = o.name.starts_with("Get") || o.name.starts_with("Batch");
            let changes = matches!(o.audit, Audit::Record(a) if a != "secret.use");
            assert_eq!(
                read,
                !changes && o.name != "GetRandomPassword",
                "{}",
                o.name
            );
            assert!(shows || changes || o.audit == NO_VALUE, "{}", o.name);
        }
    }
}
