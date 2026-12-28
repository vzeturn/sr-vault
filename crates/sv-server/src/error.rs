//! The one error type of the HTTP layer. Callers get a fixed code and sentence; the reason goes to the audit chain
//! or the log, never a value, name, share or token.
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use std::borrow::Cow;
use sv_auth::oidc::explain;
use sv_auth::{AuthError, Refusal};
use sv_types::ApiError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fail {
    pub status: StatusCode,
    pub code: &'static str,
    pub message: Cow<'static, str>,
    /// Seconds.
    pub retry_after: Option<u32>,
}

macro_rules! fails { ($($n:ident = $s:ident, $c:literal, $m:literal;)*) => {
    impl Fail { $(
        #[must_use]
        pub const fn $n() -> Self { Self::new(StatusCode::$s, $c, $m) }
    )* }
}; }
fails! {
    unauthenticated = UNAUTHORIZED, "unauthenticated", "Sign in first.";
    bad_credentials = UNAUTHORIZED, "bad_credentials", "The name or password is wrong.";
    bad_code = UNAUTHORIZED, "bad_code", "The code is wrong.";
    expired = UNAUTHORIZED, "expired", "This sign-in took too long. Start again.";
    sign_in_refused = UNAUTHORIZED, "sign_in_refused", "The sign-in at Microsoft was not accepted. Start again.";
    forbidden = FORBIDDEN, "forbidden", "Not allowed.";
    record_damaged = CONFLICT, "record_damaged", "A stored record that this needs is damaged or gone, so nothing is shown or changed. An owner finds it on the list of the recovery and can remove it there.";
    csrf = FORBIDDEN, "csrf", "The request does not come from the signed-in page.";
    two_codes_needed = FORBIDDEN, "two_codes_needed", "Type the code of the app, wait for the next one and type it too.";
    step_up_too_old = FORBIDDEN, "step_up_too_old", "The identity provider did not ask you again, or its clock is wrong.";
    step_up = FORBIDDEN, "step_up_required", "A fresh second factor is needed.";
    approval_required = FORBIDDEN, "approval_required", "A second person must approve first.";
    second_person = FORBIDDEN, "second_person_required", "Less protection needs the approval of a second person.";
    own_request = FORBIDDEN, "own_request", "Nobody decides about their own request.";
    bad_setup_code = FORBIDDEN, "bad_setup_code", "The setup code is wrong.";
    owner_not_proven = FORBIDDEN, "owner_not_proven", "The shares or the name of the owner are not right. Nothing was changed.";
    not_found = NOT_FOUND, "not_found", "Not found.";
    wrong_method = METHOD_NOT_ALLOWED, "wrong_method", "This address does not know this method.";
    conflict = CONFLICT, "conflict", "The record was changed or is in use.";
    invalid = BAD_REQUEST, "invalid", "The request is not valid.";
    bad_share = BAD_REQUEST, "bad_share", "The share is not valid.";
    reason_required = BAD_REQUEST, "reason_required", "A reason is required.";
    too_large = PAYLOAD_TOO_LARGE, "too_large", "The request is too large.";
    wrong_type = UNSUPPORTED_MEDIA_TYPE, "wrong_type", "Content-Type must be application/json.";
    too_slow = REQUEST_TIMEOUT, "too_slow", "The request took too long.";
    sealed = SERVICE_UNAVAILABLE, "sealed", "The vault is sealed.";
    restarting = SERVICE_UNAVAILABLE, "restarting", "Another vault takes the place of this one. The server starts again.";
    not_initialised = SERVICE_UNAVAILABLE, "not_initialised", "The vault is not set up yet.";
    audit_unavailable = SERVICE_UNAVAILABLE, "audit_unavailable", "The audit record cannot be written, so nothing is returned.";
    shares_not_confirmed = CONFLICT, "shares_unconfirmed", "Give enough of the new shares back first. Until then no secret can be stored.";
    recovery = SERVICE_UNAVAILABLE, "recovery", "The stored data must be confirmed with recovery shares on the console.";
    off_after_recovery = SERVICE_UNAVAILABLE, "off_after_recovery", "This sign-in is switched off since a recovery. An owner must confirm its settings.";
    disk_full = SERVICE_UNAVAILABLE, "disk_full", "The disk is almost full. Changes are switched off.";
    sign_in_unavailable = SERVICE_UNAVAILABLE, "sign_in_unavailable", "The sign-in service cannot be reached.";
    not_configured = NOT_FOUND, "not_configured", "This is not switched on.";
    setup_not_finished = CONFLICT, "setup_not_finished", "The vault is being set up. The owner has to finish that first.";
    internal = INTERNAL_SERVER_ERROR, "internal", "Internal error.";
}

impl Fail {
    #[must_use]
    pub const fn new(status: StatusCode, code: &'static str, message: &'static str) -> Self {
        Self {
            status,
            code,
            message: Cow::Borrowed(message),
            retry_after: None,
        }
    }
    #[must_use]
    pub const fn invalid_because(message: &'static str) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "invalid", message)
    }
    /// With a text made at run time: for administrators, about a setting, never with a value of it.
    #[must_use]
    pub fn invalid_text(message: String) -> Self {
        let mut f = Self::invalid();
        f.message = message.into();
        f
    }
    #[must_use]
    pub const fn conflict_because(message: &'static str) -> Self {
        Self::new(StatusCode::CONFLICT, "conflict", message)
    }
    /// The finish of a setup in which `step` is missing.
    #[must_use]
    pub fn setup_step(step: &str) -> Self {
        let mut f = Self::setup_not_finished();
        f.message = format!("This step of the setup is missing: {step}.").into();
        f
    }
    /// The six digits are right for another time. `seconds`: how much later it is on the phone than here.
    #[must_use]
    pub fn clock_differs(seconds: i64) -> Self {
        let text = "The clock of the server or of the phone is wrong.";
        let mut f = Self::new(StatusCode::CONFLICT, "clock_differs", text);
        f.message =
            format!("The six digits fit a time {seconds:+} seconds from the clock of the server.")
                .into();
        f
    }
    /// For what the role of an administrator allows in general, but not here.
    #[must_use]
    pub const fn owner_needed() -> Self {
        Self::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            "Only an owner may do this. An administrator is not enough.",
        )
    }
    /// A Microsoft sign-in that was refused. Only what Microsoft or an administrator has to put right gets its own code and
    /// text; everything about the token, the state and the browser looks the same from outside.
    fn microsoft(e: &AuthError, why: Refusal) -> Self {
        match explain(why) {
            Some(text) => Self::new(StatusCode::FORBIDDEN, e.public_code(), text),
            None => Self::sign_in_refused(),
        }
    }
    /// All places are taken. Answered at once, nobody waits in a queue.
    #[must_use]
    pub const fn overloaded() -> Self {
        let mut f = Self::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "overloaded",
            "The server is busy. Try again in a moment.",
        );
        f.retry_after = Some(1);
        f
    }
    #[must_use]
    pub fn rate_limited(wait: std::time::Duration) -> Self {
        let mut f = Self::new(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "Too many requests. Wait a moment.",
        );
        let secs = wait.as_millis().div_ceil(1000).max(1);
        f.retry_after = Some(u32::try_from(secs).unwrap_or(u32::MAX));
        f
    }

    #[must_use]
    pub fn answer(&self, request_id: &str) -> Response {
        let body = ApiError {
            code: self.code.to_owned(),
            message: self.message.clone().into_owned(),
            request_id: request_id.to_owned(),
        };
        let mut r = (self.status, axum::Json(body)).into_response();
        if let Some(s) = self.retry_after {
            r.headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from(s));
        }
        r
    }
}

impl From<sv_core::Error> for Fail {
    fn from(e: sv_core::Error) -> Self {
        use sv_core::Error as E;
        match e {
            E::Sealed => Self::sealed(),
            E::NotInitialised => Self::not_initialised(),
            E::BadShare
            | E::WrongShareSet
            | E::RepeatedShare
            | E::WrongShares
            | E::TooFewShares => Self::bad_share(),
            E::NotFound => Self::not_found(),
            E::Denied => Self::forbidden(),
            E::ReasonRequired => Self::reason_required(),
            E::ApprovalRequired => Self::approval_required(),
            E::AlreadyInitialised | E::AlreadyUnsealed | E::StaleRevision => Self::conflict(),
            E::Conflict(m) => Self::conflict_because(m),
            E::Invalid(m) => Self::invalid_because(m),
            E::Busy => Self::overloaded(),
            E::ReadOnly | E::DiskFull => Self::disk_full(),
            E::SharesNotConfirmed => Self::shares_not_confirmed(),
            E::Recovery => Self::recovery(),
            E::Limited => Self::rate_limited(std::time::Duration::from_secs(60)),
            E::Storage => Self::audit_unavailable(),
            // Never read as "there is none". The core says which one under /api/v1/recovery/unproven.
            E::Integrity => {
                tracing::error!("a stored record is damaged or gone");
                Self::record_damaged()
            }
            // Crypto and everything new: say nothing more, but leave a trace.
            other => {
                tracing::error!(code = other.code(), "the core refused with an inner error");
                Self::internal()
            }
        }
    }
}

/// `StoreError` holds the code of the core error that the adapter saw.
fn from_store(code: &str) -> Fail {
    match code {
        "sealed" => Fail::sealed(),
        "recovery" => Fail::recovery(),
        "busy" => Fail::overloaded(),
        "storage" => Fail::audit_unavailable(),
        "integrity" | "decode" => {
            tracing::error!(
                code,
                "a stored record of the sign-in part is damaged or gone"
            );
            Fail::record_damaged()
        }
        other => {
            tracing::error!(code = other, "storage of the sign-in part failed");
            Fail::internal()
        }
    }
}

impl Fail {
    /// A record is damaged or gone, or it is there and its content says nothing. A failure of the storage, a sealed vault
    /// and a busy one are something else.
    #[must_use]
    pub fn damaged(&self) -> bool {
        self.code == Self::record_damaged().code || self.code == Self::internal().code
    }
}

impl From<AuthError> for Fail {
    fn from(e: AuthError) -> Self {
        match e {
            AuthError::Refused(r) => match r {
                Refusal::BadTotp
                | Refusal::TotpReplayed
                | Refusal::TotpNotEnrolled
                | Refusal::EnrolmentNotAllowed => Self::bad_code(),
                Refusal::TicketInvalid => Self::expired(),
                Refusal::SessionInvalid => Self::unauthenticated(),
                Refusal::CsrfMismatch => Self::csrf(),
                Refusal::StepUpMismatch => Self::forbidden(),
                Refusal::StepUpTooOld => Self::step_up_too_old(),
                Refusal::TwoCodesNeeded => Self::two_codes_needed(),
                Refusal::StepUpRequired => Self::step_up(),
                Refusal::FactorBlocked => Self::new(
                    StatusCode::FORBIDDEN,
                    "factor_blocked",
                    "Too many wrong codes. An administrator has to issue a new enrolment code.",
                ),
                Refusal::TotpAlreadyEnrolled => {
                    Self::conflict_because("The second factor is set up already.")
                }
                Refusal::PersonConflict => {
                    Self::conflict_because("This account is linked to somebody else.")
                }
                Refusal::LinkNotAllowed => Self::new(
                    StatusCode::FORBIDDEN,
                    "link_not_allowed",
                    "These two accounts cannot be linked by you.",
                ),
                Refusal::ApproverIsRequester => Self::own_request(),
                Refusal::PersonsNotLinked => Self::new(
                    StatusCode::FORBIDDEN,
                    "persons_not_linked",
                    "The two of you signed in by different ways, so the vault cannot tell that you are two people. \
                     Sign in the same way, or let an administrator link the accounts.",
                ),
                Refusal::SamlGroupOverage => Self::new(
                    StatusCode::FORBIDDEN,
                    "saml_group_overage",
                    "Microsoft sent a link instead of the groups, because the account is in too many. \
                     An administrator must assign application roles or limit the groups.",
                ),
                Refusal::VaultTotpRequired => Self::new(
                    StatusCode::FORBIDDEN,
                    "vault_totp_required",
                    "This needs a sign-in with the code of the vault, not one at Microsoft.",
                ),
                Refusal::LinkRequestUnknown => Self::not_found(),
                Refusal::NotAdministrator => Self::forbidden(),
                Refusal::NotOwner => Self::owner_needed(),
                _ if e.audit_reason().starts_with("oidc_") => Self::microsoft(&e, r),
                _ => Self::bad_credentials(),
            },
            AuthError::StepUpTooOld { .. } => Self::step_up_too_old(),
            AuthError::Throttled { retry_after_ms } => {
                Self::rate_limited(std::time::Duration::from_millis(retry_after_ms))
            }
            AuthError::Overloaded => Self::overloaded(),
            AuthError::Unavailable(_) => Self::sign_in_unavailable(),
            AuthError::Config(_) => Self::not_configured(),
            AuthError::Store(s) => from_store(s.0),
            other => {
                tracing::error!(reason = other.audit_reason(), "the sign-in part failed");
                Self::internal()
            }
        }
    }
}

/// For administration: `Config` means that the input is not good, and the text says why.
pub fn admin_fail(e: AuthError) -> Fail {
    match e {
        AuthError::Config(text) => {
            tracing::debug!(%text, "input refused");
            if text.contains("exists") {
                Fail::conflict_because("This name is taken.")
            } else if text.contains("password") {
                Fail::invalid_because(
                    "The password needs 14 or more characters and must not hold the user name.",
                )
            } else {
                Fail::invalid()
            }
        }
        AuthError::Refused(Refusal::InvalidInput) => Fail::invalid(),
        AuthError::Refused(Refusal::UnknownAccount) => Fail::not_found(),
        other => other.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn storage_and_seal_have_their_own_codes_on_both_ways() {
        let core = |e: sv_core::Error| Fail::from(e).code;
        let auth = |c| Fail::from(AuthError::Store(sv_auth::StoreError(c))).code;
        assert_eq!(core(sv_core::Error::Storage), "audit_unavailable");
        assert_eq!(auth("storage"), "audit_unavailable");
        assert_eq!(core(sv_core::Error::Sealed), "sealed");
        assert_eq!(auth("sealed"), "sealed");
        assert_eq!(core(sv_core::Error::Integrity), "record_damaged");
        assert_eq!(auth("integrity"), "record_damaged");
        assert_eq!(auth("decode"), "record_damaged");
        assert_eq!(auth("something new"), "internal");
    }

    #[test]
    fn wrong_name_and_wrong_password_look_the_same() {
        let all = [
            Refusal::BadCredentials,
            Refusal::UnknownAccount,
            Refusal::AccountDisabled,
            Refusal::AccountLocked,
            Refusal::InvalidInput,
            Refusal::EmptyPassword,
        ];
        for r in all {
            assert_eq!(Fail::from(AuthError::from(r)), Fail::bad_credentials());
        }
    }

    #[test]
    fn waiting_time_is_rounded_up() {
        let s = |ms| Fail::rate_limited(std::time::Duration::from_millis(ms)).retry_after;
        assert_eq!((s(1), s(1000), s(1001)), (Some(1), Some(1), Some(2)));
    }
}
