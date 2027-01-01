//! Errors. The caller of the API sees only [`AuthError::public_code`]; the audit gets
//! [`AuthError::audit_reason`]. Neither ever holds a password, code, token or user name.
use crate::saml::SamlClock;
use crate::store::StoreError;

macro_rules! refusals { ($($(#[$m:meta])* $v:ident => $c:literal),* $(,)?) => {
    /// Why a sign-in was refused. For the audit and for tests, not for the person signing in.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    #[non_exhaustive]
    pub enum Refusal { $($(#[$m])* $v),* }
    impl Refusal {
        #[must_use]
        pub fn code(self) -> &'static str { match self { $(Self::$v => $c),* } }
    }
}; }

refusals! {
    BadCredentials => "bad_credentials",
    UnknownAccount => "unknown_account",
    EmptyPassword => "empty_password",
    InvalidInput => "invalid_input",
    AccountDisabled => "account_disabled",
    AccountExpired => "account_expired",
    AccountLocked => "account_locked",
    PasswordExpired => "password_expired",
    AccountStateUnknown => "account_state_unknown",
    AmbiguousAccount => "ambiguous_account",
    BadTotp => "bad_totp",
    TotpReplayed => "totp_replayed",
    TotpNotEnrolled => "totp_not_enrolled",
    TotpAlreadyEnrolled => "totp_already_enrolled",
    EnrolmentNotAllowed => "enrolment_not_allowed",
    TicketInvalid => "ticket_invalid",
    SessionInvalid => "session_invalid",
    PasswordSignInOff => "password_sign_in_off",
    /// "Only the provider" is on: the link is asked for, and no session is opened before an administrator decides.
    LinkWaits => "link_waits",
    /// A step-up at the identity provider without the proof that the rules ask for.
    ProofMissing => "second_factor_not_proved",
    CsrfMismatch => "csrf_mismatch",
    StepUpMismatch => "step_up_mismatch",
    MachineDisabled => "machine_disabled",
    SecretExpired => "secret_expired",
    SecretUsedUp => "secret_used_up",
    TokenMalformed => "token_malformed",
    TokenAlgorithm => "token_algorithm",
    TokenUnknownKey => "token_unknown_key",
    TokenSignature => "token_signature",
    TokenIssuer => "token_issuer",
    TokenAudience => "token_audience",
    TokenClaim => "token_claim",
    TokenExpired => "token_expired",
    TokenNotYetValid => "token_not_yet_valid",
    TokenLifetime => "token_lifetime",
    TokenNotTrusted => "token_not_trusted",
    TokenKeysUnavailable => "token_keys_unavailable",
    AddressNotAllowed => "address_not_allowed",
    CertificateUnknown => "certificate_unknown",
    CertificateOutOfDate => "certificate_out_of_date",
    SamlRequestUnknown => "saml_request_unknown",
    SamlMalformed => "saml_malformed",
    SamlForbiddenXml => "saml_forbidden_xml",
    SamlStructure => "saml_structure",
    SamlSignature => "saml_signature",
    SamlStatus => "saml_status",
    SamlDestination => "saml_destination",
    SamlRecipient => "saml_recipient",
    SamlAudience => "saml_audience",
    SamlIssuer => "saml_issuer",
    SamlInResponseTo => "saml_in_response_to",
    SamlExpired => "saml_expired",
    SamlNotYetValid => "saml_not_yet_valid",
    SamlReplayed => "saml_replayed",
    SamlSubject => "saml_subject",
    /// Entra sent a link instead of the groups (over 150 groups).
    SamlGroupOverage => "saml_group_overage",
    SamlIdpCertificate => "saml_idp_certificate",
    SamlOther => "saml_other",
    /// The answer came through another browser than the one that asked.
    SamlBrowserMismatch => "saml_browser_mismatch",
    OidcRequestUnknown => "oidc_request_unknown",
    OidcBrowserMismatch => "oidc_browser_mismatch",
    OidcMalformed => "oidc_malformed",
    /// Anything but RS256.
    OidcAlgorithm => "oidc_algorithm",
    /// Signed with a key that is not accepted here. The person can use the directory sign-in.
    OidcKeyUnknown => "oidc_key_unknown",
    OidcSignature => "oidc_signature",
    OidcIssuer => "oidc_issuer",
    OidcAudience => "oidc_audience",
    OidcVersion => "oidc_version",
    OidcExpired => "oidc_expired",
    OidcNotYetValid => "oidc_not_yet_valid",
    OidcNonce => "oidc_nonce",
    // What Microsoft answered instead of a code, see [`crate::oidc::explain`].
    OidcConsentMissing => "oidc_consent_missing",
    OidcNotAssigned => "oidc_not_assigned",
    OidcDeclined => "oidc_declined",
    OidcRedirectAddress => "oidc_redirect_address",
    OidcApplicationUnknown => "oidc_application_unknown",
    OidcOther => "oidc_other",
    NotAdministrator => "not_administrator",
    NotOwner => "not_owner",
    /// The directory account waits after wrong passwords, whatever spelling of the name was used.
    AccountThrottled => "account_throttled",
    FactorBlocked => "factor_blocked",
    /// The person must type two codes that the app shows one after the other. Seen only after the
    /// password was right.
    TwoCodesNeeded => "two_codes_needed",
    StepUpRequired => "step_up_required",
    /// Only the TOTP code of the vault does here, no sign-in or step-up somewhere else.
    VaultTotpRequired => "vault_totp_required",
    /// The identity provider did not ask the person again, or its clock is behind.
    StepUpTooOld => "step_up_too_old",
    /// The secret, key or token belongs to credentials that were renewed or withdrawn.
    CredentialsReplaced => "credentials_replaced",
    TemporaryCredentials => "temporary_credentials",
    /// The identity is linked to somebody else already.
    PersonConflict => "person_conflict",
    LinkNotAllowed => "link_not_allowed",
    ApproverIsRequester => "approver_is_requester",
    /// No such link waits for an administrator: over, refused, confirmed already or replaced by a newer one.
    LinkRequestUnknown => "link_request_unknown",
    /// Two ways in without a link: nobody can say that these are two people.
    PersonsNotLinked => "persons_not_linked",
    /// The record of the break-glass account is damaged or gone.
    AccountUnreadable => "account_record_damaged",
}

/// For work that must be done although a record of it is damaged or gone: None then, with a line in the
/// log. Every other error stays one.
pub(crate) fn unless_lost<T>(
    done: Result<T, AuthError>,
    what: &'static str,
) -> Result<Option<T>, AuthError> {
    match done {
        Err(e) if e.is_lost() => {
            tracing::warn!(what, "a record is damaged or gone, the rest is done");
            Ok(None)
        }
        done => done.map(Some),
    }
}

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum AuthError {
    #[error("sign-in refused ({})", .0.code())]
    Refused(Refusal),
    /// [`Refusal::StepUpTooOld`] with the measured times, for the log.
    #[error("step-up refused, {clock}")]
    StepUpTooOld { clock: SamlClock },
    #[error("too many attempts, wait {retry_after_ms} ms")]
    Throttled { retry_after_ms: u64 },
    #[error("too many sign-ins at the same time")]
    Overloaded,
    /// The directory cannot be asked. Holds a reason code, never server text.
    #[error("sign-in service not available ({0})")]
    Unavailable(&'static str),
    #[error("configuration: {0}")]
    Config(String),
    /// The change does not fit what is stored now. The text is for an administrator.
    #[error("conflict: {0}")]
    Conflict(&'static str),
    #[error("internal error ({0})")]
    Internal(&'static str),
    #[error(transparent)]
    Store(#[from] StoreError),
}

impl From<Refusal> for AuthError {
    fn from(value: Refusal) -> Self {
        Self::Refused(value)
    }
}

impl AuthError {
    /// Code for the answer to the caller: the same for every wrong name, password, code and account state.
    #[must_use]
    pub fn public_code(&self) -> &'static str {
        match self {
            // Seen only after a good first factor or in a session, and the person has to act on them.
            Self::Refused(
                r @ (Refusal::SamlGroupOverage
                | Refusal::FactorBlocked
                | Refusal::TwoCodesNeeded
                | Refusal::StepUpRequired
                | Refusal::VaultTotpRequired
                | Refusal::PersonConflict
                | Refusal::LinkNotAllowed
                | Refusal::LinkWaits
                | Refusal::LinkRequestUnknown
                | Refusal::ApproverIsRequester
                | Refusal::PersonsNotLinked
                | Refusal::NotAdministrator
                | Refusal::NotOwner
                // Known to everybody whom Microsoft let in, or sent back.
                | Refusal::OidcKeyUnknown
                | Refusal::OidcConsentMissing
                | Refusal::OidcNotAssigned
                | Refusal::OidcDeclined
                | Refusal::OidcRedirectAddress
                | Refusal::OidcApplicationUnknown
                | Refusal::OidcOther),
            ) => r.code(),
            Self::Refused(_) => "sign_in_refused",
            Self::StepUpTooOld { .. } => Refusal::StepUpTooOld.code(),
            Self::Throttled { .. } => "too_many_attempts",
            Self::Overloaded => "overloaded",
            Self::Unavailable(_) => "sign_in_unavailable",
            Self::Config(_) => "not_configured",
            Self::Conflict(_) => "conflict",
            Self::Store(e) if e.is_lost() => "record_damaged",
            Self::Internal(_) | Self::Store(_) => "internal_error",
        }
    }

    /// Code for the audit record.
    #[must_use]
    pub fn audit_reason(&self) -> &'static str {
        match self {
            Self::Refused(r) => r.code(),
            Self::Unavailable(r) | Self::Internal(r) => r,
            other => other.public_code(),
        }
    }

    /// See [`StoreError::is_lost`].
    #[must_use]
    pub fn is_lost(&self) -> bool {
        matches!(self, Self::Store(e) if e.is_lost())
    }

    #[must_use]
    pub fn refusal(&self) -> Option<Refusal> {
        match self {
            Self::Refused(r) => Some(*r),
            Self::StepUpTooOld { .. } => Some(Refusal::StepUpTooOld),
            _ => None,
        }
    }
}
