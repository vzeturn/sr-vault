//! The whole way from the first factor to a session, with throttling at every step where something can
//! be guessed. The HTTP layer calls this and does not combine the parts itself.
use crate::crypto::Secret;
use crate::error::AuthError;
use crate::error::Refusal;
use crate::ldap::PasswordDirectory;
use crate::local::LocalAccounts;
use crate::principal::Principal;
use crate::saml::{SamlPurpose, SamlService, SamlStart};
use crate::session::{NewSession, Session, Sessions};
use crate::throttle::{Attempt, Throttle};
use crate::ticket::{Purpose, Tickets};
use crate::totp::{Enrolment, TotpService};
use std::net::IpAddr;
use std::sync::Arc;

/// Which list of accounts the person chose. The answer never says that a name is on the other one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Realm {
    Directory,
    BreakGlass,
}

/// A good first factor. The ticket goes into the next call; it opens nothing.
#[derive(Debug)]
pub struct FirstFactor {
    pub ticket: Secret,
    /// False: the person has to enrol first, see [`SignIn::enrol_begin`].
    pub enrolled: bool,
    pub principal: Principal,
}

/// Secret to show once as text and QR code, and the ticket for [`SignIn::enrol_confirm`].
#[derive(Debug)]
pub struct EnrolStart {
    pub ticket: Secret,
    pub enrolment: Enrolment,
}

/// End of a SAML round trip.
#[derive(Debug)]
pub enum SamlOutcome {
    SignedIn {
        session: Box<NewSession>,
        signer: String,
    },
    SteppedUp {
        session: Box<Session>,
        signer: String,
    },
}

pub struct SignIn {
    throttle: Throttle,
    directory: Option<Arc<dyn PasswordDirectory>>,
    local: Arc<LocalAccounts>,
    saml: Option<Arc<SamlService>>,
    tickets: Tickets,
    totp: TotpService,
    sessions: Sessions,
}

impl SignIn {
    /// `directory` and `saml` are None while they are switched off.
    #[must_use]
    pub fn new(
        throttle: Throttle,
        directory: Option<Arc<dyn PasswordDirectory>>,
        local: Arc<LocalAccounts>,
        saml: Option<Arc<SamlService>>,
        tickets: Tickets,
        totp: TotpService,
        sessions: Sessions,
    ) -> Self {
        Self {
            throttle,
            directory,
            local,
            saml,
            tickets,
            totp,
            sessions,
        }
    }

    /// Settles the attempt: good, wrong, or not decided at all.
    fn settle<T>(&self, attempt: Attempt, result: Result<T, AuthError>) -> Result<T, AuthError> {
        match &result {
            Ok(_) => self.throttle.succeeded(attempt),
            // Dropping the attempt leaves it counted.
            Err(AuthError::Refused(_)) => drop(attempt),
            Err(_) => self.throttle.undecided(attempt),
        }
        result
    }

    /// First factor: name and password. Never opens a session.
    pub async fn password(
        &self,
        realm: Realm,
        username: &str,
        password: &Secret,
        ip: IpAddr,
    ) -> Result<FirstFactor, AuthError> {
        let prefix = match realm {
            Realm::Directory => "directory",
            Realm::BreakGlass => "local",
        };
        let key = format!("{prefix}:{}", username.trim());
        let attempt = self.throttle.begin(&key, ip)?;
        let result = match (realm, &self.directory) {
            (Realm::BreakGlass, _) => self.local.check_password(username, password).await,
            (Realm::Directory, Some(d)) => d.check(username, password).await,
            (Realm::Directory, None) => Err(AuthError::Config("the directory is off".into())),
        };
        let principal = self.settle(attempt, result)?;
        let enrolled = self.totp.is_enrolled(&principal.factor_key())?;
        let purpose = if enrolled {
            Purpose::Totp
        } else {
            Purpose::EnrolProof
        };
        Ok(FirstFactor {
            ticket: self.tickets.issue(&principal, purpose)?,
            enrolled,
            principal,
        })
    }

    /// One guess at a code of a person, counted for the person and the address.
    fn guess<T>(
        &self,
        who: &Principal,
        ip: IpAddr,
        check: impl FnOnce(&str) -> Result<T, AuthError>,
    ) -> Result<T, AuthError> {
        let key = who.factor_key();
        let attempt = self.throttle.begin(&format!("code:{key}"), ip)?;
        self.settle(attempt, check(&key))
    }

    /// Second factor. The ticket is used up only by a right code, and allows five tries.
    pub fn second_factor(
        &self,
        ticket: &str,
        code: &str,
        ip: IpAddr,
    ) -> Result<NewSession, AuthError> {
        let who = self.tickets.attempt(ticket, Purpose::Totp)?;
        self.guess(&who, ip, |key| self.totp.verify(key, code))?;
        let who = self.tickets.redeem(ticket, Purpose::Totp)?;
        self.sessions.open_browser(who)
    }

    /// First enrolment after a password: needs the one-time code of an administrator, so a stolen
    /// password alone cannot enrol.
    pub fn enrol_begin(
        &self,
        ticket: &str,
        admin_code: &str,
        ip: IpAddr,
    ) -> Result<EnrolStart, AuthError> {
        let who = self.tickets.attempt(ticket, Purpose::EnrolProof)?;
        self.guess(&who, ip, |key| self.totp.redeem_enrol_code(key, admin_code))?;
        let who = self.tickets.redeem(ticket, Purpose::EnrolProof)?;
        self.enrol(&who)
    }

    /// Enrolment from an open session that began with SAML. The session must be fresh.
    pub fn enrol_from_session(&self, session: &Session) -> Result<EnrolStart, AuthError> {
        if session.principal.method != sv_types::AuthMethod::Saml || session.step_up_until.is_none()
        {
            return Err(Refusal::EnrolmentNotAllowed.into());
        }
        self.enrol(&session.principal)
    }

    fn enrol(&self, who: &Principal) -> Result<EnrolStart, AuthError> {
        let enrolment = self.totp.begin(&who.factor_key(), &who.login)?;
        Ok(EnrolStart {
            ticket: self.tickets.issue(who, Purpose::EnrolConfirm)?,
            enrolment,
        })
    }

    /// Confirms the new secret with a first code and signs the person in: password (or SAML), proof and
    /// code have all been given.
    pub fn enrol_confirm(
        &self,
        ticket: &str,
        code: &str,
        ip: IpAddr,
    ) -> Result<NewSession, AuthError> {
        let who = self.tickets.attempt(ticket, Purpose::EnrolConfirm)?;
        self.guess(&who, ip, |key| self.totp.confirm(key, code))?;
        let who = self.tickets.redeem(ticket, Purpose::EnrolConfirm)?;
        self.sessions.open_browser(who)
    }

    /// Fresh TOTP code for an open session.
    pub fn step_up_totp(&self, token: &str, code: &str, ip: IpAddr) -> Result<Session, AuthError> {
        let session = self.sessions.check(token, false)?;
        let who = &session.principal;
        self.guess(who, ip, |key| self.totp.verify(key, code))?;
        self.sessions.step_up(&self.sessions.handle(token), who)
    }

    fn saml(&self) -> Result<&SamlService, AuthError> {
        self.saml
            .as_deref()
            .ok_or_else(|| AuthError::Config("SAML is off".into()))
    }

    pub fn saml_start(&self, ip: IpAddr) -> Result<SamlStart, AuthError> {
        self.saml()?.start(SamlPurpose::SignIn, ip)
    }

    /// Fresh SAML sign-in for an open session.
    pub fn saml_step_up(&self, token: &str, ip: IpAddr) -> Result<SamlStart, AuthError> {
        let saml = self.saml()?;
        self.sessions.check(token, false)?;
        saml.start(SamlPurpose::StepUp(self.sessions.handle(token)), ip)
    }

    /// The form post of the identity provider. For a sign-in it opens a session; for a step-up it
    /// refreshes the one that asked, if it is the same person.
    pub fn saml_finish(
        &self,
        saml_response: &str,
        relay_state: &str,
    ) -> Result<SamlOutcome, AuthError> {
        let done = self.saml()?.finish(saml_response, relay_state)?;
        let signer = done.signer;
        match done.purpose {
            SamlPurpose::SignIn => Ok(SamlOutcome::SignedIn {
                session: Box::new(self.sessions.open_browser(done.principal)?),
                signer,
            }),
            SamlPurpose::StepUp(handle) => Ok(SamlOutcome::SteppedUp {
                session: Box::new(self.sessions.step_up(&handle, &done.principal)?),
                signer,
            }),
        }
    }

    #[must_use]
    pub fn sessions(&self) -> &Sessions {
        &self.sessions
    }

    #[must_use]
    pub fn totp(&self) -> &TotpService {
        &self.totp
    }
}
