//! The whole way from the first factor to a session, with throttling at every step where something can
//! be guessed. The HTTP layer calls this and does not combine the parts itself.
use crate::alert::{Alert, AlertSink};
use crate::crypto::Secret;
use crate::error::{AuthError, Refusal};
use crate::ldap::{AccountGate, PasswordDirectory};
use crate::local::LocalAccounts;
use crate::person::{LinkSource, People, ldap_identity};
use crate::principal::Principal;
use crate::saml::{SamlPurpose, SamlService, SamlStart};
use crate::session::{NewSession, Session, SessionKind, Sessions};
use crate::throttle::{Attempt, Throttle};
use crate::ticket::{Holder, Purpose, Tickets};
use crate::totp::{Enrolment, TotpService};
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};
use sv_types::AuthMethod;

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

/// What [`SignIn`] is made of. `directory` and `saml` are None while they are switched off.
pub struct SignInParts {
    pub throttle: Throttle,
    pub directory: Option<Arc<dyn PasswordDirectory>>,
    pub local: Arc<LocalAccounts>,
    pub saml: Option<Arc<SamlService>>,
    pub people: People,
    pub tickets: Tickets,
    pub totp: TotpService,
    pub sessions: Sessions,
    pub alerts: Arc<dyn AlertSink>,
}

pub struct SignIn {
    parts: SignInParts,
}

/// Counts guesses at the account behind the typed name.
struct Gate<'a> {
    throttle: &'a Throttle,
    ip: IpAddr,
    asked: Mutex<Vec<(String, Option<Attempt>)>>,
}

impl AccountGate for Gate<'_> {
    fn admit(&self, identity: &str) -> bool {
        let mut asked = self.asked.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((_, attempt)) = asked.iter().find(|(id, _)| id == identity) {
            return attempt.is_some();
        }
        let key = format!("account:{identity}");
        let attempt = self.throttle.begin_inner(&key, self.ip).ok();
        let open = attempt.is_some();
        asked.push((identity.to_owned(), attempt));
        open
    }
}

impl SignIn {
    #[must_use]
    pub fn new(parts: SignInParts) -> Self {
        Self { parts }
    }

    /// Settles the attempts of one try: good, wrong, or not decided at all.
    fn settle<T>(
        &self,
        attempts: impl IntoIterator<Item = Attempt>,
        result: Result<T, AuthError>,
    ) -> Result<T, AuthError> {
        for attempt in attempts {
            match &result {
                Ok(_) => self.parts.throttle.succeeded(attempt),
                // Dropping the attempt leaves it counted.
                Err(AuthError::Refused(_)) => drop(attempt),
                Err(_) => self.parts.throttle.undecided(attempt),
            }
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
        let p = &self.parts;
        let prefix = match realm {
            Realm::Directory => "directory",
            Realm::BreakGlass => "local",
        };
        let key = format!("{prefix}:{}", username.trim());
        let attempt = p.throttle.begin(&key, ip)?;
        let gate = Gate {
            throttle: &p.throttle,
            ip,
            asked: Mutex::default(),
        };
        let result = match (realm, &p.directory) {
            (Realm::BreakGlass, _) => p.local.check_password(username, password).await,
            (Realm::Directory, Some(d)) => {
                let found = d.check(username, password, &gate).await;
                found.map(|principal| Holder {
                    principal,
                    generation: 0,
                })
            }
            (Realm::Directory, None) => Err(AuthError::Config("the directory is off".into())),
        };
        let asked = gate.asked.into_inner();
        let inner = asked.unwrap_or_else(PoisonError::into_inner);
        let attempts = inner.into_iter().filter_map(|(_, a)| a);
        let mut holder = self.settle(attempts.chain([attempt]), result)?;
        holder.principal.person = p.people.person_of(&holder.principal.id)?;
        let enrolled = p.totp.is_enrolled(holder.principal.factor_key())?;
        let purpose = if enrolled {
            Purpose::Totp
        } else {
            Purpose::EnrolProof
        };
        Ok(FirstFactor {
            ticket: p.tickets.issue(&holder, purpose)?,
            enrolled,
            principal: holder.principal,
        })
    }

    /// One guess at a code of a person, counted for the person and the address. While the person has to
    /// wait nothing is used up.
    fn guess<T>(
        &self,
        who: &Principal,
        ip: IpAddr,
        check: impl FnOnce(&str) -> Result<T, AuthError>,
    ) -> Result<T, AuthError> {
        let key = who.factor_key();
        let attempt = self.parts.throttle.begin(&format!("code:{key}"), ip)?;
        self.settle([attempt], check(key))
    }

    /// The same with a ticket: one try of it, and the whole ticket if the guess is right.
    fn guess_with(
        &self,
        ticket: &str,
        purpose: Purpose,
        ip: IpAddr,
        check: impl FnOnce(&str) -> Result<(), AuthError>,
    ) -> Result<Holder, AuthError> {
        let tickets = &self.parts.tickets;
        let holder = tickets.peek(ticket, purpose)?;
        self.guess(&holder.principal, ip, |key| {
            tickets.attempt(ticket, purpose)?;
            check(key)
        })?;
        tickets.redeem(ticket, purpose)
    }

    /// Second factor. The ticket is used up only by a right code, and allows five tries.
    pub fn second_factor(
        &self,
        ticket: &str,
        code: &str,
        ip: IpAddr,
    ) -> Result<NewSession, AuthError> {
        let holder = self.guess_with(ticket, Purpose::Totp, ip, |key| {
            self.parts.totp.verify(key, code)
        })?;
        self.open(holder, true, true)
    }

    /// First enrolment after a password: needs the one-time code of an administrator, so a stolen
    /// password alone cannot enrol.
    pub fn enrol_begin(
        &self,
        ticket: &str,
        admin_code: &str,
        ip: IpAddr,
    ) -> Result<EnrolStart, AuthError> {
        let holder = self.guess_with(ticket, Purpose::EnrolProof, ip, |key| {
            self.parts.totp.redeem_enrol_code(key, admin_code)
        })?;
        self.enrol(&holder)
    }

    /// Enrolment from an open session that began with SAML. The session needs a step-up of its own: a
    /// stolen cookie of a new session must not be enough for a second factor in strange hands.
    pub fn enrol_from_session(&self, session: &Session) -> Result<EnrolStart, AuthError> {
        if session.principal.method != AuthMethod::Saml {
            return Err(Refusal::EnrolmentNotAllowed.into());
        }
        if session.step_up_until.is_none() || !session.stepped_up_here {
            return Err(Refusal::StepUpRequired.into());
        }
        self.enrol(&Holder {
            principal: session.principal.clone(),
            generation: 0,
        })
    }

    fn enrol(&self, holder: &Holder) -> Result<EnrolStart, AuthError> {
        let who = &holder.principal;
        let enrolment = self.parts.totp.begin(who.factor_key(), &who.login)?;
        Ok(EnrolStart {
            ticket: self.parts.tickets.issue(holder, Purpose::EnrolConfirm)?,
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
        let holder = self.guess_with(ticket, Purpose::EnrolConfirm, ip, |key| {
            self.parts.totp.confirm(key, code)
        })?;
        self.parts.alerts.raise(Alert::FactorEnrolled {
            person: holder.principal.factor_key().to_owned(),
            login: holder.principal.login.clone(),
        });
        self.open(holder, true, true)
    }

    /// The first factor may be minutes old. The account must not have changed since, the links must be
    /// the same, and the second factor must still be there.
    fn still_valid(&self, holder: &Holder, needs_factor: bool) -> Result<bool, AuthError> {
        let (p, who) = (&self.parts, &holder.principal);
        Ok(
            (who.method != AuthMethod::BreakGlass || p.local.is_current(holder)?)
                && p.people.person_of(&who.id)? == who.person
                && (!needs_factor || p.totp.is_enrolled(who.factor_key())?),
        )
    }

    /// Opens the session and looks once more. A change by an administrator ends the sessions that it
    /// finds, so one of the two sees the other.
    fn open(&self, holder: Holder, factor: bool, fresh: bool) -> Result<NewSession, AuthError> {
        let gone = || AuthError::from(Refusal::TicketInvalid);
        if !self.still_valid(&holder, factor)? {
            return Err(gone());
        }
        let sessions = &self.parts.sessions;
        let new = sessions.open_browser(holder.principal.clone(), fresh)?;
        match self.still_valid(&holder, factor) {
            Ok(true) => Ok(new),
            other => {
                sessions.close(new.token.expose())?;
                other.and_then(|_| Err(gone()))
            }
        }
    }

    /// Fresh TOTP code for an open session.
    pub fn step_up_totp(&self, token: &str, code: &str, ip: IpAddr) -> Result<Session, AuthError> {
        let sessions = &self.parts.sessions;
        let session = sessions.check(token, false)?;
        let who = &session.principal;
        self.guess(who, ip, |key| self.parts.totp.verify(key, code))?;
        sessions.step_up(&sessions.handle(token), who)
    }

    fn saml(&self) -> Result<&SamlService, AuthError> {
        self.parts
            .saml
            .as_deref()
            .ok_or_else(|| AuthError::Config("SAML is off".into()))
    }

    /// `browser`: value of the cookie [`crate::saml::BROWSER_COOKIE`] if the request has one. Send
    /// [`SamlStart::set_cookie`] with the redirect.
    pub fn saml_start(&self, ip: IpAddr, browser: Option<&str>) -> Result<SamlStart, AuthError> {
        self.saml()?.start(SamlPurpose::SignIn, ip, browser)
    }

    /// Fresh SAML sign-in for an open session.
    pub fn saml_step_up(
        &self,
        token: &str,
        ip: IpAddr,
        browser: Option<&str>,
    ) -> Result<SamlStart, AuthError> {
        let saml = self.saml()?;
        self.parts.sessions.check(token, false)?;
        let session = self.parts.sessions.handle(token);
        saml.start(SamlPurpose::StepUp(session), ip, browser)
    }

    /// The form post of the identity provider. For a sign-in it opens a session; for a step-up it
    /// refreshes the one that asked, if it is the same person. `browser` is the value of the cookie, or
    /// empty. Only a sign-in that the person made for this request counts as step-up.
    pub fn saml_finish(
        &self,
        saml_response: &str,
        relay_state: &str,
        browser: &str,
    ) -> Result<SamlOutcome, AuthError> {
        let done = self.saml()?.finish(saml_response, relay_state, browser)?;
        let (mut who, signer) = (done.principal, done.signer);
        if let (Some(guid), Some(d)) = (done.directory_guid, &self.parts.directory) {
            let account = ldap_identity(d.directory_id(), &guid);
            self.link(&who.id, &account, LinkSource::Claim, None)?;
        }
        who.person = self.parts.people.person_of(&who.id)?;
        match done.purpose {
            SamlPurpose::SignIn => {
                let holder = Holder {
                    principal: who,
                    generation: 0,
                };
                Ok(SamlOutcome::SignedIn {
                    session: Box::new(self.open(holder, false, done.fresh)?),
                    signer,
                })
            }
            SamlPurpose::StepUp(handle) => Ok(SamlOutcome::SteppedUp {
                session: Box::new(self.parts.sessions.step_up(&handle, &who)?),
                signer,
            }),
        }
    }

    // ----- What administrators do. The caller has checked the role.

    /// Ends every ticket and session of an identity or person.
    fn end_all(&self, key: &str) -> Result<(), AuthError> {
        self.parts.tickets.revoke_all(key)?;
        self.parts.sessions.close_all(key)?;
        Ok(())
    }

    fn link(
        &self,
        a: &str,
        b: &str,
        source: LinkSource,
        by: Option<&str>,
    ) -> Result<(), AuthError> {
        let p = &self.parts;
        let Some(moved) = p.people.link(a, b, source, by)? else {
            return Ok(());
        };
        // Its own second factor is of no use any more: the person's counts now. A break-glass account
        // keeps its own.
        if !moved.starts_with("local:") {
            p.totp.reset(&moved)?;
        }
        self.end_all(&moved)?;
        p.alerts.raise(Alert::PersonsLinked {
            person: p.people.person_of(&moved)?,
            identity: moved,
            by: by.map(str::to_owned),
        });
        Ok(())
    }

    /// The administrator behind a token, with a fresh step-up and not one of the persons concerned: with
    /// a wrong link of one's own accounts one could approve one's own request.
    fn admin(&self, token: &str, concerned: &[&str]) -> Result<Principal, AuthError> {
        let session = self.parts.sessions.check(token, true)?;
        if session.kind != SessionKind::Browser || session.step_up_until.is_none() {
            return Err(Refusal::StepUpRequired.into());
        }
        let own = self.parts.people.person_of(&session.principal.id)?;
        for id in concerned {
            if self.parts.people.person_of(id)? == own {
                return Err(Refusal::LinkNotAllowed.into());
            }
        }
        Ok(session.principal)
    }

    /// States that two identities are one person. Takes the token of the administrator's session.
    pub fn link_persons(&self, admin_token: &str, a: &str, b: &str) -> Result<(), AuthError> {
        let admin = self.admin(admin_token, &[a, b])?;
        self.link(a, b, LinkSource::Administrator, Some(&admin.id))
    }

    /// Removes the link of an identity. A link from a claim comes back at the next sign-in as long as
    /// the identity provider sends the claim.
    pub fn unlink_person(&self, admin_token: &str, identity: &str) -> Result<bool, AuthError> {
        let admin = self.admin(admin_token, &[identity])?;
        let person = self.parts.people.person_of(identity)?;
        if !self.parts.people.unlink(identity)? {
            return Ok(false);
        }
        self.end_all(&person)?;
        self.end_all(identity)?;
        self.parts.alerts.raise(Alert::PersonsUnlinked {
            identity: identity.to_owned(),
            by: admin.id,
        });
        Ok(true)
    }

    /// Under which the second factor of an identity is kept.
    fn factor_of(&self, identity: &str) -> Result<String, AuthError> {
        if identity.starts_with("local:") {
            Ok(identity.to_owned())
        } else {
            self.parts.people.person_of(identity)
        }
    }

    /// One-time code that an administrator hands to a person for the first enrolment.
    pub fn issue_enrol_code(&self, identity: &str) -> Result<Secret, AuthError> {
        let factor = self.factor_of(identity)?;
        self.parts.totp.issue_enrol_code(&factor)
    }

    /// Removes the second factor of a person (lost phone) and ends everything that is open.
    pub fn reset_factor(&self, identity: &str) -> Result<bool, AuthError> {
        let factor = self.factor_of(identity)?;
        let was = self.parts.totp.reset(&factor)?;
        self.end_all(&factor)?;
        Ok(was)
    }

    /// Lets a factor work again that was blocked after too many wrong codes.
    pub fn unblock_factor(&self, identity: &str) -> Result<bool, AuthError> {
        let factor = self.factor_of(identity)?;
        self.parts.totp.unblock(&factor)
    }

    /// New password of a break-glass account. Everything that began with the old one ends.
    pub async fn set_local_password(
        &self,
        username: &str,
        password: Secret,
    ) -> Result<(), AuthError> {
        let id = self.parts.local.set_password(username, password).await?;
        self.end_all(&id)
    }

    pub fn set_local_enabled(&self, username: &str, enabled: bool) -> Result<(), AuthError> {
        let id = self.parts.local.set_enabled(username, enabled)?;
        self.end_all(&id)
    }

    /// Removes a break-glass account with its second factor and its link.
    pub fn delete_local(&self, username: &str) -> Result<bool, AuthError> {
        let Some(id) = self.parts.local.delete(username)? else {
            return Ok(false);
        };
        self.end_all(&id)?;
        self.parts.totp.reset(&id)?;
        self.parts.people.unlink(&id)?;
        Ok(true)
    }

    #[must_use]
    pub fn sessions(&self) -> &Sessions {
        &self.parts.sessions
    }

    #[must_use]
    pub fn totp(&self) -> &TotpService {
        &self.parts.totp
    }

    /// For approvals: [`People::same_or_unlinked_person`].
    #[must_use]
    pub fn people(&self) -> &People {
        &self.parts.people
    }
}
