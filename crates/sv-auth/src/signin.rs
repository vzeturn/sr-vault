//! The whole way from the first factor to a session, with throttling at every step where something can
//! be guessed. The HTTP layer calls this and does not combine the parts itself.
use crate::alert::{Alert, AlertSink};
use crate::crypto::Secret;
use crate::error::{AuthError, Refusal, unless_lost};
use crate::ldap::{AccountGate, PasswordDirectory};
use crate::local::LocalAccounts;
use crate::oidc::OidcService;
use crate::person::{LinkSource, People, ldap_identity};
use crate::principal::Principal;
use crate::saml::{SamlClock, SamlPurpose, SamlService, SamlStart};
use crate::session::{NewSession, Session, SessionKind, Sessions, StepUpPurpose};
use crate::throttle::{Attempt, Throttle};
use crate::ticket::{Holder, Purpose, Tickets};
use crate::totp::{Codes, Enrolment, TotpService};
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};
use sv_types::AuthMethod;

mod keys;
mod microsoft;
mod policy;
mod requests;
mod setup;
pub use microsoft::{LinkPreview, OidcOutcome, OidcRefused};
pub use policy::{Evidence, OnlyProvider, Proved, SignInPolicy};
pub(crate) use policy::{REFEDS_MFA, SAML_METHODS_ATTRIBUTE, SAML_MULTIPLE, bounded};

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
    /// Some: a Microsoft account is to be linked, see [`SignIn::oidc_link`].
    pub link: Option<LinkPreview>,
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
        clock: SamlClock,
    },
    /// The provider did not show a second factor: the code of the vault's app comes first.
    FactorNeeded {
        first: Box<FirstFactor>,
        signer: String,
        clock: SamlClock,
    },
    SteppedUp {
        session: Box<Session>,
        /// What the step-up was asked for.
        purpose: StepUpPurpose,
        signer: String,
        clock: SamlClock,
    },
}

/// What [`SignIn`] is made of. `directory` and `saml` are None while they are switched off.
pub struct SignInParts {
    pub throttle: Throttle,
    /// A Microsoft sign-in takes its rights from here too. If only the sign-in with a password is switched
    /// off, leave this in place and do not call [`SignIn::password`] with [`Realm::Directory`].
    pub directory: Option<Arc<dyn PasswordDirectory>>,
    pub local: Arc<LocalAccounts>,
    pub saml: Option<Arc<SamlService>>,
    /// May be there while it is not enabled, so that its signing keys can be prepared. Once it is enabled,
    /// `saml` must be None, or neither of the two signs anybody in. While it is missing here nobody drops
    /// the open reports of a person whose access ends, so leave it in place when it is only switched off.
    pub oidc: Option<Arc<OidcService>>,
    pub people: People,
    pub tickets: Tickets,
    pub totp: TotpService,
    pub sessions: Sessions,
    pub alerts: Arc<dyn AlertSink>,
    pub policy: SignInPolicy,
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

/// Did anybody look at the code? If not, the try must not cost anything.
fn was_checked(e: &AuthError) -> bool {
    matches!(
        e.refusal(),
        Some(Refusal::BadTotp | Refusal::TotpReplayed | Refusal::EnrolmentNotAllowed)
    )
}

impl SignIn {
    /// Also closes the sessions through Microsoft that the settings do not allow any more, see
    /// [`Self::close_unbacked_sessions`].
    pub fn new(parts: SignInParts) -> Result<Self, AuthError> {
        let new = Self { parts };
        new.close_unbacked_sessions()?;
        Ok(new)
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
                Err(AuthError::Refused(Refusal::TwoCodesNeeded)) => {
                    self.parts.throttle.undecided(attempt);
                }
                // Dropping the attempt leaves it counted.
                Err(AuthError::Refused(_)) => drop(attempt),
                Err(_) => self.parts.throttle.undecided(attempt),
            }
        }
        result
    }

    /// Checks name and password, counted for the name, the account behind it and the address.
    async fn check_password(
        &self,
        realm: Realm,
        username: &str,
        password: &Secret,
        ip: IpAddr,
        signs_in: bool,
    ) -> Result<Holder, AuthError> {
        let p = &self.parts;
        let prefix = match realm {
            Realm::Directory => "directory",
            Realm::BreakGlass => "local",
        };
        let key = format!("{prefix}:{}", username.trim());
        let attempt = match realm {
            Realm::Directory => p.throttle.begin(&key, ip)?,
            Realm::BreakGlass => p.throttle.begin_per_address(&key, ip)?,
        };
        let gate = Gate {
            throttle: &p.throttle,
            ip,
            asked: Mutex::default(),
        };
        let result = match (realm, &p.directory) {
            (Realm::BreakGlass, _) => {
                let found = p.local.check_password(username, password).await;
                // Only for an account that exists. The answer to the caller stays the same.
                if matches!(found, Err(AuthError::Refused(Refusal::BadCredentials)))
                    && let Some(count) = p.throttle.wrong_password(&key)
                {
                    let account = username.trim().to_ascii_lowercase();
                    p.alerts.raise(Alert::WrongPasswords { account, count });
                }
                found
            }
            (Realm::Directory, Some(d)) => {
                let found = d.check(username, password, &gate).await;
                found.map(Holder::new)
            }
            (Realm::Directory, None) => Err(AuthError::Config("the directory is off".into())),
        };
        let asked = gate.asked.into_inner();
        let inner = asked.unwrap_or_else(PoisonError::into_inner);
        let attempts = inner.into_iter().filter_map(|(_, a)| a);
        // Before it is booked: a password that the rules refuse must not clear the count of tries.
        let result = result.and_then(|holder| match signs_in {
            true => self.by_password(holder),
            false => Ok(holder),
        });
        self.settle(attempts.chain([attempt]), result)
    }

    /// First factor: name and password. Never opens a session.
    pub async fn password(
        &self,
        realm: Realm,
        username: &str,
        password: &Secret,
        ip: IpAddr,
    ) -> Result<FirstFactor, AuthError> {
        let found = self.check_password(realm, username, password, ip, true);
        self.first_factor(found.await?)
    }

    fn first_factor(&self, mut holder: Holder) -> Result<FirstFactor, AuthError> {
        let p = &self.parts;
        holder.principal.person = self.person_now(&holder.principal)?;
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
            link: None,
        })
    }

    /// The person of somebody who signs in. While the link cannot be read nobody gets in as somebody who
    /// might be wrong, but a break-glass account is a person of its own then: it has a password and a
    /// second factor of its own, and is the way to take the damaged link out of the vault.
    fn person_now(&self, who: &Principal) -> Result<String, AuthError> {
        match self.parts.people.person_of(&who.id) {
            Err(e) if e.is_lost() && who.method == AuthMethod::BreakGlass => {
                tracing::warn!("person link damaged, the break-glass account signs in as itself");
                Ok(who.id.clone())
            }
            person => person,
        }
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
        // Counted apart, so nobody who gets a Microsoft session can keep the owner waiting at the sign-in
        // with the password.
        let way = if who.microsoft.is_some() {
            "code-microsoft"
        } else {
            "code"
        };
        let attempt = self.parts.throttle.begin(&format!("{way}:{key}"), ip)?;
        self.settle([attempt], check(key))
    }

    /// One try of a TOTP code. A break-glass account never waits here and is never blocked, or somebody
    /// with its password could keep the owner out by trying all the time: where others wait, it needs two
    /// codes in a row. Those are checked at once, whatever others do. There are 10^12 of them, so no
    /// speed helps to guess them.
    fn guess_code(
        &self,
        who: &Principal,
        codes: Codes<'_>,
        ip: IpAddr,
        check: impl FnOnce(&str) -> Result<(), AuthError>,
    ) -> Result<(), AuthError> {
        if who.method != AuthMethod::BreakGlass {
            return self.guess(who, ip, check);
        }
        if codes.next.is_none() {
            return match self.guess(who, ip, check) {
                Err(AuthError::Throttled { .. }) => Err(Refusal::TwoCodesNeeded.into()),
                other => other,
            };
        }
        let key = who.factor_key();
        check(key)?;
        // From now on this address is known, and a single code does again.
        if let Ok(attempt) = self.parts.throttle.begin(&format!("code:{key}"), ip) {
            self.parts.throttle.succeeded(attempt);
        }
        Ok(())
    }

    /// One try of a ticket. A try that ended before the code was looked at is given back.
    fn use_ticket(
        &self,
        ticket: &str,
        purpose: Purpose,
        check: impl FnOnce() -> Result<(), AuthError>,
    ) -> Result<(), AuthError> {
        let tickets = &self.parts.tickets;
        tickets.attempt(ticket, purpose)?;
        let result = check();
        if result.as_ref().is_err_and(|e| !was_checked(e)) {
            tickets.give_back(ticket)?;
        }
        result
    }

    /// A guess with a ticket: one try of it, and the whole ticket if the guess is right.
    fn guess_with(
        &self,
        ticket: &str,
        purpose: Purpose,
        ip: IpAddr,
        check: impl FnOnce(&str) -> Result<(), AuthError>,
    ) -> Result<Holder, AuthError> {
        let tickets = &self.parts.tickets;
        let holder = tickets.peek(ticket, purpose)?;
        self.ticket_still_allowed(&holder)?;
        self.guess(&holder.principal, ip, |key| {
            self.use_ticket(ticket, purpose, || check(key))
        })?;
        tickets.redeem(ticket, purpose)
    }

    /// Second factor. The ticket is used up only by a right code, and allows five tries.
    ///
    /// The answer [`Refusal::TwoCodesNeeded`] says that this account needs two codes that the app shows
    /// one after the other: call again with both and the same ticket. It says nothing about the code
    /// that was sent, which was not looked at.
    pub fn second_factor<'a>(
        &self,
        ticket: &str,
        codes: impl Into<Codes<'a>>,
        ip: IpAddr,
    ) -> Result<NewSession, AuthError> {
        let p = &self.parts;
        let codes = codes.into();
        let holder = p.tickets.peek(ticket, Purpose::Totp)?;
        self.ticket_still_allowed(&holder)?;
        let who = holder.principal;
        self.guess_code(&who, codes, ip, |key| {
            self.use_ticket(ticket, Purpose::Totp, || {
                // A forged token of the shared app registration must not block the factor.
                match who.microsoft.is_some() {
                    true => p.totp.verify_through_microsoft(key, codes),
                    false => p.totp.verify(key, codes),
                }
            })
        })?;
        let holder = p.tickets.redeem(ticket, Purpose::Totp)?;
        // A link that waits opens no session: the count of wrong codes is then kept for the next one.
        let new = self.complete(holder)?;
        let wrong_codes = p.totp.take_wrong_codes(who.factor_key())?;
        Ok(NewSession { wrong_codes, ..new })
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

    /// Enrolment from an open session that began with SAML. The session needs a step-up that was made for
    /// it, see [`StepUpPurpose::Enrol`]: a stolen cookie must not be enough for a second factor in strange
    /// hands, not even shortly after the owner signed in or confirmed something else.
    pub fn enrol_from_session(&self, session: &Session) -> Result<EnrolStart, AuthError> {
        // A Microsoft session is no proof: others can get tokens through the shared app registration. It
        // needs the code of an administrator, see [`Self::oidc_enrol_begin`].
        if session.principal.method != AuthMethod::Saml || session.principal.microsoft.is_some() {
            return Err(Refusal::EnrolmentNotAllowed.into());
        }
        if session.enrol_until.is_none() {
            return Err(Refusal::StepUpRequired.into());
        }
        self.enrol(&Holder::new(session.principal.clone()))
    }

    fn enrol(&self, holder: &Holder) -> Result<EnrolStart, AuthError> {
        let who = &holder.principal;
        let totp = &self.parts.totp;
        let enrolment = totp.begin(who.factor_key(), &who.login, &who.id)?;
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
        let key = holder.principal.factor_key().to_owned();
        let opened = self.complete(holder);
        if let Err(AuthError::Refused(why)) = &opened
            && *why != Refusal::LinkWaits
        {
            // The account or its link was taken away in the meantime. The new factor must not stay.
            self.parts.totp.reset(&key)?;
        }
        opened
    }

    /// The first factor may be minutes old. The account must not have changed since, the links must be
    /// the same, and the second factor must still be there.
    fn still_valid(&self, holder: &Holder, needs_factor: bool) -> Result<bool, AuthError> {
        let (p, who) = (&self.parts, &holder.principal);
        Ok(
            // A linked account proves itself to Microsoft here, not to the vault alone.
            (holder.link.is_some() || p.policy.admits(who))
                && (who.method != AuthMethod::BreakGlass || p.local.is_current(holder)?)
                && self.person_now(who)? == who.person
                && self.still_backed(who)?
                && holder
                    .link
                    .as_ref()
                    .map_or(Ok(true), |l| self.still_backed(l))?
                && (!needs_factor || p.totp.is_enrolled(who.factor_key())?),
        )
    }

    /// A ticket that was given before a rule or a setting changed opens nothing, and costs no code.
    fn ticket_still_allowed(&self, holder: &Holder) -> Result<(), AuthError> {
        if holder.link.is_none() {
            self.password_allowed(&holder.principal)?;
        }
        let who = &holder.principal;
        if who.method == AuthMethod::Saml && who.microsoft.is_none() && self.parts.saml.is_none() {
            return Err(Refusal::TicketInvalid.into());
        }
        Ok(())
    }

    /// Both factors were given just now: makes the link that was asked for, if any, and opens the session.
    fn complete(&self, holder: Holder) -> Result<NewSession, AuthError> {
        match holder.link.clone() {
            Some(microsoft) => {
                let new = self.complete_link(holder, &microsoft)?;
                // It came through Microsoft, so it is a way of the provider, whatever the account is.
                if let Some(since) = self.parts.policy.since() {
                    self.parts.sessions.keep(new.token.expose(), since)?;
                }
                Ok(new)
            }
            None => self.open(holder, true, true),
        }
    }

    /// Opens the session and looks once more. A change by an administrator ends the sessions that it
    /// finds, so one of the two sees the other.
    fn open(&self, holder: Holder, factor: bool, fresh: bool) -> Result<NewSession, AuthError> {
        let gone = || AuthError::from(Refusal::TicketInvalid);
        if !self.still_valid(&holder, factor)? {
            return Err(gone());
        }
        let sessions = &self.parts.sessions;
        let who = holder.principal.clone();
        let new = if factor {
            sessions.open_with_totp(who)?
        } else {
            sessions.open_browser(who, fresh)?
        };
        match self.still_valid(&holder, factor) {
            Ok(true) => Ok(new),
            other => {
                sessions.close(new.token.expose())?;
                other.and_then(|_| Err(gone()))
            }
        }
    }

    /// Fresh TOTP code for an open session, for critical actions. Can answer
    /// [`Refusal::TwoCodesNeeded`] like [`Self::second_factor`].
    pub fn step_up_totp<'a>(
        &self,
        token: &str,
        codes: impl Into<Codes<'a>>,
        ip: IpAddr,
    ) -> Result<Session, AuthError> {
        let sessions = &self.parts.sessions;
        let session = sessions.check(token, false)?;
        self.code_in_call(token, &session, codes.into(), ip)?;
        sessions.step_up_totp(&sessions.handle(token), &session.principal)
    }

    /// Checks a TOTP code that was typed in an open session. Whoever has a Microsoft session has not shown
    /// that they know the password, so there wrong codes are counted apart and the fifth in a row ends the
    /// session.
    fn code_in_call(
        &self,
        token: &str,
        session: &Session,
        codes: Codes<'_>,
        ip: IpAddr,
    ) -> Result<(), AuthError> {
        let (who, totp) = (&session.principal, &self.parts.totp);
        let sessions = &self.parts.sessions;
        let microsoft = who.microsoft.is_some();
        let done = self.guess_code(who, codes, ip, |key| {
            if microsoft {
                totp.verify_through_microsoft(key, codes)
            } else {
                totp.verify(key, codes)
            }
        });
        if microsoft && done.as_ref().map_or_else(was_checked, |()| true) {
            sessions.count_code(&sessions.handle(token), done.is_ok())?;
        }
        done?;
        // It may have been ended while the caller asked the directory.
        sessions.check(token, false).map(|_| ())
    }

    fn saml(&self) -> Result<&SamlService, AuthError> {
        self.one_sso()?;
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

    /// Fresh SAML sign-in for an open session and one purpose. Start it by a POST with the CSRF token.
    pub fn saml_step_up(
        &self,
        token: &str,
        purpose: StepUpPurpose,
        ip: IpAddr,
        browser: Option<&str>,
    ) -> Result<SamlStart, AuthError> {
        let saml = self.saml()?;
        self.parts.sessions.check(token, false)?;
        let session = self.parts.sessions.handle(token);
        saml.start(SamlPurpose::StepUp { session, purpose }, ip, browser)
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
        let (mut who, signer, clock) = (done.principal, done.signer, done.clock);
        if let (Some(guid), Some(d)) = (done.directory_guid, &self.parts.directory) {
            let account = ldap_identity(d.directory_id(), &guid);
            self.link(&who.id, &account, LinkSource::Claim, None)?;
        }
        who.person = self.parts.people.person_of(&who.id)?;
        match done.purpose {
            SamlPurpose::SignIn if self.lacks_proof(&done.evidence) => {
                Ok(SamlOutcome::FactorNeeded {
                    first: Box::new(self.first_factor(Holder::new(who))?),
                    signer,
                    clock,
                })
            }
            SamlPurpose::SignIn => Ok(SamlOutcome::SignedIn {
                session: Box::new(self.open(Holder::new(who), false, done.fresh)?),
                signer,
                clock,
            }),
            SamlPurpose::StepUp { .. } if self.lacks_proof(&done.evidence) => {
                Err(Refusal::ProofMissing.into())
            }
            SamlPurpose::StepUp { session, purpose } => Ok(SamlOutcome::SteppedUp {
                session: Box::new(self.parts.sessions.step_up(&session, &who, purpose)?),
                purpose,
                signer,
                clock,
            }),
        }
    }

    // ----- What administrators do. The caller has checked the role.

    /// Ends every ticket and session of an identity or person, or of a signing key, and then drops the
    /// reports of keys and the waiting links that came from there.
    fn end_all(&self, key: &str) -> Result<(), AuthError> {
        self.parts.tickets.revoke_all(key)?;
        self.parts.sessions.close_all(key)?;
        match &self.parts.oidc {
            Some(oidc) => oidc.forget(key),
            None => Ok(()),
        }
    }

    /// Ends everything that is open of a person: tickets, sessions, reports of signing keys and waiting
    /// links. To be called when a role is taken away. The second factor stays.
    pub fn withdraw(&self, identity: &str) -> Result<(), AuthError> {
        self.end_all(identity)?;
        self.end_all(&self.parts.people.person_of(identity)?)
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
        // keeps its own. A damaged one is no way in, and the link is made already.
        if !moved.starts_with("local:") {
            unless_lost(p.totp.reset(&moved), "second factor")?;
        }
        self.end_all(&moved)?;
        p.alerts.raise(Alert::PersonsLinked {
            person: p.people.person_of(&moved)?,
            identity: moved,
            by: by.map(str::to_owned),
        });
        Ok(())
    }

    /// The administrator behind a token, with a fresh step-up. Links of one's own accounts are left to
    /// others, but only accounts that are linked already are recognised here. What keeps people from
    /// approving their own request is [`People::same_or_unlinked_person`]: for it a link by hand never
    /// proves that two accounts belong to different people.
    fn admin(&self, token: &str, concerned: &[&str]) -> Result<Principal, AuthError> {
        Ok(self.admin_session(token, concerned)?.principal)
    }

    fn admin_session(&self, token: &str, concerned: &[&str]) -> Result<Session, AuthError> {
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
        Ok(session)
    }

    /// States that two identities are one person. Takes the token of the administrator's session. Refused
    /// for a Microsoft and a directory account: whoever has the one gets the rights of the other, so only
    /// a full sign-in of the person joins them, see [`Self::oidc_link`].
    pub fn link_persons(&self, admin_token: &str, a: &str, b: &str) -> Result<(), AuthError> {
        let admin = self.admin(admin_token, &[a, b])?;
        let one_is = |kind: &str| a.starts_with(kind) || b.starts_with(kind);
        if one_is("oidc:") && one_is("ldap:") {
            return Err(Refusal::LinkNotAllowed.into());
        }
        self.link(a, b, LinkSource::Administrator, Some(&admin.id))
    }

    /// Removes the link of an identity, closes the sessions of both sides, and resets the second factor of
    /// the person if it was enrolled through the link. A link from a claim comes back at the next sign-in
    /// as long as the identity provider sends the claim.
    pub fn unlink_person(&self, admin_token: &str, identity: &str) -> Result<bool, AuthError> {
        let admin = self.admin(admin_token, &[identity])?;
        let person = self.parts.people.person_of(identity)?;
        if !self.parts.people.unlink(identity)? {
            return Ok(false);
        }
        self.end_all(&person)?;
        self.end_all(identity)?;
        // Not known who enrolled it counts as "through the link", also when a record of it is damaged. A
        // damaged factor lets nobody in and cannot be enrolled anew before an owner takes it out.
        let by = unless_lost(self.parts.totp.enrolled_by(&person), "second factor")?.flatten();
        let by = by.map(|id| self.parts.people.person_of(&id));
        let by = by
            .map(|found| unless_lost(found, "person link"))
            .transpose()?;
        if by.flatten().as_ref() != Some(&person) {
            unless_lost(self.parts.totp.reset(&person), "second factor")?;
        }
        self.parts.alerts.raise(Alert::PersonsUnlinked {
            identity: identity.to_owned(),
            by: Some(admin.id),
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
        // The sessions end also when the record of the factor is damaged. The error stays: the person can
        // enrol again only after an owner took the record out.
        let was = self.parts.totp.reset(&factor);
        self.end_all(&factor)?;
        was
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
        // The account is gone, and no other one ever gets its identity.
        unless_lost(self.parts.totp.reset(&id), "second factor")?;
        unless_lost(self.parts.people.unlink(&id), "person link")?;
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

    /// Who has a session now, for the check of the groups in the directory.
    pub fn open_principals(&self) -> Result<Vec<Principal>, AuthError> {
        self.parts.sessions.open_principals()
    }

    /// For approvals: [`People::same_or_unlinked_person`].
    #[must_use]
    pub fn people(&self) -> &People {
        &self.parts.people
    }
}
