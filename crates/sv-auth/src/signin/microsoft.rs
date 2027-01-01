//! Microsoft sign-in from the token to a session (ADR 0001). The token says who the person is and nothing
//! else: rights come from the directory at that moment, and step-up needs the TOTP of the vault.
use super::{EnrolStart, FirstFactor, Realm, SignIn};
use crate::alert::Alert;
use crate::crypto::{Secret, same};
use crate::error::{AuthError, Refusal, unless_lost};
use crate::oidc::{AccountChoice, OidcExchange, OidcService, OidcSignIn, OidcStart};
use crate::oidc::{hash_of_browser, set_cookie};
use crate::person::{LinkSource, source_of};
use crate::principal::Principal;
use crate::session::{LinkResult, NewSession};
use crate::ticket::{Holder, Purpose};
use std::net::IpAddr;

/// End of a round trip to Microsoft.
#[derive(Debug)]
pub enum OidcOutcome {
    SignedIn {
        session: Box<NewSession>,
        return_path: String,
    },
    /// The token did not show a second factor: the code of the vault's app comes first.
    FactorNeeded {
        first: Box<FirstFactor>,
        return_path: String,
    },
    /// First time: the person has to sign in once with the directory account, password and code, see
    /// [`SignIn::oidc_link`]. The ticket opens nothing else.
    LinkNeeded {
        ticket: Secret,
        /// Value of the Set-Cookie header, to be sent with this answer: the ticket works only with the
        /// cookie of this browser, and the one from the start could end before the ticket.
        set_cookie: Secret,
        /// Microsoft account. Show its name, `principal.microsoft.name` or else the display name, and offer
        /// "use another account": [`SignIn::oidc_start`] with [`AccountChoice::Ask`].
        principal: Box<Principal>,
        return_path: String,
    },
}

/// A refused Microsoft sign-in or link.
#[derive(Debug, thiserror::Error)]
#[error("{error}")]
pub struct OidcRefused {
    pub error: AuthError,
    /// Identity of the Microsoft account, for the audit. None: nothing is proved about who it was.
    pub identity: Option<String>,
}

impl<E: Into<AuthError>> From<E> for OidcRefused {
    fn from(e: E) -> Self {
        Self {
            error: e.into(),
            identity: None,
        }
    }
}

/// What the person has to see before the code is typed: the Microsoft account that is about to be linked
/// to the directory account in [`FirstFactor::principal`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkPreview {
    pub microsoft: Principal,
    /// The names differ or the one at Microsoft is missing. After the code nothing is linked yet: an
    /// administrator has to confirm it.
    pub needs_administrator: bool,
}

/// Was the password looked at? If not, the try must not cost anything.
fn password_was_checked(e: &AuthError) -> bool {
    e.refusal().is_some_and(|r| r != Refusal::AccountThrottled)
}

impl SignIn {
    /// Only one of SAML and OIDC may be on.
    pub(super) fn one_sso(&self) -> Result<(), AuthError> {
        let oidc = self.parts.oidc.as_ref().is_some_and(|o| o.is_enabled());
        if oidc && self.parts.saml.is_some() {
            return Err(AuthError::Config("SAML and OIDC are both on".into()));
        }
        Ok(())
    }

    /// The service in any state, for its keys.
    pub(super) fn oidc_service(&self) -> Result<&OidcService, AuthError> {
        let oidc = self.parts.oidc.as_deref();
        oidc.ok_or_else(|| AuthError::Config("Microsoft sign-in is not set up".into()))
    }

    pub(super) fn oidc(&self) -> Result<&OidcService, AuthError> {
        self.one_sso()?;
        let oidc = self.oidc_service()?;
        if !oidc.is_enabled() {
            return Err(AuthError::Config("Microsoft sign-in is off".into()));
        }
        // Without its keys no answer of Microsoft can be checked, so nobody is sent there.
        match unless_lost(oidc.keys_are_whole(), "signing keys")? {
            Some(()) => Ok(oidc),
            None => Err(AuthError::Unavailable("signing_keys_damaged")),
        }
    }

    /// Whether a SAML or Microsoft identity is one of the provider that is set up now. Whoever came through an earlier
    /// provider or tenant cannot sign in any more.
    pub fn takes_from_source_of(&self, identity: &str) -> Result<bool, AuthError> {
        let Some(source) = source_of(identity) else {
            return Ok(false);
        };
        if let Some(issuer) = source.strip_prefix("saml:") {
            let saml = self.parts.saml.as_ref();
            return Ok(saml.is_some_and(|s| s.idp_entity_id() == issuer));
        }
        let oidc = self.parts.oidc.as_ref();
        oidc.map_or(Ok(false), |o| o.takes(source))
    }

    /// True for everybody who did not come through Microsoft, and for a Microsoft sign-in that would be
    /// possible at this moment too.
    pub(super) fn still_backed(&self, who: &Principal) -> Result<bool, AuthError> {
        match (&who.microsoft, &self.parts.oidc) {
            (None, _) => Ok(true),
            (Some(m), Some(oidc)) => oidc.backs(m),
            (Some(_), None) => Ok(false),
        }
    }

    /// Closes the sessions of a way in that the rules refuse now, and those of a Microsoft sign-in that is switched off, belongs to another app registration
    /// or rests on a key that is gone, and says how many. [`SignIn::new`] does it, so new settings close
    /// them at once. If an instance with the old settings was still answering then, call this once more
    /// when it is gone. While the record of the keys is damaged none of them rests on a key that is known.
    pub fn close_unbacked_sessions(&self) -> Result<usize, AuthError> {
        let sessions = &self.parts.sessions;
        let policy = &self.parts.policy;
        // Sessions carry no mark of proof: what a provider confirmed, it confirms again.
        if policy.proved.is_some() {
            sessions.drop_provider_step_ups()?;
        }
        sessions.close_where(|who, kept| {
            if !policy.admits(who) && kept != policy.since() {
                return Ok(true);
            }
            Ok(unless_lost(self.still_backed(who), "signing keys")? != Some(true))
        })
    }

    /// See [`OidcService::start`].
    pub fn oidc_start(
        &self,
        ip: IpAddr,
        browser: Option<&str>,
        return_path: Option<&str>,
        account: AccountChoice,
    ) -> Result<OidcStart, AuthError> {
        self.oidc()?.start(ip, browser, return_path, account)
    }

    /// See [`OidcService::exchange`].
    pub fn oidc_exchange(&self, state: &str, browser: &str) -> Result<OidcExchange, AuthError> {
        self.oidc()?.exchange(state, browser)
    }

    /// See [`OidcService::failed`]. Always an error, for the answer and the audit.
    pub fn oidc_failed(
        &self,
        state: &str,
        browser: &str,
        error: &str,
        description: &str,
    ) -> AuthError {
        match self.oidc() {
            Ok(oidc) => oidc.failed(state, browser, error, description),
            Err(e) => e,
        }
    }

    /// The ID token that the page got from Microsoft. The session never counts as stepped up.
    pub async fn oidc_finish(
        &self,
        state: &str,
        id_token: &str,
        browser: &str,
    ) -> Result<OidcOutcome, OidcRefused> {
        let done = self.oidc()?.finish(state, id_token, browser)?;
        // From here on it is proved who came, so the audit can name the person.
        let identity = Some(done.principal.id.clone());
        let outcome = self.admit(done, browser).await;
        outcome.map_err(|error| OidcRefused { error, identity })
    }

    async fn admit(&self, done: OidcSignIn, browser: &str) -> Result<OidcOutcome, AuthError> {
        let (mut who, return_path) = (done.principal, done.return_path);
        let linked = self.take_rights(&mut who).await?;
        let mut holder = Holder::new(who.clone());
        if linked && self.lacks_proof(&done.evidence) {
            return Ok(OidcOutcome::FactorNeeded {
                first: Box::new(self.first_factor(holder)?),
                return_path,
            });
        }
        if linked {
            return Ok(OidcOutcome::SignedIn {
                session: Box::new(self.open(holder, false, false)?),
                return_path,
            });
        }
        holder.browser_hash = Some(hash_of_browser(browser));
        Ok(OidcOutcome::LinkNeeded {
            ticket: self.parts.tickets.issue(&holder, Purpose::Link)?,
            set_cookie: set_cookie(browser),
            principal: Box::new(who),
            return_path,
        })
    }

    /// Person, name and groups as they are at this moment. False: a directory account has to be linked
    /// first. A linked account that cannot be asked for lets nobody in: no rights are kept from before.
    async fn take_rights(&self, who: &mut Principal) -> Result<bool, AuthError> {
        who.person = self.parts.people.person_of(&who.id)?;
        who.groups.clear();
        let linked = who.person.starts_with("ldap:");
        match &self.parts.directory {
            Some(directory) if linked => {
                let account = directory.look_up(&who.person).await?;
                if account.id != who.person {
                    return Err(AuthError::Internal("directory answer"));
                }
                (who.login, who.display) = (account.login, account.display);
                who.groups = account.groups;
                Ok(true)
            }
            Some(_) => Ok(false),
            None if linked => Err(AuthError::Unavailable("directory_off")),
            None => Ok(true),
        }
    }

    /// Begins to link the Microsoft account of a ticket to a directory account, for good. That is a whole
    /// directory sign-in, so a stolen password links nothing: after this first factor go on as after
    /// [`SignIn::password`], with [`SignIn::second_factor`], or with [`SignIn::enrol_begin`] and
    /// [`SignIn::enrol_confirm`]. These open a session of the directory account and make the link, or leave
    /// it to an administrator if the names differ; [`NewSession::link`] says which. Show both names of
    /// [`FirstFactor::link`] before the code is typed.
    ///
    /// `browser`: value of the cookie [`crate::oidc::BROWSER_COOKIE`], or empty. Five tries; one that was
    /// not checked, or came from another browser, does not count.
    pub async fn oidc_link(
        &self,
        ticket: &str,
        browser: &str,
        username: &str,
        password: &Secret,
        ip: IpAddr,
    ) -> Result<FirstFactor, OidcRefused> {
        self.oidc()?;
        let held = self.parts.tickets.peek(ticket, Purpose::Link)?;
        let own = held.browser_hash.as_deref().unwrap_or_default();
        let identity = Some(held.principal.id);
        let first = if same(hash_of_browser(browser).as_bytes(), own.as_bytes()) {
            self.begin_link(ticket, username, password, ip).await
        } else {
            Err(Refusal::OidcBrowserMismatch.into())
        };
        first.map_err(|error| OidcRefused { error, identity })
    }

    async fn begin_link(
        &self,
        ticket: &str,
        username: &str,
        password: &Secret,
        ip: IpAddr,
    ) -> Result<FirstFactor, AuthError> {
        let tickets = &self.parts.tickets;
        tickets.attempt(ticket, Purpose::Link)?;
        let checked = self.check_password(Realm::Directory, username, password, ip, false);
        let mut holder = match checked.await {
            Ok(holder) => holder,
            Err(e) => {
                if !password_was_checked(&e) {
                    tickets.give_back(ticket)?;
                }
                return Err(e);
            }
        };
        let microsoft = tickets.redeem(ticket, Purpose::Link)?.principal;
        // Looked at again when the link is made. Here it spares the person the code.
        let people = &self.parts.people;
        let other = people.microsoft_account_of(&holder.principal.id, &microsoft.id)?;
        if other.is_some() {
            return Err(Refusal::PersonConflict.into());
        }
        let preview = LinkPreview {
            needs_administrator: !self.may_link(&microsoft, &holder.principal)?,
            microsoft: microsoft.clone(),
        };
        holder.link = Some(microsoft);
        let mut first = self.first_factor(holder)?;
        first.link = Some(preview);
        Ok(first)
    }

    /// Without an administrator: the names agree, or the two are linked already.
    fn may_link(&self, microsoft: &Principal, account: &Principal) -> Result<bool, AuthError> {
        Ok(self.oidc()?.names_agree(microsoft, account)
            || self.parts.people.person_of(&microsoft.id)? == account.id)
    }

    /// The end of [`SignIn::oidc_link`], after both factors of the directory account.
    pub(super) fn complete_link(
        &self,
        holder: Holder,
        microsoft: &Principal,
    ) -> Result<NewSession, AuthError> {
        let oidc = self.oidc()?;
        if !self.still_valid(&holder, true)? {
            return Err(Refusal::TicketInvalid.into());
        }
        let account = holder.principal.clone();
        if self.may_link(microsoft, &account)? {
            let is_new = self.link_proved(&microsoft.id, &account.id, &account.id)?;
            let opened = self.open(holder, true, true);
            if opened.is_err() && is_new {
                self.undo_link(&microsoft.id)?;
            }
            return Ok(NewSession {
                link: Some(LinkResult::Made),
                ..opened?
            });
        }
        let taken = self.parts.people.person_of(&microsoft.id)? != microsoft.id;
        if taken {
            return Err(Refusal::PersonConflict.into());
        }
        let ends_at = oidc.requests.put(microsoft, &account)?;
        let raise = || {
            self.parts.alerts.raise(Alert::LinkRequested {
                identity: microsoft.id.clone(),
                person: account.id.clone(),
                ends_at,
            });
        };
        // "Only the provider": a link that waits must not be a way in with the directory password. The
        // request stays for the administrator, without a session.
        if self.password_allowed(&account).is_err() {
            if !self.still_valid(&holder, true)? {
                oidc.requests.take(&microsoft.id, &account.id)?;
                return Err(Refusal::TicketInvalid.into());
            }
            raise();
            return Err(Refusal::LinkWaits.into());
        }
        // After the request: what an administrator takes away in this moment ends one of the two, and then
        // the other goes as well.
        let opened = match self.open(holder, true, true) {
            Ok(new) => new,
            Err(e) => {
                oidc.requests.take(&microsoft.id, &account.id)?;
                return Err(e);
            }
        };
        raise();
        Ok(NewSession {
            link: Some(LinkResult::Waiting { ends_at }),
            ..opened
        })
    }

    /// Only after both factors of the directory account. One Microsoft account for each directory account:
    /// of two that come at once at most one stays. False: the link was there already.
    pub(super) fn link_proved(
        &self,
        identity: &str,
        account: &str,
        by: &str,
    ) -> Result<bool, AuthError> {
        self.oidc()?;
        let people = &self.parts.people;
        let taken = || AuthError::from(Refusal::PersonConflict);
        let is_new = people.person_of(identity)? == identity;
        if people.microsoft_account_of(account, identity)?.is_some() {
            return Err(taken());
        }
        self.link(identity, account, LinkSource::Password, Some(by))?;
        match people.microsoft_account_of(account, identity) {
            Ok(None) => Ok(is_new),
            Ok(Some(_)) => {
                self.undo_link(identity)?;
                Err(taken())
            }
            // Whether there is another one cannot be said. What was there before stays.
            Err(e) => {
                if is_new {
                    self.undo_link(identity)?;
                }
                Err(e)
            }
        }
    }

    /// Something was taken away while the link was made. It must not stay, and the audit must not say that
    /// it did.
    pub(super) fn undo_link(&self, identity: &str) -> Result<(), AuthError> {
        if self.parts.people.unlink(identity)? {
            self.parts.alerts.raise(Alert::PersonsUnlinked {
                identity: identity.to_owned(),
                by: None,
            });
        }
        self.end_all(identity)
    }

    /// First enrolment from a Microsoft session, with the one-time code of an administrator. Then go on
    /// with [`SignIn::enrol_confirm`].
    pub async fn oidc_enrol_begin(
        &self,
        token: &str,
        admin_code: &str,
        ip: IpAddr,
    ) -> Result<EnrolStart, AuthError> {
        let mut who = self.parts.sessions.check(token, true)?.principal;
        if who.microsoft.is_none() {
            return Err(Refusal::EnrolmentNotAllowed.into());
        }
        // The end of the enrolment opens a new session, so the rights must be those of now.
        if !self.take_rights(&mut who).await? {
            return Err(Refusal::SessionInvalid.into());
        }
        self.guess(&who, ip, |key| {
            self.parts.totp.redeem_enrol_code(key, admin_code)
        })?;
        self.enrol(&Holder::new(who))
    }
}
