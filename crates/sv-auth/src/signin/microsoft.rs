//! Microsoft sign-in from the token to a session (ADR 0001). The token says who the person is and nothing
//! else: rights come from the directory at that moment, and step-up needs the TOTP of the vault.
use super::{EnrolStart, FirstFactor, Realm, SignIn};
use crate::crypto::Secret;
use crate::error::{AuthError, Refusal};
use crate::oidc::{KeyChanges, OidcExchange, OidcService, OidcStart, SigningKey};
use crate::person::{LinkSource, PersonMatch};
use crate::principal::Principal;
use crate::session::{NewSession, SessionKind};
use crate::ticket::{Holder, Purpose};
use std::net::IpAddr;

/// End of a round trip to Microsoft.
#[derive(Debug)]
pub enum OidcOutcome {
    SignedIn {
        session: Box<NewSession>,
        return_path: String,
    },
    /// First time: the person has to sign in once with the directory account, password and code, see
    /// [`SignIn::oidc_link`]. The ticket opens nothing else.
    LinkNeeded {
        ticket: Secret,
        /// Microsoft account, for the screen.
        principal: Box<Principal>,
        return_path: String,
    },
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
    fn oidc_service(&self) -> Result<&OidcService, AuthError> {
        let oidc = self.parts.oidc.as_deref();
        oidc.ok_or_else(|| AuthError::Config("Microsoft sign-in is not set up".into()))
    }

    fn oidc(&self) -> Result<&OidcService, AuthError> {
        self.one_sso()?;
        let oidc = self.oidc_service()?;
        if oidc.is_enabled() {
            Ok(oidc)
        } else {
            Err(AuthError::Config("Microsoft sign-in is off".into()))
        }
    }

    /// True for everybody who did not come through Microsoft.
    pub(super) fn key_still_accepted(&self, who: &Principal) -> Result<bool, AuthError> {
        match (&who.microsoft, &self.parts.oidc) {
            (None, _) => Ok(true),
            (Some(m), Some(oidc)) => oidc.is_accepted(&m.key),
            (Some(_), None) => Ok(false),
        }
    }

    /// See [`OidcService::start`].
    pub fn oidc_start(
        &self,
        ip: IpAddr,
        browser: Option<&str>,
        return_path: Option<&str>,
    ) -> Result<OidcStart, AuthError> {
        self.oidc()?.start(ip, browser, return_path)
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
    ) -> Result<OidcOutcome, AuthError> {
        let done = self.oidc()?.finish(state, id_token, browser)?;
        let (mut who, return_path) = (done.principal, done.return_path);
        let linked = self.take_rights(&mut who).await?;
        let holder = Holder::new(who.clone());
        if linked {
            return Ok(OidcOutcome::SignedIn {
                session: Box::new(self.open(holder, false, false)?),
                return_path,
            });
        }
        Ok(OidcOutcome::LinkNeeded {
            ticket: self.parts.tickets.issue(&holder, Purpose::Link)?,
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
    /// [`SignIn::enrol_confirm`]. These make the link and open a session of the directory account.
    /// Five tries; one that was not checked is given back.
    pub async fn oidc_link(
        &self,
        ticket: &str,
        username: &str,
        password: &Secret,
        ip: IpAddr,
    ) -> Result<FirstFactor, AuthError> {
        self.oidc()?;
        let tickets = &self.parts.tickets;
        tickets.attempt(ticket, Purpose::Link)?;
        let checked = self.check_password(Realm::Directory, username, password, ip);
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
        holder.link = Some(microsoft);
        self.first_factor(holder)
    }

    /// Only for [`SignIn::complete`], after both factors. One Microsoft account for each directory
    /// account: of two that come at once at most one stays. False: the link was there already.
    pub(super) fn link_proved(&self, identity: &str, account: &str) -> Result<bool, AuthError> {
        self.oidc()?;
        let people = &self.parts.people;
        let taken = || AuthError::from(Refusal::PersonConflict);
        let is_new = people.person_of(identity)? == identity;
        if people.microsoft_account_of(account, identity)?.is_some() {
            return Err(taken());
        }
        self.link(identity, account, LinkSource::Password, Some(account))?;
        if people.microsoft_account_of(account, identity)?.is_some() {
            people.unlink(identity)?;
            self.end_all(identity)?;
            return Err(taken());
        }
        Ok(is_new)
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

    // ----- Signing keys. Whether the person is an administrator is asked here.

    /// Every signing key that is known, in any state.
    pub fn oidc_keys(&self) -> Result<Vec<SigningKey>, AuthError> {
        self.oidc_service()?.keys()
    }

    /// The key list that the browser of an administrator read at [`OidcService::keys_url`]. To be sent
    /// once a day in the background; it keeps no session alive and needs no fresh step-up. But the TOTP of
    /// the vault must have been given in this session: others can get Microsoft sign-ins through the
    /// shared app registration, and whoever brings a key in can sign in as anybody.
    pub fn oidc_report_keys(&self, admin_token: &str, list: &str) -> Result<KeyChanges, AuthError> {
        let session = self.parts.sessions.check(admin_token, false)?;
        if session.kind != SessionKind::Browser {
            return Err(Refusal::NotAdministrator.into());
        }
        if !session.used_totp {
            return Err(Refusal::VaultTotpRequired.into());
        }
        let people = &self.parts.people;
        self.oidc_service()?
            .report(&session.principal, list, &|a, b| {
                Ok(people.same_or_unlinked_person(a, b)? == PersonMatch::Different)
            })
    }

    /// Accepts keys that an administrator has seen and confirms, with a fresh TOTP code of the vault: at
    /// the setup, for a reported key, or from a file. `list` is needed for keys that nobody has reported.
    /// Returns the keys that were not accepted before.
    pub fn oidc_accept_keys(
        &self,
        admin_token: &str,
        fingerprints: &[String],
        list: Option<&str>,
    ) -> Result<Vec<SigningKey>, AuthError> {
        let admin = self.admin_session(admin_token, &[])?;
        if admin.totp_until.is_none() {
            return Err(Refusal::VaultTotpRequired.into());
        }
        self.oidc_service()?
            .accept(&admin.principal, fingerprints, list)
    }

    /// Removes a key at once, with a fresh step-up, and closes every session that rests on it. Reports do
    /// not bring it back.
    pub fn oidc_remove_key(&self, admin_token: &str, fingerprint: &str) -> Result<bool, AuthError> {
        let admin = self.admin(admin_token, &[])?;
        let removed = self.oidc_service()?.remove(&admin, fingerprint)?;
        self.end_all(fingerprint)?;
        Ok(removed)
    }
}
