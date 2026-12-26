//! The signing keys of Microsoft as administrators handle them (ADR 0001). Whether a person is an
//! administrator is asked here, and for a key that comes in also what that person is at this moment: the
//! session of an administrator can be older than the end of the role.
use super::SignIn;
use crate::error::{AuthError, Refusal, unless_lost};
use crate::oidc::{KeyChanges, Reporter, SigningKey, Standing};
use crate::person::PersonMatch;
use crate::principal::{MicrosoftSignIn, Principal};
use crate::session::{Session, SessionKind};
use crate::totp::Codes;
use std::net::IpAddr;
use sv_types::AuthMethod;

/// Reports that come in while others are being looked at. More than this at one moment is a fault.
const ROUNDS: usize = 16;

/// Bare identity, with what the directory says about it, if anything.
fn bare(id: &str, through: Option<&str>) -> Principal {
    let method = match id.split_once(':') {
        Some(("local", _)) => AuthMethod::BreakGlass,
        Some(("ldap", _)) => AuthMethod::Ldap,
        _ => AuthMethod::Saml,
    };
    let mut who = Principal::new(
        id.to_owned(),
        method,
        String::new(),
        String::new(),
        Vec::new(),
    );
    who.microsoft = through.map(|key| MicrosoftSignIn {
        key: key.to_owned(),
        registration: String::new(),
        name: None,
        app_roles: Vec::new(),
    });
    who
}

impl SignIn {
    /// What a person is at this moment, whatever an open session says. `silent`: the directory gave no
    /// answer before in this call, so nobody waits for it again. `login`: the name of a break-glass
    /// account, if it is known, so that no other account needs to be read.
    async fn standing(
        &self,
        reporter: &Reporter,
        login: Option<&str>,
        silent: &mut bool,
    ) -> Result<Standing, AuthError> {
        let (p, oidc) = (&self.parts, self.oidc_service()?);
        let through = reporter.through.as_deref();
        if let Some(key) = through
            && !oidc.is_accepted(key)?
        {
            return Ok(Standing::Gone(Refusal::OidcKeyUnknown));
        }
        let mut who = bare(&reporter.by, through);
        who.person = self.person_now(&who)?;
        // Rights that only a token or an assertion named cannot be looked up here.
        let mut all_known = true;
        if who.method == AuthMethod::BreakGlass {
            let own = |id: &str| reporter.by.strip_prefix("local:") == Some(id);
            let account = match login {
                Some(login) => p.local.of_identity(&reporter.by, login)?,
                None => p.local.list()?.into_iter().find(|a| own(&a.id)),
            };
            match account {
                Some(a) if a.enabled => {
                    who.login.clone_from(&a.username);
                    who.display = a.username;
                }
                Some(_) => return Ok(Standing::Gone(Refusal::AccountDisabled)),
                None => return Ok(Standing::Gone(Refusal::UnknownAccount)),
            }
        } else if who.person.starts_with("ldap:") {
            let Some(directory) = p.directory.as_ref().filter(|_| !*silent) else {
                return Ok(Standing::Unknown);
            };
            match directory.look_up(&who.person).await {
                Ok(account) if account.id == who.person => {
                    (who.login, who.display) = (account.login, account.display);
                    who.groups = account.groups;
                    if who.microsoft.is_none() {
                        // The groups are those of the directory, not those of an assertion.
                        all_known = who.method == AuthMethod::Ldap;
                        who.method = AuthMethod::Ldap;
                    }
                }
                Err(AuthError::Refused(why)) => return Ok(Standing::Gone(why)),
                Ok(_) | Err(_) => {
                    *silent = true;
                    return Ok(Standing::Unknown);
                }
            }
        } else {
            if who.microsoft.is_some() && p.directory.is_some() {
                // The link is gone, and with it every right.
                return Ok(Standing::Gone(Refusal::NotAdministrator));
            }
            all_known = false;
        }
        if !p.totp.is_enrolled(who.factor_key())? {
            return Ok(Standing::Gone(Refusal::TotpNotEnrolled));
        }
        Ok(match oidc.administrator(&who) {
            Ok(()) if oidc.owner(&who).is_ok() => Standing::Owner,
            Ok(()) => Standing::Administrator,
            Err(_) if all_known => Standing::Gone(Refusal::NotAdministrator),
            Err(_) => Standing::Unknown,
        })
    }

    /// The session of an administrator in a browser. `touch`: see [`crate::session::Sessions::check`].
    pub(super) fn administrator(&self, token: &str, touch: bool) -> Result<Session, AuthError> {
        let session = self.parts.sessions.check(token, touch)?;
        if session.kind != SessionKind::Browser {
            return Err(Refusal::NotAdministrator.into());
        }
        self.oidc_service()?.administrator(&session.principal)?;
        Ok(session)
    }

    /// Refuses somebody who is no administrator any more although the session is still open, and while the
    /// directory cannot be asked about its people. A break-glass account can always act.
    pub(super) async fn still_administrator(&self, session: &Session) -> Result<(), AuthError> {
        self.standing_now(session).await.map(drop)
    }

    /// The same for what only an owner may do. An owner who is an administrator by now is refused.
    async fn still_owner(&self, session: &Session) -> Result<(), AuthError> {
        self.oidc_service()?.owner(&session.principal)?;
        let who = &session.principal;
        match self.standing_now(session).await? {
            // Asked anew: the account of the vault, or the groups in the directory.
            Standing::Administrator if known_now(who) => Err(Refusal::NotOwner.into()),
            // The rest is known only from the token or assertion of this session, as above.
            _ => Ok(()),
        }
    }

    /// Never `Gone`.
    async fn standing_now(&self, session: &Session) -> Result<Standing, AuthError> {
        let who = &session.principal;
        let by_directory = who.method == AuthMethod::Ldap || who.microsoft.is_some();
        let login = Some(who.login.as_str());
        match self.standing(&reporter(who), login, &mut false).await? {
            Standing::Gone(why) => Err(why.into()),
            Standing::Unknown if by_directory && who.person.starts_with("ldap:") => {
                Err(AuthError::Unavailable("directory_silent"))
            }
            // The rest is known only from the token or assertion of this session, which is all there is.
            found @ (Standing::Unknown | Standing::Administrator | Standing::Owner) => Ok(found),
        }
    }

    /// Every signing key that is known, in any state. For administrators.
    pub fn oidc_keys(&self, admin_token: &str) -> Result<Vec<SigningKey>, AuthError> {
        let admin = self.administrator(admin_token, true)?;
        self.oidc_service()?.keys(&admin.principal)
    }

    /// The usable keys of a key list, to be shown to an administrator before the confirmation.
    pub fn oidc_read_keys(
        &self,
        admin_token: &str,
        list: &str,
    ) -> Result<Vec<SigningKey>, AuthError> {
        let admin = self.administrator(admin_token, true)?;
        self.oidc_service()?.read_keys(&admin.principal, list)
    }

    /// The key list that the browser of an administrator read at [`crate::oidc::OidcService::keys_url`]. To
    /// be sent once a day in the background; it keeps no session alive and needs no fresh step-up. But the
    /// TOTP of the vault must have been given in this session: others can get Microsoft sign-ins through
    /// the shared app registration, and whoever brings a key in can sign in as anybody.
    ///
    /// Everybody who reported before is looked at again: a report counts only while its author is an
    /// administrator, and not while the directory is silent about that person. Two reports accept a new key
    /// only if one of the two is an owner now; otherwise it is in `waiting`.
    pub async fn oidc_report_keys(
        &self,
        admin_token: &str,
        list: &str,
    ) -> Result<KeyChanges, AuthError> {
        let session = self.parts.sessions.check(admin_token, false)?;
        if session.kind != SessionKind::Browser {
            return Err(Refusal::NotAdministrator.into());
        }
        if !session.used_totp {
            return Err(Refusal::VaultTotpRequired.into());
        }
        let oidc = self.oidc_service()?;
        oidc.administrator(&session.principal)?;
        let me = reporter(&session.principal);
        let people = &self.parts.people;
        let two = |a: &str, b: &str| -> Result<bool, AuthError> {
            Ok(people.same_or_unlinked_person(a, b)? == PersonMatch::Different)
        };
        let alive = || self.parts.sessions.check(admin_token, false).map(|_| ());
        let mut judged: Vec<(Reporter, Standing)> = Vec::new();
        let mut silent = false;
        for _ in 0..ROUNDS {
            for one in [me.clone()].into_iter().chain(oidc.reporters()?) {
                if judged.iter().all(|(r, _)| *r != one) {
                    let login = (one == me).then_some(session.principal.login.as_str());
                    let found = self.standing(&one, login, &mut silent).await;
                    // Of somebody else a damaged record says nothing: the report does not count now and
                    // stays. The one who reports now is told.
                    let standing = if one == me {
                        found?
                    } else {
                        unless_lost(found, "author of a report")?.unwrap_or(Standing::Unknown)
                    };
                    judged.push((one, standing));
                }
            }
            if let Some((_, Standing::Gone(why))) = judged.first() {
                oidc.forget(&me.by)?;
                return Err((*why).into());
            }
            let Some(changes) = oidc.report(&me, list, &judged, &two, &alive)? else {
                continue;
            };
            // Whoever ends a session drops the reports after it, so one of the two sees the other.
            if alive().is_err() {
                oidc.forget(&me.by)?;
            }
            for key in &changes.removed {
                self.end_all(&key.fingerprint)?;
            }
            return Ok(changes);
        }
        Err(AuthError::Overloaded)
    }

    /// Accepts keys that an owner has seen and confirms: at the setup, for a reported key, or from a file.
    /// Not an administrator: whoever brings a key in can sign in as anybody, also as an owner. Needs a TOTP code of the vault in this very call, because a session alone, stolen shortly
    /// after the sign-in, must not leave a lasting way in. `list` is needed for keys that nobody has
    /// reported. Returns the keys that were not accepted before.
    pub async fn oidc_accept_keys<'a>(
        &self,
        admin_token: &str,
        codes: impl Into<Codes<'a>>,
        fingerprints: &[String],
        list: Option<&str>,
        ip: IpAddr,
    ) -> Result<Vec<SigningKey>, AuthError> {
        let codes = codes.into();
        let admin = self.administrator(admin_token, true)?;
        // Before the code, which would be used up.
        self.still_owner(&admin).await?;
        self.code_in_call(admin_token, &admin, codes, ip)?;
        self.oidc_service()?
            .accept(&admin.principal, fingerprints, list)
    }

    /// Removes a key at once, with a TOTP code of the vault in this call, and ends everything that rests on
    /// it. Reports do not bring it back. Works while the directory is silent.
    pub fn oidc_remove_key<'a>(
        &self,
        admin_token: &str,
        codes: impl Into<Codes<'a>>,
        fingerprint: &str,
        ip: IpAddr,
    ) -> Result<bool, AuthError> {
        let admin = self.administrator(admin_token, true)?;
        self.code_in_call(admin_token, &admin, codes.into(), ip)?;
        let removed = self.oidc_service()?.remove(&admin.principal, fingerprint)?;
        self.end_all(fingerprint)?;
        Ok(removed)
    }
}

/// Whether the rights of this person can be asked for anew, whatever the session says.
fn known_now(who: &Principal) -> bool {
    match who.method {
        AuthMethod::BreakGlass | AuthMethod::Ldap => true,
        _ => who.microsoft.is_some() && who.person.starts_with("ldap:"),
    }
}

fn reporter(who: &Principal) -> Reporter {
    Reporter {
        by: who.id.clone(),
        person: who.person.clone(),
        through: who.microsoft.as_ref().map(|m| m.key.clone()),
    }
}
