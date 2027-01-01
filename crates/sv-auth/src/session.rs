//! Sessions of browsers and short tokens of machines. Only a hash of the token is stored.
use crate::clock::Clock;
use crate::crypto::{Secret, random_token, sha256_hex, stored};
use crate::error::{AuthError, Refusal};
use crate::machine::MachineIdentity;
use crate::principal::Principal;
use crate::store::{Store, Table, decode, save_new, update};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use sv_types::AuthMethod;

#[derive(Debug, Clone, Copy)]
pub struct SessionPolicy {
    pub idle_ms: i64,
    pub absolute_ms: i64,
    pub step_up_ms: i64,
}

impl Default for SessionPolicy {
    fn default() -> Self {
        Self {
            idle_ms: 15 * 60_000,
            absolute_ms: 8 * 60 * 60_000,
            step_up_ms: 5 * 60_000,
        }
    }
}

/// The last use is written at most this often, to spare the disk.
const TOUCH_MS: i64 = 30_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SessionKind {
    Browser,
    /// Fixed end, no idle limit, no CSRF token, no step-up.
    Machine,
}

/// What a step-up is made for. It opens nothing else: with a stolen cookie one could otherwise use a
/// step-up of the owner to enrol a phone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum StepUpPurpose {
    /// Critical actions, see [`Session::step_up_until`].
    Critical,
    /// Enrolment of a second factor, see [`Session::enrol_until`].
    Enrol,
}

#[derive(Serialize, Deserialize)]
struct Record {
    session_id: String,
    kind: SessionKind,
    principal: Principal,
    #[serde(with = "stored")]
    csrf: Secret,
    created_at: i64,
    last_seen: i64,
    ends_at: i64,
    fresh_at: Option<i64>,
    /// Last step-up that was made for an enrolment.
    #[serde(default)]
    enrol_at: Option<i64>,
    /// Last TOTP code of the vault in this session.
    #[serde(default)]
    totp_at: Option<i64>,
    /// Wrong codes in a row, see [`Sessions::count_code`].
    #[serde(default)]
    wrong_codes: u32,
    #[serde(default)]
    generation: u64,
    /// Time of the switch to sign-in through the provider that this session lived through.
    #[serde(default)]
    kept_since: Option<i64>,
}

/// A valid session. `session_id` is for the audit; it is not the token and opens nothing.
#[derive(Debug, Clone)]
pub struct Session {
    pub session_id: String,
    pub kind: SessionKind,
    pub principal: Principal,
    pub csrf: Secret,
    pub created_at: i64,
    pub expires_at: i64,
    pub step_up_until: Option<i64>,
    /// Until then a second factor may be enrolled. Signing in and other step-ups do not count.
    pub enrol_until: Option<i64>,
    /// The TOTP of the vault was given in this session, at the sign-in or later. A sign-in or step-up at
    /// an identity provider never counts.
    pub used_totp: bool,
    /// State of the machine credentials at the sign-in, see [`crate::machine::Machines::check_session`].
    pub(crate) generation: u64,
}

impl Session {
    /// For every request that changes something. Machines send no cookie, so they need no CSRF token.
    pub fn check_csrf(&self, header: Option<&str>) -> Result<(), AuthError> {
        let ok = match self.kind {
            SessionKind::Machine => true,
            SessionKind::Browser => header.is_some_and(|h| self.csrf.matches(h)),
        };
        if ok {
            Ok(())
        } else {
            Err(Refusal::CsrfMismatch.into())
        }
    }
}

#[derive(Debug)]
pub struct NewSession {
    /// Value of the cookie or bearer token. Shown once.
    pub token: Secret,
    pub session: Session,
    /// Wrong second-factor codes since the last sign-in with a code. Show it to the person: codes that
    /// they did not type mean that somebody has the password. 0 for a sign-in without a code.
    pub wrong_codes: u32,
    /// Some: this sign-in was to link a Microsoft account too, see [`crate::signin::SignIn::oidc_link`].
    pub link: Option<LinkResult>,
}

/// What became of the link that a person asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkResult {
    Made,
    /// The names differ or the one at Microsoft is missing: nothing is linked until an administrator
    /// confirms this pair. The request is over at `ends_at`.
    Waiting {
        ends_at: i64,
    },
}

/// Wrong codes in a row after which a session through Microsoft is over.
pub const SESSION_WRONG_CODES: u32 = 5;

#[derive(Clone)]
pub struct Sessions {
    store: Arc<dyn Store>,
    clock: Arc<dyn Clock>,
    policy: SessionPolicy,
}

/// Names a session without opening it: lets a SAML step-up find its way back. Not a token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionHandle(String);

impl SessionHandle {
    pub(crate) fn key(&self) -> &str {
        &self.0
    }
}

fn key_of(token: &str) -> String {
    sha256_hex(token.as_bytes())
}

impl Sessions {
    #[must_use]
    pub fn new(store: Arc<dyn Store>, clock: Arc<dyn Clock>, policy: SessionPolicy) -> Self {
        Self {
            store,
            clock,
            policy,
        }
    }

    /// Call only after all factors. `fresh`: every factor was given just now, which counts as step-up.
    /// A sign-in at the identity provider from earlier in the day does not.
    pub fn open_browser(&self, principal: Principal, fresh: bool) -> Result<NewSession, AuthError> {
        self.open(
            principal,
            SessionKind::Browser,
            self.policy.absolute_ms,
            fresh,
            false,
            0,
        )
    }

    /// The same after the TOTP of the vault was given just now, which is always fresh.
    pub(crate) fn open_with_totp(&self, principal: Principal) -> Result<NewSession, AuthError> {
        let ttl = self.policy.absolute_ms;
        self.open(principal, SessionKind::Browser, ttl, true, true, 0)
    }

    /// Token for a machine that showed its permanent credentials. A token or a temporary key cannot be
    /// turned into a new token, or it would never end.
    pub fn open_machine(&self, who: &MachineIdentity) -> Result<NewSession, AuthError> {
        if who.valid_until.is_some() {
            return Err(Refusal::TemporaryCredentials.into());
        }
        let ttl = who.token_ttl_ms.clamp(1, self.policy.absolute_ms);
        self.open(
            who.principal.clone(),
            SessionKind::Machine,
            ttl,
            false,
            false,
            who.generation,
        )
    }

    fn open(
        &self,
        principal: Principal,
        kind: SessionKind,
        ttl_ms: i64,
        fresh: bool,
        totp: bool,
        generation: u64,
    ) -> Result<NewSession, AuthError> {
        let now = self.clock.now_ms();
        let token = random_token()?;
        let record = Record {
            session_id: uuid::Uuid::new_v4().to_string(),
            kind,
            principal,
            csrf: random_token()?,
            created_at: now,
            last_seen: now,
            ends_at: now + ttl_ms,
            fresh_at: fresh.then_some(now),
            enrol_at: None,
            totp_at: totp.then_some(now),
            wrong_codes: 0,
            generation,
            kept_since: None,
        };
        let key = key_of(token.expose());
        if !save_new(
            &*self.store,
            Table::Session,
            &key,
            &record,
            Some(record.ends_at),
            now,
        )? {
            return Err(AuthError::Internal("session"));
        }
        let session = self.view(record, now);
        Ok(NewSession {
            token,
            session,
            wrong_codes: 0,
            link: None,
        })
    }

    fn view(&self, r: Record, now: i64) -> Session {
        let until = |at: Option<i64>| at.map(|t| t + self.policy.step_up_ms).filter(|t| *t > now);
        Session {
            expires_at: self.end_of(&r),
            session_id: r.session_id,
            kind: r.kind,
            principal: r.principal,
            csrf: r.csrf,
            created_at: r.created_at,
            step_up_until: until(r.fresh_at),
            enrol_until: until(r.enrol_at),
            used_totp: r.totp_at.is_some(),
            generation: r.generation,
        }
    }

    fn end_of(&self, r: &Record) -> i64 {
        match r.kind {
            SessionKind::Browser => r.ends_at.min(r.last_seen + self.policy.idle_ms),
            SessionKind::Machine => r.ends_at,
        }
    }

    /// Checks a token. For a machine token also call [`crate::machine::Machines::check_session`] on every
    /// request. `touch` is false for background polling, which must not keep a session alive.
    pub fn check(&self, token: &str, touch: bool) -> Result<Session, AuthError> {
        let now = self.clock.now_ms();
        self.change(&key_of(token), now, |r| {
            if touch && now - r.last_seen >= TOUCH_MS {
                r.last_seen = now;
            }
            Ok(())
        })
    }

    /// The caller has checked the session.
    #[must_use]
    pub fn handle(&self, token: &str) -> SessionHandle {
        SessionHandle(key_of(token))
    }

    /// Notes a fresh sign-in for one purpose. The person must be the one of the session.
    pub fn step_up(
        &self,
        handle: &SessionHandle,
        who: &Principal,
        purpose: StepUpPurpose,
    ) -> Result<Session, AuthError> {
        self.confirmed(handle, who, |r, now| match purpose {
            StepUpPurpose::Critical => r.fresh_at = Some(now),
            StepUpPurpose::Enrol => r.enrol_at = Some(now),
        })
    }

    /// Notes a TOTP code of the vault that was found good just now. A step-up for critical actions.
    pub(crate) fn step_up_totp(
        &self,
        handle: &SessionHandle,
        who: &Principal,
    ) -> Result<Session, AuthError> {
        self.confirmed(handle, who, |r, now| {
            r.fresh_at = Some(now);
            r.totp_at = Some(now);
        })
    }

    /// Notes how a code was that somebody typed in a session. After five wrong ones in a row the session
    /// is over.
    pub(crate) fn count_code(&self, handle: &SessionHandle, right: bool) -> Result<(), AuthError> {
        let (key, now) = (handle.key(), self.clock.now_ms());
        let count = update(&*self.store, Table::Session, key, now, |r: &mut Record| {
            r.wrong_codes = if right {
                0
            } else {
                r.wrong_codes.saturating_add(1)
            };
            Ok::<_, AuthError>(r.wrong_codes)
        })?;
        if count.is_some_and(|c| c >= SESSION_WRONG_CODES) {
            self.store.take(Table::Session, key, now)?;
        }
        Ok(())
    }

    fn confirmed(
        &self,
        handle: &SessionHandle,
        who: &Principal,
        note: impl Fn(&mut Record, i64),
    ) -> Result<Session, AuthError> {
        let now = self.clock.now_ms();
        self.change(&handle.0, now, |r| {
            if r.kind != SessionKind::Browser || r.principal.person != who.person {
                return Err(Refusal::StepUpMismatch.into());
            }
            note(r, now);
            r.last_seen = now;
            Ok(())
        })
    }

    fn change(
        &self,
        key: &str,
        now: i64,
        mut f: impl FnMut(&mut Record) -> Result<(), AuthError>,
    ) -> Result<Session, AuthError> {
        let session = update(&*self.store, Table::Session, key, now, |r: &mut Record| {
            if self.end_of(r) <= now {
                return Err(AuthError::from(Refusal::SessionInvalid));
            }
            f(r)?;
            Ok(self.view(
                Record {
                    session_id: r.session_id.clone(),
                    principal: r.principal.clone(),
                    csrf: r.csrf.clone(),
                    ..*r
                },
                now,
            ))
        });
        match session {
            Ok(Some(s)) => Ok(s),
            Ok(None) => Err(Refusal::SessionInvalid.into()),
            Err(e) => {
                if e.refusal() == Some(Refusal::SessionInvalid) {
                    self.store.take(Table::Session, key, now)?;
                }
                Err(e)
            }
        }
    }

    pub fn close(&self, token: &str) -> Result<(), AuthError> {
        let now = self.clock.now_ms();
        self.store.take(Table::Session, &key_of(token), now)?;
        Ok(())
    }

    /// Ends every session of an identity or person and says how many.
    pub fn close_all(&self, key: &str) -> Result<usize, AuthError> {
        self.close_where(|p, _| Ok(p.answers_to(key)))
    }

    /// The session of `token` stays when the rule that was switched on at `since` ends the others of its
    /// way in: the one who switches it on is not thrown out.
    pub fn keep(&self, token: &str, since: i64) -> Result<(), AuthError> {
        let (key, now) = (key_of(token), self.clock.now_ms());
        update(&*self.store, Table::Session, &key, now, |r: &mut Record| {
            r.kept_since = Some(since);
            Ok::<_, AuthError>(())
        })?;
        Ok(())
    }

    /// Takes away what a provider confirmed in open sessions: the time of a step-up or of a sign-in that did
    /// not come with a code of the vault. A code of the vault is proof of its own and stays.
    pub(crate) fn drop_provider_step_ups(&self) -> Result<(), AuthError> {
        let now = self.clock.now_ms();
        for (id, _) in self.store.list(Table::Session, now)? {
            update(&*self.store, Table::Session, &id, now, |r: &mut Record| {
                if r.principal.method == AuthMethod::Saml {
                    r.fresh_at = r.fresh_at.filter(|at| r.totp_at == Some(*at));
                    r.enrol_at = None;
                }
                Ok::<_, AuthError>(())
            })?;
        }
        Ok(())
    }

    /// Who has a session now, with the groups that the session holds.
    pub(crate) fn open_principals(&self) -> Result<Vec<Principal>, AuthError> {
        let now = self.clock.now_ms();
        let all = self.store.list(Table::Session, now)?;
        all.iter()
            .map(|(_, raw)| Ok(decode::<Record>(raw)?.principal))
            .collect()
    }

    /// `over` gets the person of a session and the switch that it was kept at.
    pub(crate) fn close_where(
        &self,
        over: impl Fn(&Principal, Option<i64>) -> Result<bool, AuthError>,
    ) -> Result<usize, AuthError> {
        let now = self.clock.now_ms();
        let mut closed = 0;
        for (id, raw) in self.store.list(Table::Session, now)? {
            let r: Record = decode(&raw)?;
            if over(&r.principal, r.kept_since)?
                && self.store.take(Table::Session, &id, now)?.is_some()
            {
                closed += 1;
            }
        }
        Ok(closed)
    }
}
