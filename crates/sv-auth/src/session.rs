//! Sessions of browsers and short tokens of machines. Only a hash of the token is stored.
use crate::clock::Clock;
use crate::crypto::{Secret, random_token, sha256_hex, stored};
use crate::error::{AuthError, Refusal};
use crate::machine::MachineIdentity;
use crate::principal::Principal;
use crate::store::{Store, Table, decode, save_new, update};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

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
        self.close_where(|p| Ok(p.answers_to(key)))
    }

    pub(crate) fn close_where(
        &self,
        over: impl Fn(&Principal) -> Result<bool, AuthError>,
    ) -> Result<usize, AuthError> {
        let now = self.clock.now_ms();
        let mut closed = 0;
        for (id, raw) in self.store.list(Table::Session, now)? {
            let r: Record = decode(&raw)?;
            if over(&r.principal)? && self.store.take(Table::Session, &id, now)?.is_some() {
                closed += 1;
            }
        }
        Ok(closed)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::StepUpPurpose::{Critical, Enrol};
    use super::*;
    use crate::clock::ManualClock;
    use crate::store::MemoryStore;
    use sv_types::AuthMethod;

    const MIN: i64 = 60_000;

    fn person(id: &str) -> Principal {
        Principal::new(
            id.into(),
            AuthMethod::Saml,
            format!("{id}@vault.test"),
            id.into(),
            vec!["g".into()],
        )
    }

    fn setup() -> (Sessions, Arc<ManualClock>, Arc<MemoryStore>) {
        let clock = Arc::new(ManualClock::new(1_800_000_000_000));
        let store = Arc::new(MemoryStore::default());
        let s = Sessions::new(store.clone(), clock.clone(), SessionPolicy::default());
        (s, clock, store)
    }

    #[test]
    fn idle_and_absolute_limits() {
        let (s, clock, _) = setup();
        let n = s.open_browser(person("a"), true).unwrap();
        clock.advance(15 * MIN - 1);
        assert!(
            s.check(n.token.expose(), false).is_ok(),
            "polling is allowed"
        );
        clock.advance(1);
        assert!(
            s.check(n.token.expose(), true).is_err(),
            "but does not extend"
        );
        let n = s.open_browser(person("a"), true).unwrap();
        for _ in 0..47 {
            clock.advance(10 * MIN);
            assert!(s.check(n.token.expose(), true).is_ok());
        }
        clock.advance(10 * MIN);
        assert!(
            s.check(n.token.expose(), true).is_err(),
            "8 hours are the end"
        );
    }

    #[test]
    fn unknown_tokens_csrf_and_ids() {
        let (s, _, store) = setup();
        let n = s.open_browser(person("a"), true).unwrap();
        for bad in ["", "x", &n.session.session_id, &key_of(n.token.expose())] {
            assert_eq!(
                s.check(bad, true).unwrap_err().refusal(),
                Some(Refusal::SessionInvalid)
            );
        }
        let v = s.check(n.token.expose(), true).unwrap();
        assert!(v.check_csrf(Some(v.csrf.expose())).is_ok());
        assert!(v.check_csrf(Some("")).is_err() && v.check_csrf(None).is_err());
        for (key, raw) in store.list(Table::Session, 0).unwrap() {
            assert_ne!(key, n.token.expose());
            assert!(!String::from_utf8_lossy(&raw).contains(n.token.expose()));
        }
    }

    #[test]
    fn step_up_window_and_person() {
        let (s, clock, _) = setup();
        let n = s.open_browser(person("a"), true).unwrap();
        assert!(n.session.step_up_until.is_some());
        clock.advance(5 * MIN);
        assert!(
            s.check(n.token.expose(), true)
                .unwrap()
                .step_up_until
                .is_none()
        );
        let h = s.handle(n.token.expose());
        assert!(s.step_up(&h, &person("b"), Critical).is_err());
        assert!(
            s.check(n.token.expose(), true)
                .unwrap()
                .step_up_until
                .is_none()
        );
        let after = s.step_up(&h, &person("a"), Critical).unwrap();
        assert!(after.step_up_until.is_some());
    }

    /// K10.
    #[test]
    fn only_a_code_of_the_vault_counts_as_one() {
        let (s, clock, _) = setup();
        let n = s.open_browser(person("a"), true).unwrap();
        let h = s.handle(n.token.expose());
        let after = s.step_up(&h, &person("a"), Critical).unwrap();
        assert!(after.step_up_until.is_some());
        assert!(!after.used_totp);
        assert!(s.step_up_totp(&h, &person("b")).is_err());
        assert!(!s.check(n.token.expose(), true).unwrap().used_totp);
        let after = s.step_up_totp(&h, &person("a")).unwrap();
        assert!(after.used_totp && after.step_up_until.is_some());
        clock.advance(5 * MIN);
        assert!(s.check(n.token.expose(), true).unwrap().used_totp);
        let after = s.step_up(&h, &person("a"), Critical).unwrap();
        assert!(after.used_totp && after.step_up_until.is_some());
        let n = s.open_with_totp(person("a")).unwrap().session;
        assert!(n.used_totp && n.step_up_until.is_some());
    }

    #[test]
    fn an_old_sign_in_is_no_step_up() {
        let (s, _, _) = setup();
        let n = s.open_browser(person("a"), false).unwrap();
        assert!(n.session.step_up_until.is_none());
        let after = s
            .step_up(&s.handle(n.token.expose()), &person("a"), Critical)
            .unwrap();
        assert!(after.step_up_until.is_some() && after.enrol_until.is_none());
        let n = s.open_browser(person("a"), true).unwrap();
        assert!(n.session.step_up_until.is_some() && n.session.enrol_until.is_none());
    }

    /// R35.
    #[test]
    fn a_step_up_is_good_for_one_purpose() {
        let (s, clock, _) = setup();
        let n = s.open_browser(person("a"), false).unwrap();
        let h = s.handle(n.token.expose());
        let after = s.step_up(&h, &person("a"), Enrol).unwrap();
        assert!(after.enrol_until.is_some() && after.step_up_until.is_none());
        clock.advance(5 * MIN);
        let after = s.step_up(&h, &person("a"), Critical).unwrap();
        assert!(after.enrol_until.is_none() && after.step_up_until.is_some());
    }

    #[test]
    fn a_name_is_not_a_person() {
        let (s, _, _) = setup();
        let n = s.open_browser(person("a"), true).unwrap();
        let mut other = person("b");
        other.login = person("a").login;
        let h = s.handle(n.token.expose());
        assert!(s.step_up(&h, &other, Critical).is_err());
        // The same person under another identity.
        other.person = "a".into();
        assert!(s.step_up(&h, &other, Critical).is_ok());
        assert_eq!(s.close_all("b").unwrap(), 0);
        assert_eq!(s.close_all("a").unwrap(), 1);
    }

    #[test]
    fn close_one_and_all() {
        let (s, _, _) = setup();
        let tokens: Vec<_> = (0..3)
            .map(|_| s.open_browser(person("a"), true).unwrap())
            .collect();
        let other = s.open_browser(person("b"), true).unwrap();
        s.close(tokens[0].token.expose()).unwrap();
        assert!(s.check(tokens[0].token.expose(), true).is_err());
        assert_eq!(s.close_all("a").unwrap(), 2);
        assert!(s.check(tokens[2].token.expose(), true).is_err());
        assert!(s.check(other.token.expose(), true).is_ok());
    }

    #[test]
    fn machine_token_has_a_fixed_end() {
        let (s, clock, _) = setup();
        let n = s
            .open_machine(&MachineIdentity {
                principal: person("m"),
                token_ttl_ms: 20 * MIN,
                valid_until: None,
                temporary: false,
                generation: 0,
            })
            .unwrap();
        assert!(n.session.step_up_until.is_none());
        clock.advance(19 * MIN);
        let v = s.check(n.token.expose(), true).unwrap();
        assert!(v.check_csrf(None).is_ok());
        clock.advance(MIN);
        assert!(s.check(n.token.expose(), true).is_err());
    }
}
