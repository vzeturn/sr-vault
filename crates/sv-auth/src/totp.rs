//! Second factor (RFC 6238: SHA-1, 6 digits, 30 s, the values every authenticator app knows).
use crate::alert::{Alert, AlertSink};
use crate::clock::Clock;
use crate::crypto::{Secret, random, random_token, same, sha256_hex};
use crate::error::{AuthError, Refusal};
use crate::store::{Store, Table, encode, save_new, update};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use totp_rs::{Algorithm, Builder, Totp};
use zeroize::Zeroizing;

const STEP_SECS: i64 = 30;
/// Steps accepted before and after the current one.
const SKEW: i64 = 1;
const PENDING_TTL_MS: i64 = 10 * 60_000;
const ENROL_CODE_TTL_MS: i64 = 24 * 60 * 60_000;

#[derive(Serialize, Deserialize)]
struct Record {
    #[serde(with = "crate::crypto::stored")]
    secret: Secret,
    /// Last step that was accepted: a code works once, and never an older one after it.
    last_step: i64,
    /// Wrong codes in a row, from every address and in every sign-in.
    #[serde(default)]
    wrong: u32,
    /// Only for break-glass accounts.
    #[serde(default)]
    blocked_until: i64,
}

/// Six digits can be guessed by somebody who has the password and time, so wrong codes are counted over
/// the whole life of the factor.
#[derive(Debug, Clone, Copy)]
pub struct TotpPolicy {
    /// After this many wrong codes in a row an administrator has to reset or unblock the factor.
    pub max_wrong: u32,
    /// A break-glass account is not blocked, or somebody could close the last way in. After the limit
    /// it gets one try in this time.
    pub break_glass_delay_ms: i64,
}

impl Default for TotpPolicy {
    fn default() -> Self {
        Self {
            max_wrong: 50,
            break_glass_delay_ms: 15 * 60_000,
        }
    }
}

enum Verdict {
    Right,
    Wrong {
        refusal: Refusal,
        limit_reached: bool,
    },
}

/// For the enrolment page. Shown once.
#[derive(Debug)]
pub struct Enrolment {
    pub secret_base32: Secret,
    /// otpauth:// address for the QR code. Holds the secret.
    pub uri: Secret,
}

#[derive(Clone)]
pub struct TotpService {
    store: Arc<dyn Store>,
    clock: Arc<dyn Clock>,
    issuer: String,
    policy: TotpPolicy,
    alerts: Arc<dyn AlertSink>,
}

/// Break-glass accounts, see [`crate::principal::Principal::factor_key`].
fn is_break_glass(factor_key: &str) -> bool {
    factor_key.starts_with("local:")
}

fn build(secret: &[u8], label: &str, issuer: &str) -> Result<Totp, AuthError> {
    Builder::new()
        .with_algorithm(Algorithm::SHA1)
        .with_digits(6)
        .with_step_duration(STEP_SECS.unsigned_abs())
        .with_secret(secret.to_vec())
        .with_account_name(label)
        .with_issuer(Some(issuer))
        .build()
        .map_err(|_| AuthError::Internal("totp"))
}

/// The step whose code equals `code`. Always works through the whole window.
fn matching_step(secret: &[u8], code: &str, now_ms: i64) -> Result<Option<i64>, AuthError> {
    if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return Ok(None);
    }
    let totp = build(secret, "a", "b")?;
    let current = now_ms.div_euclid(1000 * STEP_SECS);
    let mut found = None;
    for step in current - SKEW..=current + SKEW {
        let Ok(secs) = u64::try_from(step * STEP_SECS) else {
            continue;
        };
        let expected = Zeroizing::new(totp.generate(secs).to_string());
        if same(expected.as_bytes(), code.as_bytes()) {
            found = Some(step);
        }
    }
    Ok(found)
}

/// Safe text for the otpauth label: a colon would split it.
fn label_of(text: &str) -> String {
    text.chars()
        .filter(|c| !c.is_control() && *c != ':')
        .take(64)
        .collect()
}

impl TotpService {
    /// `issuer` is the name shown in the authenticator app.
    #[must_use]
    pub fn new(
        store: Arc<dyn Store>,
        clock: Arc<dyn Clock>,
        issuer: &str,
        policy: TotpPolicy,
        alerts: Arc<dyn AlertSink>,
    ) -> Self {
        Self {
            store,
            clock,
            issuer: label_of(issuer),
            policy,
            alerts,
        }
    }

    pub fn is_enrolled(&self, factor_key: &str) -> Result<bool, AuthError> {
        let now = self.clock.now_ms();
        Ok(self.store.get(Table::Totp, factor_key, now)?.is_some())
    }

    /// Makes a new secret that counts only after [`Self::confirm`]. The caller has checked the right to
    /// enrol. A person who is enrolled must be reset by an administrator first.
    pub fn begin(&self, factor_key: &str, label: &str) -> Result<Enrolment, AuthError> {
        if self.is_enrolled(factor_key)? {
            return Err(Refusal::TotpAlreadyEnrolled.into());
        }
        let now = self.clock.now_ms();
        let raw = random::<20>()?;
        let totp = build(raw.as_slice(), &label_of(label), &self.issuer)?;
        let uri = totp.to_url().map_err(|_| AuthError::Internal("totp"))?;
        let record = Record {
            secret: Secret::new(STANDARD.encode(raw.as_slice())),
            last_step: 0,
            wrong: 0,
            blocked_until: 0,
        };
        self.store.take(Table::TotpPending, factor_key, now)?;
        let end = Some(now + PENDING_TTL_MS);
        if !save_new(
            &*self.store,
            Table::TotpPending,
            factor_key,
            &record,
            end,
            now,
        )? {
            return Err(AuthError::Overloaded);
        }
        Ok(Enrolment {
            secret_base32: Secret::new(totp.secret().to_base32()),
            uri: Secret::new(uri),
        })
    }

    /// The first good code makes the enrolment valid.
    pub fn confirm(&self, factor_key: &str, code: &str) -> Result<(), AuthError> {
        let now = self.clock.now_ms();
        let pending: Record =
            crate::store::load(&*self.store, Table::TotpPending, factor_key, now)?
                .ok_or(Refusal::TotpNotEnrolled)?;
        let step =
            matching_step(&decode_secret(&pending.secret)?, code, now)?.ok_or(Refusal::BadTotp)?;
        let record = Record {
            secret: pending.secret,
            last_step: step,
            wrong: 0,
            blocked_until: 0,
        };
        let value = encode(&record)?;
        if !self
            .store
            .insert_new(Table::Totp, factor_key, &value, None, now)?
        {
            return Err(Refusal::TotpAlreadyEnrolled.into());
        }
        self.store.take(Table::TotpPending, factor_key, now)?;
        Ok(())
    }

    /// Checks a code. Each code is accepted once. Once the limit of wrong codes is reached, the right
    /// one is refused as well.
    pub fn verify(&self, factor_key: &str, code: &str) -> Result<(), AuthError> {
        let now = self.clock.now_ms();
        let limit = self.policy.max_wrong.max(1);
        let last_way_in = is_break_glass(factor_key);
        let verdict = update(
            &*self.store,
            Table::Totp,
            factor_key,
            now,
            |r: &mut Record| -> Result<Verdict, AuthError> {
                if last_way_in && r.blocked_until > now {
                    return Err(AuthError::Throttled {
                        retry_after_ms: (r.blocked_until - now).unsigned_abs(),
                    });
                }
                if !last_way_in && r.wrong >= limit {
                    return Err(Refusal::FactorBlocked.into());
                }
                let refusal = match matching_step(&decode_secret(&r.secret)?, code, now)? {
                    Some(step) if step > r.last_step => {
                        r.last_step = step;
                        r.wrong = 0;
                        r.blocked_until = 0;
                        return Ok(Verdict::Right);
                    }
                    Some(_) => Refusal::TotpReplayed,
                    None => Refusal::BadTotp,
                };
                // Not an error of the closure: the count has to be saved.
                r.wrong = r.wrong.saturating_add(1);
                if last_way_in && r.wrong >= limit {
                    r.blocked_until = now.saturating_add(self.policy.break_glass_delay_ms);
                }
                Ok(Verdict::Wrong {
                    refusal,
                    limit_reached: r.wrong == limit,
                })
            },
        )?;
        match verdict {
            Some(Verdict::Right) => Ok(()),
            Some(Verdict::Wrong {
                refusal,
                limit_reached,
            }) => {
                if limit_reached {
                    let factor = factor_key.to_owned();
                    self.alerts.raise(if last_way_in {
                        Alert::FactorSlowed { factor }
                    } else {
                        Alert::FactorBlocked { factor }
                    });
                }
                Err(refusal.into())
            }
            None => Err(Refusal::TotpNotEnrolled.into()),
        }
    }

    /// Lets a factor work again after too many wrong codes, for a person who still has the phone. Only
    /// for an administrator. False: no such factor.
    pub fn unblock(&self, factor_key: &str) -> Result<bool, AuthError> {
        let now = self.clock.now_ms();
        let done = update(
            &*self.store,
            Table::Totp,
            factor_key,
            now,
            |r: &mut Record| {
                r.wrong = 0;
                r.blocked_until = 0;
                Ok::<_, AuthError>(())
            },
        )?;
        Ok(done.is_some())
    }

    /// Removes the second factor (lost phone) and everything that could make a new one: the next
    /// enrolment needs a new proof. The sign-in flow offers this with the sessions closed, see
    /// [`crate::signin::SignIn::reset_factor`].
    pub(crate) fn reset(&self, factor_key: &str) -> Result<bool, AuthError> {
        let now = self.clock.now_ms();
        for table in [Table::EnrolCode, Table::TotpPending] {
            self.store.take(table, factor_key, now)?;
        }
        Ok(self.store.take(Table::Totp, factor_key, now)?.is_some())
    }

    /// One-time code that an administrator hands to a person for the first enrolment. A new code
    /// replaces the one before.
    pub fn issue_enrol_code(&self, factor_key: &str) -> Result<Secret, AuthError> {
        let now = self.clock.now_ms();
        let code = random_token()?;
        let hash = sha256_hex(code.expose().as_bytes());
        self.store.take(Table::EnrolCode, factor_key, now)?;
        let end = Some(now + ENROL_CODE_TTL_MS);
        if !self
            .store
            .insert_new(Table::EnrolCode, factor_key, hash.as_bytes(), end, now)?
        {
            return Err(AuthError::Overloaded);
        }
        Ok(code)
    }

    /// Uses the code up if it is right. A wrong code leaves it: guessing 256 bits is hopeless, and
    /// burning it would let a stranger with a stolen password undo the administrator's work.
    pub fn redeem_enrol_code(&self, factor_key: &str, code: &str) -> Result<(), AuthError> {
        let now = self.clock.now_ms();
        let hash = sha256_hex(code.as_bytes());
        let right = self
            .store
            .get(Table::EnrolCode, factor_key, now)?
            .is_some_and(|h| same(&h, hash.as_bytes()));
        if right
            && self
                .store
                .take(Table::EnrolCode, factor_key, now)?
                .is_some_and(|h| same(&h, hash.as_bytes()))
        {
            return Ok(());
        }
        Err(Refusal::EnrolmentNotAllowed.into())
    }
}

fn decode_secret(s: &Secret) -> Result<Zeroizing<Vec<u8>>, AuthError> {
    STANDARD
        .decode(s.expose())
        .map(Zeroizing::new)
        .map_err(|_| AuthError::Internal("totp record"))
}

/// Code for a base32 secret at a time. For tests of other crates.
#[doc(hidden)]
pub fn code_for_tests(secret_base32: &str, now_ms: i64) -> Option<String> {
    let secret = totp_rs::Secret::try_from_base32(secret_base32).ok()?;
    let totp = build(secret.as_bytes(), "a", "b").ok()?;
    Some(
        totp.generate(u64::try_from(now_ms / 1000).ok()?)
            .to_string(),
    )
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::alert::Kept;
    use crate::clock::ManualClock;
    use crate::store::MemoryStore;

    const T0: i64 = 1_800_000_000_000;

    fn setup() -> (TotpService, Arc<ManualClock>) {
        let (s, clock, _) = setup_with_alerts();
        (s, clock)
    }

    fn setup_with_alerts() -> (TotpService, Arc<ManualClock>, Arc<Kept>) {
        let clock = Arc::new(ManualClock::new(T0));
        let alerts = Arc::new(Kept::default());
        let store = Arc::new(MemoryStore::default());
        let policy = TotpPolicy::default();
        let s = TotpService::new(store, clock.clone(), "SR Vault", policy, alerts.clone());
        (s, clock, alerts)
    }

    fn enrol(s: &TotpService, clock: &ManualClock) -> Secret {
        enrol_as(s, clock, "directory/alice")
    }

    fn enrol_as(s: &TotpService, clock: &ManualClock, key: &str) -> Secret {
        let e = s.begin(key, "alice@vault.test").unwrap();
        let code = code_for_tests(e.secret_base32.expose(), clock.now_ms()).unwrap();
        s.confirm(key, &code).unwrap();
        e.secret_base32
    }

    /// R11.
    #[test]
    fn wrong_codes_add_up_for_ever_and_block() {
        let (s, clock, alerts) = setup_with_alerts();
        let key = "ldap:vault.test|1";
        let secret = enrol_as(&s, &clock, key);
        let now = || code_for_tests(secret.expose(), clock.now_ms()).unwrap();
        for _ in 0..50 {
            clock.advance(60 * 60_000);
            let e = s.verify(key, "x").unwrap_err();
            assert_eq!(e.refusal(), Some(Refusal::BadTotp));
        }
        clock.advance(365 * 24 * 60 * 60_000);
        for code in ["x", &now()] {
            let e = s.verify(key, code).unwrap_err();
            assert_eq!(e.refusal(), Some(Refusal::FactorBlocked));
            assert_eq!(e.public_code(), "factor_blocked");
        }
        let blocked = Alert::FactorBlocked { factor: key.into() };
        assert_eq!(*alerts.0.lock().unwrap(), [blocked], "one alert");
        assert!(s.unblock(key).unwrap() && !s.unblock("nobody").unwrap());
        // A right code starts the count again, so honest mistakes never add up.
        for _ in 0..3 {
            for _ in 0..49 {
                assert!(s.verify(key, "x").is_err());
            }
            clock.advance(60_000);
            s.verify(key, &now()).unwrap();
        }
        assert!(s.reset(key).unwrap());
        enrol_as(&s, &clock, key);
    }

    /// R12.
    #[test]
    fn a_break_glass_factor_is_slowed_and_never_blocked() {
        let (s, clock, alerts) = setup_with_alerts();
        let key = "local:1";
        let secret = enrol_as(&s, &clock, key);
        let now = || code_for_tests(secret.expose(), clock.now_ms()).unwrap();
        for _ in 0..50 {
            clock.advance(60_000);
            assert_eq!(
                s.verify(key, "x").unwrap_err().refusal(),
                Some(Refusal::BadTotp)
            );
        }
        // One try in 15 minutes, whoever makes it.
        for _ in 0..3 {
            let e = s.verify(key, &now()).unwrap_err();
            assert!(
                matches!(e, AuthError::Throttled { retry_after_ms } if retry_after_ms == 900_000)
            );
            clock.advance(15 * 60_000);
            assert_eq!(
                s.verify(key, "x").unwrap_err().refusal(),
                Some(Refusal::BadTotp)
            );
        }
        let slowed = Alert::FactorSlowed { factor: key.into() };
        assert_eq!(*alerts.0.lock().unwrap(), [slowed]);
        clock.advance(15 * 60_000);
        s.verify(key, &now()).unwrap();
        assert_eq!(
            s.verify(key, "x").unwrap_err().refusal(),
            Some(Refusal::BadTotp),
            "the count is back at zero"
        );
    }

    /// R13.
    #[test]
    fn wrong_codes_at_the_same_time_all_count() {
        let (s, clock) = setup();
        enrol(&s, &clock);
        std::thread::scope(|t| {
            for _ in 0..5 {
                t.spawn(|| {
                    (0..10).for_each(|_| assert!(s.verify("directory/alice", "x").is_err()))
                });
            }
        });
        let e = s.verify("directory/alice", "x").unwrap_err();
        assert_eq!(e.refusal(), Some(Refusal::FactorBlocked));
    }

    /// R22.
    #[test]
    fn a_reset_also_ends_the_enrolment_code() {
        let (s, _) = setup();
        let code = s.issue_enrol_code("directory/alice").unwrap();
        s.reset("directory/alice").unwrap();
        let e = s.redeem_enrol_code("directory/alice", code.expose());
        assert_eq!(e.unwrap_err().refusal(), Some(Refusal::EnrolmentNotAllowed));
    }

    /// RFC 6238 appendix B, SHA-1 rows, last six digits.
    #[test]
    fn rfc_6238_vectors() {
        let secret = b"12345678901234567890";
        for (secs, code) in [
            (59, "287082"),
            (1_111_111_109, "081804"),
            (1_111_111_111, "050471"),
            (1_234_567_890, "005924"),
            (2_000_000_000, "279037"),
            (20_000_000_000, "353130"),
        ] {
            let step = matching_step(secret, code, secs * 1000).unwrap();
            assert_eq!(step, Some(secs / 30), "{secs}");
        }
    }

    #[test]
    fn window_is_one_step_and_input_is_strict() {
        let secret = b"12345678901234567890";
        let now = 1_111_111_109_000;
        assert!(
            matching_step(secret, "081804", now + 30_000)
                .unwrap()
                .is_some()
        );
        assert!(
            matching_step(secret, "081804", now - 30_000)
                .unwrap()
                .is_some()
        );
        assert!(
            matching_step(secret, "081804", now + 60_000)
                .unwrap()
                .is_none()
        );
        assert!(
            matching_step(secret, "081804", now - 90_000)
                .unwrap()
                .is_none()
        );
        for bad in ["", "81804", "0818044", " 81804", "08180a", "०८१८०४"] {
            assert!(matching_step(secret, bad, now).unwrap().is_none());
        }
    }

    #[test]
    fn a_code_works_once_and_never_an_older_one() {
        let (s, clock) = setup();
        let secret = enrol(&s, &clock);
        let key = "directory/alice";
        let at = |t| code_for_tests(secret.expose(), t).unwrap();
        // The code of the enrolment itself is used up.
        let e = s.verify(key, &at(T0)).unwrap_err();
        assert_eq!(e.refusal(), Some(Refusal::TotpReplayed));
        clock.advance(60_000);
        s.verify(key, &at(T0 + 60_000)).unwrap();
        assert!(s.verify(key, &at(T0 + 60_000)).is_err());
        assert!(s.verify(key, &at(T0 + 30_000)).is_err(), "older step");
        clock.advance(30_000);
        s.verify(key, &at(T0 + 90_000)).unwrap();
        assert!(s.verify("directory/bob", &at(T0 + 90_000)).is_err());
    }

    #[test]
    fn one_code_used_by_many_at_once_has_one_winner() {
        let (s, clock) = setup();
        let secret = enrol(&s, &clock);
        clock.advance(60_000);
        let code = code_for_tests(secret.expose(), T0 + 60_000).unwrap();
        let wins = std::thread::scope(|sc| {
            let hs: Vec<_> = (0..16)
                .map(|_| sc.spawn(|| s.verify("directory/alice", &code).is_ok()))
                .collect();
            hs.into_iter()
                .filter_map(|h| h.join().ok())
                .filter(|x| *x)
                .count()
        });
        assert_eq!(wins, 1);
    }

    #[test]
    fn enrolment_rules() {
        let (s, clock) = setup();
        assert!(s.confirm("directory/alice", "123456").is_err());
        let e = s.begin("directory/alice", "alice").unwrap();
        assert!(e.uri.expose().starts_with("otpauth://totp/"));
        assert!(!format!("{e:?}").contains(e.secret_base32.expose()));
        assert!(
            !s.is_enrolled("directory/alice").unwrap(),
            "not before a first code"
        );
        clock.advance(PENDING_TTL_MS);
        let code = code_for_tests(e.secret_base32.expose(), clock.now_ms()).unwrap();
        assert!(s.confirm("directory/alice", &code).is_err(), "too late");
        enrol(&s, &clock);
        let again = s.begin("directory/alice", "alice").unwrap_err();
        assert_eq!(again.refusal(), Some(Refusal::TotpAlreadyEnrolled));
        assert!(s.reset("directory/alice").unwrap());
        assert!(s.begin("directory/alice", "alice").is_ok());
    }

    #[test]
    fn enrol_code_is_bound_to_the_person_and_works_once() {
        let (s, clock) = setup();
        let old = s.issue_enrol_code("directory/alice").unwrap();
        let code = s.issue_enrol_code("directory/alice").unwrap();
        assert!(
            s.redeem_enrol_code("directory/alice", old.expose())
                .is_err()
        );
        assert!(s.redeem_enrol_code("directory/bob", code.expose()).is_err());
        assert!(s.redeem_enrol_code("directory/alice", "").is_err());
        s.redeem_enrol_code("directory/alice", code.expose())
            .unwrap();
        assert!(
            s.redeem_enrol_code("directory/alice", code.expose())
                .is_err()
        );
        let late = s.issue_enrol_code("directory/alice").unwrap();
        clock.advance(ENROL_CODE_TTL_MS);
        assert!(
            s.redeem_enrol_code("directory/alice", late.expose())
                .is_err()
        );
    }
}
