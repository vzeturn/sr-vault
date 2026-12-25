//! Second factor (RFC 6238: SHA-1, 6 digits, 30 s, the values every authenticator app knows).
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
    pub fn new(store: Arc<dyn Store>, clock: Arc<dyn Clock>, issuer: &str) -> Self {
        Self {
            store,
            clock,
            issuer: label_of(issuer),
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

    /// Checks a code. Each code is accepted once.
    pub fn verify(&self, factor_key: &str, code: &str) -> Result<(), AuthError> {
        let now = self.clock.now_ms();
        update(
            &*self.store,
            Table::Totp,
            factor_key,
            now,
            |r: &mut Record| -> Result<(), AuthError> {
                let step = matching_step(&decode_secret(&r.secret)?, code, now)?
                    .ok_or(Refusal::BadTotp)?;
                if step <= r.last_step {
                    return Err(Refusal::TotpReplayed.into());
                }
                r.last_step = step;
                Ok(())
            },
        )?
        .ok_or_else(|| Refusal::TotpNotEnrolled.into())
    }

    /// Removes the second factor (lost phone). The next enrolment needs a new proof.
    pub fn reset(&self, factor_key: &str) -> Result<bool, AuthError> {
        let now = self.clock.now_ms();
        self.store.take(Table::TotpPending, factor_key, now)?;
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
    use crate::clock::ManualClock;
    use crate::store::MemoryStore;

    const T0: i64 = 1_800_000_000_000;

    fn setup() -> (TotpService, Arc<ManualClock>) {
        let clock = Arc::new(ManualClock::new(T0));
        let s = TotpService::new(Arc::new(MemoryStore::default()), clock.clone(), "SR Vault");
        (s, clock)
    }

    fn enrol(s: &TotpService, clock: &ManualClock) -> Secret {
        let e = s.begin("directory/alice", "alice@vault.test").unwrap();
        let code = code_for_tests(e.secret_base32.expose(), clock.now_ms()).unwrap();
        s.confirm("directory/alice", &code).unwrap();
        e.secret_base32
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
