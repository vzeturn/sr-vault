//! Second factor (RFC 6238: SHA-1, 6 digits, 30 s, the values every authenticator app knows).
use crate::alert::{Alert, AlertSink};
use crate::clock::Clock;
use crate::crypto::{Secret, as_typed, code_to_type, random, same, sha256_hex};
use crate::error::{AuthError, Refusal};
use crate::store::{Store, Table, encode, load, save_new, update};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use totp_rs::{Algorithm, Builder, Totp};
use zeroize::Zeroizing;

mod clock;

const STEP_SECS: i64 = 30;
/// Steps accepted before and after the current one.
const SKEW: i64 = 1;
const PENDING_TTL_MS: i64 = 10 * 60_000;
/// How long an enrolment code of an administrator is good.
pub const ENROL_CODE_TTL_MS: i64 = 24 * 60 * 60_000;

#[derive(Serialize, Deserialize)]
struct Record {
    #[serde(with = "crate::crypto::stored")]
    secret: Secret,
    /// Last step that was accepted: a code works once, and never an older one after it.
    last_step: i64,
    /// Wrong codes in a row, from every address and in every sign-in.
    #[serde(default)]
    wrong: u32,
    /// The same for codes typed in a session that came through Microsoft. Whoever gets such a session must
    /// not be able to close the sign-in with the password, so the two are counted apart.
    #[serde(default)]
    wrong_microsoft: u32,
    /// Wrong codes since the last sign-in, to be shown at the next one.
    #[serde(default)]
    unseen: u32,
    /// Identity that enrolled it: with a link this is not always the person.
    #[serde(default)]
    enrolled_by: Option<String>,
}

impl Record {
    /// The count that a wrong code adds to.
    fn count(&mut self, microsoft: bool) -> &mut u32 {
        if microsoft {
            &mut self.wrong_microsoft
        } else {
            &mut self.wrong
        }
    }
}

/// What the person typed: one code, or two that the app showed one after the other. A plain text is one
/// code. No Debug output.
#[derive(Clone, Copy)]
pub struct Codes<'a> {
    pub code: &'a str,
    /// The code that came directly after `code`.
    pub next: Option<&'a str>,
}

impl<'a> From<&'a str> for Codes<'a> {
    fn from(code: &'a str) -> Self {
        Self { code, next: None }
    }
}

impl<'a> From<&'a String> for Codes<'a> {
    fn from(code: &'a String) -> Self {
        Self::from(code.as_str())
    }
}

/// Six digits can be guessed by somebody who has the password and time, so wrong codes are counted over
/// the whole life of the factor.
#[derive(Debug, Clone, Copy)]
pub struct TotpPolicy {
    /// After this many wrong codes in a row an administrator has to reset or unblock the factor.
    /// A break-glass account is not blocked, or somebody could close the last way in: after the limit
    /// it needs two codes in a row, which nobody can guess at any speed.
    pub max_wrong: u32,
    /// Alert after this many wrong codes since the last good one.
    pub alert_after: u32,
}

impl Default for TotpPolicy {
    fn default() -> Self {
        Self {
            max_wrong: 50,
            alert_after: 10,
        }
    }
}

enum Verdict {
    Right,
    Wrong { refusal: Refusal, wrong: u32 },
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

/// Six digits?
fn is_code(text: &str) -> bool {
    text.len() == 6 && text.bytes().all(|b| b.is_ascii_digit())
}

/// Is `code` the one of this time step?
fn is_at(totp: &Totp, step: i64, code: &str) -> bool {
    u64::try_from(step * STEP_SECS).is_ok_and(|secs| {
        let expected = Zeroizing::new(totp.generate(secs).to_string());
        same(expected.as_bytes(), code.as_bytes())
    })
}

/// The step whose code equals the code, or the second one of two. The first one of two must belong to
/// the step directly before. Always works through the whole window and compares both, and the answer
/// does not say which was wrong.
fn matching_step(secret: &[u8], codes: Codes<'_>, now_ms: i64) -> Result<Option<i64>, AuthError> {
    let (last, before) = match codes.next {
        Some(next) => (next, Some(codes.code)),
        None => (codes.code, None),
    };
    if !is_code(last) || !before.is_none_or(is_code) {
        return Ok(None);
    }
    let totp = build(secret, "a", "b")?;
    let current = now_ms.div_euclid(1000 * STEP_SECS);
    let mut found = None;
    for step in current - SKEW..=current + SKEW {
        let last_fits = is_at(&totp, step, last);
        let before_fits = before.is_none_or(|code| is_at(&totp, step - 1, code));
        if last_fits && before_fits {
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
    /// enrol. A person who is enrolled must be reset by an administrator first. `by` is the identity that
    /// signed in.
    pub fn begin(&self, factor_key: &str, label: &str, by: &str) -> Result<Enrolment, AuthError> {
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
            wrong_microsoft: 0,
            unseen: 0,
            enrolled_by: Some(by.to_owned()),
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
        let pending: Record = load(&*self.store, Table::TotpPending, factor_key, now)?
            .ok_or(Refusal::TotpNotEnrolled)?;
        let step = matching_step(&decode_secret(&pending.secret)?, code.into(), now)?
            .ok_or(Refusal::BadTotp)?;
        let record = Record {
            last_step: step,
            ..pending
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

    /// Checks a code, or two in a row. Each code is accepted once. Once the limit of wrong codes is
    /// reached, the right one is refused as well; a break-glass account then needs two, and one alone is
    /// neither checked nor counted.
    pub fn verify<'a>(
        &self,
        factor_key: &str,
        codes: impl Into<Codes<'a>>,
    ) -> Result<(), AuthError> {
        self.check(factor_key, codes.into(), false)
    }

    /// The same for a code that was typed in a session that came through Microsoft. Its wrong codes have a
    /// count and a limit of their own: at the limit only this way is closed, until an administrator
    /// unblocks or resets the factor.
    pub(crate) fn verify_through_microsoft(
        &self,
        factor_key: &str,
        codes: Codes<'_>,
    ) -> Result<(), AuthError> {
        self.check(factor_key, codes, true)
    }

    fn check(&self, factor_key: &str, codes: Codes<'_>, microsoft: bool) -> Result<(), AuthError> {
        // Every step in question must be later than the last accepted one.
        let steps = i64::from(codes.next.is_some());
        let now = self.clock.now_ms();
        let limit = self.policy.max_wrong.max(1);
        let last_way_in = is_break_glass(factor_key);
        let verdict = update(
            &*self.store,
            Table::Totp,
            factor_key,
            now,
            |r: &mut Record| -> Result<Verdict, AuthError> {
                // A factor that is closed for the directory sign-in is closed here too, not the other way
                // round.
                if r.wrong >= limit || (microsoft && r.wrong_microsoft >= limit) {
                    if !last_way_in {
                        return Err(Refusal::FactorBlocked.into());
                    }
                    if codes.next.is_none() {
                        return Err(Refusal::TwoCodesNeeded.into());
                    }
                }
                let refusal = match matching_step(&decode_secret(&r.secret)?, codes, now)? {
                    Some(step) if step - steps > r.last_step => {
                        r.last_step = step;
                        *r.count(microsoft) = 0;
                        return Ok(Verdict::Right);
                    }
                    Some(_) if codes.next.is_none() => Refusal::TotpReplayed,
                    _ => Refusal::BadTotp,
                };
                // Not an error of the closure: the count has to be saved.
                r.unseen = r.unseen.saturating_add(1);
                let count = r.count(microsoft);
                *count = count.saturating_add(1);
                Ok(Verdict::Wrong {
                    refusal,
                    wrong: *count,
                })
            },
        )?;
        match verdict {
            Some(Verdict::Right) => Ok(()),
            Some(Verdict::Wrong { refusal, wrong }) => {
                let factor = || factor_key.to_owned();
                if wrong == self.policy.alert_after.max(1) {
                    let (factor, count) = (factor(), wrong);
                    self.alerts.raise(Alert::WrongCodes { factor, count });
                }
                if wrong == limit {
                    let factor = factor();
                    self.alerts.raise(if microsoft {
                        Alert::MicrosoftCodesBlocked { factor }
                    } else if last_way_in {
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
                (r.wrong, r.wrong_microsoft) = (0, 0);
                Ok::<_, AuthError>(())
            },
        )?;
        Ok(done.is_some())
    }

    /// Wrong codes since the last call, for the person who has just signed in.
    pub(crate) fn take_wrong_codes(&self, factor_key: &str) -> Result<u32, AuthError> {
        let now = self.clock.now_ms();
        let count = update(
            &*self.store,
            Table::Totp,
            factor_key,
            now,
            |r: &mut Record| Ok::<_, AuthError>(std::mem::take(&mut r.unseen)),
        )?;
        Ok(count.unwrap_or(0))
    }

    /// Identity that enrolled the factor. None: no factor, or not known.
    pub(crate) fn enrolled_by(&self, factor_key: &str) -> Result<Option<String>, AuthError> {
        let now = self.clock.now_ms();
        let found: Option<Record> = load(&*self.store, Table::Totp, factor_key, now)?;
        Ok(found.and_then(|r| r.enrolled_by))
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
    /// replaces the one before. Refused while the record of the factor is damaged: whether there is one
    /// cannot be said, and it has to be taken out first.
    pub fn issue_enrol_code(&self, factor_key: &str) -> Result<Secret, AuthError> {
        self.is_enrolled(factor_key)?;
        let now = self.clock.now_ms();
        let code = code_to_type()?;
        let hash = sha256_hex(as_typed(code.expose()).as_bytes());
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

    /// Uses the code up if it is right. A wrong code leaves it: guessing 100 bits is hopeless, and
    /// burning it would let a stranger with a stolen password undo the administrator's work.
    pub fn redeem_enrol_code(&self, factor_key: &str, code: &str) -> Result<(), AuthError> {
        let now = self.clock.now_ms();
        // The second form: a code that the version before 0.2612 gave out is still good after the update.
        let forms = [
            sha256_hex(as_typed(code).as_bytes()),
            sha256_hex(code.trim().as_bytes()),
        ];
        let is_right = |h: &[u8]| {
            let [new, old] = forms.each_ref().map(|f| same(h, f.as_bytes()));
            new | old
        };
        let right = self
            .store
            .get(Table::EnrolCode, factor_key, now)?
            .is_some_and(|h| is_right(&h));
        if right
            && self
                .store
                .take(Table::EnrolCode, factor_key, now)?
                .is_some_and(|h| is_right(&h))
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
mod tests;
