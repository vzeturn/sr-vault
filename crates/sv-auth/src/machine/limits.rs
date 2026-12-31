//! How long a secret id lives and how often it signs in. Stored with the machine; a record without these
//! fields has no end and no limit.
use crate::crypto::same;
use crate::error::{AuthError, Refusal};
use serde::{Deserialize, Serialize};

/// Life of the secret id of a new machine when nobody says otherwise.
pub const DEFAULT_SECRET_DAYS: u32 = 90;
pub const MAX_SECRET_DAYS: u32 = 3650;
pub const MAX_OVERLAP_HOURS: u32 = 24;

const DAY_MS: i64 = 86_400_000;
const HOUR_MS: i64 = 3_600_000;

/// The secret id before the last one, for as long as the two work side by side.
#[derive(Clone, Serialize, Deserialize)]
struct OldSecret {
    hash: String,
    until: i64,
    uses: u32,
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub(super) struct SecretLimits {
    /// 0: no end date.
    pub days: u32,
    made_at: Option<i64>,
    pub expires_at: Option<i64>,
    /// 0: no limit.
    pub max_uses: u32,
    /// Sign-ins that were counted. Only counted while there is a limit.
    pub uses: u32,
    previous: Option<OldSecret>,
    /// The access key made with this secret id signs nothing more, until new credentials bring another key.
    pub key_ended: bool,
}

/// Which secret id was shown.
#[derive(Clone, Copy)]
pub(super) enum Shown {
    Current,
    Previous,
}

fn end(from: i64, days: u32) -> Option<i64> {
    (days > 0).then(|| from.saturating_add(i64::from(days) * DAY_MS))
}

pub(super) fn check_days(days: Option<u32>) -> Result<(), AuthError> {
    if days.is_some_and(|d| d > MAX_SECRET_DAYS) {
        return Err(AuthError::Config(
            "life of the secret id: 0 (no end) to 3650 days".into(),
        ));
    }
    Ok(())
}

impl SecretLimits {
    pub fn new(days: u32, max_uses: u32, now: i64) -> Self {
        Self {
            days,
            made_at: Some(now),
            expires_at: end(now, days),
            max_uses,
            uses: 0,
            previous: None,
            key_ended: false,
        }
    }

    /// A version before these fields would drop something that shuts somebody out.
    pub fn in_use(&self) -> bool {
        self.days > 0
            || self.expires_at.is_some()
            || self.max_uses > 0
            || self.previous.is_some()
            || self.key_ended
    }

    pub fn ended(&self, now: i64) -> bool {
        self.expires_at.is_some_and(|e| now >= e)
    }

    /// The end counts from the day the secret was made; for an older record, from now.
    pub fn set_days(&mut self, days: u32, now: i64) {
        if days != self.days {
            self.days = days;
            self.expires_at = end(self.made_at.unwrap_or(now), days);
        }
    }

    /// A new secret id replaces the old one at once.
    pub fn renew(&mut self, now: i64) {
        *self = Self::new(self.days, self.max_uses, now);
    }

    /// A new secret id beside the old one, which keeps its own end and count. Only one old one is kept, so with an
    /// overlap this waits until it has ended: its applications still use it. The access key goes on with the new
    /// secret id, but not without an overlap, and not when it had ended already.
    pub fn rotate(
        &mut self,
        old_hash: &str,
        overlap_hours: u32,
        now: i64,
    ) -> Result<(), AuthError> {
        if overlap_hours > 0 && self.previous_until().is_some_and(|until| now < until) {
            return Err(AuthError::Conflict(
                "The old secret id still works. Wait for its end, or end every old one now with an overlap of 0.",
            ));
        }
        let key_ended = self.key_ended || overlap_hours == 0 || self.ended(now);
        let overlap = now.saturating_add(i64::from(overlap_hours) * HOUR_MS);
        let until = self.expires_at.map_or(overlap, |e| e.min(overlap));
        let previous = (until > now).then(|| OldSecret {
            hash: old_hash.to_owned(),
            until,
            uses: self.uses,
        });
        self.renew(now);
        self.previous = previous;
        self.key_ended = key_ended;
        Ok(())
    }

    pub fn drop_previous(&mut self) {
        self.previous = None;
    }

    pub fn previous_until(&self) -> Option<i64> {
        self.previous.as_ref().map(|p| p.until)
    }

    pub fn shown(&self, given: &str, current: &str, now: i64) -> Option<Shown> {
        if same(given.as_bytes(), current.as_bytes()) {
            return Some(Shown::Current);
        }
        let old = self.previous.as_ref().filter(|p| now < p.until)?;
        same(given.as_bytes(), old.hash.as_bytes()).then_some(Shown::Previous)
    }

    /// One sign-in. The caller writes the record back with compare and swap, so two cannot share a use.
    pub fn consume(&mut self, shown: Shown, now: i64) -> Result<(), Refusal> {
        let max = self.max_uses;
        let uses = match shown {
            Shown::Current => {
                if self.ended(now) {
                    return Err(Refusal::SecretExpired);
                }
                &mut self.uses
            }
            Shown::Previous => &mut self.previous.as_mut().ok_or(Refusal::BadCredentials)?.uses,
        };
        if max > 0 {
            if *uses >= max {
                return Err(Refusal::SecretUsedUp);
            }
            *uses += 1;
        }
        Ok(())
    }
}
