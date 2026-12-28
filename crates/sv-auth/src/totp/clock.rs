//! What a wrong clock of the server does to the codes of a phone. Only the first setup of a vault asks for it, and only for
//! a secret that waits for its first code. For a factor in use nobody learns from an answer whether six digits belong to
//! another time: digits that fit a later time are the key of that time.
use super::{Record, SKEW, STEP_SECS, TotpService, build, decode_secret, is_at, is_code};
use crate::error::AuthError;
use crate::store::{Table, load, update};

/// A clock that is wrong by the hours between two time zones, in both directions, and a little more.
const FAR: i64 = 26 * 3600 / STEP_SECS;

impl TotpService {
    /// Seconds from the clock of the server to the time for which the first code of a new secret would be right, positive
    /// for a later one. None: it fits no time within 26 hours, or it fits now. The nearest one counts. It never looks at a
    /// factor in use.
    pub(crate) fn pending_off_by(
        &self,
        factor_key: &str,
        code: &str,
    ) -> Result<Option<i64>, AuthError> {
        let now = self.clock.now_ms();
        let Some(record) = load::<Record>(&*self.store, Table::TotpPending, factor_key, now)?
        else {
            return Ok(None);
        };
        if !is_code(code) {
            return Ok(None);
        }
        let totp = build(&decode_secret(&record.secret)?, "a", "b")?;
        let current = now.div_euclid(1000 * STEP_SECS);
        if (-SKEW..=SKEW).any(|d| is_at(&totp, current + d, code)) {
            return Ok(None);
        }
        let found = (SKEW + 1..=FAR)
            .flat_map(|d| [d, -d])
            .find(|d| is_at(&totp, current + d, code));
        Ok(found.map(|d| d * STEP_SECS))
    }

    /// After the clock was set. A code that was accepted by a clock too far ahead would refuse every code until that time
    /// comes, and the wrong codes that came from the wrong clock are nobody's guesses.
    pub(crate) fn clock_was_set(&self, factor_key: &str) -> Result<(), AuthError> {
        let now = self.clock.now_ms();
        let current = now.div_euclid(1000 * STEP_SECS);
        update(
            &*self.store,
            Table::Totp,
            factor_key,
            now,
            |r: &mut Record| {
                if r.last_step > current + SKEW {
                    r.last_step = current - SKEW - 1;
                }
                (r.wrong, r.wrong_microsoft) = (0, 0);
                Ok::<_, AuthError>(())
            },
        )?;
        Ok(())
    }
}
