//! Ways that exist only while a vault is set up for the first time (ADR 0006). The server decides when that is.
use super::EnrolStart;
use super::SignIn;
use crate::alert::Alert;
use crate::error::{AuthError, Refusal};
use crate::ticket::{Holder, Purpose};

impl SignIn {
    fn holder_of(&self, ticket: &str, of: &[Purpose]) -> Result<(Holder, Purpose), AuthError> {
        for purpose in of {
            if let Ok(holder) = self.parts.tickets.peek(ticket, *purpose) {
                return Ok((holder, *purpose));
            }
        }
        Err(Refusal::TicketInvalid.into())
    }

    /// The identity that gave its password for this ticket. Counts no try, so it decides nothing alone.
    pub fn ticket_of(&self, ticket: &str) -> Result<String, AuthError> {
        let all = [Purpose::Totp, Purpose::EnrolProof, Purpose::EnrolConfirm];
        Ok(self.holder_of(ticket, &all)?.0.principal.id)
    }

    /// Begins an enrolment after the server has checked a proof of its own, the setup code. A second factor that is there
    /// already ends, with its sessions. The ticket is used up.
    pub fn enrol_proven(&self, ticket: &str) -> Result<EnrolStart, AuthError> {
        let (_, purpose) = self.holder_of(ticket, &[Purpose::EnrolProof, Purpose::Totp])?;
        let holder = self.parts.tickets.redeem(ticket, purpose)?;
        self.reset_factor(&holder.principal.id)?;
        self.enrol(&holder)
    }

    /// Seconds from the clock of the server to the time for which the first digits of an enrolment would be right, positive
    /// for a later one. None: there is no such time within 26 hours. Never opens anything.
    ///
    /// Only the ticket of an enrolment that has begun counts: who holds it has just been shown the secret, so the answer
    /// tells nothing new. For the ticket of a password it would be a way to look for the digits of a later time.
    pub fn enrolment_off_by(&self, ticket: &str, code: &str) -> Result<Option<i64>, AuthError> {
        let Ok((holder, _)) = self.holder_of(ticket, &[Purpose::EnrolConfirm]) else {
            return Ok(None);
        };
        let key = holder.principal.factor_key();
        self.parts.totp.pending_off_by(key, code)
    }

    /// Call after the clock of the server was set, for each person who may sign in again.
    pub fn clock_was_set(&self, identity: &str) -> Result<(), AuthError> {
        self.parts.totp.clock_was_set(&self.factor_of(identity)?)
    }

    /// The console gives this owner a new password and a new enrolment code.
    pub fn owner_was_reset(&self, account: &str) {
        self.parts.alerts.raise(Alert::OwnerReset {
            account: account.to_owned(),
        });
    }
}
