//! Second half of giving out shares, and the way back from a state that cannot be proven.
use crate::{
    error::{Error, Result},
    model::*,
    vault::Vault,
};
use sv_types::*;

const LATER: Error = Error::Conflict("not built yet");

impl Vault {
    /// Gives back one of the new shares, after `init` or `rekey_shares`. When enough of them came back in
    /// one session (`Context::session_id`) the new set counts: after `init` secrets can be stored; after
    /// `rekey_shares` the old set ends and the root key is replaced in the same call, so that old shares
    /// with an old backup open only that backup. Give `auto` when automatic unseal is on, otherwise it is
    /// switched off. Owner or system.
    pub fn confirm_share(
        &self,
        _ctx: &Context,
        _share: &str,
        _auto: Option<&dyn AutoUnseal>,
    ) -> Result<SealStatus> {
        Err(LATER)
    }

    /// Takes the stored state as it is, after `SealStatus::recovery` or a wrong clock. Console only
    /// (`Context::system`), with enough recovery shares. Look at grants and protection afterwards.
    pub fn accept_state(&self, _ctx: &Context, _shares: &[&str]) -> Result<SealStatus> {
        Err(LATER)
    }

    /// Asks a second person for less protection: switching off "needs approval" or "needs reason", a lower
    /// sensitivity, or moving a protected secret to another folder. Needs `manage` and a reason. After the
    /// approval `update_secret` with the same change works once.
    pub fn request_protection_change(
        &self,
        _ctx: &Context,
        _secret_id: &str,
        _change: &ProtectionChange,
        _reason: &str,
    ) -> Result<ApprovalRecord> {
        Err(LATER)
    }

    /// Break-glass for an installation with one person: the same change with recovery shares instead of a
    /// second person. Console only (`Context::system`), recorded.
    pub fn change_protection_with_shares(
        &self,
        _ctx: &Context,
        _secret_id: &str,
        _change: &ProtectionChange,
        _reason: &str,
        _shares: &[&str],
    ) -> Result<Secret> {
        Err(LATER)
    }

    /// The time that decides about end dates: it never goes below the newest time seen.
    pub fn now(&self) -> TimeMs {
        self.shared.now()
    }
}
