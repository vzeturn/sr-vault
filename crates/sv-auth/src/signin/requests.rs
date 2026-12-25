//! Links that an administrator has to confirm, because the name at Microsoft is not the one in the directory.
use super::SignIn;
use crate::alert::Alert;
use crate::error::{AuthError, Refusal};
use crate::oidc::LinkRequest;
use crate::person::PersonMatch;
use crate::totp::Codes;
use std::net::IpAddr;

impl SignIn {
    /// Every link that waits. For administrators. Show both names and both identities.
    pub fn oidc_link_requests(&self, admin_token: &str) -> Result<Vec<LinkRequest>, AuthError> {
        self.administrator(admin_token, true)?;
        self.oidc_service()?.requests.list()
    }

    /// Makes the link that waits for exactly this pair: `microsoft` and `account` are the identities of
    /// [`LinkRequest`]. The administrator must be proved to be another person than the one of the directory
    /// account, as for an approval, so a break-glass account cannot do it, and gives a TOTP code of the
    /// vault in this very call.
    pub async fn oidc_confirm_link<'a>(
        &self,
        admin_token: &str,
        codes: impl Into<Codes<'a>>,
        microsoft: &str,
        account: &str,
        ip: IpAddr,
    ) -> Result<(), AuthError> {
        let codes = codes.into();
        let oidc = self.oidc()?;
        let admin = self.administrator(admin_token, true)?;
        let (people, by) = (&self.parts.people, &admin.principal.id);
        if let Some(why) = people.same_or_unlinked_person(by, account)?.refusal() {
            return Err(why.into());
        }
        if people.same_or_unlinked_person(by, microsoft)? == PersonMatch::Same {
            return Err(Refusal::ApproverIsRequester.into());
        }
        self.still_administrator(&admin).await?;
        let unknown = || AuthError::from(Refusal::LinkRequestUnknown);
        oidc.requests.get(microsoft, account)?.ok_or_else(unknown)?;
        // While the directory is silent the request waits on.
        let directory = self.parts.directory.as_ref();
        let directory = directory.ok_or(AuthError::Unavailable("directory_off"))?;
        if directory.look_up(account).await?.id != account {
            return Err(AuthError::Internal("directory answer"));
        }
        self.code_in_call(admin_token, &admin, codes, ip)?;
        let request = oidc.requests.take(microsoft, account)?;
        let request = request.ok_or_else(unknown)?;
        // What was good when the person asked must be good still.
        let good = || -> Result<bool, AuthError> {
            Ok(self.still_backed(&request.microsoft)?
                && people.person_of(account)? == account
                && self.parts.totp.is_enrolled(account)?)
        };
        if !good()? {
            return Err(unknown());
        }
        let is_new = self.link_proved(microsoft, account, by)?;
        if !good()? {
            if is_new {
                self.undo_link(microsoft)?;
            }
            return Err(unknown());
        }
        Ok(())
    }

    /// Refuses it. The person can ask again. False: no such request.
    pub fn oidc_refuse_link(
        &self,
        admin_token: &str,
        microsoft: &str,
        account: &str,
    ) -> Result<bool, AuthError> {
        let admin = self.administrator(admin_token, true)?;
        let requests = &self.oidc_service()?.requests;
        if requests.take(microsoft, account)?.is_none() {
            return Ok(false);
        }
        self.parts.alerts.raise(Alert::LinkRefused {
            identity: microsoft.to_owned(),
            person: account.to_owned(),
            by: admin.principal.id,
        });
        Ok(true)
    }
}
