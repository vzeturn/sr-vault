//! The two rules that an owner can switch on: sign-in only through the identity provider, and a second
//! factor that is seen in the signed answer of that provider.
use super::{Holder, SignIn};
use crate::error::{AuthError, Refusal};
use crate::oidc::Administrators;
use crate::principal::Principal;
use std::sync::Arc;
use sv_types::AuthMethod;

pub(crate) const SAML_METHODS_ATTRIBUTE: &str =
    "http://schemas.microsoft.com/claims/authnmethodsreferences";
pub(crate) const SAML_MULTIPLE: &str = "http://schemas.microsoft.com/claims/multipleauthn";
pub(crate) const REFEDS_MFA: &str = "https://refeds.org/profile/mfa";
const MAX_VALUES: usize = 32;
const MAX_VALUE: usize = 256;

/// The values of one claim. A value that is no text or too long, or too many values, and there is none.
pub(crate) fn bounded<'a>(values: impl Iterator<Item = Option<&'a str>>) -> Vec<String> {
    let mut all = Vec::new();
    for value in values {
        match value {
            Some(v) if all.len() < MAX_VALUES && v.len() <= MAX_VALUE => all.push(v.to_owned()),
            _ => return Vec::new(),
        }
    }
    all
}

/// What is switched on. Default: nothing.
#[derive(Clone, Default)]
pub struct SignInPolicy {
    pub only_provider: Option<OnlyProvider>,
    pub proved: Option<Proved>,
}

#[derive(Clone)]
pub struct OnlyProvider {
    /// When it was switched on. A session that was kept at that switch stays, see [`crate::session::Sessions::keep`].
    pub since: i64,
    /// Who holds the Owner role: the local accounts of owners keep the password, they are for emergencies.
    pub owners: Arc<dyn Administrators>,
}

#[derive(Debug, Clone, Default)]
pub struct Proved {
    /// Values of `acr` or `acrs` of a Microsoft token that count.
    pub classes: Vec<String>,
}

/// What the signed answer of the provider says about how the person signed in. Default: no proof.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Evidence {
    /// The provider names a second factor.
    pub multi_factor: bool,
    /// Values of `acr` and `acrs`. They count only if the owner named them.
    pub classes: Vec<String>,
}

impl SignInPolicy {
    /// False for a way in with a password that is not for emergencies, while only the provider counts.
    pub(crate) fn admits(&self, who: &Principal) -> bool {
        let Some(only) = &self.only_provider else {
            return true;
        };
        match who.method {
            AuthMethod::Ldap => false,
            AuthMethod::BreakGlass => only.owners.is_owner(who),
            _ => true,
        }
    }

    pub(crate) fn since(&self) -> Option<i64> {
        self.only_provider.as_ref().map(|only| only.since)
    }
}

impl SignIn {
    /// Called only after the password was found right, so the answer tells nothing to somebody who
    /// guesses.
    pub(super) fn password_allowed(&self, who: &Principal) -> Result<(), AuthError> {
        match self.parts.policy.admits(who) {
            true => Ok(()),
            false => Err(Refusal::PasswordSignInOff.into()),
        }
    }

    /// The account behind a right password, if the rules let it sign in with one.
    pub(super) fn by_password(&self, mut holder: Holder) -> Result<Holder, AuthError> {
        holder.principal.person = self.person_now(&holder.principal)?;
        self.password_allowed(&holder.principal)?;
        Ok(holder)
    }

    /// True: a sign-in through the provider has to be followed by the code of the vault's own app.
    pub(super) fn lacks_proof(&self, seen: &Evidence) -> bool {
        self.parts.policy.proved.as_ref().is_some_and(|asked| {
            !seen.multi_factor && !seen.classes.iter().any(|c| asked.classes.contains(c))
        })
    }
}
