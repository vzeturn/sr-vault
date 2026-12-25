//! Who signed in.
use serde::{Deserialize, Serialize};
use sv_types::{AuthMethod, SubjectKind};

/// The result of a complete sign-in. Holds no secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Principal {
    /// Stable id with its source in front: "saml:...", "ldap:...", "local:...", "machine:...".
    pub id: String,
    pub method: AuthMethod,
    /// Lower-case account name (UPN for SAML and LDAP). The same person has the same login on both ways
    /// in, so compare this, not `id`, where a second person is required.
    pub login: String,
    pub display: String,
    /// SAML group or role values, or lower-case LDAP group DNs, depending on `method`.
    pub groups: Vec<String>,
}

impl Principal {
    /// Name under which the second factor is kept. Directory and SAML share it; local accounts are apart,
    /// so a local account with the name of a directory account cannot use or replace its TOTP.
    #[must_use]
    pub fn factor_key(&self) -> String {
        match self.method {
            AuthMethod::BreakGlass => format!("local/{}", self.login),
            AuthMethod::Saml | AuthMethod::Ldap => format!("directory/{}", self.login),
            _ => format!("other/{}", self.id),
        }
    }

    /// Kind of subject that `groups` are matched against in a grant.
    #[must_use]
    pub fn group_kind(&self) -> Option<SubjectKind> {
        match self.method {
            AuthMethod::Saml => Some(SubjectKind::SamlGroup),
            AuthMethod::Ldap => Some(SubjectKind::LdapGroup),
            _ => None,
        }
    }
}
