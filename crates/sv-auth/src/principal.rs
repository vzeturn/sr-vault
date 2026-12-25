//! Who signed in.
use serde::{Deserialize, Serialize};
use sv_types::{AuthMethod, SubjectKind};

/// The result of a complete sign-in. Holds no secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Principal {
    /// Identity with its source in front, never reused for somebody else:
    /// `saml:ISSUER|OBJECT-ID`, `ldap:DIRECTORY|OBJECTGUID`, `local:ACCOUNT-ID`, `machine:ID`.
    pub id: String,
    /// The person behind the identity. Equal to `id` until the identity is linked to another one, see
    /// [`crate::person::People`]. Compare this or `id`, never `login`.
    pub person: String,
    pub method: AuthMethod,
    /// ASCII account name in lower case. For the screen and the audit only: names can be changed and
    /// given to somebody else, so nothing is decided with it.
    pub login: String,
    pub display: String,
    /// SAML group or role values, or lower-case LDAP group DNs, depending on `method`.
    pub groups: Vec<String>,
}

impl Principal {
    /// An identity without a link.
    #[must_use]
    pub fn new(
        id: String,
        method: AuthMethod,
        login: String,
        display: String,
        groups: Vec<String>,
    ) -> Self {
        Self {
            person: id.clone(),
            id,
            method,
            login,
            display,
            groups,
        }
    }

    /// Under which the second factor is kept: the person. A break-glass account always has a factor of
    /// its own, so nothing that happens to a linked account can close the last way in.
    #[must_use]
    pub fn factor_key(&self) -> &str {
        match self.method {
            AuthMethod::BreakGlass => &self.id,
            _ => &self.person,
        }
    }

    /// `key` is the identity, the person or the factor key of this principal.
    pub(crate) fn answers_to(&self, key: &str) -> bool {
        self.id == key || self.person == key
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

/// Lower-case login. Only printable ASCII without spaces: other scripts have letters that look like, or
/// fold to, the ones of somebody else.
pub(crate) fn login_of(text: &str) -> Option<String> {
    let ok = (1..=512).contains(&text.len()) && text.bytes().all(|b| b.is_ascii_graphic());
    ok.then(|| text.to_ascii_lowercase())
}
