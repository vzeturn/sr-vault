//! Who signed in.
use serde::{Deserialize, Serialize};
use sv_types::{AuthMethod, SubjectKind};

/// What a Microsoft sign-in adds to a principal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MicrosoftSignIn {
    /// Fingerprint of the signing key that this sign-in rests on.
    pub key: String,
    /// Tenant and client of the app registration. Empty in records from before this field.
    #[serde(default)]
    pub registration: String,
    /// Name at Microsoft ("preferred_username"), ASCII in lower case. Its owner may be able to change it,
    /// so it proves nothing. None: missing, or not a plain ASCII name.
    #[serde(default)]
    pub name: Option<String>,
    /// App roles of the token. They belong to the shared app registration, not to the directory.
    pub app_roles: Vec<String>,
}

/// The result of a complete sign-in. Holds no secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Principal {
    /// Identity with its source in front, never reused for somebody else:
    /// `saml:ISSUER|OBJECT-ID`, `oidc:TENANT|OBJECT-ID`,
    /// `ldap:DIRECTORY|OBJECTGUID`, `local:ACCOUNT-ID`, `machine:ID`.
    pub id: String,
    /// The person behind the identity. Equal to `id` until the identity is linked to another one, see
    /// [`crate::person::People`]. Compare this or `id`, never `login`.
    pub person: String,
    pub method: AuthMethod,
    /// ASCII account name in lower case. For the screen and the audit only: names can be changed and
    /// given to somebody else, so nothing is decided with it.
    pub login: String,
    pub display: String,
    /// Mail address in the directory, ASCII in lower case. Only to be compared with the name at Microsoft
    /// before a link, and for the screen.
    #[serde(default)]
    pub mail: Option<String>,
    /// SAML group or role values, or lower-case LDAP group DNs, see [`Self::group_kind`].
    pub groups: Vec<String>,
    /// Some: signed in at Microsoft through OpenID Connect. `method` is then [`AuthMethod::Saml`], which
    /// stands for single sign-on of both kinds.
    #[serde(default)]
    pub microsoft: Option<MicrosoftSignIn>,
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
            mail: None,
            groups,
            microsoft: None,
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

    /// `key` is the identity, the person or the factor key of this principal, or the fingerprint of the
    /// signing key that its sign-in rests on.
    pub(crate) fn answers_to(&self, key: &str) -> bool {
        self.id == key
            || self.person == key
            || self.microsoft.as_ref().is_some_and(|m| m.key == key)
    }

    /// Kind of subject that `groups` are matched against in a grant.
    #[must_use]
    pub fn group_kind(&self) -> Option<SubjectKind> {
        match self.method {
            // The groups come from the directory, never from the token.
            _ if self.microsoft.is_some() => Some(SubjectKind::LdapGroup),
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
