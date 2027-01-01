//! Types that hold secret values: wiped on drop, no content in Debug, constant-time comparison.
use crate::{connstr, scrub};
use std::collections::BTreeMap;
use std::fmt;
use zeroize::Zeroizing;

pub const USERNAME: &str = "username";
pub const PASSWORD: &str = "password";
/// Second account of the alternating strategy.
pub const ALTERNATE_USERNAME: &str = "alternate_username";
/// A field whose name starts like this, in any case and with or without separators, must be a
/// connection string of a known form. Other fields are recognised by their content.
pub const CONNECTION_STRING_PREFIX: &str = "connection_string";
/// Fields that say where the account is.
const PLACE: [&str; 5] = ["host", "server", "port", "database", "instance"];

#[derive(Clone)]
pub struct Secret(Zeroizing<String>);

impl Secret {
    pub fn new(value: impl Into<String>) -> Self {
        Self(Zeroizing::new(value.into()))
    }
    /// The clear value. Never pass it to a log or an error.
    pub fn expose(&self) -> &str {
        &self.0
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}
impl PartialEq for Secret {
    fn eq(&self, other: &Self) -> bool {
        aws_lc_rs::constant_time::verify_slices_are_equal(self.0.as_bytes(), other.0.as_bytes())
            .is_ok()
    }
}
impl Eq for Secret {}
impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(***)")
    }
}

/// One account name with its password.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Login {
    pub username: String,
    pub password: Secret,
}
impl Login {
    pub fn new(username: impl Into<String>, password: Secret) -> Self {
        Self {
            username: username.into(),
            password,
        }
    }
}

/// The fields of one secret version.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct SecretFields(BTreeMap<String, Secret>);

impl fmt::Debug for SecretFields {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_set().entries(self.0.keys()).finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FieldError {
    #[error("the secret has no user name")]
    NoUsername,
    #[error("the secret has no password")]
    NoPassword,
    #[error("field {0}: {1}")]
    ConnectionString(String, connstr::ConnError),
    #[error("field {0} names another user or password than the secret")]
    Mismatch(String),
    #[error(
        "field {0} still holds the old password after the change; use a known form or remove it"
    )]
    OldPasswordLeft(String),
}

/// A field that is a connection string with a password in it.
struct ConnField<'a> {
    name: &'a str,
    value: &'a Secret,
    username: Option<String>,
    password: Secret,
    /// The name says that it is one.
    named: bool,
}

impl SecretFields {
    pub fn new() -> Self {
        Self::default()
    }
    #[must_use]
    pub fn with(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.insert(name, Secret::new(value));
        self
    }
    pub fn insert(&mut self, name: impl Into<String>, value: Secret) {
        self.0.insert(name.into(), value);
    }
    pub fn get(&self, name: &str) -> Option<&Secret> {
        self.0.get(name)
    }
    pub fn iter(&self) -> impl Iterator<Item = (&str, &Secret)> {
        self.0.iter().map(|(k, v)| (k.as_str(), v))
    }
    /// The fields of this name in any case.
    fn named(&self, name: &'static str) -> impl Iterator<Item = (&str, &Secret)> {
        self.iter()
            .filter(move |(k, _)| k.eq_ignore_ascii_case(name))
    }
    /// The one value of a name. Two fields that differ only in case must agree.
    fn single(&self, name: &'static str) -> Result<Option<&Secret>, FieldError> {
        let mut found = None;
        for (key, value) in self.named(name) {
            match found {
                Some(f) if f != value => return Err(FieldError::Mismatch(key.to_owned())),
                _ => found = Some(value),
            }
        }
        Ok(found)
    }
    pub fn alternate_username(&self) -> Option<&str> {
        self.named(ALTERNATE_USERNAME)
            .map(|(_, v)| v.expose())
            .find(|v| !v.is_empty())
    }

    /// User and password. Connection strings must agree with the single fields: rotating a
    /// password while a string points to another account would break the application.
    pub fn login(&self) -> Result<Login, FieldError> {
        let mut user = self.single(USERNAME)?.map(|v| v.expose().to_owned());
        let mut password = self.single(PASSWORD)?.cloned();
        let strings = self.connection_strings()?;
        let alone = password.is_none() && !strings.iter().any(|s| s.named);
        for s in strings.iter().filter(|s| s.named || alone) {
            match &password {
                Some(p) if *p != s.password => {
                    return Err(FieldError::Mismatch(s.name.to_owned()));
                }
                Some(_) => {}
                None => password = Some(s.password.clone()),
            }
            match (&user, &s.username) {
                (Some(u), Some(f)) if u != f => {
                    return Err(FieldError::Mismatch(s.name.to_owned()));
                }
                (None, Some(f)) => user = Some(f.clone()),
                _ => {}
            }
        }
        let username = user
            .filter(|u| !u.is_empty())
            .ok_or(FieldError::NoUsername)?;
        let password = password
            .filter(|p| !p.is_empty())
            .ok_or(FieldError::NoPassword)?;
        Ok(Login { username, password })
    }

    /// The same secret for another login. Connection strings are rebuilt and read back, and no
    /// field may hold the old password afterwards, plain or encoded.
    pub fn with_login(&self, login: &Login) -> Result<Self, FieldError> {
        let old = self.login()?;
        let mut out = self.clone();
        for (name, _) in self.named(USERNAME) {
            out.insert(name, Secret::new(login.username.clone()));
        }
        let strings: Vec<_> = self
            .connection_strings()?
            .into_iter()
            .filter(|s| {
                // A string of another account stays as it is.
                let same_user = s.username.as_ref().is_none_or(|u| *u == old.username);
                s.named || same_user && s.password == old.password
            })
            .collect();
        for (name, _) in self.named(PASSWORD) {
            out.insert(name, login.password.clone());
        }
        if strings.is_empty() && self.named(PASSWORD).next().is_none() {
            out.insert(PASSWORD, login.password.clone());
        }
        if self.alternate_username() == Some(login.username.as_str()) {
            for (name, _) in self.named(ALTERNATE_USERNAME) {
                out.insert(name, Secret::new(old.username.clone()));
            }
        }
        for s in &strings {
            let wrong = |e| FieldError::ConnectionString(s.name.to_owned(), e);
            let new = connstr::rebuild(s.value.expose(), &login.username, &login.password)
                .map_err(wrong)?;
            let read = connstr::parse(new.expose()).map_err(wrong)?;
            if read.password.as_ref() != Some(&login.password)
                || read.username.is_some_and(|u| u != login.username)
            {
                return Err(FieldError::Mismatch(s.name.to_owned()));
            }
            out.insert(s.name, new);
        }
        if out.login()? != *login {
            return Err(FieldError::Mismatch(PASSWORD.to_owned()));
        }
        if old.password != login.password {
            let rebuilt: Vec<_> = strings.iter().map(|s| s.name).collect();
            out.no_old_password(&old.password, &rebuilt)?;
        }
        Ok(out)
    }

    fn no_old_password(&self, old: &Secret, rebuilt: &[&str]) -> Result<(), FieldError> {
        for (name, value) in self.iter() {
            let is = |names: &[&str]| names.iter().any(|n| name.eq_ignore_ascii_case(n));
            // A weak password can be the same word as a user or host name.
            let place = is(&PLACE) && !value.expose().contains(['=', '@']);
            if is(&[USERNAME, ALTERNATE_USERNAME, PASSWORD]) || place {
                continue;
            }
            let rest = rebuilt
                .contains(&name)
                .then(|| connstr::rest(value.expose()).ok())
                .flatten();
            if scrub::holds(rest.as_ref().unwrap_or(value).expose(), old) {
                return Err(FieldError::OldPasswordLeft(name.to_owned()));
            }
        }
        Ok(())
    }

    fn connection_strings(&self) -> Result<Vec<ConnField<'_>>, FieldError> {
        let plain = |name: &str| {
            [USERNAME, PASSWORD, ALTERNATE_USERNAME]
                .iter()
                .any(|n| name.eq_ignore_ascii_case(n))
        };
        let fold = |name: &str| {
            let signs = name.chars().filter(|c| c.is_alphanumeric());
            signs.collect::<String>().to_ascii_lowercase()
        };
        let mut out = Vec::new();
        for (name, value) in self.iter().filter(|(k, _)| !plain(k)) {
            let named = fold(name).starts_with(&fold(CONNECTION_STRING_PREFIX));
            let parts = match connstr::parse(value.expose()) {
                Ok(parts) => parts,
                Err(e) if named => return Err(FieldError::ConnectionString(name.to_owned(), e)),
                Err(_) => continue,
            };
            // Without a password there is nothing to rebuild.
            if let Some(password) = parts.password {
                out.push(ConnField {
                    name,
                    value,
                    username: parts.username,
                    password,
                    named,
                });
            }
        }
        Ok(out)
    }

    /// Values that must never appear in a text.
    pub fn sensitive(&self) -> impl Iterator<Item = &Secret> {
        self.iter()
            .filter(|(k, _)| {
                ![USERNAME, ALTERNATE_USERNAME]
                    .iter()
                    .chain(&PLACE)
                    .any(|n| k.eq_ignore_ascii_case(n))
            })
            .map(|(_, v)| v)
    }
}
