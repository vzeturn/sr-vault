//! What a rotation driver does, and the types it works with.
use crate::password::PasswordRules;
use crate::secret::{Login, Secret};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::time::Duration;
use sv_types::{
    DiscoveredAccount, RotationPrecheck, RotationProblem, RotationTarget, Severity, TimeMs,
};

/// More servers for the same account, for example the replicas of an availability group:
/// "sql2:1433, sql3:1433, [2001:db8::1]:1433". The port may be left out.
pub const OPT_INSTANCES: &str = "instances";

/// One server. A rotation target with several instances becomes several of these.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    /// "host:port", the key of the state per instance.
    pub instance: String,
    pub host: String,
    pub port: u16,
    pub options: BTreeMap<String, String>,
    /// The server may be on this machine: only tests set it. See `tls::leads_back`.
    pub local: bool,
}

impl Target {
    /// All instances of a target, without doubles, the target's own host first.
    pub fn instances(target: &RotationTarget) -> Result<Vec<Self>, DriverError> {
        let mut options = target.options.clone();
        let more = options.remove(OPT_INSTANCES).unwrap_or_default();
        let mut out = vec![Self::one(&target.host, target.port, &options)?];
        for item in more.split([',', '\n']).map(str::trim) {
            if item.is_empty() {
                continue;
            }
            let (host, port) = split_host(item, target.port)?;
            let next = Self::one(host, port, &options)?;
            if !out.iter().any(|t| t.instance == next.instance) {
                out.push(next);
            }
        }
        crate::tls::check_pins(&out)?;
        Ok(out)
    }

    pub fn one(
        host: &str,
        port: u16,
        options: &BTreeMap<String, String>,
    ) -> Result<Self, DriverError> {
        let host = host
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_ascii_lowercase();
        let good = !host.is_empty()
            && host.len() <= 253
            && host
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "-._:".contains(c));
        if !good || port == 0 {
            return Err(DriverError::config("the host name or port is not valid"));
        }
        let instance = if host.contains(':') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        };
        Ok(Self {
            instance,
            host,
            port,
            options: options.clone(),
            local: false,
        })
    }

    pub fn option(&self, name: &str) -> Option<&str> {
        self.options
            .get(name)
            .map(|v| v.trim())
            .filter(|v| !v.is_empty())
    }

    /// Only "true" and "false" are understood. Anything else is an error, not a guess.
    pub fn flag(&self, name: &str) -> Result<bool, DriverError> {
        match self.option(name) {
            None | Some("false") => Ok(false),
            Some("true") => Ok(true),
            Some(_) => Err(DriverError::config(format!(
                "option {name} must be true or false"
            ))),
        }
    }

    /// A misspelt option must not silently switch off a protection.
    pub fn only_options(&self, known: &[&str]) -> Result<(), DriverError> {
        match self
            .options
            .keys()
            .find(|k| !known.contains(&k.as_str()) && k.as_str() != OPT_INSTANCES)
        {
            Some(k) => Err(DriverError::config(format!("option {k} is not known"))),
            None => Ok(()),
        }
    }
}

fn split_host(item: &str, default_port: u16) -> Result<(&str, u16), DriverError> {
    let bad = || DriverError::config("option instances has an entry that is not host:port");
    let (host, port) = if let Some(rest) = item.strip_prefix('[') {
        let (host, tail) = rest.split_once(']').ok_or_else(bad)?;
        (host, tail.strip_prefix(':'))
    } else {
        match item.rsplit_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (item, None),
        }
    };
    let port = match port {
        Some(p) => p.parse().map_err(|_| bad())?,
        None => default_port,
    };
    Ok((host, port))
}

/// Accounts of this installation that no driver may change, together with `NEVER_ROTATED`.
#[derive(Debug, Clone, Default)]
pub struct DenyList(Vec<String>);

impl DenyList {
    /// For settings: refuses an entry that would protect nothing, instead of dropping it.
    pub fn checked<I: IntoIterator<Item = S>, S: AsRef<str>>(
        names: I,
    ) -> Result<Self, DriverError> {
        let mut out = Vec::new();
        for name in names {
            let name = name.as_ref();
            if name.trim().is_empty() {
                continue;
            }
            let folded = Self::fold(name);
            if folded.is_empty() || folded.contains(['*', '%', '?']) {
                return Err(DriverError::config(
                    "an entry of the deny list is not an account name; patterns are not known",
                ));
            }
            out.push(folded);
        }
        Ok(Self(out))
    }
    /// Every usual way to write a name protects the account: [name], "name", DOMAIN\name,
    /// name@domain, 'name'@'host', any case.
    pub fn new<I: IntoIterator<Item = S>, S: AsRef<str>>(names: I) -> Self {
        Self(
            names
                .into_iter()
                .map(|n| Self::fold(n.as_ref()))
                .filter(|n| !n.is_empty())
                .collect(),
        )
    }
    /// The account name without domain, host part, case, blanks, quotes, brackets and invisible signs.
    pub fn fold(name: &str) -> String {
        let clean: String = name.chars().filter(|c| !is_invisible(*c)).collect();
        let name = clean.rsplit_once('\\').map_or(clean.as_str(), |(_, n)| n);
        let name = match name.split_once('@') {
            Some((head, _)) if !head.trim().is_empty() => head,
            _ => name,
        };
        name.chars()
            .filter(|c| !c.is_whitespace() && !"[]\"'`".contains(*c))
            .collect::<String>()
            .to_lowercase()
    }
    pub fn denies(&self, account: &str) -> bool {
        let name = Self::fold(account);
        sv_types::NEVER_ROTATED.contains(&name.as_str())
            || name.starts_with(sv_types::NEVER_ROTATED_START)
            || self.0.contains(&name)
    }
    pub fn check(&self, account: &str) -> Result<(), DriverError> {
        if self.denies(account) {
            return Err(DriverError::refused(
                "denied_account",
                "this account is on the deny list of the installation and is never changed",
            ));
        }
        Ok(())
    }
}

/// Signs that nobody sees: control signs, zero-width signs, marks for the text direction.
pub(crate) fn is_invisible(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{ad}' | '\u{34f}' | '\u{61c}' | '\u{180e}' | '\u{200b}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}')
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Certainty {
    /// The target did not take the change.
    NotApplied,
    /// The change was sent and its result is not known.
    Unknown,
}

/// The message never holds a secret value: drivers clean it, the engine cleans it again.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{message}")]
pub struct DriverError {
    pub certainty: Certainty,
    pub code: &'static str,
    pub message: String,
}
impl DriverError {
    pub fn refused(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            certainty: Certainty::NotApplied,
            code,
            message: message.into(),
        }
    }
    pub fn unknown(message: impl Into<String>) -> Self {
        Self {
            certainty: Certainty::Unknown,
            code: "no_answer",
            message: message.into(),
        }
    }
    pub fn config(message: impl Into<String>) -> Self {
        Self::refused("config", message)
    }
    pub fn unreachable(message: impl Into<String>) -> Self {
        Self::refused("unreachable", message)
    }
    /// Another try with the same value can work later.
    pub fn is_temporary(&self) -> bool {
        self.certainty == Certainty::Unknown || self.code == "unreachable"
    }
}

/// Result of a real login.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TestOutcome {
    Accepted,
    /// The password is wrong.
    Rejected,
    /// The target knows the account and does not let it in: disabled, locked, expired,
    /// or its database is not available. Says nothing about the password.
    Blocked(String),
    /// No answer that decides anything.
    Unreachable(String),
}

/// Who makes the change.
#[derive(Debug, Clone, Copy)]
pub enum Access<'a> {
    /// The account itself, with a password that works now.
    Own(&'a Login),
    /// A separate rotation account.
    Admin(&'a Login),
}
impl<'a> Access<'a> {
    pub fn login(&self) -> &'a Login {
        match self {
            Self::Own(l) | Self::Admin(l) => l,
        }
    }
    pub fn is_own(&self) -> bool {
        matches!(self, Self::Own(_))
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Change<'a> {
    pub access: Access<'a>,
    pub account: &'a str,
    pub new: &'a Secret,
    /// The same only for a repeat of the same change, new for every other one.
    pub change_id: &'a str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Capabilities {
    /// The account can change its own password.
    pub own_change: bool,
    /// A rotation account can change it.
    pub admin_change: bool,
    /// Can list accounts.
    pub discovery: bool,
    /// Several instances with one state each.
    pub multi_instance: bool,
    pub rules: PasswordRules,
    /// Starts of the versions this project tests itself. Empty: the target tells no version.
    pub tested: &'static [&'static str],
    /// `describe` with `Access::Own` signs in with the password of the account.
    pub describe_signs_in: bool,
    /// The target may accept the former password for some time after a change.
    pub old_password_lingers: bool,
}

/// What a target shows before anybody signs in. An administrator compares the fingerprint with
/// the one on the target itself before it is saved.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Presented {
    pub instance: String,
    /// As `tls_fingerprint_sha256` or `host_key_sha256` takes it.
    pub fingerprint: String,
    /// When the target tells it before a sign-in. Nothing protects this text on its way.
    pub version: Option<String>,
    /// None for an SSH host key, and for a certificate that cannot be read.
    pub certificate: Option<CertificateInfo>,
}

/// Texts come from the target; they are cleaned and cut.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertificateInfo {
    pub subject: String,
    pub issuer: String,
    pub names: Vec<String>,
    pub valid_from: TimeMs,
    pub valid_until: TimeMs,
    pub self_signed: bool,
}

#[async_trait]
pub trait Driver: Send + Sync {
    fn capabilities(&self) -> Capabilities;
    /// Checks the options without network. Trust in the target must be configured here.
    fn check_target(&self, target: &Target) -> Result<(), DriverError>;
    /// Names one account on one instance: two spellings that the target takes for the same account
    /// give the same key, two accounts never do. Only one secret may own a key.
    fn account_key(&self, target: &Target, account: &str) -> String {
        format!("{}/{account}", target.instance)
    }
    /// Read-only check before a rotation.
    async fn describe(
        &self,
        target: &Target,
        access: Access<'_>,
        account: &str,
    ) -> RotationPrecheck;
    /// Changes the password. Refuses accounts on the deny list itself.
    async fn set(&self, target: &Target, change: Change<'_>) -> Result<(), DriverError>;
    /// A new login with this password. Changes nothing.
    async fn test(&self, target: &Target, login: &Login) -> TestOutcome;
    /// What the target shows as its identity (certificate or host key). Needs no trust in the
    /// options; no account name and no password is sent.
    async fn probe(&self, _target: &Target) -> Result<Presented, DriverError> {
        Err(DriverError::refused(
            "not_supported",
            "this driver has no fingerprint to show",
        ))
    }
    async fn fingerprint(&self, target: &Target) -> Result<String, DriverError> {
        self.probe(target).await.map(|p| p.fingerprint)
    }
    /// The clock of the target, when it tells the time. Read-only, one sign-in.
    async fn clock(&self, _target: &Target, _login: &Login) -> Result<Option<TimeMs>, DriverError> {
        Ok(None)
    }
    /// Lists accounts. Read-only.
    async fn discover(
        &self,
        _target: &Target,
        _admin: &Login,
    ) -> Result<Vec<DiscoveredAccount>, DriverError> {
        Err(DriverError::refused(
            "not_supported",
            "this driver cannot list accounts",
        ))
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Timeouts {
    /// Connect, TLS and sign-in together.
    pub connect: Duration,
    /// One statement.
    pub command: Duration,
}
impl Default for Timeouts {
    fn default() -> Self {
        Self {
            connect: Duration::from_secs(10),
            command: Duration::from_secs(30),
        }
    }
}

pub(crate) fn empty_precheck(target: &Target) -> RotationPrecheck {
    RotationPrecheck {
        instance: target.instance.clone(),
        reachable: false,
        encryption: None,
        server_version: None,
        right_present: None,
        account_exists: None,
        account_enabled: None,
        privileged: None,
        policy_checked: None,
        open_sessions: None,
        problems: Vec::new(),
    }
}

pub(crate) fn blocking(code: &str, message: impl Into<String>) -> RotationProblem {
    RotationProblem {
        severity: Severity::Critical,
        blocking: true,
        code: code.to_owned(),
        message: message.into(),
    }
}

pub(crate) fn notice(code: &str, message: impl Into<String>) -> RotationProblem {
    RotationProblem {
        severity: Severity::Warning,
        blocking: false,
        code: code.to_owned(),
        message: message.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target(instances: &str) -> RotationTarget {
        RotationTarget {
            id: "t".into(),
            name: "t".into(),
            driver: sv_types::RotationDriver::Mssql,
            host: "SQL1".into(),
            port: 1433,
            options: BTreeMap::from([(OPT_INSTANCES.to_owned(), instances.to_owned())]),
            admin_secret_id: None,
        }
    }

    #[test]
    fn instances_are_read_without_doubles() {
        let list = Target::instances(&target("sql2, sql1:1433 ,sql3:1500,[2001:db8::1]:1434"));
        let names: Vec<_> = list
            .unwrap_or_default()
            .into_iter()
            .map(|t| t.instance)
            .collect();
        assert_eq!(
            names,
            ["sql1:1433", "sql2:1433", "sql3:1500", "[2001:db8::1]:1434"]
        );
        for bad in ["sql2:x", "sql2:0", "a b:1", "[::1", "x;y:1"] {
            assert!(Target::instances(&target(bad)).is_err(), "{bad}");
        }
    }

    #[test]
    fn flags_and_unknown_options_are_strict() {
        let options = BTreeMap::from([("allow".to_owned(), "yes".to_owned())]);
        let t = Target::one("a", 1, &options);
        assert!(t.as_ref().is_ok_and(|t| t.flag("allow").is_err()));
        assert!(
            t.as_ref()
                .is_ok_and(|t| t.only_options(&["other"]).is_err())
        );
        assert!(t.as_ref().is_ok_and(|t| t.flag("missing") == Ok(false)));
    }

    #[test]
    fn deny_list_ignores_case_and_blanks() {
        let d = DenyList::new([" Core_App ", ""]);
        assert!(d.denies("core_app") && d.denies("CORE_APP  "));
        assert!(!d.denies("core_app2") && !d.denies(""));
        assert!(!DenyList::default().denies("core_app"));
    }

    #[test]
    fn the_fixed_names_are_denied_with_an_empty_list() {
        for account in ["sa", " [SA] ", "smile", "CORP\\Smile2", "smile_reader"] {
            assert!(DenyList::default().denies(account), "{account}");
        }
        assert!(!DenyList::default().denies("sales"));
    }

    #[test]
    fn deny_list_knows_every_way_to_write_a_name() {
        for entry in [
            "core_app",
            "[core_app]",
            "[CORP\\Core_App]",
            "CORP\\core_app",
            "core_app@corp.example",
            "'core_app'@'%'",
            "`core_app`@`10.%`",
            "\"core_app\"",
            "core\u{200b}_app\u{feff}",
        ] {
            for account in [
                "core_app",
                "CORE_APP",
                "core_app@corp.example",
                "corp\\core_app",
            ] {
                assert!(DenyList::new([entry]).denies(account), "{entry} {account}");
                assert!(DenyList::checked([entry]).is_ok_and(|d| d.denies(account)));
            }
            assert!(!DenyList::new([entry]).denies("core_app2"));
        }
        for bad in ["[]", "core_*", "%", "\u{200b}"] {
            assert!(DenyList::checked([bad]).is_err(), "{bad:?}");
        }
        assert!(DenyList::checked(["", " "]).is_ok());
    }
}
