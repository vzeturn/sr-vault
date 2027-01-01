//! Statements for MySQL and MariaDB, and how their answers are read. Names and passwords reach a
//! statement only through `quote`.
use super::mysql_wire::{CACHING_SHA2, NATIVE, Row, native_stage2};
use crate::driver::{DriverError, notice};
use crate::password::MIN_LENGTH;
use crate::secret::Secret;
use std::collections::BTreeMap;
use sv_types::RotationProblem;
use zeroize::Zeroizing;

/// For every session of the rotation account, before anything is quoted. The limit on lock waits is
/// shorter than the one of the vault.
pub const SESSION: [&str; 3] = [
    "SET NAMES utf8mb4",
    "SET SESSION sql_mode = ''",
    "SET SESSION lock_wait_timeout = 20",
];
/// MariaDB ends a statement itself, before the vault stops waiting. MySQL has such a limit for SELECT
/// only: an ALTER USER that hangs there for another reason than a lock can still be done later, which
/// is why a missing answer counts as "not known".
pub const MARIADB_LIMIT: &str = "SET SESSION max_statement_time = 25";
pub const ME: &str = "SELECT CURRENT_USER()";
pub const SERVER: &str = "SELECT VERSION(), CURRENT_USER(), @@GLOBAL.read_only, @@SESSION.sql_mode";
/// Answers with a row on a replica. Needs a right that the rotation account does not have to have.
pub const REPLICA: &str = "SHOW SLAVE STATUS";
pub const REPLICA_MYSQL: &str = "SHOW REPLICA STATUS";
pub const MY_GRANTS: &str = "SHOW GRANTS";
pub const VARIABLES: &str = "SHOW GLOBAL VARIABLES WHERE Variable_name LIKE 'validate\\_password%' \
     OR Variable_name LIKE 'simple\\_password\\_check%' OR Variable_name LIKE 'cracklib%' OR \
     Variable_name IN ('strict_password_validation', 'general_log', 'slow_query_log', 'log_bin', \
     'log_raw')";
pub const CLOCK: &str = "SELECT FLOOR(UNIX_TIMESTAMP(NOW(3)) * 1000)";
pub const ALL_MYSQL: &str =
    "SELECT User, Host, account_locked, plugin FROM mysql.user ORDER BY User, Host LIMIT 10000";
pub const ALL_MARIADB: &str = "SELECT User, Host, \
     IF(JSON_VALUE(Priv, '$.account_locked'), 'Y', 'N'), JSON_VALUE(Priv, '$.plugin') \
     FROM mysql.global_priv WHERE COALESCE(JSON_VALUE(Priv, '$.is_role'), 0) = 0 \
     ORDER BY User, Host LIMIT 10000";
pub const HIGH: &str = "SELECT DISTINCT GRANTEE FROM information_schema.USER_PRIVILEGES \
     WHERE PRIVILEGE_TYPE IN ('SUPER', 'SYSTEM_USER', 'CREATE USER', 'ROLE_ADMIN', 'INSERT', \
     'UPDATE', 'DELETE') OR IS_GRANTABLE = 'YES'";

/// A string literal. The session says whether a backslash escapes (the default) or is an ordinary
/// sign (NO_BACKSLASH_ESCAPES).
pub fn quote(text: &str, backslash_escapes: bool) -> Result<Zeroizing<String>, DriverError> {
    if text.contains('\0') {
        return Err(DriverError::config("a name or value has a NUL sign"));
    }
    let mut out = Zeroizing::new(String::with_capacity(text.len() * 2 + 2));
    out.push('\'');
    for c in text.chars() {
        match c {
            '\'' => out.push_str("''"),
            '\\' if backslash_escapes => out.push_str("\\\\"),
            c => out.push(c),
        }
    }
    out.push('\'');
    Ok(out)
}

/// One account as a person writes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Account {
    pub user: String,
    /// None: the server must have exactly one account of this name.
    pub host: Option<String>,
}

/// A name in quotes or backticks, doubled signs taken as one. Returns what follows.
fn quoted(text: &str) -> Option<(String, &str)> {
    let mark = text
        .chars()
        .next()
        .filter(|c| matches!(c, '\'' | '`' | '"'))?;
    let mut out = String::new();
    let mut rest = text.get(1..)?;
    loop {
        let end = rest.find(mark)?;
        out.push_str(&rest[..end]);
        rest = &rest[end + 1..];
        match rest.strip_prefix(mark) {
            Some(more) => {
                out.push(mark);
                rest = more;
            }
            None => return Some((out, rest)),
        }
    }
}

/// `name`, `name@host` (the last @ counts) or `'name'@'host'`.
pub fn account(text: &str) -> Result<Account, DriverError> {
    let bad = || {
        DriverError::config(
            "the account is not a name of MySQL: write it as user@host or 'user'@'host'",
        )
    };
    let (user, host) = if text.starts_with(['\'', '`', '"']) {
        let (user, rest) = quoted(text).ok_or_else(bad)?;
        let host = match rest.strip_prefix('@') {
            None if rest.is_empty() => None,
            None => return Err(bad()),
            Some(h) if h.starts_with(['\'', '`', '"']) => {
                let (host, tail) = quoted(h).ok_or_else(bad)?;
                if !tail.is_empty() {
                    return Err(bad());
                }
                Some(host)
            }
            Some(h) => Some(h.to_owned()),
        };
        (user, host)
    } else {
        match text.rsplit_once('@') {
            Some((user, host)) => (user.to_owned(), Some(host.to_owned())),
            None => (text.to_owned(), None),
        }
    };
    let fine = |s: &str, max| !s.is_empty() && s.len() <= max && !s.chars().any(char::is_control);
    if !fine(&user, 384) || host.as_deref().is_some_and(|h| !fine(h, 255)) {
        return Err(bad());
    }
    Ok(Account { user, host })
}

/// Is the account the server took for the sign-in the one that is meant? User names keep their case,
/// host names do not.
pub fn is_the_account(current_user: &str, meant: &Account) -> bool {
    current_user.rsplit_once('@').is_some_and(|(user, host)| {
        user == meant.user
            && meant
                .host
                .as_deref()
                .is_none_or(|h| h.eq_ignore_ascii_case(host))
    })
}

pub fn unreadable() -> DriverError {
    DriverError::refused(
        "unreadable",
        "the server gave an answer that the vault cannot read",
    )
}

pub fn cell(row: &Row, at: usize) -> Result<&str, DriverError> {
    row.get(at)
        .and_then(Option::as_deref)
        .ok_or_else(unreadable)
}

/// What the session learned about the server.
#[derive(Debug, Clone)]
pub struct Server {
    pub mariadb: bool,
    /// "MySQL 8.4.3" or "MariaDB 11.4.4-MariaDB-…".
    pub version: String,
    /// The rotation account, as user@host.
    pub me: String,
    pub read_only: bool,
    pub backslash_escapes: bool,
}

impl Server {
    pub fn read(row: &Row) -> Result<Self, DriverError> {
        let version = cell(row, 0)?;
        let mariadb = version.contains("MariaDB");
        let mut numbers = version.split(['.', '-']).map(str::parse::<u32>);
        let (Some(Ok(major)), Some(Ok(minor))) = (numbers.next(), numbers.next()) else {
            return Err(unreadable());
        };
        if mariadb && (major, minor) < (10, 4) || !mariadb && major < 8 {
            return Err(DriverError::refused(
                "version",
                "the vault changes passwords on MySQL 8.0 and MariaDB 10.4 and later only",
            ));
        }
        let name = if mariadb { "MariaDB" } else { "MySQL" };
        Ok(Self {
            mariadb,
            version: format!(
                "{name} {}",
                crate::tls::plain(version.split('-').next().unwrap_or(version))
            ),
            me: cell(row, 1)?.to_owned(),
            read_only: !matches!(cell(row, 2)?, "0" | "OFF"),
            backslash_escapes: !cell(row, 3)?.contains("NO_BACKSLASH_ESCAPES"),
        })
    }

    fn literal(&self, text: &str) -> Result<Zeroizing<String>, DriverError> {
        quote(text, self.backslash_escapes)
    }

    /// 'user'@'host'
    fn name(&self, user: &str, host: &str) -> Result<String, DriverError> {
        Ok(format!(
            "{}@{}",
            self.literal(user)?.as_str(),
            self.literal(host)?.as_str()
        ))
    }

    /// Every host under which this user name has an account.
    pub fn hosts(&self, user: &str) -> Result<String, DriverError> {
        let user = self.literal(user)?;
        let user = user.as_str();
        Ok(if self.mariadb {
            format!(
                "SELECT User, Host FROM mysql.global_priv WHERE User = {user} AND \
                 COALESCE(JSON_VALUE(Priv, '$.is_role'), 0) = 0"
            )
        } else {
            format!("SELECT User, Host FROM mysql.user WHERE User = {user}")
        })
    }

    /// plugin, locked, password expired, more than one way to sign in, a second password that MySQL
    /// keeps (RETAIN CURRENT PASSWORD); Y or N each.
    pub fn detail(&self, user: &str, host: &str) -> Result<String, DriverError> {
        let (user, host) = (self.literal(user)?, self.literal(host)?);
        let (user, host) = (user.as_str(), host.as_str());
        Ok(if self.mariadb {
            format!(
                "SELECT COALESCE(JSON_VALUE(Priv, '$.plugin'), ''), \
                 IF(JSON_VALUE(Priv, '$.account_locked'), 'Y', 'N'), \
                 IF(JSON_VALUE(Priv, '$.password_last_changed') = 0, 'Y', 'N'), \
                 IF(JSON_EXISTS(Priv, '$.auth_or'), 'Y', 'N'), 'N' \
                 FROM mysql.global_priv WHERE User = {user} AND Host = {host}"
            )
        } else {
            format!(
                "SELECT plugin, account_locked, password_expired, 'N', \
                 IF(JSON_EXTRACT(User_attributes, '$.additional_password') IS NULL, 'N', 'Y') \
                 FROM mysql.user \
                 WHERE User = {user} AND Host = {host}"
            )
        })
    }

    pub fn grants(&self, user: &str, host: Option<&str>) -> Result<String, DriverError> {
        let name = match host {
            Some(host) => self.name(user, host)?,
            None => self.literal(user)?.to_string(),
        };
        Ok(format!("SHOW GRANTS FOR {name}"))
    }

    /// One statement for one account. Without RETAIN CURRENT PASSWORD: the former password ends.
    pub fn alter(
        &self,
        user: &str,
        host: &str,
        plugin: &str,
        form: Form,
        new: &Secret,
    ) -> Result<Zeroizing<String>, DriverError> {
        let password = new.expose();
        if password.is_empty() || password.contains('\0') {
            return Err(DriverError::refused(
                "password_policy",
                "an empty password or one with a NUL sign is not set",
            ));
        }
        let name = self.name(user, host)?;
        let value = self.literal(password)?;
        let clause = match form {
            // The log of the server shows what mysql_native_password keeps, never the password.
            Form::Hash => {
                let stage2 = native_stage2(password);
                let hex: String = stage2.iter().map(|b| format!("{b:02X}")).collect();
                Zeroizing::new(format!("IDENTIFIED BY PASSWORD '*{hex}'"))
            }
            Form::Clear if self.mariadb => {
                Zeroizing::new(format!("IDENTIFIED BY {}", value.as_str()))
            }
            // MySQL keeps the password out of its logs itself. The plugin stays what it was.
            Form::Clear => {
                let plugin = [NATIVE, CACHING_SHA2]
                    .into_iter()
                    .find(|p| *p == plugin)
                    .ok_or_else(unreadable)?;
                Zeroizing::new(format!("IDENTIFIED WITH {plugin} BY {}", value.as_str()))
            }
        };
        Ok(Zeroizing::new(format!(
            "ALTER USER {name} {}",
            clause.as_str()
        )))
    }
}

/// What the statement carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Form {
    Hash,
    Clear,
}

fn on(variables: &BTreeMap<String, String>, name: &str) -> bool {
    variables
        .get(name)
        .is_some_and(|v| v.eq_ignore_ascii_case("ON") || v == "1")
}

pub fn variables(rows: &[Row]) -> Result<BTreeMap<String, String>, DriverError> {
    rows.iter()
        .map(|r| {
            let value = r.get(1).cloned().flatten().unwrap_or_default();
            Ok((cell(r, 0)?.to_ascii_lowercase(), value))
        })
        .collect()
}

fn checks_passwords(variables: &BTreeMap<String, String>) -> bool {
    variables.keys().any(|k| {
        k.starts_with("validate_password")
            || k.starts_with("simple_password_check")
            || k.starts_with("cracklib")
    })
}

/// Which form keeps the password out of the logs of this server. Refused when none does.
pub fn form(mariadb: bool, variables: &BTreeMap<String, String>) -> Result<Form, DriverError> {
    let refused = |m: &str| Err(DriverError::refused("password_policy", m));
    if !mariadb {
        if on(variables, "log_raw") && on(variables, "general_log") {
            return refused(
                "this server writes statements with their passwords to its general log \
                 (log_raw); switch that off",
            );
        }
        return Ok(Form::Clear);
    }
    // MariaDB writes a statement as it came. With a password check in strict mode it takes no hash.
    if !(checks_passwords(variables) && on(variables, "strict_password_validation")) {
        return Ok(Form::Hash);
    }
    if ["general_log", "slow_query_log", "log_bin"]
        .iter()
        .any(|v| on(variables, v))
    {
        return refused(
            "this MariaDB checks passwords in strict mode, so it takes no hash, and one of \
             general_log, slow_query_log or log_bin would keep the password in clear: set \
             strict_password_validation=OFF or switch those logs off",
        );
    }
    Ok(Form::Clear)
}

/// What the password rules of the server can have against the passwords of the vault, and whether it
/// has such rules.
pub fn rules(variables: &BTreeMap<String, String>) -> (bool, Vec<RotationProblem>) {
    let number = |name: &str| variables.get(name).and_then(|v| v.parse::<u32>().ok());
    let mut out = Vec::new();
    let length = [
        "validate_password.length",
        "simple_password_check_minimal_length",
    ]
    .iter()
    .filter_map(|n| number(n))
    .max();
    if let Some(length) = length.filter(|l| *l > u32::from(MIN_LENGTH)) {
        out.push(notice(
            "password_length",
            format!("this server wants at least {length} characters: set the length to that"),
        ));
    }
    let more = [
        "validate_password.mixed_case_count",
        "validate_password.number_count",
        "validate_password.special_char_count",
        "simple_password_check_digits",
        "simple_password_check_letters_same_case",
        "simple_password_check_other_characters",
    ]
    .iter()
    .any(|n| number(n).is_some_and(|v| v > 1));
    if more {
        out.push(notice(
            "password_characters",
            "this server wants more of one kind of character than the vault promises (one \
             each): a change can be refused",
        ));
    }
    let dictionary = variables.keys().any(|k| k.starts_with("cracklib"))
        || variables
            .get("validate_password.dictionary_file")
            .is_some_and(|v| !v.is_empty());
    if dictionary {
        out.push(notice(
            "password_dictionary",
            "this server checks passwords against a dictionary: a change can be refused",
        ));
    }
    (checks_passwords(variables), out)
}

/// One line of SHOW GRANTS.
#[derive(Debug, PartialEq, Eq)]
pub enum Grant {
    Roles(Vec<(String, Option<String>)>),
    Rights {
        rights: Vec<String>,
        /// On `*.*`.
        global: bool,
        /// On the schema that holds the accounts.
        system_schema: bool,
        /// On that schema, a pattern of names that takes it in, or something in it.
        system_table: bool,
        grant_option: bool,
    },
    Proxy,
    Other,
}

/// A line that cannot be read is an error: what an account may do is not guessed.
pub fn grant(line: &str) -> Result<Grant, DriverError> {
    let Some(rest) = line.strip_prefix("GRANT ") else {
        return if line.starts_with("REVOKE ") || line.starts_with("SET DEFAULT ROLE ") {
            Ok(Grant::Other)
        } else {
            Err(unreadable())
        };
    };
    if rest.starts_with(['`', '\'', '"']) {
        let (mut roles, mut rest) = (Vec::new(), rest);
        loop {
            let (role, mut tail) = quoted(rest).ok_or_else(unreadable)?;
            let mut host = None;
            if let Some(after) = tail.strip_prefix('@') {
                let (h, t) = quoted(after).ok_or_else(unreadable)?;
                (host, tail) = (Some(h), t);
            }
            roles.push((role, host));
            if tail.starts_with(" TO ") {
                return Ok(Grant::Roles(roles));
            }
            rest = tail.strip_prefix(',').ok_or_else(unreadable)?.trim_start();
        }
    }
    if rest.starts_with("PROXY ON ") {
        return Ok(Grant::Proxy);
    }
    let (rights, object) = rest.split_once(" ON ").ok_or_else(unreadable)?;
    Ok(Grant::Rights {
        // MySQL puts no blank between its dynamic rights: "CONNECTION_ADMIN,SYSTEM_USER".
        rights: rights
            .split(',')
            .map(|r| r.trim().to_ascii_uppercase())
            .collect(),
        global: object.starts_with("*.* "),
        system_schema: object.starts_with("`mysql`.* "),
        system_table: object.starts_with("`mysql`.")
            || quoted(object).is_some_and(|(schema, rest)| {
                rest.starts_with(".* ") && matches_pattern(schema.as_bytes(), b"mysql")
            }),
        grant_option: line.ends_with(" WITH GRANT OPTION") || line.contains(" WITH GRANT OPTION "),
    })
}

/// The pattern of a schema name in a grant: `%` is any text, `_` any character, `\` takes the next
/// one as it is.
fn matches_pattern(pattern: &[u8], name: &[u8]) -> bool {
    match pattern {
        [] => name.is_empty(),
        [b'%', rest @ ..] => {
            // Many in a row say no more than one, and would cost much time.
            let same = rest.iter().take_while(|c| **c == b'%').count();
            (0..=name.len()).any(|from| matches_pattern(&rest[same..], &name[from..]))
        }
        [b'_', rest @ ..] => !name.is_empty() && matches_pattern(rest, &name[1..]),
        [b'\\', next, rest @ ..] | [next, rest @ ..] => {
            name.first().is_some_and(|c| c.eq_ignore_ascii_case(next))
                && matches_pattern(rest, &name[1..])
        }
    }
}

/// SUPER, SYSTEM_USER, everything, the right to hand rights on or to act as another, and every right
/// that leads there: to make accounts or roles, or to write where the accounts stand.
pub fn is_high(grant: &Grant) -> bool {
    let Grant::Rights {
        rights,
        global,
        system_table,
        grant_option,
        ..
    } = grant
    else {
        return *grant == Grant::Proxy;
    };
    // A right on columns reads "UPDATE (`a`": the word before the bracket counts.
    let any = |names: &[&str]| {
        rights
            .iter()
            .any(|r| names.contains(&r.split(" (").next().unwrap_or(r)))
    };
    let writes = any(&["ALL PRIVILEGES", "INSERT", "UPDATE", "DELETE"]);
    *global && (*grant_option || writes || any(&HIGH_RIGHTS)) || *system_table && writes
}

const HIGH_RIGHTS: [&str; 7] = [
    "SUPER",
    "SYSTEM_USER",
    "CREATE USER",
    "ROLE_ADMIN",
    // To act as any other account: MariaDB, then MySQL before and after 8.2.
    "SET USER",
    "SET_USER_ID",
    "SET_ANY_DEFINER",
];

/// May this account change passwords of others? CREATE USER is the smaller right; UPDATE on the
/// schema `mysql` also does it and lets its holder give itself everything.
pub fn may_change(grant: &Grant) -> bool {
    let Grant::Rights {
        rights,
        global,
        system_schema,
        ..
    } = grant
    else {
        return false;
    };
    let has = |name: &str| rights.iter().any(|r| r == name || r == "ALL PRIVILEGES");
    *global && (has("CREATE USER") || has("UPDATE")) || *system_schema && has("UPDATE")
}

/// Accounts that MySQL and MariaDB bring, and root wherever it may come from.
pub fn built_in(user: &str) -> bool {
    [
        "root",
        "mysql",
        "mysql.sys",
        "mysql.session",
        "mysql.infoschema",
        "mariadb.sys",
        "public",
    ]
    .contains(&user.trim().to_ascii_lowercase().as_str())
}

/// Errors that prove that the ALTER changed nothing. Every other one (interrupted, shutting down,
/// time limit, unknown number) proves nothing.
pub fn no_change(code: u16) -> Option<(&'static str, &'static str)> {
    Some(match code {
        1044 | 1045 | 1142 | 1227 => (
            "missing_right",
            "the rotation account has no right to change this password",
        ),
        1133 => ("account_not_found", "no account of this name"),
        1290 | 1836 => (
            "read_only",
            "the server runs with an option that forbids the change (read_only, or a strict \
             password check)",
        ),
        1819 | 3638 => (
            "password_policy",
            "the password rules of the server refuse the new password",
        ),
        1064 | 1205 | 1396 | 1524 | 3892 => ("refused", "the server refused the change"),
        _ => return None,
    })
}
