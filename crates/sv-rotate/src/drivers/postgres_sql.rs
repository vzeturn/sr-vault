//! What is said to PostgreSQL. A name gets into a statement only through `ident`; every other value from
//! outside goes as a parameter of a query.
use crate::driver::{Certainty, DriverError};
use crate::scrub::Scrubber;
use crate::secret::Secret;
use tokio_postgres::Row;
use tokio_postgres::error::Severity;
use zeroize::Zeroizing;

/// NAMEDATALEN - 1. The server cuts a longer name, and then it can be the name of another role.
const NAME_BYTES: usize = 63;

/// The version from which a role needs the ADMIN option to change another role.
pub const ADMIN_OPTION_SINCE: i32 = 160_000;

/// What the server says about itself and about the role that is signed in.
pub const SERVER: &str = "SELECT pg_catalog.current_setting('server_version_num')::int4, \
    pg_catalog.current_setting('password_encryption'), \
    pg_catalog.current_setting('transaction_read_only') = 'on', \
    r.rolsuper, r.rolcreaterole, session_user::text \
    FROM pg_catalog.pg_roles r WHERE r.rolname = current_user";

/// One role. A member of a role that can do everything, or that reaches the files and programs of the server,
/// counts as a superuser. Before version 16 that holds for every role with CREATEROLE: it can make itself such a member.
pub const ROLE: &str = "SELECT r.rolname::text, r.rolsuper, r.rolcanlogin, \
    r.rolreplication OR r.rolbypassrls, \
    coalesce(r.rolvaliduntil <= pg_catalog.now(), false), \
    coalesce(pg_catalog.isfinite(r.rolvaliduntil), false), \
    EXISTS (SELECT 1 FROM pg_catalog.pg_roles s WHERE (s.rolsuper OR s.rolname::text IN \
    ('pg_execute_server_program', 'pg_write_server_files', 'pg_read_server_files')) \
    AND s.oid <> r.oid AND pg_catalog.pg_has_role(r.oid, s.oid, 'MEMBER')) \
    OR (r.rolcreaterole AND r.rolname <> session_user \
    AND pg_catalog.current_setting('server_version_num')::int4 < 160000), \
    pg_catalog.pg_has_role(current_user, r.oid, 'MEMBER WITH ADMIN OPTION'), \
    (SELECT pg_catalog.count(*) FROM pg_catalog.pg_stat_activity a \
    WHERE a.usename = r.rolname AND a.pid <> pg_catalog.pg_backend_pid()) \
    FROM pg_catalog.pg_roles r WHERE r.rolname::text = $1::text";

/// The roles that can sign in. Oid 10 is the one the server made for itself.
pub const ACCOUNTS: &str = "SELECT r.rolname::text, r.rolsuper, r.oid = 10, \
    coalesce(r.rolvaliduntil <= pg_catalog.now(), false), \
    coalesce(pg_catalog.isfinite(r.rolvaliduntil), false) \
    FROM pg_catalog.pg_roles r WHERE r.rolcanlogin AND pg_catalog.left(r.rolname::text, 3) <> 'pg_' \
    ORDER BY r.rolname LIMIT 10000";

pub const CLOCK: &str =
    "SELECT (pg_catalog.date_part('epoch', pg_catalog.clock_timestamp()) * 1000)::int8";

pub struct Server {
    /// For example 170002.
    pub version: i32,
    pub hash: String,
    pub read_only: bool,
    pub superuser: bool,
    pub createrole: bool,
    /// The role that is signed in.
    pub me: String,
}
impl Server {
    pub fn read(row: &Row) -> Result<Self, DriverError> {
        let bad = |_| unreadable();
        Ok(Self {
            version: row.try_get(0).map_err(bad)?,
            hash: row.try_get(1).map_err(bad)?,
            read_only: row.try_get(2).map_err(bad)?,
            superuser: row.try_get(3).map_err(bad)?,
            createrole: row.try_get(4).map_err(bad)?,
            me: row.try_get(5).map_err(bad)?,
        })
    }

    pub fn version_text(&self) -> String {
        format!("{}.{}", self.version / 10_000, self.version % 10_000)
    }
}

#[derive(Default)]
pub struct Role {
    pub name: String,
    pub superuser: bool,
    pub can_login: bool,
    pub replication: bool,
    pub expired: bool,
    /// It has a VALID UNTIL date.
    pub expires: bool,
    pub super_member: bool,
    pub admin_option: bool,
    pub sessions: i64,
}
impl Role {
    pub fn read(row: &Row) -> Result<Self, DriverError> {
        let bad = |_| unreadable();
        Ok(Self {
            name: row.try_get(0).map_err(bad)?,
            superuser: row.try_get(1).map_err(bad)?,
            can_login: row.try_get(2).map_err(bad)?,
            replication: row.try_get(3).map_err(bad)?,
            expired: row.try_get(4).map_err(bad)?,
            expires: row.try_get(5).map_err(bad)?,
            super_member: row.try_get(6).map_err(bad)?,
            admin_option: row.try_get(7).map_err(bad)?,
            sessions: row.try_get(8).map_err(bad)?,
        })
    }
}

pub fn unreadable() -> DriverError {
    DriverError::refused("refused", "the answer of the server cannot be read")
}

/// The one way a name gets into a statement.
pub fn ident(name: &str) -> Result<String, DriverError> {
    if name.is_empty() || name.len() > NAME_BYTES || name.contains('\0') {
        return Err(DriverError::refused(
            "refused",
            "a role name has 1 to 63 bytes and no NUL",
        ));
    }
    Ok(format!("\"{}\"", name.replace('"', "\"\"")))
}

/// The change of one password. The server gets the SCRAM-SHA-256 verifier, made here: the password itself
/// is in no statement and so in no log of the server.
pub fn alter(name: &str, new: &Secret) -> Result<Zeroizing<String>, DriverError> {
    let password = new.expose();
    if password.is_empty() || password.contains('\0') {
        return Err(DriverError::refused(
            "password_policy",
            "a password cannot be empty or hold NUL",
        ));
    }
    let verifier = Zeroizing::new(postgres_protocol::password::scram_sha_256(
        password.as_bytes(),
    ));
    if !verifier.starts_with("SCRAM-SHA-256$") || verifier.contains(['\'', '\\', '\0']) {
        return Err(DriverError::refused("refused", "no verifier could be made"));
    }
    Ok(Zeroizing::new(format!(
        "ALTER ROLE {} PASSWORD '{}'",
        ident(name)?,
        verifier.as_str()
    )))
}

/// The code of a refusal that proves that nothing was changed, from the severity and SQLSTATE of the answer.
/// None: not known.
fn proof(severity: Option<Severity>, state: &str) -> Option<&'static str> {
    // A FATAL answer ends the session: it may come after the change was stored.
    if severity != Some(Severity::Error) || state.starts_with("08") || state == "40003" {
        return None;
    }
    Some(match state {
        "42501" => "missing_right",
        "25006" => "read_only",
        "42704" => "account_not_found",
        "22023" => "password_policy",
        _ => "refused",
    })
}

/// What an error after the statement was sent means.
pub fn after_sending(error: &tokio_postgres::Error, scrub: &Scrubber) -> DriverError {
    let Some(answer) = error.as_db_error() else {
        return DriverError::unknown(scrub.clean(&format!("the session broke: {error}")));
    };
    let state = answer.code().code();
    let text = scrub.clean(&format!("the server answers {state}: {}", answer.message()));
    match proof(answer.parsed_severity(), state) {
        Some(code) => DriverError {
            certainty: Certainty::NotApplied,
            code,
            message: text,
        },
        None => DriverError::unknown(text),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn attack_a_name_cannot_leave_its_quotes() {
        assert_eq!(ident("app").unwrap(), "\"app\"");
        let bad = "a\"; DROP ROLE b; --";
        assert_eq!(ident(bad).unwrap(), "\"a\"\"; DROP ROLE b; --\"");
        assert_eq!(ident("Tên \\ 'x'").unwrap(), "\"Tên \\ 'x'\"");
        assert_eq!(ident(&"a".repeat(63)).unwrap().len(), 65);
        // The server cuts a longer name: "ê" is two bytes.
        for name in ["", "a\0b", &"a".repeat(64), &"ê".repeat(32)] {
            assert!(ident(name).is_err(), "{name:?}");
        }
    }

    #[test]
    fn the_statement_holds_a_verifier() {
        let password = Secret::new("Made-up 'quoted' \\ ê 7!");
        let text = alter("app\"x", &password).unwrap();
        assert!(text.starts_with("ALTER ROLE \"app\"\"x\" PASSWORD 'SCRAM-SHA-256$4096:"));
        assert!(text.ends_with('\'') && text.matches('\'').count() == 2);
        assert!(!text.contains(password.expose()) && !text.contains("Made-up"));
        // A new salt every time.
        assert_ne!(*text, *alter("app\"x", &password).unwrap());
        for bad in ["", "a\0b"] {
            let e = alter("app", &Secret::new(bad)).unwrap_err();
            assert_eq!(e.code, "password_policy");
        }
    }

    #[test]
    fn only_an_error_of_the_server_proves_no_change() {
        let error = Some(Severity::Error);
        assert_eq!(proof(error, "42501"), Some("missing_right"));
        assert_eq!(proof(error, "25006"), Some("read_only"));
        assert_eq!(proof(error, "XX000"), Some("refused"));
        for (severity, state) in [
            (Some(Severity::Fatal), "57P01"),
            (Some(Severity::Panic), "XX000"),
            (None, "42501"),
            (error, "08006"),
            (error, "40003"),
        ] {
            assert_eq!(proof(severity, state), None, "{state}");
        }
    }
}
