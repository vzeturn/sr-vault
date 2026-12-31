//! Statements for SQL Server. DDL takes no parameters, so names and passwords are quoted here.
//! Inside brackets only ] ends a name, inside N'..' only ' ends a text; both are doubled. No
//! session setting changes that. All lookups use parameters.
use crate::driver::{DriverError, is_invisible};
use crate::secret::Secret;
use zeroize::Zeroizing;

/// sysname and the longest password, both in UTF-16 units.
const MAX_UNITS: usize = 128;

pub fn quote_name(name: &str) -> Result<String, DriverError> {
    if name.is_empty() || name.encode_utf16().count() > MAX_UNITS || name.contains('\0') {
        return Err(DriverError::config("the account name is not valid"));
    }
    Ok(format!("[{}]", name.replace(']', "]]")))
}

fn quote_password(password: &Secret) -> Result<Zeroizing<String>, DriverError> {
    let p = password.expose();
    if p.is_empty() || p.encode_utf16().count() > MAX_UNITS || p.contains('\0') {
        return Err(DriverError::config(
            "SQL Server takes passwords of 1 to 128 characters",
        ));
    }
    Ok(Zeroizing::new(format!("N'{}'", p.replace('\'', "''"))))
}

/// One text for all spellings of a name that the usual collations take for the same: without case,
/// full-width letters, invisible signs and blanks at the end.
pub fn folded(name: &str) -> String {
    let narrow = |c: char| match c {
        '\u{ff01}'..='\u{ff5e}' => u32::from(c)
            .checked_sub(0xfee0)
            .and_then(char::from_u32)
            .unwrap_or(c),
        c => c,
    };
    let seen = name.chars().filter(|c| !is_invisible(*c)).map(narrow);
    seen.collect::<String>().trim_end().to_lowercase()
}

/// `kind` is "LOGIN" or "USER". With `old` the account changes itself and needs no right.
/// SQL Server hides the text of these statements in traces and in the default log.
pub fn alter(
    kind: &'static str,
    name: &str,
    new: &Secret,
    old: Option<&Secret>,
) -> Result<Zeroizing<String>, DriverError> {
    let mut sql = Zeroizing::new(String::with_capacity(1024));
    sql.push_str(&format!(
        "ALTER {kind} {} WITH PASSWORD = ",
        quote_name(name)?
    ));
    sql.push_str(&quote_password(new)?);
    if let Some(old) = old {
        sql.push_str(" OLD_PASSWORD = ");
        sql.push_str(&quote_password(old)?);
    }
    sql.push(';');
    Ok(sql)
}

/// Version and rights of the signed-in account. An unknown right gives NULL on old versions.
pub const SELF: &str = "SELECT \
 CAST(SERVERPROPERTY('ProductVersion') AS nvarchar(64)) AS version, \
 HAS_PERMS_BY_NAME(NULL, NULL, 'ALTER ANY LOGIN') AS alter_login, \
 HAS_PERMS_BY_NAME(NULL, NULL, 'CONTROL SERVER') AS control_server, \
 HAS_PERMS_BY_NAME(NULL, NULL, 'VIEW ANY DEFINITION') AS view_definition, \
 COALESCE(NULLIF(HAS_PERMS_BY_NAME(NULL, NULL, 'VIEW SERVER STATE'), 0), \
   HAS_PERMS_BY_NAME(NULL, NULL, 'VIEW SERVER PERFORMANCE STATE'), 0) AS view_state, \
 HAS_PERMS_BY_NAME(DB_NAME(), 'DATABASE', 'ALTER ANY USER') AS alter_user, \
 CAST(DATABASEPROPERTYEX(DB_NAME(), 'Updateability') AS nvarchar(32)) AS updateability";

/// Milliseconds since 1970 in UTC.
pub const CLOCK: &str = "SELECT DATEDIFF_BIG(MILLISECOND, '19700101', SYSUTCDATETIME()) AS now";

/// One SQL login. The name comes back as the server spells it: under a case-insensitive or
/// width-insensitive collation several spellings mean the same login. `privileged` follows
/// server roles inside server roles.
pub const LOGIN: &str = "WITH r AS ( \
  SELECT m.role_principal_id AS id FROM sys.server_role_members m \
   JOIN sys.sql_logins l ON l.principal_id = m.member_principal_id WHERE l.name = @P1 \
  UNION ALL \
  SELECT m.role_principal_id FROM sys.server_role_members m JOIN r ON r.id = m.member_principal_id) \
 SELECT l.name, l.is_disabled, l.is_policy_checked, \
  CAST(LOGINPROPERTY(l.name, 'IsLocked') AS int) AS is_locked, \
  CAST(CASE WHEN l.sid = 0x01 OR EXISTS (SELECT 1 FROM r WHERE r.id = 3) \
    OR IS_SRVROLEMEMBER('sysadmin', l.name) = 1 \
    OR EXISTS (SELECT 1 FROM sys.server_permissions p WHERE p.type = 'CL' AND p.state IN ('G', 'W') \
       AND (p.grantee_principal_id = l.principal_id OR p.grantee_principal_id IN (SELECT id FROM r))) \
    THEN 1 ELSE 0 END AS bit) AS privileged \
 FROM sys.sql_logins l WHERE l.name = @P1";

/// One contained database user with a password (authentication_type 2).
pub const USER: &str = "SELECT u.name, CAST(0 AS bit) AS is_disabled, CAST(NULL AS bit) AS is_policy_checked, \
 CAST(NULL AS int) AS is_locked, CAST(NULL AS bit) AS privileged \
 FROM sys.database_principals u WHERE u.name = @P1 AND u.type = 'S' AND u.authentication_type = 2";

/// Other sessions of the account. Logins are authenticated by master, contained users by their
/// own database.
pub const SESSIONS: &str = "SELECT COUNT(*) AS n FROM sys.dm_exec_sessions s \
 WHERE s.is_user_process = 1 AND s.session_id <> @@SPID AND s.original_login_name = @P1 \
 AND s.authenticating_database_id = CASE WHEN @P2 = 1 THEN DB_ID() ELSE 1 END";

/// The server keeps the time of the last change in its local time; the present offset turns it
/// into UTC, so a value from the other half of the year can be one hour off.
pub const LOGINS: &str = "SELECT l.name, l.is_disabled, l.is_policy_checked, l.is_expiration_checked, \
 CAST(LOGINPROPERTY(l.name, 'IsLocked') AS int) AS is_locked, \
 CAST(DATEDIFF(SECOND, '19700101', CAST(LOGINPROPERTY(l.name, 'PasswordLastSetTime') AS datetime)) \
   AS bigint) + DATEDIFF(SECOND, GETDATE(), GETUTCDATE()) AS changed, \
 CAST(CASE WHEN l.sid = 0x01 THEN 1 ELSE IS_SRVROLEMEMBER('sysadmin', l.name) END AS int) AS privileged, \
 CAST(CASE WHEN l.name LIKE '##%##' THEN 1 ELSE 0 END AS bit) AS is_system \
 FROM sys.sql_logins l ORDER BY l.name";

pub const USERS: &str = "SELECT u.name, CAST(0 AS bit) AS is_disabled, CAST(NULL AS bit) AS is_policy_checked, \
 CAST(NULL AS bit) AS is_expiration_checked, CAST(NULL AS int) AS is_locked, \
 CAST(NULL AS bigint) AS changed, CAST(NULL AS int) AS privileged, CAST(0 AS bit) AS is_system \
 FROM sys.database_principals u WHERE u.type = 'S' AND u.authentication_type = 2 ORDER BY u.name";

#[cfg(test)]
mod tests {
    use super::*;

    fn sql(name: &str, new: &str, old: Option<&str>) -> String {
        let old = old.map(Secret::new);
        alter("LOGIN", name, &Secret::new(new), old.as_ref())
            .map(|s| s.to_string())
            .unwrap_or_default()
    }

    #[test]
    fn names_and_passwords_cannot_leave_their_quotes() {
        assert_eq!(
            sql("a]; DROP TABLE x;--", "b'; DROP TABLE y;--", Some("c''")),
            "ALTER LOGIN [a]]; DROP TABLE x;--] WITH PASSWORD = N'b''; DROP TABLE y;--' \
             OLD_PASSWORD = N'c''''';"
        );
        // Every mark of the text is doubled, for all combinations of the dangerous signs.
        let signs = [
            "'", "]", "[", "\"", "\\", "\n", ";", "\u{2019}", "\u{ff07}", "-",
        ];
        for a in signs {
            for b in signs {
                for c in signs {
                    let text = format!("{a}{b}{c}");
                    let s = sql(&text, &text, None);
                    let (name, value) = s.split_once(" WITH PASSWORD = N'").unwrap_or_default();
                    let name = name.strip_prefix("ALTER LOGIN [").unwrap_or_default();
                    let name = name.strip_suffix(']').unwrap_or("]");
                    assert!(!name.replace("]]", "").contains(']'), "{text:?}");
                    let value = value.strip_suffix("';").unwrap_or_default();
                    assert!(!value.replace("''", "").contains('\''), "{text:?}");
                }
            }
        }
    }

    #[test]
    fn spellings_of_one_login_and_two_logins() {
        for same in ["App", "APP  ", "\u{ff21}pp", "a\u{200b}pp"] {
            assert_eq!(folded(same), "app", "{same:?}");
        }
        for other in [" app", "corp\\app", "app@x", "[app]", "'app'"] {
            assert_ne!(folded(other), "app", "{other:?}");
        }
    }

    #[test]
    fn limits() {
        let long = "x".repeat(129);
        for (name, new) in [
            ("", "p"),
            (long.as_str(), "p"),
            ("a", ""),
            ("a", &long),
            ("a\0", "p"),
        ] {
            assert!(alter("LOGIN", name, &Secret::new(new), None).is_err());
        }
        // 64 characters outside the basic plane are 128 units.
        assert!(alter("LOGIN", "a", &Secret::new("😀".repeat(64)), None).is_ok());
        assert!(alter("LOGIN", "a", &Secret::new("😀".repeat(65)), None).is_err());
    }
}
