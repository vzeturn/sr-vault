//! SQL Server: SQL logins and contained database users.
//!
//! The encrypted session is checked first, then the account (as the server spells it), then the
//! password changes. Open sessions of the account go on; new connections need the new password.
use super::mssql_sql as sql;
use super::tds;
use crate::driver::{
    Access, Capabilities, Certainty, Change, DenyList, Driver, DriverError, Presented, Target,
    TestOutcome, Timeouts, blocking, empty_precheck, notice,
};
use crate::password::PasswordRules;
use crate::scrub::Scrubber;
use crate::secret::Login;
use crate::signin::mark;
use crate::tls;
use async_trait::async_trait;
use std::time::Duration;
use sv_types::{DiscoveredAccount, RotationPrecheck, TimeMs};
use tiberius::{AuthMethod, Client, Config, EncryptionLevel, Row, error::Error as SqlError};
use tokio_util::compat::{Compat, TokioAsyncWriteCompatExt};

/// "login" (default) or "database_user" for a contained database user.
pub const OPT_PRINCIPAL: &str = "principal";
/// Database to sign in to. Needed for a contained database user.
pub const OPT_DATABASE: &str = "database";
/// "true" allows sa, members of sysadmin and logins with CONTROL SERVER.
pub const OPT_ALLOW_SYSADMIN: &str = "allow_sysadmin";

const OPTIONS: [&str; 6] = [
    OPT_PRINCIPAL,
    OPT_DATABASE,
    OPT_ALLOW_SYSADMIN,
    tls::OPT_CA,
    tls::OPT_FINGERPRINT,
    tls::OPT_SERVER_NAME,
];

pub type SqlClient = Client<Compat<tds::SqlStream>>;

#[derive(Debug, Default)]
pub struct MssqlDriver {
    deny: DenyList,
    pub timeouts: Timeouts,
}

/// Why there is no session.
#[derive(Debug)]
pub enum ConnectError {
    /// No password was accepted or refused.
    NoSession(DriverError),
    /// The server answered the sign-in with this error number.
    SignIn(u32, String),
}

struct Rights {
    version: String,
    alter_login: bool,
    control_server: bool,
    view_definition: bool,
    view_state: bool,
    alter_user: bool,
    read_only: bool,
}

struct Account {
    name: String,
    disabled: bool,
    policy: Option<bool>,
    locked: bool,
    privileged: Option<bool>,
}

fn is_user(target: &Target) -> Result<bool, DriverError> {
    match target.option(OPT_PRINCIPAL) {
        None | Some("login") => Ok(false),
        Some("database_user") => Ok(true),
        Some(_) => Err(DriverError::config(
            "option principal must be login or database_user",
        )),
    }
}

fn yes(row: &Row, name: &str) -> bool {
    row.try_get::<i32, _>(name).ok().flatten() == Some(1)
}
fn bit(row: &Row, name: &str) -> Option<bool> {
    row.try_get::<bool, _>(name).ok().flatten()
}
fn text(row: &Row, name: &str) -> String {
    row.try_get::<&str, _>(name)
        .ok()
        .flatten()
        .unwrap_or_default()
        .to_owned()
}

/// Encrypted session. The password is sent only after the certificate was accepted.
pub async fn connect(
    target: &Target,
    login: &Login,
    limit: Duration,
) -> Result<(SqlClient, String), ConnectError> {
    let trust = tds::trust(target).map_err(ConnectError::NoSession)?;
    mark::nothing_sent();
    let work = async {
        let (stream, session) = tds::connect(target, &trust, limit)
            .await
            .map_err(ConnectError::NoSession)?;
        let mut config = Config::new();
        config.host(&target.host);
        config.port(target.port);
        config.application_name("sr-vault-rotation");
        config.encryption(EncryptionLevel::NotSupported); // encrypted below, see tds.rs
        config.authentication(AuthMethod::sql_server(
            &login.username,
            login.password.expose(),
        ));
        config.database(target.option(OPT_DATABASE).unwrap_or("master"));
        let scrub = Scrubber::new([&login.password]);
        mark::password_next();
        match Client::connect(config, stream.compat_write()).await {
            Ok(client) => {
                mark::accepted();
                Ok((client, session))
            }
            Err(SqlError::Server(e)) => {
                Err(ConnectError::SignIn(e.code(), scrub.clean(e.message())))
            }
            Err(e) => Err(ConnectError::NoSession(DriverError::unreachable(
                scrub.clean(&format!("sign-in failed: {e}")),
            ))),
        }
    };
    tokio::time::timeout(limit, work).await.unwrap_or_else(|_| {
        Err(ConnectError::NoSession(DriverError::unreachable(
            "sign-in: time-out",
        )))
    })
}

/// Meaning of a refused sign-in. Numbers that do not decide anything are "not reachable".
fn sign_in_outcome(code: u32, message: &str) -> TestOutcome {
    let blocked = |m: &str| TestOutcome::Blocked(m.to_owned());
    match code {
        18456 => TestOutcome::Rejected,
        18470 => blocked("the login is disabled"),
        18486 => blocked("the login is locked out"),
        18487 => blocked("the password of the login has expired"),
        18488 => blocked("the login must change its password first"),
        4060 | 4064 => blocked("the database cannot be opened with this login"),
        17892 => blocked("a logon trigger refused the login"),
        _ => TestOutcome::Unreachable(format!("SQL Server error {code}: {message}")),
    }
}

fn sign_in_error(e: ConnectError) -> DriverError {
    let (code, message) = match e {
        ConnectError::NoSession(e) => return e,
        ConnectError::SignIn(code, message) => (code, message),
    };
    match sign_in_outcome(code, &message) {
        TestOutcome::Rejected => {
            DriverError::refused("password_rejected", "the server refused the sign-in")
        }
        TestOutcome::Blocked(m) => DriverError::refused("account_blocked", m),
        _ => DriverError::unreachable(message),
    }
}

impl MssqlDriver {
    pub fn new(deny: DenyList) -> Self {
        Self {
            deny,
            timeouts: Timeouts::default(),
        }
    }

    async fn rows(
        &self,
        client: &mut SqlClient,
        query: &'static str,
        params: &[&dyn tiberius::ToSql],
    ) -> Result<Vec<Row>, DriverError> {
        let read = async { client.query(query, params).await?.into_first_result().await };
        match tokio::time::timeout(self.timeouts.command, read).await {
            Ok(Ok(rows)) => Ok(rows),
            Ok(Err(e)) => Err(DriverError::unreachable(format!("a check failed: {e}"))),
            Err(_) => Err(DriverError::unreachable("a check failed: time-out")),
        }
    }

    async fn rights(&self, client: &mut SqlClient) -> Result<Rights, DriverError> {
        let rows = self.rows(client, sql::SELF, &[]).await?;
        let row = rows
            .first()
            .ok_or_else(|| DriverError::unreachable("a check gave no answer"))?;
        Ok(Rights {
            version: text(row, "version"),
            alter_login: yes(row, "alter_login"),
            control_server: yes(row, "control_server"),
            view_definition: yes(row, "view_definition"),
            view_state: yes(row, "view_state"),
            alter_user: yes(row, "alter_user"),
            read_only: text(row, "updateability") == "READ_ONLY",
        })
    }

    async fn account(
        &self,
        client: &mut SqlClient,
        user: bool,
        name: &str,
    ) -> Result<Option<Account>, DriverError> {
        let query = if user { sql::USER } else { sql::LOGIN };
        let rows = self.rows(client, query, &[&name]).await?;
        Ok(rows.first().map(|row| Account {
            name: text(row, "name"),
            // A value that cannot be read counts as the unsafe one.
            disabled: bit(row, "is_disabled").unwrap_or(true),
            policy: bit(row, "is_policy_checked"),
            locked: yes(row, "is_locked"),
            privileged: bit(row, "privileged"),
        }))
    }

    /// The rules every change must pass, checked in the session that makes the change.
    fn allow(
        &self,
        target: &Target,
        access: Access<'_>,
        rights: &Rights,
        account: Option<Account>,
    ) -> Result<Account, DriverError> {
        let user = is_user(target)?;
        let has_right = access.is_own()
            || if user {
                rights.alter_user
            } else {
                rights.alter_login || rights.control_server
            };
        if !has_right {
            let right = if user {
                "ALTER ANY USER in the database"
            } else {
                "ALTER ANY LOGIN on the server"
            };
            return Err(DriverError::refused(
                "missing_right",
                format!("the rotation account needs the right {right}"),
            ));
        }
        let account = account.ok_or_else(|| {
            DriverError::refused(
                "account_not_found",
                if user {
                    "there is no contained database user with a password of this name"
                } else {
                    "there is no SQL login of this name"
                },
            )
        })?;
        self.deny.check(&account.name)?;
        if account.disabled {
            return Err(DriverError::refused(
                "account_disabled",
                "the login is disabled; the password is not changed",
            ));
        }
        if !user && account.privileged != Some(false) {
            if !target.flag(OPT_ALLOW_SYSADMIN)? {
                return Err(DriverError::refused(
                    "privileged_account",
                    "this login is sa, a member of sysadmin or has CONTROL SERVER; \
                     set allow_sysadmin on the target to rotate it",
                ));
            }
            if !access.is_own() && !rights.control_server {
                return Err(DriverError::refused(
                    "missing_right",
                    "the rotation account needs the right CONTROL SERVER to change a login \
                     that is a member of sysadmin or has CONTROL SERVER",
                ));
            }
        }
        if user && rights.read_only {
            return Err(DriverError::refused(
                "read_only",
                "the database is read-only here; use the primary replica or the listener",
            ));
        }
        Ok(account)
    }

    async fn look(
        &self,
        target: &Target,
        access: Access<'_>,
        account: &str,
        out: &mut RotationPrecheck,
    ) -> Result<(), DriverError> {
        self.check_target(target)?;
        self.deny.check(account)?;
        let user = is_user(target)?;
        let (mut client, session) = connect(target, access.login(), self.timeouts.connect)
            .await
            .map_err(|e| {
                out.reachable = matches!(e, ConnectError::SignIn(..));
                sign_in_error(e)
            })?;
        out.reachable = true;
        out.encryption = Some(session);
        let rights = self.rights(&mut client).await?;
        out.server_version = Some(rights.version.clone());
        let found = self.account(&mut client, user, account).await?;
        out.account_exists = match &found {
            Some(_) => Some(true),
            // Without a right the server hides other logins: "not there" is not proven.
            None if rights.alter_login || rights.view_definition || (user && rights.alter_user) => {
                Some(false)
            }
            None => None,
        };
        if let Some(a) = &found {
            out.account_enabled = Some(!a.disabled);
            out.privileged = a.privileged;
            out.policy_checked = a.policy;
            if a.locked {
                out.problems.push(notice(
                    "account_locked",
                    "the login is locked out at the moment",
                ));
            }
        }
        let allowed = self.allow(target, access, &rights, found);
        out.right_present = match &allowed {
            Err(e) if e.code == "missing_right" => Some(false),
            _ => Some(true),
        };
        let allowed = allowed?;
        if rights.view_state {
            let in_db = i32::from(user);
            let name = allowed.name.as_str();
            let rows = self
                .rows(&mut client, sql::SESSIONS, &[&name, &in_db])
                .await?;
            let n = rows
                .first()
                .and_then(|r| r.try_get::<i32, _>("n").ok().flatten())
                .and_then(|n| u32::try_from(n).ok());
            out.open_sessions = n;
            if n.is_some_and(|n| n > 0) {
                out.problems.push(notice(
                    "open_sessions",
                    "open sessions go on, but new connections with the old password fail; \
                     use alternating users for applications that keep the password in memory",
                ));
            }
        } else {
            out.problems.push(notice(
                "sessions_not_visible",
                "open sessions cannot be counted without the right VIEW SERVER STATE",
            ));
        }
        client.close().await.ok();
        Ok(())
    }
}

/// What a server error on ALTER means. A severity of 20 or more ends the session, and then it
/// is not certain what was done.
fn change_error(e: &SqlError, scrub: &Scrubber) -> DriverError {
    let SqlError::Server(token) = e else {
        return DriverError::unknown(scrub.clean(&format!("the session broke: {e}")));
    };
    let message = scrub.clean(&format!(
        "SQL Server error {}: {}",
        token.code(),
        token.message()
    ));
    if token.class() >= 20 {
        return DriverError::unknown(message);
    }
    match token.code() {
        // 15113 to 15122 on Windows, 33062 to 33066 on Linux.
        15113..=15122 | 33062..=33066 => DriverError::refused("password_policy", message),
        15151 | 15247 | 15149 | 229 | 300 => DriverError::refused("missing_right", message),
        3906 | 3908 | 976 | 983 => DriverError::refused("read_only", message),
        _ => DriverError::refused("refused", message),
    }
}

#[async_trait]
impl Driver for MssqlDriver {
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            own_change: true,
            admin_change: true,
            discovery: true,
            multi_instance: true,
            rules: PasswordRules::MSSQL,
            tested: &["14.", "16."],
            describe_signs_in: true,
            old_password_lingers: false,
        }
    }

    fn check_target(&self, target: &Target) -> Result<(), DriverError> {
        target.only_options(&OPTIONS)?;
        target.flag(OPT_ALLOW_SYSADMIN)?;
        if is_user(target)?
            && target
                .option(OPT_DATABASE)
                .is_none_or(|d| d.eq_ignore_ascii_case("master"))
        {
            return Err(DriverError::config(
                "a contained database user needs the option database",
            ));
        }
        tds::trust(target).map(|_| ())
    }

    /// A database user is another account than a login of the same name. Most servers compare names
    /// without case and width.
    fn account_key(&self, target: &Target, account: &str) -> String {
        let place = match (is_user(target), target.option(OPT_DATABASE)) {
            (Ok(false), _) | (_, None) => target.instance.clone(),
            (_, Some(d)) => format!("{}/{}", target.instance, d.to_lowercase()),
        };
        format!("{place}/{}", sql::folded(account))
    }

    async fn describe(
        &self,
        target: &Target,
        access: Access<'_>,
        account: &str,
    ) -> RotationPrecheck {
        let mut out = empty_precheck(target);
        if let Err(e) = self.look(target, access, account, &mut out).await {
            out.problems.push(blocking(e.code, e.message));
        }
        out
    }

    async fn set(&self, target: &Target, change: Change<'_>) -> Result<(), DriverError> {
        self.check_target(target)?;
        self.deny.check(change.account)?;
        let user = is_user(target)?;
        let signed_in = change.access.login();
        let (mut client, _) = connect(target, signed_in, self.timeouts.connect)
            .await
            .map_err(sign_in_error)?;
        let rights = self.rights(&mut client).await?;
        let found = self.account(&mut client, user, change.account).await?;
        let account = self.allow(target, change.access, &rights, found)?;
        let old = change.access.is_own().then_some(&signed_in.password);
        let kind = if user { "USER" } else { "LOGIN" };
        let statement = sql::alter(kind, &account.name, change.new, old)?;

        // From here on only an answer of the server proves that nothing was changed.
        let scrub = Scrubber::new([change.new, &signed_in.password]);
        let send = async {
            client
                .simple_query(statement.as_str())
                .await?
                .into_results()
                .await
        };
        let result = match tokio::time::timeout(self.timeouts.command, send).await {
            Ok(Ok(_)) => Ok(()),
            Ok(Err(e)) => Err(change_error(&e, &scrub)),
            Err(_) => Err(DriverError::unknown("the change got no answer: time-out")),
        };
        if !matches!(&result, Err(e) if e.certainty == Certainty::Unknown) {
            client.close().await.ok();
        }
        result
    }

    async fn test(&self, target: &Target, login: &Login) -> TestOutcome {
        if let Err(e) = self.check_target(target) {
            return TestOutcome::Unreachable(e.message);
        }
        match connect(target, login, self.timeouts.connect).await {
            Ok((client, _)) => {
                client.close().await.ok();
                TestOutcome::Accepted
            }
            Err(ConnectError::SignIn(code, message)) => sign_in_outcome(code, &message),
            Err(ConnectError::NoSession(e)) => TestOutcome::Unreachable(e.message),
        }
    }

    async fn probe(&self, target: &Target) -> Result<Presented, DriverError> {
        tds::peek(target, self.timeouts.connect).await
    }

    async fn clock(&self, target: &Target, login: &Login) -> Result<Option<TimeMs>, DriverError> {
        self.check_target(target)?;
        let (mut client, _) = connect(target, login, self.timeouts.connect)
            .await
            .map_err(sign_in_error)?;
        let rows = self.rows(&mut client, sql::CLOCK, &[]).await?;
        client.close().await.ok();
        Ok(rows.first().and_then(|r| r.try_get("now").ok().flatten()))
    }

    async fn discover(
        &self,
        target: &Target,
        admin: &Login,
    ) -> Result<Vec<DiscoveredAccount>, DriverError> {
        self.check_target(target)?;
        let user = is_user(target)?;
        let (mut client, _) = connect(target, admin, self.timeouts.connect)
            .await
            .map_err(sign_in_error)?;
        let rights = self.rights(&mut client).await?;
        let complete = rights.view_definition
            || rights.control_server
            || if user {
                rights.alter_user
            } else {
                rights.alter_login
            };
        if !complete {
            return Err(DriverError::refused(
                "missing_right",
                "without ALTER ANY LOGIN or VIEW ANY DEFINITION the server shows only a part \
                 of the accounts",
            ));
        }
        let query = if user { sql::USERS } else { sql::LOGINS };
        let rows = self.rows(&mut client, query, &[]).await?;
        client.close().await.ok();
        Ok(rows
            .iter()
            .map(|row| DiscoveredAccount {
                instance: target.instance.clone(),
                name: text(row, "name"),
                disabled: bit(row, "is_disabled").unwrap_or(false),
                locked: int(row, "is_locked"),
                policy_checked: bit(row, "is_policy_checked"),
                expiration_checked: bit(row, "is_expiration_checked"),
                password_changed_at: row
                    .try_get::<i64, _>("changed")
                    .ok()
                    .flatten()
                    .map(|s| s.saturating_mul(1000)),
                privileged: int(row, "privileged"),
                system: bit(row, "is_system").unwrap_or(false),
            })
            .collect())
    }
}

fn int(row: &Row, name: &str) -> Option<bool> {
    row.try_get::<i32, _>(name).ok().flatten().map(|v| v == 1)
}
