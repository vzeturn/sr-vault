//! MySQL 8.0 and 8.4, MariaDB 10.11 and 11.4. An account is user and host; it is changed with ALTER
//! USER by a rotation account with CREATE USER and SELECT on `mysql.*`. root, the accounts of the
//! server, accounts with high rights, accounts without a password plugin and the deny list are never
//! changed.
use super::mysql_sql::{self as sql, Account, Form, Grant, Server, cell};
use super::mysql_wire::{self as wire, CACHING_SHA2, Conn, NATIVE, QueryError, Row};
use crate::driver::{
    Access, Capabilities, Change, DenyList, Driver, DriverError, Presented, Target, TestOutcome,
    Timeouts, blocking, empty_precheck, notice,
};
use crate::password::PasswordRules;
use crate::secret::Login;
use crate::tls;
use async_trait::async_trait;
use std::collections::BTreeSet;
use std::time::Duration;
use sv_types::{DiscoveredAccount, RotationPrecheck, TimeMs};
use zeroize::Zeroizing;

/// More roles behind one account than any set-up has.
const MAX_ROLES: usize = 64;
/// For all reading before the change. With the sign-in and the change itself it stays below the time
/// that the engine waits for a late change.
const BEFORE_CHANGE: Duration = Duration::from_secs(20);

pub struct MysqlDriver {
    deny: DenyList,
    pub timeouts: Timeouts,
}

/// The account that is to be changed, as the server has it.
struct Found {
    user: String,
    host: String,
    plugin: String,
    locked: bool,
    expired: bool,
    several_ways: bool,
    second_password: bool,
    high: bool,
}

fn denied(message: &str) -> DriverError {
    DriverError::refused("denied_account", message)
}
fn missing_right(message: &str) -> DriverError {
    DriverError::refused("missing_right", message)
}
fn another_account() -> DriverError {
    DriverError::refused(
        "account_blocked",
        "the server signed the vault in as another account than the one named: an account of the \
         same name for another host, an anonymous account, or a server that checks no passwords",
    )
}

impl MysqlDriver {
    pub fn new(deny: DenyList) -> Self {
        Self {
            deny,
            timeouts: Timeouts::default(),
        }
    }

    /// Signed in, and the server took the account that the login names.
    async fn connect(&self, target: &Target, login: &Login) -> Result<Conn, DriverError> {
        let meant = sql::account(&login.username)?;
        let mut conn = wire::connect(target, &meant.user, login, self.timeouts.connect).await?;
        let me = self.rows(&mut conn, sql::ME).await?;
        let me = me.first().ok_or_else(sql::unreadable)?;
        if !sql::is_the_account(cell(me, 0)?, &meant) {
            conn.close().await;
            return Err(another_account());
        }
        Ok(conn)
    }

    /// A statement that changes nothing.
    async fn rows(&self, conn: &mut Conn, statement: &str) -> Result<Vec<Row>, DriverError> {
        match tokio::time::timeout(self.timeouts.command, conn.query(statement)).await {
            Ok(Ok(rows)) => Ok(rows),
            Ok(Err(QueryError::Server { code, message })) => Err(match code {
                1044 | 1142 | 1227 => {
                    missing_right("the rotation account needs SELECT on the schema mysql")
                }
                _ => DriverError::unreachable(format!(
                    "reading failed: {code} {}",
                    tls::plain(&message)
                )),
            }),
            Ok(Err(QueryError::Lost(m))) => {
                Err(DriverError::unreachable(format!("reading failed: {m}")))
            }
            Err(_) => Err(DriverError::unreachable("reading: time-out")),
        }
    }

    /// The session set up for the rotation account, and what the server is.
    async fn server(&self, conn: &mut Conn) -> Result<Server, DriverError> {
        for statement in sql::SESSION {
            self.rows(conn, statement).await?;
        }
        let rows = self.rows(conn, sql::SERVER).await?;
        let server = Server::read(rows.first().ok_or_else(sql::unreadable)?)?;
        if server.mariadb {
            self.rows(conn, sql::MARIADB_LIMIT).await?;
        }
        Ok(server)
    }

    /// The deny list and the accounts of the server itself.
    fn never_changed(&self, account: &str) -> Result<Account, DriverError> {
        self.deny.check(account)?;
        let meant = sql::account(account)?;
        self.deny.check(&meant.user)?;
        if sql::built_in(&meant.user) {
            return Err(denied(
                "root and the accounts of the server itself are never changed",
            ));
        }
        Ok(meant)
    }

    async fn grants(&self, conn: &mut Conn, statement: &str) -> Result<Vec<Grant>, DriverError> {
        let rows = self.rows(conn, statement).await?;
        rows.iter().map(|r| sql::grant(cell(r, 0)?)).collect()
    }

    /// High rights of the account itself or of a role it was given, however deep.
    async fn high(
        &self,
        conn: &mut Conn,
        server: &Server,
        user: &str,
        host: &str,
    ) -> Result<bool, DriverError> {
        let mut open = vec![(user.to_owned(), Some(host.to_owned()))];
        let mut seen = BTreeSet::new();
        while let Some(next) = open.pop() {
            if !seen.insert(next.clone()) {
                continue;
            }
            if seen.len() > MAX_ROLES {
                return Err(sql::unreadable());
            }
            let statement = server.grants(&next.0, next.1.as_deref())?;
            for grant in self.grants(conn, &statement).await? {
                if sql::is_high(&grant) {
                    return Ok(true);
                }
                if let Grant::Roles(roles) = grant {
                    open.extend(roles);
                }
            }
        }
        Ok(false)
    }

    /// The one account that is meant. A name with several hosts must come with its host.
    async fn find(
        &self,
        conn: &mut Conn,
        server: &Server,
        meant: &Account,
    ) -> Result<Option<Found>, DriverError> {
        let rows = self.rows(conn, &server.hosts(&meant.user)?).await?;
        let mut hosts = Vec::new();
        for row in &rows {
            // The server compares without trailing blanks in places; this comparison does not.
            if cell(row, 0)? == meant.user {
                hosts.push(cell(row, 1)?.to_owned());
            }
        }
        if let Some(wanted) = &meant.host {
            hosts.retain(|h| h.eq_ignore_ascii_case(wanted));
        }
        if hosts.len() > 1 {
            return Err(DriverError::config(
                "this user name has accounts for several hosts: name the account as user@host",
            ));
        }
        let Some(host) = hosts.pop() else {
            return Ok(None);
        };
        let rows = self.rows(conn, &server.detail(&meant.user, &host)?).await?;
        let row = rows.first().ok_or_else(sql::unreadable)?;
        let flag = |at| match cell(row, at)? {
            "Y" => Ok(true),
            "N" => Ok(false),
            _ => Err(sql::unreadable()),
        };
        let plugin = match cell(row, 0)? {
            "" if server.mariadb => NATIVE,
            plugin => plugin,
        };
        let (locked, expired, several_ways) = (flag(1)?, flag(2)?, flag(3)?);
        let second_password = flag(4)?;
        let high = self.high(conn, server, &meant.user, &host).await?;
        Ok(Some(Found {
            user: meant.user.clone(),
            plugin: plugin.to_owned(),
            host,
            locked,
            expired,
            several_ways,
            second_password,
            high,
        }))
    }

    async fn may_change(&self, conn: &mut Conn) -> Result<bool, DriverError> {
        let grants = self.grants(conn, sql::MY_GRANTS).await?;
        Ok(grants.iter().any(sql::may_change))
    }

    /// A replica, where the rotation account is allowed to see that. Without that right only
    /// read_only tells. No answer at all is an error: nothing is changed then.
    async fn replica(&self, conn: &mut Conn, server: &Server) -> Result<bool, DriverError> {
        let statement = if server.mariadb {
            sql::REPLICA
        } else {
            sql::REPLICA_MYSQL
        };
        match self.rows(conn, statement).await {
            Ok(rows) => Ok(!rows.is_empty()),
            Err(e) if e.code == "missing_right" => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// May the rotation account change this one? The first reason against it.
    fn allow(
        &self,
        server: &Server,
        right: bool,
        replica: bool,
        found: Option<Found>,
    ) -> Result<Found, DriverError> {
        let Some(found) = found else {
            return Err(DriverError::refused(
                "account_not_found",
                "no account of this name and host",
            ));
        };
        let me = Account {
            user: found.user.clone(),
            host: Some(found.host.clone()),
        };
        if sql::is_the_account(&server.me, &me) {
            return Err(denied(
                "the rotation account changes its own password only in its own rotation",
            ));
        }
        // MariaDB gets the hash of mysql_native_password, which would change the plugin of others.
        if found.plugin != NATIVE && (server.mariadb || found.plugin != CACHING_SHA2) {
            return Err(denied(
                "this account does not sign in with caching_sha2_password or \
                 mysql_native_password",
            ));
        }
        if found.several_ways {
            return Err(denied(
                "this account has more than one way to sign in; a new password would remove the \
                 others",
            ));
        }
        if found.second_password {
            return Err(denied(
                "this account still has a second password (RETAIN CURRENT PASSWORD), which a new one \
                 would not end: run ALTER USER ... DISCARD OLD PASSWORD first",
            ));
        }
        if found.high {
            return Err(DriverError::refused(
                "privileged_account",
                "accounts with SUPER, SYSTEM_USER, every right, the right to make accounts, to hand \
                 rights on or to write in every schema or in the schema mysql, themselves or \
                 through a role, are never changed",
            ));
        }
        if !right {
            return Err(missing_right("the rotation account needs CREATE USER"));
        }
        if found.locked {
            return Err(DriverError::refused(
                "account_disabled",
                "the account is locked (ACCOUNT LOCK)",
            ));
        }
        if server.read_only || replica {
            return Err(DriverError::refused(
                "read_only",
                "this server takes no changes: a replica, or set to read only",
            ));
        }
        Ok(found)
    }

    async fn read(
        &self,
        conn: &mut Conn,
        meant: &Account,
        out: &mut RotationPrecheck,
    ) -> Result<(), DriverError> {
        let server = self.server(conn).await?;
        out.server_version = Some(server.version.clone());
        let variables = sql::variables(&self.rows(conn, sql::VARIABLES).await?)?;
        let (checked, problems) = sql::rules(&variables);
        out.policy_checked = Some(checked);
        out.problems.extend(problems);
        let right = self.may_change(conn).await?;
        let found = self.find(conn, &server, meant).await?;
        out.account_exists = Some(found.is_some());
        if let Some(f) = &found {
            out.account_enabled = Some(!f.locked);
            out.privileged = Some(f.high);
            if f.expired {
                out.problems.push(notice(
                    "password_expired",
                    "the password of the account has expired; a new one ends that",
                ));
            }
        }
        let replica = self.replica(conn, &server).await?;
        if let Err(e) = self.allow(&server, right, replica, found) {
            out.right_present = (e.code == "missing_right").then_some(false);
            return Err(e);
        }
        out.right_present = Some(true);
        sql::form(server.mariadb, &variables)?;
        Ok(())
    }

    async fn look(
        &self,
        target: &Target,
        access: Access<'_>,
        account: &str,
        out: &mut RotationPrecheck,
    ) -> Result<(), DriverError> {
        self.check_target(target)?;
        let meant = self.never_changed(account)?;
        let admin = rotation_account(access)?;
        let mut conn = match self.connect(target, admin).await {
            Ok(c) => c,
            Err(e) => {
                // An answer about the sign-in came from a server that was reached.
                out.reachable = matches!(
                    e.code,
                    "password_rejected" | "account_blocked" | "password_not_checked"
                );
                return Err(e);
            }
        };
        out.reachable = true;
        out.encryption = Some(conn.encryption.clone());
        let seen = self.read(&mut conn, &meant, out).await;
        conn.close().await;
        seen
    }

    /// The statement of the change. Everything is read again just before it: what the check saw may
    /// be old.
    async fn prepare(
        &self,
        conn: &mut Conn,
        meant: &Account,
        change: &Change<'_>,
    ) -> Result<Zeroizing<String>, DriverError> {
        let server = self.server(conn).await?;
        let variables = sql::variables(&self.rows(conn, sql::VARIABLES).await?)?;
        let right = self.may_change(conn).await?;
        let found = self.find(conn, &server, meant).await?;
        let replica = self.replica(conn, &server).await?;
        let found = self.allow(&server, right, replica, found)?;
        let form: Form = sql::form(server.mariadb, &variables)?;
        server.alter(&found.user, &found.host, &found.plugin, form, change.new)
    }

    async fn change(
        &self,
        conn: &mut Conn,
        meant: &Account,
        change: &Change<'_>,
    ) -> Result<(), DriverError> {
        let statement = tokio::time::timeout(BEFORE_CHANGE, self.prepare(conn, meant, change))
            .await
            .map_err(|_| {
                DriverError::unreachable("the server is too slow: nothing was changed")
            })??;
        // From here on only an answer of the server proves that nothing was changed. The text of
        // the server is dropped: it can repeat a piece of the statement.
        match tokio::time::timeout(self.timeouts.command, conn.query(&statement)).await {
            Ok(Ok(_)) => Ok(()),
            Ok(Err(QueryError::Server { code, .. })) => Err(match sql::no_change(code) {
                Some((kind, text)) => DriverError::refused(kind, format!("{text} ({code})")),
                None => DriverError::unknown(format!(
                    "the server answered the change with error {code}"
                )),
            }),
            Ok(Err(QueryError::Lost(m))) => Err(DriverError::unknown(format!(
                "the change got no answer: {m}"
            ))),
            Err(_) => Err(DriverError::unknown("the change got no answer: time-out")),
        }
    }

    async fn accounts(
        &self,
        conn: &mut Conn,
        target: &Target,
    ) -> Result<Vec<DiscoveredAccount>, DriverError> {
        let server = self.server(conn).await?;
        let high = self.rows(conn, sql::HIGH).await?;
        let all = if server.mariadb {
            sql::ALL_MARIADB
        } else {
            sql::ALL_MYSQL
        };
        let mut out = Vec::new();
        for row in self.rows(conn, all).await? {
            let (user, host) = (cell(&row, 0)?, cell(&row, 1)?);
            // Anonymous accounts cannot be named.
            if user.is_empty() {
                continue;
            }
            let plugin = row.get(3).cloned().flatten().unwrap_or_default();
            // The server writes the name between quotes as it is, without marking a quote inside.
            let grantee = format!("'{user}'@'{host}'");
            let privileged = high.iter().any(|r| cell(r, 0).is_ok_and(|g| g == grantee));
            out.push(DiscoveredAccount {
                instance: target.instance.clone(),
                name: format!("{user}@{host}"),
                privileged: Some(privileged),
                system: sql::built_in(user)
                    || !(plugin == NATIVE
                        || plugin == CACHING_SHA2
                        || plugin.is_empty() && server.mariadb),
                disabled: cell(&row, 2)? == "Y",
                expiration_checked: None,
                locked: None,
                policy_checked: None,
                password_changed_at: None,
            });
        }
        Ok(out)
    }
}

/// An application account cannot read what it is, so it cannot change its own password here.
fn rotation_account(access: Access<'_>) -> Result<&Login, DriverError> {
    match access {
        Access::Admin(login) => Ok(login),
        Access::Own(_) => Err(DriverError::refused(
            "not_supported",
            "on MySQL and MariaDB a separate rotation account makes the change",
        )),
    }
}

#[async_trait]
impl Driver for MysqlDriver {
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            own_change: false,
            admin_change: true,
            discovery: true,
            multi_instance: true,
            rules: PasswordRules::MYSQL,
            tested: &[
                "MySQL 8.0.",
                "MySQL 8.4.",
                "MariaDB 10.11.",
                "MariaDB 11.4.",
            ],
            describe_signs_in: false,
            old_password_lingers: false,
        }
    }

    fn check_target(&self, target: &Target) -> Result<(), DriverError> {
        target.only_options(&tls::OPTIONS)
    }

    /// The host is left out: "app" and "app@%" can be one account, so one user name at one server
    /// has one owner.
    fn account_key(&self, target: &Target, account: &str) -> String {
        let user = sql::account(account).map_or_else(|_| account.to_owned(), |a| a.user);
        format!("{}/{user}", target.instance)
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
        let meant = self.never_changed(change.account)?;
        let admin = rotation_account(change.access)?;
        let mut conn = self.connect(target, admin).await?;
        let done = self.change(&mut conn, &meant, &change).await;
        // A connection that gave no answer is dropped without a goodbye.
        if !matches!(&done, Err(e) if e.code == "no_answer") {
            conn.close().await;
        }
        done
    }

    async fn test(&self, target: &Target, login: &Login) -> TestOutcome {
        if let Err(e) = self.check_target(target) {
            return TestOutcome::Unreachable(e.message);
        }
        match self.connect(target, login).await {
            Ok(conn) => {
                conn.close().await;
                TestOutcome::Accepted
            }
            Err(e) => match e.code {
                "password_rejected" => TestOutcome::Rejected,
                "account_blocked" | "password_not_checked" => TestOutcome::Blocked(e.message),
                _ => TestOutcome::Unreachable(e.message),
            },
        }
    }

    async fn probe(&self, target: &Target) -> Result<Presented, DriverError> {
        wire::peek(target, self.timeouts.connect).await
    }

    async fn clock(&self, target: &Target, login: &Login) -> Result<Option<TimeMs>, DriverError> {
        self.check_target(target)?;
        let mut conn = self.connect(target, login).await?;
        let rows = self.rows(&mut conn, sql::CLOCK).await;
        conn.close().await;
        Ok(rows?
            .first()
            .and_then(|r| cell(r, 0).ok())
            .and_then(|t| t.parse().ok()))
    }

    async fn discover(
        &self,
        target: &Target,
        admin: &Login,
    ) -> Result<Vec<DiscoveredAccount>, DriverError> {
        self.check_target(target)?;
        let mut conn = self.connect(target, admin).await?;
        let out = self.accounts(&mut conn, target).await;
        conn.close().await;
        out
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "mysql_tests.rs"]
mod tests;
