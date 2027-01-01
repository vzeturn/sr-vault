//! PostgreSQL 14 to 18, sign-in with SCRAM-SHA-256 over TLS. A role is changed with ALTER ROLE by a rotation
//! account with CREATEROLE (from 16 on also the ADMIN option on that role), or by the role itself.
//! Superusers, roles that can become one, roles of the server and the deny list are never changed.
use super::postgres_sql::{self as sql, ADMIN_OPTION_SINCE, Role, Server};
use super::postgres_tls::{self, Session};
use crate::driver::{
    Access, Capabilities, Change, DenyList, Driver, DriverError, Presented, Target, TestOutcome,
    Timeouts, blocking, empty_precheck, notice,
};
use crate::password::PasswordRules;
use crate::scrub::Scrubber;
use crate::secret::Login;
use crate::tls;
use async_trait::async_trait;
use sv_types::{DiscoveredAccount, RotationPrecheck, TimeMs};
use tokio_postgres::Row;
use tokio_postgres::types::ToSql;

/// The database to sign in to. Roles belong to the whole server, so any database is good.
pub const OPT_DATABASE: &str = "database";
const DATABASE: &str = "postgres";
const OPTIONS: [&str; 4] = [
    tls::OPT_CA,
    tls::OPT_FINGERPRINT,
    tls::OPT_SERVER_NAME,
    OPT_DATABASE,
];

pub struct PostgresDriver {
    deny: DenyList,
    pub timeouts: Timeouts,
}

impl PostgresDriver {
    pub fn new(deny: DenyList) -> Self {
        Self {
            deny,
            timeouts: Timeouts::default(),
        }
    }

    async fn connect(&self, target: &Target, login: &Login) -> Result<Session, DriverError> {
        let database = target.option(OPT_DATABASE).unwrap_or(DATABASE);
        postgres_tls::connect(target, login, database, self.timeouts.connect).await
    }

    async fn rows(
        &self,
        session: &Session,
        query: &str,
        values: &[&(dyn ToSql + Sync)],
    ) -> Result<Vec<Row>, DriverError> {
        let read = session.client.query(query, values);
        match tokio::time::timeout(self.timeouts.command, read).await {
            Ok(Ok(rows)) => Ok(rows),
            Ok(Err(e)) => Err(DriverError::unreachable(tls::plain(&format!(
                "reading failed: {}",
                e.as_db_error()
                    .map_or_else(|| e.to_string(), |d| d.message().to_owned())
            )))),
            Err(_) => Err(DriverError::unreachable("reading: time-out")),
        }
    }

    async fn server(&self, session: &Session) -> Result<Server, DriverError> {
        let rows = self.rows(session, sql::SERVER, &[]).await?;
        Server::read(rows.first().ok_or_else(sql::unreadable)?)
    }

    async fn role(&self, session: &Session, name: &str) -> Result<Option<Role>, DriverError> {
        let rows = self.rows(session, sql::ROLE, &[&name]).await?;
        rows.first().map(Role::read).transpose()
    }

    /// The deny list and the roles of the server itself.
    fn never_changed(&self, account: &str) -> Result<(), DriverError> {
        self.deny.check(account)?;
        if account.to_ascii_lowercase().starts_with("pg_") {
            return Err(denied("roles named pg_* belong to the server"));
        }
        Ok(())
    }

    /// May this session change the password of this role? The first reason against it.
    fn allow(
        &self,
        access: Access<'_>,
        server: &Server,
        role: Option<Role>,
        account: &str,
    ) -> Result<Role, DriverError> {
        if access.is_own() {
            if access.login().username != account {
                return Err(denied("a sign-in of its own changes only itself"));
            }
        } else if server.me == account {
            return Err(denied(
                "the rotation account changes its own password only in its own rotation",
            ));
        } else if !server.superuser && !server.createrole {
            return Err(missing_right("the rotation account needs CREATEROLE"));
        }
        let Some(role) = role else {
            return Err(DriverError::refused(
                "account_not_found",
                "no role of this name",
            ));
        };
        self.never_changed(&role.name)?;
        if role.superuser || role.super_member {
            return Err(DriverError::refused(
                "privileged_account",
                "superusers, and roles that can become one or reach the files of the server, \
                 are never changed",
            ));
        }
        if !role.can_login {
            return Err(disabled("the role cannot sign in (NOLOGIN)"));
        }
        if role.expired {
            return Err(disabled(
                "the password of this role is past its VALID UNTIL date, and a new password \
                 does not move that date",
            ));
        }
        if !access.is_own() && !server.superuser {
            if server.version >= ADMIN_OPTION_SINCE && !role.admin_option {
                return Err(missing_right(
                    "the rotation account needs the ADMIN option on this role",
                ));
            }
            if server.version < ADMIN_OPTION_SINCE && role.replication {
                return Err(missing_right(
                    "before version 16 only a superuser changes a role with REPLICATION or \
                     BYPASSRLS",
                ));
            }
        }
        if server.read_only {
            return Err(DriverError::refused(
                "read_only",
                "this server takes no changes: a standby, or set to read only",
            ));
        }
        Ok(role)
    }

    async fn look(
        &self,
        target: &Target,
        access: Access<'_>,
        account: &str,
        out: &mut RotationPrecheck,
    ) -> Result<(), DriverError> {
        self.check_target(target)?;
        self.never_changed(account)?;
        let session = match self.connect(target, access.login()).await {
            Ok(s) => s,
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
        out.encryption = Some(session.encryption.clone());
        let seen = self.read(&session, access, account, out).await;
        session.close().await;
        seen
    }

    async fn read(
        &self,
        session: &Session,
        access: Access<'_>,
        account: &str,
        out: &mut RotationPrecheck,
    ) -> Result<(), DriverError> {
        let server = self.server(session).await?;
        out.server_version = Some(server.version_text());
        if server.hash != "scram-sha-256" {
            out.problems.push(notice(
                "password_encryption",
                "password_encryption of this server is not scram-sha-256: the vault sends a \
                 SCRAM verifier, other ways of setting a password there may not",
            ));
        }
        let role = self.role(session, account).await?;
        out.account_exists = Some(role.is_some());
        if let Some(r) = &role {
            out.account_enabled = Some(r.can_login && !r.expired);
            out.privileged = Some(r.superuser || r.super_member);
            let open = u32::try_from(r.sessions).unwrap_or(u32::MAX);
            out.open_sessions = Some(open);
            if r.expires && !r.expired {
                out.problems.push(notice(
                    "password_expires",
                    "the role has a VALID UNTIL date; a new password does not move it",
                ));
            }
            if open > 0 {
                out.problems.push(notice(
                    "open_sessions",
                    "open sessions go on, but new connections with the old password fail; use \
                     alternating users for applications that keep the password in memory",
                ));
            }
        }
        match self.allow(access, &server, role, account) {
            Ok(_) => out.right_present = Some(true),
            Err(e) => {
                out.right_present = (e.code == "missing_right").then_some(false);
                return Err(e);
            }
        }
        Ok(())
    }

    async fn send(
        &self,
        session: &Session,
        target_account: &str,
        change: &Change<'_>,
    ) -> Result<(), DriverError> {
        let statement = sql::alter(target_account, change.new)?;
        let scrub = Scrubber::new([change.new, &change.access.login().password]);
        let send = session.client.batch_execute(&statement);
        // From here on only an answer of the server proves that nothing was changed.
        match tokio::time::timeout(self.timeouts.command, send).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => Err(sql::after_sending(&e, &scrub)),
            Err(_) => Err(DriverError::unknown("the change got no answer: time-out")),
        }
    }

    async fn accounts(&self, session: &Session) -> Result<Vec<Row>, DriverError> {
        self.rows(session, sql::ACCOUNTS, &[]).await
    }
}

fn denied(message: &str) -> DriverError {
    DriverError::refused("denied_account", message)
}
fn missing_right(message: &str) -> DriverError {
    DriverError::refused("missing_right", message)
}
fn disabled(message: &str) -> DriverError {
    DriverError::refused("account_disabled", message)
}

#[async_trait]
impl Driver for PostgresDriver {
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            own_change: true,
            admin_change: true,
            discovery: true,
            multi_instance: true,
            rules: PasswordRules::POSTGRES,
            tested: &["14.", "17.", "18."],
            describe_signs_in: true,
            old_password_lingers: false,
        }
    }

    fn check_target(&self, target: &Target) -> Result<(), DriverError> {
        target.only_options(&OPTIONS)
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
        self.never_changed(change.account)?;
        let session = self.connect(target, change.access.login()).await?;
        // Read again just before the change: what the check saw may be old.
        let allowed = async {
            let server = self.server(&session).await?;
            let role = self.role(&session, change.account).await?;
            self.allow(change.access, &server, role, change.account)
        };
        let done = match allowed.await {
            Ok(role) => self.send(&session, &role.name, &change).await,
            Err(e) => Err(e),
        };
        match &done {
            Err(e) if e.code == "no_answer" => session.cut(),
            _ => session.close().await,
        }
        done
    }

    async fn test(&self, target: &Target, login: &Login) -> TestOutcome {
        if let Err(e) = self.check_target(target) {
            return TestOutcome::Unreachable(e.message);
        }
        match self.connect(target, login).await {
            Ok(session) => {
                session.close().await;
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
        postgres_tls::peek(target, self.timeouts.connect).await
    }

    async fn clock(&self, target: &Target, login: &Login) -> Result<Option<TimeMs>, DriverError> {
        self.check_target(target)?;
        let session = self.connect(target, login).await?;
        let rows = self.rows(&session, sql::CLOCK, &[]).await;
        session.close().await;
        Ok(rows?.first().and_then(|r| r.try_get(0).ok()))
    }

    async fn discover(
        &self,
        target: &Target,
        admin: &Login,
    ) -> Result<Vec<DiscoveredAccount>, DriverError> {
        self.check_target(target)?;
        let session = self.connect(target, admin).await?;
        let rows = self.accounts(&session).await;
        session.close().await;
        let mut out = Vec::new();
        for row in rows? {
            let bad = |_| sql::unreadable();
            out.push(DiscoveredAccount {
                instance: target.instance.clone(),
                name: row.try_get(0).map_err(bad)?,
                privileged: Some(row.try_get(1).map_err(bad)?),
                system: row.try_get(2).map_err(bad)?,
                disabled: row.try_get(3).map_err(bad)?,
                expiration_checked: Some(row.try_get(4).map_err(bad)?),
                locked: None,
                policy_checked: None,
                password_changed_at: None,
            });
        }
        Ok(out)
    }
}

#[cfg(test)]
#[path = "postgres_tests.rs"]
mod tests;
