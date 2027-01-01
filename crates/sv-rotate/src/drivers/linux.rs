//! Local accounts of Linux servers over SSH. A rotation account with a sudo right runs chpasswd; the
//! name and the password go to its standard input. root, system accounts, members of a
//! group that leads to root, accounts with a sudo rule, accounts of a directory, locked or expired
//! accounts, the rotation account and the deny list are never changed.
use super::linux_rules::{self as rules, LOOK, Verdict};
use super::linux_ssh::{self as ssh, Session};
use crate::driver::{
    Access, Capabilities, Change, DenyList, Driver, DriverError, Presented, Target, TestOutcome,
    Timeouts, blocking, empty_precheck, notice,
};
use crate::password::PasswordRules;
use crate::scrub::Scrubber;
use crate::secret::Login;
use async_trait::async_trait;
use std::time::Duration;
use sv_types::{RotationPrecheck, TimeMs};
use zeroize::Zeroizing;

pub use super::linux_ssh::OPT_HOST_KEY;

/// Connection, sign-in and all reads before a change.
const PREPARE: Duration = Duration::from_secs(25);

/// The only command that changes anything. No part of it comes from input.
const CHANGE: &str = "sudo -n /usr/sbin/chpasswd";
const CLOCK: &str = "date +%s";

/// `LOOK` with a limit on the server.
fn look_command() -> &'static str {
    static COMMAND: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    COMMAND.get_or_init(|| format!("exec timeout 20 /bin/sh -c '{LOOK}'"))
}

/// The one line that chpasswd reads. The name was checked: it holds no colon and no line break.
fn change_line(account: &str, password: &str) -> Zeroizing<Vec<u8>> {
    let mut line = Zeroizing::new(Vec::with_capacity(account.len() + password.len() + 2));
    for part in [account, ":", password, "\n"] {
        line.extend_from_slice(part.as_bytes());
    }
    line
}

pub struct LinuxDriver {
    deny: DenyList,
    pub timeouts: Timeouts,
}

/// A signed-in rotation account and what the server says about one account.
struct Looked {
    session: Session,
    text: String,
    verdict: Verdict,
}

fn rotation_account(access: Access<'_>) -> Result<&Login, DriverError> {
    match access {
        Access::Admin(login) => Ok(login),
        Access::Own(_) => Err(DriverError::refused(
            "not_supported",
            "an account of Linux is changed by a rotation account",
        )),
    }
}

impl LinuxDriver {
    pub fn new(deny: DenyList) -> Self {
        Self {
            deny,
            timeouts: Timeouts::default(),
        }
    }

    /// What needs no server.
    fn never_changed(&self, account: &str, admin: &Login) -> Result<(), DriverError> {
        self.deny.check(account)?;
        rules::account_name(account)?;
        if account == "root" || account == admin.username {
            return Err(DriverError::refused(
                "privileged_account",
                "root and the rotation account are never changed",
            ));
        }
        Ok(())
    }

    async fn connect(&self, target: &Target, login: &Login) -> Result<Session, DriverError> {
        Session::signed_in(target, login, self.timeouts.connect).await
    }

    /// Read-only. The name was checked and goes to standard input.
    async fn look(
        &self,
        target: &Target,
        admin: &Login,
        account: &str,
    ) -> Result<Looked, DriverError> {
        let all = async {
            let session = self.connect(target, admin).await?;
            let input = format!("{account}\n");
            let ran = session
                .run(look_command(), input.as_bytes(), self.timeouts.command)
                .await?;
            if ran.exit != Some(0) {
                return Err(DriverError::refused(
                    "refused",
                    "the reads on the server did not finish",
                ));
            }
            let text = String::from_utf8_lossy(&ran.out).into_owned();
            let verdict = rules::judge(&text, account, &admin.username, &self.deny);
            Ok(Looked {
                session,
                text,
                verdict,
            })
        };
        tokio::time::timeout(PREPARE, all)
            .await
            .map_err(|_| DriverError::unreachable("the server did not answer in time"))?
    }

    async fn describe_into(
        &self,
        target: &Target,
        access: Access<'_>,
        account: &str,
        out: &mut RotationPrecheck,
    ) -> Result<(), DriverError> {
        self.check_target(target)?;
        let admin = rotation_account(access)?;
        rules::account_name(account)?;
        let looked = self.look(target, admin, account).await?;
        let ident = looked.session.ident();
        let encryption = looked.session.encryption();
        looked.session.close().await;
        out.reachable = true;
        out.encryption = encryption;
        out.server_version = rules::version(&looked.text, ident.as_deref());
        let verdict = looked.verdict;
        out.right_present = verdict.right;
        out.account_exists = verdict.exists;
        out.account_enabled = verdict.enabled;
        out.privileged = verdict.privileged;
        let refusals = verdict.refusals.into_iter();
        out.problems
            .extend(refusals.map(|e| blocking(e.code, e.message)));
        let notices = verdict.notices.into_iter();
        out.problems.extend(notices.map(|(c, m)| notice(c, m)));
        out.problems.push(notice(
            "password_rule_at_change",
            "the password rule of the server cannot be read here; a password that it refuses is \
             told at the change, and the old one stays",
        ));
        Ok(())
    }
}

#[async_trait]
impl Driver for LinuxDriver {
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            own_change: false,
            admin_change: true,
            discovery: false,
            // One service per server: the accounts of two servers are two accounts.
            multi_instance: false,
            rules: PasswordRules::LINUX,
            tested: &["Debian GNU/Linux 13", "AlmaLinux 9."],
            describe_signs_in: false,
            old_password_lingers: false,
        }
    }

    fn check_target(&self, target: &Target) -> Result<(), DriverError> {
        target.only_options(&ssh::OPTIONS)?;
        ssh::pins_for(target).map(drop)
    }

    async fn describe(
        &self,
        target: &Target,
        access: Access<'_>,
        account: &str,
    ) -> RotationPrecheck {
        let mut out = empty_precheck(target);
        if let Err(e) = self.describe_into(target, access, account, &mut out).await {
            // The server answered, so it was reached.
            out.reachable |= !matches!(e.code, "unreachable" | "config" | "not_supported");
            out.problems.push(blocking(e.code, e.message));
        }
        if let Err(e) = self.deny.check(account)
            && !out.problems.iter().any(|p| p.code == e.code)
        {
            out.problems.push(blocking(e.code, e.message));
        }
        out
    }

    async fn set(&self, target: &Target, change: Change<'_>) -> Result<(), DriverError> {
        self.check_target(target)?;
        let admin = rotation_account(change.access)?;
        self.never_changed(change.account, admin)?;
        rules::password(change.new.expose())?;
        let looked = self.look(target, admin, change.account).await?;
        if let Some(refusal) = looked.verdict.refusals.into_iter().next() {
            looked.session.close().await;
            return Err(refusal);
        }
        let line = change_line(change.account, change.new.expose());
        let ran = looked
            .session
            .run(CHANGE, &line, self.timeouts.command)
            .await?;
        let mut said = ran.err;
        said.extend_from_slice(&ran.out);
        let scrubber = Scrubber::new([change.new, &admin.password]);
        let said = rules::clean_lines(&scrubber, &String::from_utf8_lossy(&said));
        let done = rules::change_answer(ran.exit, &said);
        looked.session.close().await;
        done
    }

    async fn test(&self, target: &Target, login: &Login) -> TestOutcome {
        if let Err(e) = self.check_target(target) {
            return TestOutcome::Unreachable(e.message);
        }
        // Signing in is the proof; no command is run, so an account without a shell works too.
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
        ssh::probe(target, self.timeouts.connect).await
    }

    async fn clock(&self, target: &Target, login: &Login) -> Result<Option<TimeMs>, DriverError> {
        self.check_target(target)?;
        let session = self.connect(target, login).await?;
        let ran = session.run(CLOCK, &[], self.timeouts.command).await;
        session.close().await;
        let out = ran?.out;
        let seconds = String::from_utf8_lossy(&out).trim().parse::<i64>().ok();
        Ok(seconds.and_then(|s| s.checked_mul(1000)))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#[path = "linux_ssh_tests.rs"]
mod tests;
