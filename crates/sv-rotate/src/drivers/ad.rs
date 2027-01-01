//! Active Directory over LDAPS. A rotation account with the delegated right "Reset password" sets
//! `unicodePwd` of a user account; the account is proven by a sign-in (simple bind) with the new
//! value. krbtgt, built-in, computer, managed service and administrator accounts, members of the
//! protected groups, the rotation account itself and the deny list are never changed.
use super::ad_conn::{self as conn, Entry, Session};
use super::ad_rules::{self as rules, refused};
use crate::driver::{
    Access, Capabilities, Change, DenyList, Driver, DriverError, Presented, Target, TestOutcome,
    Timeouts, blocking, empty_precheck, notice,
};
use crate::password::{MIN_LENGTH, PasswordRules};
use crate::scrub::Scrubber;
use crate::secret::Login;
use crate::tls;
use async_trait::async_trait;
use ldap3::Scope;
use std::time::Duration;
use sv_types::{DiscoveredAccount, RotationPrecheck, TimeMs};

pub struct ActiveDirectoryDriver {
    deny: DenyList,
    pub timeouts: Timeouts,
    /// Connect, sign-in and every look before the modify, together.
    pub before_modify: Duration,
}

fn admin_of<'a>(access: Access<'a>) -> Result<&'a Login, DriverError> {
    match access {
        Access::Admin(login) => Ok(login),
        Access::Own(_) => Err(refused(
            "not_supported",
            "a password of Active Directory is changed by a rotation account only",
        )),
    }
}

/// A refused sign-in of the rotation account, in the codes of the other drivers.
fn signed_in(outcome: TestOutcome) -> Result<(), DriverError> {
    match outcome {
        TestOutcome::Accepted => Ok(()),
        TestOutcome::Rejected => Err(refused(
            "password_rejected",
            "the domain controller refused the sign-in of the rotation account",
        )),
        TestOutcome::Blocked(why) => Err(DriverError::refused("account_blocked", why)),
        TestOutcome::Unreachable(why) => Err(DriverError::unreachable(why)),
    }
}

fn only_one(mut found: Vec<Entry>) -> Result<Entry, DriverError> {
    match found.len() {
        0 => Err(refused("account_not_found", "no account of this name")),
        1 => found.pop().ok_or_else(|| refused("config", "no account")),
        _ => Err(refused(
            "several_accounts",
            "the name stands for several accounts; write one that names only one",
        )),
    }
}

fn level_text(level: Option<&str>) -> String {
    let name = match level {
        Some("0") => "2000",
        Some("2") => "2003",
        Some("3") => "2008",
        Some("4") => "2008 R2",
        Some("5") => "2012",
        Some("6") => "2012 R2",
        Some("7") => "2016",
        Some("10") => "2025",
        _ => "not known",
    };
    format!(
        "functional level {} ({name})",
        level.map_or("?".into(), tls::plain)
    )
}

impl ActiveDirectoryDriver {
    pub fn new(deny: DenyList) -> Self {
        Self {
            deny,
            timeouts: Timeouts::default(),
            before_modify: Duration::from_secs(25),
        }
    }

    async fn open(&self, target: &Target) -> Result<Session, DriverError> {
        Session::open(target, self.timeouts).await
    }

    async fn sign_in(&self, target: &Target, login: &Login) -> Result<Session, DriverError> {
        let mut session = self.open(target).await?;
        signed_in(session.bind(login).await)?;
        Ok(session)
    }

    /// The names that can be refused without asking the server.
    fn asked(&self, admin: &Login, account: &str) -> Result<(), DriverError> {
        self.deny.check(account)?;
        if DenyList::fold(account) == DenyList::fold(&admin.username) {
            return Err(refused(
                "denied_account",
                "the rotation account is never changed by its own service",
            ));
        }
        Ok(())
    }

    /// The one entry of this account, when it may be changed and a change would be of use. Read
    /// again before every change: what a check saw may be old.
    async fn changeable(
        &self,
        session: &mut Session,
        account: &str,
        out: &mut RotationPrecheck,
    ) -> Result<String, DriverError> {
        let me = session.me().await?;
        let found = session.find(account).await;
        let found = match found {
            Ok(found) => {
                out.account_exists = Some(!found.is_empty());
                only_one(found)?
            }
            Err(e) => return Err(e),
        };
        let seen = found.account();
        let now = session.now.unwrap_or_else(crate::engine::now_ms);
        out.account_enabled = rules::enabled(&seen, now);
        if rules::locked(&seen) == Some(true) {
            out.problems
                .push(notice("account_locked", "the account is locked"));
        }
        let groups = session.groups(&seen.dn).await?;
        if let Err(e) = rules::never_changed(&self.deny, &seen, &groups, &me) {
            if e.code == "privileged_account" {
                out.privileged = Some(true);
            }
            return Err(e);
        }
        out.privileged = Some(false);
        rules::one_spelling(account, seen.sam.as_deref().unwrap_or_default())?;
        rules::usable(&seen, now)?;
        Ok(seen.dn)
    }

    /// The password policy that holds for this account, against what the vault makes.
    async fn policy(
        &self,
        session: &mut Session,
        account: &str,
        out: &mut RotationPrecheck,
    ) -> Result<(), DriverError> {
        let found = only_one(session.find(account).await?)?;
        let (dn, names) = match found.text("msDS-ResultantPSO") {
            Some(pso) => (
                pso,
                [
                    "msDS-MinimumPasswordLength",
                    "msDS-PasswordComplexityEnabled",
                ],
            ),
            None => (session.base.clone(), ["minPwdLength", "pwdProperties"]),
        };
        let read = session
            .search(&dn, Scope::Base, "(objectClass=*)", &names)
            .await
            .unwrap_or_default();
        let value = |name: &str| read.first().and_then(|e| e.text(name));
        let length = value(names[0]).and_then(|v| v.parse::<u32>().ok());
        let complex = value(names[1]).and_then(|v| match names[1] {
            "pwdProperties" => v.parse::<u32>().ok().map(|p| p & 1 != 0),
            _ => Some(v.eq_ignore_ascii_case("TRUE")),
        });
        let (Some(length), Some(complex)) = (length, complex) else {
            out.problems.push(notice(
                "password_policy",
                "the password policy of this account cannot be read by the rotation account",
            ));
            return Ok(());
        };
        out.policy_checked = Some(length > 0 || complex);
        let most = u32::from(PasswordRules::ACTIVE_DIRECTORY.max_length);
        if length > most {
            return Err(DriverError::refused(
                "password_policy",
                format!("the domain wants {length} characters; the vault makes at most {most}"),
            ));
        }
        if length > u32::from(MIN_LENGTH) {
            out.problems.push(notice(
                "password_policy",
                format!(
                    "the domain wants at least {length} characters: set the password length of \
                     every secret of this service to that or more"
                ),
            ));
        }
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
        let admin = admin_of(access)?;
        self.asked(admin, account)?;
        let encryption = conn::handshake(target, self.timeouts.connect).await?;
        let mut session = self.open(target).await?;
        out.reachable = true;
        out.encryption = Some(encryption);
        signed_in(session.bind(admin).await)?;
        // Told only after the sign-in: the vault takes it as the sign that the sign-in worked.
        let level = level_text(session.level.as_deref());
        out.server_version = Some(match &session.vendor {
            Some(v) if v.contains("Samba") => format!("Samba AD DC, {level}"),
            _ => format!("Windows domain controller, {level}"),
        });
        let seen = async {
            self.changeable(&mut session, account, out).await?;
            self.policy(&mut session, account, out).await
        }
        .await;
        session.close().await;
        seen?;
        // "Reset password" is a control access right: no attribute of the account shows it.
        out.problems.push(notice(
            "right_by_trial",
            "that the rotation account may reset this password can be seen only from a change: \
             the trial proves it for the place of the trial account, the first rotation for \
             this account",
        ));
        Ok(())
    }

    /// The engine waits `Engine::settle` (60 s) for a change that may still arrive. So all steps
    /// before the modify share one limit: with the time of one command it stays below that.
    async fn prepare(
        &self,
        target: &Target,
        admin: &Login,
        account: &str,
    ) -> Result<(Session, String), DriverError> {
        let steps = async {
            let mut session = self.sign_in(target, admin).await?;
            let mut unused = empty_precheck(target);
            match self.changeable(&mut session, account, &mut unused).await {
                Ok(dn) => Ok((session, dn)),
                Err(e) => {
                    session.close().await;
                    Err(e)
                }
            }
        };
        tokio::time::timeout(self.before_modify, steps)
            .await
            .unwrap_or_else(|_| Err(DriverError::unreachable("time-out")))
    }

    async fn change(&self, target: &Target, change: &Change<'_>) -> Result<(), DriverError> {
        self.check_target(target)?;
        let admin = admin_of(change.access)?;
        self.asked(admin, change.account)?;
        if change.new.expose().is_empty() {
            return Err(refused("password_policy", "the new password is empty"));
        }
        let (mut session, dn) = self.prepare(target, admin, change.account).await?;
        let done = async {
            let value = rules::unicode_pwd(change.new.expose());
            let (rc, text) = session.replace_password(&dn, &value).await?;
            let scrub = Scrubber::new([change.new, &admin.password]);
            rules::modify_result(rc, &scrub.clean(&text))
        }
        .await;
        session.close().await;
        done
    }
}

#[async_trait]
impl Driver for ActiveDirectoryDriver {
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            own_change: false,
            admin_change: true,
            discovery: true,
            // One domain controller: the others get the change by replication.
            multi_instance: false,
            rules: PasswordRules::ACTIVE_DIRECTORY,
            // Only Samba ran; a Windows server is said to be a version that was not tested.
            tested: &["Samba AD DC, functional level 4"],
            describe_signs_in: false,
            old_password_lingers: true,
        }
    }

    fn check_target(&self, target: &Target) -> Result<(), DriverError> {
        target.only_options(&tls::OPTIONS)?;
        conn::trust(target).map(|_| ())
    }

    async fn describe(
        &self,
        target: &Target,
        access: Access<'_>,
        account: &str,
    ) -> RotationPrecheck {
        let mut out = empty_precheck(target);
        if let Err(e) = self.look(target, access, account, &mut out).await {
            // An answer about the sign-in came from a server that was reached.
            out.reachable |= matches!(e.code, "password_rejected" | "account_blocked");
            out.problems.retain(|p| p.code != e.code);
            out.problems.push(blocking(e.code, e.message));
        }
        out
    }

    /// app, APP and app@example.test are one account of the directory.
    fn account_key(&self, target: &Target, account: &str) -> String {
        format!("{}/{}", target.instance, rules::account_name(account))
    }

    async fn set(&self, target: &Target, change: Change<'_>) -> Result<(), DriverError> {
        self.change(target, &change).await
    }

    async fn test(&self, target: &Target, login: &Login) -> TestOutcome {
        if let Err(e) = self.check_target(target) {
            return TestOutcome::Unreachable(e.message);
        }
        match self.open(target).await {
            Ok(mut session) => {
                let outcome = session.bind(login).await;
                session.close().await;
                outcome
            }
            Err(e) => TestOutcome::Unreachable(e.message),
        }
    }

    async fn probe(&self, target: &Target) -> Result<Presented, DriverError> {
        let limit = self.timeouts.connect;
        let read = async {
            let tcp = tls::dial(target, limit).await?;
            tls::peek(target, tcp, tls::VERSIONS).await
        };
        tokio::time::timeout(limit, read)
            .await
            .unwrap_or_else(|_| Err(DriverError::unreachable("time-out")))
    }

    async fn clock(&self, target: &Target, _login: &Login) -> Result<Option<TimeMs>, DriverError> {
        self.check_target(target)?;
        // The rootDSE tells the time before any sign-in.
        let session = self.open(target).await?;
        let now = session.now;
        session.close().await;
        Ok(now)
    }

    async fn discover(
        &self,
        target: &Target,
        admin: &Login,
    ) -> Result<Vec<DiscoveredAccount>, DriverError> {
        self.check_target(target)?;
        let mut session = self.sign_in(target, admin).await?;
        let now = session.now.unwrap_or_else(crate::engine::now_ms);
        let users = session.users().await;
        session.close().await;
        Ok(users?
            .iter()
            .filter_map(|e| {
                let seen = e.account();
                let admin_marked = seen.admin_count.as_deref().is_some_and(|v| v != "0");
                Some(DiscoveredAccount {
                    instance: target.instance.clone(),
                    name: seen.sam.clone()?,
                    disabled: rules::enabled(&seen, now) != Some(true),
                    locked: rules::locked(&seen),
                    policy_checked: None,
                    expiration_checked: None,
                    password_changed_at: None,
                    // Group membership is looked at for one account at a time, before a change.
                    privileged: admin_marked.then_some(true),
                    system: e.text("sAMAccountName").is_some_and(|n| n == "krbtgt"),
                })
            })
            .collect())
    }
}

#[cfg(test)]
#[path = "ad_tests.rs"]
mod tests;
