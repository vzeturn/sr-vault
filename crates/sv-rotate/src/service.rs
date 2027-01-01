//! What the server asks about a service before a rotation is possible there: who it is, if it is
//! prepared, and if a password that somebody typed is right. Nothing here changes a target.
//! The trial, which does, is in trial.rs. Contract: docs/services.md.
use crate::driver::{
    Access, DenyList, Driver, DriverError, Presented, Target, TestOutcome, empty_precheck,
};
use crate::engine::{Engine, now_ms};
use crate::scrub::Scrubber;
use crate::secret::Login;
use crate::signin::{Gate, With, signed_in};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::sync::Arc;
use sv_types::{RotationPrecheck, TimeMs};

/// More than this between the clocks is a warning.
const CLOCK_LIMIT: TimeMs = 120_000;

/// A target with the way its passwords are changed.
#[derive(Clone)]
pub struct Service {
    pub driver: Arc<dyn Driver>,
    pub instances: Vec<Target>,
    /// The rotation account. None: every account changes its own password.
    pub admin: Option<Login>,
    /// As in `engine::Job`.
    pub admin_version: String,
    /// `check_credential` may sign in to accounts with administrator rights, for example `sa`.
    pub allow_privileged: bool,
}
impl Service {
    fn gate<'a>(&'a self, engine: &'a Engine) -> Gate<'a> {
        engine.gate(self.driver.as_ref(), &self.admin_version)
    }
}

/// The certificate or host key of an address. Needs no trust in the options, sends no account name
/// and no password, and changes nothing.
pub async fn probe(driver: &dyn Driver, address: &Target) -> Result<Presented, DriverError> {
    driver.probe(address).await
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckCode {
    /// The options of the target.
    Settings,
    Reachable,
    /// The certificate or host key is the confirmed one.
    Trust,
    Encryption,
    /// The rotation account signs in; without one the trial account.
    SignIn,
    Version,
    /// The right to change the trial account.
    Right,
    /// It exists, may sign in and has no administrator rights.
    TrialAccount,
    /// The password policy of the server applies to the trial account.
    Policy,
    /// The clocks of target and vault agree.
    Clock,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckState {
    Ok,
    /// Does not stop the trial, but somebody should know.
    Warning,
    Failed,
    /// Not reached, because something before it failed. Never counts as passed.
    Unknown,
}

/// One line of the checklist. `code` and `problem` choose the repair in the guide.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckItem {
    pub instance: String,
    pub code: CheckCode,
    pub state: CheckState,
    /// Code of the driver, for example "missing_right" or "tls_not_trusted".
    pub problem: Option<String>,
    /// What was seen, or what is wrong.
    pub message: String,
}

/// Is this checklist good enough for the trial?
pub fn passes(items: &[CheckItem]) -> bool {
    let good = |i: &CheckItem| matches!(i.state, CheckState::Ok | CheckState::Warning);
    !items.is_empty() && items.iter().all(good)
}

/// The item that a problem of a driver belongs to.
fn item_of(code: &str, reachable: bool) -> CheckCode {
    match code {
        "config" => CheckCode::Settings,
        "unreachable" if !reachable => CheckCode::Reachable,
        "tls_not_trusted" | "host_key_not_trusted" => CheckCode::Trust,
        "tls_not_offered" => CheckCode::Encryption,
        "password_rejected" | "account_blocked" | "password_not_checked" => CheckCode::SignIn,
        code if not_made(code) => CheckCode::SignIn,
        "not_supported" => CheckCode::Version,
        "account_not_found" | "account_disabled" | "account_locked" | "several_accounts"
        | "hosts_not_visible" | "privileged_account" | "denied_account" => CheckCode::TrialAccount,
        _ => CheckCode::Right,
    }
}

/// The count of sign-ins stopped this one, or it could not be recorded.
fn not_made(code: &str) -> bool {
    matches!(code, "sign_in_limit" | "rotation_account_stopped" | "store")
}

/// The read-only checklist for every instance, with the trial account as the account to change.
/// Stops at the first refusal of an account: instances that count for the same one (controllers of
/// one domain) are not asked any more.
pub async fn check_service(engine: &Engine, service: &Service, trial: &Login) -> Vec<CheckItem> {
    let mut out = Vec::new();
    let mut refused = HashSet::new();
    let signs_in = service.admin.as_ref().unwrap_or(trial);
    for target in &service.instances {
        let key = service.driver.account_key(target, &signs_in.username);
        if refused.contains(&key) {
            let mut list = List::new(target);
            list.not_checked(Some("password_rejected"));
            out.extend(list.items);
            continue;
        }
        let items = check_instance(engine, service, target, trial).await;
        let refusal = |i: &CheckItem| i.problem.as_deref() == Some("password_rejected");
        if items.iter().any(refusal) {
            refused.insert(key);
        }
        out.extend(items);
    }
    out
}

struct List<'a> {
    instance: &'a str,
    items: Vec<CheckItem>,
}
impl<'a> List<'a> {
    fn new(target: &'a Target) -> Self {
        Self {
            instance: &target.instance,
            items: Vec::new(),
        }
    }
    /// `refused`: another instance has refused the same sign-in.
    fn not_checked(&mut self, refused: Option<&str>) {
        for code in [
            CheckCode::Reachable,
            CheckCode::Trust,
            CheckCode::Encryption,
            CheckCode::SignIn,
            CheckCode::Right,
            CheckCode::TrialAccount,
        ] {
            let (problem, text) = match refused {
                Some(p) if code == CheckCode::SignIn => (
                    Some(p),
                    "another instance has refused this password for the same account",
                ),
                _ => (None, "not checked"),
            };
            self.add(code, CheckState::Unknown, problem, text);
        }
    }
    fn add(&mut self, code: CheckCode, state: CheckState, problem: Option<&str>, message: &str) {
        self.items.push(CheckItem {
            instance: self.instance.to_owned(),
            code,
            state,
            problem: problem.map(str::to_owned),
            message: message.to_owned(),
        });
    }
}

async fn check_instance(
    engine: &Engine,
    service: &Service,
    target: &Target,
    trial: &Login,
) -> Vec<CheckItem> {
    use CheckCode as Code;
    use CheckState::{Failed, Ok as Good, Unknown, Warning};
    let driver = &service.driver;
    let caps = driver.capabilities();
    let access = service
        .admin
        .as_ref()
        .map_or(Access::Own(trial), Access::Admin);
    let mut list = List::new(target);
    let same = service.admin.as_ref().is_some_and(|a| {
        let key = |name: &str| driver.account_key(target, name);
        key(&a.username) == key(&trial.username)
    });
    let settings = if same {
        Err(DriverError::config(
            "the trial account and the rotation account must be two accounts",
        ))
    } else if service.admin.is_some() && !caps.admin_change
        || service.admin.is_none() && !caps.own_change
    {
        Err(DriverError::config(
            "this kind of target does not know this way to change a password",
        ))
    } else if service.instances.len() > 1 && !caps.multi_instance {
        Err(DriverError::config(
            "this kind of target has one address; several ones cannot be changed together",
        ))
    } else {
        driver.check_target(target)
    };
    if let Err(e) = settings {
        list.add(Code::Settings, Failed, Some(e.code), &e.message);
        list.not_checked(None);
        return list.items;
    }
    let gate = service.gate(engine);
    let seen = gate
        .describe_or_say(target, access, &trial.username, With::TYPED)
        .await;
    let scrub = Scrubber::new([&trial.password, &access.login().password]);
    let stop: Vec<_> = seen
        .problems
        .iter()
        .filter(|p| p.blocking || p.code == "account_locked")
        .map(|p| (item_of(&p.code, seen.reachable), p))
        .collect();
    let failed = |code: Code| stop.iter().find(|s| s.0 == code).map(|s| s.1);
    let clean = stop.is_empty();
    let inside = signed_in(&seen);
    let asked = failed(Code::SignIn).is_some_and(|p| !not_made(&p.code));
    let secure = inside || seen.encryption.is_some() || asked;
    let reached = secure
        || seen.reachable
        || failed(Code::Trust).is_some()
        || failed(Code::Encryption).is_some();
    let known = |yes: bool| if yes { Good } else { Unknown };
    let fact = |v: Option<bool>| match v {
        Some(true) => Good,
        Some(false) => Failed,
        None if clean => Warning,
        None => Unknown,
    };
    let exists = match (seen.account_exists, seen.account_enabled, seen.privileged) {
        (Some(false), ..) | (_, Some(false), _) | (.., Some(true)) => Some(false),
        (e, ..) => e,
    };
    let version = seen.server_version.as_deref();
    let tested = version.is_some_and(|v| caps.tested.iter().any(|t| v.starts_with(t)));
    let encryption = seen.encryption.as_deref().unwrap_or_default();
    let lines = [
        (Code::Settings, Good, ""),
        (Code::Reachable, known(reached), ""),
        (Code::Trust, known(secure), ""),
        (Code::Encryption, known(secure), encryption),
        (
            Code::SignIn,
            known(inside),
            access.login().username.as_str(),
        ),
        (
            Code::Version,
            match version {
                Some(_) if tested || caps.tested.is_empty() => Good,
                Some(_) => Warning,
                None => Unknown,
            },
            version.unwrap_or_default(),
        ),
        (Code::Right, fact(seen.right_present), ""),
        (Code::TrialAccount, fact(exists), trial.username.as_str()),
    ];
    for (code, state, text) in lines {
        if let Some(p) = failed(code) {
            list.add(code, Failed, Some(&p.code), &scrub.clean(&p.message));
        } else if code == Code::Version && version.is_none() && (caps.tested.is_empty() || inside) {
            // This kind of target does not tell its version.
        } else {
            let hosts = seen.problems.iter().find(|p| p.code == "hosts_not_visible");
            let (state, problem) = match (code, state) {
                (Code::TrialAccount, Failed) if seen.privileged == Some(true) => {
                    (Failed, Some("trial_account_privileged"))
                }
                (Code::TrialAccount, Good) if hosts.is_some() => {
                    (Warning, Some("hosts_not_visible"))
                }
                (Code::Version, Warning) => (Warning, Some("version_not_tested")),
                (_, Warning) => (Warning, Some("not_visible")),
                (_, s) => (s, None),
            };
            list.add(code, state, problem, text);
        }
    }
    match seen.policy_checked {
        Some(true) => list.add(Code::Policy, Good, None, ""),
        Some(false) => list.add(Code::Policy, Warning, Some("policy_off"), ""),
        None => {}
    }
    if inside {
        clock(gate, target, access, &mut list).await;
    }
    list.items
}

async fn clock(gate: Gate<'_>, target: &Target, access: Access<'_>, list: &mut List<'_>) {
    let before = now_ms();
    let told = gate.clock(target, access, With::TYPED).await;
    let now = before + (now_ms() - before) / 2;
    let (state, problem, text) = match told {
        Ok(Some(t)) => {
            let seconds = (t - now) / 1000;
            let text = format!("{seconds} s apart from the vault");
            if (t - now).abs() <= CLOCK_LIMIT {
                (CheckState::Ok, None, text)
            } else {
                (CheckState::Warning, Some("clock_differs"), text)
            }
        }
        Ok(None) => return,
        Err(_) => (CheckState::Warning, Some("not_visible"), String::new()),
    };
    list.add(CheckCode::Clock, state, problem, &text);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignIn {
    Accepted,
    Refused,
    /// Locked, expired, or not let in from here. Says nothing about the password.
    Blocked,
    /// No answer, or none that proves anything.
    Unreachable,
    /// No sign-in was made, see `problem`.
    NotTried,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CredentialInstance {
    pub instance: String,
    pub sign_in: SignIn,
    /// Why the sign-in was not accepted.
    pub problem: Option<String>,
    pub message: Option<String>,
    /// Exists, enabled, privileged, open sessions, and the problems: locked, several MySQL hosts,
    /// on the deny list, no right.
    pub facts: RotationPrecheck,
}

/// Result of a check of account and password. Never holds the password.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CredentialCheck {
    pub account: String,
    pub checked_at: TimeMs,
    pub instances: Vec<CredentialInstance>,
}
impl CredentialCheck {
    /// Every instance accepted a real sign-in with this password.
    pub fn valid(&self) -> bool {
        let good = |i: &CredentialInstance| i.sign_in == SignIn::Accepted;
        !self.instances.is_empty() && self.instances.iter().all(good)
    }
    /// Valid, and nothing that was seen would stop a rotation.
    pub fn can_rotate(&self) -> bool {
        let stop = |i: &CredentialInstance| i.facts.problems.iter().any(|p| p.blocking);
        self.valid() && !self.instances.iter().any(stop)
    }
}

/// One real sign-in with exactly these values per instance, and what the target tells about the
/// account. Changes nothing. An account that is locked, disabled, on the deny list or has
/// administrator rights is not tried, and no account after two sign-ins without success. Instances
/// that count for the same account (controllers of one domain) are asked only until the first
/// refusal.
pub async fn check_credential(
    engine: &Engine,
    service: &Service,
    login: &Login,
) -> CredentialCheck {
    let mut refused = HashSet::new();
    let mut instances = Vec::new();
    for target in &service.instances {
        let key = service.driver.account_key(target, &login.username);
        let one = if refused.contains(&key) {
            let facts = empty_precheck(target);
            let text = "another instance has refused this password for the same account";
            answer(facts, SignIn::NotTried, Some("password_rejected"), text)
        } else {
            credential(engine, service, target, login).await
        };
        if one.sign_in == SignIn::Refused {
            refused.insert(key);
        }
        instances.push(one);
    }
    CredentialCheck {
        account: login.username.clone(),
        checked_at: now_ms(),
        instances,
    }
}

fn answer(
    facts: RotationPrecheck,
    sign_in: SignIn,
    problem: Option<&str>,
    message: &str,
) -> CredentialInstance {
    CredentialInstance {
        instance: facts.instance.clone(),
        sign_in,
        problem: problem.map(str::to_owned),
        message: problem.is_some().then(|| message.to_owned()),
        facts,
    }
}

/// Facts that make a sign-in senseless or dangerous for the account.
fn keep_away(p: &RotationPrecheck) -> Option<(String, String)> {
    let stop = |c: &str| {
        matches!(
            c,
            "config"
                | "denied_account"
                | "account_not_found"
                | "account_disabled"
                | "account_locked"
                | "several_accounts"
                | "not_supported"
        ) || c == "unreachable" && !p.reachable
    };
    let found = p.problems.iter().find(|x| stop(&x.code))?;
    Some((found.code.clone(), found.message.clone()))
}

/// Names that have every right on their kind of server, for a target that does not tell it.
fn well_known(account: &str) -> bool {
    matches!(
        DenyList::fold(account).as_str(),
        "sa" | "root" | "postgres" | "administrator" | "krbtgt"
    )
}

/// Wrong tries can lock this account, and nobody may be left who can unlock it.
fn privileged(service: &Service, facts: &RotationPrecheck, account: &str) -> bool {
    let told = facts
        .problems
        .iter()
        .any(|p| p.code == "privileged_account");
    let yes = told || facts.privileged.unwrap_or_else(|| well_known(account));
    yes && !service.allow_privileged
}

async fn credential(
    engine: &Engine,
    service: &Service,
    target: &Target,
    login: &Login,
) -> CredentialInstance {
    let gate = service.gate(engine);
    let admin = service.admin.as_ref();
    let access = admin.map_or(Access::Own(login), Access::Admin);
    let is_sign_in = admin.is_none() && service.driver.capabilities().describe_signs_in;
    let keep_off = |facts| {
        let text = "an account with administrator rights is not tried; the service can allow it";
        answer(facts, SignIn::NotTried, Some("privileged_account"), text)
    };
    if is_sign_in && !service.allow_privileged && well_known(&login.username) {
        return keep_off(empty_precheck(target));
    }
    let mut facts = gate
        .describe_or_say(target, access, &login.username, With::TYPED)
        .await;
    let scrub = Scrubber::new([&login.password, &access.login().password]);
    for p in &mut facts.problems {
        p.message = scrub.clean(&p.message);
    }
    let one = |code: &str| facts.problems.iter().find(|p| p.code == code).cloned();
    if is_sign_in {
        // The look itself was the sign-in.
        for (code, state) in [
            ("password_rejected", SignIn::Refused),
            ("account_blocked", SignIn::Blocked),
            ("password_not_checked", SignIn::Unreachable),
        ] {
            if let Some(p) = one(code) {
                return answer(facts, state, Some(&p.code), &p.message);
            }
        }
        if signed_in(&facts) {
            return answer(facts, SignIn::Accepted, None, "");
        }
        let (code, text) = keep_away(&facts).unwrap_or_else(|| {
            let first = facts.problems.iter().find(|p| p.blocking);
            first.map_or_else(Default::default, |p| (p.code.clone(), p.message.clone()))
        });
        let state = if code == "unreachable" {
            SignIn::Unreachable
        } else {
            SignIn::NotTried
        };
        return answer(facts, state, Some(&code), &text);
    }
    if admin.is_some() && !signed_in(&facts) {
        // These are about the rotation account, not about the account that is checked.
        for p in &mut facts.problems {
            if matches!(
                p.code.as_str(),
                "password_rejected" | "account_blocked" | "password_not_checked"
            ) {
                p.code = "rotation_account_refused".into();
            }
        }
    }
    let unseen = (admin.is_some() && !signed_in(&facts))
        .then(|| facts.problems.iter().find(|p| p.blocking))
        .flatten();
    // Without the rotation account nobody knows if it is locked or has administrator rights.
    let unseen = unseen.map(|p| (p.code.clone(), p.message.clone()));
    if let Some((code, text)) = keep_away(&facts).or(unseen) {
        let state = if code == "unreachable" {
            SignIn::Unreachable
        } else {
            SignIn::NotTried
        };
        return answer(facts, state, Some(&code), &text);
    }
    if privileged(service, &facts, &login.username) {
        return keep_off(facts);
    }
    let outcome = match gate.test(target, login, With::TYPED).await {
        Ok(outcome) => outcome,
        Err(stop) => {
            let e = DriverError::from(stop);
            return answer(facts, SignIn::NotTried, Some(e.code), &e.message);
        }
    };
    match outcome {
        TestOutcome::Accepted => answer(facts, SignIn::Accepted, None, ""),
        TestOutcome::Rejected => {
            let text = "the server refused the sign-in";
            answer(facts, SignIn::Refused, Some("password_rejected"), text)
        }
        TestOutcome::Blocked(m) => answer(
            facts,
            SignIn::Blocked,
            Some("account_blocked"),
            &scrub.clean(&m),
        ),
        TestOutcome::Unreachable(m) => answer(
            facts,
            SignIn::Unreachable,
            Some("unreachable"),
            &scrub.clean(&m),
        ),
    }
}
