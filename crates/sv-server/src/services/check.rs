//! Looks at a service and at one credential. Outgoing connections go only to registered hosts.
use super::{COUNT, REPORT, ServiceRow, change, hash, instance_name, link, not_ready};
use super::{PasswordWay, put, random, read, refuse, service, work};
use crate::error::Fail;
use crate::state::App;
use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, PoisonError};
use sv_core::{AuditEvent, Context};
use sv_rotate::secret::{Login, Secret};
use sv_rotate::service as real;
use sv_rotate::trial::TrialReport;
use sv_types::*;
use tokio::runtime::Handle;

pub(super) const WAIT: TimeMs = 15 * 60_000;
const MOST_FAILED: usize = 3;
/// Of these one person may use so many, so that nobody shuts out the others or locks the account alone.
const MOST_BY_ONE: usize = 2;
const TICKET_LIFE: TimeMs = 10 * 60_000;
const MOST_TICKETS: usize = 1000;

#[derive(Clone, Serialize, Deserialize)]
pub struct ReportRow {
    pub shown: ServiceReport,
    /// What the trial has done, so that it goes on there after a stop.
    pub trial: Option<TrialReport>,
    pub settings: String,
}
pub fn report_key(service: &str, report: &str) -> String {
    format!("{service}/{report}")
}

pub fn probe(app: &App, row: &ServiceRow) -> Result<Vec<ServiceProbe>, Fail> {
    let driver = row.driver(app)?;
    // A name may have got its address only now.
    crate::outbound::refresh(app);
    let mut out = Vec::new();
    let mut bare = row.clone();
    bare.trust.clear();
    for t in bare.targets(app, false, &BTreeMap::new())? {
        let old = row
            .trust
            .iter()
            .find(|x| x.shown.instance == t.instance)
            .and_then(|x| x.shown.fingerprint.clone());
        out.push(
            match Handle::current().block_on(real::probe(driver.as_ref(), &t)) {
                Ok(p) => {
                    let c = p.certificate.as_ref();
                    ServiceProbe {
                        instance: t.instance,
                        reachable: true,
                        kind: Some(row.driver.trust_kind()),
                        changed: old.is_some_and(|o| o != p.fingerprint),
                        fingerprint: Some(p.fingerprint.clone()),
                        subject: c.map(|c| c.subject.clone()),
                        issuer: c.map(|c| c.issuer.clone()),
                        not_before: c.map(|c| c.valid_from),
                        not_after: c.map(|c| c.valid_until),
                        known_ca: false,
                        problem: None,
                    }
                }
                Err(e) => ServiceProbe {
                    instance: t.instance,
                    reachable: false,
                    kind: None,
                    fingerprint: None,
                    subject: None,
                    issuer: None,
                    not_before: None,
                    not_after: None,
                    known_ca: false,
                    changed: false,
                    problem: Some(e.code.to_owned()),
                },
            },
        );
    }
    Ok(out)
}

/// Signs in with the accounts of the vault and looks at rights, encryption and version. Changes nothing there.
pub fn service_check(app: &Arc<App>, ctx: &Context, id: &str) -> Result<ServiceReport, Fail> {
    let (row, _) = service(app, id)?;
    if !row.trusted() {
        return Err(not_ready());
    }
    let _use = app.services.shared(&row.id).ok_or_else(work::busy)?;
    // Both logins are read and held against the deny list before any connection.
    link::logins(app, &row.admin_secret, &row.trial_secret)?;
    let started = app.now();
    let target = work::target(app, &row, &BTreeMap::new())?;
    let trial = link::stored(app, &row.trial_secret)?.login;
    let items =
        Handle::current().block_on(real::check_service(&app.services.engine, &target, &trial));
    let passed = !items.is_empty() && real::passes(&items);
    let settings = row.settings();
    let mut instances = Vec::new();
    for i in &row.instances {
        let name = instance_name(i);
        let mine: Vec<_> = items.iter().filter(|x| x.instance == name).collect();
        let version = mine.iter().find(|x| x.code == real::CheckCode::Version);
        instances.push(InstanceReport {
            instance: name.clone(),
            server_version: version
                .filter(|x| x.problem.is_none())
                .map(|x| x.message.clone()),
            duration_ms: u64::try_from(app.now() - started).unwrap_or(0),
            lines: mine
                .iter()
                .map(|x| CheckLine {
                    code: line_code(x.code).into(),
                    state: match x.state {
                        real::CheckState::Ok => CheckState::Ok,
                        real::CheckState::Warning => CheckState::Warning,
                        real::CheckState::Failed => CheckState::Failed,
                        real::CheckState::Unknown => CheckState::NotTested,
                    },
                    message: x.message.clone(),
                })
                .collect(),
        });
    }
    let now = app.now();
    let (row, _, ()) = change(app, ctx, id, None, |r| {
        if r.settings() != settings {
            return Err(refuse(
                "conflict",
                "The service was changed during the check.",
            ));
        }
        r.last_check = Some(now);
        if passed {
            r.checked_for = Some(settings.clone());
            if !r.ready() {
                r.to(ServiceState::Prepared, None, now);
            }
        } else if r.state == ServiceState::Ready {
            r.to(ServiceState::NeedsCheck, Some("check"), now);
        }
        Ok(())
    })?;
    let report = ServiceReport {
        id: uuid::Uuid::now_v7().to_string(),
        kind: ServiceReportKind::Check,
        passed,
        state: row.state,
        by: ctx.actor.display.clone(),
        started_at: started,
        finished_at: now,
        instances,
    };
    let event = AuditEvent::new("service.check", Outcome::Success)
        .target(id, Some(&row.name))
        .detail("passed", if passed { "yes" } else { "no" });
    let saved = ReportRow {
        shown: report.clone(),
        trial: None,
        settings,
    };
    let op = put(REPORT, &report_key(id, &report.id), &saved, None)?;
    app.vault.kv_write(ctx, vec![op], vec![event])?;
    Ok(report)
}
fn line_code(code: real::CheckCode) -> &'static str {
    use real::CheckCode::*;
    match code {
        Settings => "settings",
        Reachable => "reachable",
        Trust => "trust",
        Encryption => "encryption",
        SignIn => "sign_in",
        Version => "version",
        Right => "rights",
        TrialAccount => "trial_account",
        Policy => "policy",
        Clock => "clock",
    }
}

/// One real sign-in at every instance. Three wrong passwords in 15 minutes, by all people together, are the most:
/// more would lock the account of somebody else.
pub fn sign_in(
    app: &Arc<App>,
    ctx: &Context,
    row: &ServiceRow,
    login: &Login,
    options: &BTreeMap<String, String>,
    secret: Option<&str>,
) -> Result<CredentialCheck, Fail> {
    if options
        .iter()
        .any(|(k, v)| k != "database" || v.len() > 128 || v.chars().any(char::is_control))
    {
        return Err(Fail::invalid());
    }
    // A denied account is not even signed in with.
    if link::denied(app, &login.username)? {
        let event = AuditEvent::new("credential.check", Outcome::Denied);
        app.vault
            .record(ctx, event.target(&row.id, Some(&row.name)))?;
        return Err(link::refused("denied"));
    }
    let _use = app.services.shared(&row.id).ok_or_else(work::busy)?;
    let target = work::target(app, row, options)?;
    let limit = tried_key(row, &login.username);
    let now = app.now();
    // Counted before the sign-in: a stop in between, or two at once, do not give more tries.
    take(app, &limit, now, &ctx.actor.id, 1)?;
    let seen =
        Handle::current().block_on(real::check_credential(&app.services.engine, &target, login));
    let valid = seen.valid();
    let untried = seen
        .instances
        .iter()
        .all(|i| i.sign_in == real::SignIn::NotTried);
    if valid || untried {
        give_back(app, &limit, now, &ctx.actor.id, (1, 0))?;
    }
    let keys: Vec<String> = target
        .instances
        .iter()
        .map(|t| target.driver.account_key(t, &login.username))
        .collect();
    // The name that the server gives back can differ from the typed one.
    let denied = seen
        .instances
        .iter()
        .flat_map(|i| &i.facts.problems)
        .any(|p| p.code == "denied_account");
    let event = AuditEvent::new(
        "credential.check",
        if valid {
            Outcome::Success
        } else {
            Outcome::Failure
        },
    )
    .target(&row.id, Some(&row.name));
    app.vault.record(ctx, event)?;
    Ok(CredentialCheck {
        valid,
        ticket: None,
        ticket_expires_at: None,
        checked_at: app.now(),
        instances: seen
            .instances
            .iter()
            .map(|i| CredentialInstance {
                instance: i.instance.clone(),
                signed_in: i.sign_in == real::SignIn::Accepted,
                exists: i.facts.account_exists,
                enabled: i.facts.account_enabled,
                locked: i
                    .facts
                    .problems
                    .iter()
                    .any(|p| p.code == "account_locked")
                    .then_some(true),
                privileged: i.facts.privileged,
                open_sessions: i.facts.open_sessions,
                hosts: Vec::new(),
                problem: i.problem.clone(),
            })
            .collect(),
        held_by: link::holder(app, ctx, &keys, secret)?,
        denied,
    })
}
pub(super) const LIMITED: &str = "check_limited";
pub(super) fn limited() -> Fail {
    Fail::new(
        StatusCode::TOO_MANY_REQUESTS,
        LIMITED,
        "Too many wrong passwords for this account. Try again later.",
    )
}
/// When somebody tried, and who.
type Tries = Vec<(TimeMs, String)>;

fn one_more(t: &mut Tries, now: TimeMs, person: &str) -> Result<(), Fail> {
    t.retain(|(at, _)| now - at < WAIT);
    let own = t.iter().filter(|(_, by)| by == person).count();
    if t.len() >= MOST_FAILED || own >= MOST_BY_ONE {
        return Err(limited());
    }
    t.push((now, person.to_owned()));
    Ok(())
}
/// Every way to a sign-in with a password that may be wrong counts here: the check and a run that is started again.
pub(super) fn tried_key(row: &ServiceRow, account: &str) -> String {
    let name = sv_rotate::driver::DenyList::fold(account);
    format!("tried:{}", hash(&[row.id.as_bytes(), name.as_bytes()]))
}
/// All `n` or none.
pub(super) fn take(app: &App, key: &str, at: TimeMs, person: &str, n: u32) -> Result<(), Fail> {
    tries(app, key, |t| {
        (0..n).try_for_each(|_| one_more(t, at, person))
    })
}
/// Of the `taken` tries only `used` ones stay.
pub(super) fn give_back(
    app: &App,
    key: &str,
    at: TimeMs,
    person: &str,
    (taken, used): (u32, u32),
) -> Result<(), Fail> {
    tries(app, key, |t| {
        for _ in 0..taken {
            if let Some(i) = t.iter().position(|x| x.0 == at && x.1 == person) {
                t.remove(i);
            }
        }
        t.extend((0..used).map(|_| (at, person.to_owned())));
        Ok(())
    })
}
fn tries(app: &App, key: &str, f: impl Fn(&mut Tries) -> Result<(), Fail>) -> Result<(), Fail> {
    for _ in 0..20 {
        let (mut all, revision): (Tries, u64) = read(app, COUNT, key)?.unwrap_or_default();
        f(&mut all)?;
        let op = put(COUNT, key, &all, Some(revision))?;
        match app
            .vault
            .kv_write(&Context::system("rotation"), vec![op], Vec::new())
        {
            Err(sv_core::Error::StaleRevision) => {}
            other => return Ok(other.map(|_| ())?),
        }
    }
    Err(Fail::internal())
}

/// A check that was good, for the person who made it and for these values only.
#[derive(Clone)]
pub struct Good {
    person: Id,
    service: Id,
    epoch: u32,
    name: String,
    values: String,
    options: BTreeMap<String, String>,
    pub answer: CredentialCheck,
    until: TimeMs,
}
#[derive(Default)]
pub struct Tickets(Mutex<HashMap<String, Good>>);

fn mark(salt: &str, user: &str, word: &str) -> String {
    hash(&[salt.as_bytes(), user.as_bytes(), word.as_bytes()])
}
impl Tickets {
    fn all(&self) -> std::sync::MutexGuard<'_, HashMap<String, Good>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
    pub fn give(
        &self,
        app: &App,
        ctx: &Context,
        row: &ServiceRow,
        request: &CredentialCheckRequest,
        answer: &mut CredentialCheck,
    ) -> Result<(), Fail> {
        let made: [u8; 32] = random()?;
        let ticket: String = made.iter().map(|b| format!("{b:02x}")).collect();
        let until = app.now() + TICKET_LIFE;
        let good = Good {
            person: ctx.actor.id.clone(),
            service: row.id.clone(),
            epoch: row.epoch,
            name: request.secret_name.clone(),
            values: mark(&ticket, &request.account, &request.password),
            options: request.options.clone(),
            answer: answer.clone(),
            until,
        };
        let mut all = self.all();
        let now = app.now();
        all.retain(|_, g| g.until > now);
        if all.len() >= MOST_TICKETS {
            return Ok(());
        }
        all.insert(hash(&[ticket.as_bytes()]), good);
        answer.ticket = Some(ticket);
        answer.ticket_expires_at = Some(until);
        Ok(())
    }
    /// Takes the ticket away: it is good once.
    pub fn take(
        &self,
        app: &App,
        ctx: &Context,
        ticket: &str,
        input: &SecretInput,
    ) -> Result<(Good, AttachService), Fail> {
        let wrong = || {
            refuse(
                "ticket_invalid",
                "This check does not belong to these values.",
            )
        };
        let good = self
            .all()
            .remove(&hash(&[ticket.as_bytes()]))
            .ok_or_else(wrong)?;
        let value = |k: &str| {
            let v = input.values.as_ref().and_then(|v| v.get(k));
            v.map(String::as_str).unwrap_or_default()
        };
        let (row, _) = service(app, &good.service)?;
        let fits = good.until > app.now()
            && good.person == ctx.actor.id
            && good.name == input.name
            && row.ready()
            && row.epoch == good.epoch
            && good.values == mark(ticket, value("username"), value("password"));
        if !fits {
            return Err(wrong());
        }
        let bind = AttachService {
            service_id: Some(good.service.clone()),
            options: good.options.clone(),
        };
        Ok((good, bind))
    }
    pub fn put_back(&self, ticket: &str, good: Good) {
        self.all().insert(hash(&[ticket.as_bytes()]), good);
    }
}

/// A credential that a person has just typed.
pub fn typed(
    app: &Arc<App>,
    ctx: &Context,
    request: &CredentialCheckRequest,
) -> Result<CredentialCheck, Fail> {
    if request.account.trim().is_empty()
        || request.password.is_empty()
        || request.account.len() > 256
        || request.password.len() > 1024
        || request.account.chars().any(char::is_control)
    {
        return Err(Fail::invalid());
    }
    let (row, _) = service(app, &request.service_id)?;
    if !row.ready() {
        return Err(not_ready());
    }
    let login = Login::new(&request.account, Secret::new(request.password.as_str()));
    let mut answer = sign_in(app, ctx, &row, &login, &request.options, None)?;
    if answer.valid {
        app.services
            .tickets
            .give(app, ctx, &row, request, &mut answer)?;
    }
    Ok(answer)
}

pub fn way_has_account(row: &ServiceRow) -> bool {
    row.way == PasswordWay::RotationAccount
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn attack_one_person_uses_up_the_tries_of_an_account() {
        let mut t = Tries::new();
        one_more(&mut t, 1, "eve").unwrap();
        one_more(&mut t, 2, "eve").unwrap();
        assert_eq!(one_more(&mut t, 3, "eve").unwrap_err().code, LIMITED);
        // The other one still has a try, but the account has a limit too.
        one_more(&mut t, 4, "bob").unwrap();
        for who in ["bob", "eve", "zoe"] {
            assert_eq!(one_more(&mut t, 5, who).unwrap_err().code, LIMITED);
        }
        assert_eq!(t.len(), 3);
        one_more(&mut t, 1 + WAIT, "eve").unwrap();
    }
}
