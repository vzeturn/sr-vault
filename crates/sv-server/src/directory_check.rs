//! The groups of the directory, kept fresh (docs/outside-copies.md): who left the directory or a group
//! loses the rights without a new sign-in. In doubt nothing is changed.
use crate::config_changes::{Change, Step};
use crate::error::Fail;
use crate::people::{self, Known};
use crate::state::{App, Auth};
use crate::{identity, settings};
use axum::response::Response;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use sv_auth::ldap::{PasswordDirectory, group_key};
use sv_auth::{AuthError, Principal, Refusal};
use sv_core::{AuditEvent, Context};
use sv_types::outside::{GroupSettings, GroupStatus};
use sv_types::{Outcome, SubjectKind, SystemRole};
use tokio::sync::watch;

const SETTINGS: &str = "directory_check";
const STATE: &str = "directory_check_state";
const RUN: &str = "directory.check";
const ONE_ANSWER: Duration = Duration::from_secs(10);
const WHOLE: Duration = Duration::from_secs(600);
const HOUR: i64 = 3_600_000;
/// The wait after a check that changed nothing; it doubles up to the interval.
const FIRST_RETRY: i64 = 5 * 60_000;

#[derive(Default)]
pub struct Checks {
    one: tokio::sync::Mutex<()>,
    /// Checks in a row that changed nothing, and the time of the last of them.
    blocked: Mutex<(u32, i64)>,
}

pub fn settings_of(app: &App) -> Result<GroupSettings, Fail> {
    Ok(settings::get(&app.vault, SETTINGS)?.unwrap_or_default())
}

/// `asked`: as in [`crate::outside::save`].
pub fn save(
    app: &App,
    ctx: &Context,
    new: GroupSettings,
    asked: impl FnOnce(Change<'_, GroupSettings>) -> Result<Step, Fail>,
) -> Result<Option<Response>, Fail> {
    if new.hours > 24 {
        return Err(Fail::invalid_because(
            "The hours are 1 to 24, or 0 for off.",
        ));
    }
    let _one = app.changes();
    let write = match asked(Change {
        what: SETTINGS,
        old: &settings_of(app)?,
        new: &new,
        secrets: &[],
        refs: &[],
        file: None,
    })? {
        Step::Held(answer) => return Ok(Some(answer)),
        Step::Write(write) => write,
    };
    let event = AuditEvent::new("settings.directory_check", Outcome::Success)
        .detail("hours", u64::from(new.hours));
    let event = write.mark(event);
    let mut ops = vec![settings::op(SETTINGS, &new)?];
    ops.extend(write.ops);
    app.vault.kv_write(ctx, ops, vec![event])?;
    Ok(None)
}

pub fn status(app: &App) -> Result<GroupStatus, Fail> {
    let last: Option<GroupStatus> = settings::readable(&app.vault, STATE)?;
    Ok(GroupStatus {
        settings: settings_of(app)?,
        available: app.auth().is_ok_and(|a| a.directory.is_some()),
        ..last.unwrap_or_default()
    })
}

enum Answer {
    Present(Vec<String>),
    Gone,
    /// Locked, or the directory does not say: the account stays as it is.
    Unsure,
}

struct Asked {
    known: Known,
    /// The groups of the record and of every open session.
    had: BTreeSet<String>,
    answer: Answer,
}

fn keys<'a>(groups: impl IntoIterator<Item = &'a String>) -> BTreeSet<String> {
    groups.into_iter().map(|g| group_key(g)).collect()
}

/// The accounts of this directory that hold something now.
fn candidates(
    app: &App,
    auth: &Auth,
    directory: &str,
) -> Result<Vec<(Known, BTreeSet<String>)>, Fail> {
    let mut open: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut persons = BTreeSet::new();
    for p in auth.sign_in.open_principals()? {
        persons.insert(auth.sign_in.people().person_of(&p.id)?);
        open.entry(p.id).or_default().extend(keys(&p.groups));
    }
    let grants = app.vault.list_grants(&Context::system("directory"))?;
    let granted = grants
        .into_iter()
        .filter(|g| g.subject_kind == SubjectKind::LdapGroup);
    let granted: BTreeSet<String> = granted.map(|g| group_key(&g.subject)).collect();
    let prefix = format!("ldap:{directory}|");
    let mut out = Vec::new();
    for known in people::all(&app.vault)? {
        if !known.id.starts_with(&prefix) || known.gone.is_some() {
            continue;
        }
        let stored = known.groups.as_ref().map(keys);
        let through = stored.as_ref().is_none_or(|g| !g.is_disjoint(&granted));
        let session = open.remove(&known.id);
        if !through
            && session.is_none()
            && !persons.contains(&auth.sign_in.people().person_of(&known.id)?)
        {
            continue;
        }
        let mut had = stored.unwrap_or_default();
        had.extend(session.unwrap_or_default());
        out.push((known, had));
    }
    Ok(out)
}

/// `Err`: why the whole check changes nothing.
async fn ask(directory: &dyn PasswordDirectory, id: &str) -> Result<Answer, &'static str> {
    use Refusal::{
        AccountDisabled, AccountExpired, AccountLocked, AccountStateUnknown, PasswordExpired,
        UnknownAccount,
    };
    match tokio::time::timeout(ONE_ANSWER, directory.look_up(id)).await {
        Ok(Ok(Principal {
            id: found, groups, ..
        })) if found == id => Ok(Answer::Present(groups)),
        Ok(Ok(_)) => Err("The directory answered about another account."),
        Ok(Err(AuthError::Refused(UnknownAccount | AccountDisabled | AccountExpired))) => {
            Ok(Answer::Gone)
        }
        Ok(Err(AuthError::Refused(AccountLocked | PasswordExpired | AccountStateUnknown))) => {
            Ok(Answer::Unsure)
        }
        Ok(Err(e)) => {
            tracing::warn!(reason = e.audit_reason(), "the directory cannot be asked");
            Err("The directory cannot be asked.")
        }
        Err(_) => Err("The directory did not answer in time."),
    }
}

/// Why an answer as a whole cannot be believed.
fn doubt(asked: &[Asked]) -> Option<&'static str> {
    let gone = asked
        .iter()
        .filter(|a| matches!(a.answer, Answer::Gone))
        .count();
    if gone >= 2 && gone * 2 > asked.len() {
        return Some("More than half of the accounts would be gone at once.");
    }
    let present = asked.iter().filter_map(|a| match &a.answer {
        Answer::Present(g) => Some((a, g)),
        _ => None,
    });
    let with_groups: Vec<_> = present.filter(|(a, _)| !a.had.is_empty()).collect();
    (with_groups.len() >= 2 && with_groups.iter().all(|(_, g)| g.is_empty()))
        .then_some("The directory gave no group for anybody.")
}

/// Does the person keep the role of an owner through what is stored, without asking anybody?
fn owners(app: &App, auth: &Auth, all: &BTreeMap<String, Known>) -> Result<BTreeSet<String>, Fail> {
    let mut out = BTreeSet::new();
    for known in all.values().filter(|k| k.gone.is_none()) {
        let mut actor = identity::nobody();
        actor.id = known.id.clone();
        actor.method = Some(known.method);
        let groups = known.groups.clone().unwrap_or_default();
        if known.id.starts_with("ldap:") || known.id.starts_with("oidc:") {
            actor.ldap_groups = groups;
        } else if known.id.starts_with("saml:") {
            actor.saml_groups = groups;
        }
        if app.vault.roles(&actor)?.contains(&SystemRole::Owner) {
            out.insert(auth.sign_in.people().person_of(&known.id)?);
        }
    }
    Ok(out)
}

/// Would this change leave the vault without an owner?
fn takes_last_owner(
    app: &App,
    auth: &Auth,
    all: &BTreeMap<String, Known>,
    new: &Known,
) -> Result<bool, Fail> {
    if owners(app, auth, all)?.is_empty() {
        return Ok(false);
    }
    let mut after = all.clone();
    after.insert(new.id.clone(), new.clone());
    Ok(owners(app, auth, &after)?.is_empty())
}

fn apply(app: &App, auth: &Auth, asked: Vec<Asked>, out: &mut GroupStatus) -> Result<(), Fail> {
    let ctx = Context::system("directory");
    // Both turns, in this order: no grant and no account changes while the last owner is counted.
    let _one = app.changes();
    let _accounts = app.accounts();
    let mut all: BTreeMap<String, Known> = people::all(&app.vault)?
        .into_iter()
        .map(|k| (k.id.clone(), k))
        .collect();
    for a in asked {
        // Who signed in while the directory was asked has newer news than this check.
        let Some(now) = all
            .get(&a.known.id)
            .filter(|k| k.last_seen == a.known.last_seen)
        else {
            continue;
        };
        let mut new = now.clone();
        let (event, ends) = match a.answer {
            Answer::Unsure => continue,
            Answer::Gone => {
                new.gone = Some(app.now());
                let event = AuditEvent::new("directory.account_gone", Outcome::Success);
                (event, true)
            }
            Answer::Present(groups) => {
                let fresh = keys(&groups);
                let lost = a.had.difference(&fresh).count();
                if now.groups.as_ref().map(keys).as_ref() == Some(&fresh) && lost == 0 {
                    continue;
                }
                new.groups = Some(groups);
                let event = AuditEvent::new("directory.groups_changed", Outcome::Success)
                    .detail("lost", lost as u64);
                (event, lost > 0)
            }
        };
        let event = event.target(&new.id, Some(&new.login));
        if ends && takes_last_owner(app, auth, &all, &new)? {
            let kept = AuditEvent::new("directory.last_owner_kept", Outcome::Failure)
                .target(&new.id, Some(&new.login));
            app.vault.record(&ctx, kept)?;
            continue;
        }
        let op = new.save(new.last_seen.unwrap_or_else(|| app.now()))?;
        app.vault.kv_write(&ctx, vec![op], vec![event])?;
        if ends {
            // Sessions and tokens that wait.
            auth.sign_in.withdraw(&new.id)?;
            if new.gone.is_some() {
                out.gone += 1;
            } else {
                out.changed += 1;
            }
        }
        all.insert(new.id.clone(), new);
    }
    Ok(())
}

/// One check of every linked account that holds something. A second one at the same time is refused.
pub async fn check(app: &Arc<App>) -> Result<GroupStatus, Fail> {
    let Ok(_one) = app.directory_checks.one.try_lock() else {
        return Err(Fail::conflict_because(
            "A check of the directory runs already.",
        ));
    };
    let auth = app.auth()?;
    let Some(directory) = auth.directory.clone() else {
        return Err(Fail::conflict_because("There is no directory to ask."));
    };
    let mut out = GroupStatus {
        last_at: Some(app.now()),
        ..GroupStatus::default()
    };
    let mut asked = Vec::new();
    let all = async {
        for (known, had) in candidates(app, &auth, directory.directory_id())? {
            match ask(directory.as_ref(), &known.id).await {
                Ok(answer) => asked.push(Asked { known, had, answer }),
                Err(why) => return Ok(Some(why)),
            }
        }
        Ok::<_, Fail>(None)
    };
    let blocked = match tokio::time::timeout(WHOLE, all).await {
        Ok(found) => found?,
        Err(_) => Some("The directory did not answer in time."),
    };
    out.asked = u32::try_from(asked.len()).unwrap_or(u32::MAX);
    match blocked.or_else(|| doubt(&asked)) {
        Some(why) => {
            out.blocked = Some(why.to_owned());
            // The time shown stays that of the last good check.
            out.last_at = status(app)?.last_at;
        }
        None => apply(app, &auth, asked, &mut out)?,
    }
    {
        let lock = &app.directory_checks.blocked;
        let mut failed = lock.lock().unwrap_or_else(PoisonError::into_inner);
        *failed = match out.blocked {
            Some(_) => (failed.0.saturating_add(1), app.now()),
            None => (0, 0),
        };
    }
    let outcome = match out.blocked {
        Some(_) => Outcome::Failure,
        None => Outcome::Success,
    };
    let event = AuditEvent::new(RUN, outcome)
        .detail("asked", u64::from(out.asked))
        .detail("gone", u64::from(out.gone))
        .detail("changed", u64::from(out.changed))
        .detail("blocked", out.blocked.as_deref().unwrap_or(""));
    settings::put(
        &app.vault,
        &Context::system("directory"),
        STATE,
        &out,
        event,
    )?;
    status(app)
}

/// Is it time to ask the directory by itself?
pub fn due(app: &App) -> Result<bool, Fail> {
    let status = status(app)?;
    let every = i64::from(status.settings.hours) * HOUR;
    let lock = &app.directory_checks.blocked;
    let (failed, at) = *lock.lock().unwrap_or_else(PoisonError::into_inner);
    let (since, wait) = match failed {
        0 => (status.last_at, every),
        n => (Some(at), (FIRST_RETRY << (n - 1).min(10)).min(every)),
    };
    let now = app.now();
    Ok(every > 0 && since.is_none_or(|t| now - t >= wait || t > now))
}

async fn turn(app: &Arc<App>) -> Result<(), Fail> {
    let vault = app.vault.status();
    if vault.sealed || vault.recovery.is_some() || !app.auth().is_ok_and(|a| a.directory.is_some())
    {
        return Ok(());
    }
    if due(app)? {
        check(app).await?;
    }
    Ok(())
}

/// Looks every minute. It runs beside the other work: a slow directory holds nothing up.
pub async fn run(app: Arc<App>, mut stopped: watch::Receiver<bool>) {
    loop {
        tokio::select! {
            () = tokio::time::sleep(Duration::from_secs(60)) => {}
            _ = stopped.changed() => return,
        }
        tokio::select! {
            turned = turn(&app) => if let Err(f) = turned {
                tracing::warn!(code = f.code, "the groups of the directory were not checked");
            },
            _ = stopped.changed() => return,
        }
    }
}
