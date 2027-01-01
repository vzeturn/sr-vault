//! A credential bound to a service. The stored value is proven by a real sign-in; rotation is off until a person
//! with the right switches it on, and is only done while everything that was proven is still the same.
use super::accounts::RunRow;
use super::{
    CLAIM, LINK, RUN, ServiceRow, accounts, again, all, check, delete, deny, put, read, refuse,
    service, work,
};
use crate::error::Fail;
use crate::state::App;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::Arc;
use sv_core::{AuditEvent, AuditFilter, Context, STAGE_CURRENT, SecretRef};
use sv_rotate::driver::DenyList;
use sv_rotate::secret::{ALTERNATE_USERNAME, Login, Secret};
use sv_rotate::store::{RotationStore, StoreError};
use sv_types::expression::Rule;
use sv_types::*;
use tokio::runtime::Handle;

/// The only answer that says that a value is not the one in force.
const REFUSED: &str = "password_rejected";

#[derive(Clone, Serialize, Deserialize)]
pub struct Link {
    pub service: Id,
    pub account: String,
    pub database: Option<String>,
    /// None: the sign-in was never good.
    pub checked_at: Option<TimeMs>,
    pub checked_version: Option<u32>,
    pub epoch: u32,
    pub denied: bool,
    pub held: bool,
    /// None: rotation is off, as at the start.
    pub config: Option<RotationConfig>,
    pub managed_since: TimeMs,
    pub last_reveal: Option<TimeMs>,
}
impl Link {
    pub fn options(&self) -> BTreeMap<String, String> {
        let one = self.database.iter();
        one.map(|d| ("database".to_owned(), d.clone())).collect()
    }
}

pub fn of(app: &App, secret: &str) -> Result<Option<(Link, u64)>, Fail> {
    read(app, LINK, secret)
}
pub fn run_of(app: &App, secret: &str) -> Result<RunRow, Fail> {
    Ok(read(app, RUN, secret)?.map(|r| r.0).unwrap_or_default())
}
pub fn count(app: &App, service: &str) -> Result<u32, Fail> {
    let links: Vec<(String, Link, u64)> = all(app, LINK)?;
    let n = links
        .iter()
        .filter(|(_, l, _)| l.service == service)
        .count();
    Ok(u32::try_from(n).unwrap_or(u32::MAX))
}

/// Why this credential may not be rotated now. One rule for the page, the API, AWS and the timer.
pub fn refusal(
    link: &Link,
    row: &ServiceRow,
    meta: &SecretMeta,
    run: &RunRow,
) -> Option<&'static str> {
    let version = Some(meta.current_version);
    if !row.ready() {
        Some("not_ready")
    } else if link.denied {
        Some("denied")
    } else if link.checked_at.is_none()
        || link.epoch != row.epoch
        || (link.checked_version != version && run.made != version)
    {
        Some("not_checked")
    } else if link.held {
        Some("held")
    } else {
        None
    }
}
pub fn refused(code: &'static str) -> Fail {
    match code {
        "not_ready" => super::not_ready(),
        "denied" => refuse("denied", "This account must never be changed by the vault."),
        "held" => refuse("account_taken", "Another secret holds this account."),
        "no_service" => refuse("no_service", "The secret is not bound to a service."),
        _ => refuse(
            "not_checked",
            "The present value was not proven by a sign-in at the service.",
        ),
    }
}

/// All that a rotation needs, or why it is refused.
pub fn may_rotate(app: &App, secret: &str) -> Result<(Link, ServiceRow, SecretMeta), Fail> {
    let (mut link, _) = of(app, secret)?.ok_or_else(|| refused("no_service"))?;
    link.denied = link.denied || denied(app, &link.account)?;
    let (row, _) = service(app, &link.service)?;
    let id = SecretRef::Id(secret.to_owned());
    let meta = app
        .vault
        .get_secret(&Context::system("rotation"), &id)?
        .meta;
    if meta.deleted_at.is_some() {
        return Err(Fail::not_found());
    }
    match refusal(&link, &row, &meta, &run_of(app, secret)?) {
        Some(code) => Err(refused(code)),
        None => Ok((link, row, meta)),
    }
}

/// What the audit log keeps about the rotation of this secret. Only the reason code of a failure, no other detail.
fn history(app: &App, meta: &SecretMeta) -> Result<Vec<RotationEvent>, Fail> {
    if !meta.allowed.contains(&Capability::Rotate) {
        return Ok(Vec::new());
    }
    let filter = AuditFilter {
        target_id: Some(meta.id.clone()),
        action: Some("rotation".into()),
        ..AuditFilter::default()
    };
    let system = Context::system("rotation");
    let page = app.vault.audit_query(&system, &filter, None, 20)?;
    let line = |r: AuditRecord| RotationEvent {
        time: r.time,
        action: r.action,
        outcome: r.outcome,
        by: r.actor_display,
        problem: r.details.get("problem").cloned(),
    };
    Ok(page.items.into_iter().map(line).collect())
}

pub fn view(app: &App, meta: &SecretMeta) -> Result<RotationView, Fail> {
    let Some((mut link, _)) = of(app, &meta.id)? else {
        return Ok(RotationView {
            service: None,
            config: None,
            summary: None,
            refused: Some("no_service".into()),
            waiting: None,
            history: history(app, meta)?,
        });
    };
    let (row, _) = service(app, &link.service)?;
    link.denied = link.denied || denied(app, &link.account)?;
    let run = run_of(app, &meta.id)?;
    let why = refusal(&link, &row, meta, &run);
    let begun = app.services.at_work(&format!("secret:{}", meta.id));
    Ok(RotationView {
        service: Some(SecretServiceInfo {
            service_id: row.id.clone(),
            service_name: row.name.clone(),
            state: row.shown(0, 0, 0).state,
            account: link.account.clone(),
            checked_at: link.checked_at.filter(|_| why != Some("not_checked")),
        }),
        config: link.config.clone(),
        summary: meta.rotation.clone(),
        refused: why.map(Into::into),
        waiting: again::waiting(&run).filter(|_| !begun).map(Into::into),
        history: history(app, meta)?,
    })
}

/// The value that is stored now. Only for a sign-in at the registered service; it is never answered to anybody.
pub struct Stored {
    pub version: u32,
    pub login: Login,
    alternate: Option<String>,
}
pub fn stored(app: &App, secret: &str) -> Result<Stored, Fail> {
    let system = Context::system("rotation");
    let read = app.vault.read_for_rotation(&system, secret, &[])?;
    let no_account = || {
        refuse(
            "no_account",
            "The secret has no field username and password.",
        )
    };
    let (version, values) = read
        .versions
        .iter()
        .find(|(v, _)| v.stages.iter().any(|s| s == STAGE_CURRENT))
        .ok_or_else(no_account)?;
    let text = |k: &str| values.get(k).filter(|v| !v.is_empty());
    let user = text("username").ok_or_else(no_account)?;
    let word = text("password").ok_or_else(no_account)?;
    Ok(Stored {
        version: version.version,
        login: Login::new(user, Secret::new(word)),
        alternate: text(ALTERNATE_USERNAME).map(Into::into),
    })
}

/// Checks the stored value at the service and binds it when the sign-in was good.
pub fn attach(
    app: &Arc<App>,
    ctx: &Context,
    meta: &SecretMeta,
    input: &AttachService,
    must_be: Option<&check::Good>,
) -> Result<CredentialCheck, Fail> {
    let id = input.service_id.as_deref().ok_or_else(Fail::invalid)?;
    let (row, _) = service(app, id)?;
    if !row.ready() {
        return Err(super::not_ready());
    }
    let _run = app
        .services
        .alone(&format!("secret:{}", meta.id))
        .ok_or_else(running)?;
    let before = of(app, &meta.id)?;
    if let Some((old, _)) = &before
        && old.service != row.id
        && run_of(app, &meta.id)?.open()
    {
        return Err(running());
    }
    let value = stored(app, &meta.id)?;
    // Before any connection. The login that changes the others is never changed through its own service.
    let admin = stored(app, &row.admin_secret)?.login.username;
    let names = [Some(&value.login.username), value.alternate.as_ref()];
    for name in names.into_iter().flatten() {
        if denied(app, name)? || same_account(name, &admin) {
            return Err(refused("denied"));
        }
    }
    let same = before.as_ref().filter(|(l, _)| l.service == row.id);
    let answer = match must_be {
        // The same values were proven a moment ago, see the ticket.
        Some(good) => good.answer.clone(),
        None => first_good(&proofs(app, &meta.id, &value.login, same)?, |login| {
            check::sign_in(app, ctx, &row, login, &input.options, Some(&meta.id))
        })?,
    };
    if !answer.valid {
        return Ok(answer);
    }
    let database = input.options.get("database").cloned();
    let targets = row.targets(app, true, &input.options)?;
    let driver = row.driver(app)?;
    let names = [Some(value.login.username.clone()), value.alternate];
    let mut keys = Vec::new();
    for name in names.into_iter().flatten() {
        keys.extend(targets.iter().map(|t| driver.account_key(t, &name)));
    }
    let store = app.services.store.clone();
    let held = match Handle::current().block_on(store.claim(&meta.id, &keys)) {
        Ok(()) => false,
        Err(StoreError::Taken) => true,
        Err(_) => return Err(Fail::internal()),
    };
    let link = Link {
        service: row.id.clone(),
        account: value.login.username.clone(),
        database,
        checked_at: Some(answer.checked_at),
        checked_version: Some(value.version),
        epoch: row.epoch,
        denied: answer.denied,
        held,
        config: same.and_then(|(l, _)| l.config.clone()),
        managed_since: same.map_or(app.now(), |(l, _)| l.managed_since),
        last_reveal: same.and_then(|(l, _)| reveal_of(l, &value.login.username)),
    };
    let mut ops = vec![put(
        LINK,
        &meta.id,
        &link,
        Some(before.as_ref().map_or(0, |b| b.1)),
    )?];
    if same.is_none() {
        ops.push(delete(RUN, &meta.id));
    }
    let event = AuditEvent::new("secret.service", Outcome::Success)
        .target(&meta.id, Some(&meta.name))
        .detail("service", &row.name);
    app.vault.kv_write(ctx, ops, vec![event])?;
    if before.is_some() && same.is_none() {
        app.vault
            .set_rotation(&Context::system("rotation"), &meta.id, None)?;
    }
    Ok(answer)
}
/// A new check is no change of the password: who saw it still knows it.
fn reveal_of(link: &Link, account: &str) -> Option<TimeMs> {
    link.last_reveal
        .filter(|_| same_account(&link.account, account))
}
/// Signs in with one value after the other until every instance has taken one of them.
fn first_good(
    logins: &[Login],
    mut sign_in: impl FnMut(&Login) -> Result<CredentialCheck, Fail>,
) -> Result<CredentialCheck, Fail> {
    let mut proven: Option<CredentialCheck> = None;
    for login in logins {
        let mut answer = match (sign_in(login), &proven) {
            // What was seen until here counts. Later there are tries again.
            (Err(f), Some(_)) if f.code == check::LIMITED => break,
            (answer, _) => answer?,
        };
        if let Some(earlier) = &mut proven {
            answer.denied |= earlier.denied;
            // A run that was stopped half way: another instance may have taken another value.
            for (now, then) in answer.instances.iter_mut().zip(&mut earlier.instances) {
                if then.signed_in && now.instance == then.instance {
                    std::mem::swap(now, then);
                }
            }
        }
        let refused = |i: &CredentialInstance| i.problem.as_deref() == Some(REFUSED);
        answer.valid = !answer.instances.is_empty() && answer.instances.iter().all(|i| i.signed_in);
        let more = answer.instances.iter().all(|i| i.signed_in || refused(i));
        let done = answer.valid || !more;
        proven = Some(answer);
        if done {
            break;
        }
    }
    proven.ok_or_else(Fail::internal)
}
/// The values that may be in force at the service: the present one, and while a run of this service is open also
/// the one that waits and those that were kept. A person who saves another value, or an administrator who changes
/// the address, would otherwise shut out the run that has to end it.
fn proofs(
    app: &App,
    secret: &str,
    current: &Login,
    link: Option<&(Link, u64)>,
) -> Result<Vec<Login>, Fail> {
    let mut out = vec![current.clone()];
    if link.is_none() || !run_of(app, secret)?.open() {
        return Ok(out);
    }
    let run = app.services.store.load_secret(secret).map_err(|e| {
        tracing::error!(secret = %secret, error = %e, "an open rotation cannot be read");
        Fail::internal()
    })?;
    let kept = run.retained.iter().rev().map(|r| &r.fields);
    let mut others: Vec<Login> = Vec::new();
    for login in run
        .pending
        .iter()
        .chain(kept)
        .filter_map(|f| f.login().ok())
    {
        let new = login.password != current.password
            && !others.iter().any(|o| o.password == login.password);
        // The other account of a pair proves nothing about this one.
        if new && same_account(&login.username, &current.username) {
            others.push(login);
        }
    }
    // Only two or three wrong passwords are allowed in a while. Each time another one is first, so that none is
    // left out for ever.
    if !others.is_empty() {
        let turn = usize::try_from(app.now() / check::WAIT).unwrap_or_default();
        let first = turn % others.len();
        others.rotate_left(first);
    }
    out.append(&mut others);
    Ok(out)
}
pub fn running() -> Fail {
    refuse(
        "rotation_running",
        "A rotation of this secret is not finished.",
    )
}

/// While a run is open nothing is switched off or unbound. One that was cut is said first.
/// The caller holds the secret.
fn not_open(app: &App, secret: &str) -> Result<(), Fail> {
    if !run_of(app, secret)?.open() {
        return Ok(());
    }
    work::say_cut(app, secret)?;
    Err(running())
}

/// Unbinds. While a server may have a value that is not current, the vault must finish first.
pub fn detach(app: &App, ctx: &Context, meta: &SecretMeta) -> Result<(), Fail> {
    let _run = app
        .services
        .alone(&format!("secret:{}", meta.id))
        .ok_or_else(running)?;
    if of(app, &meta.id)?.is_none() {
        return Err(refused("no_service"));
    }
    not_open(app, &meta.id)?;
    let event = AuditEvent::new("secret.service", Outcome::Success)
        .target(&meta.id, Some(&meta.name))
        .detail("service", "none");
    app.vault.kv_write(ctx, gone(app, &meta.id)?, vec![event])?;
    app.vault
        .set_rotation(&Context::system("rotation"), &meta.id, None)?;
    Ok(())
}
pub fn gone(app: &App, secret: &str) -> Result<Vec<sv_core::KvOp>, Fail> {
    let list = format!("of:{secret}");
    let held: Vec<String> = read(app, CLAIM, &list)?.map(|r| r.0).unwrap_or_default();
    let mut ops: Vec<_> = held.iter().map(|k| delete(CLAIM, k)).collect();
    ops.extend([
        delete(CLAIM, &list),
        delete(RUN, secret),
        delete(LINK, secret),
    ]);
    Ok(ops)
}

pub fn switch_on(
    app: &App,
    ctx: &Context,
    meta: &SecretMeta,
    mut config: RotationConfig,
) -> Result<RotationConfig, Fail> {
    let _run = app
        .services
        .alone(&format!("secret:{}", meta.id))
        .ok_or_else(running)?;
    let (mut link, row, _) = may_rotate(app, &meta.id)?;
    let (_, revision) = of(app, &meta.id)?.ok_or_else(Fail::not_found)?;
    let rules = row.driver(app)?.capabilities().rules;
    let window = config
        .window
        .is_none_or(|(at, len)| at < 24 && (1..=24).contains(&len));
    let length = usize::from(config.password_length);
    let two = config.strategy == RotationStrategy::AlternatingUsers;
    let now = app.now();
    let mut fits = true;
    if let Some(s) = &config.schedule {
        match Rule::with_window(s) {
            Ok((rule, _)) => config.interval_days = rule.days_between(now),
            Err(_) => fits = false,
        }
        config.window = None;
    }
    if !(1..=1000).contains(&config.interval_days)
        || !fits
        || !window
        || length < 16
        || length > usize::from(rules.max_length.min(128))
    {
        return Err(Fail::invalid());
    }
    let value = stored(app, &meta.id)?;
    if two && value.alternate.is_none() {
        return Err(Fail::invalid());
    }
    let names = [Some(&value.login.username), value.alternate.as_ref()];
    for name in names.into_iter().flatten() {
        if denied(app, name)? {
            return Err(refused("denied"));
        }
    }
    config.driver = row.driver;
    config.target_id = row.id.clone();
    // The right to rotate is checked by the core here, before anything is written.
    if link
        .config
        .as_ref()
        .is_none_or(|old| old.paused || old.schedule != config.schedule)
    {
        link.managed_since = now;
    }
    link.config = Some(config.clone());
    let run = run_of(app, &meta.id)?;
    let summary = RotationSummary {
        driver: row.driver,
        state: RotationState::Idle,
        last_success: run.record.last_success,
        next_run: accounts::next_run(&meta.id, &link, &run, run.open(), now),
        last_error: None,
        rules: Some(config.rules()),
        paused: config.paused,
    };
    if !run.open() {
        app.vault.set_rotation(ctx, &meta.id, Some(summary))?;
    }
    let event = AuditEvent::new("rotation.on", Outcome::Success).target(&meta.id, Some(&meta.name));
    let event = match &config.schedule {
        Some(s) => event.detail("schedule", s.expression.clone()),
        None => event.detail("days", config.interval_days.to_string()),
    };
    let op = put(LINK, &meta.id, &link, Some(revision))?;
    app.vault.kv_write(ctx, vec![op], vec![event])?;
    Ok(config)
}
/// No more changes by the timer. Everything else stays as it is, a change that runs too: it ends by itself, so this
/// does not wait for it. `false`: there is nothing to switch off.
pub fn pause(app: &App, ctx: &Context, meta: &SecretMeta) -> Result<bool, Fail> {
    match of(app, &meta.id)? {
        Some(read) => pause_read(app, ctx, meta, read),
        None => Ok(false),
    }
}
/// As [`pause`], with the link as it was read. The link is written first: when somebody else wrote it meanwhile,
/// nothing changes, and the list of secrets never says "off" while the timer runs.
pub fn pause_read(
    app: &App,
    ctx: &Context,
    meta: &SecretMeta,
    (mut link, revision): (Link, u64),
) -> Result<bool, Fail> {
    let Some(config) = &mut link.config else {
        return Ok(false);
    };
    config.paused = true;
    let run = run_of(app, &meta.id)?;
    let event =
        AuditEvent::new("rotation.pause", Outcome::Success).target(&meta.id, Some(&meta.name));
    let op = put(LINK, &meta.id, &link, Some(revision))?;
    app.vault.kv_write(ctx, vec![op], vec![event])?;
    if !run.open()
        && let Some(mut shown) = meta.rotation.clone()
    {
        (shown.paused, shown.next_run) = (true, None);
        app.vault.set_rotation(ctx, &meta.id, Some(shown))?;
    }
    Ok(true)
}
pub fn switch_off(app: &App, ctx: &Context, meta: &SecretMeta) -> Result<(), Fail> {
    let _run = app
        .services
        .alone(&format!("secret:{}", meta.id))
        .ok_or_else(running)?;
    let (mut link, revision) = of(app, &meta.id)?.ok_or_else(|| refused("no_service"))?;
    not_open(app, &meta.id)?;
    app.vault.set_rotation(ctx, &meta.id, None)?;
    link.config = None;
    let event =
        AuditEvent::new("rotation.off", Outcome::Success).target(&meta.id, Some(&meta.name));
    let op = put(LINK, &meta.id, &link, Some(revision))?;
    app.vault.kv_write(ctx, vec![op], vec![event])?;
    Ok(())
}

/// After a good run: the value that is current now was proven by the run itself.
pub fn proven(app: &App, secret: &str) -> Result<(), Fail> {
    let id = SecretRef::Id(secret.to_owned());
    let system = Context::system("rotation");
    let now = app.vault.get_secret(&system, &id)?.meta.current_version;
    let made = run_of(app, secret)?.made;
    change(app, secret, |l| {
        if made == Some(now) {
            l.checked_version = Some(now);
            l.checked_at = Some(app.now());
        }
    })
}
/// A person saw the value: with this setting the password is changed some time after.
pub fn revealed(app: &App, secret: &str) -> Result<(), Fail> {
    match of(app, secret)? {
        Some((l, _)) if l.config.as_ref().is_some_and(|c| c.after_reveal) => {
            change(app, secret, |l| l.last_reveal = Some(app.now()))
        }
        _ => Ok(()),
    }
}
fn change(app: &App, secret: &str, f: impl Fn(&mut Link)) -> Result<(), Fail> {
    for _ in 0..5 {
        let Some((mut link, revision)) = of(app, secret)? else {
            return Ok(());
        };
        f(&mut link);
        let op = put(LINK, secret, &link, Some(revision))?;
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
/// A deleted secret can come back, so its link stays but its rotation is off. The secret is gone already: a fault
/// here is no fault of the deletion, and `coming_back` does the same again.
pub fn deleted(app: &App, secret: &str) {
    if let Err(f) = coming_back(app, secret) {
        tracing::error!(code = f.code, "a deleted secret still has its rotation");
    }
}
/// Before a deleted secret is restored.
pub fn coming_back(app: &App, secret: &str) -> Result<(), Fail> {
    change(app, secret, |l| l.config = None)
}
pub fn denied(app: &App, account: &str) -> Result<bool, Fail> {
    Ok(deny::list(app)?.denies(account))
}
fn same_account(a: &str, b: &str) -> bool {
    DenyList::fold(a) == DenyList::fold(b)
}
/// The two logins of a service: the account of the trial may be changed, and is not the one that changes it.
pub fn logins(app: &App, admin: &str, trial: &str) -> Result<(), Fail> {
    let admin = stored(app, admin)?.login.username;
    let trial = stored(app, trial)?.login.username;
    if denied(app, &trial)? || same_account(&admin, &trial) {
        return Err(refused("denied"));
    }
    Ok(())
}
/// Binds the secret of the trial to the service and holds its account, so that no other secret changes it.
/// Returns the name of the account.
pub fn for_trial(app: &App, row: &ServiceRow) -> Result<String, Fail> {
    logins(app, &row.admin_secret, &row.trial_secret)?;
    let secret = &row.trial_secret;
    let name = stored(app, secret)?.login.username;
    match of(app, secret)? {
        Some((link, _)) if link.service != row.id => return Err(refused("held")),
        Some((link, revision)) if link.config.is_none() && link.account != name => {
            let link = Link {
                account: name.clone(),
                checked_at: None,
                checked_version: None,
                ..link
            };
            let op = put(LINK, secret, &link, Some(revision))?;
            app.vault
                .kv_write(&Context::system("rotation"), vec![op], Vec::new())?;
        }
        Some(_) => {}
        None => {
            let link = Link {
                service: row.id.clone(),
                account: name.clone(),
                database: None,
                checked_at: None,
                checked_version: None,
                epoch: row.epoch,
                denied: false,
                held: false,
                config: None,
                managed_since: app.now(),
                last_reveal: None,
            };
            let op = put(LINK, secret, &link, Some(0))?;
            app.vault
                .kv_write(&Context::system("rotation"), vec![op], Vec::new())?;
        }
    }
    let driver = row.driver(app)?;
    let targets = row.targets(app, true, &BTreeMap::new())?;
    let keys: Vec<String> = targets
        .iter()
        .map(|t| driver.account_key(t, &name))
        .collect();
    let store = app.services.store.clone();
    match Handle::current().block_on(store.claim(secret, &keys)) {
        Ok(()) => Ok(name),
        Err(StoreError::Taken) => Err(refused("held")),
        Err(_) => Err(Fail::internal()),
    }
}
/// The secret that holds one of these accounts, by name only for those who may see it.
pub fn holder(
    app: &App,
    ctx: &Context,
    keys: &[String],
    but: Option<&str>,
) -> Result<Option<String>, Fail> {
    for key in keys {
        let owner: Option<(String, u64)> = read(app, CLAIM, &accounts::claim_key(key))?;
        if let Some((owner, _)) = owner
            && Some(owner.as_str()) != but
        {
            let seen = app.vault.get_secret(ctx, &SecretRef::Id(owner));
            return Ok(Some(seen.map_or_else(|_| "-".into(), |s| s.meta.name)));
        }
    }
    Ok(None)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// What each of two servers accepts; None: it does not answer.
    fn tried(names: &[&str], live: [Option<&str>; 2]) -> (Result<CredentialCheck, Fail>, usize) {
        let logins: Vec<Login> = names
            .iter()
            .map(|n| Login::new("app_one", Secret::new(*n)))
            .collect();
        let mut n = 0;
        let answer = first_good(&logins, |login| {
            n += 1;
            if n > 3 {
                return Err(check::limited());
            }
            let one = |(i, live): (usize, Option<&str>)| {
                let signed_in = live == Some(login.password.expose());
                let why = if live.is_some() {
                    REFUSED
                } else {
                    "unreachable"
                };
                CredentialInstance {
                    instance: format!("db{i}"),
                    signed_in,
                    exists: None,
                    enabled: None,
                    locked: None,
                    privileged: None,
                    open_sessions: None,
                    hosts: Vec::new(),
                    problem: (!signed_in).then(|| why.to_owned()),
                }
            };
            let instances: Vec<_> = live.into_iter().enumerate().map(one).collect();
            Ok(CredentialCheck {
                valid: instances.iter().all(|i| i.signed_in),
                ticket: None,
                ticket_expires_at: None,
                checked_at: 1,
                instances,
                held_by: None,
                denied: false,
            })
        });
        (answer, n)
    }

    #[test]
    fn a_new_check_does_not_forget_who_saw_the_password() {
        let link: Link = serde_json::from_value(serde_json::json!({"service": "s", "account": "App_One",
            "database": null, "checked_at": 1, "checked_version": 1, "epoch": 0, "denied": false, "held": false,
            "config": null, "managed_since": 1, "last_reveal": 7}))
        .unwrap();
        assert_eq!(reveal_of(&link, "app_one"), Some(7));
        // Nobody saw the password of the other account.
        assert_eq!(reveal_of(&link, "app_two"), None);
    }
    #[test]
    fn an_open_run_is_proven_by_any_of_its_values() {
        let valid = |names: &[&str], live| {
            let (answer, n) = tried(names, live);
            (answer.unwrap().valid, n)
        };
        let all = ["saved", "pending", "kept"];
        assert_eq!(valid(&all, [Some("saved"); 2]), (true, 1));
        assert_eq!(valid(&all, [Some("pending"); 2]), (true, 2));
        assert_eq!(valid(&all, [Some("kept"); 2]), (true, 3));
        // A run that was stopped between two servers.
        assert_eq!(valid(&all, [Some("saved"), Some("pending")]), (true, 2));
        assert_eq!(valid(&all, [Some("other"); 2]), (false, 3));
        // Another value proves nothing where no answer came, and is not sent.
        assert_eq!(valid(&all, [None, Some("pending")]), (false, 1));
        assert_eq!(valid(&["saved"], [Some("other"); 2]), (false, 1));
        // Stopped by the limit of wrong passwords: the last answer counts, not the limit.
        let (answer, n) = tried(&["a", "b", "c", "d"], [Some("d"); 2]);
        assert!(!answer.unwrap().valid);
        assert_eq!(n, 4);
        assert!(tried(&[], [None; 2]).0.is_err());
    }
}
