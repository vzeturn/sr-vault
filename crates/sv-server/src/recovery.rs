//! After a recovery of the vault nothing of the old file gives a right: every grant, account, machine and setting is off
//! and every secret has the full protection. Here is the step of the people with the shares, who name an owner, and the
//! list from which that owner takes back what is right.
use crate::authstore::{self, Change, audited, collection};
use crate::error::{Fail, admin_fail};
use crate::identity::LOCAL;
use crate::people::{self, Known};
use crate::setup::wait;
use crate::state::{App, Auth};
use crate::{brand, identity, settings};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;
use sv_auth::local::LocalAccounts;
use sv_auth::store::Bytes;
use sv_auth::{MemoryStore, Secret, Store, Table};
use sv_core::{AuditEvent, ChainSays, Context, KvOp, UnprovenItem, UnprovenRow, Vault};
use sv_types::recovery::{OffChain, OffItem, OffKind, OffResult, RecoverRequest, Recovered};
use sv_types::{
    Grant, LdapSettings, MicrosoftSettings, Outcome, SamlSettings, SubjectKind, SyslogSettings,
    SystemRole,
};
use zeroize::Zeroizing;

/// Rows that one call confirms or removes. Each has a transaction and an audit record of its own.
pub const MOST_IDS: usize = 500;

/// The step on the console. It names a new owner, who can sign in after it with the password and the code of the answer.
///
/// Every step may be the last one before a stop. As long as no owner can sign in, the step can be done again.
pub fn accept(app: &App, mut input: RecoverRequest) -> Result<Recovered, Fail> {
    let shares = std::mem::take(&mut input.shares);
    let shares: Vec<_> = shares.into_iter().map(Zeroizing::new).collect();
    let password = Secret::new(std::mem::take(&mut input.owner_password));
    let life = app.life();
    if app.backups.replaced() {
        return Err(Fail::restarting());
    }
    let status = app.vault.status();
    if !status.initialised {
        return Err(Fail::not_initialised());
    }
    if status.sealed {
        return Err(Fail::sealed());
    }
    let system = Context::system("console");
    if status.recovery.is_none() && owner_can_sign_in(app, &system)? {
        return Err(Fail::conflict_because(
            "The vault needs no recovery: an owner can sign in.",
        ));
    }

    // The account is made in an empty list first: that checks the name and the password and gives the id for the grant,
    // before anything changes.
    let trial = Arc::new(MemoryStore::default());
    let accounts = LocalAccounts::new(
        Arc::clone(&trial) as Arc<dyn Store>,
        Arc::clone(&app.hooks.clock),
        app.hooks.hash_cost,
    )?;
    let owner = wait(accounts.create(&input.owner_username, password)).map_err(admin_fail)?;
    let known = Known::local(&owner, "");
    let grant = Grant {
        id: String::new(),
        subject_kind: SubjectKind::User,
        subject: known.id.clone(),
        subject_display: owner.username.clone(),
        folder: String::new(),
        capabilities: Vec::new(),
        system_role: Some(SystemRole::Owner),
        expires_at: None,
    };
    let given: Vec<&str> = shares.iter().map(|s| s.as_str()).collect();
    app.vault.accept_state(&system, &given, Some(&grant))?;

    // Of the time before nothing may stay in memory either.
    app.renew_auth(&life);
    let auth = app.auth()?;
    let now = app.now();
    let made = trial.list(Table::LocalAccount, now).map_err(failed)?;
    make_room(app, &system, &made)?;
    let event = AuditEvent::new("account.create", Outcome::Success)
        .target(&known.id, Some(&owner.username));
    let to = Change::Put(Table::LocalAccount);
    audited(app, &system, to, event, || {
        for (key, record) in &made {
            if !auth
                .store()
                .insert_new(Table::LocalAccount, key, record, None, now)
                .map_err(failed)?
            {
                return Err(Fail::conflict());
            }
        }
        Ok(())
    })?;
    app.vault
        .kv_write(&system, vec![known.save(now)?], Vec::new())?;
    let code = auth.sign_in.issue_enrol_code(&known.id)?;
    let off = app.vault.unproven(&system)?.len()
        + app.vault.unproven_collection(&system)?.len()
        + usize::from(may_be_lost(&app.vault)?);
    tracing::warn!(
        off,
        "a recovery was accepted with shares; its owner has to confirm the rest"
    );
    Ok(Recovered {
        owner_username: owner.username,
        enrol_code: code.expose().to_owned(),
        off: off as u64,
    })
}

/// A lost row under the name of the new owner, or one without a name, would refuse the account and its second factor, and
/// then nobody gets in. Nothing of the file counts any more, so the step removes such rows. The core records each one.
///
/// Before a row without a name goes, the settings get a mark of it: the owner has to hear that something is gone.
fn make_room(app: &App, system: &Context, made: &[(String, Bytes)]) -> Result<(), Fail> {
    let mut rows = app.vault.unproven_collection(system)?;
    rows.retain(|r| {
        made.iter()
            .any(|(key, _)| authstore::may_be_lost(r, Table::LocalAccount, key))
    });
    if rows.iter().any(|r| r.collection.is_empty()) {
        let event = AuditEvent::new("recovery.may_be_lost", Outcome::Success);
        let mark = settings::MAY_BE_LOST;
        settings::put(&app.vault, system, mark, &app.now(), event)?;
    }
    for r in rows {
        app.vault.remove_unproven_row(system, &r.id)?;
    }
    Ok(())
}

/// Did a recovery leave the mark that some record is gone? One that is itself off or damaged counts as well.
pub fn may_be_lost(vault: &Vault) -> Result<bool, Fail> {
    match vault.kv_get(settings::COLLECTION, settings::MAY_BE_LOST) {
        // Then the row is on the list of its own.
        Err(sv_core::Error::Integrity) => Ok(false),
        other => Ok(other?.is_some()),
    }
}

fn failed(e: sv_auth::StoreError) -> Fail {
    sv_auth::AuthError::from(e).into()
}

/// What was found, or nothing when a record of it is lost. Only for a look: whoever decides on it has to refuse then.
fn whole<T: Default>(found: Result<T, sv_auth::AuthError>) -> Result<T, Fail> {
    match found.map_err(Fail::from) {
        Err(f) if f.damaged() => Ok(T::default()),
        other => other,
    }
}

/// Accepting switches everything off, so it is not for a vault in use. An owner who comes from elsewhere counts too, but
/// only while the way of this owner is on: otherwise nobody could sign in, and the shares would be refused for good.
fn owner_can_sign_in(app: &App, system: &Context) -> Result<bool, Fail> {
    let auth = app.auth()?;
    // The record of one account may be lost, and the list with it. Each owner is looked up by name, so that the lost
    // record of somebody else says nothing about this one. A lost one of his own does not count: then the shares decide.
    let enabled = |g: &Grant| -> Result<bool, Fail> {
        let known = match people::get(&app.vault, &g.subject) {
            Err(f) if f.damaged() => None,
            other => other?,
        };
        let names = known.map(|k| k.login).into_iter();
        for name in names.chain([g.subject_display.clone()]) {
            let account = whole(auth.local.of_identity(&g.subject, &name))?;
            if account.is_some_and(|a| a.enabled) {
                return Ok(true);
            }
        }
        Ok(false)
    };
    // The list of the grants holds those that are off too.
    let off: BTreeSet<_> = app
        .vault
        .unproven(system)?
        .into_iter()
        .map(|u| u.id)
        .collect();
    for g in app.vault.list_grants(system)? {
        if off.contains(&g.id)
            || g.system_role != Some(SystemRole::Owner)
            || g.expires_at.is_some_and(|t| t <= app.now())
        {
            continue;
        }
        if !g.subject.starts_with(LOCAL) {
            if comes_from_elsewhere(&auth, &g)? {
                return Ok(true);
            }
            continue;
        }
        if enabled(&g)? && whole(auth.sign_in.totp().is_enrolled(&g.subject))? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Whether the way of an owner without an account of the vault is on at this moment. Two names of one person do not
/// count for each other: when in doubt, the shares decide.
fn comes_from_elsewhere(auth: &Auth, g: &Grant) -> Result<bool, Fail> {
    let on = &auth.methods;
    let (way, is_on) = match g.subject_kind {
        SubjectKind::SamlGroup => (settings::SAML, on.saml),
        SubjectKind::LdapGroup => (settings::LDAP, on.ldap),
        SubjectKind::Machine => return Ok(false),
        SubjectKind::User if g.subject.starts_with("saml:") => (settings::SAML, on.saml),
        SubjectKind::User if g.subject.starts_with("ldap:") => (settings::LDAP, on.ldap),
        SubjectKind::User if g.subject.starts_with("oidc:") => (settings::MICROSOFT, on.microsoft),
        SubjectKind::User => return Ok(false),
    };
    if !is_on || on.off_after_recovery.iter().any(|w| w == way) {
        return Ok(false);
    }
    // Somebody of an earlier provider or tenant cannot come in, and nobody comes from Microsoft without a signing key.
    let named = g.subject_kind == SubjectKind::User && way != settings::LDAP;
    if named && !whole(auth.sign_in.takes_from_source_of(&g.subject))? {
        return Ok(false);
    }
    // Never enrolled is no hindrance, a lost factor is one.
    match auth
        .sign_in
        .totp()
        .is_enrolled(&g.subject)
        .map_err(Fail::from)
    {
        Err(f) if f.damaged() => Ok(false),
        other => other.map(|_| true),
    }
}

/// Sign-in ways whose settings are off or damaged, until an owner confirms or removes them or saves new ones.
pub fn ways_off(vault: &Vault) -> Result<Vec<String>, Fail> {
    let damaged = [
        (
            settings::LDAP,
            settings::is_damaged::<LdapSettings>(vault, settings::LDAP)?,
        ),
        (
            settings::MICROSOFT,
            settings::is_damaged::<MicrosoftSettings>(vault, settings::MICROSOFT)?,
        ),
        (
            settings::SAML,
            settings::is_damaged::<SamlSettings>(vault, settings::SAML)?,
        ),
    ];
    let unproven = vault.unproven_collection(&Context::system("settings"))?;
    let mut off = Vec::new();
    for (way, damaged) in damaged {
        let listed = unproven
            .iter()
            .any(|r| r.collection == settings::COLLECTION && r.item.key == way);
        if damaged || listed && vault.kv_get(settings::COLLECTION, way)?.is_none() {
            off.push(way.to_owned());
        }
    }
    Ok(off)
}

/// Everything that is off, for the owner.
pub fn list(app: &App, ctx: &Context) -> Result<Vec<OffItem>, Fail> {
    let mut out: Vec<OffItem> = app
        .vault
        .unproven(ctx)?
        .into_iter()
        .map(|u| {
            let (kind, name, grant, details) = match u.item {
                UnprovenItem::Grant(g) => (
                    OffKind::Grant,
                    g.subject_display.clone(),
                    Some(g),
                    BTreeMap::new(),
                ),
                UnprovenItem::Secret { name, .. } => (OffKind::Secret, name, None, BTreeMap::new()),
            };
            OffItem {
                id: u.id,
                kind,
                name,
                chain: says(u.chain),
                grant,
                details,
                lost: false,
            }
        })
        .collect();
    let rows = app.vault.unproven_collection(ctx)?;
    let names = Names::new(app, &rows)?;
    out.extend(rows.iter().map(|r| names.show(r)));
    if may_be_lost(&app.vault)? {
        out.push(OffItem {
            id: settings::MAY_BE_LOST.to_owned(),
            kind: OffKind::Other,
            name: String::new(),
            chain: OffChain::Nothing,
            grant: None,
            details: BTreeMap::from([("problem".to_owned(), NO_NAME.to_owned())]),
            lost: true,
        });
    }
    Ok(out)
}

fn says(chain: ChainSays) -> OffChain {
    match chain {
        ChainSays::Nothing => OffChain::Nothing,
        ChainSays::Changed => OffChain::Changed,
        ChainSays::Removed => OffChain::Removed,
    }
}

// Only the fields that are shown: nothing else of a record is copied.
#[derive(Deserialize)]
struct Account {
    id: String,
    enabled: bool,
}
#[derive(Deserialize)]
struct Machine {
    name: String,
    allowed_cidrs: Vec<String>,
}
#[derive(Deserialize)]
struct Key {
    machine_id: String,
}
#[derive(Deserialize)]
struct Link {
    to: String,
}

fn parse<T: DeserializeOwned>(value: &[u8]) -> Option<T> {
    serde_json::from_slice(value).ok()
}

/// The names behind ids: a factor and a key know only the id of their account or machine.
struct Names {
    people: HashMap<String, String>,
    machines: HashMap<String, String>,
}

impl Names {
    fn new(app: &App, rows: &[UnprovenRow]) -> Result<Self, Fail> {
        let auth = app.auth()?;
        // Without the names the list is harder to read; without the list nothing could be repaired.
        let mut people: HashMap<_, _> = whole(auth.local.list())?
            .into_iter()
            .map(|a| (identity::local_id(&a.id), a.username))
            .collect();
        let mut machines: HashMap<_, _> = whole(auth.machines.list())?
            .into_iter()
            .map(|m| (m.id, m.name))
            .collect();
        for r in rows {
            let Some((key, value)) = authstore::unwrap(&r.item.value).ok() else {
                continue;
            };
            if r.collection == collection(Table::LocalAccount) {
                if let Some(a) = parse::<Account>(&value) {
                    people.entry(identity::local_id(&a.id)).or_insert(key);
                }
            } else if r.collection == collection(Table::Machine)
                && let Some(m) = parse::<Machine>(&value)
            {
                machines.entry(key).or_insert(m.name);
            }
        }
        Ok(Self { people, machines })
    }

    fn person(&self, id: &str) -> String {
        self.people.get(id).map_or(id, String::as_str).to_owned()
    }

    fn show(&self, r: &UnprovenRow) -> OffItem {
        let (kind, name, details) = if r.lost {
            lost(r)
        } else if r.collection == settings::COLLECTION {
            let value = r.item.value.expose();
            (
                OffKind::Setting,
                r.item.key.clone(),
                setting(&r.item.key, value),
            )
        } else if r.collection == brand::COLLECTION {
            (OffKind::Brand, r.item.key.clone(), Vec::new())
        } else {
            let kind = kind_of(&r.collection);
            match authstore::unwrap(&r.item.value) {
                Ok((key, value)) => {
                    let (name, details) = self.account(kind, key, &value);
                    (kind, name, details)
                }
                Err(_) => (kind, String::new(), Vec::new()),
            }
        };
        OffItem {
            id: r.id.clone(),
            kind,
            name,
            chain: says(r.chain),
            grant: None,
            details: details
                .into_iter()
                .filter(|(_, v)| !v.is_empty())
                .map(|(k, v)| (k.to_owned(), v))
                .collect(),
            lost: r.lost,
        }
    }

    fn account(&self, kind: OffKind, key: String, value: &Bytes) -> (String, Details) {
        let machine = |id: String| {
            let name = self.machines.get(&id).cloned().unwrap_or_default();
            (name, vec![("machine", id)])
        };
        match kind {
            OffKind::Account => {
                let account: Option<Account> = parse(value);
                let enabled = account.map(|a| ("enabled", a.enabled.to_string()));
                (key, enabled.into_iter().collect())
            }
            OffKind::SecondFactor => (self.person(&key), vec![("identity", key)]),
            OffKind::PersonLink => {
                let to = parse(value).map(|l: Link| self.person(&l.to));
                (
                    self.person(&key),
                    vec![("same_person_as", to.unwrap_or_default())],
                )
            }
            OffKind::Machine => {
                let m: Option<Machine> = parse(value);
                let (name, from) = m.map_or_else(Default::default, |m| (m.name, m.allowed_cidrs));
                (
                    name,
                    vec![("machine", key), ("allowed_from", from.join(", "))],
                )
            }
            OffKind::MachineIndex => machine(String::from_utf8_lossy(value).into_owned()),
            OffKind::MachineKey => {
                let (name, mut details) =
                    machine(parse(value).map_or_else(String::new, |k: Key| k.machine_id));
                details.push(("access_key_id", key));
                (name, details)
            }
            _ => (String::new(), Vec::new()),
        }
    }
}

type Details = Vec<(&'static str, String)>;

const NO_NAME: &str = "A record is damaged and nobody can say which one. Look through accounts, second factors, machines and settings before it is removed.";

/// Of a lost row only its name is known, and that says something to people only for the settings and the brand.
fn lost(r: &UnprovenRow) -> (OffKind, String, Details) {
    let (kind, name) = if r.collection == settings::COLLECTION {
        (OffKind::Setting, r.item.key.clone())
    } else if r.collection == brand::COLLECTION {
        (OffKind::Brand, r.item.key.clone())
    } else {
        (kind_of(&r.collection), String::new())
    };
    let what = if r.collection.is_empty() {
        NO_NAME
    } else {
        "The record is damaged or gone. Its content cannot be shown. Set it up again, then remove this entry if it is still here."
    };
    (kind, name, vec![("problem", what.to_owned())])
}

fn kind_of(name: &str) -> OffKind {
    [
        (Table::LocalAccount, OffKind::Account),
        (Table::Totp, OffKind::SecondFactor),
        (Table::PersonLink, OffKind::PersonLink),
        (Table::Machine, OffKind::Machine),
        (Table::MachineIndex, OffKind::MachineIndex),
        (Table::AwsKey, OffKind::MachineKey),
        (Table::OidcKeys, OffKind::MicrosoftKeys),
    ]
    .into_iter()
    .find(|(t, _)| collection(*t) == name)
    .map_or(OffKind::Other, |(_, kind)| kind)
}

/// Where a setting leads to, so that an owner sees a wrong address before he confirms it. Never a password.
fn setting(key: &str, value: &[u8]) -> Details {
    let made = match key {
        settings::SAML => parse(value).map(|s: SamlSettings| {
            vec![
                ("enabled", s.enabled.to_string()),
                ("label", s.label),
                ("entity_id", s.entity_id),
                ("acs_url", s.acs_url),
            ]
        }),
        settings::LDAP => parse(value).map(|s: LdapSettings| {
            vec![
                ("urls", s.urls.join(", ")),
                ("bind_dn", s.bind_dn.clone()),
                ("base_dn", s.base_dn.clone()),
            ]
        }),
        settings::MICROSOFT => parse(value).map(|s: MicrosoftSettings| {
            vec![
                ("enabled", s.enabled.to_string()),
                ("label", s.label),
                ("tenant_id", s.tenant_id),
                ("client_id", s.client_id),
            ]
        }),
        settings::SYSLOG => parse(value).map(|s: SyslogSettings| {
            vec![
                ("enabled", s.enabled.to_string()),
                ("host", format!("{}:{}", s.host, s.port)),
            ]
        }),
        _ => None,
    };
    made.unwrap_or_default()
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// The row counts again as it is.
    Confirm,
    /// The row goes. A secret can be restored like every removed secret.
    Remove,
}

enum What {
    Grant,
    Secret,
    Row,
    Mark,
}

/// The owner has looked through the settings: from now on one that is not there was never set.
fn forget_mark(app: &App, ctx: &Context) -> Result<(), Fail> {
    let gone = KvOp::Delete {
        collection: settings::COLLECTION.into(),
        key: settings::MAY_BE_LOST.into(),
        expected: None,
    };
    let event = AuditEvent::new("recovery.settings_seen", Outcome::Success);
    app.vault.kv_write(ctx, vec![gone], vec![event])?;
    Ok(())
}

/// Does the same with many rows, one after the other. Each has its own result; a row that fails stops no other. Ids that
/// are not on the list are refused, so nothing in use can be removed here.
pub fn decide(
    app: &App,
    ctx: &Context,
    ids: &[String],
    decision: Decision,
) -> Result<Vec<OffResult>, Fail> {
    if ids.is_empty() || ids.len() > MOST_IDS {
        return Err(Fail::invalid_because("Between 1 and 500 ids."));
    }
    // The call as such is recorded first: without the audit nothing is decided, and a call that finds nothing is seen too.
    let action = match decision {
        Decision::Confirm => "recovery.confirm",
        Decision::Remove => "recovery.remove",
    };
    let event = AuditEvent::new(action, Outcome::Success).detail("asked", ids.len());
    app.vault.record(ctx, event)?;
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    {
        // One decision at a time: a grant that somebody else confirms now is not removed as one that is off.
        let _changes = app.changes();
        let mut off = HashMap::new();
        for u in app.vault.unproven(ctx)? {
            let what = match u.item {
                UnprovenItem::Grant(_) => What::Grant,
                UnprovenItem::Secret { .. } => What::Secret,
            };
            off.insert(u.id, what);
        }
        for r in app.vault.unproven_collection(ctx)? {
            off.insert(r.id, What::Row);
        }
        if may_be_lost(&app.vault)? {
            off.insert(settings::MAY_BE_LOST.to_owned(), What::Mark);
        }
        for id in ids.iter().filter(|id| seen.insert(id.as_str())) {
            let done = match (off.get(id), decision) {
                (None, _) => Err(Fail::not_found()),
                (Some(What::Mark), Decision::Confirm) => Err(Fail::record_damaged()),
                (Some(What::Mark), Decision::Remove) => forget_mark(app, ctx),
                (_, Decision::Confirm) => app.vault.confirm_unproven(ctx, id).map_err(Fail::from),
                (Some(What::Row), _) => app.vault.remove_unproven_row(ctx, id).map_err(Fail::from),
                (Some(What::Grant), _) => app.vault.delete_grant(ctx, id).map_err(Fail::from),
                (Some(What::Secret), _) => app
                    .vault
                    .delete_secret(ctx, id, None)
                    .map(drop)
                    .map_err(Fail::from),
            };
            let why = done.err();
            out.push(OffResult {
                id: id.clone(),
                done: why.is_none(),
                code: why.as_ref().map_or("", |f| f.code).to_owned(),
                message: why.map_or_else(String::new, |f| f.message.to_string()),
            });
        }
    }
    // Settings count at once.
    app.reload_auth()?;
    brand::sync(app);
    Ok(out)
}
