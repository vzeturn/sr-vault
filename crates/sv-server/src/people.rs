//! The people who have shown a correct password or signed in: which identity belongs to which name.
//!
//! Names can be given to somebody else later, so grants hold the identity. This list turns a typed name into one,
//! and refuses when it is not clear who is meant.
use crate::error::Fail;
use crate::identity::{self, LOCAL};
use crate::setup::wait;
use crate::state::{App, Auth};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use sv_auth::Principal;
use sv_auth::crypto::sha256_hex;
use sv_auth::local::LocalAccount;
use sv_core::policy::names_actor;
use sv_core::{Actor, Context, KvOp, SecretBytes, Vault};
use sv_types::{AuthMethod, Grant, SubjectKind, SystemRole};

pub(crate) const COLLECTION: &str = "people";
/// Each sign-in begins it again. The list changes all day, so with a lasting row every change would be a record of the
/// audit chain. Without a row the names of the account fall back to its user name.
const KEEP_MS: i64 = 400 * 86_400_000;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Known {
    /// The identity, see [`Principal::id`].
    pub id: String,
    pub login: String,
    pub display: String,
    pub method: AuthMethod,
    /// None: the account was made, but nobody has used it yet.
    pub last_seen: Option<i64>,
    /// The groups of the last sign-in. None: not known.
    #[serde(default)]
    pub groups: Option<Vec<String>>,
    /// The directory said at this time that the account is gone or disabled. The next sign-in clears it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gone: Option<i64>,
}

impl Known {
    /// A break-glass account with the name that the administrators see.
    #[must_use]
    pub fn local(account: &LocalAccount, display: &str) -> Self {
        let display = match display.trim() {
            "" => &account.username,
            d => d,
        };
        Self {
            id: identity::local_id(&account.id),
            login: account.username.clone(),
            display: display.to_owned(),
            method: AuthMethod::BreakGlass,
            last_seen: None,
            groups: Some(Vec::new()),
            gone: None,
        }
    }
    pub fn save(&self, now: i64) -> Result<KvOp, Fail> {
        Ok(KvOp::Put {
            collection: COLLECTION.into(),
            key: sha256_hex(self.id.as_bytes()),
            value: SecretBytes::new(serde_json::to_vec(self).map_err(|_| Fail::internal())?),
            expires_at: Some(now + KEEP_MS),
            expected: None,
        })
    }
    #[must_use]
    pub fn forget(id: &str) -> KvOp {
        KvOp::Delete {
            collection: COLLECTION.into(),
            key: sha256_hex(id.as_bytes()),
            expected: None,
        }
    }
}

fn read(raw: &SecretBytes) -> Result<Known, Fail> {
    serde_json::from_slice(raw.expose()).map_err(|_| Fail::internal())
}

pub fn get(vault: &Vault, id: &str) -> Result<Option<Known>, Fail> {
    let item = vault.kv_get(COLLECTION, &sha256_hex(id.as_bytes()))?;
    item.map(|i| read(&i.value)).transpose()
}

/// The change that notes a sign-in. The caller writes it together with the audit record.
///
/// None for a break-glass account whose record is damaged: it gets in, and no record with a made-up name takes the
/// place of the damaged one before an owner has seen it.
pub fn seen(app: &App, who: &Principal) -> Result<Option<KvOp>, Fail> {
    let mut known = Known {
        id: who.id.clone(),
        login: who.login.clone(),
        display: who.display.clone(),
        method: who.method,
        last_seen: Some(app.now()),
        groups: Some(who.groups.clone()),
        gone: None,
    };
    // The display name of a break-glass account comes from an administrator, not from the sign-in.
    if who.method == AuthMethod::BreakGlass {
        match get(&app.vault, &who.id) {
            Ok(Some(old)) => known.display = old.display,
            Ok(None) => {}
            Err(e) if e.damaged() => return Ok(None),
            Err(e) => return Err(e),
        }
    }
    known.save(app.now()).map(Some)
}

/// Notes somebody who proved one factor and has no session yet: listed, so that an administrator can give the code for
/// the authenticator app, but not as signed in. Who is known already stays as noted.
pub fn met(app: &App, who: &Principal) -> Result<Option<KvOp>, Fail> {
    match get(&app.vault, &who.id) {
        Ok(None) => {}
        Ok(Some(_)) => return Ok(None),
        Err(e) if e.damaged() => return Ok(None),
        Err(e) => return Err(e),
    }
    let known = Known {
        id: who.id.clone(),
        login: who.login.clone(),
        display: who.display.clone(),
        method: who.method,
        last_seen: None,
        groups: Some(who.groups.clone()),
        gone: None,
    };
    known.save(app.now()).map(Some)
}

/// The account as a request of it could look now. Somebody can join a group after the last sign-in, so the stored
/// groups are not enough:
/// - The directory is asked. Its answer counts together with the stored groups, which an open session can still have.
/// - Nobody can ask a SAML identity provider about an account that is not there.
/// - The groups of a Microsoft account are those of its account in the directory, which is one of the linked ones.
///
/// Whose groups nobody can tell counts as a member of every group that a grant names.
fn actor(app: &App, auth: &Auth, id: &str) -> Result<Actor, Fail> {
    let known = get(&app.vault, id)?;
    let mut a = identity::nobody();
    a.id = id.to_owned();
    a.method = known.as_ref().map(|k| k.method);
    let gone = known.as_ref().is_some_and(|k| k.gone.is_some());
    let stored = known.and_then(|k| k.groups);
    let (saml, ldap) = if gone || id.starts_with(LOCAL) {
        (Some(Vec::new()), Some(Vec::new()))
    } else if id.starts_with("ldap:") {
        (Some(Vec::new()), now_in_directory(auth, id, stored))
    } else if id.starts_with("oidc:") {
        (Some(Vec::new()), stored)
    } else if id.starts_with("saml:") {
        (None, Some(Vec::new()))
    } else {
        (None, None)
    };
    let any = |kind| -> Result<Vec<String>, Fail> {
        let all = app.vault.list_grants(&Context::system("people"))?;
        let of_kind = all.into_iter().filter(|g| g.subject_kind == kind);
        Ok(of_kind.map(|g| g.subject).collect())
    };
    a.saml_groups = saml.map_or_else(|| any(SubjectKind::SamlGroup), Ok)?;
    a.ldap_groups = ldap.map_or_else(|| any(SubjectKind::LdapGroup), Ok)?;
    Ok(a)
}

/// None: there is no directory, it does not answer, or it does not let this account in.
fn now_in_directory(auth: &Auth, id: &str, stored: Option<Vec<String>>) -> Option<Vec<String>> {
    let directory = auth.directory.as_ref()?;
    match wait(directory.look_up(id)) {
        Ok(now) => {
            let mut groups = now.groups;
            groups.extend(stored.unwrap_or_default());
            Some(groups)
        }
        Err(e) => {
            tracing::warn!(
                reason = e.audit_reason(),
                "the groups of an account are not known"
            );
            None
        }
    }
}

/// Every role that the person behind an account can have, through any of the linked accounts and their groups. The core
/// decides, as it does for a request.
pub fn roles(app: &App, id: &str) -> Result<BTreeSet<SystemRole>, Fail> {
    let auth = app.auth()?;
    let mut out = BTreeSet::new();
    for account in accounts(&auth, id)? {
        out.extend(app.vault.roles(&actor(app, &auth, &account)?)?);
    }
    Ok(out)
}

/// The roles that are certain now, for a change that somebody asked for earlier. Unlike [`roles`], what nobody can tell
/// gives nothing: a local account has to be there and enabled, the directory has to know the account now and its groups
/// are those of now, and the groups of an identity provider, which nobody can ask, do not count.
pub fn certain_roles(app: &App, id: &str) -> Result<BTreeSet<SystemRole>, Fail> {
    let auth = app.auth()?;
    let mut out = BTreeSet::new();
    for account in accounts(&auth, id)? {
        let mut a = identity::nobody();
        a.method = get(&app.vault, &account)?.map(|k| k.method);
        if account.starts_with(LOCAL) {
            if !enabled(&auth, &account)? {
                continue;
            }
        } else if account.starts_with("ldap:") {
            match now_in_directory(&auth, &account, None) {
                Some(groups) => a.ldap_groups = groups,
                None => continue,
            }
        }
        a.id = account;
        out.extend(app.vault.roles(&a)?);
    }
    Ok(out)
}

/// A local account that is there and may sign in.
pub fn enabled(auth: &Auth, id: &str) -> Result<bool, Fail> {
    let all = auth.local.list()?;
    Ok(all
        .iter()
        .any(|a| a.enabled && identity::local_id(&a.id) == id))
}

/// Does a grant to a group reach the person behind an account, through any of the linked accounts? Groups nobody can
/// tell count as held. `here`: the account of the request itself, whose groups are known.
pub fn reached_by(app: &App, id: &str, here: Option<&Actor>, g: &Grant) -> Result<bool, Fail> {
    let auth = app.auth()?;
    for account in accounts(&auth, id)? {
        let held = match here.filter(|a| a.id == account) {
            Some(a) => names_actor(g, a),
            None => names_actor(g, &actor(app, &auth, &account)?),
        };
        if held {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The account itself and all that are linked to the same person.
fn accounts(auth: &Auth, id: &str) -> Result<BTreeSet<String>, Fail> {
    let links = auth.sign_in.people();
    let person = links.person_of(id)?;
    let linked = links.list()?.into_iter().filter(|l| l.linked_to == person);
    let mut all: BTreeSet<String> = linked.map(|l| l.identity).collect();
    all.extend([id.to_owned(), person]);
    Ok(all)
}

/// For every change of what somebody proves their identity with: the second factor, and the links that share it. With a
/// new factor and the password an administrator could become that person, so only an owner decides about another owner
/// and about break-glass accounts.
pub fn guard(app: &App, ctx: &Context, ids: &[&str], action: &str) -> Result<(), Fail> {
    for id in ids {
        if id.starts_with(LOCAL) || roles(app, id)?.contains(&SystemRole::Owner) {
            owner(app, ctx, action)?;
        }
    }
    Ok(())
}

/// For what administrators may do in general, but only an owner here. The refusal is on record and says so.
pub fn owner(app: &App, ctx: &Context, action: &str) -> Result<(), Fail> {
    match app.vault.authorize(ctx, &[SystemRole::Owner], action) {
        Err(sv_core::Error::Denied) => Err(Fail::owner_needed()),
        other => Ok(other?),
    }
}

/// To be called after a system role was taken from the subject of a grant. Ends what is open of everybody who could have
/// held it: tickets, sessions, reports of signing keys and links that wait. The second factor stays.
///
/// The rights themselves are asked for with every request; this is for what somebody began while they had them. Machines
/// hold no system roles.
///
/// When a record is damaged that says what belongs to somebody, the sessions of everybody end.
pub fn role_taken(app: &App, kind: SubjectKind, subject: &str) -> Result<(), Fail> {
    match end_open(app, kind, subject) {
        Err(f) if f.damaged() => crate::withdrawals::everybody(app),
        other => other,
    }
}

fn end_open(app: &App, kind: SubjectKind, subject: &str) -> Result<(), Fail> {
    let auth = app.auth()?;
    match kind {
        SubjectKind::User => auth.sign_in.withdraw(subject)?,
        SubjectKind::SamlGroup | SubjectKind::LdapGroup => {
            let member = |k: &Known| {
                let groups = k.groups.as_ref();
                // Groups that are not known count as this one.
                groups.is_none_or(|g| g.iter().any(|g| g == subject))
            };
            for known in all(&app.vault)?.iter().filter(|k| member(k)) {
                auth.sign_in.withdraw(&known.id)?;
            }
        }
        SubjectKind::Machine => {}
    }
    Ok(())
}

pub fn all(vault: &Vault) -> Result<Vec<Known>, Fail> {
    const PAGE: usize = 1000;
    let mut out = Vec::new();
    let mut after: Option<String> = None;
    loop {
        let page = vault.kv_list(COLLECTION, after.as_deref(), PAGE)?;
        let more = page.len() == PAGE;
        after = page.last().map(|i| i.key.clone());
        for item in &page {
            out.push(read(&item.value)?);
        }
        if !more {
            return Ok(out);
        }
    }
}

/// The account with the groups of its last sign-in, for the list of who has a right. True: they are not known.
#[must_use]
pub fn last_seen_actor(k: &Known) -> (Actor, bool) {
    let mut a = identity::nobody();
    a.id.clone_from(&k.id);
    a.display.clone_from(&k.display);
    a.method = Some(k.method);
    let groups = k.groups.clone().unwrap_or_default();
    if k.id.starts_with("saml:") {
        a.saml_groups = groups;
    } else if !k.id.starts_with(LOCAL) {
        a.ldap_groups = groups;
    }
    (a, k.groups.is_none())
}

/// The one person that a typed text means: an identity, or a login name that only one account has.
pub fn find(vault: &Vault, text: &str) -> Result<Known, Fail> {
    let text = text.trim();
    if let Some(known) = get(vault, text)? {
        return Ok(known);
    }
    let mut found = all(vault)?
        .into_iter()
        .filter(|k| k.login.eq_ignore_ascii_case(text));
    let one = found.next().ok_or_else(|| {
        Fail::invalid_because(
            "The vault knows no account of this name. Type it as the list of people shows it, a domain account often as name@domain. Somebody who is not in the list has to try to sign in once.",
        )
    })?;
    if found.next().is_some() {
        return Err(Fail::conflict_because(
            "More than one account has this name. Use the id of the account from the audit.",
        ));
    }
    Ok(one)
}
