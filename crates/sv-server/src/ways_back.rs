//! Which way back into the vault is open to the people with the shares. The two steps on the console ask here before they
//! accept, and the console asks here what to offer, so that it never leads people to a step that would be refused.
//!
//! Outside the setup one of the two is always open: whoever has enough shares is not shut out.
use crate::error::Fail;
use crate::identity::{LOCAL, local_id};
use crate::people;
use crate::settings;
use crate::state::{App, Auth};
use crate::way_in::is_lasting_owner;
use std::collections::BTreeSet;
use sv_auth::local::LocalAccount;
use sv_core::Context;
use sv_types::recovery::WaysBack;
use sv_types::{Grant, SubjectKind};

pub struct Ways {
    /// The step that makes a new owner and switches everything else off (ADR 0005).
    pub recover: bool,
    /// The emergency accounts that may get a new password with the shares (ADR 0006), or why that step is closed.
    pub owners: Result<Vec<LocalAccount>, Fail>,
}

/// An error closes both steps: the vault has to be opened or set up first, or nothing could be read.
pub fn open(app: &App) -> Result<Ways, Fail> {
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
    if status.recovery.is_some() {
        return Ok(Ways {
            recover: true,
            owners: Err(Fail::recovery()),
        });
    }
    let (owners, sign_in) = owners(app)?;
    let setup = app.setup_is_open();
    Ok(Ways {
        // Without an account that the other step could take, this one is the only way for the shares.
        recover: !sign_in || (owners.is_empty() && !setup),
        owners: match setup {
            // The setup code is the way in, and it needs no shares.
            true => Err(Fail::setup_not_finished()),
            false => Ok(owners),
        },
    })
}

/// The same for the console. Why nothing is open stands in the status beside it, or it is in the log.
pub fn for_console(app: &App) -> WaysBack {
    match open(app) {
        Ok(ways) => WaysBack {
            recover: ways.recover,
            reset_owner: ways.owners.is_ok_and(|o| !o.is_empty()),
        },
        Err(f) => {
            tracing::debug!(code = f.code, "no way back is open");
            WaysBack::default()
        }
    }
}

/// The owners whose emergency account works, and whether any owner can sign in at this moment.
///
/// A role with an end date does not count, as for the last way in: it ends by itself. An owner who comes from elsewhere
/// counts for the sign-in only while that way is on.
fn owners(app: &App) -> Result<(Vec<LocalAccount>, bool), Fail> {
    let system = Context::system("console");
    let auth = app.auth()?;
    // The record of one account may be lost, and the list with it. Then each owner is looked up by name, so that the
    // lost record of somebody else says nothing about the owners. A lost record is one that nobody signs in with.
    let all = match auth.local.list().map_err(Fail::from) {
        Err(f) if f.damaged() => None,
        other => Some(other?),
    };
    // The list of the grants holds those that are off too.
    let off: BTreeSet<_> = app
        .vault
        .unproven(&system)?
        .into_iter()
        .map(|u| u.id)
        .collect();
    let mut owners: Vec<LocalAccount> = Vec::new();
    let mut sign_in = false;
    for g in app.vault.list_grants(&system)? {
        if off.contains(&g.id) || !is_lasting_owner(&g) {
            continue;
        }
        if g.subject_kind != SubjectKind::User || !g.subject.starts_with(LOCAL) {
            sign_in = sign_in || comes_from_elsewhere(&auth, &g)?;
            continue;
        }
        let account = match &all {
            Some(all) => all.iter().find(|a| local_id(&a.id) == g.subject).cloned(),
            None => by_name(app, &auth, &g)?,
        };
        let Some(account) = account.filter(|a| a.enabled) else {
            continue;
        };
        // None: the factor is damaged. Never set up is no hindrance for a new password, but nobody signs in with it.
        let factor = auth.sign_in.totp().is_enrolled(&g.subject).map(Some);
        let Some(enrolled) = whole(factor)? else {
            continue;
        };
        sign_in = sign_in || enrolled;
        if owners.iter().all(|o| o.id != account.id) {
            owners.push(account);
        }
    }
    Ok((owners, sign_in))
}

fn by_name(app: &App, auth: &Auth, g: &Grant) -> Result<Option<LocalAccount>, Fail> {
    let known = match people::get(&app.vault, &g.subject) {
        Err(f) if f.damaged() => None,
        other => other?,
    };
    let names = known.map(|k| k.login).into_iter();
    for name in names.chain([g.subject_display.clone()]) {
        let account = whole(auth.local.of_identity(&g.subject, &name))?;
        if account.is_some() {
            return Ok(account);
        }
    }
    Ok(None)
}

/// What was found, or nothing when a record of it is lost. Only for a look: whoever decides on it has to refuse then.
pub fn whole<T: Default>(found: Result<T, sv_auth::AuthError>) -> Result<T, Fail> {
    match found.map_err(Fail::from) {
        Err(f) if f.damaged() => Ok(T::default()),
        other => other,
    }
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
