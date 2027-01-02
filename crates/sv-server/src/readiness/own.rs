//! What the vault knows by itself at this moment: its people and keys, the outside copies, the restore drills and
//! the services for rotation. None of it is stored with the results, and none of it is asked a second time.
use super::DAY_MS;
use crate::error::Fail;
use crate::services::{self, ServiceRow};
use crate::state::{App, Auth};
use crate::{drill, identity, microsoft, outside};
use std::collections::BTreeSet;
use std::sync::Arc;
use sv_core::Context;
use sv_readiness::{Check, Fact, Fault, Observation, Seen, Source};
use sv_types::ServiceState;
use sv_types::{Capability, Grant, SubjectKind, SystemRole};

pub fn facts(app: &App) -> Result<Vec<Observation>, Fail> {
    let mut out = people(app)?;
    // A record that cannot be read proves nothing: its check stays not tested, and the others are shown.
    for part in [backup(app), restore_drill(app), rotation(app)] {
        match part {
            Ok(mut seen) => out.append(&mut seen),
            Err(f) => {
                tracing::warn!(error = ?f, "a state of the vault was not read for the checks")
            }
        }
    }
    Ok(out)
}

fn people(app: &App) -> Result<Vec<Observation>, Fail> {
    let now = app.now();
    let auth: Arc<Auth> = app.auth()?;
    let grants = app.vault.list_grants(&Context::system("readiness"))?;
    let count = |holds: fn(&Grant) -> bool| {
        let who: BTreeSet<&str> = grants
            .iter()
            .filter(|g| {
                g.subject_kind != SubjectKind::Machine
                    && g.expires_at.is_none_or(|until| until > now)
                    && holds(g)
            })
            .map(|g| g.subject.as_str())
            .collect();
        u32::try_from(who.len()).unwrap_or(u32::MAX)
    };
    let managers = count(|g| matches!(g.system_role, Some(SystemRole::Owner | SystemRole::Admin)));
    // Who may decide a request for a secret: its owner, or whoever may manage it.
    let approvers = count(|g| {
        g.system_role == Some(SystemRole::Owner) || g.capabilities.contains(&Capability::Manage)
    });
    let mut enrolled = 0;
    for account in auth.local.list()?.iter().filter(|a| a.enabled) {
        if auth
            .sign_in
            .totp()
            .is_enrolled(&identity::local_id(&account.id))?
        {
            enrolled += 1;
        }
    }
    // The vault knows that enough shares of the set were entered back, not who holds each one.
    let status = app.vault.status();
    let needed = status.shares_needed;
    let back = if status.shares_confirmed && !status.new_shares_waiting {
        needed
    } else {
        status.shares_given.min(needed.saturating_sub(1))
    };
    let mut facts = [
        Fact::Administrators { count: managers },
        Fact::Approvers { count: approvers },
        Fact::BreakGlass { enrolled },
        Fact::KeyShares {
            confirmed: back,
            total: needed,
        },
    ]
    .into_iter()
    .map(|f| Observation::fact(Source::People, now, f))
    .collect::<Vec<_>>();
    // Only the vault can say that a sign-in with Microsoft passed.
    let entra = microsoft::load(app)?;
    if let Some(until) = microsoft::test_valid_until(app, &entra)? {
        facts.push(Observation::fact(
            Source::Vault,
            until - microsoft::TEST_COUNTS_MS,
            Fact::MsTestSignIn,
        ));
    }
    Ok(facts)
}

/// The copies on the other server (outside.rs). The newest good one is the proof, as of its own time: an old
/// one says nothing about today. The text of a failure stays on the page of the copies.
fn backup(app: &App) -> Result<Vec<Observation>, Fail> {
    let view = outside::view(app)?;
    if !view.settings.enabled {
        return Ok(Vec::new());
    }
    if view.failures > 0 || view.last_error.is_some() {
        return Ok(vec![Observation::fault(
            Check::BackupWrite,
            Source::Vault,
            app.now(),
            Fault::LastRunFailed,
        )]);
    }
    let Some(at) = view.copies.iter().map(|c| c.at).max() else {
        return Ok(Vec::new());
    };
    Ok([Fact::BackupTarget, Fact::BackupWrite]
        .into_iter()
        .map(|f| Observation::fact(Source::Vault, at, f))
        .collect())
}

fn restore_drill(app: &App) -> Result<Vec<Observation>, Fail> {
    let now = app.now();
    // The newest first.
    let seen = match drill::list(app)?.records.first() {
        Some(last) if !last.ok => {
            Observation::fault(Check::RestoreTest, Source::Vault, now, Fault::LastRunFailed)
        }
        last => {
            let days_ago =
                last.map(|d| u32::try_from((now - d.time).max(0) / DAY_MS).unwrap_or(u32::MAX));
            Observation::fact(Source::Vault, now, Fact::RestoreTest { days_ago })
        }
    };
    Ok(vec![seen])
}

fn rotation(app: &App) -> Result<Vec<Observation>, Fail> {
    let now = app.now();
    let rows = services::all::<ServiceRow>(app, services::SERVICE)?;
    if rows.is_empty() {
        let none = Observation::new(Check::Services, Source::Services, now, Seen::NotNeeded);
        return Ok(vec![none]);
    }
    let (mut ready, mut needs_check, mut other) = (0u32, 0u32, 0u32);
    for (_, row, _) in &rows {
        // The word "ready" alone does not count: the settings must still be those of the trial.
        let count = if row.ready() {
            &mut ready
        } else if matches!(row.state, ServiceState::Ready | ServiceState::NeedsCheck) {
            &mut needs_check
        } else {
            &mut other
        };
        *count = count.saturating_add(1);
    }
    Ok(vec![Observation::fact(
        Source::Services,
        now,
        Fact::Services {
            ready,
            needs_check,
            other,
        },
    )])
}
