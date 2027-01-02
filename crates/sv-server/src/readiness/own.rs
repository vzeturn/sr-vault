//! What the vault knows by itself at this moment: its people and keys, the outside copies, the restore drills and
//! the services for rotation. None of it is stored with the results, and none of it is asked a second time.
use super::DAY_MS;
use crate::error::Fail;
use crate::services::{self, ServiceRow};
use crate::settings::{self, LDAP_TEST};
use crate::state::{App, Auth};
use crate::{drill, identity, microsoft, outside, people};
use aws_lc_rs::digest::{SHA256, digest};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::sync::Arc;
use sv_core::Context;
use sv_readiness::{Check, Fact, Fault, Observation, Seen, Source, Why};
use sv_types::ServiceState;
use sv_types::{Capability, Grant, LdapMode, LdapSettings, SubjectKind, SystemRole};
use zeroize::Zeroize;

/// What the last test of the directory said, and of which settings.
#[derive(Serialize, Deserialize)]
struct DirectoryProof {
    /// Of all the settings with the password: a change of any of them makes the proof worthless.
    of: Vec<u8>,
    at: i64,
    fault: Option<Fault>,
}

fn digest_of(s: &LdapSettings) -> Result<Vec<u8>, Fail> {
    // The switch between off and on does not change what a test has proven.
    let whole = (
        (&s.urls, s.start_tls, &s.ca_pem, &s.bind_dn),
        (
            &s.bind_password,
            &s.base_dn,
            &s.user_filter,
            &s.group_base_dn,
        ),
    );
    let mut bytes = serde_json::to_vec(&whole).map_err(|_| Fail::internal())?;
    let out = digest(&SHA256, &bytes).as_ref().to_vec();
    bytes.zeroize();
    Ok(out)
}

/// Notes what a test of these settings said. None: the service account signed in at every server.
pub fn directory_tested(
    app: &App,
    ctx: &Context,
    tested: &LdapSettings,
    fault: Option<Fault>,
) -> Result<(), Fail> {
    let proof = DirectoryProof {
        of: digest_of(tested)?,
        at: app.now(),
        fault,
    };
    let op = settings::op(LDAP_TEST, &proof)?;
    app.vault.kv_write(ctx, vec![op], Vec::new())?;
    Ok(())
}

/// The result of the directory test, when it is one of the settings as they are now.
fn service_account(app: &App) -> Result<Vec<Observation>, Fail> {
    let saved = settings::readable::<LdapSettings>(&app.vault, settings::LDAP)?;
    let Some(mut saved) = saved.filter(|s| s.mode != LdapMode::Off) else {
        return Ok(Vec::new());
    };
    let now_of = digest_of(&saved);
    if let Some(password) = &mut saved.bind_password {
        password.zeroize();
    }
    let proof: Option<DirectoryProof> = settings::readable(&app.vault, LDAP_TEST)?;
    let now_of = now_of?;
    let seen = proof.filter(|p| p.of == now_of).map(|p| match p.fault {
        None => Observation::fact(Source::Vault, p.at, Fact::ServiceAccount),
        Some(f) => Observation::fault(Check::ServiceAccount, Source::Vault, p.at, f),
    });
    Ok(seen.into_iter().collect())
}

/// The vault reads the time from the clock of the directory (over LDAPS) and of Microsoft; this version has no
/// time server of its own to ask. Where neither can answer, the time is shown as not tested and blocks nothing.
fn time_source(app: &App, stored: &[Observation]) -> Result<Vec<Observation>, Fail> {
    let directory = settings::readable::<LdapSettings>(&app.vault, settings::LDAP)?
        .filter(|s| s.mode != LdapMode::Off)
        .is_some_and(|s| {
            let ldaps = |u: &String| u.trim().to_ascii_lowercase().starts_with("ldaps://");
            s.urls.iter().any(ldaps)
        });
    let no_way = stored
        .iter()
        .any(|o| o.check == Check::MsVaultDirect && matches!(o.seen, Seen::Fault(_)));
    let cloud = !microsoft::load(app)?.tenant_id.is_empty() && !no_way;
    if directory || cloud {
        return Ok(Vec::new());
    }
    let none = Seen::NotTested(Why::NoTimeSource);
    Ok(vec![Observation::new(
        Check::TimeServer,
        Source::Vault,
        app.now(),
        none,
    )])
}

pub fn facts(app: &App, stored: &[Observation]) -> Result<Vec<Observation>, Fail> {
    let mut out = people(app)?;
    // A record that cannot be read proves nothing: its check stays not tested, and the others are shown.
    let parts = [
        service_account(app),
        time_source(app, stored),
        backup(app),
        restore_drill(app),
        rotation(app),
    ];
    for part in parts {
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
    // An account that cannot sign in counts for nothing: a local one that is disabled or deleted, a person the
    // directory reports as gone or disabled.
    let accounts = auth.local.list()?;
    let enabled: BTreeSet<String> = accounts
        .iter()
        .filter(|a| a.enabled)
        .map(|a| identity::local_id(&a.id))
        .collect();
    let mut out_of_use = BTreeSet::new();
    for g in grants
        .iter()
        .filter(|g| g.subject_kind == SubjectKind::User)
    {
        let gone = if g.subject.starts_with(identity::LOCAL) {
            !enabled.contains(&g.subject)
        } else {
            people::get(&app.vault, &g.subject)?.is_some_and(|k| k.gone.is_some())
        };
        if gone {
            out_of_use.insert(g.subject.as_str());
        }
    }
    let count = |holds: fn(&Grant) -> bool| {
        let who: BTreeSet<&str> = grants
            .iter()
            .filter(|g| {
                g.subject_kind != SubjectKind::Machine
                    && g.expires_at.is_none_or(|until| until > now)
                    && holds(g)
                    && !out_of_use.contains(g.subject.as_str())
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
    // The emergency accounts: the same conditions as for switching Microsoft off again.
    let enrolled = microsoft::ways_back(app, &auth)?;
    // The vault knows only that enough shares of the set were entered back, not who holds each one: "total" is
    // the number that is needed, not the number of holders.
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
    // Only the vault can say that a sign-in with Microsoft passed, and only an enabled one is a way in.
    let entra = microsoft::load(app)?;
    if entra.enabled
        && let Some(until) = microsoft::test_valid_until(app, &entra)?
    {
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
