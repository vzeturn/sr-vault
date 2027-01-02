//! The first page: what needs attention, and numbers. Only real ones: what is not known is null, never 0.
use super::{Access, Route};
use crate::dispatch::{Req, ok};
use crate::error::Fail;
use crate::services::rotation_state;
use crate::state::App;
use crate::syslog;
use axum::response::Response;
use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;
use sv_core::{AuditCounts, AuditFilter, Context, OutsideCopy, Space};
use sv_types::{ApprovalState, Dashboard, Machine, Outcome, Severity, SystemRole, Warning};

pub static ROUTES: &[Route] = &[Route::get(
    "/api/v1/dashboard",
    Access::Person("everybody sees only the numbers of what they may see"),
    dashboard,
)];

const DAY: i64 = 86_400_000;
/// Behind by more than this, times in the audit are no longer good for a comparison with other systems.
const CLOCK_BEHIND_MS: i64 = 60_000;

fn dashboard(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let ctx = &req.ctx;
    let roles = app.vault.roles(&ctx.actor)?;
    let waiting = app.vault.list_approvals(ctx)?;
    let (due, failed) = if roles.is_empty() {
        (None, None)
    } else {
        let (due, failed) = crate::services::work::counts(app)?;
        (Some(due), Some(failed))
    };
    let mut out = Dashboard {
        secrets: 0,
        machines: None,
        reveals_24h: None,
        denied_24h: None,
        rotations_due: due,
        rotations_failed: failed,
        expiring: 0,
        approvals_waiting: waiting
            .iter()
            .filter(|a| a.state == ApprovalState::Waiting)
            .count() as u64,
        warnings: Vec::new(),
        chain_check: None,
        recent: Vec::new(),
        rotation: Default::default(),
    };
    let listed = rotation_state::listed(app, ctx)?;
    out.rotation = rotation_state::counts(app, &listed, app.now())?;
    if roles.is_empty() {
        let soon = app.now() + 30 * DAY;
        let ending = listed
            .iter()
            .filter(|s| s.expires_at.is_some_and(|t| t <= soon));
        (out.secrets, out.expiring) = (listed.len() as u64, ending.count() as u64);
        return ok(&out);
    }
    // Changes of settings that this person may decide; nobody decides an own one.
    if roles
        .iter()
        .any(|r| matches!(r, SystemRole::Owner | SystemRole::Admin))
    {
        // The damaged record is a warning of its own, on this page.
        let changes = match crate::config_changes::waiting(app) {
            Err(f) if f.damaged() => Vec::new(),
            other => other?,
        };
        let others = changes
            .iter()
            .filter(|(w, _)| w.change.who_id != ctx.actor.id);
        out.approvals_waiting += others.count() as u64;
    }
    let stats = app.vault.stats()?;
    (out.secrets, out.expiring) = (stats.secrets, stats.expiring_30d);
    // One damaged record must not take the whole page away. Without the list there is no number.
    let machines = match app.auth()?.machines.list().map_err(Fail::from) {
        Err(f) if f.damaged() => None,
        other => Some(other?),
    };
    out.machines = machines.as_ref().map(|all| all.len() as u64);
    let counts = app.vault.audit_counts(ctx, app.now() - DAY)?;
    if counts.complete {
        out.reveals_24h = Some(count(&counts, |a, o| {
            a == "secret.reveal" && o == Outcome::Success
        }));
        out.denied_24h = Some(count(&counts, |_, o| o == Outcome::Denied));
    }
    if roles
        .iter()
        .any(|r| matches!(r, SystemRole::Owner | SystemRole::Auditor))
    {
        let all = AuditFilter::default();
        out.recent = app.vault.audit_query(ctx, &all, None, 10)?.items;
    }
    out.warnings = warnings(app, Some(&counts))?;
    out.chain_check = crate::controls::last_chain(app);
    // The names of machines are for those who may list them.
    if roles.iter().any(|r| *r != SystemRole::Operator) {
        let machines = machines.unwrap_or_default();
        out.warnings.extend(secret_ends(&machines, app.now()));
    }
    ok(&out)
}

fn count(all: &AuditCounts, want: impl Fn(&str, Outcome) -> bool) -> u64 {
    let hits = all.counts.iter().filter(|((a, o), _)| want(a, *o));
    hits.map(|(_, n)| n).sum()
}

pub fn warn(severity: Severity, code: &str, message: impl Into<String>) -> Warning {
    Warning {
        severity,
        code: code.into(),
        message: message.into(),
    }
}

/// For the work of every few minutes. Alerts of the sign-in are records already, so they are not among these.
pub fn unattended(app: &App) -> Result<Vec<Warning>, Fail> {
    let mut out = warnings(app, None)?;
    match app.auth()?.machines.list().map_err(Fail::from) {
        Ok(machines) => out.extend(secret_ends(&machines, app.now())),
        // The damaged record is a warning of its own.
        Err(f) if f.damaged() => {}
        Err(f) => return Err(f),
    }
    Ok(out)
}

/// Everything that somebody has to do something about, found again at each call.
fn warnings(app: &App, counts: Option<&AuditCounts>) -> Result<Vec<Warning>, Fail> {
    use Severity::{Critical, Warning as Normal};
    let mut out = Vec::new();
    let status = app.vault.status();
    if status.recovery.is_some() {
        out.push(warn(
            Critical,
            "recovery",
            "The stored state cannot be proven. Secrets stay closed until an owner accepts it with the recovery shares.",
        ));
    }
    if status.outside_copy == OutsideCopy::Differs || app.chain_damaged.load(Relaxed) {
        out.push(warn(
            Critical,
            "chain_broken",
            "The audit chain is damaged or is not the one that was forwarded.",
        ));
    }
    lost(app, &mut out)?;
    if status.new_shares_waiting || !status.shares_confirmed {
        out.push(warn(
            Normal,
            "shares_unconfirmed",
            "New recovery shares were made and nobody has given them back yet.",
        ));
    }
    storage(app, status.space, &mut out);
    if status.clock_behind_ms > CLOCK_BEHIND_MS {
        let s = status.clock_behind_ms / 1000;
        out.push(warn(
            Normal,
            "clock_drift",
            format!("The clock is {s} seconds behind the newest time in the vault."),
        ));
    }
    match app.tls.info() {
        Ok(cert) => {
            // The internal CA renews its certificate 30 days before the end, so then something is wrong with it.
            let limit = if cert.self_issued { 21 } else { 30 };
            let left = cert.not_after - app.now();
            // One by ACME that is renewed in time may live for days only.
            if crate::acme::short_notice(app).is_none_or(|notice| left <= notice) {
                ending(
                    &mut out,
                    "tls_expiring",
                    "The certificate of this server",
                    left,
                    limit,
                );
            }
        }
        Err(e) => {
            tracing::error!(error = %e, "the server certificate cannot be read");
            out.push(warn(
                Critical,
                "tls_expiring",
                "The certificate of this server cannot be read.",
            ));
        }
    }
    if let Some(saml) = &app.auth()?.saml {
        // A new certificate beside the old one is how a provider changes it: the newest counts.
        if let Some(end) = saml.certificates().iter().map(|c| c.not_after).max() {
            ending(
                &mut out,
                "saml_cert_expiring",
                "The certificate of the identity provider",
                end - app.now(),
                60,
            );
        }
    }
    syslog::warnings(app, &mut out)?;
    crate::controls::warnings(app, &mut out)?;
    crate::drill::warnings(app, &mut out)?;
    crate::retention::warnings(app, &mut out)?;
    crate::acme::warnings(app, &mut out);
    crate::backup::warnings(app, &mut out)?;
    crate::appliance::warnings(app, &mut out);
    // Until an owner confirms, however long that takes: what is back again works from the first moment on.
    if crate::restore::review_is_open(app) {
        out.push(warn(
            Critical,
            "restored",
            "A backup was put back. What was taken away since that backup is there again. Look through people, rights, \
             machine credentials, approvals and releases, and whether the setup code still opens a way in. This stays \
             until an owner confirms that it is done.",
        ));
    }
    let alerts = [
        "auth.wrong_passwords",
        "auth.wrong_codes",
        "auth.factor_blocked",
    ];
    let n = counts.map_or(0, |c| count(c, |a, _| alerts.contains(&a)));
    if n > 0 {
        out.push(warn(
            Normal,
            "sign_in_alert",
            format!(
                "{n} alerts about wrong passwords or codes in the last 24 hours. See the audit."
            ),
        ));
    }
    if super::reviews::late(app)? {
        out.push(warn(
            Normal,
            "review_due",
            "The review of the access rights is due.",
        ));
    }
    Ok(out)
}

fn ending(out: &mut Vec<Warning>, code: &str, what: &str, left: i64, limit: i64) {
    if left > limit * DAY {
        return;
    }
    let severity = if left > 7 * DAY {
        Severity::Warning
    } else {
        Severity::Critical
    };
    let when = match left / DAY {
        _ if left <= 0 => "has ended.".to_owned(),
        0 => "ends within a day.".to_owned(),
        d => format!("ends in {d} days."),
    };
    out.push(warn(severity, code, format!("{what} {when}")));
}

pub const MACHINE_SECRET: &str = "machine_secret_ending";

/// Machines in use whose secret id ends within 30 days or has ended, the first end first. One that signs in with
/// signed tokens goes on without its secret, so its end is no trouble once it is over.
pub fn secret_ends(machines: &[Machine], now: i64) -> Vec<Warning> {
    let mut ends: Vec<_> = machines
        .iter()
        .filter(|m| m.enabled)
        .filter_map(|m| m.secret_expires_at.map(|end| (end, m)))
        .filter(|(end, m)| *end > now || m.jwt.is_none())
        .collect();
    ends.sort_by_key(|(end, _)| *end);
    let mut out = Vec::new();
    for (end, m) in ends {
        let what = format!("The secret id of the machine {}", m.name);
        ending(&mut out, MACHINE_SECRET, &what, end - now, 30);
    }
    out
}

/// Records that are damaged or gone. What they said does not count until somebody looked at it.
fn lost(app: &App, out: &mut Vec<Warning>) -> Result<(), Fail> {
    let all = app
        .vault
        .unproven_collection(&Context::system("dashboard"))?;
    let (settings, others): (Vec<_>, Vec<_>) = all
        .iter()
        .filter(|r| r.lost)
        .partition(|r| r.collection == crate::settings::COLLECTION);
    if !settings.is_empty() {
        let names: Vec<_> = settings.iter().map(|r| r.item.key.as_str()).collect();
        let names = names.join(", ");
        out.push(warn(
            Severity::Critical,
            "settings_lost",
            format!("These settings are damaged and do not work: {names}. Save them again."),
        ));
    }
    let n = others.len() + usize::from(crate::recovery::may_be_lost(&app.vault)?);
    if n > 0 {
        out.push(warn(
            Severity::Critical,
            "record_damaged",
            format!("{n} stored records are damaged or gone. An owner finds them on the list of the recovery and can remove them there."),
        ));
    }
    Ok(())
}

fn storage(app: &App, space: Space, out: &mut Vec<Warning>) {
    if space != Space::Enough {
        return out.push(warn(
            Severity::Critical,
            "disk_80",
            "The disk is almost full. Changes are refused until there is room.",
        ));
    }
    match used_percent(&app.config.data_dir) {
        Ok(n) if n >= 80 => out.push(warn(
            Severity::Warning,
            "disk_80",
            format!("{n} % of the disk are in use."),
        )),
        Ok(_) => {}
        Err(e) => {
            tracing::warn!(kind = %e.kind(), "the free space cannot be read");
            out.push(warn(
                Severity::Warning,
                "disk_unknown",
                "The free space on the disk is not known.",
            ));
        }
    }
}

/// Like `df`: what only the administrator of the system may use counts as used.
fn used_percent(dir: &std::path::Path) -> std::io::Result<u64> {
    let s = rustix::fs::statvfs(dir)?;
    let used = s.f_blocks.saturating_sub(s.f_bfree);
    let all = used + s.f_bavail;
    Ok((used * 100).checked_div(all).unwrap_or(100))
}
