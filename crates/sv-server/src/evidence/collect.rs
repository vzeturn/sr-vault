//! What goes into the tables: the audit of the period, and what the vault holds now.
use super::tables::{Book, Sheet};
use super::{Period, Words};
use crate::error::Fail;
use crate::routes::reviews::{self, utc};
use crate::state::App;
use crate::{appliance, backup, people, separation, services, sign_in_rules};
use serde::Serialize;
use std::collections::BTreeMap;
use std::sync::Arc;
use sv_core::{AuditFilter, Context};
use sv_types::{AuditRecord, Outcome, TimeMs};

/// Changes that succeeded, by how their action begins.
const CHANGES: [&str; 22] = [
    "settings.",
    "secret.create",
    "secret.update",
    "secret.delete",
    "secret.force_delete",
    "secret.put_version",
    "secret.restore",
    "secret.purge",
    "secret.change_",
    "secret.policy",
    "collection.",
    "account.",
    "person.",
    "machine.create",
    "machine.update",
    "machine.delete",
    "machine.secret",
    "machine.credentials",
    "service.",
    "tls.",
    "setup.",
    "vault.",
];

/// The tables a record of the audit belongs to.
fn sheets(r: &AuditRecord) -> Vec<Sheet> {
    let a = r.action.as_str();
    let mut out = Vec::new();
    if r.outcome == Outcome::Denied {
        out.push(Sheet::Refusals);
    }
    if a.starts_with("grant.") && a != "grant.list" {
        out.push(Sheet::Grants);
    }
    if a.starts_with("rotation.")
        || (a.starts_with("secret.rotation") && a != "secret.rotation_read")
    {
        out.push(Sheet::Rotations);
    }
    if a.starts_with("backup.") {
        out.push(Sheet::Backups);
    }
    if matches!(
        a,
        "audit.verify"
            | "audit.accept_damage"
            | "audit.differs"
            | "audit.spool_lost"
            | "audit.prune"
    ) {
        out.push(Sheet::Chain);
    }
    if a == "settings.sign_in" {
        out.push(Sheet::SignIn);
    }
    if a.starts_with("appliance.update.") {
        out.push(Sheet::Upgrades);
    }
    // A refused drill is among the refusals.
    if a == "backup.drill" && r.outcome != Outcome::Denied {
        out.push(Sheet::Drills);
    }
    let of_machine = a.starts_with("appliance.") && !a.starts_with("appliance.update.");
    let changes = CHANGES.iter().any(|p| a.starts_with(p))
        || a == "sessions.end_all"
        || of_machine
        || a.starts_with("recovery.")
        || a.starts_with("approval.");
    if r.outcome == Outcome::Success && changes {
        out.push(Sheet::Changes);
    }
    out
}

/// The name of a value as the API writes it.
fn word<T: Serialize>(value: &T) -> String {
    serde_json::to_value(value)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default()
}

fn when(t: Option<TimeMs>) -> String {
    t.map(utc).unwrap_or_default()
}

/// A line of the drills, from the record of the audit: the short list holds only the newest.
fn drill_line(book: &mut Book, who: &str, r: &AuditRecord) -> Result<(), Fail> {
    let detail = |key: &str| r.details.get(key).map_or("", String::as_str);
    let backup_time = detail("backup_time").parse().map(utc).unwrap_or_default();
    let ok = (r.outcome == Outcome::Success).to_string();
    let time = utc(r.time);
    let mut cells = vec![
        time.as_str(),
        who,
        r.target_id.as_deref().unwrap_or_default(),
    ];
    cells.extend([backup_time.as_str(), ok.as_str(), detail("because")]);
    let counts = [
        "secrets",
        "versions",
        "grants",
        "accounts",
        "audit_records",
        "duration_ms",
    ];
    cells.extend(counts.map(detail));
    book.row(Sheet::Drills, &cells)
}

fn record(book: &mut Book, sheet: Sheet, r: &AuditRecord) -> Result<(), Fail> {
    let who = if r.actor_display.is_empty() {
        &r.actor_id
    } else {
        &r.actor_display
    };
    if sheet == Sheet::Drills {
        return drill_line(book, who, r);
    }
    let target = r.target_name.as_ref().or(r.target_id.as_ref());
    let details: Vec<String> = r.details.iter().map(|(k, v)| format!("{k}={v}")).collect();
    book.row(
        sheet,
        &[
            &utc(r.time),
            who,
            &r.method.as_ref().map(word).unwrap_or_default(),
            r.source_ip.as_deref().unwrap_or_default(),
            &r.action,
            target.map_or("", String::as_str),
            &word(&r.outcome),
            r.reason.as_deref().unwrap_or_default(),
            &details.join("; "),
        ],
    )
}

/// Fills every table. Returns how many records of the audit belong to the period.
pub(super) fn fill(
    app: &Arc<App>,
    ctx: &Context,
    period: Period,
    words: Words,
    book: &mut Book,
) -> Result<(u64, BTreeMap<String, u64>), Fail> {
    book.note(Sheet::SignIn, words.note_rules())?;
    let stored = sign_in_rules::load(&app.vault)?;
    let since = Some(stored.since).filter(|t| *t > 0);
    let rules = format!(
        "only_provider={}; second_factor={}; acr_values={}",
        stored.rules.only_provider,
        word(&stored.rules.second_factor),
        stored.rules.acr_values.join(" "),
    );
    let now_row = [&when(since), "", "", "", "rules now", "", "", "", &rules];
    book.row(Sheet::SignIn, &now_row)?;

    // One page of the log at a time.
    let filter = AuditFilter {
        from: Some(period.from),
        to: Some(period.to),
        ..Default::default()
    };
    let (mut records, mut cursor) = (0, None::<String>);
    let mut unfiled = BTreeMap::new();
    loop {
        let page = app
            .vault
            .audit_query(ctx, &filter, cursor.as_deref(), 1000)?;
        for r in &page.items {
            records += 1;
            let found = sheets(r);
            if found.is_empty() {
                *unfiled.entry(r.action.clone()).or_insert(0) += 1;
            }
            for sheet in found {
                record(book, sheet, r)?;
            }
        }
        cursor = page.next_cursor;
        if cursor.is_none() {
            break;
        }
    }

    access(app, ctx, period, words, book)?;
    operations(app, period, words, book)?;
    Ok((records, unfiled))
}

fn access(
    app: &Arc<App>,
    ctx: &Context,
    period: Period,
    words: Words,
    book: &mut Book,
) -> Result<(), Fail> {
    book.note(Sheet::People, words.note_people())?;
    for p in people::all(&app.vault)? {
        let roles: Vec<String> = people::roles(app, &p.id)?.iter().map(word).collect();
        let groups = p.groups.map_or_else(|| "?".into(), |g| g.join("; "));
        book.row(
            Sheet::People,
            &[
                &p.id,
                &p.login,
                &p.display,
                &word(&p.method),
                &when(p.last_seen),
                &roles.join("; "),
                &groups,
            ],
        )?;
    }

    // A review belongs to the period when it was open in some part of it.
    let open = |r: &sv_types::Review| {
        r.started_at <= period.to && r.finished_at.is_none_or(|t| t >= period.from)
    };
    for r in reviews::all(app)?.iter().filter(|r| open(r)) {
        for l in &r.lines {
            let capabilities: Vec<String> = l.grant.capabilities.iter().map(word).collect();
            book.row(
                Sheet::Reviews,
                &[
                    &r.title,
                    &utc(r.started_at),
                    &r.started_by,
                    &when(r.finished_at),
                    &l.grant.subject_display,
                    &l.grant.folder,
                    &capabilities.join("; "),
                    &l.grant.system_role.as_ref().map(word).unwrap_or_default(),
                    &l.answer.as_ref().map(word).unwrap_or_default(),
                    l.decided_by.as_deref().unwrap_or_default(),
                    &when(l.decided_at),
                    &l.own.to_string(),
                    &l.gone.to_string(),
                    l.note.as_deref().unwrap_or_default(),
                    &when(l.last_used),
                ],
            )?;
        }
    }

    book.note(Sheet::Separation, words.note_separation())?;
    for l in separation::table(app, ctx)?.lines {
        book.row(
            Sheet::Separation,
            &[
                &l.person,
                &l.rule,
                &l.detail,
                &when(l.since),
                &when(l.kept_at),
            ],
        )?;
    }
    Ok(())
}

fn operations(app: &Arc<App>, period: Period, words: Words, book: &mut Book) -> Result<(), Fail> {
    book.note(Sheet::Overdue, words.note_overdue())?;
    for (name, error) in services::work::overdue(app)? {
        book.row(
            Sheet::Overdue,
            &[&name, error.as_deref().unwrap_or_default()],
        )?;
    }

    // The files that are still there, beside what the audit says about them.
    for b in backup::list(app).map_err(crate::temp::broken)? {
        if period.holds(b.created_at) {
            let details = format!("bytes={}; sha256={}", b.bytes, b.sha256);
            let at = utc(b.created_at);
            book.row(
                Sheet::Backups,
                &[
                    &at,
                    &b.created_by,
                    "",
                    "",
                    "file kept",
                    &b.id,
                    "",
                    "",
                    &details,
                ],
            )?;
        }
    }

    let note = if appliance::helper().is_some() {
        words.note_version()
    } else {
        words.note_upgrades()
    };
    let note = format!("{note} {}", env!("CARGO_PKG_VERSION"));
    book.note(Sheet::Upgrades, &note)
}
