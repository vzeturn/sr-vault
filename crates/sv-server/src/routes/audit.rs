//! Reading, checking and exporting the audit chain, for owners and auditors.
use super::{Access, Route, SMALL};
use crate::dispatch::{Req, ok, word};
use crate::error::Fail;
use crate::people;
use crate::state::App;
use crate::syslog;
use crate::temp::{Kind, broken, too_much};
use crate::wipe::FileBody;
use axum::body::Body;
use axum::http::header;
use axum::response::{IntoResponse, Response};
use std::collections::BTreeMap;
use std::io::{BufWriter, Write};
use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;
use sv_core::{AuditEvent, AuditFilter};
use sv_types::{ChainReport, ChainState, Outcome, SystemRole};

const READERS: Access = Access::Roles(&[SystemRole::Owner, SystemRole::Auditor]);
const EXPORT: &str = "audit.export";

pub static ROUTES: &[Route] = &[
    Route::get("/api/v1/audit", READERS, query),
    Route::get("/api/v1/audit/verify", READERS, verify)
        .record("audit.verify")
        .slow(),
    Route::post("/api/v1/audit/export", READERS, EXPORT, export)
        .json(SMALL)
        .slow(),
];

/// The filters of the page: "actor" is a login name or an id, "target" an id or a part of the name.
fn filter(app: &App, mut get: impl FnMut(&str) -> Option<String>) -> Result<AuditFilter, Fail> {
    let mut f = AuditFilter {
        action: get("action"),
        outcome: get("outcome").map(word).transpose()?,
        q: get("q"),
        ..AuditFilter::default()
    };
    let mut time = |name| {
        get(name)
            .map(|t| t.parse::<i64>())
            .transpose()
            .map_err(|_| Fail::invalid())
    };
    (f.from, f.to) = (time("from")?, time("to")?);
    if let Some(who) = get("actor") {
        f.actor_id = Some(match people::find(&app.vault, &who) {
            Ok(known) => known.id,
            Err(e) if e.status.is_server_error() => return Err(e),
            Err(_) => who,
        });
    }
    if let Some(target) = get("target") {
        if uuid::Uuid::parse_str(&target).is_ok() {
            f.target_id = Some(target.to_lowercase());
        } else {
            f.q = Some(target);
        }
    }
    Ok(f)
}

fn query(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let f = filter(app, |name| req.query(name))?;
    let cursor = req.query("cursor");
    ok(&app
        .vault
        .audit_query(&req.ctx, &f, cursor.as_deref(), req.limit(100))?)
}

/// "Not compared" is said clearly: without the copy of the syslog server an old copy of the whole file looks right.
fn verify(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let known = match &app.hooks.outside_copy {
        Some(f) => f(app),
        None => syslog::confirmed(app),
    };
    let s = app.vault.audit_verify(&req.ctx, known.as_ref())?;
    app.chain_damaged.store(!s.ok, Relaxed);
    if s.ok {
        app.metrics.chain_good(app.now());
    }
    ok(&ChainReport {
        state: match (s.ok, s.compared) {
            (false, _) => ChainState::Damaged,
            (true, true) => ChainState::Complete,
            (true, false) => ChainState::NotCompared,
        },
        checked: s.checked,
        first_bad_seq: s.first_bad_seq,
        last_checkpoint: s.last_checkpoint,
        compared_at: s.compared.then(|| app.now()),
    })
}

/// JSON lines. Without a filter it is the whole chain with a signature, as an archive needs it; with one it is a plain
/// list. It goes through a file, because a chain can be larger than the memory; the file has no name on the disk.
fn export(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let given: BTreeMap<String, String> = req.json()?;
    let given: BTreeMap<_, _> = given
        .into_iter()
        .filter(|(_, v)| !v.trim().is_empty())
        .collect();
    const KNOWN: [&str; 7] = ["actor", "target", "action", "outcome", "from", "to", "q"];
    // A filter with a typing error would give more than was asked for.
    if given.keys().any(|k| !KNOWN.contains(&k.as_str())) {
        return Err(Fail::invalid());
    }
    let mut out = BufWriter::new(app.temp.begin(Kind::Export, req.id())?);
    if given.is_empty() {
        let head = app.vault.audit_head()?;
        if let Err(e) = app.vault.audit_export(&req.ctx, head.seq, &mut out) {
            return Err(if out.get_ref().full() {
                too_much()
            } else {
                e.into()
            });
        }
    } else {
        let f = filter(app, |name| given.get(name).cloned())?;
        let mut cursor: Option<String> = None;
        let mut records = 0_u64;
        loop {
            let page = app
                .vault
                .audit_query(&req.ctx, &f, cursor.as_deref(), 1000)?;
            for r in &page.items {
                serde_json::to_writer(&mut out, r).map_err(|e| broken(e.into()))?;
                out.write_all(b"\n").map_err(broken)?;
            }
            records += page.items.len() as u64;
            cursor = page.next_cursor;
            if cursor.is_none() {
                break;
            }
        }
        let mut event = AuditEvent::new(EXPORT, Outcome::Success).detail("records", records);
        for (k, v) in &given {
            event = event.detail(&format!("filter_{k}"), v);
        }
        app.vault.record(&req.ctx, event)?;
    }
    let file = out.into_inner().map_err(|e| broken(e.into_error()))?;
    let (size, file) = file.outgoing(req.place.clone()).map_err(broken)?;
    let kind = [
        (header::CONTENT_TYPE, "application/jsonl".to_owned()),
        (header::CONTENT_LENGTH, size.to_string()),
    ];
    Ok((kind, Body::new(FileBody::new(file))).into_response())
}
