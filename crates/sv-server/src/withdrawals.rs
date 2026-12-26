//! What somebody began with a right ends when the right is taken away: tickets, sessions, reports of signing keys and
//! links that wait. The second factor stays.
//!
//! The change and the end of the sessions are two writes. Between them the storage can fail or the server can stop, and a
//! second try finds nothing left to change. So a note is written first and removed last: what a note names is ended
//! before the next change of this kind and with the work of every minute.
//!
//! A note that is damaged or gone does not say any more whom it was about. Then the sessions of everybody end: somebody
//! who lost a right must not keep what the right began, and everybody else signs in again.
use crate::authstore::collection;
use crate::error::Fail;
use crate::people;
use crate::restore;
use crate::state::App;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use sv_auth::Table;
use sv_auth::crypto::sha256_hex;
use sv_core::{AuditEvent, Context, KvOp, SecretBytes};
use sv_types::{Outcome, SubjectKind};

pub(crate) const COLLECTION: &str = "withdrawals";
const PAGE: usize = 1000;

/// Whose open things end.
#[derive(Debug, Serialize, Deserialize)]
struct Due {
    kind: SubjectKind,
    subjects: Vec<String>,
}

impl Due {
    fn end(&self, app: &App) -> Result<(), Fail> {
        for subject in &self.subjects {
            people::role_taken(app, self.kind, subject)?;
        }
        Ok(())
    }
}

/// Runs a change that takes something away from these subjects and ends what they have open.
///
/// A change that is refused changed nothing. After any other error nobody knows how far it came, so the note stays.
pub fn taking<T>(
    app: &App,
    kind: SubjectKind,
    subjects: &[&str],
    change: impl FnOnce() -> Result<T, Fail>,
) -> Result<T, Fail> {
    let mut seen = app.withdrawals();
    // While this note is open, a lost one next to it hides it: then everything has to end once more.
    let handled = std::mem::take(&mut *seen);
    let due = Due {
        kind,
        subjects: subjects.iter().map(|s| (*s).to_owned()).collect(),
    };
    let value = serde_json::to_vec(&due).map_err(|_| Fail::internal())?;
    let key = sha256_hex(&value);
    let note = KvOp::Put {
        collection: COLLECTION.into(),
        key: key.clone(),
        value: SecretBytes::new(value),
        // Without an end the vault notices when the note is damaged or taken away.
        expires_at: None,
        expected: None,
    };
    write(app, note)?;
    let result = change();
    match &result {
        Err(f) if f.status.is_server_error() => {}
        _ => {
            write(app, gone(key))?;
            *seen = handled;
        }
    }
    result
}

fn gone(key: String) -> KvOp {
    KvOp::Delete {
        collection: COLLECTION.into(),
        key,
        expected: None,
    }
}

fn write(app: &App, op: KvOp) -> Result<(), Fail> {
    let ctx = Context::system("withdrawals");
    app.vault.kv_write(&ctx, vec![op], vec![])?;
    Ok(())
}

/// Ends what an earlier change left open. To be called first by everything that takes away a right, a link, a factor or
/// an account: the second try often finds nothing left to change.
pub fn settle(app: &App) -> Result<(), Fail> {
    let mut seen = app.withdrawals();
    let notes = match app.vault.kv_list(COLLECTION, None, PAGE) {
        Err(sv_core::Error::Integrity) => {
            let lost = lost(app)?;
            // Once for each. The entry stays until an owner has seen it and removes it.
            if !lost.is_subset(&seen) {
                everybody(app)?;
                *seen = lost;
            }
            return Ok(());
        }
        other => other?,
    };
    for item in notes {
        match serde_json::from_slice::<Due>(item.value.expose()) {
            Ok(due) => due.end(app)?,
            Err(_) => everybody(app)?,
        }
        write(app, gone(item.key))?;
    }
    Ok(())
}

/// The lost notes, and the lost rows that could have been one.
fn lost(app: &App) -> Result<BTreeSet<String>, Fail> {
    let all = app
        .vault
        .unproven_collection(&Context::system("withdrawals"))?;
    let mut ids: BTreeSet<String> = all
        .into_iter()
        .filter(|r| r.lost && (r.collection.is_empty() || r.collection == COLLECTION))
        .map(|r| r.id)
        .collect();
    if ids.is_empty() {
        // Damage that has no entry in the list. It counts as one, or everybody would be signed out every minute.
        ids.insert(String::new());
    }
    Ok(ids)
}

/// Ends what everybody has open, people and machines, because nobody can say whose it has to be.
pub fn everybody(app: &App) -> Result<(), Fail> {
    tracing::error!("a record about somebody who lost a right is damaged: all sessions end");
    // Reports of signing keys can be taken back only from people who are known. The rest does not need the list.
    match people::all(&app.vault) {
        Ok(known) => {
            let auth = app.auth()?;
            for k in known {
                if let Err(e) = auth.sign_in.withdraw(&k.id) {
                    tracing::warn!(
                        reason = e.audit_reason(),
                        "something of a person stays open"
                    );
                }
            }
        }
        Err(f) => tracing::warn!(code = f.code, "the list of the people is damaged"),
    }
    // Tickets and requests are in the memory of the sign-in services.
    app.renew_auth(&app.life());
    for table in [Table::Session, Table::LinkRequest] {
        restore::empty(&app.vault, &collection(table))?;
    }
    let event = AuditEvent::new("sessions.end_all", Outcome::Success);
    app.vault.record(
        &Context::system("withdrawals"),
        event.detail("reason", "lost_record"),
    )?;
    Ok(())
}

/// The same with the work of every minute, for a change that nobody tries again.
pub fn minute(app: &App) {
    if app.auth().is_ok()
        && let Err(f) = settle(app)
    {
        tracing::error!(
            code = f.code,
            "sessions of somebody who lost a right are still open"
        );
    }
}
