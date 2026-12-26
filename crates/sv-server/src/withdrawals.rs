//! What somebody began with a right ends when the right is taken away: tickets, sessions, reports of signing keys and
//! links that wait. The second factor stays.
//!
//! The change and the end of the sessions are two writes. Between them the storage can fail or the server can stop, and a
//! second try finds nothing left to change. So a note is written first and removed last: what a note names is ended
//! before the next change of this kind and with the work of every minute.
use crate::error::Fail;
use crate::people;
use crate::state::App;
use serde::{Deserialize, Serialize};
use sv_auth::crypto::sha256_hex;
use sv_core::{Context, KvOp, SecretBytes};
use sv_types::SubjectKind;

const COLLECTION: &str = "withdrawals";
const PAGE: usize = 1000;
/// Longer than anything that a note is about: a session lives 24 hours at most, a link waits for 3 days.
const KEEP_MS: i64 = 7 * 24 * 3_600_000;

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
    let _one = app.withdrawals();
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
        expires_at: Some(app.now() + KEEP_MS),
        expected: None,
    };
    write(app, note)?;
    let result = change();
    match &result {
        Err(f) if f.status.is_server_error() => {}
        _ => write(app, gone(key))?,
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
    let _one = app.withdrawals();
    for item in app.vault.kv_list(COLLECTION, None, PAGE)? {
        let due: Due = serde_json::from_slice(item.value.expose()).map_err(|_| Fail::internal())?;
        due.end(app)?;
        write(app, gone(item.key))?;
    }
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
