//! A session that a sign-in just made is worth nothing until its audit record is on the disk. Whoever opens one, or
//! raises one, passes the rest of the work through here: when that fails, the session ends.
use crate::error::Fail;
use sv_auth::session::Sessions;

pub fn close(sessions: &Sessions, token: &str) {
    if let Err(e) = sessions.close(token) {
        tracing::error!(reason = e.audit_reason(), "a session could not be closed");
    }
}

/// Runs the steps after a session was opened or raised, the audit record among them. The session stays only when they
/// all worked.
pub fn or_closed<T>(
    sessions: &Sessions,
    token: &str,
    rest: impl FnOnce() -> Result<T, Fail>,
) -> Result<T, Fail> {
    let done = rest();
    if done.is_err() {
        close(sessions, token);
    }
    done
}
