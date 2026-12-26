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

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use std::sync::Arc;
    use sv_auth::Principal;
    use sv_auth::clock::ManualClock;
    use sv_auth::session::SessionPolicy;
    use sv_auth::store::{MemoryStore, Store, Table};
    use sv_types::AuthMethod;

    /// G4.
    #[test]
    fn a_session_without_its_record_is_closed() {
        let store = Arc::new(MemoryStore::default());
        let clock = Arc::new(ManualClock::new(1_800_000_000_000));
        let sessions = Sessions::new(store.clone(), clock, SessionPolicy::default());
        let open = |id: &str| {
            let who = Principal::new(
                id.into(),
                AuthMethod::Ldap,
                id.into(),
                id.into(),
                Vec::new(),
            );
            sessions.open_browser(who, false).unwrap()
        };
        let (kept, lost) = (open("ldap:a"), open("ldap:b"));
        assert_eq!(store.count(Table::Session).unwrap(), 2);
        assert_eq!(or_closed(&sessions, kept.token.expose(), || Ok(7)), Ok(7));
        let no_record = or_closed(&sessions, lost.token.expose(), || {
            Err::<(), _>(Fail::internal())
        });
        assert_eq!(no_record, Err(Fail::internal()));
        assert!(sessions.check(kept.token.expose(), false).is_ok());
        assert!(sessions.check(lost.token.expose(), false).is_err());
        assert_eq!(store.count(Table::Session).unwrap(), 1);
    }
}
