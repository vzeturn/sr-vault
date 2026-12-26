//! The page of the vault that a person asked for before the way through the identity provider. The path is checked, bound to
//! the state of that one sign-in and kept in memory only: without it the person lands on the first page.
use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};
use sv_auth::crypto::sha256_hex;

/// As long as the identity provider may take, see `REQUEST_TTL_MS` of `sv-auth`.
const KEEP_MS: i64 = 600_000;
/// Starting a sign-in needs no session, so the places are limited. A full table loses paths, never sign-ins.
const MAX: usize = 10_000;
const LONGEST: usize = 512;
pub const HOME: &str = "/";

/// True for a path on this server that a browser cannot read as another address: one slash at the start, then only
/// characters that need no interpretation. Our interface for programs is no page.
#[must_use]
pub fn is_own_page(path: &str) -> bool {
    let allowed = |c: u8| c.is_ascii_alphanumeric() || b"/-_.~%?=&:+,@!*".contains(&c);
    let page = path.split('?').next().unwrap_or_default();
    path.len() <= LONGEST
        && path.starts_with('/')
        && !page.contains("//")
        && !page.split('/').any(|part| part == "." || part == "..")
        && !page.contains('%')
        && !page.to_ascii_lowercase().starts_with("/api")
        && path.bytes().all(allowed)
}

/// Paths by the hash of the state that comes back from the identity provider.
#[derive(Default)]
pub struct Returns(Mutex<HashMap<String, (String, i64)>>);

impl Returns {
    /// Anything that is not a page of ours is dropped. The sign-in goes on without it.
    pub fn keep(&self, state: &str, path: Option<String>, now: i64) {
        let Some(path) = path.filter(|p| p != HOME && is_own_page(p)) else {
            return;
        };
        let mut m = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if m.len() >= MAX {
            m.retain(|_, (_, at)| now - *at < KEEP_MS);
        }
        if m.len() < MAX {
            m.insert(sha256_hex(state.as_bytes()), (path, now));
        }
    }
    /// The page for this state, once.
    #[must_use]
    pub fn take(&self, state: &str, now: i64) -> String {
        let mut m = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        m.remove(&sha256_hex(state.as_bytes()))
            .filter(|(_, at)| (0..KEEP_MS).contains(&(now - at)))
            .map_or_else(|| HOME.to_owned(), |(path, _)| path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_pages_of_this_server() {
        for good in [
            "/",
            "/secrets",
            "/secrets/0193-ab?tab=use&folder=erp%2Fdb",
            "/signin?manual=1",
        ] {
            assert!(is_own_page(good), "{good}");
        }
        for bad in [
            "",
            "secrets",
            "//evil.example",
            "///evil.example",
            "/\\evil.example",
            "\\\\evil.example",
            "/\t/evil.example",
            "/\n/evil.example",
            "https://evil.example",
            "https:evil.example",
            "javascript:alert(1)",
            "/%2f%2fevil.example",
            "/%5cevil.example",
            "/a//evil.example",
            "/.//evil.example",
            "/a/../..//evil.example",
            "/../x",
            "/a\r\nSet-Cookie: x=y",
            "/ a",
            "/ä",
            "/a#b",
            "/<script>",
            "/api/v1/auth/logout",
            "/API/v1/auth/saml/start",
            &format!("/{}", "a".repeat(LONGEST)),
        ] {
            assert!(!is_own_page(bad), "{bad}");
        }
    }

    #[test]
    fn a_path_belongs_to_one_state_and_one_use() {
        let r = Returns::default();
        r.keep("a", Some("/secrets".into()), 0);
        r.keep("b", Some("//evil.example".into()), 0);
        assert_eq!(r.take("b", 1), "/");
        assert_eq!(r.take("c", 1), "/");
        assert_eq!(r.take("a", 1), "/secrets");
        assert_eq!(r.take("a", 1), "/");
        r.keep("old", Some("/secrets".into()), 0);
        assert_eq!(r.take("old", KEEP_MS), "/");
    }

    #[test]
    fn a_full_table_only_loses_paths() {
        let r = Returns::default();
        for n in 0..MAX + 100 {
            r.keep(&n.to_string(), Some("/secrets".into()), 0);
        }
        let len = || r.0.lock().unwrap_or_else(PoisonError::into_inner).len();
        assert_eq!(len(), MAX);
        r.keep("later", Some("/audit".into()), KEEP_MS);
        assert_eq!((r.take("later", KEEP_MS), len()), ("/audit".into(), 0));
    }
}
