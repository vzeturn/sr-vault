//! Addresses after the "#". The server only has to serve one page.
use crate::pages::settings::TABS;
use crate::parts::{Part, has};
use crate::util::{dec, enc, query};
use sv_types::SystemRole;

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Route {
    Dashboard,
    Secrets {
        folder: String,
        id: Option<String>,
    },
    Approvals,
    Machines,
    Rotation,
    Audit,
    Access,
    Settings(String),
    System,
    /// True right after the first setup.
    Readiness(bool),
    /// Opened from the new address; carries the token of the change.
    NetworkConfirm(String),
    /// The server sends the browser here when SAML did not work.
    SignInFailed,
    /// The shares of a backup are given here, without a sign-in.
    Restore,
    /// No such page, or one of a part that this release does not have. The page does not tell which.
    Missing,
}

impl Route {
    /// Whether these roles have anything to see here. The server decides what may be done; this only says
    /// where a person is taken after a sign-in.
    pub fn open_to(&self, roles: &[SystemRole]) -> bool {
        use SystemRole::{Admin, Auditor, Owner};
        let one_of = |of: &[SystemRole]| roles.iter().any(|r| of.contains(r));
        match self {
            Route::Audit => one_of(&[Owner, Auditor]),
            Route::Access | Route::Machines => one_of(&[Owner, Admin, Auditor]),
            Route::Settings(_) | Route::System | Route::Readiness(_) | Route::NetworkConfirm(_) => {
                one_of(&[Owner, Admin])
            }
            _ => true,
        }
    }

    /// Whether the person who has just signed in stays on the page of the address. One folder or secret
    /// stays only for the person who had it open: who may read it is not known here.
    pub fn kept_for(&self, roles: &[SystemRole], same_person: bool) -> bool {
        let one =
            matches!(self, Route::Secrets { folder, id } if !folder.is_empty() || id.is_some());
        self.open_to(roles) && (same_person || !one)
    }

    pub fn parse(hash: &str) -> Route {
        Route::parse_with(hash, has)
    }

    /// `has` says which parts are there.
    pub fn parse_with(hash: &str, has: impl Fn(Option<Part>) -> bool) -> Route {
        let there = |tab: &str| TABS.iter().any(|(id, _, part)| *id == tab && has(*part));
        let r = match Route::known(hash) {
            Route::Settings(tab) if tab.is_empty() => TABS
                .iter()
                .find(|(_, _, part)| has(*part))
                .map_or(Route::Missing, |(id, ..)| Route::Settings((*id).into())),
            Route::Settings(tab) if !there(&tab) => Route::Missing,
            r => r,
        };
        if has(r.part()) { r } else { Route::Missing }
    }

    /// The part that a page belongs to. A tab of the settings has its part in the list of the tabs.
    pub fn part(&self) -> Option<Part> {
        match self {
            Route::Rotation => Some(Part::Rotation),
            Route::Readiness(_) => Some(Part::Readiness),
            Route::NetworkConfirm(_) => Some(Part::Network),
            Route::Restore => Some(Part::Restore),
            _ => None,
        }
    }

    fn known(hash: &str) -> Route {
        let path = hash.trim_start_matches('#').trim_start_matches('/');
        let (path, qs) = path.split_once('?').unwrap_or((path, ""));
        let param = |name: &str| {
            qs.split('&')
                .filter_map(|p| p.split_once('='))
                .find(|(k, _)| *k == name)
                .map(|(_, v)| dec(v))
                .unwrap_or_default()
        };
        let (head, rest) = path.split_once('/').unwrap_or((path, ""));
        let rest = dec(rest);
        match head {
            "secrets" => Route::Secrets {
                folder: param("folder"),
                id: (!rest.is_empty()).then_some(rest),
            },
            "approvals" => Route::Approvals,
            "machines" => Route::Machines,
            "rotation" => Route::Rotation,
            "audit" => Route::Audit,
            "access" => Route::Access,
            "settings" => Route::Settings(rest),
            "system" => Route::System,
            "readiness" => Route::Readiness(rest == "setup"),
            "network-confirm" => Route::NetworkConfirm(rest),
            "signin-failed" => Route::SignInFailed,
            "restore" if rest.is_empty() => Route::Restore,
            "" if rest.is_empty() => Route::Dashboard,
            _ => Route::Missing,
        }
    }

    pub fn href(&self) -> String {
        match self {
            Route::Dashboard => "#/".into(),
            Route::Secrets { folder, id } => {
                let id = id
                    .as_deref()
                    .map(|i| format!("/{}", enc(i)))
                    .unwrap_or_default();
                format!("#/secrets{id}{}", query(&[("folder", folder)]))
            }
            Route::Approvals => "#/approvals".into(),
            Route::Machines => "#/machines".into(),
            Route::Rotation => "#/rotation".into(),
            Route::Audit => "#/audit".into(),
            Route::Access => "#/access".into(),
            Route::Settings(tab) if tab.is_empty() => "#/settings".into(),
            Route::Settings(tab) => format!("#/settings/{}", enc(tab)),
            Route::System => "#/system".into(),
            Route::Readiness(first) => if *first {
                "#/readiness/setup"
            } else {
                "#/readiness"
            }
            .into(),
            Route::NetworkConfirm(token) => format!("#/network-confirm/{}", enc(token)),
            Route::SignInFailed => "#/signin-failed".into(),
            Route::Restore => crate::pages::restore::HREF.into(),
            Route::Missing => "#/not-found".into(),
        }
    }

    /// Two routes of the same screen keep the screen and its state.
    pub fn screen(&self) -> &'static str {
        match self {
            Route::Dashboard | Route::SignInFailed => "dashboard",
            Route::Secrets { .. } => "secrets",
            Route::Approvals => "approvals",
            Route::Machines => "machines",
            Route::Rotation => "rotation",
            Route::Audit => "audit",
            Route::Access => "access",
            Route::Settings(_) => "settings",
            Route::System => "system",
            Route::Readiness(_) => "readiness",
            Route::NetworkConfirm(_) => "network-confirm",
            Route::Restore => "restore",
            Route::Missing => "missing",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn there_and_back() {
        for r in [
            Route::Dashboard,
            Route::Secrets {
                folder: String::new(),
                id: None,
            },
            Route::Secrets {
                folder: "kế toán/a&b#c?d=e%".into(),
                id: Some("a/../b".into()),
            },
            Route::Approvals,
            Route::Machines,
            Route::Rotation,
            Route::Audit,
            Route::Access,
            Route::Settings("network".into()),
            Route::System,
            Route::Readiness(false),
            Route::Readiness(true),
            Route::NetworkConfirm("x/y+z".into()),
            Route::SignInFailed,
            Route::Restore,
            Route::Missing,
        ] {
            assert_eq!(Route::parse_with(&r.href(), |_| true), r, "{}", r.href());
        }
    }

    /// Case 60. The other half is in tests/calls.rs, with the real list of a release.
    #[test]
    fn a_page_of_a_part_that_is_off_is_not_there() {
        use crate::parts::{ALL, Part};
        let pages = [
            ("#/rotation", Part::Rotation),
            ("#/readiness", Part::Readiness),
            ("#/readiness/setup", Part::Readiness),
            ("#/network-confirm/abc", Part::Network),
            ("#/settings/microsoft", Part::Microsoft),
            ("#/settings/network", Part::Network),
            ("#/settings/ntp", Part::Clock),
            ("#/settings/firewall", Part::Firewall),
            ("#/settings/tls", Part::Certificate),
        ];
        for (page, part) in pages {
            let without = |p: Option<Part>| p != Some(part);
            assert_eq!(Route::parse_with(page, without), Route::Missing, "{page}");
            for other in ALL.into_iter().filter(|p| *p != part) {
                let without = |p: Option<Part>| p != Some(other);
                assert_ne!(Route::parse_with(page, without), Route::Missing, "{page}");
            }
        }
        // The first tab that is there opens, not one that is gone.
        let first = Route::parse_with("#/settings", |p| p.is_none());
        assert_eq!(first, Route::Settings("saml".into()));
    }

    /// Case 128.
    #[test]
    fn after_a_sign_in_a_person_stays_only_where_they_may_be() {
        use sv_types::SystemRole::{Admin, Auditor, Operator, Owner};
        let at = |hash: &str, role, same| Route::parse(hash).kept_for(&[role], same);
        for page in [
            "#/access",
            "#/machines",
            "#/audit",
            "#/system",
            "#/settings",
        ] {
            assert!(at(page, Owner, false), "{page}");
            assert!(!at(page, Operator, true), "{page}");
        }
        assert!(at("#/audit", Auditor, false) && !at("#/audit", Admin, true));
        assert!(at("#/access", Auditor, false) && !at("#/system", Auditor, true));
        for page in ["#/", "#/secrets", "#/approvals", "#/rotation", "#/restore"] {
            assert!(at(page, Operator, false), "{page}");
        }
        let one = Route::Secrets {
            folder: "ke-toan".into(),
            id: Some("s-1".into()),
        };
        assert!(one.kept_for(&[Operator], true));
        assert!(!one.kept_for(&[Owner], false));
    }

    #[test]
    fn anything_else_is_not_there() {
        for h in ["", "#", "#/"] {
            assert_eq!(Route::parse(h), Route::Dashboard, "{h}");
        }
        for h in [
            "#/nope",
            "#/settings/nope",
            "#/not-found",
            "#javascript:alert(1)",
            "#//evil.example",
            "#/%zz%",
        ] {
            assert_eq!(Route::parse(h), Route::Missing, "{h}");
        }
    }
}
