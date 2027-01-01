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
    /// How an application reads a secret safely.
    Developers,
    Machines,
    Rotation,
    Audit,
    Access,
    Settings(String),
    System,
    /// What a new vault still needs, with the name of the step.
    Start(String),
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
    /// Whether these roles have anything to see here. The server decides what may be done; this only says what
    /// the menu offers and where a person is taken after a sign-in.
    pub fn open_to(&self, roles: &[SystemRole]) -> bool {
        use SystemRole::{Admin, Auditor, Owner};
        let one_of = |of: &[SystemRole]| roles.iter().any(|r| of.contains(r));
        match self {
            Route::Audit => one_of(&[Owner, Auditor]),
            Route::Start(_) => one_of(&[Owner]),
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
            Route::Developers => Some(Part::Samples),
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
            "developers" => Route::Developers,
            "machines" => Route::Machines,
            "rotation" => Route::Rotation,
            "audit" => Route::Audit,
            "access" => Route::Access,
            "settings" => Route::Settings(rest),
            "system" => Route::System,
            "start" => Route::Start(rest),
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
            Route::Developers => "#/developers".into(),
            Route::Machines => "#/machines".into(),
            Route::Rotation => "#/rotation".into(),
            Route::Audit => "#/audit".into(),
            Route::Access => "#/access".into(),
            Route::Settings(tab) if tab.is_empty() => "#/settings".into(),
            Route::Settings(tab) => format!("#/settings/{}", enc(tab)),
            Route::System => "#/system".into(),
            Route::Start(step) if step.is_empty() => "#/start".into(),
            Route::Start(step) => format!("#/start/{}", enc(step)),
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
            Route::Developers => "developers",
            Route::Machines => "machines",
            Route::Rotation => "rotation",
            Route::Audit => "audit",
            Route::Access => "access",
            Route::Settings(_) => "settings",
            Route::System => "system",
            Route::Start(_) => "start",
            Route::Readiness(_) => "readiness",
            Route::NetworkConfirm(_) => "network-confirm",
            Route::Restore => "restore",
            Route::Missing => "missing",
        }
    }
}
