//! Addresses after the "#". The server only has to serve one page.
use crate::util::{dec, enc, query};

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
}

impl Route {
    pub fn parse(hash: &str) -> Route {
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
            "settings" => Route::Settings(if rest.is_empty() {
                "microsoft".into()
            } else {
                rest
            }),
            "system" => Route::System,
            "readiness" => Route::Readiness(rest == "setup"),
            "network-confirm" => Route::NetworkConfirm(rest),
            "signin-failed" => Route::SignInFailed,
            _ => Route::Dashboard,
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
        ] {
            assert_eq!(Route::parse(&r.href()), r, "{}", r.href());
        }
    }

    #[test]
    fn anything_else_is_the_dashboard() {
        for h in [
            "",
            "#",
            "#/",
            "#/nope",
            "#javascript:alert(1)",
            "#//evil.example",
            "#/%zz%",
        ] {
            assert_eq!(Route::parse(h), Route::Dashboard, "{h}");
        }
    }
}
