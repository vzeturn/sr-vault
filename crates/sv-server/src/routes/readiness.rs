//! What the environment allows (docs/readiness.md). The work is in [`crate::readiness`]; here are the calls
//! and the way from results to what the page shows. Nothing here saves a setting.
use super::settings::{CHANGE, READERS, SETTERS};
use super::{Access, NORMAL, Route};
use crate::dispatch::{Req, ok};
use crate::error::Fail;
use crate::readiness::{self, Ask, Current};
use crate::settings::{self as stored};
use crate::state::App;
use crate::{microsoft, settings::LDAP};
use axum::http::Method;
use axum::response::Response;
use std::collections::BTreeMap;
use std::sync::Arc;
use sv_core::AuditEvent;
use sv_readiness::checks::Caller;
use sv_readiness::{
    Area, BrowserReport, Check, CheckResult, Lang, Limits, Observation, Recommendation, Setting,
    Source, State, can_go_live, recommend, render, results,
};
use sv_types::{
    CheckState, LdapMode, LdapSettings, Outcome, Readiness, ReadinessApply, ReadinessArea,
    ReadinessDraft, ReadinessOrigin, ReadinessResult, ReadinessRun, ReadinessRunRequest,
    ReadinessRunState,
};

const APPLY: &str = "readiness.apply";
const BROWSER: &str = "readiness.browser";

pub static ROUTES: &[Route] = &[
    Route::get("/api/v1/readiness", READERS, |app, req| {
        ok(&report(app, lang(req))?)
    }),
    Route::post("/api/v1/readiness/run", SETTERS, readiness::RUN, start).json(NORMAL),
    Route::get("/api/v1/readiness/runs/{id}", READERS, |app, req| {
        let current = app
            .readiness
            .current()
            .filter(|c| c.run.id.to_string() == req.param("id"))
            .ok_or_else(Fail::not_found)?;
        ok(&shown_run(&current, lang(req)))
    }),
    Route::post("/api/v1/readiness/apply", SETTERS, APPLY, apply).json(NORMAL),
    Route::post("/api/v1/readiness/browser", SETTERS, BROWSER, browser).json(NORMAL),
];

fn lang(req: &Req) -> Lang {
    match req.header("accept-language") {
        Some(l) if l.starts_with("en") => Lang::En,
        _ => Lang::Vi,
    }
}

fn check_of(code: &str) -> Result<Check, Fail> {
    Check::ALL
        .iter()
        .copied()
        .find(|c| c.id() == code)
        .ok_or_else(Fail::invalid)
}

fn start(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let ask: ReadinessRunRequest = req.json()?;
    let checks = ask
        .checks
        .iter()
        .map(|c| check_of(c))
        .collect::<Result<Vec<_>, _>>()?;
    let current = readiness::launch(
        app,
        &Ask {
            by: Caller::Person {
                id: req.ctx.actor.id.clone(),
                roles: app.vault.roles(&req.ctx.actor)?.into_iter().collect(),
            },
            ctx: &req.ctx,
            checks: &checks,
            targets: Some(&ask.targets),
            without_microsoft: false,
        },
    )?;
    ok(&shown_run(&current, lang(req)))
}

fn shown_run(current: &Current, lang: Lang) -> ReadinessRun {
    let progress = current.run.progress();
    let end = current.end.get();
    // Only what was looked at: a check that did not run yet is no result of this run.
    let seen = results(
        &progress.observations,
        current.started_at,
        &Limits::default(),
    );
    ReadinessRun {
        id: current.run.id.to_string(),
        state: match end {
            None => ReadinessRunState::Running,
            Some((_, true)) => ReadinessRunState::Finished,
            Some((_, false)) => ReadinessRunState::Stopped,
        },
        started_at: current.started_at,
        finished_at: end.map(|(at, _)| *at),
        done: u32::try_from(progress.done).unwrap_or(u32::MAX),
        total: u32::try_from(progress.total).unwrap_or(u32::MAX),
        results: seen
            .iter()
            .filter(|r| r.from.is_some())
            .map(|r| shown(r, &[], lang))
            .collect(),
    }
}

fn state(state: State) -> CheckState {
    match state {
        State::Ok => CheckState::Ok,
        State::Warning => CheckState::Warning,
        State::Failed => CheckState::Failed,
        State::NotTested => CheckState::NotTested,
        State::NotNeeded => CheckState::NotNeeded,
    }
}

fn area(area: Area) -> ReadinessArea {
    match area {
        Area::Machine => ReadinessArea::Machine,
        Area::Network => ReadinessArea::Network,
        Area::Time => ReadinessArea::Time,
        Area::Microsoft => ReadinessArea::Microsoft,
        Area::Directory => ReadinessArea::Directory,
        Area::Certificate => ReadinessArea::Certificate,
        Area::LogTarget => ReadinessArea::LogTarget,
        Area::Backup => ReadinessArea::Backup,
        Area::Services => ReadinessArea::RotationServices,
        Area::People => ReadinessArea::People,
    }
}

fn shown(r: &CheckResult, cards: &[Recommendation], lang: Lang) -> ReadinessResult {
    let none = BTreeMap::new();
    let mut tested = render(&format!("check.{}", r.check.id()), lang, &none);
    if let Some(target) = &r.target {
        tested = format!("{tested} \u{2014} {target}");
    }
    let text = |key: &Option<sv_readiness::Key>| key.as_ref().map(|k| render(k, lang, &r.values));
    ReadinessResult {
        code: r.check.id().to_owned(),
        area: area(r.check.area()),
        origin: match r.from {
            Some(Source::Browser) => ReadinessOrigin::Browser,
            Some(Source::Installer) => ReadinessOrigin::Installer,
            _ => ReadinessOrigin::Vault,
        },
        reported_by: r.reporter.clone(),
        state: state(r.state),
        blocking: cards.iter().any(|c| {
            c.blocks
                && c.facts
                    .iter()
                    .any(|f| f.check == r.check && f.from == r.from && f.target == r.target)
        }),
        tested,
        message: render(&r.meaning, lang, &r.values),
        repair: text(&r.repair),
        command: text(&r.command),
        checked_at: r.at.unwrap_or(0),
        changed_at: None,
        before: None,
    }
}

/// Whether the settings are already what the card proposes.
struct Now {
    microsoft: bool,
    keys_by_vault: bool,
    auto_sign_in: bool,
    ldap: Option<LdapSettings>,
    auto_unseal: bool,
}

impl Now {
    fn read(app: &App) -> Result<Self, Fail> {
        let entra = microsoft::load(app)?;
        let mut ldap = stored::readable::<LdapSettings>(&app.vault, LDAP)?;
        if let Some(s) = &mut ldap {
            s.bind_password = None;
        }
        Ok(Self {
            microsoft: entra.enabled,
            keys_by_vault: entra.fetch_keys,
            auto_sign_in: stored::sso(&app.vault)?.auto_sign_in,
            ldap: ldap.filter(|s| s.mode != LdapMode::Off),
            auto_unseal: app.vault.status().auto_unseal,
        })
    }

    fn is(&self, setting: Setting) -> bool {
        match setting {
            Setting::MicrosoftFirstAutomatic => self.microsoft && self.auto_sign_in,
            Setting::MicrosoftOffered => self.microsoft && !self.auto_sign_in,
            Setting::DirectoryFirstMicrosoftHidden => !self.microsoft,
            Setting::KeysByVaultDirect | Setting::KeysByVaultProxy => self.keys_by_vault,
            Setting::KeysByAdministrators => self.microsoft && !self.keys_by_vault,
            Setting::DirectoryLdaps => self
                .ldap
                .as_ref()
                .is_some_and(|s| !s.start_tls && s.urls.iter().all(|u| u.starts_with("ldaps://"))),
            Setting::DirectoryStartTls => self.ldap.as_ref().is_some_and(|s| s.start_tls),
            Setting::AutomaticUnseal => self.auto_unseal,
            Setting::KeySharesAtStart => !self.auto_unseal,
            Setting::StaticAddress => false,
        }
    }
}

/// The other scheme for the same hosts, with the usual port.
fn urls(now: &Now, from: &str, to: &str) -> Option<String> {
    let s = now.ldap.as_ref()?;
    let all: Vec<String> = s
        .urls
        .iter()
        .map(|u| match u.strip_prefix(from) {
            Some(rest) => {
                let rest = rest.trim_end_matches('/');
                let host = rest
                    .strip_suffix(":389")
                    .or_else(|| rest.strip_suffix(":636"))
                    .unwrap_or(rest);
                format!("{to}{host}")
            }
            None => u.clone(),
        })
        .collect();
    Some(all.join(","))
}

/// The settings page and its fields for a proposal; None where no settings call can do it.
fn draft(setting: Setting, now: &Now) -> Option<ReadinessDraft> {
    let (path, mut fields): (&str, Vec<(&str, String)>) = match setting {
        Setting::MicrosoftFirstAutomatic => {
            ("/settings/sso", vec![("auto_sign_in", "true".into())])
        }
        Setting::MicrosoftOffered => ("/settings/sso", vec![("auto_sign_in", "false".into())]),
        Setting::DirectoryFirstMicrosoftHidden => {
            ("/settings/microsoft", vec![("enabled", "false".into())])
        }
        Setting::KeysByAdministrators => {
            ("/settings/microsoft", vec![("fetch_keys", "false".into())])
        }
        Setting::DirectoryLdaps => ("/settings/ldap", vec![("start_tls", "false".into())]),
        Setting::DirectoryStartTls => ("/settings/ldap", vec![("start_tls", "true".into())]),
        Setting::KeysByVaultDirect
        | Setting::KeysByVaultProxy
        | Setting::AutomaticUnseal
        | Setting::KeySharesAtStart
        | Setting::StaticAddress => return None,
    };
    let changed = match setting {
        Setting::DirectoryLdaps => urls(now, "ldap://", "ldaps://"),
        Setting::DirectoryStartTls => urls(now, "ldaps://", "ldap://"),
        _ => None,
    };
    if let Some(all) = changed {
        fields.push(("urls", all));
    }
    Some(ReadinessDraft {
        path: path.to_owned(),
        fields: fields.into_iter().map(|(k, v)| (k.to_owned(), v)).collect(),
    })
}

/// The name of a card: its rule, one per topic.
fn id(card: &Recommendation) -> String {
    card.id.to_string()
}

fn report(app: &Arc<App>, lang: Lang) -> Result<Readiness, Fail> {
    let all: Vec<Observation> = readiness::known(app)?;
    let (time, limits) = (app.now(), Limits::default());
    let cards = recommend(&all, time, &limits);
    let now = Now::read(app)?;
    let recommendations = cards
        .iter()
        .map(|c| sv_types::Recommendation {
            id: id(c),
            area: area(c.facts.first().map_or(Area::Machine, |f| f.check.area())),
            title: render(&c.title, lang, &c.values),
            reason: render(&c.reason, lang, &c.values),
            facts: c.facts.iter().map(|f| f.check.id().to_owned()).collect(),
            consequence: c.otherwise.as_ref().map(|k| render(k, lang, &c.values)),
            in_use: c.setting.is_some_and(|s| now.is(s)),
            can_apply: c.setting.is_some_and(|s| draft(s, &now).is_some()),
        })
        .collect();
    Ok(Readiness {
        results: results(&all, time, &limits)
            .iter()
            .map(|r| shown(r, &cards, lang))
            .collect(),
        recommendations,
        may_go_live: can_go_live(&all, time, &limits),
        run: app
            .readiness
            .current()
            .filter(|c| c.end.get().is_none())
            .map(|c| c.run.id.to_string()),
        entered: readiness::entered(app)?,
    })
}

/// Fills in the settings of a proposal. The caller needs the right of the call that would save them, and
/// that call keeps all its own checks, among them the second factor and the approvals.
fn apply(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let ask: ReadinessApply = req.json()?;
    let all = readiness::known(app)?;
    let setting = recommend(&all, app.now(), &Limits::default())
        .iter()
        .find(|c| id(c) == ask.recommendation)
        .and_then(|c| c.setting)
        .ok_or_else(Fail::invalid)?;
    let draft = draft(setting, &Now::read(app)?).ok_or_else(Fail::invalid)?;
    let path = format!("/api/v1{}", draft.path);
    let roles = super::all()
        .find(|r| r.method == Method::PUT && r.path == path)
        .and_then(|r| match r.access {
            Access::Roles(roles) => Some(roles),
            _ => None,
        })
        .ok_or_else(Fail::internal)?;
    app.vault.authorize(&req.ctx, roles, CHANGE)?;
    app.vault.record(
        &req.ctx,
        AuditEvent::new(APPLY, Outcome::Success)
            .detail("recommendation", &ask.recommendation)
            .detail("path", &draft.path),
    )?;
    ok(&draft)
}

/// What the browser of an administrator saw. It speaks for its own network only and never for the vault.
fn browser(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let sent: sv_types::BrowserReport = req.json()?;
    let mut answers = BrowserReport::default();
    for r in &sent.results {
        let answer = match r.state {
            CheckState::Ok => Some(true),
            CheckState::Failed | CheckState::Warning => Some(false),
            CheckState::NotTested | CheckState::NotNeeded => None,
        };
        match check_of(&r.code)? {
            Check::MsSignInPage => answers.sign_in_page = answer,
            Check::MsTenant => answers.tenant = answer,
            Check::MsKeys => {
                answers.keys = answer.and_then(|ok| {
                    if ok {
                        r.measured.and_then(|n| u32::try_from(n).ok())
                    } else {
                        Some(0)
                    }
                });
            }
            Check::MsClock => answers.clock_offset_ms = answer.and(r.measured),
            Check::CertBrowser => answers.certificate_trusted = answer,
            // Everything else is for the vault to find out itself.
            _ => return Err(Fail::invalid()),
        }
    }
    let seen = answers.observations(&req.ctx.actor.id, app.now());
    app.vault
        .record(&req.ctx, AuditEvent::new(BROWSER, Outcome::Success))?;
    readiness::keep(app, &seen, &readiness::stamps(app)?, true)?;
    ok(&report(app, lang(req))?)
}
