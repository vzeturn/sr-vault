//! "Readiness": what the environment allows, what follows from it, and what is still open (docs/readiness.md).
use super::settings::TABS;
use crate::api;
use crate::entra::check_address;
use crate::i18n::{L, fill, t, tx};
use crate::icons::{Icon, icon};
use crate::route::Route;
use crate::shell::admin_only;
use crate::state::app;
use crate::ui::{
    Fetch, Job, Load, blank, button, dialog, fetch, icon_text, notice, page_head, show, submit,
    tag, when,
};
use crate::{browser, k, t};
use leptos::prelude::*;
use leptos::task::spawn_local;
use std::collections::BTreeSet;
use sv_types::*;

const AREAS: [(ReadinessArea, L); 10] = [
    (ReadinessArea::Machine, |x| x.ready.a_machine),
    (ReadinessArea::Network, |x| x.ready.a_network),
    (ReadinessArea::Time, |x| x.ready.a_time),
    (ReadinessArea::Certificate, |x| x.ready.a_certificate),
    (ReadinessArea::Directory, |x| x.ready.a_directory),
    (ReadinessArea::Microsoft, |x| x.ready.a_microsoft),
    (ReadinessArea::People, |x| x.ready.a_people),
    (ReadinessArea::LogTarget, |x| x.ready.a_log),
    (ReadinessArea::Backup, |x| x.ready.a_backup),
    (ReadinessArea::RotationServices, |x| x.ready.a_rotation),
];
fn area(a: ReadinessArea) -> L {
    AREAS
        .iter()
        .find(|(x, _)| *x == a)
        .map_or(k!(ready.title), |(_, l)| *l)
}

pub fn state_class(s: CheckState) -> &'static str {
    match s {
        CheckState::Ok => "result passed",
        CheckState::Warning => "result warning",
        CheckState::Failed => "result failed",
        CheckState::NotTested => "result untested",
        CheckState::NotNeeded => "result unneeded",
    }
}
fn state_word(s: CheckState) -> L {
    match s {
        CheckState::Ok => k!(ready.s_ok),
        CheckState::Warning => k!(ready.s_warning),
        CheckState::Failed => k!(ready.s_failed),
        CheckState::NotTested => k!(ready.s_not_tested),
        CheckState::NotNeeded => k!(ready.s_not_needed),
    }
}
/// Every state has a sign, a word and a frame of its own; the colour only helps.
pub fn state_tag(s: CheckState) -> impl IntoView {
    let i = match s {
        CheckState::Ok => Icon::Check,
        CheckState::Warning => Icon::Alert,
        CheckState::Failed => Icon::Close,
        CheckState::NotTested => Icon::Question,
        CheckState::NotNeeded => Icon::Minus,
    };
    view! { <span class="state">{icon(i)}<span>{t(state_word(s))}</span></span> }
}

/// Something has to be done about it. What blocks and was never tested counts too.
fn is_open(r: &ReadinessResult) -> bool {
    match r.state {
        CheckState::Ok | CheckState::NotNeeded => false,
        CheckState::Warning | CheckState::Failed => true,
        CheckState::NotTested => r.blocking,
    }
}
fn blocks(r: &ReadinessResult) -> bool {
    r.blocking && !matches!(r.state, CheckState::Ok | CheckState::NotNeeded)
}

/// "host:port" of the addresses that an administrator entered in the settings.
fn targets(
    ldap: Option<&LdapSettings>,
    ntp: Option<&NtpSettings>,
    log: Option<&SyslogSettings>,
) -> Vec<String> {
    let mut out = BTreeSet::new();
    for url in ldap.iter().flat_map(|l| &l.urls) {
        let (host, port) = match (url.strip_prefix("ldaps://"), url.strip_prefix("ldap://")) {
            (Some(h), _) => (h, 636),
            (_, Some(h)) => (h, 389),
            _ => continue,
        };
        let host = host.split('/').next().unwrap_or_default();
        let has_port = host.rsplit_once(':').is_some_and(|(h, p)| {
            p.parse::<u16>().is_ok() && (!h.contains(':') || h.ends_with(']'))
        });
        out.insert(if has_port {
            host.to_owned()
        } else {
            format!("{host}:{port}")
        });
    }
    out.extend(
        ntp.iter()
            .flat_map(|n| &n.servers)
            .map(|s| format!("{s}:123")),
    );
    if let Some(l) = log.filter(|l| l.enabled && !l.host.is_empty()) {
        out.insert(format!("{}:{}", l.host, l.port));
    }
    out.into_iter().collect()
}

/// The tab that shows the settings of a recommendation.
fn tab_of(path: &str) -> Option<&'static str> {
    let name = path.strip_prefix("/settings/")?;
    let name = if name == "sso" { "microsoft" } else { name };
    // These two have forms of their own that cannot be filled in from outside.
    TABS.iter()
        .map(|(id, ..)| *id)
        .find(|id| *id == name && !matches!(name, "network" | "tls" | "branding"))
}

#[derive(Clone, Copy)]
struct View {
    data: Fetch<Readiness>,
    run: RwSignal<Option<ReadinessRun>>,
    /// The address list before a full run.
    asking: RwSignal<bool>,
    job: Job,
}

pub fn page() -> impl IntoView {
    admin_only(|| {
        let p = View {
            data: fetch::<Readiness>(|| "/readiness".into()),
            run: RwSignal::new(None),
            asking: RwSignal::new(false),
            job: Job::new(),
        };
        // A run that somebody else started, or that was under way before a reload.
        Effect::new(move |_| {
            let id = p.data.data.with(|d| match d {
                Load::Ready(r) => r.run.clone(),
                _ => None,
            });
            if let Some(id) = id
                && p.run.with_untracked(Option::is_none)
            {
                p.follow(id);
            }
        });
        let first = Memo::new(|_| app().route.with(|r| *r == Route::Readiness(true)));
        view! {
            {page_head(k!(ready.title), k!(ready.lead), view! {
                {icon_text("btn", Icon::Download, k!(ready.report), move || p.download())}
                <button type="button" class="btn primary" disabled=move || p.busy() on:click=move |_| p.asking.set(true)>
                    {t!(ready.run_all)}
                </button>
            })}
            {move || first.get().then(|| view! {
                <section class="first">
                    <h2>{t!(ready.setup_title)}</h2>
                    <p>{t!(ready.setup_text)}</p>
                    <a href="#/">{t!(ready.setup_skip)}</a>
                </section>
            })}
            {move || p.run.get().map(progress)}
            {p.job.error_line()}
            {show(p.data, move |r| p.content(r))}
            {move || p.asking.get().then(|| p.ask())}
        }
    })
}

fn progress(r: ReadinessRun) -> impl IntoView {
    let text = fill(
        tx().ready.running,
        &[
            ("done", &r.done.to_string()),
            ("total", &r.total.to_string()),
        ],
    );
    view! {
        <div class="progress" role="status">
            <p>{text}</p>
            <progress max=r.total.max(1) value=r.done aria-hidden="true"></progress>
        </div>
    }
}

impl View {
    fn busy(self) -> bool {
        self.job.busy.get() || self.run.with(Option::is_some)
    }

    fn start(self, checks: Vec<String>, targets: Vec<String>) {
        self.job.run(
            move || {
                let body = ReadinessRunRequest {
                    checks: checks.clone(),
                    targets: targets.clone(),
                };
                async move {
                    match api::post::<_, ReadinessRun>("/readiness/run", &body).await {
                        Err(e) if e.is("conflict") => Ok(None),
                        other => other.map(Some),
                    }
                }
            },
            move |r| match r {
                Some(r) => {
                    let id = r.id.clone();
                    self.run.set(Some(r));
                    self.follow(id);
                }
                None => {
                    app().say(false, k!(ready.ran_other));
                    self.data.reload();
                }
            },
        );
    }

    /// Until the run ends or the page is left.
    fn follow(self, id: Id) {
        spawn_local(async move {
            let mut lost = 0;
            loop {
                browser::pause(700).await;
                match api::get::<ReadinessRun>(&format!(
                    "/readiness/runs/{}",
                    crate::util::enc(&id)
                ))
                .await
                {
                    Ok(r) if r.state == ReadinessRunState::Running => {
                        lost = 0;
                        if self.run.try_set(Some(r)).is_some() {
                            return;
                        }
                    }
                    Ok(_) => {
                        if self.run.try_set(None).is_none() {
                            app().say(true, k!(ready.ran));
                            self.data.reload();
                        }
                        return;
                    }
                    Err(_) if lost < 5 => {
                        if self.run.is_disposed() {
                            return;
                        }
                        lost += 1;
                    }
                    Err(_) => {
                        if self.run.try_set(None).is_none() {
                            app().say(false, k!(ready.run_lost));
                        }
                        return;
                    }
                }
            }
        });
    }

    fn download(self) {
        let Some(r) = self.data.ready() else {
            return;
        };
        let now = app().now();
        let text = report(&r, now);
        let day = crate::util::utc_parts(now);
        let name = format!("readiness-{:04}{:02}{:02}.txt", day[0], day[1], day[2]);
        if !browser::save(&name, text.as_bytes()) {
            app().say(false, k!(err_other));
        }
    }

    fn content(self, r: Readiness) -> impl IntoView {
        let open = r.results.iter().filter(|x| blocks(x)).count();
        let only = RwSignal::new(false);
        let results = StoredValue::new(r.results);
        let never = results.with_value(Vec::is_empty);
        view! {
            {(!never).then(|| if r.may_go_live {
                notice("good", t!(ready.may_live)).into_any()
            } else {
                notice("warn", move || fill(tx().ready.may_not, &[("n", &open.to_string())])).into_any()
            })}
            <section class="advice">
                <h2>{t!(ready.recommended)}</h2>
                {if r.recommendations.is_empty() {
                    view! { <p class="quiet">{t!(ready.recommended_none)}</p> }.into_any()
                } else {
                    view! { <ul class="cards">{r.recommendations.into_iter().map(card).collect_view()}</ul> }.into_any()
                }}
            </section>
            <section class="from-here">
                <p>{t!(ready.browser_text)}</p>
                <a class="btn" href=check_address("/readiness", false)>{t!(ready.browser_run)}</a>
            </section>
            {if never {
                blank(Icon::Pulse, k!(ready.none), k!(ready.none_text), ()).into_any()
            } else {
                view! {
                    <label class="pill"><input type="checkbox" bind:checked=only /><span>{t!(ready.only_open)}</span></label>
                    {move || {
                        let only = only.get();
                        let mut shown = 0;
                        let parts = AREAS.into_iter().filter_map(|(a, name)| {
                            let list: Vec<_> = results.with_value(|l| {
                                l.iter().filter(|x| x.area == a && (!only || is_open(x))).cloned().collect()
                            });
                            shown += list.len();
                            (!list.is_empty()).then(|| view! {
                                <section class="area">
                                    <h2>{t(name)}</h2>
                                    <ul class="results">{list.into_iter().map(|x| self.line(x)).collect_view()}</ul>
                                </section>
                            })
                        }).collect_view();
                        if shown == 0 {
                            view! { <p class="all-good">{icon(Icon::Check)}{t!(ready.all_fine)}</p> }.into_any()
                        } else {
                            parts.into_any()
                        }
                    }}
                }
                .into_any()
            }}
        }
    }

    fn line(self, r: ReadinessResult) -> impl IntoView {
        let origin = {
            let (from, by) = (r.origin, r.reported_by.clone().unwrap_or_default());
            move || match from {
                ReadinessOrigin::Vault => tx().ready.from_vault.to_owned(),
                ReadinessOrigin::Installer => tx().ready.from_installer.to_owned(),
                ReadinessOrigin::Browser => fill(tx().ready.from_browser, &[("name", &by)]),
            }
        };
        let (code, about) = (r.code.clone(), r.tested.clone());
        let name = r.tested.clone();
        let again = match r.origin {
            ReadinessOrigin::Vault => Some(
                view! {
                    <button type="button" class="btn small" disabled=move || self.busy()
                        aria-label=move || fill(tx().ready.again_of, &[("name", &name)])
                        on:click=move |_| self.again(code.clone(), about.clone())>{t!(ready.again)}</button>
                }
                .into_any(),
            ),
            ReadinessOrigin::Browser => Some(
                view! {
                    <a class="btn small" href=check_address("/readiness", false)
                        aria-label=move || fill(tx().ready.again_of, &[("name", &name)])>{t!(ready.again)}</a>
                }
                .into_any(),
            ),
            ReadinessOrigin::Installer => None,
        };
        let help = r.repair.is_some() || r.command.is_some();
        view! {
            <li class=state_class(r.state)>
                {state_tag(r.state)}
                <div>
                    <b class="breaks">{r.tested}</b>
                    {blocks_tag(r.blocking && !matches!(r.state, CheckState::Ok | CheckState::NotNeeded))}
                    <p>{r.message}</p>
                    <p class="quiet">
                        {origin}", "{t!(ready.checked)}" "{when(r.checked_at)}
                        {r.changed_at.zip(r.before).map(|(at, before)| view! {
                            ". "{move || fill(tx().ready.changed, &[("before", state_word(before)(tx()))])}" "{when(at)}
                        })}
                    </p>
                    {help.then(|| view! {
                        <details open=r.state == CheckState::Failed>
                            <summary>{t!(ready.repair)}</summary>
                            {r.repair.map(|x| view! { <p>{x}</p> })}
                            {r.command.map(|c| crate::ui::code_block(Signal::derive(move || c.clone()), false))}
                        </details>
                    })}
                </div>
                {again}
            </li>
        }
    }

    /// One point again. Only addresses that its line shows are allowed.
    fn again(self, code: String, about: String) {
        spawn_local(async move {
            let targets = entered()
                .await
                .into_iter()
                .filter(|t| {
                    about.contains(t.as_str())
                        || t.rsplit_once(':').is_some_and(|(h, _)| about.contains(h))
                })
                .collect();
            if !self.run.is_disposed() {
                self.start(vec![code], targets);
            }
        });
    }

    fn ask(self) -> impl IntoView {
        let list = RwSignal::new(None::<Vec<(String, bool)>>);
        spawn_local(async move {
            let found = entered().await.into_iter().map(|t| (t, true)).collect();
            list.try_set(Some(found));
        });
        let close = Callback::new(move |()| self.asking.set(false));
        let send = move |e: leptos::ev::SubmitEvent| {
            e.prevent_default();
            let Some(l) = list.get_untracked() else {
                return;
            };
            self.asking.set(false);
            self.start(
                vec![],
                l.into_iter()
                    .filter(|(_, on)| *on)
                    .map(|(t, _)| t)
                    .collect(),
            );
        };
        dialog(
            k!(ready.run_title),
            "narrow",
            close,
            view! {
                <form on:submit=send>
                    {move || match list.get() {
                        None => crate::ui::skeleton().into_any(),
                        Some(l) if l.is_empty() => view! { <p>{t!(ready.run_no_targets)}</p> }.into_any(),
                        Some(l) => view! {
                            <p>{t!(ready.run_text)}</p>
                            <fieldset class="targets"><legend class="sr-only">{t!(ready.run_title)}</legend>
                                {l.into_iter().enumerate().map(|(i, (name, on))| view! {
                                    <label class="pill"><input type="checkbox" checked=on on:change=move |e| {
                                        let on = event_target_checked(&e);
                                        list.update_untracked(|l| if let Some(x) = l.as_mut().and_then(|l| l.get_mut(i)) { x.1 = on });
                                    } /><span class="mono breaks">{name}</span></label>
                                }).collect_view()}
                            </fieldset>
                        }.into_any(),
                    }}
                    <footer>
                        {button("btn", k!(cancel), move || close.run(()))}
                        {submit("btn primary", k!(ready.run_go), self.job)}
                    </footer>
                </form>
            },
        )
    }
}

fn blocks_tag(on: bool) -> impl IntoView {
    on.then(|| view! { " "{tag("ink", k!(ready.blocking))} })
}

async fn entered() -> Vec<String> {
    let ldap = api::get::<LdapSettings>("/settings/ldap").await.ok();
    let ntp = api::get::<NtpSettings>("/settings/ntp").await.ok();
    let log = api::get::<SyslogSettings>("/settings/syslog").await.ok();
    targets(ldap.as_ref(), ntp.as_ref(), log.as_ref())
}

fn card(r: Recommendation) -> impl IntoView {
    let job = Job::new();
    let id = StoredValue::new(r.id);
    let use_it = move || {
        job.run(
            move || {
                let body = ReadinessApply {
                    recommendation: id.get_value(),
                };
                async move { api::post::<_, ReadinessDraft>("/readiness/apply", &body).await }
            },
            |d| match tab_of(&d.path) {
                Some(tab) => {
                    app().draft.set(Some(d));
                    browser::go(&Route::Settings(tab.into()).href());
                }
                None => app().say(false, k!(ready.draft_bad)),
            },
        );
    };
    view! {
        <li class=if r.in_use { "card used" } else { "card" }>
            <p class="quiet">{t(area(r.area))}</p>
            <h3>{r.title}</h3>
            <dl>
                <dt>{t!(ready.reason)}</dt><dd>{r.reason}</dd>
                {r.consequence.map(|c| view! { <dt>{t!(ready.otherwise)}</dt><dd>{c}</dd> })}
            </dl>
            {job.error_line()}
            <div class="card-end">
                {if r.in_use {
                    view! { <span class="state">{icon(Icon::Check)}<span>{t!(ready.in_use)}</span></span> }.into_any()
                } else if r.can_apply {
                    view! { <button type="button" class="btn" disabled=move || job.busy.get() on:click=move |_| use_it()>{t!(ready.use_it)}</button> }.into_any()
                } else {
                    view! { <span class="quiet">{t!(ready.by_hand)}</span> }.into_any()
                }}
            </div>
        </li>
    }
}

/// For the overview: one line, and only when something needs action.
pub fn overview_line() -> impl IntoView {
    let data = app()
        .is_admin_now()
        .then(|| fetch::<Readiness>(|| "/readiness".into()));
    move || {
        let open = data?.ready()?.results.iter().filter(|r| is_open(r)).count();
        (open > 0).then(|| {
            notice("warn", view! {
                {move || fill(tx().ready.dash, &[("n", &open.to_string())])}". "<a href="#/readiness">{t!(look)}</a>
            })
        })
    }
}

/// The page as text, for a file. It has what the page has; the vault puts no secret into a result.
fn report(r: &Readiness, now: i64) -> String {
    let (x, lang) = (tx_now(), app().lang.get_untracked());
    let at = |ms| crate::util::date_time(ms, lang);
    let open = r.results.iter().filter(|r| blocks(r)).count().to_string();
    let live = if r.may_go_live {
        x.ready.may_live.to_owned()
    } else {
        fill(x.ready.may_not, &[("n", &open)])
    };
    let mut out = format!("{}\r\n{}\r\n{live}\r\n", x.ready.title, at(now));
    for (a, name) in AREAS {
        let mut head = false;
        for i in r.results.iter().filter(|i| i.area == a) {
            if !head {
                head = true;
                out.push_str(&format!("\r\n{}\r\n", name(x)));
            }
            let from = match i.origin {
                ReadinessOrigin::Vault => x.ready.from_vault.to_owned(),
                ReadinessOrigin::Installer => x.ready.from_installer.to_owned(),
                ReadinessOrigin::Browser => fill(
                    x.ready.from_browser,
                    &[("name", i.reported_by.as_deref().unwrap_or_default())],
                ),
            };
            let word = state_word(i.state)(x);
            out.push_str(&format!(
                "- [{word}] {}: {} ({from}, {})\r\n",
                i.tested,
                i.message,
                at(i.checked_at)
            ));
            if let Some(how) = &i.repair {
                out.push_str(&format!("  {}: {how}\r\n", x.ready.repair));
            }
            if let Some(c) = &i.command {
                out.push_str(&format!("  {c}\r\n"));
            }
        }
    }
    if !r.recommendations.is_empty() {
        out.push_str(&format!("\r\n{}\r\n", x.ready.recommended));
        for c in &r.recommendations {
            out.push_str(&format!("- {}: {}\r\n", c.title, c.reason));
        }
    }
    out
}
fn tx_now() -> &'static crate::i18n::Texts {
    crate::i18n::texts(app().lang.get_untracked())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_entered_addresses_with_their_ports() {
        let ldap = LdapSettings {
            mode: LdapMode::Always,
            urls: [
                "ldaps://dc01.corp.example:636",
                "ldaps://dc02.corp.example",
                "ldap://dc03.corp.example/",
                "ldaps://[fd00::1]",
                "http://no",
            ]
            .map(str::to_owned)
            .to_vec(),
            start_tls: false,
            ca_pem: String::new(),
            bind_dn: String::new(),
            bind_password: None,
            base_dn: String::new(),
            user_filter: String::new(),
            group_base_dn: String::new(),
        };
        let ntp = NtpSettings {
            servers: vec!["10.0.0.5".into()],
        };
        let mut log = SyslogSettings {
            enabled: true,
            host: "log.corp.example".into(),
            port: 6514,
            ca_pem: String::new(),
        };
        let all = [
            "10.0.0.5:123",
            "[fd00::1]:636",
            "dc01.corp.example:636",
            "dc02.corp.example:636",
            "dc03.corp.example:389",
            "log.corp.example:6514",
        ];
        assert_eq!(targets(Some(&ldap), Some(&ntp), Some(&log)), all);
        log.enabled = false;
        assert_eq!(targets(None, None, Some(&log)), Vec::<String>::new());
    }

    #[test]
    fn a_draft_opens_a_tab_that_can_show_it() {
        assert_eq!(tab_of("/settings/sso"), Some("microsoft"));
        assert_eq!(tab_of("/settings/ldap"), Some("ldap"));
        for bad in [
            "/settings/network",
            "/settings/x",
            "ldap",
            "//evil.example",
            "",
        ] {
            assert_eq!(tab_of(bad), None, "{bad}");
        }
    }

    #[test]
    fn not_tested_is_never_fine() {
        let r = |state, blocking| ReadinessResult {
            code: "tpm".into(),
            area: ReadinessArea::Machine,
            origin: ReadinessOrigin::Vault,
            reported_by: None,
            state,
            blocking,
            tested: String::new(),
            message: String::new(),
            repair: None,
            command: None,
            checked_at: 0,
            changed_at: None,
            before: None,
        };
        assert!(
            blocks(&r(CheckState::NotTested, true)) && is_open(&r(CheckState::NotTested, true))
        );
        assert!(!is_open(&r(CheckState::NotTested, false)));
        assert!(!blocks(&r(CheckState::Ok, true)) && !blocks(&r(CheckState::Warning, false)));
        assert_ne!(
            state_class(CheckState::NotTested),
            state_class(CheckState::Ok)
        );
        for x in [&crate::i18n::VI, &crate::i18n::EN] {
            assert_ne!(
                state_word(CheckState::NotTested)(x),
                state_word(CheckState::Ok)(x)
            );
        }
    }
}
