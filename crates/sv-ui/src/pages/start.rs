//! "First steps": what a new vault still needs before the company uses it, one step after the other. The steps are the pages
//! of the settings; here they stand in their order, with what is done already.
use crate::i18n::{L, fill, t, tx};
use crate::icons::{Icon, icon};
use crate::pages::{backup, microsoft, saml, settings, tls};
use crate::route::Route;
use crate::shell::admin_only;
use crate::state::app;
use crate::ui::{Fetch, fetch, page_head, tag};
use crate::util::host_of;
use crate::{browser, k, t};
use leptos::prelude::*;
use sv_types::admin::BackupSettings;
use sv_types::*;

pub const FIRST: &str = "address";

const STEPS: [(&str, L); 5] = [
    (FIRST, |x| x.start.address),
    ("certificate", |x| x.start.cert),
    ("sign-in", |x| x.start.sso),
    ("backup", |x| x.start.backup),
    ("log", |x| x.start.log),
];

/// True for the name of a step.
pub fn is_step(name: &str) -> bool {
    STEPS.iter().any(|(id, _)| *id == name)
}

/// What the vault says about each step.
#[derive(Clone, Copy)]
struct Known {
    tls: Fetch<TlsInfo>,
    saml: Fetch<SamlSettings>,
    ldap: Fetch<LdapSettings>,
    microsoft: Fetch<MicrosoftStatus>,
    backup: Fetch<BackupSettings>,
    log: Fetch<SyslogSettings>,
}

impl Known {
    fn new() -> Self {
        Self {
            tls: fetch(|| "/tls".into()),
            saml: fetch(|| "/settings/saml".into()),
            ldap: fetch(|| "/settings/ldap".into()),
            microsoft: fetch(|| "/settings/microsoft".into()),
            backup: fetch(|| "/settings/backup".into()),
            log: fetch(|| "/settings/syslog".into()),
        }
    }

    fn reload(self) {
        self.tls.reload();
        self.saml.reload();
        self.ldap.reload();
        self.microsoft.reload();
        self.backup.reload();
        self.log.reload();
    }

    /// Which company sign-in is on.
    fn way(self, way: Way) -> Option<bool> {
        match way {
            Way::Microsoft => self.microsoft.ready().map(|x| x.settings.enabled),
            Way::Saml => self.saml.ready().map(|x| x.enabled),
            Way::Ldap => self.ldap.ready().map(|x| x.mode != LdapMode::Off),
        }
    }

    /// None while the answer is not there.
    fn done(self, step: &str) -> Option<bool> {
        match step {
            FIRST => self.tls.ready().map(|c| tls::covers(&c.names)),
            "certificate" => self.tls.ready().map(|c| !c.self_issued),
            "sign-in" => {
                let on = WAYS.map(|(w, ..)| self.way(w));
                on.iter()
                    .all(Option::is_some)
                    .then(|| on.contains(&Some(true)))
            }
            "backup" => self.backup.ready().map(|x| x.enabled),
            _ => self.log.ready().map(|x| x.enabled),
        }
    }
}

/// On the overview, for an owner, until every step is done.
pub fn overview_line() -> impl IntoView {
    let owner = Memo::new(move |_| Route::Start(String::new()).open_to(&app().roles.get()));
    move || {
        owner.get().then(|| {
            let known = Known::new();
            move || {
                let states: Vec<_> = STEPS.iter().map(|(id, l)| (*id, *l, known.done(id))).collect();
                if states.iter().any(|(.., d)| d.is_none()) {
                    return None;
                }
                let open: Vec<_> = states.into_iter().filter(|(.., d)| *d == Some(false)).collect();
                let first = open.first()?.0;
                let names: Vec<String> = open.iter().map(|(_, l, _)| t(*l)().to_owned()).collect();
                let text = fill(
                    tx().start.banner,
                    &[("n", &open.len().to_string()), ("what", &names.join(", "))],
                );
                Some(view! {
                    <div class="notice info first-steps">
                        {icon(Icon::Arrow)}
                        <p>{text}</p>
                        <a class="btn primary" href=Route::Start(first.into()).href()>{t!(start.banner_go)}</a>
                    </div>
                })
            }
        })
    }
}

pub fn page() -> impl IntoView {
    view! {
        {page_head(k!(start.nav), k!(start.lead), ())}
        {admin_only(steps)}
    }
}

fn steps() -> impl IntoView {
    let known = Known::new();
    let step = Memo::new(move |_| match app().route.get() {
        Route::Start(s) if is_step(&s) => s,
        _ => FIRST.to_owned(),
    });
    // Something may have been done in the step before.
    Effect::new(move |before: Option<String>| {
        let now = step.get();
        if before.is_some_and(|b| b != now) {
            known.reload();
        }
        now
    });
    let at = move || step.with(|s| STEPS.iter().position(|(id, _)| id == s).unwrap_or(0));
    view! {
        <div class="settings start">
            <nav class="tabs" aria-label=t!(start.steps)>
                {STEPS.into_iter().zip(1..).map(|((id, label), n)| view! {
                    <a href=Route::Start(id.into()).href() aria-current=move || step.with(|s| s == id).then_some("step")>
                        <span class="mono">{n}</span>
                        <span>{t(label)}</span>
                        {move || known.done(id).map(|done| if done {
                            tag("good", k!(start.done)).into_any()
                        } else {
                            tag("", k!(start.open)).into_any()
                        })}
                    </a>
                }).collect_view()}
            </nav>
            <div class="settings-body">
                {move || match step.get().as_str() {
                    "certificate" => tls::certificate(known.tls).into_any(),
                    "sign-in" => sign_in(known).into_any(),
                    "backup" => backup::page().into_any(),
                    "log" => settings::syslog().into_any(),
                    _ => tls::address(known.tls).into_any(),
                }}
                <footer class="between">
                    {move || at().checked_sub(1).and_then(|i| STEPS.get(i)).map(|(id, _)| view! {
                        <a class="btn" href=Route::Start((*id).into()).href()>{t!(start.back)}</a>
                    })}
                    {move || match STEPS.get(at() + 1) {
                        Some((id, _)) => view! { <a class="btn" href=Route::Start((*id).into()).href()>{t!(start.next)}</a> }.into_any(),
                        None => view! { <a class="btn primary" href=Route::Dashboard.href()>{t!(start.to_overview)}</a> }.into_any(),
                    }}
                </footer>
            </div>
        </div>
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Way {
    Microsoft,
    Saml,
    Ldap,
}

const WAYS: [(Way, L, L); 3] = [
    (Way::Microsoft, |x| x.start.sso_ms, |x| x.start.sso_ms_text),
    (Way::Saml, |x| x.start.sso_saml, |x| x.start.sso_saml_text),
    (Way::Ldap, |x| x.start.sso_ldap, |x| x.start.sso_ldap_text),
];

fn sign_in(known: Known) -> impl IntoView {
    let picked = RwSignal::new(None::<Way>);
    let shown = Memo::new(move |_| {
        let on = || {
            WAYS.iter()
                .map(|(w, ..)| *w)
                .find(|w| known.way(*w) == Some(true))
        };
        picked.get().or_else(on)
    });
    view! {
        <section class="sheet">
            <h2>{t!(start.sso)}</h2>
            <p class="lead">{t!(start.sso_lead)}</p>
            <div class="cards">
                {WAYS.into_iter().map(|(way, name, text)| view! {
                    <button type="button" class="way" aria-pressed=move || (shown.get() == Some(way)).to_string()
                        on:click=move |_| picked.set(Some(way))>
                        <b>{t(name)}</b>
                        {move || (known.way(way) == Some(true)).then(|| tag("good", k!(start.sso_on)))}
                        <span>{t(text)}</span>
                    </button>
                }).collect_view()}
            </div>
            {move || match shown.get() {
                Some(Way::Saml) => Some(todo([k!(start.saml_1), k!(start.saml_2), k!(start.saml_3), k!(start.saml_4)])),
                Some(Way::Ldap) => Some(todo([k!(start.ldap_1), k!(start.ldap_2), k!(start.ldap_3), k!(start.ldap_4)])),
                // The page of Microsoft leads through its own steps.
                _ => None,
            }}
            <p class="quiet">{t!(start.sso_require)}</p>
        </section>
        {move || shown.get().map(|w| match w {
            Way::Microsoft => microsoft::page().into_any(),
            Way::Saml => saml::page().into_any(),
            Way::Ldap => settings::ldap().into_any(),
        })}
    }
}

fn todo(own: [L; 4]) -> impl IntoView {
    let last = [k!(start.last_try) as L, k!(start.last_grant)];
    let all = own.into_iter().chain(last);
    view! { <ol class="todo">{all.map(|l| view! { <li>{t(l)}</li> }).collect_view()}</ol> }
}

/// The name or address in the browser, as a certificate has it.
pub fn here() -> String {
    let origin = browser::origin();
    host_of(&origin).to_owned()
}
