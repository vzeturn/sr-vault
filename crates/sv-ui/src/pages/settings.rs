//! Settings, one tab per area.
use crate::api::{self, Verb};
use crate::forms::{check, choice, field, problem};
use crate::i18n::L;
use crate::labels;
use crate::logic::{host_ok, overlay, subnet_ok};
use crate::owner_only::owner_only;
use crate::pages::{
    access_requests, backup, branding, config_changes, microsoft, missing, network, saml, tls,
};
use crate::parts::{Part, has, on};
use crate::route::Route;
use crate::said::said;
use crate::shell::admin_only;
use crate::state::app;
use crate::ui::{Job, fetch, notice, page_head, show};
use crate::util::lines;
use crate::{k, t};
use leptos::prelude::*;
use serde::{Serialize, de::DeserializeOwned};
use sv_types::*;

/// Name in the address, title, and the part it belongs to.
pub const TABS: [(&str, L, Option<Part>); 13] = [
    ("microsoft", |x| x.ms.tab, Some(Part::Microsoft)),
    ("saml", |x| x.set_saml, None),
    ("ldap", |x| x.set_ldap, None),
    ("session", |x| x.set_session, None),
    ("network", |x| x.set_network, Some(Part::Network)),
    ("ntp", |x| x.set_ntp, Some(Part::Clock)),
    ("firewall", |x| x.set_firewall, Some(Part::Firewall)),
    ("tls", |x| x.set_tls, Some(Part::Certificate)),
    ("syslog", |x| x.set_syslog, None),
    ("branding", |x| x.set_branding, None),
    ("backup", |x| x.bak.tab, Some(Part::Backup)),
    ("rules", |x| x.req.rules_tab, None),
    ("metrics", |x| x.watch.metrics_tab, None),
];

pub fn page() -> impl IntoView {
    let tab = Memo::new(move |_| {
        if let Route::Settings(t) = app().route.get() {
            t
        } else {
            String::new()
        }
    });
    view! {
        {page_head(k!(nav_settings), k!(settings_lead), ())}
        <div class="settings">
            <nav class="tabs" aria-label=t!(nav_settings)>
                {TABS.into_iter().filter(|(_, _, part)| has(*part)).filter(|(id, _, _)| *id != "metrics" || app().is_owner()).map(|(id, label, _)| view! {
                    <a href=Route::Settings(id.into()).href() aria-current=move || tab.with(|t| t == id).then_some("page")>{crate::i18n::t(label)}</a>
                }).collect_view()}
            </nav>
            <div class="settings-body">
                {admin_only(move || match tab.get().as_str() {
                    "ldap" => ldap().into_any(),
                    "session" => session().into_any(),
                    "network" if on(Part::Network) => network::page().into_any(),
                    "ntp" if on(Part::Clock) => ntp().into_any(),
                    "firewall" if on(Part::Firewall) => firewall().into_any(),
                    "tls" if on(Part::Certificate) => tls::page().into_any(),
                    "syslog" => syslog().into_any(),
                    "rules" => view! {
                    {access_requests::ticket_rule()}
                    {config_changes::second_person_rule()}
                }
                .into_any(),
                    "branding" => branding::page().into_any(),
                    "saml" => saml::page().into_any(),
                    "microsoft" if on(Part::Microsoft) => microsoft::page().into_any(),
                    "backup" if on(Part::Backup) => view! { {backup::page()}{app().is_owner().then(crate::pages::controls::drills)} }.into_any(),
                    "metrics" if app().is_owner() => crate::pages::metrics::page().into_any(),
                    _ => missing().into_any(),
                })}
            </div>
        </div>
    }
}

pub fn s(v: &str) -> RwSignal<String> {
    RwSignal::new(v.to_owned())
}
pub fn text(v: RwSignal<String>) -> String {
    v.get_untracked().trim().to_owned()
}

/// The stored settings, or what a recommendation filled in for them.
pub fn prefilled<T: Serialize + DeserializeOwned>(path: &str, stored: T) -> T {
    let filled = app().draft.with_untracked(|d| {
        d.as_ref()
            .filter(|d| d.path == path)
            .map(|d| overlay(&stored, &d.fields))
    });
    match filled {
        Some(Some(new)) => new,
        Some(None) => {
            app().draft.set(None);
            app().say(false, k!(ready.draft_bad));
            stored
        }
        None => stored,
    }
}

/// A settings form with "save" and, where it exists, "test". The test uses what is in the form, not what is stored.
pub fn form<T: Serialize + 'static>(
    title: L,
    lead: L,
    path: &'static str,
    can_test: bool,
    valid: impl Fn() -> bool + Copy + Send + Sync + 'static,
    read: impl Fn() -> T + Copy + Send + Sync + 'static,
    fields: impl IntoView,
) -> impl IntoView {
    let nothing = Callback::new(|()| ());
    form_then(title, lead, path, can_test, valid, read, fields, nothing)
}

/// The same, with something to do after saving.
#[allow(clippy::too_many_arguments)] // The form above with one more; a struct would only name them twice.
pub fn form_then<T: Serialize + 'static>(
    title: L,
    lead: L,
    path: &'static str,
    can_test: bool,
    valid: impl Fn() -> bool + Copy + Send + Sync + 'static,
    read: impl Fn() -> T + Copy + Send + Sync + 'static,
    fields: impl IntoView,
    after: Callback<()>,
) -> impl IntoView {
    let (job, probe) = (Job::new(), Job::new());
    let closed = owner_only(path) && !app().is_owner();
    let answer = RwSignal::new(None::<TestResult>);
    let from_draft = app()
        .draft
        .with_untracked(|d| d.as_ref().is_some_and(|d| d.path == path));
    let draft = RwSignal::new(from_draft);
    // Good for one look at the form: later the stored settings count again.
    on_cleanup(move || {
        if from_draft {
            app().draft.set(None);
        }
    });
    let send = move |e: leptos::ev::SubmitEvent| {
        e.prevent_default();
        if valid() && !closed {
            job.run(
                move || async move { api::send::<_, serde_json::Value>(Verb::Put, path, &read()).await },
                move |_| {
                    draft.set(false);
                    app().say(true, k!(saved));
                    after.run(());
                },
            );
        }
    };
    let try_it = move || {
        answer.set(None);
        probe.run(
            move || async move { api::post::<_, TestResult>(&format!("{path}/test"), &read()).await },
            move |r| answer.set(Some(r)),
        );
    };
    view! {
        <form class="sheet" on:submit=send>
            <h2>{crate::i18n::t(title)}</h2>
            <p class="lead">{crate::i18n::t(lead)}</p>
            {move || draft.get().then(|| notice("info", t!(ready.draft)))}
            {closed.then(|| notice("info", t!(set_owner_only)))}
            <fieldset class="fields" disabled=closed>{fields}</fieldset>
            {move || answer.get().map(|r| {
                let text = move || said(app().lang.get(), &r.message).unwrap_or_else(|| r.message.clone());
                notice(if r.ok { "good" } else { "bad" }, view! { <b>{if r.ok { t!(test_ok).into_any() } else { t!(test_bad).into_any() }}</b>" "{text} })
            })}
            {probe.error_line()}
            {job.error_line()}
            {(!closed).then(|| view! {
                <footer>
                    {can_test.then(|| view! {
                        <button type="button" class="btn" disabled=move || probe.busy.get() on:click=move |_| try_it()>{t!(test)}</button>
                    })}
                    {crate::ui::submit_when("btn primary", k!(save), job, valid)}
                </footer>
            })}
        </form>
    }
}

pub fn ldap() -> impl IntoView {
    let now = fetch::<LdapSettings>(|| "/settings/ldap".into());
    show(now, |x: LdapSettings| {
        let x = prefilled("/settings/ldap", x);
        let mode = RwSignal::new(x.mode);
        let tls = RwSignal::new(x.start_tls);
        let urls = s(&x.urls.join("\n"));
        let (ca, dn, base, filter, groups) = (
            s(&x.ca_pem),
            s(&x.bind_dn),
            s(&x.base_dn),
            s(&x.user_filter),
            s(&x.group_base_dn),
        );
        let pass = s("");
        let urls_ok = move || {
            urls.with(|u| {
                let l = lines(u);
                !l.is_empty()
                    && l.iter().all(|u| {
                        u.starts_with("ldaps://") || (tls.get() && u.starts_with("ldap://"))
                    })
            })
        };
        let filter_ok = move || filter.with(|f| f.contains("{user}"));
        let read = move || LdapSettings {
            mode: mode.get_untracked(),
            urls: lines(&urls.get_untracked()),
            start_tls: tls.get_untracked(),
            ca_pem: text(ca),
            bind_dn: text(dn),
            bind_password: Some(pass.get_untracked()).filter(|p| !p.is_empty()),
            base_dn: text(base),
            user_filter: text(filter),
            group_base_dn: text(groups),
        };
        form(
            k!(set_ldap),
            k!(ldap_lead),
            "/settings/ldap",
            true,
            move || urls_ok() && filter_ok(),
            read,
            view! {
                {choice("mode", k!(ldap_mode), mode, labels::options(labels::ldap_mode))}
                {field("urls", k!(ldap_urls), urls).area(3).mono().hint(k!(ldap_urls_hint)).required().view()}
                {check("tls", k!(ldap_start_tls), tls, None)}
                {problem(move || (!urls_ok()).then_some(k!(ldap_urls_bad)))}
                {field("ca", k!(ca_pem), ca).area(4).mono().hint(k!(ca_hint)).required().view()}
                {field("dn", k!(ldap_bind), dn).mono().required().view()}
                {field("pass", k!(ldap_password), pass).password().auto("new-password").hint(k!(keep_empty)).view()}
                {field("base", k!(ldap_base), base).mono().required().view()}
                {field("filter", k!(ldap_filter), filter).mono().hint(k!(ldap_filter_hint)).required().view()}
                {problem(move || (!filter_ok()).then_some(k!(ldap_filter_bad)))}
                {field("groups", k!(ldap_groups), groups).mono().view()}
            },
        )
    })
}

fn session() -> impl IntoView {
    let now = fetch::<SessionSettings>(|| "/settings/session".into());
    show(now, |x: SessionSettings| {
        let x = prefilled("/settings/session", x);
        let (idle, hours, step) = (
            s(&x.idle_minutes.to_string()),
            s(&x.absolute_hours.to_string()),
            s(&x.step_up_minutes.to_string()),
        );
        let num = |v: RwSignal<String>| v.with(|t| t.parse::<u16>().unwrap_or(0));
        let ok = move || {
            (3..=60).contains(&num(idle))
                && (1..=24).contains(&num(hours))
                && (1..=15).contains(&num(step))
        };
        let read = move || SessionSettings {
            idle_minutes: idle.get_untracked().parse().unwrap_or(15),
            absolute_hours: hours.get_untracked().parse().unwrap_or(8),
            step_up_minutes: step.get_untracked().parse().unwrap_or(5),
        };
        form(
            k!(set_session),
            k!(session_lead),
            "/settings/session",
            false,
            ok,
            read,
            view! {
                {field("idle", k!(session_idle), idle).number().required().view()}
                {field("hours", k!(session_hours), hours).number().required().view()}
                {field("step", k!(session_step), step).number().required().view()}
                {problem(move || (!ok()).then_some(k!(session_bad)))}
            },
        )
    })
}

fn ntp() -> impl IntoView {
    let now = fetch::<NtpSettings>(|| "/settings/ntp".into());
    show(now, |x: NtpSettings| {
        let x = prefilled("/settings/ntp", x);
        let servers = s(&x.servers.join("\n"));
        let ok = move || {
            servers.with(|v| {
                lines(v)
                    .iter()
                    .all(|h| host_ok(h) || h.parse::<std::net::IpAddr>().is_ok())
            })
        };
        let read = move || NtpSettings {
            servers: lines(&servers.get_untracked()),
        };
        form(
            k!(set_ntp),
            k!(ntp_lead),
            "/settings/ntp",
            false,
            ok,
            read,
            view! {
                {field("servers", k!(ntp_servers), servers).area(3).mono().hint(k!(one_per_line)).view()}
                {problem(move || (!ok()).then_some(k!(net_bad_ntp)))}
            },
        )
    })
}

fn firewall() -> impl IntoView {
    let now = fetch::<FirewallSettings>(|| "/settings/firewall".into());
    show(now, |x: FirewallSettings| {
        let x = prefilled("/settings/firewall", x);
        let (ui, apps, admins) = (
            s(&x.ui_subnets.join("\n")),
            s(&x.app_subnets.join("\n")),
            s(&x.admin_subnets.join("\n")),
        );
        let good = |v: RwSignal<String>| v.with(|t| lines(t).iter().all(|l| subnet_ok(l)));
        let ok = move || good(ui) && good(apps) && good(admins);
        let read = move || FirewallSettings {
            ui_subnets: lines(&ui.get_untracked()),
            app_subnets: lines(&apps.get_untracked()),
            admin_subnets: lines(&admins.get_untracked()),
        };
        form(
            k!(set_firewall),
            k!(firewall_lead),
            "/settings/firewall",
            false,
            ok,
            read,
            view! {
                {notice("warn", t!(firewall_warn))}
                {field("ui", k!(firewall_ui), ui).area(3).mono().hint(k!(subnets_hint)).view()}
                {field("apps", k!(firewall_apps), apps).area(3).mono().hint(k!(subnets_hint)).view()}
                {field("admins", k!(firewall_admins), admins).area(3).mono().hint(k!(subnets_hint)).view()}
                {problem(move || (!ok()).then_some(k!(subnet_bad)))}
            },
        )
    })
}

pub fn syslog() -> impl IntoView {
    let now = fetch::<SyslogSettings>(|| "/settings/syslog".into());
    show(now, |x: SyslogSettings| {
        let x = prefilled("/settings/syslog", x);
        let on = RwSignal::new(x.enabled);
        let (host, port, ca) = (s(&x.host), s(&x.port.to_string()), s(&x.ca_pem));
        let ok = move || {
            !on.get()
                || (host
                    .with(|h| host_ok(h.trim()) || h.trim().parse::<std::net::IpAddr>().is_ok())
                    && port.with(|p| p.parse::<u16>().is_ok_and(|p| p > 0)))
        };
        let read = move || SyslogSettings {
            enabled: on.get_untracked(),
            host: text(host),
            port: port.get_untracked().parse().unwrap_or(6514),
            ca_pem: text(ca),
        };
        form(
            k!(set_syslog),
            k!(syslog_lead),
            "/settings/syslog",
            true,
            ok,
            read,
            view! {
                {check("on", k!(syslog_on), on, None)}
                <div class="row">
                    {field("host", k!(host), host).mono().view()}
                    {field("port", k!(port), port).number().view()}
                </div>
                {problem(move || (!ok()).then_some(k!(host_bad)))}
                {field("ca", k!(ca_pem), ca).area(4).mono().hint(k!(ca_hint)).view()}
            },
        )
    })
}
