use crate::api;
use crate::i18n::{L, t};
use crate::icons::{Icon, icon};
use crate::labels;
use crate::pages::audit::action_text;
use crate::parts::{Part, on};
use crate::route::Route;
use crate::state::app;
use crate::ui::{Fetch, Job, blank, button, fetch, page_head, show, table, tag, when};
use crate::{k, t};
use leptos::prelude::*;
use sv_types::*;

pub fn page() -> impl IntoView {
    let data = fetch::<Dashboard>(|| "/dashboard".into());
    view! {
        {page_head(k!(nav_dashboard), k!(dash_lead), ())}
        {crate::pages::start::overview_line()}
        {on(Part::Readiness).then(crate::pages::readiness::overview_line)}
        {crate::pages::recovery::unproven()}
        {crate::pages::notices::section()}
        {show(data, move |d| content(d, data))}
    }
}

fn content(d: Dashboard, data: Fetch<Dashboard>) -> impl IntoView {
    let critical = d
        .warnings
        .iter()
        .filter(|w| w.severity == Severity::Critical)
        .count();
    let secrets = Route::Secrets {
        folder: String::new(),
        id: None,
    };
    view! {
        <section class="attention" aria-labelledby="attention-title">
            <h2 id="attention-title">{t!(dash_attention)}</h2>
            {d.chain_check.clone().map(|c| crate::pages::controls::chain_line(Some(c)))}
            {if d.warnings.is_empty() {
                view! { <p class="all-good">{icon(Icon::Check)}{t!(dash_all_good)}</p> }.into_any()
            } else {
                let mut list = d.warnings;
                list.sort_by_key(|w| std::cmp::Reverse(w.severity));
                view! {
                    <ul class={if critical > 0 { "warnings critical" } else { "warnings" }}>
                        {list.into_iter().map(|w| warning(w, data)).collect_view()}
                    </ul>
                }
                .into_any()
            }}
        </section>
        <dl class="figures">
            {figure(d.approvals_waiting, k!(dash_approvals), Some(Route::Approvals), true)}
            {on(Part::Rotation).then(|| view! {
                {figure(d.rotations_failed, k!(dash_rot_failed), Some(Route::Rotation), true)}
                {figure(d.rotations_due, k!(dash_rot_due), Some(Route::Rotation), false)}
            })}
            {figure(d.expiring, k!(dash_expiring), Some(secrets.clone()), false)}
            {figure(d.denied_24h, k!(dash_denied), Some(Route::Audit), false)}
            {figure(d.reveals_24h, k!(dash_reveals), Some(Route::Audit), false)}
            {figure(d.secrets, k!(dash_secrets), Some(secrets), false)}
            {figure(d.machines, k!(dash_machines), Some(Route::Machines), false)}
        </dl>
        {on(Part::Rotation).then(|| rotation_figures(d.rotation))}
        <section>
            <div class="section-head"><h2>{t!(dash_recent)}</h2><a href="#/audit">{t!(dash_all_audit)}</a></div>
            {if d.recent.is_empty() {
                blank(Icon::List, k!(audit_none), k!(audit_none_text), ()).into_any()
            } else {
                recent(d.recent).into_any()
            }}
        </section>
    }
}

/// A number the vault does not know, or does not tell this person, is said in words and never shown as 0.
fn figure(n: impl Into<Option<u64>>, label: L, to: Option<Route>, alarm: bool) -> impl IntoView {
    figure_to(n, label, to.map(|r| r.href()), alarm)
}

/// Each number leads to the list of exactly those secrets.
fn rotation_figures(n: RotationCounts) -> impl IntoView {
    let to = |filter: &str| Some(format!("#/secrets?rotation={filter}"));
    view! {
        <section>
            <div class="section-head"><h2>{t!(watch.by_rotation)}</h2></div>
            <dl class="figures">
                {figure_to(n.automatic, k!(watch.rot_auto), to("auto"), false)}
                {figure_to(n.manual, k!(watch.rot_manual), to("manual"), false)}
                {figure_to(n.overdue, k!(watch.rot_overdue), to("overdue"), true)}
                {figure_to(n.failed, k!(watch.rot_failed), to("failed"), true)}
            </dl>
        </section>
    }
}

fn figure_to(
    n: impl Into<Option<u64>>,
    label: L,
    to: Option<String>,
    alarm: bool,
) -> impl IntoView {
    let n: Option<u64> = n.into();
    let alarm = alarm && n.is_some_and(|n| n > 0);
    view! {
        <div class=if alarm { "alarm" } else { "" }>
            <dt>{to.map(|href| view! { <a href=href>{t(label)}</a> })}</dt>
            {match n {
                Some(n) => view! { <dd>{n}</dd> }.into_any(),
                None => view! { <dd class="unknown">{t!(live.unknown)}</dd> }.into_any(),
            }}
        </div>
    }
}

/// Known warnings in the language of the reader; the text of the server for the rest.
/// An owner says that what came back with a restored backup has been looked through; until then the server keeps
/// the warning.
fn reviewed(data: Fetch<Dashboard>) -> impl IntoView {
    let job = Job::new();
    let send = move || {
        job.run(
            || async {
                api::post::<_, serde_json::Value>("/restore/reviewed", &serde_json::json!({})).await
            },
            move |_| data.reload(),
        );
    };
    view! {
        {button("btn small", k!(bak.reviewed), send)}
        {job.error_line()}
    }
}

fn warning(w: Warning, data: Fetch<Dashboard>) -> impl IntoView {
    let (known, to): (Option<L>, &'static str) = match w.code.as_str() {
        "recovery" => (Some(k!(live.warn_recovery)), "#/system"),
        "shares_unconfirmed" => (Some(k!(live.warn_shares)), "#/system"),
        "disk_unknown" => (Some(k!(live.warn_disk_unknown)), "#/system"),
        "syslog_off" => (Some(k!(live.warn_syslog_off)), "#/settings/syslog"),
        "sign_in_alert" => (Some(k!(live.warn_sign_in)), "#/audit"),
        "tls_expiring" => (Some(k!(warn_tls)), "#/settings/tls"),
        "acme_failing" => (Some(k!(live.warn_acme)), "#/settings/tls"),
        "saml_cert_expiring" => (Some(k!(warn_saml)), "#/settings/saml"),
        "disk_80" => (Some(k!(warn_disk)), "#/system"),
        "backup_old" => (Some(k!(warn_backup)), "#/system"),
        "backup_failed" => (Some(k!(bak.warn_failed)), "#/audit"),
        "backup_off" => (Some(k!(bak.warn_off)), "#/settings/backup"),
        "restored" => (Some(k!(bak.warn_restored)), "#/system"),
        "copy_failed" => (Some(k!(out.warn)), "#/settings/backup"),
        "copy_off" => (Some(k!(bak.warn_copy_off)), "#/settings/backup"),
        "review_due" => (Some(k!(warn_review)), "#/access"),
        "rotation_failed" => (Some(k!(warn_rotation)), "#/rotation"),
        "syslog_down" => (Some(k!(warn_syslog)), "#/settings/syslog"),
        "clock_drift" => (Some(k!(warn_clock)), "#/settings/network"),
        "appliance_events" => (Some(k!(live.warn_console)), "#/audit"),
        // The text has the name of the machine.
        "machine_secret_ending" => (None, "#/machines"),
        "chain_broken" => (Some(k!(warn_chain)), "#/audit"),
        "chain_unchecked" => (Some(k!(ctl.warn_unchecked)), "#/audit"),
        "drill_overdue" => (Some(k!(ctl.warn_drill)), "#/settings/backup"),
        "retention_disk" => (Some(k!(ctl.warn_retention)), "#/audit"),
        _ => (None, "#/audit"),
    };
    let tone = match w.severity {
        Severity::Critical => "bad",
        Severity::Warning => "warn",
        Severity::Info => "info",
    };
    let level = match w.severity {
        Severity::Critical => k!(sev_critical),
        Severity::Warning => k!(sev_warning),
        Severity::Info => k!(sev_info),
    };
    let confirm = w.code == "restored" && app().has_role(&[SystemRole::Owner]);
    let text = w.message;
    view! {
        <li>
            {tag(tone, level)}
            <span>{move || known.map_or_else(
                || crate::said::said(app().lang.get(), &text).unwrap_or_else(|| text.clone()),
                |l| l(crate::i18n::tx()).to_owned(),
            )}</span>
            {(Route::parse(to) != Route::Missing).then(|| view! { <a href=to>{t!(look)}</a> })}
            {confirm.then(|| reviewed(data))}
        </li>
    }
}

fn recent(list: Vec<AuditRecord>) -> impl IntoView {
    let rows = list
        .into_iter()
        .map(|r| {
            view! {
                <tr>
                    <td class="nowrap">{when(r.time)}</td>
                    <td>{labels::who(&r)}</td>
                    <td>{action_text(r.action)}</td>
                    <td class="opt mono">{r.target_name}</td>
                    <td>{tag(labels::outcome_tone(r.outcome), labels::outcome(r.outcome))}</td>
                </tr>
            }
            .into_any()
        })
        .collect();
    let heads = vec![
        (k!(col_time), ""),
        (k!(col_who), ""),
        (k!(col_action), ""),
        (k!(col_target), "opt"),
        (k!(col_outcome), ""),
    ];
    table(k!(dash_recent), heads, rows)
}
