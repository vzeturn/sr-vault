use crate::i18n::{L, t};
use crate::icons::{Icon, icon};
use crate::labels;
use crate::pages::audit::action_text;
use crate::route::Route;
use crate::ui::{blank, fetch, page_head, show, table, tag, when};
use crate::{k, t};
use leptos::prelude::*;
use sv_types::*;

pub fn page() -> impl IntoView {
    let data = fetch::<Dashboard>(|| "/dashboard".into());
    view! {
        {page_head(k!(nav_dashboard), k!(dash_lead), ())}
        {crate::pages::readiness::overview_line()}
        {show(data, content)}
    }
}

fn content(d: Dashboard) -> impl IntoView {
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
            {if d.warnings.is_empty() {
                view! { <p class="all-good">{icon(Icon::Check)}{t!(dash_all_good)}</p> }.into_any()
            } else {
                let mut list = d.warnings;
                list.sort_by_key(|w| std::cmp::Reverse(w.severity));
                view! {
                    <ul class={if critical > 0 { "warnings critical" } else { "warnings" }}>
                        {list.into_iter().map(warning).collect_view()}
                    </ul>
                }
                .into_any()
            }}
        </section>
        <dl class="figures">
            {figure(d.approvals_waiting, k!(dash_approvals), Some(Route::Approvals), d.approvals_waiting > 0)}
            {figure(d.rotations_failed, k!(dash_rot_failed), Some(Route::Rotation), d.rotations_failed > 0)}
            {figure(d.rotations_due, k!(dash_rot_due), Some(Route::Rotation), false)}
            {figure(d.expiring, k!(dash_expiring), Some(secrets.clone()), false)}
            {figure(d.denied_24h, k!(dash_denied), Some(Route::Audit), false)}
            {figure(d.reveals_24h, k!(dash_reveals), Some(Route::Audit), false)}
            {figure(d.secrets, k!(dash_secrets), Some(secrets), false)}
            {figure(d.machines, k!(dash_machines), Some(Route::Machines), false)}
        </dl>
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

fn figure(n: u64, label: L, to: Option<Route>, alarm: bool) -> impl IntoView {
    view! {
        <div class=if alarm { "alarm" } else { "" }>
            <dt>{to.map(|r| view! { <a href=r.href()>{t(label)}</a> })}</dt>
            <dd>{n}</dd>
        </div>
    }
}

/// Known warnings in the language of the reader; the text of the server for the rest.
fn warning(w: Warning) -> impl IntoView {
    let (known, to): (Option<L>, &'static str) = match w.code.as_str() {
        "tls_expiring" => (Some(k!(warn_tls)), "#/settings/tls"),
        "saml_cert_expiring" => (Some(k!(warn_saml)), "#/settings/saml"),
        "disk_80" => (Some(k!(warn_disk)), "#/system"),
        "backup_old" => (Some(k!(warn_backup)), "#/system"),
        "rotation_failed" => (Some(k!(warn_rotation)), "#/rotation"),
        "syslog_down" => (Some(k!(warn_syslog)), "#/settings/syslog"),
        "clock_drift" => (Some(k!(warn_clock)), "#/settings/ntp"),
        "chain_broken" => (Some(k!(warn_chain)), "#/audit"),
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
    let text = w.message;
    view! {
        <li>
            {tag(tone, level)}
            <span>{move || known.map_or_else(|| text.clone(), |l| l(crate::i18n::tx()).to_owned())}</span>
            <a href=to>{t!(look)}</a>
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
                    <td>{r.actor_display}</td>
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
