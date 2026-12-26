//! Audit log: filters, state of the hash chain, details, export.
use crate::api;
use crate::i18n::{fill, t, tx};
use crate::icons::{Icon, icon};
use crate::labels::{self, All, wire};
use crate::pages::secrets::pager;
use crate::state::app;
use crate::ui::{
    Job, blank, button, dialog, fetch, icon_text, notice, page_head, show, skeleton, table, tag,
    when,
};
use crate::util::query;
use crate::{browser, k, t};
use leptos::prelude::*;
use sv_types::*;

const ACTIONS: [&str; 12] = [
    "secret", "auth", "approval", "rotation", "policy", "machine", "account", "network",
    "settings", "backup", "update", "seal",
];

/// Known actions in words; the verb itself for the rest.
pub fn action_text(action: String) -> impl Fn() -> String + Send + Sync + 'static {
    move || {
        let x = tx();
        match action.as_str() {
            "secret.reveal" => x.act_reveal,
            "secret.create" => x.act_create,
            "secret.update" => x.act_update,
            "secret.delete" => x.act_delete,
            "secret.restore" => x.act_restore,
            "app.read" => x.act_app_read,
            "auth.sign_in" | "auth.machine" => x.act_sign_in,
            "auth.sign_out" => x.act_sign_out,
            "auth.step_up" => x.act_step_up,
            "approval.request" => x.act_ask,
            "approval.decide" => x.act_decide,
            "rotation.run" => x.act_rotate,
            "policy.change" | "grant.create" | "grant.update" | "grant.delete" => x.act_policy,
            "network.change" => x.act_network,
            "settings.change" => x.act_settings,
            "backup.create" => x.act_backup,
            "vault.seal" => x.act_seal,
            "vault.unseal" => x.act_unseal,
            "audit.export" => x.act_export,
            other => return other.to_owned(),
        }
        .to_owned()
    }
}

fn action_group(a: &str) -> crate::i18n::L {
    match a {
        "secret" => k!(nav_secrets),
        "auth" => k!(signin_title),
        "approval" => k!(nav_approvals),
        "rotation" => k!(nav_rotation),
        "policy" => k!(nav_access),
        "machine" => k!(nav_machines),
        "account" => k!(local_accounts),
        "network" => k!(set_network),
        "settings" => k!(nav_settings),
        "backup" => k!(backup),
        "update" => k!(update),
        _ => k!(act_seal),
    }
}

pub fn page() -> impl IntoView {
    let who = RwSignal::new(String::new());
    let target = RwSignal::new(String::new());
    let outcome = RwSignal::new(String::new());
    let action = RwSignal::new(String::new());
    let (from, to) = (RwSignal::new(String::new()), RwSignal::new(String::new()));
    let cursors = RwSignal::new(Vec::<String>::new());
    let filter = Memo::new(move |_| {
        let from = from
            .with(|d| super::secret_edit::day_end(d))
            .map(|e| (e - 86_399_999).to_string())
            .unwrap_or_default();
        let to = to
            .with(|d| super::secret_edit::day_end(d))
            .map(|e| e.to_string())
            .unwrap_or_default();
        vec![
            ("actor", who.get().trim().to_owned()),
            ("target", target.get().trim().to_owned()),
            ("action", action.get()),
            ("outcome", outcome.get()),
            ("from", from),
            ("to", to),
        ]
    });
    Effect::new(move |_| {
        filter.track();
        cursors.update_untracked(Vec::clear);
    });
    let list = fetch::<Page<AuditRecord>>(move || {
        let f = filter.get();
        let mut pairs: Vec<(&str, &str)> = f.iter().map(|(k, v)| (*k, v.as_str())).collect();
        let cursor = cursors.with(|c| c.last().cloned()).unwrap_or_default();
        pairs.push(("cursor", &cursor));
        format!("/audit{}", query(&pairs))
    });
    let open = RwSignal::new(None::<AuditRecord>);
    let export = Job::new();
    let save = move || {
        export.run(
            move || {
                let body: std::collections::BTreeMap<&str, String> = filter
                    .get_untracked()
                    .into_iter()
                    .filter(|(_, v)| !v.is_empty())
                    .collect();
                async move { api::post_raw("/audit/export", &body).await }
            },
            |body| {
                if browser::save("audit-export.jsonl", &body) {
                    app().say(true, k!(exported));
                } else {
                    app().say(false, k!(save_failed));
                }
            },
        );
    };
    let clear = move || {
        for s in [who, target, outcome, action, from, to] {
            s.set(String::new());
        }
    };
    let text = move |label, value: RwSignal<String>| {
        view! { <label class="stacked"><span>{t(label)}</span><input type="search" autocomplete="off" spellcheck="false" bind:value=value /></label> }
    };
    let date = move |label, value: RwSignal<String>| {
        view! { <label class="stacked"><span>{t(label)}</span><input type="date" bind:value=value /></label> }
    };
    view! {
        {page_head(k!(nav_audit), k!(audit_lead), icon_text("btn", Icon::Download, k!(export), save))}
        {export.error_line()}
        {chain()}
        <div class="filters audit-filters">
            {text(k!(col_who), who)}
            {text(k!(col_target), target)}
            <label class="stacked"><span>{t!(col_action)}</span>
                <select prop:value=move || action.get() on:change=move |e| action.set(event_target_value(&e))>
                    <option value="">{t!(all)}</option>
                    {ACTIONS.into_iter().map(|a| view! { <option value=a>{t(action_group(a))}</option> }).collect_view()}
                </select>
            </label>
            <label class="stacked"><span>{t!(col_outcome)}</span>
                <select prop:value=move || outcome.get() on:change=move |e| outcome.set(event_target_value(&e))>
                    <option value="">{t!(all)}</option>
                    {Outcome::ALL.iter().map(|o| view! { <option value=wire(o)>{t(labels::outcome(*o))}</option> }).collect_view()}
                </select>
            </label>
            {date(k!(from_day), from)}
            {date(k!(to_day), to)}
        </div>
        {show(list, move |p: Page<AuditRecord>| {
            if p.items.is_empty() {
                return blank(Icon::List, k!(audit_none), k!(audit_none_text), button("btn", k!(filter_clear), clear)).into_any();
            }
            let rows = p.items.into_iter().map(|r| {
                let (full, again) = (r.clone(), r.clone());
                view! {
                    <tr class="opens" on:click=move |_| open.set(Some(full.clone()))>
                        <td class="nowrap"><button type="button" class="link" on:click=move |e| { e.stop_propagation(); open.set(Some(again.clone())); }>{when(r.time)}</button></td>
                        <td>{r.actor_display}</td>
                        <td>{action_text(r.action)}</td>
                        <td class="opt2 mono">{r.target_name}</td>
                        <td class="opt mono">{r.source_ip}</td>
                        <td>{tag(labels::outcome_tone(r.outcome), labels::outcome(r.outcome))}</td>
                    </tr>
                }.into_any()
            }).collect();
            let heads = vec![(k!(col_time), ""), (k!(col_who), ""), (k!(col_action), ""), (k!(col_target), "opt2"),
                (k!(col_source), "opt"), (k!(col_outcome), "")];
            view! { {table(k!(nav_audit), heads, rows)}{pager(cursors, p.next_cursor)} }.into_any()
        })}
        {move || open.get().map(|r| record(r, Callback::new(move |()| open.set(None))))}
    }
}

fn chain() -> impl IntoView {
    let state = fetch::<ChainReport>(|| "/audit/verify".into());
    view! {
        <div class="chain">
            {move || match state.data.get() {
                crate::ui::Load::Wait => skeleton().into_any(),
                crate::ui::Load::Fail(e) => notice("warn", crate::ui::fail_text(e)).into_any(),
                crate::ui::Load::Ready(c) => chain_state(c).into_any(),
            }}
            {icon_text("btn small", Icon::Rotate, k!(chain_check), move || state.reload())}
        </div>
    }
}

/// Complete, damaged, or complete without the comparison that would show a cut-off end.
fn chain_state(c: ChainReport) -> impl IntoView {
    let (class, sign, text, n) = match c.state {
        ChainState::Complete => ("chain-ok", Icon::Check, k!(chain_ok), Some(c.checked)),
        ChainState::Damaged => ("chain-bad", Icon::Alert, k!(chain_bad), c.first_bad_seq),
        ChainState::NotCompared => (
            "chain-half",
            Icon::Alert,
            k!(chain_not_compared),
            Some(c.checked),
        ),
    };
    let n = n.map_or_else(|| "?".to_owned(), |n| n.to_string());
    let role = if c.state == ChainState::Damaged {
        "alert"
    } else {
        "status"
    };
    view! {
        <div class=class role=role>
            <p>{icon(sign)}<span>{move || fill(text(tx()), &[("n", &n)])}</span></p>
            {(c.state == ChainState::NotCompared).then(|| view! {
                <p class="hint">{t!(chain_hint)}" "<a href="#/settings/syslog">{t!(chain_set_up)}</a></p>
            })}
            <p class="hint">
                {c.last_checkpoint.map(|c| view! { <span>{t!(last_checkpoint)}" "{when(c)}</span> })}
                {c.compared_at.map(|c| view! { <span>{t!(chain_compared)}" "{when(c)}</span> })}
            </p>
        </div>
    }
}

fn record(r: AuditRecord, close: Callback<()>) -> impl IntoView {
    let line = |label: crate::i18n::L, value: Option<String>| {
        value.map(|v| view! { <dt>{t(label)}</dt><dd class="mono">{v}</dd> })
    };
    let action = r.action.clone();
    dialog(
        k!(audit_record),
        "",
        close,
        view! {
            <dl class="facts wide">
                {line(k!(col_seq), Some(r.seq.to_string()))}
                <dt>{t!(col_time)}</dt><dd>{when(r.time)}</dd>
                <dt>{t!(col_who)}</dt><dd>{r.actor_display}{r.method.map(|m| view! { " ("{t(labels::method(m))}")" })}</dd>
                <dt>{t!(col_action)}</dt><dd>{action_text(r.action)}" "<code>{action}</code></dd>
                <dt>{t!(col_outcome)}</dt><dd>{tag(labels::outcome_tone(r.outcome), labels::outcome(r.outcome))}</dd>
                {line(k!(col_target), r.target_name)}
                {r.reason.map(|x| view! { <dt>{t!(reason)}</dt><dd>{x}</dd> })}
                {line(k!(col_source), r.source_ip)}
                {line(k!(request_id), Some(r.request_id))}
                {r.details.into_iter().map(|(k, v)| view! { <dt class="mono">{k}</dt><dd class="mono">{v}</dd> }).collect_view()}
                {line(k!(hash), Some(r.hash))}
                {line(k!(prev_hash), Some(r.prev_hash))}
            </dl>
        },
    )
}
