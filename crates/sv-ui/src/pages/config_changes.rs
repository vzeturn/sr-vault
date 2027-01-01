//! Changes of the settings: before and after side by side, putting an old value back, and the decision of a second
//! person. The list is on the page of the audit, what waits on that of the approvals.
use crate::api::{self, Verb};
use crate::forms::check;
use crate::i18n::{L, fill, t, tx};
use crate::icons::Icon;
use crate::state::app;
use crate::ui::{Job, blank, button, dialog, fetch, show, table, when};
use crate::util::enc;
use crate::{k, t};
use leptos::prelude::*;
use sv_types::*;

fn kind(what: &str) -> L {
    match what {
        "sign_in" => k!(chg.sign_in),
        "saml" => k!(chg.saml),
        "sso" => k!(chg.sso),
        "ldap" => k!(chg.ldap),
        "session" => k!(chg.session),
        "syslog" => k!(chg.syslog),
        "microsoft" => k!(chg.microsoft),
        "backup" => k!(chg.backup),
        "brand" => k!(chg.brand),
        "reviews" => k!(chg.reviews),
        "drill" => k!(chg.drill),
        "retention" => k!(chg.retention),
        "metrics" => k!(chg.metrics),
        "outside" => k!(chg.outside),
        "directory_check" => k!(chg.directory_check),
        "access_requests" => k!(chg.access_requests),
        "second_person" => k!(chg.second_person),
        "denied_accounts" => k!(chg.denied_accounts),
        w if w.starts_with("service:") => k!(chg.service),
        w if w.starts_with("service_new:") => k!(chg.service_new),
        w if w.starts_with("service_trust:") => k!(chg.service_trust),
        w if w.starts_with("brand_file:") => k!(chg.brand_file),
        _ => k!(chg.setting),
    }
}

/// Every field with its value before and after; what differs stands out.
fn compare(c: &ConfigChange) -> impl IntoView + use<> {
    let mut fields: Vec<&String> = c.before.keys().chain(c.after.keys()).collect();
    fields.sort_unstable();
    fields.dedup();
    let rows = fields
        .into_iter()
        .map(|f| {
            let before = c.before.get(f).cloned().unwrap_or_default();
            let after = c.after.get(f).cloned().unwrap_or_default();
            let changed = before != after;
            view! {
                <tr>
                    <td class="mono">{f.clone()}</td>
                    <td class="mono">{before}</td>
                    <td class="mono">{if changed { view! { <strong>{after}</strong> }.into_any() } else { after.into_any() }}</td>
                </tr>
            }
            .into_any()
        })
        .collect();
    let heads = vec![
        (k!(chg.field), ""),
        (k!(chg.before), ""),
        (k!(chg.after), ""),
    ];
    table(k!(chg.title), heads, rows)
}

/// Who, when, why.
fn about(c: &ConfigChange) -> impl IntoView + use<> {
    let (who, ticket) = (c.who.clone(), c.ticket.clone());
    let approved = c.approved_by.clone();
    view! {
        <p class="quiet">
            {move || fill(tx().asked_by, &[("name", &who)])}" "{when(c.at)}
            {approved.map(|a| view! { ", "{move || fill(tx().chg.approved_by, &[("name", &a)])} })}
            {(!ticket.is_empty()).then(|| view! { ", "{move || fill(tx().req.ticket_is, &[("ticket", &ticket)])} })}
        </p>
        {(!c.reason.is_empty()).then(|| view! { <p class="quote">{c.reason.clone()}</p> })}
    }
}

/// On the page of the audit.
pub fn record_section() -> impl IntoView {
    let reads = app().has_role(&[SystemRole::Owner, SystemRole::Admin, SystemRole::Auditor]);
    reads.then(record_list)
}

fn record_list() -> impl IntoView {
    let list = fetch::<Page<ConfigChange>>(|| "/config-changes".into());
    let open = RwSignal::new(None::<ConfigChange>);
    let close = Callback::new(move |()| open.set(None));
    let done = Callback::new(move |()| {
        open.set(None);
        list.reload();
    });
    view! {
        <div class="section-head"><h2 class="views-title">{t!(chg.title)}</h2></div>
        <p class="hint">{t!(chg.lead)}</p>
        {show(list, move |p: Page<ConfigChange>| {
            if p.items.is_empty() {
                return blank(Icon::Check, k!(chg.none), k!(chg.none_text), ()).into_any();
            }
            let rows = p.items.into_iter().map(|c| {
                let label = kind(&c.what);
                let (at, who, ticket) = (c.at, c.who.clone(), c.ticket.clone());
                view! {
                    <tr>
                        <td>{when(at)}</td>
                        <td>{t(label)}</td>
                        <td>{who}</td>
                        <td class="opt">{ticket}</td>
                        <td class="num">{button("btn", k!(chg.view), move || open.set(Some(c.clone())))}</td>
                    </tr>
                }
                .into_any()
            });
            let heads = vec![
                (k!(chg.when), ""),
                (k!(chg.setting), ""),
                (k!(chg.who), ""),
                (k!(req.ticket), "opt"),
                (k!(chg.view), "num"),
            ];
            table(k!(chg.title), heads, rows.collect()).into_any()
        })}
        {move || open.get().map(|c| one(c, close, done))}
    }
}

fn one(c: ConfigChange, close: Callback<()>, done: Callback<()>) -> impl IntoView {
    let job = Job::new();
    let id = StoredValue::new(c.id.clone());
    let put_back = move || {
        job.run(
            move || {
                let path = format!("/config-changes/{}/restore", enc(&id.get_value()));
                async move { api::post::<_, serde_json::Value>(&path, &()).await }
            },
            move |_| {
                app().say(true, k!(chg.done));
                done.run(());
            },
        );
    };
    dialog(
        kind(&c.what),
        "",
        close,
        view! {
            {about(&c)}
            {compare(&c)}
            {job.error_line()}
            <footer>
                {button("btn", k!(cancel), move || close.run(()))}
                {app().is_admin().then(|| button("btn primary", k!(chg.put_back), put_back))}
            </footer>
        },
    )
}

/// On the page of the approvals, for who may decide and who reads along.
pub fn waiting_section(waiting: RwSignal<bool>) -> impl IntoView {
    let reads = app().has_role(&[SystemRole::Owner, SystemRole::Admin, SystemRole::Auditor]);
    reads.then(|| {
        let list = fetch::<Page<ConfigChange>>(|| "/config-changes/waiting".into());
        view! {
            {show(list, move |p: Page<ConfigChange>| move || {
                if !waiting.get() || p.items.is_empty() {
                    return ().into_any();
                }
                let items = p.items.clone().into_iter().map(|c| row(c, Callback::new(move |()| list.reload())));
                view! {
                    <div class="section-head"><h2 class="views-title">{t!(chg.waiting_title)}</h2></div>
                    <ul class="requests">{items.collect_view()}</ul>
                }
                .into_any()
            })}
        }
    })
}

fn row(c: ConfigChange, done: Callback<()>) -> impl IntoView {
    let own = app()
        .me
        .with_untracked(|m| m.as_ref().is_some_and(|m| m.id == c.who_id));
    let id = StoredValue::new(c.id.clone());
    let job = Job::new();
    let decide = move |approve: bool| {
        job.run(
            move || {
                let path = format!("/config-changes/waiting/{}/decide", enc(&id.get_value()));
                async move {
                    api::post::<_, serde_json::Value>(&path, &ConfigDecision { approve }).await
                }
            },
            move |_| {
                app().say(
                    true,
                    if approve {
                        k!(chg.done)
                    } else {
                        k!(chg.dropped)
                    },
                );
                done.run(());
            },
        );
    };
    let label = kind(&c.what);
    view! {
        <li>
            <div>
                <strong>{t(label)}</strong>
                {about(&c)}
                {compare(&c)}
                {job.error_line()}
            </div>
            {app().is_admin().then(|| view! {
                <div class="actions">
                    {if own {
                        button("btn", k!(req.withdraw), move || decide(false)).into_any()
                    } else {
                        view! {
                            {button("btn", k!(refuse), move || decide(false))}
                            {button("btn dark", k!(approve), move || decide(true))}
                        }
                        .into_any()
                    }}
                </div>
            })}
        </li>
    }
}

/// On the page of the settings, for an owner: does a change need a second person?
pub fn second_person_rule() -> impl IntoView {
    let shown = fetch::<SecondPerson>(|| "/settings/second-person".into());
    view! {
        {show(shown, move |s: SecondPerson| {
            let required = RwSignal::new(s.required);
            let job = Job::new();
            let send = move |e: leptos::ev::SubmitEvent| {
                e.prevent_default();
                job.run(
                    move || {
                        let body = SecondPerson { required: required.get_untracked() };
                        async move { api::send::<_, SecondPerson>(Verb::Put, "/settings/second-person", &body).await }
                    },
                    move |_| {
                        app().say(true, k!(saved));
                        shown.reload();
                    },
                );
            };
            view! {
                <form on:submit=send>
                    {check("second-person", k!(chg.second_person), required, Some(k!(chg.second_hint)))}
                    {job.error_line()}
                    {crate::ui::submit("btn primary", k!(save), job)}
                </form>
            }
        })}
    }
}
