//! Machine identities, and ready code to read a secret.
use crate::api::{self, Verb};
use crate::forms::{check, dialog_end, field, problem, segmented};
use crate::i18n::t;
use crate::icons::Icon;
use crate::logic::subnet_ok;
use crate::parts::{Part, on};
use crate::samples::{Lang, Way, note, sample};
use crate::state::app;
use crate::ui::{
    Job, ago, blank, button, code_block, confirm, dialog, fetch, icon_text, notice, page_head,
    show, table, tag,
};
use crate::util::{enc, lines};
use crate::{browser, k, t};
use leptos::prelude::*;
use std::sync::Arc;
use sv_types::*;

pub fn page() -> impl IntoView {
    let list = fetch::<Page<Machine>>(|| "/machines".into());
    let editing = RwSignal::new(None::<Option<Machine>>);
    let made = RwSignal::new(None::<MachineCreated>);
    let add = move || editing.set(Some(None));
    view! {
        {page_head(k!(nav_machines), k!(machines_lead),
            move || app().is_admin().then(|| icon_text("btn primary", Icon::Plus, k!(machine_add), add)))}
        {show(list, move |p: Page<Machine>| if p.items.is_empty() {
            blank(Icon::Server, k!(machines_none), k!(machines_none_text), button("btn", k!(machine_add), add)).into_any()
        } else {
            rows(p.items, editing).into_any()
        })}
        {on(Part::Samples).then(samples)}
        {move || editing.get().map(|m| editor(m, Callback::new(move |()| editing.set(None)),
            Callback::new(move |new: Option<MachineCreated>| {
                editing.set(None);
                made.set(new);
                list.reload();
            })))}
        {move || made.get().map(|m| once(m, Callback::new(move |()| made.set(None))))}
    }
}

fn rows(list: Vec<Machine>, editing: RwSignal<Option<Option<Machine>>>) -> impl IntoView {
    let rows = list
        .into_iter()
        .map(|m| {
            let edit = m.clone();
            let cert = !m.cert_fingerprints.is_empty();
            let from = m.allowed_cidrs.join(", ");
            view! {
                <tr>
                    <td><button type="button" class="link strong" on:click=move |_| editing.set(Some(Some(edit.clone())))>{m.name}</button></td>
                    <td class="opt2">{if from.is_empty() { t!(any_address).into_any() } else { view! { <span class="mono">{from}</span> }.into_any() }}</td>
                    <td class="opt mono">{m.access_key_id}</td>
                    <td class="opt">{t(if cert { k!(with_cert) } else { k!(with_secret) })}</td>
                    <td class="nowrap">{ago(m.last_used)}</td>
                    <td>{if m.enabled { tag("good", k!(enabled)) } else { tag("plain", k!(disabled)) }}</td>
                </tr>
            }
            .into_any()
        })
        .collect();
    let heads = vec![
        (k!(col_name), ""),
        (k!(col_addresses), "opt2"),
        (k!(access_key), "opt"),
        (k!(col_signin), "opt"),
        (k!(col_last_used), ""),
        (k!(col_state), ""),
    ];
    table(k!(nav_machines), heads, rows)
}

fn editor(
    old: Option<Machine>,
    close: Callback<()>,
    done: Callback<Option<MachineCreated>>,
) -> impl IntoView {
    let id = StoredValue::new(old.as_ref().map(|m| m.id.clone()));
    let is_new = old.is_none();
    let name = RwSignal::new(old.as_ref().map(|m| m.name.clone()).unwrap_or_default());
    let cidrs = RwSignal::new(
        old.as_ref()
            .map(|m| m.allowed_cidrs.join("\n"))
            .unwrap_or_default(),
    );
    let certs = RwSignal::new(
        old.as_ref()
            .map(|m| m.cert_fingerprints.join("\n"))
            .unwrap_or_default(),
    );
    let ttl = RwSignal::new(old.as_ref().map_or(900, |m| m.token_ttl_secs).to_string());
    let on = RwSignal::new(old.as_ref().is_none_or(|m| m.enabled));
    let job = Job::new();
    let renew = Job::new();
    let removing = RwSignal::new(false);
    let cidrs_ok = move || cidrs.with(|c| lines(c).iter().all(|l| subnet_ok(l)));
    let ttl_ok = move || ttl.with(|t| t.parse::<u32>().is_ok_and(|n| (60..=86_400).contains(&n)));
    let path = move || {
        id.get_value()
            .map(|i| format!("/machines/{}", enc(&i)))
            .unwrap_or_default()
    };
    let send = move |e: leptos::ev::SubmitEvent| {
        e.prevent_default();
        if !(cidrs_ok() && ttl_ok()) {
            return;
        }
        let body = Arc::new(MachineInput {
            name: name.get_untracked().trim().to_owned(),
            allowed_cidrs: lines(&cidrs.get_untracked()),
            cert_fingerprints: lines(&certs.get_untracked()),
            token_ttl_secs: ttl.get_untracked().parse().unwrap_or(900),
            enabled: on.get_untracked(),
        });
        job.run(
            move || {
                let (body, path) = (body.clone(), path());
                async move {
                    if path.is_empty() {
                        api::post::<_, MachineCreated>("/machines", &*body)
                            .await
                            .map(Some)
                    } else {
                        api::send::<_, Machine>(Verb::Put, &path, &*body)
                            .await
                            .map(|_| None)
                    }
                }
            },
            move |r| {
                app().say(true, k!(saved));
                done.run(r);
            },
        );
    };
    let new_keys = move || {
        renew.run(
            move || async move {
                api::post::<_, MachineCreated>(&format!("{}/credentials", path()), &()).await
            },
            move |r| done.run(Some(r)),
        );
    };
    let remove = Callback::new(move |()| {
        renew.run(
            move || async move { api::delete(&path()).await },
            move |()| {
                app().say(true, k!(removed));
                done.run(None);
            },
        );
    });
    view! {
        {dialog(if is_new { k!(machine_add) } else { k!(machine_edit) }, "", close, view! {
            <form on:submit=send>
                {field("m-name", k!(col_name), name).mono().hint(k!(machine_name_hint)).required().focus().view()}
                {field("m-cidr", k!(col_addresses), cidrs).area(3).mono().hint(k!(machine_cidr_hint)).view()}
                {problem(move || (!cidrs_ok()).then_some(k!(subnet_bad)))}
                {field("m-cert", k!(machine_certs), certs).area(2).mono().hint(k!(machine_certs_hint)).view()}
                {field("m-ttl", k!(machine_ttl), ttl).number().hint(k!(machine_ttl_hint)).required().view()}
                {problem(move || (!ttl_ok()).then_some(k!(machine_ttl_bad)))}
                {check("m-on", k!(enabled), on, Some(k!(machine_on_hint)))}
                {(!is_new).then(|| view! {
                    <div class="more">
                        {icon_text("btn", Icon::Rotate, k!(machine_renew), new_keys)}
                        {icon_text("btn quiet-danger", Icon::Trash, k!(remove), move || removing.set(true))}
                        <p class="hint">{t!(machine_renew_hint)}</p>
                    </div>
                })}
                {move || (!removing.get()).then(|| renew.error_line())}
                {dialog_end(job, k!(save), close)}
            </form>
        })}
        {move || removing.get().then(|| confirm(k!(machine_remove_title), k!(machine_remove_text), k!(remove), renew,
            Callback::new(move |()| removing.set(false)), remove))}
    }
}

/// The credentials, shown one time.
fn once(m: MachineCreated, close: Callback<()>) -> impl IntoView {
    let kept = RwSignal::new(false);
    let c = &m.credentials;
    let part = |label, value: String| {
        view! { <dt>{t(label)}</dt><dd>{code_block(Signal::derive(move || value.clone()), true)}</dd> }
    };
    // Escape does nothing until the person has confirmed: these values cannot be shown again.
    let guarded = Callback::new(move |()| {
        if kept.get_untracked() {
            close.run(())
        }
    });
    dialog(
        k!(once_title),
        "",
        guarded,
        view! {
            {notice("warn", t!(once_text))}
            <dl class="once">
                {part(k!(cred_role), c.role_id.clone())}
                {part(k!(cred_secret), c.secret_id.clone())}
                {part(k!(access_key), c.access_key_id.clone())}
                {part(k!(cred_aws_secret), c.secret_access_key.clone())}
            </dl>
            {check("kept", k!(once_kept), kept, None)}
            <footer>
                <button type="button" class="btn primary" disabled=move || !kept.get() on:click=move |_| close.run(())>{t!(close)}</button>
            </footer>
        },
    )
}

fn samples() -> impl IntoView {
    let way = RwSignal::new(Way::Rest);
    let lang = RwSignal::new(Lang::DotNet);
    let name = RwSignal::new("erp/prod/sql-app".to_owned());
    let text = Signal::derive(move || {
        sample(lang.get(), way.get(), &browser::origin(), name.get().trim())
    });
    view! {
        <section class="samples">
            <h2>{t!(samples_title)}</h2>
            <p class="hint">{t!(samples_text)}</p>
            <div class="samples-bar">
                {segmented(k!(samples_way), way, vec![(Way::Rest, k!(way_rest)), (Way::Aws, k!(way_aws))])}
                {segmented(k!(samples_lang), lang, vec![
                    (Lang::DotNet, |_| ".NET"), (Lang::Java, |_| "Java"), (Lang::Python, |_| "Python"),
                    (Lang::Node, |_| "Node"), (Lang::PowerShell, |_| "PowerShell"), (Lang::Curl, |_| "curl"),
                ])}
                {field("sample-name", k!(sample_secret), name).mono().required().view()}
            </div>
            <p>{move || t(if way.get() == Way::Aws { k!(way_aws_text) } else { k!(way_rest_text) })()}</p>
            {code_block(text, false)}
            <p class="hint">{move || t(note(lang.get()))()}</p>
        </section>
    }
}
