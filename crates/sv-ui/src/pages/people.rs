//! People and the accounts that belong to them. Names never decide that two accounts are one person.
use super::handover::enrol_code;
use crate::api;
use crate::forms::{dialog_end, problem};
use crate::i18n::{L, t};
use crate::icons::Icon;
use crate::labels;
use crate::state::app;
use crate::ui::{Job, ago, blank, confirm, dialog, fetch, icon_text, notice, show, table, tag};
use crate::{k, t};
use leptos::prelude::*;
use sv_types::*;

pub fn list() -> impl IntoView {
    let list = fetch::<Page<Person>>(|| "/people".into());
    let linking = RwSignal::new(false);
    let enrolling = RwSignal::new(false);
    let ending = RwSignal::new(None::<Id>);
    let job = Job::new();
    let unlink = Callback::new(move |()| {
        let Some(identity) = ending.get_untracked() else {
            return;
        };
        job.run(
            move || {
                let body = UnlinkInput {
                    identity: identity.clone(),
                };
                async move { api::post::<_, ()>("/people/unlink", &body).await }
            },
            move |()| {
                ending.set(None);
                app().say(true, k!(saved));
                list.reload();
            },
        );
    });
    view! {
        {super::links::waiting()}
        <div class="section-head">
            <p class="hint">{t!(people_text)}</p>
            {move || app().is_admin().then(|| view! {
                <span class="actions">
                    {icon_text("btn", Icon::Clock, k!(enrol_make), move || enrolling.set(true))}
                    {icon_text("btn primary", Icon::Plus, k!(link), move || linking.set(true))}
                </span>
            })}
        </div>
        {show(list, move |p: Page<Person>| {
            if p.items.is_empty() {
                return blank(Icon::People, k!(people_none), k!(people_none_text), ()).into_any();
            }
            let all = StoredValue::new(p.items.clone());
            let rows = p.items.into_iter().map(|p| row(p, ending)).collect();
            let heads = vec![(k!(col_who), ""), (k!(accounts_of), ""), (k!(link_state), ""), (k!(col_last_used), "opt")];
            view! {
                {table(k!(people), heads, rows)}
                {move || linking.get().then(|| link(all.get_value(), Callback::new(move |()| linking.set(false)),
                    Callback::new(move |()| { linking.set(false); list.reload(); })))}
            }.into_any()
        })}
        {move || ending.get().map(|_| confirm(k!(unlink_title), k!(unlink_text), k!(unlink), job,
            Callback::new(move |()| ending.set(None)), unlink))}
        {move || enrolling.get().then(|| enrol_code(Callback::new(move |()| enrolling.set(false))))}
        {move || app().is_admin().then(super::group_check::card)}
    }
}

fn row(p: Person, ending: RwSignal<Option<Id>>) -> AnyView {
    let used = p.identities.iter().filter_map(|i| i.last_used).max();
    let source = p.identities.iter().find_map(|i| i.linked);
    // A link made by the sign-in service comes back with the next sign-in, so it cannot be removed here.
    let by_hand = p
        .identities
        .iter()
        .find(|i| {
            matches!(
                i.linked,
                Some(LinkSource::Administrator | LinkSource::Password)
            )
        })
        .map(|i| i.id.clone());
    view! {
        <tr>
            <td>{p.display}</td>
            <td><ul class="accounts">{p.identities.into_iter().map(|i| view! {
                <li>{tag("plain", labels::method(i.method))}" "<span class="mono breaks">{i.account}</span></li>
            }).collect_view()}</ul></td>
            <td><span class="link-state">
                {match source {
                    Some(LinkSource::Claim) => tag("good", k!(link_claim)).into_any(),
                    Some(LinkSource::Administrator) => tag("good", k!(link_admin)).into_any(),
                    Some(LinkSource::Password) => tag("good", k!(live.link_password)).into_any(),
                    None => tag("plain", k!(link_none)).into_any(),
                }}
                {by_hand.filter(|_| app().is_admin()).map(|id| view! {
                    <button type="button" class="link" on:click=move |_| ending.set(Some(id.clone()))>{t!(unlink)}</button>
                })}
            </span></td>
            <td class="opt nowrap">{ago(used)}</td>
        </tr>
    }
    .into_any()
}

/// Accounts of one kind that are not linked yet, with the name of the person.
fn open_accounts(people: &[Person], method: AuthMethod) -> Vec<(Id, String)> {
    people
        .iter()
        .flat_map(|p| p.identities.iter().map(move |i| (p, i)))
        .filter(|(_, i)| i.method == method && i.linked.is_none())
        .map(|(p, i)| (i.id.clone(), format!("{} ({})", i.account, p.display)))
        .collect()
}

pub(super) fn pick(
    id: &'static str,
    label: L,
    value: RwSignal<String>,
    options: Vec<(Id, String)>,
) -> impl IntoView {
    view! {
        <div class="field">
            <label for=id>{t(label)}</label>
            <select id=id required on:change=move |e| value.set(event_target_value(&e))>
                <option value="">{t!(link_pick)}</option>
                {options.into_iter().map(|(v, text)| view! { <option value=v>{text}</option> }).collect_view()}
            </select>
        </div>
    }
}

fn link(people: Vec<Person>, close: Callback<()>, done: Callback<()>) -> impl IntoView {
    let (saml, ldap) = (RwSignal::new(String::new()), RwSignal::new(String::new()));
    let tried = RwSignal::new(false);
    let job = Job::new();
    let ok = move || !saml.with(String::is_empty) && !ldap.with(String::is_empty);
    let send = move |e: leptos::ev::SubmitEvent| {
        e.prevent_default();
        tried.set(true);
        if !ok() {
            return;
        }
        job.run(
            move || {
                let body = LinkInput {
                    saml: saml.get_untracked(),
                    ldap: ldap.get_untracked(),
                };
                async move { api::post::<_, Person>("/people/link", &body).await }
            },
            move |_| {
                app().say(true, k!(link_ok));
                done.run(());
            },
        );
    };
    dialog(
        k!(link_title),
        "",
        close,
        view! {
            <form on:submit=send novalidate>
                {notice("warn", t!(link_text))}
                {pick("link-saml", k!(link_saml), saml, open_accounts(&people, AuthMethod::Saml))}
                {pick("link-ldap", k!(link_ldap), ldap, open_accounts(&people, AuthMethod::Ldap))}
                {problem(move || (tried.get() && !ok()).then_some(k!(link_pick_both)))}
                {dialog_end(job, k!(link), close)}
            </form>
        },
    )
}
