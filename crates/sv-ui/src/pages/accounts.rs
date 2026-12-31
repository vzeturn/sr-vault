//! Local accounts for emergencies, and one-time codes that let a person enrol the second factor.
use super::handover::{enrol_code, handover};
use crate::api::{self, Verb};
use crate::forms::{check, dialog_end, field, many, problem};
use crate::icons::Icon;
use crate::labels;
use crate::state::app;
use crate::ui::{Job, ago, blank, confirm, dialog, fetch, icon_text, show, table, tag};
use crate::util::enc;
use crate::{k, t};
use leptos::prelude::*;
use serde::de::IgnoredAny;
use sv_types::admin::LocalAccountMade;
use sv_types::*;
use zeroize::Zeroize;

pub fn list() -> impl IntoView {
    let list = fetch::<Page<LocalAccount>>(|| "/local-accounts".into());
    let editing = RwSignal::new(None::<Option<LocalAccount>>);
    let enrolling = RwSignal::new(false);
    // The answer of a new account: its code is shown in a dialog of its own.
    let handing = RwSignal::new(None::<LocalAccountMade>);
    let done = Callback::new(move |()| {
        editing.set(None);
        list.reload();
    });
    view! {
        <div class="section-head">
            <p class="hint">{t!(accounts_text)}</p>
            {move || app().is_admin().then(|| view! {
                <span class="actions">
                    {icon_text("btn", Icon::Clock, k!(enrol_make), move || enrolling.set(true))}
                    {icon_text("btn primary", Icon::Plus, k!(account_add), move || editing.set(Some(None)))}
                </span>
            })}
        </div>
        {show(list, move |p: Page<LocalAccount>| {
            if p.items.is_empty() {
                return blank(Icon::People, k!(accounts_none), k!(accounts_none_text), ()).into_any();
            }
            let rows = p.items.into_iter().map(|a| {
                let edit = a.clone();
                view! {
                    <tr>
                        <td><button type="button" class="link strong" on:click=move |_| editing.set(Some(Some(edit.clone())))>{a.username}</button></td>
                        <td class="opt2">{a.display}</td>
                        <td><span class="tags">{a.roles.into_iter().map(|r| tag("ink", labels::role(r))).collect_view()}</span></td>
                        <td class="opt2">{if a.totp_enrolled { tag("good", k!(totp_ready)) } else { tag("warn", k!(totp_missing)) }}</td>
                        <td class="nowrap">{ago(a.last_used)}</td>
                        <td>{if a.enabled { tag("good", k!(enabled)) } else { tag("plain", k!(disabled)) }}</td>
                    </tr>
                }.into_any()
            }).collect();
            let heads = vec![(k!(username), ""), (k!(col_display), "opt2"), (k!(system_role), ""), (k!(second_factor), "opt2"),
                (k!(col_last_used), ""), (k!(col_state), "")];
            table(k!(local_accounts), heads, rows).into_any()
        })}
        {move || editing.get().map(|a| editor(a, Callback::new(move |()| editing.set(None)), done, handing))}
        {move || handing.get().map(|m| handover(m, None, true, k!(help.made_title), Callback::new(move |()| handing.set(None))))}
        {move || enrolling.get().then(|| enrol_code(Callback::new(move |()| enrolling.set(false))))}
    }
}

fn editor(
    old: Option<LocalAccount>,
    close: Callback<()>,
    done: Callback<()>,
    handing: RwSignal<Option<LocalAccountMade>>,
) -> impl IntoView {
    let is_new = old.is_none();
    let id = StoredValue::new(old.as_ref().map(|a| a.id.clone()));
    let user = RwSignal::new(old.as_ref().map(|a| a.username.clone()).unwrap_or_default());
    let shown = RwSignal::new(old.as_ref().map(|a| a.display.clone()).unwrap_or_default());
    let roles = RwSignal::new(old.as_ref().map(|a| a.roles.clone()).unwrap_or_default());
    let on = RwSignal::new(old.as_ref().is_none_or(|a| a.enabled));
    let pass = RwSignal::new(String::new());
    let (job, gone, removing) = (Job::new(), Job::new(), RwSignal::new(false));
    on_cleanup(move || {
        pass.try_update(|p| p.zeroize());
    });
    let pass_ok = move || pass.with(|p| p.chars().count() >= 14 || (p.is_empty() && !is_new));
    let tried = RwSignal::new(false);
    let send = move |e: leptos::ev::SubmitEvent| {
        e.prevent_default();
        tried.set(true);
        if !pass_ok() {
            return;
        }
        job.run(
            move || {
                let p = pass.get_untracked();
                let body = LocalAccountInput {
                    username: user.get_untracked().trim().to_owned(),
                    display: shown.get_untracked().trim().to_owned(),
                    roles: roles.get_untracked(),
                    password: (!p.is_empty()).then_some(p),
                    enabled: on.get_untracked(),
                };
                async move {
                    match id.get_value() {
                        Some(i) => api::send::<_, IgnoredAny>(
                            Verb::Put,
                            &format!("/local-accounts/{}", enc(&i)),
                            &body,
                        )
                        .await
                        .map(|_| None),
                        None => api::post::<_, LocalAccountMade>("/local-accounts", &body)
                            .await
                            .map(Some),
                    }
                }
            },
            move |new| {
                app().say(true, k!(saved));
                if new.is_some() {
                    handing.set(new);
                }
                done.run(());
            },
        );
    };
    let remove = Callback::new(move |()| {
        gone.run(
            move || async move {
                api::delete(&format!(
                    "/local-accounts/{}",
                    enc(&id.get_value().unwrap_or_default())
                ))
                .await
            },
            move |()| {
                app().say(true, k!(removed));
                done.run(());
            },
        );
    });
    view! {
        {dialog(if is_new { k!(account_add) } else { k!(account_edit) }, "", close, view! {
            <form on:submit=send>
                {field("a-user", k!(username), user).mono().required().focus().view()}
                {field("a-shown", k!(col_display), shown).required().view()}
                {many(k!(system_role), roles, labels::options(labels::role))}
                {if is_new {
                    field("a-pass", k!(password), pass).password().auto("new-password").hint(k!(password_rule)).required().view().into_any()
                } else {
                    field("a-pass", k!(password_new), pass).password().auto("new-password").hint(k!(password_keep)).view().into_any()
                }}
                {problem(move || (tried.get() && !pass_ok()).then_some(k!(password_short)))}
                {check("a-on", k!(enabled), on, None)}
                {(!is_new).then(|| view! {
                    <div class="more">{icon_text("btn quiet-danger", Icon::Trash, k!(remove), move || removing.set(true))}</div>
                })}
                {dialog_end(job, k!(save), close)}
            </form>
        })}
        {move || removing.get().then(|| confirm(k!(account_remove_title), k!(account_remove_text), k!(remove), gone,
            Callback::new(move |()| removing.set(false)), remove))}
    }
}
