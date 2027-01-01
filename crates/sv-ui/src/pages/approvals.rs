use crate::api;
use crate::forms::{choice, dialog_end, field, segmented};
use crate::i18n::{fill, tx};
use crate::icons::Icon;
use crate::labels;
use crate::pages::{access_requests, changes, config_changes};
use crate::route::Route;
use crate::state::app;
use crate::ui::{Job, blank, dialog, fetch, notice, page_head, secret_name, show, tag, when};
use crate::{k, t};
use leptos::prelude::*;
use sv_types::*;

pub fn page() -> impl IntoView {
    let list = fetch::<Page<Approval>>(|| "/approvals".into());
    let waiting = RwSignal::new(true);
    let asked = RwSignal::new(None::<(Approval, bool)>);
    view! {
        {page_head(k!(nav_approvals), k!(approvals_lead),
            segmented(k!(col_state), waiting, vec![(true, k!(app_waiting)), (false, k!(approvals_done))]))}
        {changes::section(waiting)}
        <section class="part">{access_requests::section(waiting)}</section>
        <section class="part">{config_changes::waiting_section(waiting)}</section>
        <h2 class="views-title">{t!(views_title)}</h2>
        {show(list, move |p: Page<Approval>| move || {
            let items: Vec<Approval> =
                p.items.iter().filter(|a| (a.state == ApprovalState::Waiting) == waiting.get()).cloned().collect();
            if items.is_empty() {
                return blank(Icon::Check, k!(approvals_none), k!(approvals_none_text), ()).into_any();
            }
            view! { <ul class="requests">{items.into_iter().map(|a| request(a, asked)).collect_view()}</ul> }.into_any()
        })}
        {move || asked.get().map(|(a, yes)| decide(a, yes, Callback::new(move |()| asked.set(None)), Callback::new(move |()| {
            asked.set(None);
            list.reload();
        })))}
    }
}

fn request(a: Approval, asked: RwSignal<Option<(Approval, bool)>>) -> impl IntoView {
    let me = app()
        .me
        .with_untracked(|m| m.as_ref().map(|m| m.display.clone()));
    let own = me.as_deref() == Some(a.requester.as_str());
    let href = Route::Secrets {
        folder: String::new(),
        id: Some(a.secret_id.clone()),
    }
    .href();
    let (yes, no) = (a.clone(), a.clone());
    let who = a.requester.clone();
    view! {
        <li>
            <div>
                <a href=href>{secret_name(&a.secret_name)}</a>
                {a.change.as_ref().map(lowers)}
                <p class="quote">{a.reason.clone()}</p>
                <p class="quiet">{move || fill(tx().asked_by, &[("name", &who)])}" "{when(a.created_at)}</p>
                {a.decided_by.clone().map(|d| view! {
                    <p class="quiet">{move || fill(tx().decided_by, &[("name", &d)])}
                        {a.release_until.map(|u| view! { ", "{t!(open_until)}" "{when(u)} })}</p>
                })}
            </div>
            <div class="actions">
                {if a.state != ApprovalState::Waiting {
                    tag(labels::approval_tone(a.state), labels::approval(a.state)).into_any()
                } else if own {
                    view! { <p class="quiet">{t!(own_request)}</p> }.into_any()
                } else {
                    view! {
                        <button type="button" class="btn" on:click=move |_| asked.set(Some((no.clone(), false)))>{t!(refuse)}</button>
                        <button type="button" class="btn dark" on:click=move |_| asked.set(Some((yes.clone(), true)))>{t!(approve)}</button>
                    }.into_any()
                }}
            </div>
        </li>
    }
}

/// Such a request must not look like one for a value. The vault keeps them under "changes"; this is for a server that does not.
fn lowers(c: &ProtectionChange) -> impl IntoView + use<> {
    let (name, s) = (c.name.clone(), c.sensitivity);
    view! {
        {notice("warn", t!(live.lowers))}
        <p>{t!(new_name)}": "{secret_name(&name)}</p>
        <p>{t!(col_sensitivity)}": "{tag(labels::sensitivity_tone(s), labels::sensitivity(s))}</p>
    }
}

fn decide(a: Approval, approve: bool, close: Callback<()>, done: Callback<()>) -> impl IntoView {
    let minutes = RwSignal::new(30u32);
    let note = RwSignal::new(String::new());
    let job = Job::new();
    let id = StoredValue::new(a.id.clone());
    let send = move |e: leptos::ev::SubmitEvent| {
        e.prevent_default();
        job.run(
            move || {
                let n = note.get_untracked().trim().to_owned();
                let body = ApprovalDecision {
                    approve,
                    minutes: minutes.get_untracked(),
                    note: (!n.is_empty()).then_some(n),
                };
                let path = format!("/approvals/{}/decide", crate::util::enc(&id.get_value()));
                async move { api::post::<_, Approval>(&path, &body).await }
            },
            move |_| {
                app().say(
                    true,
                    if approve {
                        k!(approved_ok)
                    } else {
                        k!(refused_ok)
                    },
                );
                done.run(());
            },
        );
    };
    dialog(
        if approve {
            k!(approve_title)
        } else {
            k!(refuse_title)
        },
        "narrow",
        close,
        view! {
            <form on:submit=send>
                <p>{secret_name(&a.secret_name)}</p>
                {a.change.as_ref().map(lowers)}
                <p class="quote">{a.reason}</p>
                {approve.then(|| choice("minutes", k!(release_for), minutes,
                    vec![(15, k!(min_15)), (30, k!(min_30)), (60, k!(min_60)), (240, k!(min_240))]))}
                {field("note", k!(note), note).view()}
                {dialog_end(job, if approve { k!(approve) } else { k!(refuse) }, close)}
            </form>
        },
    )
}
