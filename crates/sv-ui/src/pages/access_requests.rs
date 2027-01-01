//! A right for a limited time: ask with a reason and the number of a change ticket, a second person decides, and the right
//! ends by itself. The part is on the page of the approvals.
use crate::api::{self, Verb};
use crate::forms::{check, dialog_end, field, many};
use crate::i18n::{fill, tx};
use crate::icons::Icon;
use crate::labels;
use crate::state::app;
use crate::ui::{Job, blank, button, dialog, fetch, page_head, show, tag, when};
use crate::util::enc;
use crate::{k, t};
use leptos::prelude::*;
use sv_types::*;

pub fn section(waiting: RwSignal<bool>) -> impl IntoView {
    let list = fetch::<Page<AccessRequest>>(|| "/access-requests".into());
    let asking = RwSignal::new(false);
    let deciding = RwSignal::new(None::<(AccessRequest, bool)>);
    let done = Callback::new(move |()| {
        asking.set(false);
        deciding.set(None);
        list.reload();
    });
    view! {
        <div class="section-head">
            <h2 class="views-title">{t!(req.title)}</h2>
            {button("btn", k!(req.ask), move || asking.set(true))}
        </div>
        <p class="hint">{t!(req.lead)}</p>
        {show(list, move |p: Page<AccessRequest>| move || {
            let items: Vec<AccessRequest> = p.items.iter()
                .filter(|r| (r.state == AccessState::Open) == waiting.get()).cloned().collect();
            if items.is_empty() {
                return blank(Icon::Check, k!(req.none), k!(req.none_text), ()).into_any();
            }
            view! { <ul class="requests">{items.into_iter().map(|r| row(r, deciding, done)).collect_view()}</ul> }.into_any()
        })}
        {move || asking.get().then(|| ask(Callback::new(move |()| asking.set(false)), done))}
        {move || deciding.get().map(|(r, yes)| decide(r, yes, Callback::new(move |()| deciding.set(None)), done))}
    }
}

fn state_tag(s: AccessState) -> impl IntoView {
    let (tone, label) = match s {
        AccessState::Open => ("gold", k!(app_waiting)),
        AccessState::Approved => ("good", k!(req.approved)),
        AccessState::Refused => ("bad", k!(req.refused)),
        AccessState::Withdrawn => ("plain", k!(req.withdrawn)),
        AccessState::Expired => ("plain", k!(req.expired)),
    };
    tag(tone, label)
}

/// What is asked for, in one place: the row and the dialog of the decision show the same.
fn asked_for(r: &AccessRequest) -> impl IntoView + use<> {
    let (folder, who, ticket) = (r.folder.clone(), r.requester.clone(), r.ticket.clone());
    let hours = r.hours.to_string();
    view! {
        <span class="mono">{folder}</span>
        <span class="tags">{r.capabilities.iter().map(|c| tag("plain", labels::capability(*c))).collect_view()}</span>
        <p class="quote">{r.reason.clone()}</p>
        <p class="quiet">
            {move || fill(tx().asked_by, &[("name", &who)])}" "{when(r.requested_at)}", "
            {move || fill(tx().req.for_hours, &[("n", &hours)])}
            {(!ticket.is_empty()).then(|| view! { ", "{move || fill(tx().req.ticket_is, &[("ticket", &ticket)])} })}
        </p>
    }
}

fn row(
    r: AccessRequest,
    deciding: RwSignal<Option<(AccessRequest, bool)>>,
    done: Callback<()>,
) -> impl IntoView {
    let own = app()
        .me
        .with_untracked(|m| m.as_ref().is_some_and(|m| m.id == r.requester_id));
    let open = r.state == AccessState::Open;
    let (yes, no) = (r.clone(), r.clone());
    let id = StoredValue::new(r.id.clone());
    let job = Job::new();
    let withdraw = move || {
        job.run(
            move || {
                let path = format!("/access-requests/{}/withdraw", enc(&id.get_value()));
                async move { api::post::<_, AccessRequest>(&path, &()).await }
            },
            move |_| done.run(()),
        );
    };
    view! {
        <li>
            <div>
                {asked_for(&r)}
                {r.decided_by.clone().map(|d| view! {
                    <p class="quiet">{move || fill(tx().decided_by, &[("name", &d)])}
                        {r.ends_at.map(|u| view! { ", "{t!(open_until)}" "{when(u)} })}</p>
                })}
                {(!r.note.is_empty()).then(|| view! { <p class="quote">{r.note.clone()}</p> })}
                {job.error_line()}
            </div>
            <div class="actions">
                {if !open {
                    state_tag(r.state).into_any()
                } else if own {
                    button("btn", k!(req.withdraw), withdraw).into_any()
                } else if app().is_admin() {
                    view! {
                        <button type="button" class="btn" on:click=move |_| deciding.set(Some((no.clone(), false)))>{t!(refuse)}</button>
                        <button type="button" class="btn dark" on:click=move |_| deciding.set(Some((yes.clone(), true)))>{t!(approve)}</button>
                    }.into_any()
                } else {
                    state_tag(r.state).into_any()
                }}
            </div>
        </li>
    }
}

/// A number that is none goes as 0: the server answers with the sentence about the limits.
fn number(text: RwSignal<String>) -> u32 {
    text.get_untracked().trim().parse().unwrap_or(0)
}

fn ask(close: Callback<()>, done: Callback<()>) -> impl IntoView {
    let folder = RwSignal::new(String::new());
    let caps = RwSignal::new(vec![Capability::List, Capability::Reveal]);
    let hours = RwSignal::new("8".to_owned());
    let reason = RwSignal::new(String::new());
    let ticket = RwSignal::new(String::new());
    let job = Job::new();
    let send = move |e: leptos::ev::SubmitEvent| {
        e.prevent_default();
        job.run(
            move || {
                let body = AccessRequestInput {
                    folder: folder.get_untracked().trim().to_owned(),
                    capabilities: caps.get_untracked(),
                    hours: number(hours),
                    reason: reason.get_untracked(),
                    ticket: ticket.get_untracked(),
                };
                async move { api::post::<_, AccessRequest>("/access-requests", &body).await }
            },
            move |_| {
                app().say(true, k!(req.sent));
                done.run(());
            },
        );
    };
    let rights: Vec<_> = labels::options(labels::capability)
        .into_iter()
        .filter(|(c, _)| *c != Capability::Rotate)
        .collect();
    dialog(
        k!(req.ask),
        "narrow",
        close,
        view! {
            <form on:submit=send>
                {field("ask-folder", k!(folder), folder).mono().required().focus().view()}
                {many(k!(col_rights), caps, rights)}
                {field("ask-hours", k!(req.hours), hours).number().hint(k!(req.hours_hint)).required().view()}
                {field("ask-reason", k!(req.reason), reason).area(3).required().view()}
                {field("ask-ticket", k!(req.ticket), ticket).view()}
                {dialog_end(job, k!(req.send), close)}
            </form>
        },
    )
}

fn decide(
    r: AccessRequest,
    approve: bool,
    close: Callback<()>,
    done: Callback<()>,
) -> impl IntoView {
    let hours = RwSignal::new(r.hours.to_string());
    let note = RwSignal::new(String::new());
    let job = Job::new();
    let id = StoredValue::new(r.id.clone());
    let send = move |e: leptos::ev::SubmitEvent| {
        e.prevent_default();
        job.run(
            move || {
                let body = AccessDecision {
                    approve,
                    hours: approve.then(|| number(hours)),
                    note: note.get_untracked().trim().to_owned(),
                };
                let path = format!("/access-requests/{}/decide", enc(&id.get_value()));
                async move { api::post::<_, AccessRequest>(&path, &body).await }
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
                {asked_for(&r)}
                {approve.then(|| field("decide-hours", k!(req.hours), hours).number().hint(k!(req.shorter_only)).view())}
                {field("decide-note", k!(note), note).view()}
                {dialog_end(job, if approve { k!(approve) } else { k!(refuse) }, close)}
            </form>
        },
    )
}

/// On the page of the settings, for an owner: must a request name its ticket?
pub fn ticket_rule() -> impl IntoView {
    let shown = fetch::<AccessRequestSettings>(|| "/settings/access-requests".into());
    view! {
        {page_head(k!(req.title), k!(req.lead), ())}
        {show(shown, move |s: AccessRequestSettings| {
            let required = RwSignal::new(s.ticket_required);
            let job = Job::new();
            let send = move |e: leptos::ev::SubmitEvent| {
                e.prevent_default();
                job.run(
                    move || {
                        let body = AccessRequestSettings { ticket_required: required.get_untracked() };
                        async move { api::send::<_, AccessRequestSettings>(Verb::Put, "/settings/access-requests", &body).await }
                    },
                    move |_| {
                        app().say(true, k!(saved));
                        shown.reload();
                    },
                );
            };
            view! {
                <form on:submit=send>
                    {check("ticket-required", k!(req.ticket_required), required, None)}
                    {job.error_line()}
                    {crate::ui::submit("btn primary", k!(save), job)}
                </form>
            }
        })}
    }
}
