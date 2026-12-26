//! Edits that make a secret less protected. They wait until a second person approves them.
use crate::api;
use crate::forms::{dialog_end, field};
use crate::i18n::{fill, tx};
use crate::labels;
use crate::state::app;
use crate::ui::{Job, dialog, fetch, notice, secret_name, show, tag, when};
use crate::util::enc;
use crate::{k, t};
use leptos::prelude::*;
use sv_types::*;

fn weakens(list: &[Weakening]) -> impl IntoView + use<> {
    let list = list.to_vec();
    view! { <span class="tags">{list.into_iter().map(|w| tag("gold", labels::weakening(w))).collect_view()}</span> }
}

/// The note in the editor before such a change is sent.
pub fn explain(list: Vec<Weakening>) -> impl IntoView {
    notice(
        "warn",
        view! { <span>{t!(change_needs_two)}</span>{weakens(&list)} },
    )
}

/// Approved, and not made yet: the server lets the one who asked make exactly this edit, once.
fn is_mine_to_make(c: &ChangeRequest, me: &str) -> bool {
    c.state == ApprovalState::Approved && c.requester == me && !c.weakens.is_empty()
}

fn my_name() -> Option<String> {
    app()
        .me
        .with_untracked(|m| m.as_ref().map(|m| m.display.clone()))
}

pub async fn approved(secret: &str) -> Option<ChangeRequest> {
    let me = my_name()?;
    let path = format!("/changes?secret={}", enc(secret));
    let page: Page<ChangeRequest> = api::get(&path).await.ok()?;
    page.items
        .into_iter()
        .find(|c| c.secret_id == secret && is_mine_to_make(c, &me))
}

/// In the details of a secret: somebody asked for a change that is not decided yet, or that still has to be made.
pub fn waiting_for(secret: &str) -> impl IntoView + use<> {
    let id = secret.to_owned();
    let path = format!("/changes?secret={}", enc(&id));
    let list = fetch::<Page<ChangeRequest>>(move || path.clone());
    let me = my_name();
    show(list, move |p: Page<ChangeRequest>| {
        p.items
            .into_iter()
            .filter(|c| c.secret_id == id)
            .filter_map(|c| {
                let mine = me.as_deref().is_some_and(|me| is_mine_to_make(&c, me));
                if mine {
                    let by = c.decided_by.clone().unwrap_or_default();
                    let text = move || fill(tx().live.change_ready, &[("name", &by)]);
                    return Some(notice("good", view! { <span>{text}</span>{weakens(&c.weakens)} }).into_any());
                }
                (c.state == ApprovalState::Waiting).then(|| {
                    notice(
                        "info",
                        view! {
                            <span>{move || fill(tx().change_waiting, &[("name", &c.requester)])}</span>
                            {weakens(&c.weakens)}
                            <a href="#/approvals">{t!(nav_approvals)}</a>
                        },
                    )
                    .into_any()
                })
            })
            .collect_view()
    })
}

/// Section of the page Approvals. Shows nothing while there is nothing.
pub fn section(waiting: RwSignal<bool>) -> impl IntoView {
    let list = fetch::<Page<ChangeRequest>>(|| "/changes".into());
    let asked = RwSignal::new(None::<(ChangeRequest, bool)>);
    let close = Callback::new(move |()| asked.set(None));
    let done = Callback::new(move |()| {
        asked.set(None);
        list.reload();
    });
    view! {
        {show(list, move |p: Page<ChangeRequest>| move || {
            let items: Vec<ChangeRequest> =
                p.items.iter().filter(|c| (c.state == ApprovalState::Waiting) == waiting.get()).cloned().collect();
            (!items.is_empty()).then(|| view! {
                <section class="changes">
                    <h2>{t!(changes_title)}</h2>
                    <ul class="requests">{items.into_iter().map(|c| request(c, asked)).collect_view()}</ul>
                </section>
            })
        })}
        {move || asked.get().map(|(c, yes)| decide(c, yes, close, done))}
    }
}

fn facts(c: &ChangeRequest) -> impl IntoView + use<> {
    let renamed = (c.new_name != c.secret_name).then(|| c.new_name.clone());
    let lower = c
        .weakens
        .contains(&Weakening::SensitivityDown)
        .then_some(c.new_sensitivity);
    view! {
        {weakens(&c.weakens)}
        {renamed.map(|n| view! { <p>{t!(new_name)}": "{secret_name(&n)}</p> })}
        {lower.map(|s| view! { <p>{t!(col_sensitivity)}": "{tag(labels::sensitivity_tone(s), labels::sensitivity(s))}</p> })}
        <p class="quote">{c.reason.clone()}</p>
    }
}

fn request(c: ChangeRequest, asked: RwSignal<Option<(ChangeRequest, bool)>>) -> impl IntoView {
    let own = app()
        .me
        .with_untracked(|m| m.as_ref().is_some_and(|m| m.display == c.requester));
    let href = crate::route::Route::Secrets {
        folder: String::new(),
        id: Some(c.secret_id.clone()),
    }
    .href();
    let (yes, no, who) = (c.clone(), c.clone(), c.requester.clone());
    view! {
        <li>
            <div>
                <a href=href>{secret_name(&c.secret_name)}</a>
                {facts(&c)}
                <p class="quiet">{move || fill(tx().asked_by, &[("name", &who)])}" "{when(c.created_at)}</p>
                {c.decided_by.map(|d| view! { <p class="quiet">{move || fill(tx().decided_by, &[("name", &d)])}</p> })}
            </div>
            <div class="actions">
                {if c.state != ApprovalState::Waiting {
                    tag(labels::approval_tone(c.state), labels::approval(c.state)).into_any()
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

fn decide(
    c: ChangeRequest,
    approve: bool,
    close: Callback<()>,
    done: Callback<()>,
) -> impl IntoView {
    let note = RwSignal::new(String::new());
    let job = Job::new();
    let path = StoredValue::new(format!("/changes/{}/decide", enc(&c.id)));
    let send = move |e: leptos::ev::SubmitEvent| {
        e.prevent_default();
        job.run(
            move || {
                let n = note.get_untracked().trim().to_owned();
                let body = ChangeDecision {
                    approve,
                    note: (!n.is_empty()).then_some(n),
                };
                async move { api::post::<_, ChangeRequest>(&path.get_value(), &body).await }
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
            k!(change_approve_title)
        } else {
            k!(refuse_title)
        },
        "narrow",
        close,
        view! {
            <form on:submit=send>
                <p>{secret_name(&c.secret_name)}</p>
                {facts(&c)}
                {approve.then(|| view! { <p>{t!(change_approve_text)}</p> })}
                {field("note", k!(note), note).view()}
                {dialog_end(job, if approve { k!(approve) } else { k!(refuse) }, close)}
            </form>
        },
    )
}
