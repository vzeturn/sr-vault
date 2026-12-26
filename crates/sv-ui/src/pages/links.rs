//! First Microsoft sign-ins that wait for an administrator, because the two accounts have different names.
use crate::api;
use crate::i18n::L;
use crate::parts::{Part, on};
use crate::signin::{Codes, after_step_up, confirm_code};
use crate::state::app;
use crate::ui::{Fetch, Job, Load, button, confirm, fail_text, fetch, notice, when};
use crate::{k, t};
use leptos::prelude::*;
use sv_types::*;

/// The link and whether it is to be accepted.
type Asked = Option<(MicrosoftLinkInfo, bool)>;

/// Nothing at all as long as nobody waits.
pub fn waiting() -> impl IntoView {
    if !on(Part::Microsoft) || !app().is_admin_now() {
        return None;
    }
    let list = fetch::<Page<MicrosoftLinkInfo>>(|| "/auth/microsoft/links".into());
    let asked = RwSignal::new(None);
    Some(view! {
        {move || match list.data.get() {
            Load::Ready(p) if !p.items.is_empty() => Some(view! {
                <section class="sheet waiting">
                    <h2>{t!(ms.l_title)}</h2>
                    <p class="lead">{t!(ms.l_text)}</p>
                    <ul class="keys">{p.items.into_iter().map(|i| row(i, asked)).collect_view()}</ul>
                </section>
            }.into_any()),
            Load::Fail(e) => Some(notice("bad", fail_text(e)).into_any()),
            _ => None,
        }}
        {move || asked.get().map(|q| ask(q, asked, list))}
    })
}

fn row(i: MicrosoftLinkInfo, asked: RwSignal<Asked>) -> impl IntoView {
    let (yes, no) = (i.clone(), i.clone());
    let accept = move || {
        let i = yes.clone();
        after_step_up(Callback::new(move |()| asked.set(Some((i.clone(), true)))));
    };
    let names = |parts: [Option<String>; 3]| {
        let mut all: Vec<String> = vec![];
        for p in parts.into_iter().flatten() {
            if !p.is_empty() && !all.contains(&p) {
                all.push(p);
            }
        }
        all.join(", ")
    };
    view! {
        <li>
            <dl class="facts">
                <dt>{t!(ms.l_microsoft)}</dt><dd>{names([Some(i.microsoft_display), i.microsoft_name, None])}</dd>
                <dt>{t!(ms.l_directory)}</dt><dd>{names([Some(i.account_display), Some(i.account_login), i.account_mail])}</dd>
                <dt>{t!(ms.l_since)}</dt><dd>{when(i.requested_at)}</dd>
                <dt>{t!(ms.l_ends)}</dt><dd>{when(i.ends_at)}</dd>
            </dl>
            <div class="actions">
                {button("btn", k!(ms.l_accept), accept)}
                {button("btn quiet-danger", k!(ms.l_refuse), move || asked.set(Some((no.clone(), false))))}
            </div>
        </li>
    }
}

fn ask(
    (i, accept): (MicrosoftLinkInfo, bool),
    asked: RwSignal<Asked>,
    list: Fetch<Page<MicrosoftLinkInfo>>,
) -> impl IntoView {
    let (job, codes) = (Job::new(), Codes::new());
    let close = Callback::new(move |()| asked.set(None));
    let act = Callback::new(move |()| {
        let i = i.clone();
        job.run(
            move || {
                let body = MicrosoftLinkDecision {
                    microsoft: i.microsoft.clone(),
                    account: i.account.clone(),
                    accept,
                    code: accept.then(|| codes.first()),
                    next_code: codes.later(),
                };
                async move { api::post::<_, serde_json::Value>("/auth/microsoft/links", &body).await }
            },
            move |_| {
                let said: L = if accept {
                    k!(ms.l_accepted)
                } else {
                    k!(ms.l_refused)
                };
                asked.set(None);
                app().say(true, said);
                list.reload();
            },
        );
    });
    if accept {
        confirm_code(
            k!(ms.l_accept_title),
            k!(ms.l_accept_text),
            k!(ms.l_accept),
            job,
            codes,
            close,
            act,
        )
        .into_any()
    } else {
        confirm(
            k!(ms.l_refuse_title),
            k!(ms.l_refuse_text),
            k!(ms.l_refuse),
            job,
            close,
            act,
        )
        .into_any()
    }
}
