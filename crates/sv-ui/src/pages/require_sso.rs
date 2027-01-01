//! "Require single sign-on and a second factor": two switches over one stored setting. The server decides; this
//! sheet only says beforehand what stands in the way.
use crate::api::{self, Verb};
use crate::forms::check;
use crate::i18n::{L, t};
use crate::state::app;
use crate::ui::{Job, confirm, fetch, notice, show, submit};
use crate::{k, t};
use leptos::prelude::*;
use sv_types::*;

const PATH: &str = "/settings/sign-in";

pub fn sheet() -> impl IntoView {
    let now = fetch::<SignInRulesState>(|| PATH.into());
    show(now, move |x: SignInRulesState| {
        content(x, Callback::new(move |()| now.reload()))
    })
}

fn why(code: &str) -> Option<L> {
    match code {
        "no_provider" => Some(k!(ms.need_provider)),
        "no_administrator" => Some(k!(ms.need_admin)),
        _ => None,
    }
}

fn content(x: SignInRulesState, saved: Callback<()>) -> impl IntoView {
    let was_only = x.rules.only_provider;
    let only = RwSignal::new(was_only);
    let proved = RwSignal::new(x.rules.second_factor == SecondFactorRule::Proved);
    // The values of the owner for "acr" have no field here: they stay as they are.
    let classes = StoredValue::new(x.rules.acr_values);
    let missing = StoredValue::new(x.missing);
    let job = Job::new();
    let asked = RwSignal::new(false);
    let read = move || SignInRules {
        only_provider: only.get_untracked(),
        second_factor: if proved.get_untracked() {
            SecondFactorRule::Proved
        } else {
            SecondFactorRule::Provider
        },
        acr_values: classes.get_value(),
    };
    let save = move || {
        job.run(
            move || async move {
                api::send::<_, serde_json::Value>(Verb::Put, PATH, &read()).await
            },
            move |_| {
                asked.set(false);
                app().say(true, k!(saved));
                saved.run(());
            },
        );
    };
    let send = move |e: leptos::ev::SubmitEvent| {
        e.prevent_default();
        if only.get_untracked() && !was_only {
            asked.set(true);
        } else {
            save();
        }
    };
    view! {
        <form class="sheet" on:submit=send>
            <h2>{t!(ms.only_title)}</h2>
            <p class="lead">{t!(ms.only_lead)}</p>
            {check("only-provider", k!(ms.only_switch), only, Some(k!(ms.only_switch_hint)))}
            {(!was_only).then(|| {
                missing
                    .get_value()
                    .iter()
                    .filter_map(|code| why(code))
                    .map(|l| notice("info", t(l)))
                    .collect_view()
            })}
            {check("proved", k!(ms.proved_switch), proved, Some(k!(ms.proved_switch_hint)))}
            {job.error_line()}
            <footer>
                {move || if app().has_role(&[SystemRole::Owner]) {
                    submit("btn primary", k!(save), job).into_any()
                } else {
                    notice("info", t!(ms.only_owner)).into_any()
                }}
            </footer>
        </form>
        {move || asked.get().then(|| confirm(
            k!(ms.only_ask),
            k!(ms.only_ask_text),
            k!(ms.only_yes),
            job,
            Callback::new(move |()| asked.set(false)),
            Callback::new(move |()| save()),
        ))}
    }
}
