//! The check of the groups in the directory, for the accounts that are signed in or hold a right through a group.
use crate::api::{self, Verb};
use crate::forms::{field, problem};
use crate::i18n::{fill, tx};
use crate::pages::settings::{form_then, s};
use crate::said::said;
use crate::state::app;
use crate::ui::{Job, fetch, notice, show, when};
use crate::{k, t};
use leptos::prelude::*;
use sv_types::outside::{GroupSettings, GroupStatus};

fn parse_hours(text: &str) -> Option<u8> {
    text.trim().parse().ok().filter(|hours| *hours <= 24)
}

pub fn card() -> impl IntoView {
    let now = fetch::<GroupStatus>(|| "/directory-check".into());
    show(now, move |x: GroupStatus| {
        view(x, Callback::new(move |()| now.reload()))
    })
}

fn view(x: GroupStatus, reload: Callback<()>) -> impl IntoView {
    let hours = s(&x.settings.hours.to_string());
    let ok = move || hours.with(|v| parse_hours(v).is_some());
    let read = move || GroupSettings {
        hours: hours
            .with_untracked(|v| parse_hours(v))
            .unwrap_or(x.settings.hours),
    };
    let job = Job::new();
    let ask = move |_| {
        job.run(
            || async { api::send::<_, GroupStatus>(Verb::Post, "/directory-check", &()).await },
            move |_| reload.run(()),
        );
    };
    let blocked = x.blocked.clone().map(|why| {
        notice("warn", move || {
            said(app().lang.get(), &why).unwrap_or_else(|| why.clone())
        })
    });
    // While the check is blocked the counts are not those of the time shown.
    let good = x.blocked.is_none();
    let last = x.last_at.map(|at| {
        let counts = [x.asked, x.gone, x.changed].map(|n| n.to_string());
        view! {
            <p class="hint">
                {t!(out.last)}" "{when(at)}". "
                {good.then_some(move || {
                    let [asked, gone, changed] = &counts;
                    fill(tx().out.result, &[("asked", asked), ("gone", gone), ("changed", changed)])
                })}
            </p>
        }
    });
    let available = x.available;
    view! {
        {form_then(
            k!(out.groups),
            k!(out.groups_lead),
            "/directory-check",
            false,
            ok,
            read,
            view! {
                {field("group-hours", k!(out.hours), hours).number().required().view()}
                {problem(move || (!ok()).then_some(k!(out.hours_bad)))}
            },
            reload,
        )}
        <div class="sheet">
            {(!available).then(|| notice("info", t!(out.no_directory)))}
            {blocked}
            {last}
            {available.then(|| view! {
                <p><button type="button" class="btn" disabled=move || job.busy.get() on:click=ask>{t!(out.check_now)}</button></p>
            })}
            {job.error_line()}
        </div>
    }
}
