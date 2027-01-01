//! Evidence for a period: one button, one file of how the controls worked between two days. Below it how long the
//! audit records are kept online.
use crate::i18n::t;
use crate::icons::Icon;
use crate::state::app;
use crate::ui::{Job, fetch, icon_text, show};
use crate::{api, browser, k, t};
use leptos::prelude::*;
use sv_types::*;

const DAY: i64 = 86_400_000;

/// On the audit page, for the people the vault gives the file to. The vault decides what period it takes.
pub fn panel() -> impl IntoView {
    let (from, to) = (RwSignal::new(String::new()), RwSignal::new(String::new()));
    let job = Job::new();
    let days = move || {
        let begin = from.with_untracked(|d| super::secret_edit::day_end(d))? - (DAY - 1);
        let end = to.with_untracked(|d| super::secret_edit::day_end(d))?;
        Some((begin, end))
    };
    let make = move || {
        let Some((begin, end)) = days() else {
            app().say(false, k!(ctl.ev_need_days));
            return;
        };
        job.run(
            move || async move {
                let body = EvidenceRequest {
                    from: begin,
                    to: end,
                };
                api::post_raw("/evidence", &body).await
            },
            |body| {
                if browser::save("evidence.tar", &body) {
                    app().say(true, k!(ctl.ev_made));
                } else {
                    app().say(false, k!(save_failed));
                }
            },
        );
    };
    let date = move |label, value: RwSignal<String>| {
        view! {
            <label class="stacked">
                <span>{t(label)}</span>
                <input type="date" bind:value=value />
            </label>
        }
    };
    app()
        .has_role(&[SystemRole::Owner, SystemRole::Auditor])
        .then(|| {
            view! {
                <section class="part">
                    <h2>{t!(ctl.ev_title)}</h2>
                    <p class="hint">{t!(ctl.ev_lead)}</p>
                    <div class="filters audit-filters">
                        {date(k!(from_day), from)}
                        {date(k!(to_day), to)}
                        {icon_text("btn", Icon::Download, k!(ctl.ev_button), make)}
                    </div>
                    {job.error_line()}
                </section>
                <section class="part">{kept()}</section>
            }
        })
}

/// The owner sets it; the vault refuses what is out of bounds.
fn kept() -> impl IntoView {
    let found = fetch::<Retention>(|| "/settings/audit".into());
    let days = RwSignal::new(String::new());
    let job = Job::new();
    let owner = app().has_role(&[SystemRole::Owner]);
    let save = move || {
        let wanted = days.with_untracked(|d| d.trim().parse::<u32>().ok());
        let Some(wanted) = wanted else {
            app().say(false, k!(ctl.keep_need_days));
            return;
        };
        job.run(
            move || async move {
                let body = Retention { days: wanted };
                api::send::<_, Retention>(api::Verb::Put, "/settings/audit", &body).await
            },
            move |_| {
                app().say(true, k!(ctl.keep_saved));
                found.reload();
            },
        );
    };
    view! {
        <h2>{t!(ctl.keep_title)}</h2>
        <p class="hint">{t!(ctl.keep_lead)}</p>
        {show(found, move |x: Retention| {
            days.set(x.days.to_string());
            view! {
                <div class="filters audit-filters">
                    <label class="stacked">
                        <span>{t!(ctl.keep_days)}</span>
                        <input type="number" min="400" max="3650" bind:value=days disabled=!owner />
                    </label>
                    {owner.then(|| icon_text("btn", Icon::Check, k!(ctl.keep_save), save))}
                </div>
            }
            .into_any()
        })}
        {job.error_line()}
    }
}
