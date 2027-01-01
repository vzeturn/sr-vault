//! Removing a secret: how long it can still be restored, and the day it is gone.
use crate::api;
use crate::i18n::tx;
use crate::secret_logic::{WAIT_DAYS, purge_day, wait_days};
use crate::state::app;
use crate::ui::{Job, button, dialog, when};
use crate::{k, t};
use leptos::prelude::*;

pub fn dialog_for(
    path: String,
    revision: u64,
    close: Callback<()>,
    done: Callback<()>,
) -> impl IntoView {
    let job = Job::new();
    let days = RwSignal::new(*WAIT_DAYS.end());
    let path = StoredValue::new(path);
    // Read once: the ticking clock would build the dialog again.
    let now = untrack(|| app().now());
    let remove = move || {
        job.run(
            move || async move {
                let at = format!("{}?days={}", path.get_value(), days.get_untracked());
                api::delete_seen(&at, revision).await
            },
            move |()| {
                app().say(true, k!(secret_removed));
                done.run(());
            },
        );
    };
    let body = view! {
        <p>{t!(life.remove_text)}</p>
        <div class="field">
            <label for="s-wait">{t!(life.wait)}</label>
            <select id="s-wait" on:change=move |e| days.set(wait_days(&event_target_value(&e)))>
                {WAIT_DAYS.map(|d| view! {
                    <option value=d.to_string() selected=d == *WAIT_DAYS.end()>{d}" "{move || tx().life.days}</option>
                }).collect_view()}
            </select>
        </div>
        <dl class="facts">
            <dt>{t!(life.gone_on)}</dt>
            <dd>{move || when(purge_day(now, days.get()))}</dd>
        </dl>
        {job.error_line()}
        <footer>
            {button("btn", k!(cancel), move || close.run(()))}
            <button type="button" class="btn danger" disabled=move || job.busy.get() on:click=move |_| remove()>{t!(remove)}</button>
        </footer>
    };
    dialog(k!(secret_remove_title), "narrow", close, body)
}
