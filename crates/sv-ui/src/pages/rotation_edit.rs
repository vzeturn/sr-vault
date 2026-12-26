//! Rotation plan of one secret, and "change now".
use crate::api::{self, Verb};
use crate::forms::{check, choice, dialog_end, field, problem};
use crate::i18n::{fill, tx};
use crate::icons::Icon;
use crate::labels;
use crate::state::app;
use crate::ui::{Fetch, Job, Load, dialog, fail_text, fetch, icon_text, notice, skeleton};
use crate::util::enc;
use crate::{k, t};
use leptos::prelude::*;
use sv_types::*;

pub fn dialog_for(m: SecretMeta, close: Callback<()>, updated: Callback<()>) -> impl IntoView {
    let has = m.rotation.is_some();
    let base = StoredValue::new(format!("/secrets/{}", enc(&m.id)));
    let now = fetch::<Option<RotationConfig>>(move || format!("{}/rotation", base.get_value()));
    let targets = fetch::<Page<RotationTarget>>(|| "/rotation-targets".into());
    let run = Job::new();
    let rotate = move || {
        run.run(
            move || async move {
                api::post::<_, ()>(&format!("{}/rotate", base.get_value()), &()).await
            },
            move |()| {
                app().say(true, k!(rotation_started));
                updated.run(());
                close.run(());
            },
        );
    };
    dialog(
        k!(rotation_plan),
        "",
        close,
        view! {
            {has.then(|| view! {
                <div class="run-now">
                    <p>{t!(rotate_now_text)}</p>
                    <button type="button" class="btn dark" disabled=move || run.busy.get() on:click=move |_| rotate()>{t!(rotate_now)}</button>
                </div>
                {run.error_line()}
            })}
            {move || match (now.data.get(), targets.data.get()) {
                (Load::Ready(c), Load::Ready(p)) if !p.items.is_empty() => form(c, p.items, base, close, updated).into_any(),
                (Load::Ready(_), Load::Ready(_)) => view! {
                    <p>{t!(targets_needed)}</p><p><a class="btn" href="#/rotation" on:click=move |_| close.run(())>{t!(targets)}</a></p>
                }.into_any(),
                (Load::Fail(e), _) | (_, Load::Fail(e)) => view! {
                    {notice("bad", fail_text(e))}
                    {icon_text("btn", Icon::Rotate, k!(retry), move || { retry(now); retry(targets); })}
                }.into_any(),
                _ => skeleton().into_any(),
            }}
        },
    )
}

fn retry<T: Clone + Send + Sync + 'static>(f: Fetch<T>) {
    f.reload();
}

fn form(
    old: Option<RotationConfig>,
    targets: Vec<RotationTarget>,
    base: StoredValue<String>,
    close: Callback<()>,
    updated: Callback<()>,
) -> impl IntoView {
    let at = old
        .as_ref()
        .and_then(|c| targets.iter().position(|x| x.id == c.target_id))
        .unwrap_or(0);
    let target = RwSignal::new(at);
    let list = StoredValue::new(targets.clone());
    let strategy = RwSignal::new(
        old.as_ref()
            .map_or(RotationStrategy::SingleUser, |c| c.strategy),
    );
    let days = RwSignal::new(old.as_ref().map_or(30, |c| c.interval_days).to_string());
    let length = RwSignal::new(old.as_ref().map_or(32, |c| c.password_length).to_string());
    let window = RwSignal::new(old.as_ref().is_none_or(|c| c.window.is_some()));
    let (from, hours) = old.as_ref().and_then(|c| c.window).unwrap_or((2, 3));
    let (from, hours) = (
        RwSignal::new(from.to_string()),
        RwSignal::new(hours.to_string()),
    );
    let after = RwSignal::new(old.as_ref().is_some_and(|c| c.after_reveal));
    let job = Job::new();
    let within = |s: RwSignal<String>, r: std::ops::RangeInclusive<u16>| {
        s.with(|t| t.parse::<u16>().is_ok_and(|n| r.contains(&n)))
    };
    let ok = move || {
        within(days, 1..=3650)
            && within(length, 16..=128)
            && (!window.get() || (within(from, 0..=23) && within(hours, 1..=24)))
    };
    let send = move |e: leptos::ev::SubmitEvent| {
        e.prevent_default();
        let Some(chosen) = list
            .with_value(|l| l.get(target.get_untracked()).cloned())
            .filter(|_| ok())
        else {
            return;
        };
        let num = |s: RwSignal<String>| s.get_untracked().parse::<u16>().unwrap_or(0);
        let body = std::sync::Arc::new(RotationConfig {
            driver: chosen.driver,
            strategy: strategy.get_untracked(),
            target_id: chosen.id,
            interval_days: num(days),
            window: window
                .get_untracked()
                .then(|| (num(from) as u8, num(hours) as u8)),
            password_length: num(length),
            after_reveal: after.get_untracked(),
        });
        job.run(
            move || {
                let body = body.clone();
                async move {
                    api::send::<_, RotationConfig>(
                        Verb::Put,
                        &format!("{}/rotation", base.get_value()),
                        &*body,
                    )
                    .await
                }
            },
            move |_| {
                app().say(true, k!(saved));
                updated.run(());
                close.run(());
            },
        );
    };
    let two = Memo::new(move |_| strategy.get() == RotationStrategy::AlternatingUsers);
    view! {
        <form on:submit=send>
            <div class="field">
                <label for="r-target">{t!(target)}</label>
                <select id="r-target" on:change=move |e| target.set(event_target_value(&e).parse().unwrap_or(0))>
                    {targets.into_iter().enumerate().map(|(i, x)| view! { <option value=i.to_string() selected=i == at>{x.name}</option> }).collect_view()}
                </select>
            </div>
            {choice("r-strategy", k!(rotation_strategy), strategy, labels::options(labels::strategy))}
            <p class="hint">{move || if two.get() { tx().strat_two_hint } else { tx().strat_single_hint }}</p>
            <div class="row">
                {field("r-days", k!(rotation_days), days).number().required().view()}
                {field("r-length", k!(password_length), length).number().required().view()}
            </div>
            {check("r-window", k!(rotation_window), window, None)}
            {move || window.get().then(|| view! {
                <div class="row">
                    {field("r-from", k!(window_from), from).number().required().view()}
                    {field("r-hours", k!(window_hours), hours).number().required().view()}
                </div>
                <p class="hint">{move || {
                    let (f, h) = (from.get().parse::<u16>().unwrap_or(0), hours.get().parse::<u16>().unwrap_or(0));
                    fill(tx().window_text, &[("from", &format!("{:02}:00", f % 24)), ("to", &format!("{:02}:00", (f + h) % 24))])
                }}</p>
            })}
            {check("r-after", k!(rotation_after), after, Some(k!(rotation_after_hint)))}
            {problem(move || (!ok()).then_some(k!(rotation_bad)))}
            {dialog_end(job, k!(save), close)}
        </form>
    }
}
