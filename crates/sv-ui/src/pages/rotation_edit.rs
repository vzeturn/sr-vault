//! Automatic rotation of one secret, switched on and off at the secret itself, and "change now".
use crate::api::{self, Verb};
use crate::forms::{check, choice, dialog_end, field, problem};
use crate::i18n::{fill, t, tx};
use crate::icons::Icon;
use crate::labels;
use crate::logic::{
    hour_offset, lacks_second_account, rotation_again, rotation_reason, shift_hour,
};
use crate::state::app;
use crate::ui::{Job, Load, confirm, dialog, fail_text, fetch, icon_text, notice, skeleton, when};
use crate::util::{enc, local_parts, utc_parts};
use crate::{k, t};
use leptos::prelude::*;
use std::sync::Arc;
use sv_types::expression::Rule;
use sv_types::*;

/// The form. Hours are those of this computer; the vault keeps them in UTC.
#[derive(Clone, Copy)]
struct Plan {
    on: RwSignal<bool>,
    service: RwSignal<String>,
    strategy: RwSignal<RotationStrategy>,
    days: RwSignal<String>,
    length: RwSignal<String>,
    window: RwSignal<bool>,
    from: RwSignal<String>,
    hours: RwSignal<String>,
    after: RwSignal<bool>,
    /// By an expression of AWS in place of days and a window.
    by_rule: RwSignal<bool>,
    rule: RwSignal<String>,
    /// Empty: the usual length.
    rule_hours: RwSignal<String>,
    offset: i64,
}

fn number(s: RwSignal<String>, r: std::ops::RangeInclusive<u16>) -> Option<u16> {
    s.with(|t| t.trim().parse::<u16>().ok())
        .filter(|n| r.contains(n))
}

impl Plan {
    fn new(old: Option<&RotationConfig>, service: String) -> Self {
        // The clock ticks: read without untrack it would build the form again and lose what was typed.
        let now = untrack(|| app().now());
        let offset = hour_offset(local_parts(now), utc_parts(now));
        let window = old.and_then(|c| c.window);
        let schedule = old.and_then(|c| c.schedule.as_ref());
        let (from, hours) = window.map_or((2, 3), |(at, len)| (shift_hour(at, offset), len));
        Plan {
            on: RwSignal::new(old.is_some()),
            service: RwSignal::new(service),
            strategy: RwSignal::new(old.map_or(RotationStrategy::SingleUser, |c| c.strategy)),
            days: RwSignal::new(old.map_or(30, |c| c.interval_days).to_string()),
            length: RwSignal::new(old.map_or(32, |c| c.password_length).to_string()),
            window: RwSignal::new(old.is_none_or(|c| c.window.is_some())),
            from: RwSignal::new(from.to_string()),
            hours: RwSignal::new(hours.to_string()),
            after: RwSignal::new(old.is_some_and(|c| c.after_reveal)),
            by_rule: RwSignal::new(schedule.is_some()),
            rule: RwSignal::new(schedule.map_or(String::new(), |s| s.expression.clone())),
            rule_hours: RwSignal::new(
                schedule
                    .and_then(|s| s.hours)
                    .map_or(String::new(), |h| h.to_string()),
            ),
            offset,
        }
    }

    fn schedule(self) -> Option<RotationSchedule> {
        let hours = match self.rule_hours.with(|h| h.trim().is_empty()) {
            true => None,
            false => Some(u8::try_from(number(self.rule_hours, 1..=24)?).ok()?),
        };
        Some(RotationSchedule {
            expression: self.rule.with(|r| r.trim().to_owned()),
            hours,
        })
    }

    /// None: something in the form is not right.
    fn config(self) -> Option<RotationConfig> {
        let schedule = match self.by_rule.get() {
            true => Some(self.schedule().filter(|s| Rule::with_window(s).is_ok())?),
            false => None,
        };
        let window = if schedule.is_none() && self.window.get() {
            let hour = |s, r| number(s, r).and_then(|n| u8::try_from(n).ok());
            let at = shift_hour(hour(self.from, 0..=23)?, -self.offset);
            Some((at, hour(self.hours, 1..=24)?))
        } else {
            None
        };
        Some(RotationConfig {
            driver: RotationDriver::Mssql,
            strategy: self.strategy.get(),
            target_id: self.service.get(),
            // The vault sets the days of an expression itself.
            interval_days: match schedule {
                Some(_) => 1,
                None => number(self.days, 1..=1000)?,
            },
            window,
            password_length: number(self.length, 16..=128)?,
            after_reveal: self.after.get(),
            schedule,
            paused: false,
        })
    }

    fn view(self, services: Vec<ServiceItem>, fields: StoredValue<Vec<String>>) -> impl IntoView {
        let two = move || self.strategy.get() == RotationStrategy::AlternatingUsers;
        view! {
            <div class="field">
                <label for="r-service">{t!(rot.service)}</label>
                <select id="r-service" on:change=move |e| self.service.set(event_target_value(&e))>
                    <option value="">{t!(rot.pick)}</option>
                    {services.into_iter().map(|s| {
                        let here = self.service.with_untracked(|x| *x == s.id);
                        view! { <option value=s.id selected=here>{s.name}</option> }
                    }).collect_view()}
                </select>
            </div>
            {choice("r-strategy", k!(rotation_strategy), self.strategy, labels::options(labels::strategy))}
            <p class="hint">{move || if two() { tx().strat_two_hint } else { tx().strat_single_hint }}</p>
            {problem(move || fields.with_value(|f| lacks_second_account(self.strategy.get(), f)).then_some(k!(rot.no_second)))}
            {field("r-length", k!(password_length), self.length).number().required().view()}
            {check("r-by-rule", k!(plan.by_rule), self.by_rule, Some(k!(plan.by_rule_hint)))}
            {move || if self.by_rule.get() { self.rule_view().into_any() } else { self.days_view().into_any() }}
            {check("r-after", k!(rotation_after), self.after, Some(k!(rotation_after_hint)))}
            {problem(move || self.config().is_none().then(|| match self.by_rule.get() && self.schedule().is_none_or(|s| Rule::with_window(&s).is_err()) {
                true => k!(plan.rule_bad),
                false => k!(rotation_bad),
            }))}
        }
    }

    fn rule_view(self) -> impl IntoView {
        // What is wrong, or the next three times of this computer.
        let next = Memo::new(move |_| {
            let (rule, _) = Rule::with_window(&self.schedule()?).ok()?;
            Some(rule.preview(untrack(|| app().now()), 3))
        });
        view! {
            <div class="row">
                {field("r-rule", k!(plan.rule), self.rule).required().view()}
                {field("r-rule-hours", k!(plan.rule_hours), self.rule_hours).number().view()}
            </div>
            <p class="hint">{t!(plan.rule_hint)}</p>
            {move || match next.get() {
                Some(all) => view! {
                    <p class="hint">{t!(plan.next)}</p>
                    <ul class="hint">{all.into_iter().map(|at| view! { <li>{when(at)}</li> }).collect_view()}</ul>
                }.into_any(),
                None => ().into_any(),
            }}
        }
    }

    fn days_view(self) -> impl IntoView {
        view! {
            {field("r-days", k!(rotation_days), self.days).number().required().view()}
            {check("r-window", k!(rotation_window), self.window, None)}
            {move || self.window.get().then(|| view! {
                <div class="row">
                    {field("r-from", k!(window_from), self.from).number().required().view()}
                    {field("r-hours", k!(window_hours), self.hours).number().required().view()}
                </div>
                <p class="hint">{move || {
                    let (f, h) = (number(self.from, 0..=23)?, number(self.hours, 1..=24)?);
                    Some(fill(tx().window_text, &[("from", &format!("{f:02}:00")), ("to", &format!("{:02}:00", (f + h) % 24))]))
                }}</p>
            })}
        }
    }
}

pub fn dialog_for(m: SecretMeta, close: Callback<()>, updated: Callback<()>) -> impl IntoView {
    let base = StoredValue::new(format!("/secrets/{}", enc(&m.id)));
    let now = fetch::<RotationView>(move || format!("{}/rotation", base.get_value()));
    let services = fetch::<Page<ServiceItem>>(|| "/services".into());
    let fields = StoredValue::new(m.fields.clone());
    let run = Job::new();
    let done = Callback::new(move |said: crate::i18n::L| {
        app().say(true, said);
        updated.run(());
        close.run(());
    });
    dialog(
        k!(rotation_plan),
        "",
        close,
        view! {
            {move || match (now.data.get(), services.data.get()) {
                (Load::Ready(v), Load::Ready(p)) => body(v, p.items, base, fields, close, done, run).into_any(),
                (Load::Fail(e), _) | (_, Load::Fail(e)) => view! {
                    {notice("bad", fail_text(e))}
                    {icon_text("btn", Icon::Rotate, k!(retry), move || { now.reload(); services.reload(); })}
                }.into_any(),
                _ => skeleton().into_any(),
            }}
        },
    )
}

/// What a save did: false when the service does not accept the stored login.
async fn save(
    base: String,
    attach: bool,
    config: Arc<RotationConfig>,
) -> Result<Option<CredentialCheck>, api::Fail> {
    if attach {
        let input = AttachService {
            service_id: Some(config.target_id.clone()),
            options: Default::default(),
        };
        let answer: CredentialCheck = api::post(&format!("{base}/service"), &input).await?;
        if !answer.valid {
            return Ok(Some(answer));
        }
    }
    let path = format!("{base}/rotation");
    api::send::<_, RotationConfig>(Verb::Put, &path, &*config).await?;
    Ok(None)
}

fn body(
    v: RotationView,
    services: Vec<ServiceItem>,
    base: StoredValue<String>,
    fields: StoredValue<Vec<String>>,
    close: Callback<()>,
    done: Callback<crate::i18n::L>,
    run: Job,
) -> impl IntoView {
    let bound = v.service.clone();
    let here = bound
        .as_ref()
        .map(|s| s.service_id.clone())
        .unwrap_or_default();
    let usable: Vec<ServiceItem> = services
        .into_iter()
        .filter(|s| s.state == ServiceState::Ready || s.id == here)
        .collect();
    if bound.is_none() && usable.is_empty() {
        return view! {
            {notice("info", t!(rot.no_service))}
            <p><a class="btn" href="#/rotation/services" on:click=move |_| close.run(())>{t!(rot.to_services)}</a></p>
        }
        .into_any();
    }
    let only = (usable.len() == 1).then(|| usable[0].id.clone());
    let first = bound.as_ref().map(|s| s.service_id.clone()).or(only);
    let plan = Plan::new(v.config.as_ref(), first.unwrap_or_default());
    let was_on = v.config.is_some();
    let (again, _) = again(&v);
    let (now, now_text) = if again {
        (k!(retry), k!(rot.again_text))
    } else {
        (k!(rotate_now), k!(rotate_now_text))
    };
    let stale = v.refused.as_deref() == Some("not_checked");
    let bound_id = StoredValue::new(here);
    let refused = RwSignal::new(None::<CredentialCheck>);
    let (job, off) = (Job::new(), Job::new());
    let send = move |e: leptos::ev::SubmitEvent| {
        e.prevent_default();
        refused.set(None);
        if !plan.on.get_untracked() {
            if !was_on {
                close.run(());
                return;
            }
            job.run(
                move || async move {
                    api::delete(&format!("{}/rotation", base.get_value())).await?;
                    Ok(None::<CredentialCheck>)
                },
                move |_| done.run(k!(saved)),
            );
            return;
        }
        if fields.with_value(|f| lacks_second_account(plan.strategy.get_untracked(), f)) {
            return;
        }
        let Some(config) = untrack(|| plan.config()).filter(|c| !c.target_id.is_empty()) else {
            return;
        };
        let attach = stale || bound_id.with_value(|b| *b != config.target_id);
        let config = Arc::new(config);
        job.run(
            move || save(base.get_value(), attach, config.clone()),
            move |answer: Option<CredentialCheck>| match answer {
                Some(a) => refused.set(Some(a)),
                None => done.run(k!(saved)),
            },
        );
    };
    let rotate = move || start(run, base, move || done.run(k!(rotation_started)));
    let unbind = move || {
        off.run(
            move || async move {
                let input = AttachService {
                    service_id: None,
                    options: Default::default(),
                };
                api::post::<_, ()>(&format!("{}/service", base.get_value()), &input).await
            },
            move |()| done.run(k!(saved)),
        );
    };
    let why = v
        .refused
        .filter(|_| bound.is_some())
        .map(|c| rotation_reason(&c));
    let usable = StoredValue::new(usable);
    view! {
        {bound.as_ref().map(|s| view! {
            <p>{t!(rot.service)}": "<strong>{s.service_name.clone()}</strong>", "{t!(rot.account)}": "<span class="mono">{s.account.clone()}</span></p>
        })}
        {why.map(|w| notice("bad", t(w)))}
        {was_on.then(|| view! {
            <div class="run-now">
                <p>{t(now_text)}</p>
                <button type="button" class="btn dark" disabled=move || run.busy.get() on:click=move |_| rotate()>{t(now)}</button>
            </div>
            {run.error_line()}
        })}
        <form on:submit=send>
            {check("r-auto", k!(rot.auto), plan.on, Some(k!(rot.auto_hint)))}
            {move || plan.on.get().then(|| plan.view(usable.get_value(), fields))}
            {move || refused.get().map(|a| {
                let held = a.held_by.clone().map(|name| view! { {t!(rot.held_by)}" "{name} });
                notice("bad", view! { {t!(rot.sign_in_refused)}" "{held} })
            })}
            {(bound.is_some() && !was_on).then(|| view! {
                <div class="more">
                    <button type="button" class="btn" disabled=move || off.busy.get() on:click=move |_| unbind()>{t!(rot.unbind)}</button>
                </div>
                {off.error_line()}
            })}
            {dialog_end(job, k!(save), close)}
        </form>
    }
    .into_any()
}

/// Starts a change at once, from the dialog and from the panel. `base` is the address of the secret.
pub fn start(job: Job, base: StoredValue<String>, done: impl Fn() + Send + Sync + 'static) {
    job.run(
        move || async move {
            api::post::<_, ()>(&format!("{}/rotate", base.get_value()), &()).await
        },
        move |()| done(),
    );
}

/// What a person may do about the last run: (try again, set a new password).
fn again(v: &RotationView) -> (bool, bool) {
    let state = v.summary.as_ref().map(|s| s.state);
    state.map_or((false, false), |s| {
        // Untracked: the form must not be built again when the page learns who is here once more.
        rotation_again(s, v.waiting.as_deref(), untrack(|| app().is_admin()))
    })
}

/// The last run failed: go on with it from the panel of the secret. `base` is the address of the secret.
pub fn failed(base: String, v: &RotationView, updated: Callback<()>) -> impl IntoView + use<> {
    let (again, repair) = again(v);
    let waits = v.waiting.is_some();
    let base = StoredValue::new(base);
    let (job, asking) = (Job::new(), RwSignal::new(false));
    let start = move |repair: bool| {
        job.run(
            move || async move {
                let path = format!("{}/rotate", base.get_value());
                api::post::<_, ()>(&path, &RotateRequest { repair }).await
            },
            move |()| {
                asking.set(false);
                app().say(true, k!(rotation_started));
                updated.run(());
            },
        );
    };
    again.then(|| view! {
        <div class="run-now">
            <p>{if waits { t!(rot.waits).into_any() } else { t!(rot.again_text).into_any() }}</p>
            <button type="button" class="btn dark" disabled=move || job.busy.get() on:click=move |_| start(false)>{t!(retry)}</button>
        </div>
        {repair.then(|| view! { <div class="more">{icon_text("btn small", Icon::Key, k!(rot.repair), move || asking.set(true))}</div> })}
        {move || (!asking.get()).then(|| job.error_line())}
        {move || asking.get().then(|| confirm(k!(rot.repair_title), k!(rot.repair_text), k!(rot.repair), job,
            Callback::new(move |()| asking.set(false)), Callback::new(move |()| start(true))))}
    })
}
