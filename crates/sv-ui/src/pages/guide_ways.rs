//! What is always there in the guide, quiet: the ways out of a dead end (another owner password, start
//! again, where the setup code is) and the clock of the server (docs/adr/0006).
use crate::api;
use crate::browser;
use crate::forms::{dialog_end, field, problem};
use crate::guide::{self, At, Unit};
use crate::i18n::{L, fill, t, tx};
use crate::pages::guide::Guide;
use crate::state::{Away, Phase, app};
use crate::ui::{Job, dialog, notice, submit};
use crate::util::{date_time_s, pc_now};
use crate::{k, t};
use leptos::prelude::*;
use serde::de::IgnoredAny;
use sv_types::admin::{SetupClockRequest, SetupCodeRequest, SetupOwnerRequest};
use zeroize::Zeroize;

/// The setup code: the one the page still holds, else what was typed.
pub fn setup_code(typed: RwSignal<String>) -> String {
    let held = guide::held_code();
    if held.is_empty() {
        typed.get_untracked().trim().to_owned()
    } else {
        held.to_string()
    }
}

fn code_field(id: &'static str, code: RwSignal<String>) -> impl IntoView {
    guide::held_code().is_empty().then(|| {
        field(id, k!(setup.code), code)
            .mono()
            .hint(k!(place.code_where))
            .required()
            .view()
    })
}

fn words(diff: i64) -> String {
    let (n, unit) = guide::span(diff);
    let unit = match unit {
        Unit::Seconds => tx().setup.seconds,
        Unit::Minutes => tx().setup.minutes,
        Unit::Hours => tx().setup.hours,
        Unit::Days => tx().setup.days,
    };
    let d = fill(unit, &[("n", &n.to_string())]);
    let line = if diff > 0 {
        tx().setup.clock_ahead
    } else {
        tx().setup.clock_behind
    };
    fill(line, &[("d", &d)])
}

/// When the clocks are far apart, or a right code was refused for it.
fn clock_shown() -> Memo<bool> {
    let off = move || {
        let here = pc_now();
        guide::clock_off(here.saturating_add(app().offset.get()), here)
    };
    Memo::new(move |_| app().clock_differs.get() || off().is_some())
}

fn can_set_clock(guide: Guide) -> Memo<bool> {
    Memo::new(move |_| {
        guide
            .progress
            .with(|p| p.as_ref().is_some_and(|p| p.can_set_clock))
    })
}

pub fn clock_block(guide: Guide) -> impl IntoView {
    let shown = clock_shown();
    move || shown.get().then(|| clock(guide))
}

/// The setup code in a step of the guide. One field on a page: while the clock help asks for it,
/// the step does not.
pub fn step_code(guide: Guide, id: &'static str, focus: bool) -> impl IntoView {
    let (shown, can) = (clock_shown(), can_set_clock(guide));
    move || {
        (!(shown.get() && can.get()) && guide::held_code().is_empty()).then(|| {
            let asked = field(id, k!(setup.code), guide.code)
                .mono()
                .hint(k!(place.code_where))
                .required();
            if focus {
                asked.focus().view()
            } else {
                asked.view()
            }
        })
    }
}

/// What the two clocks show, how far apart they are and why that matters.
fn clock_facts() -> impl IntoView {
    let times = move || {
        let here = pc_now();
        let server = here.saturating_add(app().offset.get());
        let lang = app().lang.get();
        fill(
            tx().setup.clock_times,
            &[
                ("server", &date_time_s(server, lang)),
                ("here", &date_time_s(here, lang)),
            ],
        )
    };
    let diff = move || {
        app().lang.track();
        words(app().offset.get())
    };
    view! {
        <h2>{t!(setup.clock_title)}</h2>
        <p>{times}</p>
        <p>{diff}</p>
        <p>{t!(setup.clock_why)}</p>
    }
}

/// Beside a refused six digit code: the server only says "wrong", so the page compares the clocks itself.
/// The guide has its own block, with the button that sets the clock, so nothing is added there.
pub fn clock_note() -> impl IntoView {
    let off = Memo::new(move |_| {
        let here = pc_now();
        guide::clock_off(here.saturating_add(app().offset.get()), here).is_some()
    });
    move || {
        (off.get() && app().phase() != Phase::Setup).then(|| {
            notice(
                "warn",
                view! { {clock_facts()}<p>{t!(place.clock_ask)}</p> },
            )
        })
    }
}

/// The server has been away for long. Its certificate may be new, so only a reload reaches it again.
pub fn reload_after(slow: RwSignal<bool>) -> impl IntoView {
    move || {
        slow.get().then(|| {
            view! {
                <div class="stack reload">
                    <p>{t!(setup.reload_hint)}</p>
                    <button type="button" class="btn wide" on:click=move |_| browser::reload()>{t!(setup.reload)}</button>
                </div>
            }
        })
    }
}

fn clock(guide: Guide) -> impl IntoView {
    let job = Job::new();
    let can = can_set_clock(guide);
    let send = move |e: leptos::ev::SubmitEvent| {
        e.prevent_default();
        job.run(
            move || {
                let body = SetupClockRequest {
                    setup_code: setup_code(guide.code),
                    time: pc_now(),
                };
                async move { api::post::<_, IgnoredAny>("/setup/clock", &body).await }
            },
            move |_| {
                // The server took the code: the steps do not ask for it again.
                let mut typed = setup_code(guide.code);
                guide::hold_code(&typed);
                typed.zeroize();
                guide.code.update(|c| c.zeroize());
                app().clock_differs.set(false);
                app().say(true, k!(setup.clock_done));
                app().load_status();
            },
        );
    };
    view! {
        <section class="clock">
            {notice("warn", clock_facts())}
            {move || if can.get() {
                view! {
                    <form on:submit=send>
                        {guide::held_code().is_empty().then(|| view! { <p>{t!(setup.clock_first)}</p> })}
                        {code_field("clock-code", guide.code)}
                        {job.error_line()}
                        {submit("btn", k!(setup.clock_set), job)}
                    </form>
                }
                .into_any()
            } else {
                view! { <p>{t!(place.clock_by_hand)}</p> }.into_any()
            }}
        </section>
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Open {
    Nothing,
    Owner,
    Again,
}

pub fn ways(guide: Guide, at: Memo<At>) -> impl IntoView {
    let open = RwSignal::new(Open::Nothing);
    let where_code = RwSignal::new(false);
    let close = Callback::new(move |()| open.set(Open::Nothing));
    // Before the first step there is nothing to start again, and a sealed vault changes no account.
    let begun = Memo::new(move |_| !matches!(at.get(), At::Wait | At::Keys));
    // Until the shares are typed back nobody signs in, so nobody misses a password or a phone.
    let has_owner = Memo::new(move |_| begun.get() && at.get() != At::Shares);
    let unsealed = Memo::new(move |_| app().status.with(|s| s.as_ref().is_some_and(|s| !s.sealed)));
    let link = |label: L, on: Callback<()>| {
        view! { <button type="button" class="link" on:click=move |_| on.run(())>{t(label)}</button> }
    };
    view! {
        <nav class="ways" aria-label=t(k!(setup.ways))>
            {move || (has_owner.get() && unsealed.get())
                .then(|| link(k!(setup.way_owner), Callback::new(move |()| open.set(Open::Owner))))}
            {move || begun.get()
                .then(|| link(k!(setup.way_again), Callback::new(move |()| open.set(Open::Again))))}
            <button type="button" class="link" aria-expanded=move || where_code.get().to_string()
                on:click=move |_| where_code.update(|w| *w = !*w)>{t!(setup.way_code)}</button>
            {move || where_code.get().then(|| view! { <p class="hint">{t!(place.code_missing)}</p> })}
        </nav>
        {move || match open.get() {
            Open::Nothing => ().into_any(),
            Open::Owner => dialog(k!(setup.owner_title), "narrow", close, owner_form(guide, close)).into_any(),
            Open::Again => dialog(k!(setup.again_q), "narrow", close, again_form(close)).into_any(),
        }}
    }
}

/// A forgotten password, a lost phone or a wrong name: the owner account is made anew.
fn owner_form(guide: Guide, close: Callback<()>) -> impl IntoView {
    let code = RwSignal::new(String::new());
    let user = RwSignal::new("owner".to_owned());
    let (pass, again) = (RwSignal::new(String::new()), RwSignal::new(String::new()));
    let tried = RwSignal::new(false);
    let job = Job::new();
    let pass_ok = move || pass.with(|p| p.chars().count() >= 14);
    let same = move || pass.with(|p| again.with(|a| a == p));
    on_cleanup(move || {
        pass.try_update(|p| p.zeroize());
        again.try_update(|p| p.zeroize());
    });
    let send = move |e: leptos::ev::SubmitEvent| {
        e.prevent_default();
        tried.set(true);
        if !pass_ok() || !same() {
            return;
        }
        job.run(
            move || {
                let body = SetupOwnerRequest {
                    setup_code: setup_code(code),
                    owner_username: user.get_untracked().trim().to_owned(),
                    owner_password: pass.get_untracked(),
                };
                async move { api::post::<_, IgnoredAny>("/setup/owner", &body).await }
            },
            move |_| {
                let typed = setup_code(code);
                guide::hold_code(&typed);
                user.with_untracked(|u| pass.with_untracked(|p| guide::hold_owner(u.trim(), p)));
                // The sessions of the old account are over.
                app().me.set(None);
                app().say(true, k!(setup.owner_done));
                close.run(());
                guide.moved_on();
            },
        );
    };
    view! {
        <form on:submit=send>
            <p>{t!(setup.owner_text)}</p>
            {code_field("owner-code", code)}
            {field("new-owner", k!(username), user).auto("username").required().view()}
            {field("new-owner-pass", k!(password), pass).password().auto("new-password").hint(k!(password_rule)).required().view()}
            {problem(move || (tried.get() && !pass_ok()).then_some(k!(password_short)))}
            {field("new-owner-again", k!(password_again), again).password().auto("new-password").required().view()}
            {problem(move || (tried.get() && !same()).then_some(k!(password_differs)))}
            {dialog_end(job, k!(setup.owner_send), close)}
        </form>
    }
}

/// Everything from the beginning; the server keeps the old file beside the new one.
fn again_form(close: Callback<()>) -> impl IntoView {
    let code = RwSignal::new(String::new());
    let job = Job::new();
    let send = move |e: leptos::ev::SubmitEvent| {
        e.prevent_default();
        job.run(
            move || {
                let body = SetupCodeRequest {
                    setup_code: setup_code(code),
                };
                async move { api::post::<_, IgnoredAny>("/setup/again", &body).await }
            },
            move |_| {
                guide::forget();
                close.run(());
                app().server_leaves(Away::StartAgain);
            },
        );
    };
    view! {
        <form on:submit=send>
            {notice("warn", t!(setup.again_q_text))}
            {code_field("again-code", code)}
            {dialog_end(job, k!(setup.again_send), close)}
        </form>
    }
}
