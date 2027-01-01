//! The guide "Cài đặt": one way from the setup code to the open vault (docs/adr/0006). The step
//! comes from the server (`guide::at`), so a reload or another browser goes on where it was.
use crate::api;
use crate::forms::{check, field, problem};
use crate::gate::{frame, share_ring, unseal_form};
use crate::guide::{self, At, STEPS};
use crate::i18n::{L, fill, t, tx};
use crate::icons::{Icon, icon};
use crate::pages::guide_sign_in::owner_sign_in;
use crate::pages::guide_ways::{clock_block, setup_code, step_code, ways};
use crate::parts::{Part, on};
use crate::route::Route;
use crate::shares::{Counts, enter_back, shown};
use crate::state::app;
use crate::ui::{Job, Load, blank, button, fetch, notice, submit, submit_when};
use crate::{browser, k, t};
use leptos::prelude::*;
use serde::de::IgnoredAny;
use std::time::Duration;
use sv_types::admin::{SetupCodeRequest, SetupProgress};
use sv_types::*;
use zeroize::Zeroize;

/// What the steps share: the last answer of GET /setup/progress, and how to ask again.
#[derive(Clone, Copy)]
pub struct Guide {
    pub progress: RwSignal<Option<SetupProgress>>,
    pub again: Callback<()>,
    /// What was typed as the setup code: one value for every place of the guide that asks for it.
    pub code: RwSignal<String>,
}

impl Guide {
    /// After a step was done: what was known is old.
    pub fn moved_on(self) {
        self.progress.set(None);
        self.again.run(());
    }
}

/// The names of the steps, in their order.
fn names() -> [L; STEPS as usize] {
    [
        k!(setup.step_keys),
        k!(setup.step_shares),
        k!(setup.step_factor),
        k!(setup.step_restart),
        k!(setup.step_again),
        k!(setup.step_finish),
    ]
}

/// The heading of a step, and below it the clock help when the clock of the server is off.
pub fn head(guide: Guide, title: L) -> impl IntoView {
    view! { <h1>{t(title)}</h1>{clock_block(guide)} }
}

fn steps_list(at: Memo<At>) -> impl IntoView {
    move || {
        at.get().number().map(|now| {
            let items = names()
                .into_iter()
                .zip(1u8..)
                .map(|(name, n)| {
                    let class = match n.cmp(&now) {
                        std::cmp::Ordering::Less => "done",
                        std::cmp::Ordering::Equal => "now",
                        std::cmp::Ordering::Greater => "",
                    };
                    view! { <li class=class aria-current=(n == now).then_some("step")>{t(name)}</li> }
                })
                .collect_view();
            view! { <ol class="steps" aria-label=t(k!(setup.steps_label))>{items}</ol> }
        })
    }
}

/// "Step 3 of 6", for every screen width.
fn step_line(at: Memo<At>) -> impl IntoView {
    move || {
        at.get().number().map(|now| {
            let name = names().get(usize::from(now) - 1).copied();
            view! {
                <p class="step-of">
                    {move || fill(tx().setup.step_of,
                        &[("n", &now.to_string()), ("all", &STEPS.to_string())])}
                    {name.map(|name| view! { ": "<b>{t(name)}</b> })}
                </p>
            }
        })
    }
}

pub fn setup() -> impl IntoView {
    let fetched = fetch::<SetupProgress>(|| "/setup/progress".to_owned());
    let guide = Guide {
        progress: RwSignal::new(None),
        again: Callback::new(move |()| fetched.reload()),
        code: RwSignal::new(String::new()),
    };
    Effect::new(move |_| {
        if let Some(p) = fetched.ready() {
            if !p.open {
                guide::forget();
            }
            guide.progress.set(Some(p));
        }
    });
    let shares = RwSignal::new(None::<Vec<String>>);
    let back = RwSignal::new(None::<ShareCheck>);
    let shown_once = move || shares.with(Option::is_some);
    // The browser asks before it drops the only copy.
    let leaving = window_event_listener(leptos::ev::beforeunload, move |e| {
        if shares.with_untracked(Option::is_some) {
            e.prevent_default();
        }
    });
    on_cleanup(move || {
        leaving.remove();
        shares.try_update(|s| s.zeroize());
        guide.code.try_update(|c| c.zeroize());
    });
    let initialised = Memo::new(move |_| {
        app()
            .status
            .with(|s| s.as_ref().is_some_and(|s| s.initialised))
    });
    let sealed = Memo::new(move |_| {
        app()
            .status
            .with(|s| s.as_ref().is_some_and(|s| s.initialised && s.sealed))
    });
    // The vault came into being, was opened or was started again: ask where the guide is now.
    Effect::new(move |before: Option<(bool, bool)>| {
        let now = (initialised.get(), sealed.get());
        if before.is_some_and(|b| b != now) {
            guide.moved_on();
        }
        // Started from nothing: what was typed back belongs to shares that are gone.
        if !now.0 {
            back.set(None);
        }
        now
    });
    let at = Memo::new(move |_| {
        let typing_back = app().confirming.get();
        guide
            .progress
            .with(|p| guide::at(initialised.get(), typing_back, p.as_ref()))
    });
    let kept = Callback::new(move |()| {
        // The vault works for nobody until enough shares were entered back.
        app().confirming.set(true);
        app().in_setup.set(false);
        shares.update(|s| s.zeroize());
        shares.set(None);
        app().load_status();
    });
    let typed_back = Callback::new(move |()| {
        app().say(true, k!(back_done));
        app().confirming.set(false);
        guide.moved_on();
        app().load_status();
    });
    let content = move || {
        if sealed.get() {
            let locked = view! { <p class="quiet">{t!(setup.restart_unseal)}</p>{unseal_form()} };
            return view! { <div class="stack">{locked}{clock_block(guide)}</div> }.into_any();
        }
        match at.get() {
            At::Wait => view! {
                <div class="stack">
                    {move || match fetched.data.with(|d| matches!(d, Load::Fail(_))) {
                        true => blank(
                            Icon::Alert,
                            k!(unreachable_title),
                            k!(unreachable_text),
                            button("btn primary", k!(retry), move || fetched.reload()),
                        )
                        .into_any(),
                        false => {
                            view! { <p class="quiet" role="status">{t!(setup.waiting)}</p> }
                                .into_any()
                        }
                    }}
                    {clock_block(guide)}
                </div>
            }
            .into_any(),
            At::Keys => (move || match shares.get() {
                Some(list) => view! {
                    <div class="stack">{head(guide, k!(shares_title))}{shown(list, kept)}</div>
                }
                .into_any(),
                None => setup_form(guide, shares).into_any(),
            })
            .into_any(),
            At::Shares => view! {
                <div class="stack">
                    {head(guide, k!(back_title))}
                    {enter_back("/init/confirm", back, typed_back)}
                    <p class="hint">{t!(setup.shares_lost)}</p>
                </div>
            }
            .into_any(),
            At::Factor => owner_sign_in(guide, true, k!(setup.factor_title)).into_any(),
            At::Restart => restart(guide).into_any(),
            At::SignIn => owner_sign_in(guide, false, k!(setup.owner_signin)).into_any(),
            At::Finish => finish_step(guide).into_any(),
        }
    };
    frame(
        move || {
            let (needed, given) = back.with(|b| b.as_ref().map_or((5, 3), |b| (b.needed, b.given)));
            view! {
                {move || (at.get() == At::Shares).then(|| share_ring(needed, given))}
                <h2>{t!(setup.title)}</h2>
                <p>{move || t(if shown_once() { k!(setup.side_once) } else { k!(setup.side_text) })()}</p>
                {steps_list(at)}
            }
        },
        view! {
            {step_line(at)}
            {content}
            {ways(guide, at)}
        },
    )
}

fn setup_form(guide: Guide, out: RwSignal<Option<Vec<String>>>) -> impl IntoView {
    let counts = Counts::new();
    let auto = RwSignal::new(false);
    let possible = Memo::new(move |_| {
        app()
            .status
            .with(|s| s.as_ref().is_some_and(|s| s.auto_unseal_possible))
    });
    let user = RwSignal::new("owner".to_owned());
    let (pass, again) = (RwSignal::new(String::new()), RwSignal::new(String::new()));
    let tried = RwSignal::new(false);
    let job = Job::new();
    let pass_ok = move || pass.with(|p| p.chars().count() >= 14);
    let same = move || pass.with(|p| again.with(|a| a == p));
    let send = move |e: leptos::ev::SubmitEvent| {
        e.prevent_default();
        tried.set(true);
        let (Some((shares, threshold)), true, true) = (counts.get(), pass_ok(), same()) else {
            return;
        };
        job.run(
            move || {
                let body = InitRequest {
                    setup_code: setup_code(guide.code),
                    shares,
                    threshold,
                    auto_unseal: auto.get_untracked(),
                    owner_username: user.get_untracked().trim().to_owned(),
                    owner_password: pass.get_untracked(),
                };
                async move { api::post::<_, InitResult>("/init", &body).await }
            },
            move |mut r| {
                // Kept in the memory of this page, so that the next steps ask for nothing twice.
                let mut typed = setup_code(guide.code);
                guide::hold_code(&typed);
                typed.zeroize();
                user.with_untracked(|u| pass.with_untracked(|p| guide::hold_owner(u.trim(), p)));
                pass.update(|p| p.zeroize());
                again.update(|p| p.zeroize());
                guide.code.update(|c| c.zeroize());
                // Nothing may move the page away while the shares are on the screen.
                app().in_setup.set(true);
                out.set(Some(std::mem::take(&mut r.shares)));
            },
        );
    };
    view! {
        <div class="stack">
            {head(guide, k!(setup_title))}
            <form on:submit=send>
                <p class="lead">{t!(setup_text)}</p>
                {step_code(guide, "setup-code", true)}
                {counts.fields()}
                {move || possible.get().then(|| check("auto-unseal", k!(setup_auto), auto, Some(k!(setup_auto_hint))))}
                <h2>{t!(setup_owner)}</h2>
                <p class="hint">{t!(setup_owner_hint)}</p>
                {field("owner", k!(username), user).auto("username").required().view()}
                {field("owner-pass", k!(password), pass).password().auto("new-password").hint(k!(password_rule)).required().view()}
                {problem(move || (tried.get() && !pass_ok()).then_some(k!(password_short)))}
                {field("owner-again", k!(password_again), again).password().auto("new-password").required().view()}
                {problem(move || (tried.get() && !same()).then_some(k!(password_differs)))}
                {job.error_line()}
                <footer>{submit("btn primary wide", k!(setup_send), job)}</footer>
                {on(Part::Restore).then(|| view! { <p><a href=crate::pages::restore::HREF>{t!(bak.new_or)}</a></p> })}
            </form>
        </div>
    }
}

/// The server starts again once; the page waits and goes on by itself.
fn restart(guide: Guide) -> impl IntoView {
    let sent = RwSignal::new(false);
    let job = Job::new();
    // While the server is away the page stays here instead of saying that it cannot reach it.
    app().restarting.set(true);
    let looks = StoredValue::new(0u32);
    let slow = RwSignal::new(false);
    let tick = set_interval_with_handle(
        move || {
            if sent.get_untracked() || app().unreachable.get_untracked() {
                looks.update_value(|n| *n = n.saturating_add(1));
                slow.set(guide::waited_long(looks.get_value()));
            }
            app().load_status();
            guide.again.run(());
        },
        Duration::from_secs(3),
    );
    on_cleanup(move || {
        app().restarting.set(false);
        if let Ok(tick) = tick {
            tick.clear();
        }
    });
    let send = move |e: leptos::ev::SubmitEvent| {
        e.prevent_default();
        job.run(
            move || {
                let body = SetupCodeRequest {
                    setup_code: setup_code(guide.code),
                };
                async move { api::post::<_, IgnoredAny>("/setup/restart", &body).await }
            },
            move |_| sent.set(true),
        );
    };
    let auto = move || {
        app()
            .status
            .with(|s| s.as_ref().is_some_and(|s| s.auto_unseal))
    };
    let can = Memo::new(move |_| {
        guide
            .progress
            .with(|p| p.as_ref().is_some_and(|p| p.can_restart))
    });
    let away = Memo::new(move |_| sent.get() || app().unreachable.get());
    view! {
        <div class="stack">
            {head(guide, k!(setup.restart_title))}
            <p class="lead">{t!(setup.restart_text)}</p>
            {move || (!away.get()).then(|| if auto() {
                notice("info", t!(setup.restart_auto)).into_any()
            } else {
                notice("warn", t!(setup.restart_shares)).into_any()
            })}
            {move || if can.get() {
                view! {
                    <form on:submit=send>
                        {move || (!away.get()).then(|| step_code(guide, "restart-code", false))}
                        {job.error_line()}
                        <footer>{submit_when("btn primary wide", k!(setup.restart_send), job, move || !away.get())}</footer>
                    </form>
                }
                .into_any()
            } else {
                view! { <p>{t!(place.restart_by_hand)}</p> }.into_any()
            }}
            <p class="quiet" role="status">{move || away.get().then_some(t!(setup.restart_waiting))}</p>
            {crate::pages::guide_ways::reload_after(slow)}
        </div>
    }
}

/// What was proved, what begins now, and the last button. The session of the owner is needed.
fn finish_step(guide: Guide) -> impl IntoView {
    let signed = Memo::new(|_| app().me.with(Option::is_some));
    move || {
        if signed.get() {
            finish(guide).into_any()
        } else {
            owner_sign_in(guide, false, k!(setup.finish_signin)).into_any()
        }
    }
}

fn finish(guide: Guide) -> impl IntoView {
    let job = Job::new();
    let send = move || {
        job.run(
            move || async move {
                let sent = api::post::<_, IgnoredAny>("/setup/finish", &()).await;
                if sent.is_err() {
                    // A step is missing: the guide goes to it.
                    guide.again.run(());
                    app().load_status();
                }
                sent
            },
            move |_| {
                guide::forget();
                // Where the first person who signs in arrives, with what to do next.
                let first = if on(Part::Readiness) {
                    Route::Readiness(true)
                } else {
                    Route::Start(crate::pages::start::FIRST.into())
                };
                browser::go(&first.href());
                app().say(true, k!(setup.finished));
                app().asked_me.set(false);
                app().load_status();
            },
        );
    };
    let list = |items: Vec<L>| {
        items
            .into_iter()
            .map(|l| view! { <li>{icon(Icon::Check)}<span>{t(l)}</span></li> })
            .collect_view()
    };
    // What will hold from now on was not checked, so it has no tick.
    let plain = |items: Vec<L>| {
        items
            .into_iter()
            .map(|l| view! { <li>{t(l)}</li> })
            .collect_view()
    };
    view! {
        <div class="stack">
            {head(guide, k!(setup.finish_title))}
            <h2>{t!(setup.checked)}</h2>
            <ul class="ticks">{list(vec![k!(setup.checked_shares), k!(setup.checked_factor),
                k!(setup.checked_restart), k!(setup.checked_again)])}</ul>
            <h2>{t!(setup.rules)}</h2>
            <ul class="bullets">{plain(vec![k!(setup.rule_secrets), k!(setup.rule_code), k!(setup.rule_people),
                k!(setup.rule_owner), k!(place.rule_way_back)])}</ul>
            {job.error_line()}
            <footer>{button("btn primary wide", k!(setup.finish_send), send)}</footer>
        </div>
    }
}
