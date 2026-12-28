//! Pages before sign-in: start, unseal, and the confirmation of a new address.
use crate::api::{self, Verb};
use crate::brand_page::brand_slot;
use crate::forms::field;
use crate::i18n::{fill, t, tx};
use crate::icons::{Icon, icon, ring};
use crate::route::Route;
use crate::shell::{message, preferences};
use crate::state::{Away, app};
use crate::ui::{Job, blank, button, notice, submit};
use crate::{browser, k, t};
use leptos::prelude::*;
use std::time::Duration;
use sv_types::*;
use zeroize::Zeroize;

/// Frame of all pages without navigation: what this server is on the left, the task on the right.
pub fn frame(side: impl IntoView, content: impl IntoView) -> impl IntoView {
    view! {
        <div class="gate">
            <aside>
                <p class="brand">{brand_slot(true)}</p>
                {side}
                <p class="host">{browser::origin()}</p>
            </aside>
            <main id="main" tabindex="-1">
                <div class="gate-top">{newest_message()}{preferences()}</div>
                <div class="gate-body">{content}</div>
            </main>
        </div>
    }
}

/// On these pages a floating message would cover the main button, so the newest one sits in the top
/// line. While a frame is on the screen the floating list stays empty.
fn newest_message() -> impl IntoView {
    app().frames.update(|n| *n += 1);
    on_cleanup(|| {
        app().frames.try_update(|n| *n = n.saturating_sub(1));
    });
    view! {
        <div class="gate-toast" role="status" aria-live="polite">
            {move || app().toasts.with(|t| t.last().map(|x| message(x.good, x.text)))}
        </div>
    }
}

pub fn starting() -> impl IntoView {
    view! { <main id="main" class="center" role="status"><p class="quiet">{t!(loading)}</p></main> }
}

pub fn unreachable() -> impl IntoView {
    view! {
        <main id="main" class="center">
            <h1 class="sr-only">{move || app().brand.with(|b| b.product_name.clone())}</h1>
            {blank(Icon::Alert, k!(unreachable_title), k!(unreachable_text),
                button("btn primary", k!(retry), || app().load_status()))}
        </main>
    }
}

/// The old server answers for a moment more and says that its restore is done; the first answer without that is from
/// the new one. A new certificate is only reached by a reload, which is offered after a minute.
pub fn away(why: Away) -> impl IntoView {
    let slow = RwSignal::new(false);
    let looks = StoredValue::new(0u32);
    let ask = move || {
        looks.update_value(|n| *n = n.saturating_add(1));
        slow.set(crate::guide::waited_long(looks.get_value()));
        leptos::task::spawn_local(async move {
            let answer = api::get::<RestoreState>("/restore").await;
            if answer.is_ok_and(|s| !s.done) {
                app().server_back();
            }
        });
    };
    if let Ok(timer) = set_interval_with_handle(ask, Duration::from_secs(3)) {
        on_cleanup(move || timer.clear());
    }
    let (side_title, side_text, title, text) = match why {
        Away::StartAgain => (
            k!(setup.title),
            k!(setup.side_text),
            k!(setup.again_wait_title),
            k!(setup.restart_waiting),
        ),
        Away::Restore => (
            k!(bak.side_title),
            k!(bak.side_text),
            k!(bak.restart_title),
            k!(bak.restart_text),
        ),
    };
    frame(
        view! { <h2>{t(side_title)}</h2><p>{t(side_text)}</p> },
        view! {
            <div class="stack">
                <h1>{t(title)}</h1>
                <p class="lead" role="status">{t(text)}</p>
                {move || (slow.get() && why == Away::Restore).then(|| notice("warn", t!(bak.restart_slow)))}
                {crate::pages::guide_ways::reload_after(slow)}
            </div>
        },
    )
}

/// Fills once per share. The number next to it says the same in words.
pub fn share_ring(needed: u8, given: u8) -> impl IntoView {
    view! { <div class="share-ring">{ring(needed.into(), given.into(), "large")}<b>{given}"/"{needed}</b></div> }
}

/// The share form, on the unseal page and inside the guide after its restart.
pub fn unseal_form() -> impl IntoView + use<> {
    let share = RwSignal::new(String::new());
    let job = Job::new();
    let send = move |e: leptos::ev::SubmitEvent| {
        e.prevent_default();
        job.run(
            move || {
                let body = UnsealRequest {
                    share: share.get_untracked().trim().to_owned(),
                };
                async move { api::post::<_, Status>("/unseal", &body).await }
            },
            move |s| {
                share.update(|s| s.zeroize());
                let open = !s.sealed;
                app().learned(s);
                if open {
                    app().asked_me.set(false);
                    app().load_status();
                } else {
                    app().say(true, k!(unseal_share_ok));
                    browser::focus_id("share");
                }
            },
        );
    };
    let shares = Memo::new(move |_| {
        app().status.with(|s| {
            s.as_ref()
                .map_or((0, 0), |s| (s.shares_needed, s.shares_given))
        })
    });
    let auto = move || {
        app()
            .status
            .with(|s| s.as_ref().is_some_and(|s| s.auto_unseal))
    };
    view! {
        <form on:submit=send>
            <h1>{t!(unseal_title)}</h1>
            <p class="lead" aria-live="polite">{move || {
                let (needed, given) = shares.get();
                fill(tx().unseal_text, &[("n", &needed.to_string()), ("given", &given.to_string()),
                    ("rest", &needed.saturating_sub(given).to_string())])
            }}</p>
            {move || auto().then(|| notice("warn", t!(unseal_auto_failed)))}
            {field("share", k!(share), share).password().hint(k!(share_hint)).required().focus().view()}
            {job.error_line()}
            <footer>{submit("btn primary wide", k!(unseal_send), job)}</footer>
            <p class="quiet">{t!(help.unseal_holders)}</p>
        </form>
    }
}

pub fn unseal() -> impl IntoView {
    let shares = Memo::new(move |_| {
        app().status.with(|s| {
            s.as_ref()
                .map_or((0, 0), |s| (s.shares_needed, s.shares_given))
        })
    });
    frame(
        move || {
            let (needed, given) = shares.get();
            view! { {share_ring(needed, given)}<h2>{t!(unseal_side_title)}</h2><p>{t!(unseal_side_text)}</p> }
        },
        unseal_form(),
    )
}

/// Opened from the link to the new address. It proves that people can reach the server there.
pub fn network_confirm() -> impl IntoView {
    let done = RwSignal::new(false);
    let job = Job::new();
    let go = move || {
        job.run(
            || {
                let token = app().route.with_untracked(|r| {
                    if let Route::NetworkConfirm(t) = r {
                        t.clone()
                    } else {
                        String::new()
                    }
                });
                async move {
                    api::send::<_, ()>(
                        Verb::Post,
                        "/settings/network/confirm",
                        &NetworkConfirm { token },
                    )
                    .await
                }
            },
            move |()| done.set(true),
        );
    };
    frame(
        view! { <h2>{t!(net_confirm_side)}</h2><p>{t!(net_confirm_side_text)}</p> },
        move || {
            if done.get() {
                view! {
                    <div class="stack">
                        <h1>{icon(Icon::Check)}{t!(net_confirmed_title)}</h1>
                        <p class="lead">{t!(net_confirmed_text)}</p>
                        <footer><a class="btn primary wide" href="#/">{t!(go_to_sign_in)}</a></footer>
                    </div>
                }
                .into_any()
            } else {
                view! {
                    <div class="stack">
                        <h1>{t!(net_confirm_title)}</h1>
                        <p class="lead">{t!(net_confirm_text)}</p>
                        {job.error_line()}
                        <footer>
                            <button type="button" class="btn primary wide" disabled=move || job.busy.get() on:click=move |_| go()>
                                {t!(net_confirm_send)}
                            </button>
                        </footer>
                    </div>
                }
                .into_any()
            }
        },
    )
}
