//! Pages before sign-in: start, first setup, unseal, and the confirmation of a new address.
use crate::api::{self, Verb};
use crate::brand_page::brand_slot;
use crate::forms::{check, field, problem};
use crate::i18n::{fill, tx};
use crate::icons::{Icon, icon, ring};
use crate::route::Route;
use crate::shell::preferences;
use crate::state::app;
use crate::ui::{Job, blank, button, icon_text, notice, submit};
use crate::{browser, k, t};
use leptos::prelude::*;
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
                <div class="gate-top">{preferences()}</div>
                <div class="gate-body">{content}</div>
            </main>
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

/// Fills once per share. The number next to it says the same in words.
fn share_ring(needed: u8, given: u8) -> impl IntoView {
    view! { <div class="share-ring">{ring(needed.into(), given.into(), "large")}<b>{given}"/"{needed}</b></div> }
}

pub fn unseal() -> impl IntoView {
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
                app().status.set(Some(s));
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
    frame(
        move || {
            let (needed, given) = shares.get();
            view! { {share_ring(needed, given)}<h2>{t!(unseal_side_title)}</h2><p>{t!(unseal_side_text)}</p> }
        },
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
            </form>
        },
    )
}

pub fn setup() -> impl IntoView {
    app().in_setup.set(true);
    let shares = RwSignal::new(None::<Vec<String>>);
    on_cleanup(move || shares.update(|s| s.zeroize()));
    frame(
        view! {
            {share_ring(5, 3)}
            <h2>{t!(setup_side_title)}</h2>
            <p>{t!(setup_side_text)}</p>
        },
        move || match shares.get() {
            None => setup_form(shares).into_any(),
            Some(list) => setup_shares(list, shares).into_any(),
        },
    )
}

fn setup_form(out: RwSignal<Option<Vec<String>>>) -> impl IntoView {
    let code = RwSignal::new(String::new());
    let (total, need) = (RwSignal::new("5".to_owned()), RwSignal::new("3".to_owned()));
    let auto = RwSignal::new(false);
    let user = RwSignal::new("owner".to_owned());
    let (pass, again) = (RwSignal::new(String::new()), RwSignal::new(String::new()));
    let tried = RwSignal::new(false);
    let job = Job::new();
    let counts = move || {
        (
            total.get().parse::<u8>().unwrap_or(0),
            need.get().parse::<u8>().unwrap_or(0),
        )
    };
    let counts_ok = move || {
        let (n, k) = counts();
        (2..=16).contains(&n) && (2..=n).contains(&k)
    };
    let pass_ok = move || pass.with(|p| p.chars().count() >= 14);
    let same = move || pass.with(|p| again.with(|a| a == p));
    let send = move |e: leptos::ev::SubmitEvent| {
        e.prevent_default();
        tried.set(true);
        if !(counts_ok() && pass_ok() && same()) {
            return;
        }
        job.run(
            move || {
                let (shares, threshold) = (
                    total.get_untracked().parse().unwrap_or(0),
                    need.get_untracked().parse().unwrap_or(0),
                );
                let body = InitRequest {
                    setup_code: code.get_untracked().trim().to_owned(),
                    shares,
                    threshold,
                    auto_unseal: auto.get_untracked(),
                    owner_username: user.get_untracked().trim().to_owned(),
                    owner_password: pass.get_untracked(),
                };
                async move { api::post::<_, InitResult>("/init", &body).await }
            },
            move |r| {
                pass.update(|p| p.zeroize());
                again.update(|p| p.zeroize());
                out.set(Some(r.shares));
            },
        );
    };
    view! {
        <form on:submit=send>
            <h1>{t!(setup_title)}</h1>
            <p class="lead">{t!(setup_text)}</p>
            {field("setup-code", k!(setup_code), code).mono().hint(k!(setup_code_hint)).required().focus().view()}
            <div class="row">
                {field("shares", k!(setup_shares), total).number().required().view()}
                {field("threshold", k!(setup_threshold), need).number().required().view()}
            </div>
            {problem(move || (!counts_ok()).then_some(k!(setup_counts_bad)))}
            {check("auto-unseal", k!(setup_auto), auto, Some(k!(setup_auto_hint)))}
            <h2>{t!(setup_owner)}</h2>
            <p class="hint">{t!(setup_owner_hint)}</p>
            {field("owner", k!(username), user).auto("username").required().view()}
            {field("owner-pass", k!(password), pass).password().auto("new-password").hint(k!(password_rule)).required().view()}
            {problem(move || (tried.get() && !pass_ok()).then_some(k!(password_short)))}
            {field("owner-again", k!(password_again), again).password().auto("new-password").required().view()}
            {problem(move || (tried.get() && !same()).then_some(k!(password_differs)))}
            {job.error_line()}
            <footer>{submit("btn primary wide", k!(setup_send), job)}</footer>
        </form>
    }
}

fn setup_shares(list: Vec<String>, out: RwSignal<Option<Vec<String>>>) -> impl IntoView {
    let kept = RwSignal::new(false);
    view! {
        <div class="stack">
            <h1>{t!(shares_title)}</h1>
            <p class="lead">{t!(shares_text)}</p>
            {notice("warn", t!(shares_once))}
            <ol class="shares">
                {list.into_iter().map(|s| {
                    let value = StoredValue::new(s.clone());
                    on_cleanup(move || { value.try_update_value(|v| v.zeroize()); });
                    view! { <li><code>{s}</code>{icon_text("btn small", Icon::Copy, k!(copy), move || value.with_value(|v| app().copy(v)))}</li> }
                }).collect_view()}
            </ol>
            {check("kept", k!(shares_kept), kept, None)}
            <footer>
                <button type="button" class="btn primary wide" disabled=move || !kept.get() on:click=move |_| {
                    out.update(|s| s.zeroize());
                    app().in_setup.set(false);
                    app().load_status();
                }>{t!(shares_done)}</button>
            </footer>
        </div>
    }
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
