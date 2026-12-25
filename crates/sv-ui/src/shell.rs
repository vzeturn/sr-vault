//! The frame around the pages: navigation, top bar, search, session warning, second factor, messages.
use crate::api;
use crate::brand_page::brand_slot;
use crate::forms::field;
use crate::i18n::{L, Lang, fill, t, tx};
use crate::icons::{Icon, countdown_ring, icon};
use crate::logic::{SHOW_MS, WARN_MS, left, secs};
use crate::route::Route;
use crate::state::{Look, Phase, app};
use crate::ui::{Job, Load, blank, button, dialog, fetch, icon_button, secret_name};
use crate::{browser, gate, k, pages, signin, t};
use leptos::prelude::*;
use sv_types::*;

struct Item {
    route: Route,
    icon: Icon,
    label: L,
}

fn items() -> Vec<Item> {
    let item = |route, icon, label| Item { route, icon, label };
    vec![
        item(Route::Dashboard, Icon::Home, k!(nav_dashboard)),
        item(
            Route::Secrets {
                folder: String::new(),
                id: None,
            },
            Icon::Key,
            k!(nav_secrets),
        ),
        item(Route::Approvals, Icon::Check, k!(nav_approvals)),
        item(Route::Machines, Icon::Server, k!(nav_machines)),
        item(Route::Rotation, Icon::Rotate, k!(nav_rotation)),
        item(Route::Audit, Icon::List, k!(nav_audit)),
        item(Route::Access, Icon::People, k!(nav_access)),
        item(
            Route::Settings("saml".into()),
            Icon::Sliders,
            k!(nav_settings),
        ),
        item(Route::Readiness(false), Icon::Pulse, k!(ready.title)),
        item(Route::System, Icon::Disk, k!(nav_system)),
    ]
}

pub fn title(r: &Route) -> L {
    if matches!(r, Route::NetworkConfirm(_)) {
        return k!(net_confirm_title);
    }
    items()
        .into_iter()
        .find(|i| i.route.screen() == r.screen())
        .map_or(k!(nav_dashboard), |i| i.label)
}

pub fn window() -> impl IntoView {
    let phase = Memo::new(move |_| app().phase());
    let screen = Memo::new(move |_| app().route.with(Route::screen));
    view! {
        {move || {
            if screen.get() == "network-confirm" {
                return gate::network_confirm().into_any();
            }
            match phase.get() {
                Phase::Starting => gate::starting().into_any(),
                Phase::Unreachable => gate::unreachable().into_any(),
                Phase::Setup => gate::setup().into_any(),
                Phase::Sealed => gate::unseal().into_any(),
                Phase::SignIn => signin::page().into_any(),
                Phase::Open => open(screen).into_any(),
            }
        }}
        <div class="toasts" role="status" aria-live="polite">
            <For each=move || app().toasts.get() key=|x| x.id let(x)>
                <div class=if x.good { "toast good" } else { "toast bad" }>
                    {icon(if x.good { Icon::Check } else { Icon::Alert })}<span>{t(x.text)}</span>
                </div>
            </For>
        </div>
    }
}

fn open(screen: Memo<&'static str>) -> impl IntoView {
    let menu = RwSignal::new(false);
    let shortcut = window_event_listener(leptos::ev::keydown, move |e| {
        if (e.ctrl_key() || e.meta_key()) && e.key().eq_ignore_ascii_case("k") {
            e.prevent_default();
            app().palette.set(true);
        }
    });
    on_cleanup(move || shortcut.remove());
    Effect::new(move |before: Option<&'static str>| {
        let s = screen.get();
        if before.is_some_and(|b| b != s) {
            menu.set(false);
            browser::focus_id("page-title");
        }
        s
    });
    let waiting = fetch::<Dashboard>(|| "/dashboard".into());
    let count = move || {
        waiting.data.with(|d| {
            if let Load::Ready(d) = d {
                d.approvals_waiting
            } else {
                0
            }
        })
    };
    view! {
        <a class="skip" href="#main" on:click=|e| { e.prevent_default(); browser::focus_id("main"); }>{t!(skip)}</a>
        <div class="shell">
            <nav class=move || if menu.get() { "nav open" } else { "nav" } aria-label=t!(nav_label)>
                <a class="brand" href="#/">{brand_slot(true)}</a>
                <ul>
                    {items().into_iter().map(|i| {
                        let here = i.route.screen();
                        let approvals = i.route == Route::Approvals;
                        view! {
                            <li><a href=i.route.href() aria-current=move || (screen.get() == here).then_some("page")>
                                {icon(i.icon)}<span>{t(i.label)}</span>
                                {approvals.then_some(move || (count() > 0).then(|| view! {
                                    <span class="count" aria-label=t!(dash_approvals)>{count()}</span>
                                }))}
                            </a></li>
                        }
                    }).collect_view()}
                </ul>
                <p class="version">
                    {move || app().status.with(|s| s.as_ref().map(|s| fill(tx().version, &[("v", &s.version)])))}
                </p>
            </nav>
            <div class="column">
                {topbar(menu)}
                <main id="main" tabindex="-1">
                    {move || match screen.get() {
                        "secrets" => pages::secrets::page().into_any(),
                        "approvals" => pages::approvals::page().into_any(),
                        "machines" => pages::machines::page().into_any(),
                        "rotation" => pages::rotation::page().into_any(),
                        "audit" => pages::audit::page().into_any(),
                        "access" => pages::access::page().into_any(),
                        "settings" => pages::settings::page().into_any(),
                        "system" => pages::system::page().into_any(),
                        "readiness" => pages::readiness::page().into_any(),
                        _ => pages::dashboard::page().into_any(),
                    }}
                </main>
            </div>
        </div>
        {move || app().palette.get().then(palette)}
        {move || app().step_up.get().map(step_up)}
        {idle_warning()}
    }
}

fn topbar(menu: RwSignal<bool>) -> impl IntoView {
    view! {
        <header class="topbar">
            <button type="button" class="icon-btn menu" aria-label=t!(menu) aria-expanded=move || menu.get().to_string()
                on:click=move |_| menu.update(|m| *m = !*m)>
                {move || icon(if menu.get() { Icon::Close } else { Icon::Menu })}
            </button>
            <span class="brand-small">{move || brand_slot(crate::brand_page::is_dark())}</span>
            <button type="button" class="find" aria-keyshortcuts="Control+K" on:click=|_| app().palette.set(true)>
                {icon(Icon::Search)}<span>{t!(search_open)}</span><kbd aria-hidden="true">"Ctrl K"</kbd>
            </button>
            {move || app().clip_since.get().map(|since| {
                let rest = move || left(since, app().pc.get(), SHOW_MS);
                view! {
                    <span class="chip">
                        {countdown_ring(move || rest() as f64 / SHOW_MS as f64)}
                        <span>{move || fill(tx().clip_chip, &[("n", &secs(rest()).to_string())])}</span>
                    </span>
                }
            })}
            <div class="end">
                {preferences()}
                <span class="who">
                    {move || app().me.with(|m| m.as_ref().map(|m| view! {
                        <b>{m.display.clone()}</b><small>{t(crate::labels::method(m.method))}</small>
                    }))}
                </span>
                {icon_button(Icon::Out, k!(sign_out), || app().sign_out(k!(signed_out)))}
            </div>
        </header>
    }
}

/// Language and look; also on the pages before sign-in.
pub fn preferences() -> impl IntoView {
    let next = |l: Look| match l {
        Look::System => Look::Light,
        Look::Light => Look::Dark,
        Look::Dark => Look::System,
    };
    let look_name = move || match app().look.get() {
        Look::System => tx().look_system,
        Look::Light => tx().look_light,
        Look::Dark => tx().look_dark,
    };
    let set_lang = |l: Lang| {
        app().lang.set(l);
        browser::store("lang", l.code());
    };
    view! {
        <div class="segmented small" role="group" aria-label=t!(language)>
            {[(Lang::Vi, "VI", "Tiếng Việt"), (Lang::En, "EN", "English")].into_iter().map(|(l, short, long)| view! {
                <button type="button" lang=l.code() title=long aria-label=format!("{short}, {long}")
                    aria-pressed=move || (app().lang.get() == l).to_string() on:click=move |_| set_lang(l)>{short}</button>
            }).collect_view()}
        </div>
        <button type="button" class="icon-btn" title=look_name aria-label=look_name on:click=move |_| {
            let l = next(app().look.get_untracked());
            app().look.set(l);
            browser::store("look", match l { Look::System => "system", Look::Light => "light", Look::Dark => "dark" });
        }>{icon(Icon::Sun)}</button>
    }
}

/// Ctrl+K: pages and secrets by name.
fn palette() -> impl IntoView {
    let text = RwSignal::new(String::new());
    let at = RwSignal::new(0usize);
    let close = Callback::new(|()| app().palette.set(false));
    let found = fetch::<Page<SecretMeta>>(move || {
        let q = text.get();
        format!(
            "/secrets{}",
            crate::util::query(&[("q", q.trim()), ("limit", "8")])
        )
    });
    let results = Memo::new(move |_| {
        let q = text.get().trim().to_lowercase();
        let mut out: Vec<(String, String, bool)> = found.data.with(|d| match d {
            Load::Ready(p) if !q.is_empty() => p
                .items
                .iter()
                .take(8)
                .map(|s| {
                    (
                        Route::Secrets {
                            folder: String::new(),
                            id: Some(s.id.clone()),
                        }
                        .href(),
                        s.name.clone(),
                        true,
                    )
                })
                .collect(),
            _ => vec![],
        });
        out.extend(
            items()
                .into_iter()
                .map(|i| (i.route.href(), (i.label)(tx()).to_owned(), false))
                .filter(|(_, label, _)| label.to_lowercase().contains(&q)),
        );
        out
    });
    Effect::new(move |_| {
        text.track();
        at.set(0);
    });
    let choose = move |i: usize| {
        if let Some((href, ..)) = results.with_untracked(|r| r.get(i).cloned()) {
            app().palette.set(false);
            browser::go(&href);
        }
    };
    let key = move |e: leptos::ev::KeyboardEvent| {
        let n = results.with_untracked(Vec::len).max(1);
        match e.key().as_str() {
            "ArrowDown" => at.update(|a| *a = (*a + 1) % n),
            "ArrowUp" => at.update(|a| *a = (*a + n - 1) % n),
            "Enter" => choose(at.get_untracked()),
            _ => return,
        }
        e.prevent_default();
    };
    dialog(
        k!(search_title),
        "palette",
        close,
        view! {
            <input type="search" role="combobox" aria-expanded="true" aria-controls="palette-list" aria-autocomplete="list"
                aria-label=t!(search_open) placeholder=t!(search_hint) autofocus=true autocomplete="off" spellcheck="false"
                aria-activedescendant=move || format!("palette-{}", at.get()) bind:value=text on:keydown=key />
            <ul id="palette-list" role="listbox" aria-label=t!(search_title)>
                {move || results.get().into_iter().enumerate().map(|(i, (_, label, secret))| view! {
                    <li id=format!("palette-{i}") role="option" aria-selected=move || (at.get() == i).to_string()
                        on:click=move |_| choose(i) on:pointermove=move |_| if at.get_untracked() != i { at.set(i) }>
                        {icon(if secret { Icon::Key } else { Icon::Arrow })}
                        {if secret { secret_name(&label).into_any() } else { label.into_any() }}
                    </li>
                }).collect_view()}
            </ul>
            {move || results.with(Vec::is_empty).then(|| view! { <p class="quiet">{t!(search_none)}</p> })}
        },
    )
}

/// Asks the identity provider for a fresh confirmation. The server hands out the address only for a POST with the
/// CSRF token, so a link of a stranger cannot start it.
fn at_provider(job: Job) {
    job.run(
        || async {
            let body = SamlStepUpRequest {
                purpose: StepUpPurpose::Critical,
                return_to: None,
            };
            api::post::<_, SamlStepUpStart>("/auth/saml/step-up", &body).await
        },
        move |go| {
            if !browser::leave_for(&go.url) {
                job.err.set(Some(api::Fail::new("sign_in_unavailable")));
            }
        },
    );
}

/// A fresh second factor, then the waiting call runs again.
fn step_up(again: Callback<()>) -> impl IntoView {
    let code = RwSignal::new(String::new());
    let job = Job::new();
    let close = Callback::new(|()| app().step_up.set(None));
    let send = move |e: leptos::ev::SubmitEvent| {
        e.prevent_default();
        job.run(
            move || {
                let body = StepUpRequest {
                    code: code.get_untracked().trim().to_owned(),
                    next_code: None,
                };
                async move { api::post::<_, Me>("/auth/step-up", &body).await }
            },
            move |me| {
                app().set_me(me);
                app().step_up.set(None);
                again.run(());
            },
        );
    };
    let sso = move || {
        app()
            .me
            .with(|m| m.as_ref().is_some_and(|m| m.method == AuthMethod::Saml))
    };
    dialog(
        k!(step_up_title),
        "narrow",
        close,
        view! {
            <form on:submit=send>
                <p>{t!(step_up_text)}</p>
                {field("step-up-code", k!(totp_code), code).auto("one-time-code").mono().required().focus().view()}
                {move || sso().then(|| view! {
                    <p class="quiet">
                        {t!(step_up_sso)}" "
                        <button type="button" class="link" on:click=move |_| at_provider(job)>{t!(step_up_sso_link)}</button>
                    </p>
                })}
                {crate::forms::dialog_end(job, k!(go_on), close)}
            </form>
        },
    )
}

fn idle_warning() -> impl IntoView {
    let rest = Memo::new(move |_| {
        let now = app().now();
        app().me.with(|m| {
            m.as_ref()
                .map_or(i64::MAX, |m| m.expires_at.saturating_sub(now))
        })
    });
    let soon = Memo::new(move |_| (1..=WARN_MS).contains(&rest.get()));
    let stay = Callback::new(|()| app().refresh_me());
    move || {
        soon.get().then(|| {
            dialog(k!(idle_title), "narrow", stay, view! {
                <p class="big-count">
                    {countdown_ring(move || rest.get() as f64 / WARN_MS as f64)}
                    <span>{move || fill(tx().idle_text, &[("n", &secs(rest.get()).to_string())])}</span>
                </p>
                <footer>
                    {button("btn", k!(sign_out), || app().sign_out(k!(signed_out)))}
                    <button type="button" class="btn primary" autofocus=true on:click=move |_| stay.run(())>
                        {t!(idle_stay)}
                    </button>
                </footer>
            })
        })
    }
}

/// Shown by pages that need the admin role.
pub fn admin_only<V>(content: impl Fn() -> V + Send + Sync + 'static) -> impl IntoView
where
    V: IntoView + 'static,
    V::AsyncOutput: Send,
{
    move || {
        if app().is_admin() {
            content().into_view().into_any()
        } else {
            blank(Icon::Lock, k!(no_permission), k!(no_permission_text), ()).into_any()
        }
    }
}
