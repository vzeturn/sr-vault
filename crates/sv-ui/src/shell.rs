//! The frame around the pages: navigation, top bar, search, session warning, second factor, messages.
use crate::api;
use crate::brand_page::brand_slot;
use crate::entra::Entry;
use crate::i18n::{L, Lang, fill, t, tx};
use crate::icons::{Icon, countdown_ring, icon};
use crate::logic::{SHOW_MS, WARN_MS, left, secs};
use crate::parts::{Part, has, on};
use crate::route::Route;
use crate::state::{Look, Phase, Toast, app};
use crate::ui::{
    Job, Load, blank, button, dialog, fetch, icon_button, notice, secret_name, submit,
};
use crate::{browser, gate, k, microsoft, pages, signin, t};
use leptos::prelude::*;
use sv_types::*;

struct Item {
    route: Route,
    icon: Icon,
    label: L,
}

/// The menu, the search and the titles: only what this release has.
fn items() -> Vec<Item> {
    let item = |route, icon, label| Item { route, icon, label };
    let all = vec![
        item(Route::Dashboard, Icon::Home, k!(nav_dashboard)),
        item(
            Route::Secrets {
                folder: String::new(),
                id: None,
            },
            Icon::Key,
            k!(nav_secrets),
        ),
        item(Route::Developers, Icon::List, k!(dev.title)),
        item(Route::Approvals, Icon::Check, k!(nav_approvals)),
        item(Route::Machines, Icon::Server, k!(nav_machines)),
        item(Route::Rotation, Icon::Rotate, k!(nav_rotation)),
        item(Route::Audit, Icon::List, k!(nav_audit)),
        item(Route::Access, Icon::People, k!(nav_access)),
        item(
            Route::Settings(String::new()),
            Icon::Sliders,
            k!(nav_settings),
        ),
        item(Route::Start(String::new()), Icon::Arrow, k!(start.nav)),
        item(Route::Readiness(false), Icon::Pulse, k!(ready.title)),
        item(Route::System, Icon::Disk, k!(nav_system)),
    ];
    all.into_iter().filter(|i| has(i.route.part())).collect()
}

/// Of these, the pages that have something for the person who is signed in.
fn mine() -> impl Iterator<Item = Item> {
    let roles = app().roles.get();
    items().into_iter().filter(move |i| i.route.open_to(&roles))
}

pub fn title(r: &Route) -> L {
    match r {
        Route::NetworkConfirm(_) => return k!(net_confirm_title),
        Route::Restore => return k!(bak.side_title),
        Route::Missing => return k!(live.missing),
        _ => {}
    }
    items()
        .into_iter()
        .find(|i| i.route.screen() == r.screen())
        .map_or(k!(nav_dashboard), |i| i.label)
}

pub fn window() -> impl IntoView {
    let phase = Memo::new(move |_| app().phase());
    let screen = Memo::new(move |_| app().route.with(Route::screen));
    let from_microsoft = Memo::new(move |_| {
        app().entry.with(|e| match e {
            Entry::Microsoft(a) if on(Part::Microsoft) => Some(a.clone()),
            _ => None,
        })
    });
    // Asked before the state of the vault: the page stays while the server restarts.
    let restoring = Memo::new(move |_| on(Part::Restore) && screen.get() == "restore");
    view! {
        {move || {
            if let Some(arrival) = from_microsoft.get() {
                return microsoft::page(arrival).into_any();
            }
            if on(Part::Network) && screen.get() == "network-confirm" {
                return gate::network_confirm().into_any();
            }
            // The page asked the server to start again: nothing else is shown until the new one answers.
            if let Some(why) = app().away.get() {
                return gate::away(why).into_any();
            }
            if restoring.get() {
                return pages::restore::page().into_any();
            }
            match phase.get() {
                Phase::Starting => gate::starting().into_any(),
                Phase::Unreachable => gate::unreachable().into_any(),
                Phase::Setup => pages::guide::setup().into_any(),
                Phase::Sealed => gate::unseal().into_any(),
                Phase::Recovery => crate::pages::recovery::waiting().into_any(),
                Phase::SignIn => signin::page().into_any(),
                Phase::Open => open(screen).into_any(),
            }
        }}
        <div class="toasts" role="status" aria-live="polite">
            <For each=move || floating() key=|x| x.id let(x)>
                {message(x.good, x.text)}
            </For>
        </div>
    }
}

/// The messages that float over an open vault; a page before sign-in shows its own.
fn floating() -> Vec<Toast> {
    if app().frames.get() > 0 {
        Vec::new()
    } else {
        app().toasts.get()
    }
}

pub fn message(good: bool, text: L) -> impl IntoView {
    view! {
        <div class=if good { "toast good" } else { "toast bad" }>
            {icon(if good { Icon::Check } else { Icon::Alert })}<span>{t(text)}</span>
        </div>
    }
}

fn open(screen: Memo<&'static str>) -> impl IntoView {
    let menu = RwSignal::new(false);
    let closed = Memo::new(move |_| {
        let roles = app().roles.get();
        app().route.with(|r| !r.open_to(&roles))
    });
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
    // The identity provider sent the browser back without a fresh confirmation; the session is still there.
    if app()
        .entry
        .with_untracked(|e| matches!(e, Entry::Refused(_)))
    {
        app().entry.set(Entry::Usual);
        app().say(false, k!(ms.refused_again));
    }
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
                    {move || mine().map(|i| {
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
                    {wrong_codes()}
                    {move || match screen.get() {
                        // An address that was typed: say it, and ask the server nothing that it would refuse.
                        "audit" | "access" | "machines" if closed.get() => {
                            blank(Icon::Lock, k!(no_permission), k!(no_permission_text), ()).into_any()
                        }
                        "secrets" => pages::secrets::page().into_any(),
                        "approvals" => pages::approvals::page().into_any(),
                        "developers" => pages::developers::page().into_any(),
        "machines" => pages::machines::page().into_any(),
                        "rotation" if on(Part::Rotation) => pages::rotation::page().into_any(),
                        "audit" => pages::audit::page().into_any(),
                        "access" => pages::access::page().into_any(),
                        "settings" => pages::settings::page().into_any(),
                        "system" => pages::system::page().into_any(),
                        "start" => pages::start::page().into_any(),
                        "readiness" if on(Part::Readiness) => pages::readiness::page().into_any(),
                        "missing" => pages::missing().into_any(),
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

/// Codes that the person did not type mean that somebody has the password.
fn wrong_codes() -> impl IntoView {
    move || {
        let n = app().wrong_codes.get();
        (n > 0).then(|| {
            view! {
                <div class="wrong-codes">
                    {notice("bad", view! {
                        <p><b>{move || fill(tx().ms.wrong_codes, &[("n", &n.to_string())])}</b>" "{t!(ms.wrong_codes_what)}</p>
                    })}
                    {button("btn", k!(ms.seen), || app().wrong_codes.set(0))}
                </div>
            }
        })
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
            mine()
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
            let page = app().route.with_untracked(Route::href);
            let page = page.trim_start_matches('#');
            let body = SamlStepUpRequest {
                purpose: StepUpPurpose::Critical,
                return_to: crate::entra::own_page(page).then(|| page.to_owned()),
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
    let codes = signin::Codes::new();
    let job = Job::new();
    codes.follow(job);
    let close = Callback::new(|()| app().step_up.set(None));
    // A Microsoft sign-in is never enough for this; only SAML can confirm a person again.
    let methods = fetch::<AuthMethods>(|| "/auth/methods".into());
    let send = move |e: leptos::ev::SubmitEvent| {
        e.prevent_default();
        job.run(
            move || {
                let body = StepUpRequest {
                    code: codes.first(),
                    next_code: codes.later(),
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
            && methods.ready().is_some_and(|m| m.saml)
    };
    dialog(
        k!(step_up_title),
        "narrow",
        close,
        view! {
            <form on:submit=send>
                <p>{t!(step_up_text)}</p>
                {codes.view("step-up-code", "step-up-next", job)}
                {move || sso().then(|| view! {
                    <p class="quiet">
                        {t!(step_up_sso)}" "
                        <button type="button" class="link" on:click=move |_| at_provider(job)>{t!(step_up_sso_link)}</button>
                    </p>
                })}
                <footer>
                    {button("btn", k!(cancel), move || close.run(()))}
                    {submit("btn primary", k!(go_on), job)}
                </footer>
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
