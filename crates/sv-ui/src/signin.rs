//! Sign-in: single sign-on first, the domain account second, emergency access behind a small link.
use crate::api;
use crate::entra::{Auto, Entry, own_page};
use crate::forms::field;
use crate::gate::frame;
use crate::i18n::{fill, t, tx};
use crate::icons::{Icon, icon};
use crate::route::Route;
use crate::state::app;
use crate::ui::{Job, button, code_block, dialog, fetch, notice, show, submit};
use crate::util::{pc_now, query};
use crate::{browser, k, t};
use leptos::prelude::*;
use sv_types::*;
use zeroize::Zeroize;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Way {
    Usual,
    Emergency,
}

/// Notes of this tab: single sign-on was tried, and the person was signed out here.
const TRIED: &str = "sso-tried";
const HELD: &str = "sso-held";
/// Note of this browser: time of the last way to the identity provider, or of the last sign-out.
const LAST: &str = "sso-last";
/// Long enough to read where the page goes, and to stop it.
const BEFORE_GOING: std::time::Duration = std::time::Duration::from_millis(900);
/// Still here after so long: the other ways are shown.
const GIVE_UP: std::time::Duration = std::time::Duration::from_secs(10);

/// After signing out the page stays: in this tab until the next sign-in, elsewhere for the usual pause.
pub fn hold_auto() {
    browser::note(HELD, true);
    browser::store(LAST, &pc_now().to_string());
}
pub fn allow_auto() {
    browser::note(HELD, false);
    browser::note(TRIED, false);
    browser::forget(LAST);
}

/// Address that starts the sign-in and comes back to a page of the vault.
pub fn provider_start(microsoft: bool, back: &str) -> String {
    let way = if microsoft { "microsoft" } else { "saml" };
    format!(
        "{}/auth/{way}/start{}",
        api::PREFIX,
        query(&[("return", back)])
    )
}
/// The page that was asked for, if the server can send the browser back to it.
fn asked_for() -> String {
    let page = app().route.with_untracked(Route::href);
    let page = page.trim_start_matches('#');
    if own_page(page) { page } else { "/" }.to_owned()
}

/// True once for every try. Without a note that stays, a broken identity provider could trap the person here.
fn goes_by_itself(m: &AuthMethods) -> bool {
    let a = app();
    let auto = Auto {
        allowed: m.auto_sign_in && (m.saml || m.microsoft),
        stopped: a.entry.with_untracked(|e| *e != Entry::Usual)
            || a.ended.with_untracked(Option::is_some)
            || a.route.with_untracked(|r| *r == Route::SignInFailed)
            || browser::noted(HELD),
        last_try: browser::stored(LAST).map(|t| t.parse().unwrap_or(i64::MAX)),
        now: pc_now(),
    };
    auto.goes() && browser::store_for_sure(LAST, &auto.now.to_string())
}

/// Where the last step of a sign-in leads: into the vault, or back to its beginning.
#[derive(Clone, Copy)]
pub struct Flow {
    pub done: Callback<SignedIn>,
    pub back: Callback<()>,
    /// The words of the way back from the code page: where it leads differs.
    pub back_label: crate::i18n::L,
    /// The button that sends the six digit code.
    pub send_label: crate::i18n::L,
}

fn opened(s: SignedIn) {
    if app().route.with_untracked(|r| *r == Route::SignInFailed) {
        browser::go("#/");
    }
    app().entry.set(Entry::Usual);
    app().set_me(s.me.clone());
    crate::microsoft::keys_now_and_then();
}

pub fn page() -> impl IntoView {
    let methods = fetch::<AuthMethods>(|| "/auth/methods".into());
    let way = RwSignal::new(Way::Usual);
    let next = RwSignal::new(None::<NextFactor>);
    let kinds = RwSignal::new(Kinds::default());
    let failed = app().route.with_untracked(|r| *r == Route::SignInFailed) || browser::noted(TRIED);
    // SAML named no proved second factor: the ticket for the code waits in a cookie of the vault.
    let waiting = RwSignal::new(browser::address().1 == "?factor=saml");
    if waiting.get_untracked() {
        browser::rename(&format!("/{}", browser::hash()));
        leptos::task::spawn_local(async move {
            if let Ok(m) = api::get::<AuthMethods>("/auth/methods").await {
                kinds.set(Kinds {
                    directory: false,
                    provider: Some(m.sso_label),
                });
            }
            let body = serde_json::json!({});
            match api::post::<_, NextFactor>("/auth/saml/factor", &body).await {
                Ok(n) => next.set(Some(n)),
                Err(_) => app().ended.set(Some(k!(ms.err_ticket))),
            }
            waiting.set(false);
        });
    }
    let flow = Flow {
        done: Callback::new(opened),
        back: Callback::new(move |()| next.set(None)),
        back_label: k!(back_to_signin),
        send_label: k!(signin_send),
    };
    frame(
        view! { <h2>{t!(signin_side_title)}</h2><p>{t!(signin_side_text)}</p> },
        view! {
            {move || app().ended.get().map(|l| notice("info", t(l)))}
            {move || match next.get() {
                Some(n) if n.enrolled => {
                    view! { {code_form(n.ticket.clone(), None, flow)}{lost_help(kinds.get_untracked())} }.into_any()
                }
                Some(n) => enrol(n.ticket.clone(), flow).into_any(),
                None if waiting.get() => ().into_any(),
                None => show(methods, move |m| {
                    kinds.set(Kinds::of(&m));
                    first(m, failed, way, next)
                }).into_any(),
            }}
        },
    )
}

/// Goes to the identity provider without a click where that is wanted, otherwise shows the ways in.
fn first(
    m: AuthMethods,
    failed: bool,
    way: RwSignal<Way>,
    next: RwSignal<Option<NextFactor>>,
) -> impl IntoView {
    let going = RwSignal::new(goes_by_itself(&m));
    let slow = RwSignal::new(false);
    if going.get_untracked() {
        let to = provider_start(m.microsoft, &asked_for());
        set_timeout(
            move || {
                if going.try_get_untracked() == Some(true) {
                    browser::note(TRIED, true);
                    browser::leave_for_start(&to);
                }
            },
            BEFORE_GOING,
        );
        set_timeout(
            move || {
                if going.try_get_untracked() == Some(true) {
                    slow.set(true);
                    going.set(false);
                }
            },
            GIVE_UP,
        );
    }
    let label = m.sso_label.clone();
    move || {
        if going.get() {
            let label = label.clone();
            view! {
                <div class="stack">
                    <div class="stack" role="status">
                        <h1>{move || fill(tx().ms.going, &[("name", &label)])}</h1>
                        <p class="lead">{
                            let label = m.sso_label.clone();
                            move || fill(tx().ms.going_text, &[("name", &label)])
                        }</p>
                    </div>
                    <p><button type="button" class="link strong" on:click=move |_| going.set(false)>{t!(ms.other_way)}</button></p>
                </div>
            }
            .into_any()
        } else {
            choose(
                m.clone(),
                failed && !slow.get_untracked(),
                slow.get_untracked(),
                way,
                next,
            )
            .into_any()
        }
    }
}

/// Why the identity provider brought nobody in. The text says what to do instead.
fn refused(label: &str) -> Option<AnyView> {
    let Entry::Refused(code) = app().entry.get_untracked() else {
        return None;
    };
    let label = label.to_owned();
    Some(if crate::ui::is_known(&code) && code != "sign_in_refused" {
        notice("warn", crate::ui::fail_text(api::Fail::new(&code))).into_any()
    } else {
        notice("warn", move || fill(tx().ms.refused, &[("name", &label)])).into_any()
    })
}

fn choose(
    m: AuthMethods,
    sso_failed: bool,
    slow: bool,
    way: RwSignal<Way>,
    next: RwSignal<Option<NextFactor>>,
) -> impl IntoView {
    let label = m.sso_label.clone();
    let off = m.off_after_recovery.clone();
    let sso = m.saml || m.microsoft;
    // With "only the identity provider" the one password form left is the one of the emergency accounts.
    let only = m.only_provider;
    let ldap = m.ldap && !only;
    let kinds = Kinds::of(&m);
    move || {
        if way.get() == Way::Emergency {
            return view! {
                <div class="stack">
                    <h1>{t!(emergency_title)}</h1>
                    <p class="lead">{t!(emergency_text)}</p>
                    {password_form("/auth/local", k!(username), next)}
                    <p class="quiet"><button type="button" class="link" on:click=move |_| way.set(Way::Usual)>{t!(back_to_signin)}</button></p>
                    {lost_help(kinds.clone())}
                </div>
            }
            .into_any();
        }
        // Local accounts are all there is: their form is the sign-in page, not a way for emergencies.
        if !sso && !m.ldap && m.local && !only {
            return view! {
                <div class="stack">
                    <h1>{t!(signin_title)}</h1>
                    {crate::pages::recovery::off_ways(off.clone(), label.clone())}
                    <p class="lead">{t!(help.local_only)}</p>
                    {password_form("/auth/local", k!(username), next)}
                    {lost_help(Kinds::default())}
                </div>
            }
            .into_any();
        }
        let label = label.clone();
        let refused = refused(&label);
        let said_why = refused.is_some() || slow;
        let slow_label = label.clone();
        view! {
            <div class="stack">
                <h1>{t!(signin_title)}</h1>
                {crate::pages::recovery::off_ways(off.clone(), label.clone())}
                {refused}
                {slow.then(|| notice("warn", move || fill(tx().ms.going_slow, &[("name", &slow_label)])))}
                {(sso && sso_failed && !said_why).then(|| notice("warn", t(if ldap { k!(sso_failed_ldap) } else { k!(sso_failed_no_ldap) })))}
                {sso.then(|| view! {
                    <a class="btn primary wide" href=provider_start(m.microsoft, &asked_for())
                        on:click=|_| browser::note(TRIED, true)>
                        {move || fill(tx().signin_with, &[("name", &label)])}{icon(Icon::Arrow)}
                    </a>
                })}
                {(sso && ldap).then(|| view! { <div class="or"><span>{t!(or_domain)}</span></div> })}
                {ldap.then(|| password_form("/auth/ldap", k!(domain_user), next))}
                {(!sso && !ldap).then(|| notice("info", t!(no_methods)))}
                // Always there: it is the way back when the identity provider or the directory does not work.
                <p class="quiet"><button type="button" class="link" on:click=move |_| way.set(Way::Emergency)>{t(if only { k!(ms.emergency) } else { k!(emergency_link) })}</button></p>
                {lost_help(kinds.clone())}
            </div>
        }
        .into_any()
    }
}

/// The code of the authenticator app. After many wrong codes the vault asks for two in a row; it never says which of
/// them was wrong.
#[derive(Clone, Copy)]
pub struct Codes {
    code: RwSignal<String>,
    next: RwSignal<String>,
    two: RwSignal<bool>,
}
impl Codes {
    pub fn new() -> Self {
        Codes {
            code: RwSignal::new(String::new()),
            next: RwSignal::new(String::new()),
            two: RwSignal::new(false),
        }
    }
    pub fn first(self) -> String {
        self.code.get_untracked().trim().to_owned()
    }
    pub fn later(self) -> Option<String> {
        self.two
            .get_untracked()
            .then(|| self.next.get_untracked().trim().to_owned())
    }
    /// Opens the second field when the server asks for it, and empties both when they were wrong.
    pub fn follow(self, job: Job) {
        Effect::new(move |_| {
            let (asked, wrong) = job.err.with(|e| {
                e.as_ref().map_or((false, false), |e| {
                    (e.is("two_codes_needed"), e.is("bad_code"))
                })
            });
            if asked {
                self.two.set(true);
            } else if wrong {
                self.code.update(|c| c.zeroize());
                self.next.update(|c| c.zeroize());
            }
        });
    }
    pub fn view(self, id: &'static str, next_id: &'static str, job: Job) -> impl IntoView {
        // Any failure but the request for a second code may come from a clock that is off.
        let refused = Memo::new(move |_| {
            job.err
                .with(|e| e.as_ref().is_some_and(|e| !e.is("two_codes_needed")))
        });
        Effect::new(move |_| {
            if refused.get() {
                app().read_clock();
            }
        });
        view! {
            {field(id, k!(totp_code), self.code).auto("one-time-code").mono().required().focus().view()}
            {move || self.two.get().then(|| view! {
                {field(next_id, k!(ms.next_code), self.next).auto("one-time-code").mono().hint(k!(ms.two_codes)).required().focus().view()}
            })}
            {move || job.err.get().map(|e| {
                let kind = if e.is("two_codes_needed") { "warn" } else { "bad" };
                notice(kind, crate::ui::fail_text(e))
            })}
            {move || refused.get().then(crate::pages::guide_ways::clock_note)}
        }
    }
}

/// Runs it with a confirmation that is still fresh. Before a question that takes a code of its own: a code counts once,
/// so asking for both at the same time would lose one.
pub fn after_step_up(then: Callback<()>) {
    let until = app()
        .me
        .with_untracked(|m| m.as_ref().and_then(|m| m.step_up_until));
    if until.is_some_and(|t| t > app().now() + 60_000) {
        then.run(());
    } else {
        app().step_up.set(Some(then));
    }
}

/// A question that is answered with a code of the person's own app. The code travels in the same call, so a session that
/// somebody took over is not enough.
pub fn confirm_code(
    title: crate::i18n::L,
    text: crate::i18n::L,
    yes: crate::i18n::L,
    job: Job,
    codes: Codes,
    close: Callback<()>,
    act: Callback<()>,
) -> impl IntoView {
    codes.follow(job);
    let send = move |e: leptos::ev::SubmitEvent| {
        e.prevent_default();
        act.run(());
    };
    dialog(
        title,
        "narrow",
        close,
        view! {
            <form on:submit=send>
                <p>{t(text)}</p>
                {codes.view("own-code", "own-next", job)}
                <p class="hint">{t!(ms.own_code)}</p>
                <footer>
                    {button("btn", k!(cancel), move || close.run(()))}
                    {submit("btn primary", yes, job)}
                </footer>
            </form>
        },
    )
}

/// Which kinds of account sign in here beside the local ones.
#[derive(Clone, Default)]
pub struct Kinds {
    pub directory: bool,
    /// The name of the single sign-on, if there is one.
    pub provider: Option<String>,
}

impl Kinds {
    fn of(m: &AuthMethods) -> Self {
        let provider = if m.microsoft {
            Some("Microsoft".to_owned())
        } else {
            m.saml.then(|| m.sso_label.clone())
        };
        Kinds {
            directory: m.ldap && !m.only_provider,
            provider,
        }
    }
}

/// What a person reads who cannot get in any more. Each kind of account that can sign in here says what is true for it.
pub fn lost_help(kinds: Kinds) -> impl IntoView {
    let Kinds {
        directory,
        provider,
    } = kinds;
    let named = |text: fn() -> &'static str, name: &str| {
        let name = name.to_owned();
        move || fill(text(), &[("name", &name)])
    };
    let phone = provider
        .as_deref()
        .map(|name| named(|| tx().help.phone_provider, name));
    let password = provider.as_deref().map(|name| {
        (
            named(|| tx().help.kind_provider, name),
            named(|| tx().help.password_provider, name),
        )
    });
    view! {
        <div class="lost">
            <details>
                <summary>{t!(help.lost_phone)}</summary>
                <p>{t!(help.phone_all)}</p>
                {phone.map(|line| view! { <p>{line}</p> })}
                <p>{t!(place.only_owner)}</p>
            </details>
            <details>
                <summary>{t!(help.lost_password)}</summary>
                <dl>
                    <dt>{t!(help.kind_local)}</dt><dd>{t!(help.password_local)}</dd>
                    {directory.then(|| view! { <dt>{t!(help.kind_directory)}</dt><dd>{t!(help.password_directory)}</dd> })}
                    {password.map(|(kind, what)| view! { <dt>{kind}</dt><dd>{what}</dd> })}
                </dl>
                <p>{t!(place.only_owner)}</p>
            </details>
        </div>
    }
}

fn password_form(
    path: &'static str,
    user_label: crate::i18n::L,
    next: RwSignal<Option<NextFactor>>,
) -> impl IntoView {
    let (user, pass) = (RwSignal::new(String::new()), RwSignal::new(String::new()));
    let job = Job::new();
    on_cleanup(move || {
        pass.try_update(|p| p.zeroize());
    });
    let send = move |e: leptos::ev::SubmitEvent| {
        e.prevent_default();
        job.run(
            move || {
                let body = PasswordSignIn {
                    username: user.get_untracked().trim().to_owned(),
                    password: pass.get_untracked(),
                };
                async move { api::post::<_, NextFactor>(path, &body).await }
            },
            move |n| {
                pass.update(|p| p.zeroize());
                next.set(Some(n));
            },
        );
    };
    view! {
        <form on:submit=send>
            {field("user", user_label, user).auto("username").required().view()}
            {field("pass", k!(password), pass).password().auto("current-password").required().view()}
            {job.error_line()}
            <footer>{submit("btn wide", k!(go_on), job)}</footer>
        </form>
    }
}

pub fn code_form(ticket: String, heading: Option<crate::i18n::L>, flow: Flow) -> impl IntoView {
    let codes = Codes::new();
    let job = Job::new();
    codes.follow(job);
    let send = move |e: leptos::ev::SubmitEvent| {
        e.prevent_default();
        let ticket = ticket.clone();
        job.run(
            move || {
                let body = TotpAnswer {
                    ticket: ticket.clone(),
                    code: codes.first(),
                    next_code: codes.later(),
                };
                async move { api::post::<_, SignedIn>("/auth/totp", &body).await }
            },
            move |s| flow.done.run(s),
        );
    };
    view! {
        <form on:submit=send>
            {heading.is_none().then(|| view! { <h1>{t!(totp_title)}</h1><p class="lead">{t!(totp_text)}</p> })}
            {heading.map(|h| view! { <h2>{t(h)}</h2> })}
            {codes.view("totp", "totp-next", job)}
            <footer>{submit("btn primary wide", flow.send_label, job)}</footer>
            <p class="quiet"><button type="button" class="link" on:click=move |_| flow.back.run(())>{t(flow.back_label)}</button></p>
        </form>
    }
}

/// First use of the second factor. A code from an admin is needed, so a stolen domain password alone cannot enrol.
pub fn enrol(ticket: String, flow: Flow) -> impl IntoView {
    let code = RwSignal::new(String::new());
    let made = RwSignal::new(None::<TotpEnrolment>);
    let job = Job::new();
    let ticket = StoredValue::new(ticket);
    let back = flow.back;
    let send = move |e: leptos::ev::SubmitEvent| {
        e.prevent_default();
        job.run(
            move || {
                let c = code.get_untracked().trim().to_owned();
                let body = TotpEnrolRequest {
                    ticket: ticket.get_value(),
                    enrol_code: (!c.is_empty()).then_some(c),
                };
                async move { api::post::<_, TotpEnrolment>("/auth/totp/enrol", &body).await }
            },
            move |r| made.set(Some(r)),
        );
    };
    move || {
        match made.get() {
        None => view! {
            <form on:submit=send>
                <h1>{t!(enrol_title)}</h1>
                <p class="lead">{t!(enrol_text)}</p>
                <p>{t!(help.enrol_who)}" "{t!(help.enrol_without)}</p>
                <p class="quiet">{t!(place.only_owner)}</p>
                {field("enrol-code", k!(enrol_code), code).mono().hint(k!(enrol_code_hint)).required().focus().view()}
                {job.error_line()}
                <footer>{submit("btn primary wide", k!(go_on), job)}</footer>
                <p class="quiet">
                    <button type="button" class="link" on:click=move |_| back.run(())>{t!(back_to_signin)}</button>
                </p>
            </form>
        }
        .into_any(),
        Some(e) => scan(e, flow, None).into_any(),
    }
    }
}

/// The QR code of a new second factor, the typed key, and the first code.
pub fn scan(e: TotpEnrolment, flow: Flow, below_heading: Option<AnyView>) -> impl IntoView {
    let key = e.secret_base32.clone();
    view! {
        <div class="stack">
            <h1>{t!(enrol_scan)}</h1>
            {below_heading}
            <p class="lead">{t!(enrol_scan_text)}</p>
            {qr(&e.otpauth_uri)}
            <details><summary>{t!(enrol_by_hand)}</summary>{code_block(Signal::derive(move || key.clone()), true)}</details>
            {code_form(e.ticket.clone(), Some(k!(enrol_check)), flow)}
        </div>
    }
}

/// QR code as one SVG path. Always dark on white, so cameras can read it in the dark look too.
fn qr(text: &str) -> impl IntoView + use<> {
    let code = qrcodegen::QrCode::encode_text(text, qrcodegen::QrCodeEcc::Medium).ok()?;
    let n = code.size();
    let mut path = String::new();
    for y in 0..n {
        for x in 0..n {
            if code.get_module(x, y) {
                path.push_str(&format!("M{} {}h1v1h-1z", x + 3, y + 3));
            }
        }
    }
    Some(view! {
        <svg class="qr" viewBox=format!("0 0 {0} {0}", n + 6) role="img" aria-label=t!(enrol_qr) shape-rendering="crispEdges">
            <rect width="100%" height="100%" class="qr-back" /><path d=path class="qr-front" />
        </svg>
    })
}
