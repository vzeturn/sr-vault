//! Sign-in: single sign-on first, the domain account second, emergency access behind a small link.
use crate::api;
use crate::forms::field;
use crate::gate::frame;
use crate::i18n::{fill, t, tx};
use crate::icons::{Icon, icon};
use crate::route::Route;
use crate::state::app;
use crate::ui::{Job, code_block, fetch, notice, show, submit};
use crate::{browser, k, t};
use leptos::prelude::*;
use sv_types::*;
use zeroize::Zeroize;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Way {
    Usual,
    Emergency,
}

/// Remembers over the round trip to the identity provider that single sign-on was tried.
const TRIED: &str = "sso-tried";

fn sso_was_tried() -> bool {
    let store = browser::window().and_then(|w| w.session_storage().ok().flatten());
    store.is_some_and(|s| matches!(s.get_item(TRIED), Ok(Some(_))))
}
fn note_sso_try() {
    // Without this note only the explanation is missing; the domain account form is always there.
    if let Some(s) = browser::window().and_then(|w| w.session_storage().ok().flatten())
        && s.set_item(TRIED, "1").is_err()
    {
        leptos::logging::warn!("the sign-in note could not be stored");
    }
}
pub fn forget_sso_try() {
    if let Some(s) = browser::window().and_then(|w| w.session_storage().ok().flatten())
        && s.remove_item(TRIED).is_err()
    {
        leptos::logging::warn!("the sign-in note could not be removed");
    }
}

pub fn page() -> impl IntoView {
    let methods = fetch::<AuthMethods>(|| "/auth/methods".into());
    let way = RwSignal::new(Way::Usual);
    let next = RwSignal::new(None::<NextFactor>);
    let failed = app().route.with_untracked(|r| *r == Route::SignInFailed) || sso_was_tried();
    frame(
        view! { <h2>{t!(signin_side_title)}</h2><p>{t!(signin_side_text)}</p> },
        view! {
            {move || app().ended.get().map(|l| notice("info", t(l)))}
            {move || match next.get() {
                Some(n) if n.enrolled => code_form(n.ticket, next, None).into_any(),
                Some(n) => enrol(n.ticket, next).into_any(),
                None => show(methods, move |m| choose(m, failed, way, next)).into_any(),
            }}
        },
    )
}

fn choose(
    m: AuthMethods,
    sso_failed: bool,
    way: RwSignal<Way>,
    next: RwSignal<Option<NextFactor>>,
) -> impl IntoView {
    let label = m.sso_label.clone();
    move || {
        if way.get() == Way::Emergency {
            return view! {
                <div class="stack">
                    <h1>{t!(emergency_title)}</h1>
                    <p class="lead">{t!(emergency_text)}</p>
                    {password_form("/auth/local", k!(username), next)}
                    <p class="quiet"><button type="button" class="link" on:click=move |_| way.set(Way::Usual)>{t!(back_to_signin)}</button></p>
                </div>
            }
            .into_any();
        }
        let label = label.clone();
        view! {
            <div class="stack">
                <h1>{t!(signin_title)}</h1>
                {(m.saml && sso_failed && m.ldap).then(|| notice("warn", t!(sso_failed_ldap)))}
                {(m.saml && sso_failed && !m.ldap).then(|| notice("warn", t!(sso_failed_no_ldap)))}
                {m.saml.then(|| view! {
                    <a class="btn primary wide" href="/api/v1/auth/saml/start" on:click=|_| note_sso_try()>
                        {move || fill(tx().signin_with, &[("name", &label)])}{icon(Icon::Arrow)}
                    </a>
                })}
                {(m.saml && m.ldap).then(|| view! { <div class="or"><span>{t!(or_domain)}</span></div> })}
                {m.ldap.then(|| password_form("/auth/ldap", k!(domain_user), next))}
                {(!m.saml && !m.ldap).then(|| notice("info", t!(no_methods)))}
                {m.local.then(|| view! {
                    <p class="quiet"><button type="button" class="link" on:click=move |_| way.set(Way::Emergency)>{t!(emergency_link)}</button></p>
                })}
            </div>
        }
        .into_any()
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

fn code_form(
    ticket: String,
    next: RwSignal<Option<NextFactor>>,
    heading: Option<crate::i18n::L>,
) -> impl IntoView {
    let code = RwSignal::new(String::new());
    let job = Job::new();
    let send = move |e: leptos::ev::SubmitEvent| {
        e.prevent_default();
        let ticket = ticket.clone();
        job.run(
            move || {
                let body = TotpAnswer {
                    ticket: ticket.clone(),
                    code: code.get_untracked().trim().to_owned(),
                    next_code: None,
                };
                async move { api::post::<_, Me>("/auth/totp", &body).await }
            },
            |me| {
                forget_sso_try();
                if app().route.with_untracked(|r| *r == Route::SignInFailed) {
                    browser::go("#/");
                }
                app().set_me(me);
            },
        );
    };
    view! {
        <form on:submit=send>
            {heading.is_none().then(|| view! { <h1>{t!(totp_title)}</h1><p class="lead">{t!(totp_text)}</p> })}
            {heading.map(|h| view! { <h2>{t(h)}</h2> })}
            {field("totp", k!(totp_code), code).auto("one-time-code").mono().required().focus().view()}
            {job.error_line()}
            <footer>{submit("btn primary wide", k!(signin_send), job)}</footer>
            <p class="quiet"><button type="button" class="link" on:click=move |_| next.set(None)>{t!(back_to_signin)}</button></p>
        </form>
    }
}

/// First use of the second factor. A code from an admin is needed, so a stolen domain password alone cannot enrol.
fn enrol(ticket: String, next: RwSignal<Option<NextFactor>>) -> impl IntoView {
    let code = RwSignal::new(String::new());
    let made = RwSignal::new(None::<TotpEnrolment>);
    let job = Job::new();
    let ticket = StoredValue::new(ticket);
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
                {field("enrol-code", k!(enrol_code), code).mono().hint(k!(enrol_code_hint)).required().focus().view()}
                {job.error_line()}
                <footer>{submit("btn primary wide", k!(go_on), job)}</footer>
            </form>
        }
        .into_any(),
        Some(e) => {
            let key = e.secret_base32.clone();
            view! {
                <div class="stack">
                    <h1>{t!(enrol_scan)}</h1>
                    <p class="lead">{t!(enrol_scan_text)}</p>
                    {qr(&e.otpauth_uri)}
                    <details><summary>{t!(enrol_by_hand)}</summary>{code_block(Signal::derive(move || key.clone()), true)}</details>
                    {code_form(e.ticket, next, Some(k!(enrol_check)))}
                </div>
            }
            .into_any()
        }
    }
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
