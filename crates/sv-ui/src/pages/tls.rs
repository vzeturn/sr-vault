//! Certificate of this server: state, request for the company CA, import.
use crate::api::{self, Verb};
use crate::forms::{dialog_end, field, problem, segmented};
use crate::i18n::{fill, tx};
use crate::icons::Icon;
use crate::pages::start::here;
use crate::state::app;
use crate::ui::{
    Fetch, Job, button, code_block, dialog, fetch, icon_text, notice, show, submit, tag, when,
};
use crate::util::{host_of, lines, names_cover};
use crate::{browser, k, t};
use leptos::prelude::*;
use leptos::task::spawn_local;
use sv_types::*;
use wasm_bindgen::JsCast;
use zeroize::Zeroize;

const DAY: i64 = 86_400_000;

/// The tab of the settings: the address and below it the certificate.
pub fn page() -> impl IntoView {
    let now = fetch::<TlsInfo>(|| "/tls".into());
    view! {
        {address(now)}
        {certificate(now)}
    }
}

/// Whether a certificate with these names is good for the address in the browser.
pub fn covers(names: &[String]) -> bool {
    names_cover(names, &here())
}

/// How people open the vault. With the CA of the vault the certificate follows at once.
pub fn address(now: Fetch<TlsInfo>) -> impl IntoView {
    let stored = fetch::<VaultAddress>(|| "/tls/address".into());
    let renewed = RwSignal::new(false);
    view! {
        <section class="sheet">
            <h2>{t!(start.address)}</h2>
            <p class="lead">{t!(start.address_lead)}</p>
            {move || now.ready().map(|c| {
                let mark = [("host", here())];
                let marks = move || mark.iter().map(|(k, v)| (*k, v.clone())).collect::<Vec<_>>();
                let fine = covers(&c.names);
                let text = move || {
                    let line = if fine { tx().start.address_fine } else { tx().start.address_missing };
                    let marks = marks();
                    fill(line, &marks.iter().map(|(k, v)| (*k, v.as_str())).collect::<Vec<_>>())
                };
                view! {
                    {notice(if fine { "good" } else { "bad" }, text)}
                    {(!fine && !c.self_issued).then(|| notice("warn", t!(start.address_outside)))}
                }
            })}
            {move || renewed.get().then(|| view! {
                {notice("info", t!(start.address_done))}
                <footer>{button("btn primary", k!(start.reload), browser::reload)}</footer>
            })}
            {move || if app().has_role(&[SystemRole::Owner]) {
                show(stored, move |a: VaultAddress| address_form(a, now, renewed)).into_any()
            } else {
                notice("info", t!(start.address_owner)).into_any()
            }}
        </section>
    }
}

fn address_form(a: VaultAddress, now: Fetch<TlsInfo>, renewed: RwSignal<bool>) -> impl IntoView {
    // The address in the browser works for this person, so it is a good first answer.
    let url = RwSignal::new(if a.url.is_empty() {
        browser::origin()
    } else {
        a.url
    });
    // The button then repairs what the red line above says.
    let mut more = a.names;
    let known = host_of(&url.get_untracked()).to_owned();
    if !names_cover(&more, &here()) && !names_cover(&[known], &here()) {
        more.push(here());
    }
    let names = RwSignal::new(more.join("\n"));
    let job = Job::new();
    let send = move |e: leptos::ev::SubmitEvent| {
        e.prevent_default();
        job.run(
            move || {
                let body = VaultAddress {
                    url: url.get_untracked().trim().to_owned(),
                    names: lines(&names.get_untracked()),
                };
                async move { api::send::<_, TlsInfo>(Verb::Put, "/tls/address", &body).await }
            },
            move |c: TlsInfo| {
                renewed.set(c.self_issued);
                app().say(true, k!(saved));
                now.reload();
            },
        );
    };
    view! {
        <form on:submit=send>
            {field("a-url", k!(start.address_url), url).mono().hint(k!(start.address_url_hint)).required().view()}
            {field("a-names", k!(start.address_more), names).area(3).mono().hint(k!(start.address_more_hint)).view()}
            {job.error_line()}
            <footer>{submit("btn primary", k!(start.address_send), job)}</footer>
        </form>
    }
}

/// The certificate in use, and the three ways to one that browsers trust.
pub fn certificate(now: Fetch<TlsInfo>) -> impl IntoView {
    let (asking, importing) = (RwSignal::new(false), RwSignal::new(false));
    let internal = move || now.ready().is_some_and(|c| c.self_issued);
    view! {
        <section class="sheet">
            <h2>{t!(set_tls)}</h2>
            <p class="lead">{t!(tls_lead)}</p>
            {show(now, facts)}
            <h3>{t!(start.cert_ways)}</h3>
            <div class="cards">
                <div class="card">
                    <h4>{t!(start.cert_ca)}</h4>
                    <p>{t!(start.cert_ca_text)}</p>
                    <div class="card-end">{icon_text("btn", Icon::Edit, k!(tls_csr), move || asking.set(true))}</div>
                </div>
                <div class="card">
                    <h4>{t!(start.cert_file)}</h4>
                    <p>{t!(start.cert_file_text)}</p>
                    <div class="card-end">{icon_text("btn", Icon::Plus, k!(tls_import), move || importing.set(true))}</div>
                </div>
                {crate::pages::tls_acme::card(now)}
                <div class=move || if internal() { "card used" } else { "card" }>
                    <h4>{t!(start.cert_own)}" "{move || internal().then(|| tag("good", k!(start.sso_on)))}</h4>
                    <p>{t!(start.cert_own_text)}</p>
                    <div class="card-end">
                        <a class="btn" href="/api/v1/tls/ca" download="sr-vault-ca.pem">{t!(start.cert_own_get)}</a>
                    </div>
                </div>
            </div>
        </section>
        {move || asking.get().then(|| csr(now.ready(), Callback::new(move |()| asking.set(false))))}
        {move || importing.get().then(|| import(Callback::new(move |()| importing.set(false)), Callback::new(move |()| {
            importing.set(false);
            now.reload();
        })))}
    }
}

fn facts(c: TlsInfo) -> impl IntoView {
    let days = (c.not_after - app().offset.get_untracked() - crate::util::pc_now()) / DAY;
    let (tone, label) = if days < 7 {
        ("bad", k!(tls_soon))
    } else if days < 60 {
        ("warn", k!(tls_soon))
    } else {
        ("good", k!(tls_fine))
    };
    view! {
        <dl class="facts wide">
            <dt>{t!(tls_subject)}</dt><dd class="mono">{c.subject}</dd>
            <dt>{t!(tls_issuer)}</dt><dd><span class="mono">{c.issuer}</span>" "{c.self_issued.then(|| tag("info", k!(tls_internal)))}</dd>
            <dt>{t!(tls_names)}</dt><dd class="mono">{c.names.join(", ")}</dd>
            <dt>{t!(tls_until)}</dt><dd>{when(c.not_after)}" "{tag(tone, label)}</dd>
            <dt>{t!(tls_fingerprint)}</dt><dd class="mono breaks">{c.fingerprint_sha256}</dd>
        </dl>
    }
}

fn csr(now: Option<TlsInfo>, close: Callback<()>) -> impl IntoView {
    let names = now.map(|n| n.names).unwrap_or_default();
    let name = RwSignal::new(names.first().cloned().unwrap_or_default());
    let others = RwSignal::new(names.join("\n"));
    let made = RwSignal::new(None::<String>);
    let job = Job::new();
    let send = move |e: leptos::ev::SubmitEvent| {
        e.prevent_default();
        job.run(
            move || {
                let body = CsrRequest {
                    common_name: name.get_untracked().trim().to_owned(),
                    names: lines(&others.get_untracked()),
                };
                async move { api::post::<_, CsrAnswer>("/tls/csr", &body).await }
            },
            move |a| made.set(Some(a.csr_pem)),
        );
    };
    dialog(k!(tls_csr), "", close, move || {
        match made.get() {
        None => view! {
            <form on:submit=send>
                <p>{t!(tls_csr_text)}</p>
                {field("c-name", k!(tls_subject), name).mono().required().focus().view()}
                {field("c-names", k!(tls_names), others).area(3).mono().hint(k!(one_per_line)).required().view()}
                {dialog_end(job, k!(tls_csr_make), close)}
            </form>
        }
        .into_any(),
        Some(pem) => {
            view! { <p>{t!(tls_csr_done)}</p>{code_block(Signal::derive(move || pem.clone()), false)} }.into_any()
        }
    }
    })
}

fn import(close: Callback<()>, done: Callback<()>) -> impl IntoView {
    let pem = RwSignal::new(true);
    let (cert, key, pass, pfx) = (
        RwSignal::new(String::new()),
        RwSignal::new(String::new()),
        RwSignal::new(String::new()),
        RwSignal::new(String::new()),
    );
    let job = Job::new();
    let tried = RwSignal::new(false);
    on_cleanup(move || {
        for s in [key, pass, pfx] {
            s.try_update(|v| v.zeroize());
        }
    });
    let ok = move || {
        if pem.get() {
            cert.with(|c| c.contains("-----BEGIN CERTIFICATE-----"))
        } else {
            !pfx.with(String::is_empty)
        }
    };
    let picked = move |e: leptos::ev::Event| {
        let file = e
            .target()
            .and_then(|t| t.dyn_into().ok())
            .and_then(|i: web_sys::HtmlInputElement| browser::chosen_file(&i));
        spawn_local(async move {
            let Some(f) = file else { return };
            // A PFX with its chain is a few kilobytes.
            let body = if f.size() > 500_000.0 {
                None
            } else {
                browser::read_file(&f).await
            };
            match body.and_then(|b| browser::base64(&b)) {
                Some(b) => pfx.set(b),
                None => app().say(false, k!(file_bad)),
            }
        });
    };
    let send = move |e: leptos::ev::SubmitEvent| {
        e.prevent_default();
        tried.set(true);
        if !ok() {
            return;
        }
        job.run(
            move || {
                let some =
                    |s: RwSignal<String>| Some(s.get_untracked()).filter(|v| !v.trim().is_empty());
                let is_pem = pem.get_untracked();
                let body = TlsImport {
                    certificate_pem: some(cert).filter(|_| is_pem),
                    private_key_pem: some(key).filter(|_| is_pem),
                    pfx_base64: some(pfx).filter(|_| !is_pem),
                    pfx_password: some(pass).filter(|_| !is_pem),
                };
                async move { api::post::<_, TlsInfo>("/tls/import", &body).await }
            },
            move |_| {
                app().say(true, k!(tls_imported));
                done.run(());
            },
        );
    };
    dialog(
        k!(tls_import),
        "",
        close,
        view! {
            <form on:submit=send>
                {segmented(k!(tls_form), pem, vec![(true, |_| "PEM"), (false, |_| "PFX")])}
                {move || if pem.get() {
                    view! {
                        {field("i-cert", k!(tls_cert), cert).area(6).mono().hint(k!(tls_cert_hint)).required().view()}
                        {field("i-key", k!(tls_key), key).area(5).mono().hint(k!(tls_key_hint)).view()}
                    }.into_any()
                } else {
                    view! {
                        <div class="field">
                            <label for="i-pfx">{t!(tls_pfx)}</label>
                            <input id="i-pfx" type="file" accept=".pfx,.p12" on:change=picked />
                        </div>
                        {field("i-pass", k!(password), pass).password().auto("new-password").view()}
                    }.into_any()
                }}
                {problem(move || (tried.get() && !ok()).then_some(k!(tls_cert_bad)))}
                {notice("info", t!(tls_import_text))}
                {dialog_end(job, k!(tls_import), close)}
            </form>
        },
    )
}
