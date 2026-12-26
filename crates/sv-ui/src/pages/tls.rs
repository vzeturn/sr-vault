//! Certificate of this server: state, request for the company CA, import.
use crate::api;
use crate::forms::{dialog_end, field, problem, segmented};
use crate::icons::Icon;
use crate::state::app;
use crate::ui::{Job, code_block, dialog, fetch, icon_text, notice, show, tag, when};
use crate::util::lines;
use crate::{browser, k, t};
use leptos::prelude::*;
use leptos::task::spawn_local;
use sv_types::*;
use wasm_bindgen::JsCast;
use zeroize::Zeroize;

const DAY: i64 = 86_400_000;

pub fn page() -> impl IntoView {
    let now = fetch::<TlsInfo>(|| "/tls".into());
    let (asking, importing) = (RwSignal::new(false), RwSignal::new(false));
    view! {
        <section class="sheet">
            <h2>{t!(set_tls)}</h2>
            <p class="lead">{t!(tls_lead)}</p>
            {show(now, move |c: TlsInfo| {
                let days = (c.not_after - app().offset.get_untracked() - crate::util::pc_now()) / DAY;
                let (tone, label) = if days < 7 { ("bad", k!(tls_soon)) } else if days < 60 { ("warn", k!(tls_soon)) } else { ("good", k!(tls_fine)) };
                view! {
                    <dl class="facts wide">
                        <dt>{t!(tls_subject)}</dt><dd class="mono">{c.subject}</dd>
                        <dt>{t!(tls_issuer)}</dt><dd><span class="mono">{c.issuer}</span>" "{c.self_issued.then(|| tag("info", k!(tls_internal)))}</dd>
                        <dt>{t!(tls_names)}</dt><dd class="mono">{c.names.join(", ")}</dd>
                        <dt>{t!(tls_until)}</dt><dd>{when(c.not_after)}" "{tag(tone, label)}</dd>
                        <dt>{t!(tls_fingerprint)}</dt><dd class="mono breaks">{c.fingerprint_sha256}</dd>
                    </dl>
                }
            })}
            <footer>
                {icon_text("btn", Icon::Edit, k!(tls_csr), move || asking.set(true))}
                {icon_text("btn primary", Icon::Plus, k!(tls_import), move || importing.set(true))}
            </footer>
        </section>
        {move || asking.get().then(|| csr(now.ready(), Callback::new(move |()| asking.set(false))))}
        {move || importing.get().then(|| import(Callback::new(move |()| importing.set(false)), Callback::new(move |()| {
            importing.set(false);
            now.reload();
        })))}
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
