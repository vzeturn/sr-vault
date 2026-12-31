//! The third way to a trusted certificate: an ACME server issues it and the vault renews it.
use crate::api::{self, Verb};
use crate::forms::{dialog_end, field};
use crate::i18n::L;
use crate::icons::Icon;
use crate::state::app;
use crate::ui::{Fetch, Job, button, dialog, fetch, icon_text, notice, show, tag, when};
use crate::{k, t};
use leptos::prelude::*;
use sv_types::*;
use zeroize::Zeroize;

/// The card among the ways to a certificate. `now` is the certificate in use, read again after a change.
pub fn card(now: Fetch<TlsInfo>) -> impl IntoView {
    let state = fetch::<AcmeState>(|| "/tls/acme".into());
    let editing = RwSignal::new(None::<AcmeState>);
    let again = Callback::new(move |()| {
        state.reload();
        now.reload();
    });
    let used = move || state.ready().is_some_and(|s| s.in_use);
    view! {
        <div class=move || if used() { "card used" } else { "card" }>
            <h4>{t!(acme.title)}" "{move || used().then(|| tag("good", k!(start.sso_on)))}</h4>
            <p>{t!(acme.text)}</p>
            {show(state, move |s: AcmeState| body(s, editing, again))}
        </div>
        {move || editing.get().map(|s| settings(s, Callback::new(move |()| editing.set(None)), Callback::new(move |()| {
            editing.set(None);
            again.run(());
        })))}
    }
}

fn body(s: AcmeState, editing: RwSignal<Option<AcmeState>>, again: Callback<()>) -> impl IntoView {
    let owner = app().has_role(&[SystemRole::Owner]);
    let job = Job::new();
    let off = move || {
        job.run(
            || async { api::delete("/tls/acme").await },
            move |()| {
                app().say(true, k!(acme.off_done));
                again.run(());
            },
        );
    };
    let on = s.on;
    let failed = !s.error.is_empty();
    let waiting = on && !failed && !s.in_use;
    let next = s.next_order;
    let since = s.failing_since;
    // The kind that the ACME server told, a word of the protocol.
    let problem = (!s.problem.is_empty()).then(|| format!(" ({})", s.problem));
    let why = failed.then(|| reason(&s.error));
    let start = s.clone();
    view! {
        {on.then(|| view! { <p class="mono breaks">{s.directory_url.clone()}</p> })}
        {why.map(|why| notice("warn", view! { {move || why(crate::i18n::tx())}{problem.clone()} }))}
        {since.map(|t| view! { <p>{t!(acme.failing_since)}{when(t)}</p> })}
        {next.map(|t| view! {
            <p>{if failed { t!(acme.next_try).into_any() } else { t!(acme.next_renewal).into_any() }}{when(t)}</p>
        })}
        {waiting.then(|| notice("info", t!(acme.waiting)))}
        <div class="card-end">
            {on.then(|| button("btn", k!(acme.again), move || again.run(())))}
            {(on && owner).then(|| button("btn", k!(acme.off), off))}
            {owner.then(|| icon_text("btn", Icon::Edit, if on { k!(acme.change) } else { k!(acme.setup) }, move || {
                editing.set(Some(start.clone()));
            }))}
        </div>
        {job.error_line()}
    }
}

fn reason(code: &str) -> L {
    match code {
        "settings" => k!(acme.e_settings),
        "address" => k!(acme.e_address),
        "files" => k!(acme.e_files),
        "audit" => k!(acme.e_audit),
        "account" => k!(acme.e_account),
        "refused" => k!(acme.e_refused),
        "challenge" => k!(acme.e_challenge),
        "no_tls_alpn" => k!(acme.e_no_tls_alpn),
        "certificate" => k!(acme.e_certificate),
        "unreachable" => k!(acme.e_unreachable),
        "trust" => k!(acme.e_trust),
        "elsewhere" => k!(acme.e_elsewhere),
        "timeout" => k!(acme.e_timeout),
        _ => k!(acme.e_other),
    }
}

fn settings(s: AcmeState, close: Callback<()>, done: Callback<()>) -> impl IntoView {
    let directory = RwSignal::new(s.directory_url);
    let email = RwSignal::new(s.email);
    let id = RwSignal::new(s.eab_key_id);
    let key = RwSignal::new(String::new());
    let ca = RwSignal::new(s.ca_pem);
    let job = Job::new();
    on_cleanup(move || {
        key.try_update(|v| v.zeroize());
    });
    let kept = s.has_eab_key;
    let send = move |e: leptos::ev::SubmitEvent| {
        e.prevent_default();
        job.run(
            move || {
                let body = AcmeInput {
                    directory_url: directory.get_untracked().trim().to_owned(),
                    email: email.get_untracked().trim().to_owned(),
                    eab_key_id: id.get_untracked().trim().to_owned(),
                    eab_hmac_key: key.get_untracked().trim().to_owned(),
                    ca_pem: ca.get_untracked(),
                };
                async move { api::send::<_, AcmeState>(Verb::Put, "/tls/acme", &body).await }
            },
            move |_| {
                app().say(true, k!(acme.saved));
                done.run(());
            },
        );
    };
    let eab = field("acme-key", k!(acme.eab_key), key)
        .password()
        .auto("new-password");
    let eab = if kept {
        eab.hint(k!(acme.eab_key_kept))
    } else {
        eab
    };
    dialog(
        k!(acme.setup),
        "",
        close,
        view! {
            <form on:submit=send>
                {field("acme-directory", k!(acme.directory), directory).mono().hint(k!(acme.directory_hint)).required().view()}
                {field("acme-ca", k!(acme.ca), ca).area(5).mono().hint(k!(acme.ca_hint)).required().view()}
                {field("acme-email", k!(acme.email), email).view()}
                {field("acme-id", k!(acme.eab_id), id).mono().view()}
                {eab.view()}
                {notice("info", t!(acme.terms))}
                {dialog_end(job, k!(acme.send), close)}
            </form>
        },
    )
}
