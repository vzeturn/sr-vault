//! The third way to a trusted certificate: an ACME server issues it and the vault renews it.
use crate::api::{self, Verb};
use crate::forms::{dialog_end, field, problem};
use crate::i18n::L;
use crate::icons::Icon;
use crate::state::app;
use crate::ui::{Fetch, Job, button, confirm, dialog, fetch, icon_text, notice, show, tag, when};
use crate::{k, t};
use leptos::prelude::*;
use sv_types::*;
use zeroize::Zeroize;

/// The card among the ways to a certificate. `now` is the certificate in use, read again after a change.
pub fn card(now: Fetch<TlsInfo>) -> impl IntoView {
    let state = fetch::<AcmeState>(|| "/tls/acme".into());
    let editing = RwSignal::new(None::<AcmeState>);
    let turning_off = RwSignal::new(false);
    let again = Callback::new(move |()| {
        state.reload();
        now.reload();
    });
    let used = move || state.ready().is_some_and(|s| s.in_use);
    view! {
        <div class=move || if used() { "card used" } else { "card" }>
            <h4>{t!(acme.title)}" "{move || used().then(|| tag("good", k!(start.sso_on)))}</h4>
            <p>{t!(acme.text)}</p>
            {show(state, move |s: AcmeState| body(s, editing, turning_off, again))}
        </div>
        {move || turning_off.get().then(|| {
            let close = Callback::new(move |()| turning_off.set(false));
            switch_off(close, Callback::new(move |()| {
                turning_off.set(false);
                again.run(());
            }))
        })}
        {move || editing.get().map(|s| settings(s, Callback::new(move |()| editing.set(None)), Callback::new(move |()| {
            editing.set(None);
            again.run(());
        })))}
    }
}

/// What the card says about the certificate by ACME.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Phase {
    Off,
    InUse,
    Waiting,
    Failing,
}

fn phase(s: &AcmeState) -> Phase {
    if !s.on {
        Phase::Off
    } else if !s.error.is_empty() {
        Phase::Failing
    } else if s.in_use {
        Phase::InUse
    } else {
        Phase::Waiting
    }
}

/// The account binding is a key id and its key, or neither. An empty key stands for the stored one of the same id.
fn binding_gap(id: &str, key: &str, old: &AcmeState) -> Option<L> {
    let id = id.trim();
    match (id.is_empty(), key.trim().is_empty()) {
        (true, false) => Some(k!(acme.eab_no_id)),
        (false, true) if !(old.has_eab_key && id == old.eab_key_id) => Some(k!(acme.eab_no_key)),
        _ => None,
    }
}

fn switch_off(close: Callback<()>, done: Callback<()>) -> impl IntoView {
    let job = Job::new();
    let act = Callback::new(move |()| {
        job.run(
            || async { api::delete("/tls/acme").await },
            move |()| {
                app().say(true, k!(acme.off_done));
                done.run(());
            },
        );
    });
    confirm(
        k!(acme.off),
        k!(acme.off_ask),
        k!(acme.off),
        job,
        close,
        act,
    )
}

fn body(
    s: AcmeState,
    editing: RwSignal<Option<AcmeState>>,
    turning_off: RwSignal<bool>,
    again: Callback<()>,
) -> impl IntoView {
    let owner = app().has_role(&[SystemRole::Owner]);
    let phase = phase(&s);
    let on = s.on;
    let failed = phase == Phase::Failing;
    let next = s.next_order;
    let since = s.failing_since;
    // The kind that the ACME server told, a word of the protocol.
    let kind = (!s.problem.is_empty()).then(|| format!(" ({})", s.problem));
    let why = failed.then(|| reason(&s.error));
    let line = match phase {
        Phase::InUse => Some(view! { <p>{t!(acme.in_use)}</p> }.into_any()),
        Phase::Waiting => Some(notice("info", t!(acme.waiting)).into_any()),
        Phase::Off | Phase::Failing => None,
    };
    let start = s.clone();
    view! {
        {on.then(|| view! { <p class="mono breaks">{s.directory_url.clone()}</p> })}
        {line}
        {why.map(|why| notice("warn", view! { {move || why(crate::i18n::tx())}{kind.clone()} }))}
        {since.map(|t| view! { <p>{t!(acme.failing_since)}{when(t)}</p> })}
        {next.map(|t| view! {
            <p>{if failed { t!(acme.next_try).into_any() } else { t!(acme.next_renewal).into_any() }}{when(t)}</p>
        })}
        <div class="card-end">
            {on.then(|| button("btn", k!(acme.again), move || again.run(())))}
            {(on && owner).then(|| button("btn", k!(acme.off), move || turning_off.set(true)))}
            {owner.then(|| icon_text("btn", Icon::Edit, if on { k!(acme.change) } else { k!(acme.setup) }, move || {
                editing.set(Some(start.clone()));
            }))}
        </div>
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
    let directory = RwSignal::new(s.directory_url.clone());
    let email = RwSignal::new(s.email.clone());
    let id = RwSignal::new(s.eab_key_id.clone());
    let key = RwSignal::new(String::new());
    let ca = RwSignal::new(s.ca_pem.clone());
    let tried = RwSignal::new(false);
    let job = Job::new();
    on_cleanup(move || {
        key.try_update(|v| v.zeroize());
    });
    let kept = s.has_eab_key;
    let old = StoredValue::new(s);
    let gap = move || old.with_value(|old| id.with(|id| key.with(|key| binding_gap(id, key, old))));
    let send = move |e: leptos::ev::SubmitEvent| {
        e.prevent_default();
        tried.set(true);
        if gap().is_some() {
            return;
        }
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
        eab.hint(k!(acme.eab_both))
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
                {problem(move || gap().filter(|_| tried.get()))}
                {notice("info", t!(acme.terms))}
                {dialog_end(job, k!(acme.send), close)}
            </form>
        },
    )
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::i18n::{Lang, texts};
    use std::collections::BTreeSet;

    /// Words between quotes that are not reasons of a failure.
    const NOT_CODES: &[&str] = &["", "unauthorized"];

    fn quoted(line: &str) -> Vec<(&str, &str)> {
        let parts: Vec<&str> = line.split('"').collect();
        let plain = |w: &str| w.chars().all(|c| c.is_ascii_lowercase() || c == '_');
        (1..parts.len())
            .step_by(2)
            .filter(|i| plain(parts[*i]))
            .map(|i| (parts[i - 1], parts[i]))
            .collect()
    }

    /// The codes as the server writes them: every word of the order, and in the state the ones given as a reason.
    fn server_codes() -> BTreeSet<String> {
        let folder = concat!(env!("CARGO_MANIFEST_DIR"), "/../sv-server/src/acme/");
        let mut out = BTreeSet::new();
        for (file, all) in [("order.rs", true), ("mod.rs", false)] {
            let source = std::fs::read_to_string(format!("{folder}{file}")).unwrap();
            let source = source.split("#[cfg(test)]").next().unwrap();
            let given = ["Reason::new(", "Some(", "error: "];
            out.extend(
                // Line by line: a quote inside a text must not shift all that follows.
                source
                    .lines()
                    .flat_map(quoted)
                    .filter(|(before, _)| all || given.iter().any(|g| before.ends_with(g)))
                    .filter(|(_, word)| !NOT_CODES.contains(word))
                    .map(|(_, word)| word.to_owned()),
            );
        }
        out
    }

    #[test]
    fn every_code_of_the_server_has_words_in_both_languages() {
        let codes = server_codes();
        // Fewer than these: the reading of the source is broken, not the server.
        for known in [
            "settings", "address", "audit", "account", "trust", "timeout",
        ] {
            assert!(codes.contains(known), "{known} is not read from the server");
        }
        assert!(codes.len() >= 14, "{codes:?}");
        for lang in [Lang::Vi, Lang::En] {
            let words = |code: &str| reason(code)(texts(lang));
            for code in codes.iter().filter(|c| *c != "other") {
                assert!(!words(code).is_empty(), "{code}");
                assert_ne!(words(code), words("other"), "no words for {code}");
            }
        }
        for code in &codes {
            assert_ne!(
                reason(code)(texts(Lang::Vi)),
                reason(code)(texts(Lang::En)),
                "{code}"
            );
        }
    }

    #[test]
    fn a_code_nobody_knows_still_says_that_it_failed() {
        for code in ["", "new_in_a_later_server"] {
            assert_eq!(reason(code)(texts(Lang::En)), texts(Lang::En).acme.e_other);
        }
    }

    fn state(on: bool, in_use: bool, error: &str) -> AcmeState {
        AcmeState {
            on,
            in_use,
            error: error.into(),
            ..AcmeState::default()
        }
    }

    #[test]
    fn a_failure_is_told_even_while_the_certificate_is_in_use() {
        assert_eq!(phase(&AcmeState::default()), Phase::Off);
        assert_eq!(phase(&state(true, false, "")), Phase::Waiting);
        assert_eq!(phase(&state(true, true, "")), Phase::InUse);
        assert_eq!(phase(&state(true, true, "trust")), Phase::Failing);
        assert_eq!(phase(&state(true, false, "settings")), Phase::Failing);
    }

    #[test]
    fn the_binding_is_both_or_none_and_empty_keeps_the_stored_key_of_its_id() {
        let none = AcmeState::default();
        let stored = AcmeState {
            eab_key_id: "kid".into(),
            has_eab_key: true,
            ..AcmeState::default()
        };
        let lost = AcmeState {
            has_eab_key: false,
            ..stored.clone()
        };
        let gap = |id, key, old| binding_gap(id, key, old).map(|w| w(texts(Lang::En)));
        let t = &texts(Lang::En).acme;
        assert_eq!(gap("", "", &none), None);
        assert_eq!(gap(" ", "  ", &stored), None);
        assert_eq!(gap("kid", "made-up-binding", &none), None);
        assert_eq!(gap(" kid ", "", &stored), None);
        assert_eq!(gap("", "made-up-binding", &stored), Some(t.eab_no_id));
        assert_eq!(gap("kid", "", &none), Some(t.eab_no_key));
        assert_eq!(gap("kid", " ", &lost), Some(t.eab_no_key));
        assert_eq!(gap("other-kid", "", &stored), Some(t.eab_no_key));
    }
}
