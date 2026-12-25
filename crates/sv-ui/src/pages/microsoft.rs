//! Settings of the Microsoft sign-in: two ids, one address to add in Entra, and the signing keys. No secret anywhere.
use super::settings::{form, prefilled, s, text};
use crate::api;
use crate::entra::{check_address, guid_ok};
use crate::forms::{check, field, problem};
use crate::i18n::L;
use crate::icons::{Icon, icon};
use crate::signin::provider_start;
use crate::state::app;
use crate::ui::{Fetch, Job, blank, button, code_block, confirm, fetch, notice, show, tag, when};
use crate::util::enc;
use crate::{k, t};
use leptos::prelude::*;
use sv_types::*;

pub fn page() -> impl IntoView {
    let now = fetch::<MicrosoftSettings>(|| "/settings/microsoft".into());
    view! {
        {show(now, content)}
        {trial()}
        {auto_sheet()}
        {keys()}
    }
}

fn content(x: MicrosoftSettings) -> impl IntoView {
    let x = prefilled("/settings/microsoft", x);
    let (on, by_vault) = (RwSignal::new(x.enabled), RwSignal::new(x.fetch_keys));
    let (label, tenant, client) = (s(&x.label), s(&x.tenant_id), s(&x.client_id));
    let redirect = StoredValue::new(x.redirect_uri.clone());
    let read = move || MicrosoftSettings {
        enabled: on.get_untracked(),
        label: text(label),
        tenant_id: text(tenant),
        client_id: text(client),
        redirect_uri: redirect.get_value(),
        fetch_keys: by_vault.get_untracked(),
    };
    // Empty is fine while it is off, half an id never is.
    let good = move |v: RwSignal<String>| {
        v.with(|v| {
            let v = v.trim();
            guid_ok(v) || (v.is_empty() && !on.get())
        })
    };
    let ok = move || good(tenant) && good(client);
    form(
        k!(ms.tab),
        k!(ms.lead),
        "/settings/microsoft",
        false,
        ok,
        read,
        view! {
            {check("on", k!(ms.on), on, Some(k!(ms.on_hint)))}
            {field("tenant", k!(ms.tenant), tenant).mono().hint(k!(ms.tenant_hint)).required().view()}
            {field("client", k!(ms.client), client).mono().hint(k!(ms.client_hint)).required().view()}
            {problem(move || (!ok()).then_some(k!(ms.id_bad)))}
            <h3>{t!(ms.redirect)}</h3>
            {code_block(Signal::derive(move || redirect.get_value()), false)}
            <ol class="numbered">
                <li>{t!(ms.redirect_1)}</li>
                <li>{t!(ms.redirect_2)}</li>
                <li>{t!(ms.redirect_3)}</li>
            </ol>
            {notice("warn", t!(ms.shared))}
            {field("label", k!(saml_label), label).hint(k!(saml_label_hint)).required().view()}
            {check("fetch", k!(ms.fetch), by_vault, Some(k!(ms.fetch_hint)))}
        },
    )
}

/// Both leave the app: only the page they go to may connect to Microsoft.
fn trial() -> impl IntoView {
    const HERE: &str = "/settings/microsoft";
    view! {
        <section class="sheet">
            <h2>{t!(ms.try_page)}</h2>
            <p class="lead">{t!(ms.try_text)}</p>
            <footer>
                <a class="btn" href=check_address(HERE, false)>{t!(ms.try_page)}</a>
                <a class="btn" href=provider_start(true, HERE)>{t!(ms.try_signin)}</a>
            </footer>
        </section>
    }
}

/// Holds for SAML and Microsoft, so both tabs show it.
pub fn auto_sheet() -> impl IntoView {
    let now = fetch::<SsoSettings>(|| "/settings/sso".into());
    show(now, |x: SsoSettings| {
        let x = prefilled("/settings/sso", x);
        let on = RwSignal::new(x.auto_sign_in);
        form(
            k!(ms.auto_title),
            k!(ms.auto_hint),
            "/settings/sso",
            false,
            || true,
            move || SsoSettings {
                auto_sign_in: on.get_untracked(),
            },
            check("auto", k!(ms.auto), on, None),
        )
    })
}

/// The key and whether it is to be accepted.
type Asked = Option<(MicrosoftKeyInfo, bool)>;

fn keys() -> impl IntoView {
    let list = fetch::<Page<MicrosoftKeyInfo>>(|| "/auth/microsoft/keys".into());
    let asked = RwSignal::new(None::<(MicrosoftKeyInfo, bool)>);
    view! {
        <section class="sheet">
            <h2>{t!(ms.keys)}</h2>
            <p class="lead">{t!(ms.keys_text)}</p>
            {show(list, move |p| {
                if p.items.is_empty() {
                    blank(Icon::Key, k!(ms.keys_none), k!(ms.keys_none_text), ()).into_any()
                } else {
                    view! { <ul class="keys">{p.items.into_iter().map(|i| key(i, asked)).collect_view()}</ul> }.into_any()
                }
            })}
        </section>
        {move || asked.get().map(|a| ask(a, asked, list))}
    }
}

fn key(i: MicrosoftKeyInfo, asked: RwSignal<Asked>) -> impl IntoView {
    let (tone, word): (_, L) = match i.state {
        MicrosoftKeyState::Reported => ("warn", k!(ms.k_reported)),
        MicrosoftKeyState::Accepted => ("good", k!(ms.k_accepted)),
        MicrosoftKeyState::Leaving => ("info", k!(ms.k_leaving)),
    };
    let waits = i.state == MicrosoftKeyState::Reported;
    let (yes, no) = (i.clone(), i.clone());
    view! {
        <li>
            <div class="tags">{tag(tone, word)}<span class="mono breaks">{i.kid}</span></div>
            <dl class="facts">
                <dt>{t!(ms.k_print)}</dt><dd class="mono breaks">{grouped(&i.fingerprint)}</dd>
                <dt>{t!(ms.k_by)}</dt><dd>{i.reported_by.join(", ")}</dd>
                <dt>{t!(ms.k_seen)}</dt><dd>{when(i.last_seen)}</dd>
            </dl>
            <div class="actions">
                {waits.then(|| view! {
                    <button type="button" class="btn" on:click=move |_| asked.set(Some((yes.clone(), true)))>
                        {icon(Icon::Check)}{t!(ms.k_accept)}
                    </button>
                })}
                {button("btn quiet-danger", k!(ms.k_remove), move || asked.set(Some((no.clone(), false))))}
            </div>
        </li>
    }
}

/// Groups of four are easier to compare on two screens.
fn grouped(hex: &str) -> String {
    let c: Vec<char> = hex.chars().collect();
    c.chunks(4)
        .map(|c| c.iter().collect::<String>())
        .collect::<Vec<_>>()
        .join(" ")
}

fn ask(
    (i, accept): (MicrosoftKeyInfo, bool),
    asked: RwSignal<Asked>,
    list: Fetch<Page<MicrosoftKeyInfo>>,
) -> impl IntoView {
    let job = Job::new();
    let close = Callback::new(move |()| asked.set(None));
    let act = Callback::new(move |()| {
        let i = i.clone();
        job.run(
            move || {
                let path = format!("/auth/microsoft/keys/{}", enc(&i.kid));
                let body = MicrosoftKeyDecision {
                    fingerprint: i.fingerprint.clone(),
                    accept,
                };
                async move { api::post::<_, serde_json::Value>(&path, &body).await }
            },
            move |_| {
                asked.set(None);
                app().say(true, k!(ms.k_done));
                list.reload();
            },
        );
    });
    if accept {
        confirm(
            k!(ms.k_accept_title),
            k!(ms.k_accept_text),
            k!(ms.k_accept),
            job,
            close,
            act,
        )
        .into_any()
    } else {
        confirm(
            k!(ms.k_remove_title),
            k!(ms.k_remove_text),
            k!(ms.k_remove),
            job,
            close,
            act,
        )
        .into_any()
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_fingerprint_in_groups() {
        assert_eq!(super::grouped("0123456789"), "0123 4567 89");
        assert_eq!(super::grouped(""), "");
    }
}
