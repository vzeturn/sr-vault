//! Settings of the Microsoft sign-in: two ids, one address to add in Entra, and the signing keys. No secret anywhere.
use super::settings::{form, form_then, prefilled, s, text};
use crate::api::{self, Fail, Verb};
use crate::entra::{check_address, guid_ok};
use crate::forms::{check, field, problem};
use crate::i18n::L;
use crate::icons::{Icon, icon};
use crate::microsoft::go_to_test;
use crate::signin::{Codes, after_step_up, confirm_code};
use crate::state::app;
use crate::ui::{Fetch, Job, blank, button, code_block, confirm, fetch, notice, show, tag, when};
use crate::util::enc;
use crate::{k, t};
use leptos::prelude::*;
use sv_types::*;

const PATH: &str = "/settings/microsoft";
/// As the server has it.
const LABEL_MAX: usize = 60;

pub fn page() -> impl IntoView {
    let now = fetch::<MicrosoftStatus>(|| PATH.into());
    let saml = fetch::<SamlSettings>(|| "/settings/saml".into());
    // Ids on the screen that are not saved yet: a test would be one of the old ids.
    let changed = RwSignal::new(false);
    view! {
        {show(now, move |x: MicrosoftStatus| view! {
            {ids(x.settings.clone(), x.next_redirect_uri.clone(), now, changed)}
            {trial(&x, changed)}
            {switch(x, saml, now, changed)}
        })}
        {auto_sheet()}
        {crate::pages::require_sso::sheet()}
        {keys()}
    }
}

fn ids(
    stored: MicrosoftSettings,
    next: Option<String>,
    now: Fetch<MicrosoftStatus>,
    changed: RwSignal<bool>,
) -> impl IntoView {
    let is_on = stored.enabled;
    let before = StoredValue::new((stored.tenant_id.clone(), stored.client_id.clone()));
    let x = prefilled(PATH, stored);
    let (label, tenant, client) = (s(&x.label), s(&x.tenant_id), s(&x.client_id));
    // On, and the vault has another address since: that one is to be registered, people still go over the tested one.
    let moved = next.as_ref().map(|_| x.redirect_uri.clone());
    let to_add = StoredValue::new(next.unwrap_or_else(|| x.redirect_uri.clone()));
    let redirect = StoredValue::new(x.redirect_uri);
    Effect::new(move |_| {
        let (t, c) = (tenant.get(), client.get());
        let same = before.with_value(|b| b.0 == t.trim() && b.1 == c.trim());
        changed.set(!same);
    });
    // Switching on has its own button further down.
    let read = move || MicrosoftSettings {
        enabled: is_on,
        label: text(label),
        tenant_id: text(tenant),
        client_id: text(client),
        redirect_uri: redirect.get_value(),
        fetch_keys: false,
    };
    // Empty is fine while it is off, half an id never is.
    let good = move |v: RwSignal<String>| {
        v.with(|v| {
            let v = v.trim();
            guid_ok(v) || (v.is_empty() && !is_on)
        })
    };
    let owner = app().has_role(&[SystemRole::Owner]);
    let wrong = move || {
        if !(good(tenant) && good(client)) {
            Some(k!(ms.id_bad))
        } else if changed.get() && !owner {
            Some(k!(ms.ids_owner))
        } else if is_on && changed.get() {
            Some(k!(ms.off_first))
        } else if label.with(|l| l.trim().chars().count() > LABEL_MAX) {
            Some(k!(ms.label_long))
        } else {
            None
        }
    };
    form_then(
        k!(ms.tab),
        k!(ms.lead),
        PATH,
        false,
        move || wrong().is_none(),
        read,
        view! {
            {field("tenant", k!(ms.tenant), tenant).mono().hint(k!(ms.tenant_hint)).required().view()}
            {field("client", k!(ms.client), client).mono().hint(k!(ms.client_hint)).required().view()}
            {field("label", k!(saml_label), label).hint(k!(saml_label_hint)).required().view()}
            {problem(wrong)}
            <h3>{t!(ms.redirect)}</h3>
            {moved.map(|used| notice("warn", view! { {t!(ms.moved)}" "<code>{used}</code> }))}
            {code_block(Signal::derive(move || to_add.get_value()), false)}
            <ol class="numbered">
                <li>{t!(ms.redirect_1)}</li>
                <li>{t!(ms.redirect_2)}</li>
                <li>{t!(ms.redirect_3)}</li>
            </ol>
            {notice("warn", t!(ms.shared))}
        },
        Callback::new(move |()| now.reload()),
    )
}

/// Both ids are there. A test or a switch without them would only be refused.
fn has_ids(x: &MicrosoftSettings) -> bool {
    guid_ok(&x.tenant_id) && guid_ok(&x.client_id)
}
fn still_counts(until: Option<i64>, now: i64) -> bool {
    until.is_some_and(|u| u > now)
}

/// Both leave the app: only the page they come to may connect to Microsoft.
fn trial(x: &MicrosoftStatus, changed: RwSignal<bool>) -> impl IntoView + use<> {
    let (saved, until) = (has_ids(&x.settings), x.test_valid_until);
    let passed = Memo::new(move |_| still_counts(until, app().now()));
    let ready = move || saved && !changed.get();
    let job = Job::new();
    let start = move || {
        job.run(
            || async {
                api::post::<_, MicrosoftStart>(
                    "/settings/microsoft/test/start",
                    &serde_json::json!({}),
                )
                .await
            },
            move |to: MicrosoftStart| {
                if !go_to_test(&to.url) {
                    job.err.set(Some(Fail::new("bad_answer")));
                }
            },
        );
    };
    view! {
        <section class="sheet">
            <h2>{t!(ms.try_signin)}</h2>
            <p class="lead">{t!(ms.try_text)}</p>
            {move || if passed.get() {
                notice("good", view! { {t!(ms.test_good)}" "{until.map(when)} }).into_any()
            } else if ready() {
                notice("info", t!(ms.test_none)).into_any()
            } else {
                notice("info", t!(ms.save_first)).into_any()
            }}
            {job.error_line()}
            <footer>
                <a class="btn" href=check_address(PATH, false)>{t!(ms.try_page)}</a>
                <button type="button" class="btn primary" disabled=move || !ready() || job.busy.get() on:click=move |_| start()>
                    {t!(ms.try_signin)}
                </button>
            </footer>
        </section>
    }
}

/// On only when all four hold. The vault checks the same; here a person sees which one is missing.
fn switch(
    x: MicrosoftStatus,
    saml: Fetch<SamlSettings>,
    now: Fetch<MicrosoftStatus>,
    changed: RwSignal<bool>,
) -> impl IntoView {
    let (is_on, way_back, until) = (x.settings.enabled, x.way_back, x.test_valid_until);
    let saved = has_ids(&x.settings);
    let needs = Memo::new(move |_| {
        [
            saved && !changed.get(),
            still_counts(until, app().now()),
            way_back,
            saml.ready().is_some_and(|s| !s.enabled),
        ]
    });
    let texts: [L; 4] = [
        k!(ms.need_ids),
        k!(ms.need_test),
        k!(ms.need_way),
        k!(ms.need_saml),
    ];
    let job = Job::new();
    let ending = RwSignal::new(false);
    let moved = x.next_redirect_uri.is_some();
    let stored = StoredValue::new(x.settings);
    let set = move |enabled: bool| {
        job.run(
            move || {
                let body = MicrosoftSettings {
                    enabled,
                    fetch_keys: false,
                    ..stored.get_value()
                };
                async move { api::send::<_, serde_json::Value>(Verb::Put, PATH, &body).await }
            },
            move |_| {
                ending.set(false);
                app().say(true, k!(saved));
                now.reload();
            },
        );
    };
    let refused = move || {
        job.err.get().map(|e| {
            if e.is("conflict") {
                view! {
                    {notice("bad", t!(ms.switch_refused))}
                    <p>{button("btn small", k!(retry), move || now.reload())}</p>
                }
                .into_any()
            } else {
                notice("bad", crate::ui::fail_text(e)).into_any()
            }
        })
    };
    view! {
        <section class="sheet">
            <h2>{t!(ms.on)}</h2>
            {if is_on {
                view! {
                    {notice("good", t!(ms.is_on))}
                    {(!way_back).then(|| notice("bad", t!(ms.no_way)))}
                    <h3>{t!(ms.back_title)}</h3>
                    <ol class="numbered"><li>{t!(ms.back_1)}</li><li>{t!(ms.back_2)}</li><li>{t!(ms.back_3)}</li></ol>
                    {refused}
                    {moved.then(|| view! {
                        <p>{t!(ms.move_text)}</p>
                        <p><button type="button" class="btn primary" disabled=move || job.busy.get() || !still_counts(until, app().now())
                            on:click=move |_| set(true)>{t!(ms.move_now)}</button></p>
                    })}
                    <footer>{button("btn quiet-danger", k!(ms.off), move || ending.set(true))}</footer>
                    {move || ending.get().then(|| confirm(k!(ms.off_title), k!(ms.off_text), k!(ms.off), job,
                        Callback::new(move |()| ending.set(false)), Callback::new(move |()| set(false))))}
                }.into_any()
            } else {
                view! {
                    <p class="lead">{t!(ms.needs)}</p>
                    <ul class="needs">
                        {texts.into_iter().enumerate().map(|(i, text)| view! {
                            <li>
                                {move || if needs.with(|n| n[i]) { tag("good", k!(ms.need_met)) } else { tag("warn", k!(ms.need_open)) }}
                                <span>{crate::i18n::t(text)}</span>
                            </li>
                        }).collect_view()}
                    </ul>
                    {refused}
                    <footer>
                        <button type="button" class="btn primary" disabled=move || job.busy.get() || needs.with(|n| n.contains(&false))
                            on:click=move |_| set(true)>{t!(ms.turn_on)}</button>
                    </footer>
                }.into_any()
            }}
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
        MicrosoftKeyState::Removed => ("bad", k!(ms.k_removed)),
    };
    let gone = i.state == MicrosoftKeyState::Removed;
    let waits = gone || i.state == MicrosoftKeyState::Reported;
    // Whoever accepts a key decides who can sign in as an owner: the server takes that from an owner only.
    let owner = app().has_role(&[SystemRole::Owner]);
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
                {(waits && !owner && !gone).then(|| view! { <p class="quiet">{t!(ms.k_owner)}</p> })}
                {(waits && owner).then(|| view! {
                    <button type="button" class="btn" on:click=move |_| decide(asked, &yes, true)>
                        {icon(Icon::Check)}{t!(ms.k_accept)}
                    </button>
                })}
                {(!gone).then(|| button("btn quiet-danger", k!(ms.k_remove), move || decide(asked, &no, false)))}
            </div>
        </li>
    }
}

/// Both directions need a code in the call itself, so the general confirmation comes before the question.
fn decide(asked: RwSignal<Asked>, key: &MicrosoftKeyInfo, accept: bool) {
    let key = key.clone();
    after_step_up(Callback::new(move |()| {
        asked.set(Some((key.clone(), accept)));
    }));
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
    let codes = Codes::new();
    let close = Callback::new(move |()| asked.set(None));
    let act = Callback::new(move |()| {
        let i = i.clone();
        job.run(
            move || {
                let path = format!("/auth/microsoft/keys/{}", enc(&i.kid));
                let body = MicrosoftKeyDecision {
                    fingerprint: i.fingerprint.clone(),
                    accept,
                    code: codes.first(),
                    next_code: codes.later(),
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
    let (title, text, yes): (L, L, L) = if accept {
        (k!(ms.k_accept_title), k!(ms.k_accept_text), k!(ms.k_accept))
    } else {
        (k!(ms.k_remove_title), k!(ms.k_remove_text), k!(ms.k_remove))
    };
    confirm_code(title, text, yes, job, codes, close, act)
}
