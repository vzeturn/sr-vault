//! Machine identities, and ready code to read a secret.
use crate::api::{self, Verb};
use crate::forms::{check, dialog_end, field, problem};
use crate::i18n::t;
use crate::icons::Icon;
use crate::logic::{claim_rules, claim_text, subnet_ok};
use crate::state::app;
use crate::ui::{
    Job, ago, blank, button, code_block, confirm, dialog, fetch, icon_text, notice, page_head,
    show, table, tag, when,
};
use crate::util::{enc, lines};
use crate::{k, t};
use leptos::prelude::*;
use std::sync::Arc;
use sv_types::*;

/// What was just made and is shown one time.
#[derive(Clone)]
enum Made {
    All(Box<MachineCreated>),
    /// With the end of the new secret.
    Secret(MachineSecret, Option<i64>),
}

pub fn page() -> impl IntoView {
    let list = fetch::<Page<Machine>>(|| "/machines".into());
    let editing = RwSignal::new(None::<Option<Machine>>);
    let made = RwSignal::new(None::<Made>);
    let add = move || editing.set(Some(None));
    view! {
        {page_head(k!(nav_machines), k!(machines_lead),
            move || app().is_admin().then(|| icon_text("btn primary", Icon::Plus, k!(machine_add), add)))}
        {show(list, move |p: Page<Machine>| if p.items.is_empty() {
            blank(Icon::Server, k!(machines_none), k!(machines_none_text), button("btn", k!(machine_add), add)).into_any()
        } else {
            rows(p.items, editing).into_any()
        })}
        {move || editing.get().map(|m| editor(m, Callback::new(move |()| editing.set(None)),
            Callback::new(move |new: Option<Made>| {
                editing.set(None);
                made.set(new);
                list.reload();
            })))}
        {move || made.get().map(|m| once(m, Callback::new(move |()| made.set(None))))}
    }
}

fn rows(list: Vec<Machine>, editing: RwSignal<Option<Option<Machine>>>) -> impl IntoView {
    let rows = list
        .into_iter()
        .map(|m| {
            let edit = m.clone();
            let cert = !m.cert_fingerprints.is_empty();
            let from = m.allowed_cidrs.join(", ");
            view! {
                <tr>
                    <td><button type="button" class="link strong" on:click=move |_| editing.set(Some(Some(edit.clone())))>{m.name}</button></td>
                    <td class="opt2">{if from.is_empty() { t!(any_address).into_any() } else { view! { <span class="mono">{from}</span> }.into_any() }}</td>
                    <td class="opt mono">{m.access_key_id}</td>
                    <td class="opt">{t(if cert { k!(with_cert) } else { k!(with_secret) })}</td>
                    <td class="opt">{secret_state(m.secret_expires_at, m.secret_uses, m.secret_max_uses, m.previous_secret_until)}</td>
                    <td class="nowrap">{ago(m.last_used)}</td>
                    <td>{if m.enabled { tag("good", k!(enabled)) } else { tag("plain", k!(disabled)) }}</td>
                </tr>
            }
            .into_any()
        })
        .collect();
    let heads = vec![
        (k!(col_name), ""),
        (k!(col_addresses), "opt2"),
        (k!(access_key), "opt"),
        (k!(col_signin), "opt"),
        (k!(machine.ends), "opt"),
        (k!(col_last_used), ""),
        (k!(col_state), ""),
    ];
    table(k!(nav_machines), heads, rows)
}

/// When the secret ends, how much of its number is used, and how long the one before still works.
fn secret_state(ends: Option<i64>, uses: u32, max: u32, old: Option<i64>) -> impl IntoView {
    let now = untrack(|| app().now());
    let end = match ends {
        None => t!(machine.no_end).into_any(),
        Some(at) if at <= now => tag("bad", k!(machine.ended)).into_any(),
        Some(at) => when(at).into_any(),
    };
    view! {
        <div class="nowrap">{end}</div>
        {(max > 0).then(|| view! { <div class="hint">{t!(machine.used)}" "{uses}"/"{max}</div> })}
        {old.filter(|at| *at > now).map(|at| view! { <div class="hint">{t!(machine.old_until)}" "{when(at)}</div> })}
    }
}

/// Shown with new credentials: from this day on they do not work any more.
pub fn ends_line(ends: Option<i64>) -> impl IntoView {
    match ends {
        None => view! { <p>{t!(machine.no_end)}</p> }.into_any(),
        Some(at) => {
            view! { <p>{t!(machine.ends)}": "<b>{when(at)}</b>". "{t!(machine.ends_what)}</p> }
                .into_any()
        }
    }
}

/// The signed tokens that sign the machine in. All empty: none.
#[derive(Clone, Copy)]
struct TokenFields {
    issuer: RwSignal<String>,
    audience: RwSignal<String>,
    claims: RwSignal<String>,
    jwks: RwSignal<String>,
    url: RwSignal<String>,
    ca: RwSignal<String>,
}

impl TokenFields {
    fn of(t: JwtTrust) -> Self {
        Self {
            issuer: RwSignal::new(t.issuer),
            audience: RwSignal::new(t.audience),
            claims: RwSignal::new(claim_text(&t.claims)),
            jwks: RwSignal::new(t.jwks),
            url: RwSignal::new(t.jwks_url),
            ca: RwSignal::new(t.ca),
        }
    }

    fn ok(self) -> bool {
        self.claims.with(|c| claim_rules(c).is_some())
    }

    fn trust(self) -> JwtTrust {
        let text = |s: RwSignal<String>| s.get_untracked().trim().to_owned();
        JwtTrust {
            issuer: text(self.issuer),
            audience: text(self.audience),
            claims: claim_rules(&self.claims.get_untracked()).unwrap_or_default(),
            jwks: text(self.jwks),
            jwks_url: text(self.url),
            ca: text(self.ca),
        }
    }

    fn view(self) -> impl IntoView {
        view! {
            <details open=!self.issuer.get_untracked().is_empty()>
                <summary>{t!(machine.token_lead)}</summary>
                <div class="stack">
                {field("m-issuer", k!(machine.issuer), self.issuer).mono().view()}
                {field("m-aud", k!(machine.audience), self.audience).mono().view()}
                {field("m-claims", k!(machine.claims), self.claims).area(3).mono().hint(k!(machine.claims_hint)).view()}
                {problem(move || (!self.ok()).then_some(k!(machine.claims_bad)))}
                {field("m-jwks", k!(machine.jwks), self.jwks).area(3).mono().hint(k!(machine.jwks_hint)).view()}
                {field("m-jwks-url", k!(machine.jwks_url), self.url).mono().view()}
                {field("m-jwks-ca", k!(machine.jwks_ca), self.ca).area(3).mono().view()}
                </div>
            </details>
        }
    }
}

fn editor(
    old: Option<Machine>,
    close: Callback<()>,
    done: Callback<Option<Made>>,
) -> impl IntoView {
    let id = StoredValue::new(old.as_ref().map(|m| m.id.clone()));
    let is_new = old.is_none();
    let name = RwSignal::new(old.as_ref().map(|m| m.name.clone()).unwrap_or_default());
    let cidrs = RwSignal::new(
        old.as_ref()
            .map(|m| m.allowed_cidrs.join("\n"))
            .unwrap_or_default(),
    );
    let certs = RwSignal::new(
        old.as_ref()
            .map(|m| m.cert_fingerprints.join("\n"))
            .unwrap_or_default(),
    );
    let ttl = RwSignal::new(old.as_ref().map_or(900, |m| m.token_ttl_secs).to_string());
    let on = RwSignal::new(old.as_ref().is_none_or(|m| m.enabled));
    let days = RwSignal::new(old.as_ref().map_or(90, |m| m.secret_days).to_string());
    // The new secret gets the days that are saved, not what stands in the field.
    let saved_days = old.as_ref().map_or(0, |m| m.secret_days);
    let end_now = old.as_ref().map(|m| {
        let (used, max) = (m.secret_uses, m.secret_max_uses);
        (m.secret_expires_at, used, max, m.previous_secret_until)
    });
    let uses = RwSignal::new(old.as_ref().map_or(0, |m| m.secret_max_uses).to_string());
    let overlap = RwSignal::new("1".to_owned());
    let token = TokenFields::of(old.as_ref().and_then(|m| m.jwt.clone()).unwrap_or_default());
    let job = Job::new();
    let renew = Job::new();
    let removing = RwSignal::new(false);
    let cidrs_ok = move || cidrs.with(|c| lines(c).iter().all(|l| subnet_ok(l)));
    let ttl_ok = move || ttl.with(|t| t.parse::<u32>().is_ok_and(|n| (60..=86_400).contains(&n)));
    let days_ok = move || days.with(|d| d.parse::<u32>().is_ok_and(|n| n <= 3650));
    let uses_ok = move || uses.with(|u| u.parse::<u32>().is_ok());
    let overlap_ok = move || overlap.with(|h| h.parse::<u32>().is_ok_and(|n| n <= 24));
    let path = move || {
        id.get_value()
            .map(|i| format!("/machines/{}", enc(&i)))
            .unwrap_or_default()
    };
    let send = move |e: leptos::ev::SubmitEvent| {
        e.prevent_default();
        if !(cidrs_ok() && ttl_ok() && days_ok() && uses_ok() && token.ok()) {
            return;
        }
        let body = Arc::new(MachineInput {
            name: name.get_untracked().trim().to_owned(),
            allowed_cidrs: lines(&cidrs.get_untracked()),
            cert_fingerprints: lines(&certs.get_untracked()),
            token_ttl_secs: ttl.get_untracked().parse().unwrap_or(900),
            enabled: on.get_untracked(),
            secret_days: days.get_untracked().parse().ok(),
            secret_max_uses: uses.get_untracked().parse().ok(),
            jwt: Some(token.trust()),
        });
        job.run(
            move || {
                let (body, path) = (body.clone(), path());
                async move {
                    if path.is_empty() {
                        api::post::<_, MachineCreated>("/machines", &*body)
                            .await
                            .map(|new| Some(Made::All(Box::new(new))))
                    } else {
                        api::send::<_, Machine>(Verb::Put, &path, &*body)
                            .await
                            .map(|_| None)
                    }
                }
            },
            move |r| {
                app().say(true, k!(saved));
                done.run(r);
            },
        );
    };
    let new_keys = move || {
        renew.run(
            move || async move {
                api::post::<_, MachineCreated>(&format!("{}/credentials", path()), &()).await
            },
            move |r| done.run(Some(Made::All(Box::new(r)))),
        );
    };
    let new_secret = move |_| {
        if !overlap_ok() {
            return;
        }
        renew.run(
            move || async move {
                let body = MachineSecretInput {
                    overlap_hours: overlap.get_untracked().parse().unwrap_or(0),
                };
                api::post::<_, MachineSecret>(&format!("{}/secret", path()), &body).await
            },
            move |r| {
                let end = (saved_days > 0)
                    .then(|| untrack(|| app().now()) + i64::from(saved_days) * 86_400_000);
                done.run(Some(Made::Secret(r, end)));
            },
        );
    };
    let remove = Callback::new(move |()| {
        renew.run(
            move || async move { api::delete(&path()).await },
            move |()| {
                app().say(true, k!(removed));
                done.run(None);
            },
        );
    });
    view! {
        {dialog(if is_new { k!(machine_add) } else { k!(machine_edit) }, "", close, view! {
            <form on:submit=send>
                {field("m-name", k!(col_name), name).mono().hint(k!(machine_name_hint)).required().focus().view()}
                {field("m-cidr", k!(col_addresses), cidrs).area(3).mono().hint(k!(machine_cidr_hint)).view()}
                {problem(move || (!cidrs_ok()).then_some(k!(subnet_bad)))}
                {field("m-cert", k!(machine_certs), certs).area(2).mono().hint(k!(machine_certs_hint)).view()}
                {field("m-ttl", k!(machine_ttl), ttl).number().hint(k!(machine_ttl_hint)).required().view()}
                {problem(move || (!ttl_ok()).then_some(k!(machine_ttl_bad)))}
                {field("m-days", k!(machine.days), days).number().hint(k!(machine.days_hint)).required().view()}
                {problem(move || (!days_ok()).then_some(k!(machine.days_bad)))}
                {end_now.map(|(ends, used, max, old)| view! {
                    <div class="hint">{t!(machine.ends)}": "{secret_state(ends, used, max, old)}</div>
                })}
                {field("m-uses", k!(machine.uses), uses).number().hint(k!(machine.uses_hint)).required().view()}
                {problem(move || (!uses_ok()).then_some(k!(machine.uses_bad)))}
                {token.view()}
                {check("m-on", k!(enabled), on, Some(k!(machine_on_hint)))}
                {(!is_new).then(|| view! {
                    <div class="more">
                        {field("m-overlap", k!(machine.overlap), overlap).number().hint(k!(machine.overlap_hint)).view()}
                        {problem(move || (!overlap_ok()).then_some(k!(machine.overlap_bad)))}
                        <button type="button" class="btn" on:click=new_secret>{t!(machine.new_secret)}</button>
                        <p class="hint">{t!(machine.new_secret_hint)}</p>
                    </div>
                    <div class="more">
                        {icon_text("btn", Icon::Rotate, k!(machine_renew), new_keys)}
                        {icon_text("btn quiet-danger", Icon::Trash, k!(remove), move || removing.set(true))}
                        <p class="hint">{t!(machine_renew_hint)}</p>
                    </div>
                })}
                {move || (!removing.get()).then(|| renew.error_line())}
                {dialog_end(job, k!(save), close)}
            </form>
        })}
        {move || removing.get().then(|| confirm(k!(machine_remove_title), k!(machine_remove_text), k!(remove), renew,
            Callback::new(move |()| removing.set(false)), remove))}
    }
}

/// The credentials, or only the new secret, shown one time.
fn once(made: Made, close: Callback<()>) -> impl IntoView {
    let kept = RwSignal::new(false);
    let part = |label, value: String| {
        view! { <dt>{t(label)}</dt><dd>{code_block(Signal::derive(move || value.clone()), true)}</dd> }
    };
    let (parts, ends, old_until) = match &made {
        Made::All(m) => {
            let c = &m.credentials;
            let parts = vec![
                (k!(cred_role), c.role_id.clone()),
                (k!(cred_secret), c.secret_id.clone()),
                (k!(access_key), c.access_key_id.clone()),
                (k!(cred_aws_secret), c.secret_access_key.clone()),
            ];
            (parts, m.machine.secret_expires_at, None)
        }
        Made::Secret(m, ends) => {
            let parts = vec![
                (k!(cred_role), m.role_id.clone()),
                (k!(cred_secret), m.secret_id.clone()),
            ];
            (parts, *ends, m.previous_until)
        }
    };
    // Escape does nothing until the person has confirmed: these values cannot be shown again.
    let guarded = Callback::new(move |()| {
        if kept.get_untracked() {
            close.run(())
        }
    });
    dialog(
        k!(once_title),
        "",
        guarded,
        view! {
            {notice("warn", t!(once_text))}
            <dl class="once">
                {parts.into_iter().map(|(label, value)| part(label, value)).collect_view()}
            </dl>
            {ends_line(ends)}
            {old_until.map(|at| view! { <p>{t!(machine.old_until)}" "{when(at)}</p> })}
            {check("kept", k!(once_kept), kept, None)}
            <footer>
                <button type="button" class="btn primary" disabled=move || !kept.get() on:click=move |_| close.run(())>{t!(close)}</button>
            </footer>
        },
    )
}
