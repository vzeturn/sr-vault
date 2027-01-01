//! The applications that read this secret: who may, a new identity for one, and whether its connection works.
use crate::api;
use crate::forms::{check, dialog_end, field, problem};
use crate::i18n::{L, t};
use crate::icons::Icon;
use crate::logic::subnet_ok;
use crate::state::{app, may};
use crate::ui::{Job, ago, code_block, dialog, fetch, icon_text, notice, show, tag};
use crate::util::{enc, lines};
use crate::{k, t};
use leptos::prelude::*;
use std::sync::Arc;
use std::time::Duration;
use sv_types::*;

/// The clock of this computer may be ahead of the clock of the vault.
const CLOCK_SLACK_MS: i64 = 120_000;

pub fn section(m: &SecretMeta) -> impl IntoView + use<> {
    if !may(m, Capability::Manage) {
        return view! { <section><h3>{t!(code.readers)}</h3><p class="hint">{t!(code.readers_ask)}</p></section> }
            .into_any();
    }
    let id = m.id.clone();
    let secret = StoredValue::new(m.name.clone());
    let approval = m.require_approval;
    let path = move |from: Option<i64>| {
        let from = from.map_or_else(String::new, |f| format!("?from={f}"));
        format!("/secrets/{}/uses{from}", enc(&id))
    };
    let path = StoredValue::new(path);
    let list = fetch::<SecretUses>(move || path.with_value(|p| p(None)));
    let adding = RwSignal::new(false);
    let made = RwSignal::new(None::<MachineCreated>);
    view! {
        <section class="readers">
            <div class="section-head">
                <h3>{t!(code.readers)}</h3>
                {move || app().is_admin().then(|| icon_text("btn small", Icon::Plus, k!(code.reader_add), move || adding.set(true)))}
            </div>
            <p class="hint">{t!(code.readers_lead)}</p>
            {show(list, |u: SecretUses| view! { {people(u.readers)} {events(u.events, u.more)} })}
        </section>
        {move || adding.get().then(|| editor(secret.get_value(), approval, Callback::new(move |()| adding.set(false)),
            Callback::new(move |new| {
                adding.set(false);
                made.set(Some(new));
                list.reload();
            })))}
        {move || made.get().map(|new| {
            // Read once: the clock ticks, and with each tick the dialog would be built again.
            let since = untrack(|| app().now()) - CLOCK_SLACK_MS;
            let asks = path.with_value(|p| p(Some(since)));
            once(new, asks, Callback::new(move |()| {
                made.set(None);
                list.reload();
            }))
        })}
    }
    .into_any()
}

fn people(list: Vec<SecretReader>) -> impl IntoView {
    if list.is_empty() {
        return view! { <p class="quiet">{t!(code.readers_none)}</p> }.into_any();
    }
    view! {
        <ul class="reader-list">
            {list.into_iter().map(|r| view! {
                <li>
                    <b>{r.name}</b>
                    {(!r.enabled).then(|| tag("plain", k!(disabled)))}
                    <span class="mono">{r.allowed_cidrs.join(", ")}</span>
                    <span>{t!(col_last_used)}": "{ago(r.last_used)}</span>
                </li>
            }).collect_view()}
        </ul>
    }
    .into_any()
}

fn what(e: &SecretUse) -> L {
    match (e.action.as_str(), e.outcome) {
        ("auth.machine", Outcome::Success) => k!(code.use_signed_in),
        ("auth.machine" | "aws.refused", _) => k!(code.use_sign_in_refused),
        (_, Outcome::Success) => k!(code.use_read),
        _ => k!(code.use_read_refused),
    }
}

/// What the person can do about a refusal.
fn why(code: &str) -> L {
    match code {
        "address_not_allowed" => k!(code.why_address),
        "bad_credentials" | "unknown_account" | "credentials_replaced" => k!(code.why_credentials),
        "secret_expired" | "secret_used_up" => k!(machine.why_ended),
        "machine_disabled" => k!(code.why_disabled),
        "sigv4_wrong" => k!(code.why_signature),
        "sigv4_skew" => k!(code.why_clock),
        "no_capability" => k!(code.why_right),
        _ => k!(code.why_other),
    }
}

fn events(list: Vec<SecretUse>, more: bool) -> impl IntoView {
    let none = if more {
        k!(code.uses_none_new)
    } else {
        k!(code.uses_none)
    };
    view! {
        <h4>{t!(code.uses)}</h4>
        {if list.is_empty() {
            view! { <p class="quiet">{t(none)}</p> }.into_any()
        } else {
            view! { <ol class="uses">{list.into_iter().map(event).collect_view()}</ol> }.into_any()
        }}
    }
}

pub(crate) fn event(e: SecretUse) -> impl IntoView {
    let good = e.outcome == Outcome::Success;
    let label = what(&e);
    let reason = (!good).then(|| why(e.why.as_deref().unwrap_or_default()));
    view! {
        <li>
            {tag(if good { "good" } else { "bad" }, label)}
            <b>{e.who}</b>
            <span class="mono">{e.source_ip}</span>
            <span>{ago(Some(e.time))}</span>
            {reason.map(|l| view! { <p>{t(l)}</p> })}
        </li>
    }
}

/// Letters and digits of the last part of the name, for the first proposal.
fn proposed(secret: &str) -> String {
    let last = secret.rsplit('/').next().unwrap_or(secret);
    format!("app-{last}")
}

fn editor(
    secret: String,
    approval: bool,
    close: Callback<()>,
    done: Callback<MachineCreated>,
) -> impl IntoView {
    let name = RwSignal::new(proposed(&secret));
    let cidrs = RwSignal::new(String::new());
    let tried = RwSignal::new(false);
    let job = Job::new();
    // An identity that could be neither given its right nor taken away again.
    let left = RwSignal::new(None::<Machine>);
    let shown = secret.clone();
    let secret = StoredValue::new(secret);
    let given = move || cidrs.with(|c| !lines(c).is_empty());
    let good = move || cidrs.with(|c| lines(c).iter().all(|l| subnet_ok(l)));
    let send = move |e: leptos::ev::SubmitEvent| {
        e.prevent_default();
        tried.set(true);
        if !(given() && good()) {
            return;
        }
        let body = Arc::new(MachineInput {
            name: name.get_untracked().trim().to_owned(),
            allowed_cidrs: lines(&cidrs.get_untracked()),
            cert_fingerprints: Vec::new(),
            token_ttl_secs: 900,
            enabled: true,
            secret_days: None,
            secret_max_uses: None,
            jwt: None,
        });
        job.run(
            move || {
                let body = body.clone();
                async move { create(&body, secret.get_value(), left).await }
            },
            move |new| done.run(new),
        );
    };
    dialog(
        k!(code.reader_add),
        "",
        close,
        view! {
            <form on:submit=send>
                <p>{t!(code.reader_add_text)}</p>
                <p><code>{shown}</code></p>
                {approval.then(|| notice("warn", t!(code.reader_no_approval)))}
                {field("r-name", k!(col_name), name).required().view()}
                {field("r-cidr", k!(col_addresses), cidrs).area(2).mono().required().hint(k!(code.reader_cidr_hint)).view()}
                {problem(move || if !good() {
                    Some(k!(subnet_bad))
                } else {
                    (tried.get() && !given()).then_some(k!(code.reader_cidr_need))
                })}
                <p class="hint">{t!(machine.reader_days)}</p>
                {move || job.error_line()}
                {move || left.get().map(|m| notice("warn", view! { <b>{m.name}</b>" "{t!(code.reader_left)} }))}
                {dialog_end(job, k!(code.reader_make), close)}
            </form>
        },
    )
}

/// The identity, and its right to exactly this one secret. Without the right the identity goes away again, now or at
/// the next try.
async fn create(
    body: &MachineInput,
    secret: String,
    left: RwSignal<Option<Machine>>,
) -> Result<MachineCreated, api::Fail> {
    if let Some(old) = left.get_untracked() {
        match api::delete(&format!("/machines/{}", enc(&old.id))).await {
            // Somebody else has removed it: what this asks for is done.
            Err(e) if !e.is("not_found") => return Err(e),
            _ => left.set(None),
        }
    }
    let new: MachineCreated = api::post("/machines", body).await?;
    let grant = Grant {
        id: String::new(),
        subject_kind: SubjectKind::Machine,
        subject: new.machine.id.clone(),
        subject_display: new.machine.name.clone(),
        folder: format!("#{secret}"),
        capabilities: vec![Capability::Use],
        system_role: None,
        expires_at: None,
    };
    match api::post::<_, Grant>("/grants", &grant).await {
        Ok(_) => Ok(new),
        Err(e) => {
            let gone = api::delete(&format!("/machines/{}", enc(&new.machine.id))).await;
            if gone.is_err() {
                left.set(Some(new.machine.clone()));
            }
            Err(e)
        }
    }
}

/// The credentials, shown one time, and the watch for the first connection.
fn once(new: MachineCreated, asks: String, close: Callback<()>) -> impl IntoView {
    let kept = RwSignal::new(false);
    let c = &new.credentials;
    let rest = format!("SRV_ROLE_ID={}\nSRV_SECRET_ID={}", c.role_id, c.secret_id);
    let aws = format!(
        "AWS_ACCESS_KEY_ID={}\nAWS_SECRET_ACCESS_KEY={}",
        c.access_key_id, c.secret_access_key
    );
    // Escape does nothing until the person has confirmed: these values cannot be shown again.
    let guarded = Callback::new(move |()| {
        if kept.get_untracked() {
            close.run(());
        }
    });
    dialog(
        k!(once_title),
        "",
        guarded,
        view! {
            {notice("warn", t!(once_text))}
            <h3>{t!(code.once_rest)}</h3>
            {code_block(Signal::derive(move || rest.clone()), true)}
            <h3>{t!(code.once_aws)}</h3>
            {code_block(Signal::derive(move || aws.clone()), true)}
            {crate::pages::machines::ends_line(new.machine.secret_expires_at)}
            <p class="hint">{t!(code.once_where)}</p>
            {connection(new.machine.id.clone(), asks)}
            {check("kept", k!(once_kept), kept, None)}
            <footer>
                <button type="button" class="btn primary" disabled=move || !kept.get() on:click=move |_| close.run(())>{t!(close)}</button>
            </footer>
        },
    )
}

/// Asks the vault what it saw of this application. The secret id never leaves the application for this.
fn connection(app: String, asks: String) -> impl IntoView {
    let on = RwSignal::new(false);
    let seen = RwSignal::new(Vec::<SecretUse>::new());
    let failed = RwSignal::new(false);
    let ask = move || {
        if !on.get_untracked() {
            return;
        }
        let (asks, app) = (asks.clone(), app.clone());
        leptos::task::spawn_local(async move {
            let answer = api::get::<SecretUses>(&asks).await;
            failed.try_set(answer.is_err());
            if let Ok(mut u) = answer {
                u.events.retain(|e| e.who_id == app);
                seen.try_set(u.events);
            }
        });
    };
    let first = ask.clone();
    if let Ok(timer) = set_interval_with_handle(ask, Duration::from_secs(3)) {
        on_cleanup(move || timer.clear());
    }
    let read = move || {
        seen.with(|s| {
            s.iter()
                .any(|e| e.action == "secret.use" && e.outcome == Outcome::Success)
        })
    };
    let start = move || {
        on.set(true);
        first();
    };
    view! {
        <h3>{t!(code.test)}</h3>
        <p>{t!(code.test_text)}</p>
        {move || (!on.get()).then(|| icon_text("btn", Icon::Check, k!(code.test_start), start.clone()))}
        <div aria-live="polite">
            {move || on.get().then(|| if read() {
                notice("good", t!(code.test_good)).into_any()
            } else if failed.get() {
                notice("bad", t!(code.test_lost)).into_any()
            } else if let Some(e) = seen.with(|s| s.first().cloned()) {
                view! { <ol class="uses">{event(e)}</ol> }.into_any()
            } else {
                notice("info", t!(code.test_wait)).into_any()
            })}
        </div>
    }
}
