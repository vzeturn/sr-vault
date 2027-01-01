//! Shared pieces of the pages: loading, messages, dialogs, tables.
use crate::api::{self, Fail};
use crate::i18n::{L, fill, t, tx};
use crate::icons::{Icon, icon};
use crate::said::said;
use crate::state::app;
use crate::{browser, k, t};
use leptos::prelude::*;
use leptos::task::spawn_local;
use serde::de::DeserializeOwned;
use std::sync::Arc;

#[derive(Clone)]
pub enum Load<T> {
    Wait,
    Ready(T),
    Fail(Fail),
}

/// A GET that follows its address. Only the answer of the newest request is used.
pub struct Fetch<T: Send + Sync + 'static> {
    pub data: RwSignal<Load<T>>,
    pub(crate) round: RwSignal<u32>,
}
impl<T: Send + Sync + 'static> Clone for Fetch<T> {
    fn clone(&self) -> Self {
        *self
    }
}
impl<T: Send + Sync + 'static> Copy for Fetch<T> {}

impl<T: Clone + Send + Sync + 'static> Fetch<T> {
    pub fn reload(self) {
        self.round.update(|r| *r = r.wrapping_add(1));
    }
    pub fn ready(self) -> Option<T> {
        self.data.with(|d| {
            if let Load::Ready(v) = d {
                Some(v.clone())
            } else {
                None
            }
        })
    }
}

/// Order of requests: an answer counts only while its number is the newest.
#[derive(Default, Clone, Copy)]
pub struct Newest(u32);
impl Newest {
    pub fn next(&mut self) -> u32 {
        self.0 = self.0.wrapping_add(1);
        self.0
    }
    pub fn is(&self, n: u32) -> bool {
        self.0 == n
    }
}

pub fn fetch<T>(path: impl Fn() -> String + Send + Sync + 'static) -> Fetch<T>
where
    T: DeserializeOwned + Clone + Send + Sync + 'static,
{
    let me = Fetch {
        data: RwSignal::new(Load::Wait),
        round: RwSignal::new(0),
    };
    let newest = StoredValue::new(Newest::default());
    Effect::new(move |before: Option<String>| {
        me.round.track();
        let path = path();
        // No address: there is nothing to ask for (yet).
        if path.is_empty() {
            return path;
        }
        let n = newest.try_update_value(Newest::next).unwrap_or_default();
        let failed = me.data.with_untracked(|d| matches!(d, Load::Fail(_)));
        if before.as_ref() != Some(&path) || failed {
            me.data.set(Load::Wait);
        }
        let url = path.clone();
        spawn_local(async move {
            let answer = api::get::<T>(&url).await;
            if newest.try_with_value(|s| s.is(n)) == Some(true) {
                me.data.try_set(match answer {
                    Ok(v) => Load::Ready(v),
                    Err(e) => Load::Fail(e),
                });
            }
        });
        path
    });
    me
}

/// Loading, error with retry, no permission, or the content.
pub fn show<T, V>(f: Fetch<T>, render: impl Fn(T) -> V + Send + Sync + 'static) -> impl IntoView
where
    T: Clone + Send + Sync + 'static,
    V: IntoView + 'static,
    V::AsyncOutput: Send,
{
    move || match f.data.get() {
        Load::Wait => skeleton().into_any(),
        Load::Ready(v) => render(v).into_view().into_any(),
        Load::Fail(e) if e.is("forbidden") => {
            blank(Icon::Lock, k!(no_permission), k!(no_permission_text), ()).into_any()
        }
        Load::Fail(e) => blank_fail(e, Callback::new(move |()| f.reload())).into_any(),
    }
}

pub fn skeleton() -> impl IntoView {
    view! {
        <div class="skeleton" role="status">
            <span class="sr-only">{t!(loading)}</span>
            {(0..6).map(|_| view! { <i></i> }).collect_view()}
        </div>
    }
}

fn blank_fail(e: Fail, retry: Callback<()>) -> impl IntoView {
    view! {
        <div class="blank" role="alert">
            {icon(Icon::Alert)}
            <h2>{t!(load_failed)}</h2>
            <p>{fail_text(e)}</p>
            {button("btn", k!(retry), move || retry.run(()))}
        </div>
    }
}

/// An empty or closed area: what it is and what to do next.
pub fn blank(i: Icon, title: L, text: L, action: impl IntoView) -> impl IntoView {
    view! {
        <div class="blank">
            {icon(i)}
            <h2>{t(title)}</h2>
            <p>{t(text)}</p>
            {action}
        </div>
    }
}

fn fail_key(code: &str) -> L {
    match code {
        "no_sample_origin" => k!(code.no_sample_origin),
        "no_sample_name" => k!(code.no_sample_name),
        "no_sample_field_name" => k!(code.no_sample_field_name),
        "no_sample_missing_field" => k!(code.no_sample_missing_field),
        "no_sample_engine" => k!(code.no_sample_engine),
        "no_sample_connection_string_argument" => k!(code.no_sample_connection_string_argument),
        "no_sample_binary_value" => k!(code.no_sample_binary_value),
        "offline" => k!(err_offline),
        "unauthenticated" => k!(err_unauthenticated),
        "bad_credentials" => k!(err_bad_credentials),
        "bad_code" => k!(err_bad_code),
        "bad_share" => k!(err_bad_share),
        "bad_setup_code" => k!(place.err_bad_setup_code),
        "setup_not_finished" => k!(setup.err_not_finished),
        "clock_differs" => k!(setup.err_clock),
        "owner_not_proven" => k!(setup.err_owner_not_proven),
        // Made by the pages: the server answers `invalid` for a name it does not know.
        "unknown_person" => k!(help.unknown_person),
        "forbidden" => k!(err_forbidden),
        "not_found" => k!(err_not_found),
        "conflict" => k!(err_conflict),
        "invalid" => k!(err_invalid),
        "too_large" => k!(err_too_large),
        "rate_limited" => k!(err_rate_limited),
        "overloaded" => k!(err_overloaded),
        "sealed" => k!(err_sealed),
        "reason_required" => k!(err_reason_required),
        "approval_required" => k!(err_approval_required),
        "own_request" => k!(err_own_request),
        "expired" => k!(err_expired),
        "approver_is_requester" => k!(err_own_request),
        "persons_not_linked" => k!(err_persons_not_linked),
        "person_conflict" => k!(err_person_conflict),
        "link_not_allowed" => k!(err_link_not_allowed),
        "second_person_required" => k!(err_second_person),
        "shares_unconfirmed" => k!(err_shares_unconfirmed),
        "factor_blocked" => k!(err_factor_blocked),
        "too_many_attempts" => k!(err_rate_limited),
        "sign_in_refused" => k!(err_bad_credentials),
        "sign_in_unavailable" => k!(err_sign_in_unavailable),
        "saml_group_overage" => k!(err_group_overage),
        "not_configured" => k!(err_not_configured),
        "two_codes_needed" => k!(ms.two_codes_why),
        "ticket_invalid" | "oidc_expired" => k!(ms.err_ticket),
        "oidc_key_unknown" => k!(ms.err_key),
        "oidc_request_unknown" | "oidc_browser_mismatch" | "oidc_nonce" => k!(ms.err_browser),
        "oidc_not_yet_valid" => k!(ms.err_clock),
        "oidc_audience" | "oidc_issuer" => k!(ms.err_wrong_for),
        "oidc_malformed" | "oidc_algorithm" | "oidc_signature" | "oidc_version" | "oidc_other" => {
            k!(ms.not_known)
        }
        "oidc_consent_missing" => k!(ms.not_consent),
        "oidc_not_assigned" => k!(ms.not_assigned),
        "oidc_declined" => k!(ms.not_wanted),
        "oidc_redirect_address" => k!(ms.not_address),
        "oidc_application_unknown" => k!(ms.not_app),
        "not_administrator" => k!(ms.err_not_admin),
        "audit_unavailable" => k!(err_audit),
        "disk_full" => k!(err_disk),
        "record_damaged" => k!(rec.damaged),
        "csrf" => k!(live.err_csrf),
        "step_up_required" => k!(live.err_step_up),
        "step_up_too_old" => k!(live.err_step_old),
        "recovery" => k!(place.err_recovery),
        "off_after_recovery" => k!(rec.err_off),
        "restarting" => k!(rec.err_restarting),
        "too_slow" => k!(live.err_slow),
        "not_initialised" => k!(live.err_not_set_up),
        _ => k!(err_other),
    }
}

/// Is there a sentence of its own for this code?
pub fn is_known(code: &str) -> bool {
    !std::ptr::eq(fail_key(code)(&crate::i18n::EN), crate::i18n::EN.err_other)
}

/// A plain sentence, and the request id to look up in the audit log.
pub fn fail_text(e: Fail) -> impl Fn() -> String + Send + Sync + 'static {
    move || {
        let said = e.said.as_deref().and_then(|s| said(app().lang.get(), s));
        let text = said.unwrap_or_else(|| fail_key(&e.code)(tx()).to_owned());
        match &e.request_id {
            Some(id) => format!("{text} {}", fill(tx().err_request, &[("id", id)])),
            None => text,
        }
    }
}

/// One running write: a second click while it runs does nothing, and a call that needs a fresh second factor is
/// repeated after it.
#[derive(Clone, Copy)]
pub struct Job {
    pub busy: RwSignal<bool>,
    pub err: RwSignal<Option<Fail>>,
}

impl Job {
    pub fn new() -> Self {
        Job {
            busy: RwSignal::new(false),
            err: RwSignal::new(None),
        }
    }

    pub fn run<T, Fut>(
        self,
        make: impl Fn() -> Fut + Send + Sync + 'static,
        done: impl Fn(T) + Send + Sync + 'static,
    ) where
        T: 'static,
        Fut: Future<Output = Result<T, Fail>> + 'static,
    {
        self.go(Arc::new(make), Arc::new(done));
    }

    fn go<T, Fut>(
        self,
        make: Arc<dyn Fn() -> Fut + Send + Sync>,
        done: Arc<dyn Fn(T) + Send + Sync>,
    ) where
        T: 'static,
        Fut: Future<Output = Result<T, Fail>> + 'static,
    {
        // None: the part of the page this belongs to is gone.
        if self.busy.try_get_untracked() != Some(false) {
            return;
        }
        self.busy.set(true);
        self.err.set(None);
        spawn_local(async move {
            let answer = make().await;
            if self.busy.try_set(false).is_some() {
                return;
            }
            match answer {
                Ok(v) => done(v),
                Err(e) if e.is("step_up_required") => {
                    let again = move |()| self.go(make.clone(), done.clone());
                    app().step_up.set(Some(Callback::new(again)));
                }
                Err(e) => self.err.set(Some(e)),
            }
        });
    }

    /// The failure as a line in the form.
    pub fn error_line(self) -> impl IntoView {
        move || self.err.get().map(|e| notice("bad", fail_text(e)))
    }
}

pub fn notice(kind: &'static str, text: impl IntoView) -> impl IntoView {
    let i = if kind == "info" {
        Icon::Info
    } else if kind == "good" {
        Icon::Check
    } else {
        Icon::Alert
    };
    let role = if kind == "bad" { "alert" } else { "note" };
    view! { <div class=format!("notice {kind}") role=role>{icon(i)}<div>{text}</div></div> }
}

pub fn button(
    class: &'static str,
    label: L,
    on: impl Fn() + Send + Sync + 'static,
) -> impl IntoView {
    view! { <button type="button" class=class on:click=move |_| on()>{t(label)}</button> }
}

pub fn icon_text(
    class: &'static str,
    i: Icon,
    label: L,
    on: impl Fn() + Send + Sync + 'static,
) -> impl IntoView {
    view! { <button type="button" class=class on:click=move |_| on()>{icon(i)}<span>{t(label)}</span></button> }
}

pub fn icon_button(i: Icon, label: L, on: impl Fn() + Send + Sync + 'static) -> impl IntoView {
    view! {
        <button type="button" class="icon-btn" aria-label=t(label) title=t(label) on:click=move |_| on()>{icon(i)}</button>
    }
}

/// The send button of a form.
pub fn submit(class: &'static str, label: L, job: Job) -> impl IntoView {
    submit_when(class, label, job, || true)
}

/// The same, shut while the form would send nothing.
pub fn submit_when(
    class: &'static str,
    label: L,
    job: Job,
    ready: impl Fn() -> bool + Send + Sync + 'static,
) -> impl IntoView {
    view! {
        <button type="submit" class=class aria-busy=move || job.busy.get().to_string() disabled=move || job.busy.get() || !ready()>
            {move || if job.busy.get() { tx().working } else { label(tx()) }}
        </button>
    }
}

pub fn page_head(title: L, lead: L, actions: impl IntoView) -> impl IntoView {
    view! {
        <header class="page-head">
            <div><h1 id="page-title" tabindex="-1">{t(title)}</h1><p>{t(lead)}</p></div>
            <div class="actions">{actions}</div>
        </header>
    }
}

pub fn tag(kind: &'static str, label: L) -> impl IntoView {
    view! { <span class=format!("tag {kind}")>{t(label)}</span> }
}

/// Heads carry a class: "opt" is hidden on narrow windows, "opt2" only on phones, "num" is aligned right.
pub fn table(caption: L, heads: Vec<(L, &'static str)>, rows: Vec<AnyView>) -> impl IntoView {
    view! {
        // Can scroll sideways on a small window, so the keyboard has to reach it.
        <div class="table-wrap" tabindex="0" role="region" aria-label=t(caption)>
            <table>
                <caption class="sr-only">{t(caption)}</caption>
                <thead><tr>
                    {heads.into_iter().map(|(h, c)| view! { <th scope="col" class=c>{t(h)}</th> }).collect_view()}
                </tr></thead>
                <tbody>{rows}</tbody>
            </table>
        </div>
    }
}

/// The path part quiet, the last part strong.
pub fn secret_name(name: &str) -> impl IntoView + use<> {
    let (folder, leaf) = crate::util::split_name(name);
    view! { <span class="path"><span>{folder.to_owned()}</span><b>{leaf.to_owned()}</b></span> }
}

pub fn when(ms: i64) -> impl IntoView {
    view! {
        <time title=move || crate::util::date_time_s(ms, app().lang.get())>
            {move || crate::util::date_time(ms, app().lang.get())}
        </time>
    }
}
pub fn ago(ms: Option<i64>) -> impl IntoView {
    let minute = Memo::new(move |_| app().now() / 60_000 * 60_000);
    view! {
        <time title=move || ms.map(|m| crate::util::date_time_s(m, app().lang.get()))>
            {move || match ms {
                Some(m) => crate::util::relative(m, minute.get(), app().lang.get()),
                None => tx().never.to_owned(),
            }}
        </time>
    }
}

/// A modal dialog: the browser keeps the focus inside, Escape closes it, and the focus returns to where it was.
pub fn dialog(
    title: L,
    class: &'static str,
    close: Callback<()>,
    body: impl IntoView + 'static,
) -> impl IntoView {
    let node = NodeRef::<leptos::html::Dialog>::new();
    let before = StoredValue::new_local(browser::focused());
    Effect::new(move |_| {
        if let Some(d) = node.get()
            && !d.open()
            && d.show_modal().is_err()
        {
            leptos::logging::warn!("the dialog could not be opened");
        }
    });
    on_cleanup(move || {
        if let Some(Some(e)) = before.try_get_value() {
            let e = send_wrapper::SendWrapper::new(e);
            request_animation_frame(move || {
                if e.focus().is_err() {
                    leptos::logging::warn!("focus could not return");
                }
            });
        }
    });
    static COUNT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let id = format!(
        "dialog-{}",
        COUNT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    );
    let named_by = id.clone();
    view! {
        <dialog node_ref=node class=format!("dialog {class}") aria-labelledby=named_by
            on:cancel=move |e: leptos::ev::Event| { e.prevent_default(); close.run(()); }>
            <header>
                <h2 id=id>{t(title)}</h2>
                {icon_button(Icon::Close, k!(close), move || close.run(()))}
            </header>
            {body}
        </dialog>
    }
}

/// A question before something that cannot be taken back.
pub fn confirm(
    title: L,
    text: L,
    yes: L,
    job: Job,
    close: Callback<()>,
    act: Callback<()>,
) -> impl IntoView {
    confirm_with(title, text, Vec::new(), yes, job, close, act)
}

/// The same, with the sentences that hold only for this case.
pub fn confirm_with(
    title: L,
    text: L,
    more: Vec<L>,
    yes: L,
    job: Job,
    close: Callback<()>,
    act: Callback<()>,
) -> impl IntoView {
    dialog(
        title,
        "narrow",
        close,
        view! {
            <p>{t(text)}</p>
            {more.into_iter().map(|m| view! { <p>{t(m)}</p> }).collect_view()}
            {job.error_line()}
            <footer>
                {button("btn", k!(cancel), move || close.run(()))}
                <button type="button" class="btn danger" disabled=move || job.busy.get() on:click=move |_| act.run(())>
                    {t(yes)}
                </button>
            </footer>
        },
    )
}

/// A block of text with a copy button.
pub fn code_block(text: Signal<String>, secret: bool) -> impl IntoView {
    view! {
        <div class="code">
            <pre tabindex="0"><code>{move || text.get()}</code></pre>
            {icon_text("btn small", Icon::Copy, k!(copy), move || {
                let value = text.get_untracked();
                if secret { app().copy(&value) } else { app().copy_plain(&value) }
            })}
        </div>
    }
}
