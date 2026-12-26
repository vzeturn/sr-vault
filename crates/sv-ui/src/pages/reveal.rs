//! Showing and copying values. A value lives in one signal here, is wiped when it is replaced or dropped, and leaves the
//! page after 30 seconds, when the panel closes or when the session ends.
use crate::api::{self, Fail};
use crate::forms::{dialog_end, field, problem};
use crate::i18n::{fill, t, tx};
use crate::icons::{Icon, countdown_ring, icon};
use crate::logic::{SHOW_MS, left, secs};
use crate::state::{app, may};
use crate::ui::{Job, dialog, fail_text, icon_text, notice};
use crate::{k, t};
use leptos::prelude::*;
use std::collections::BTreeMap;
use std::sync::Arc;
use sv_types::*;
use zeroize::Zeroizing;

struct Shown {
    value: Zeroizing<String>,
    since: i64,
}

#[derive(Clone, PartialEq)]
struct Wish {
    field: String,
    copy: bool,
}

#[derive(Clone, Copy)]
struct Values {
    shown: RwSignal<BTreeMap<String, Shown>>,
    /// Waits for a reason.
    asks: RwSignal<Option<Wish>>,
    /// Waits for the second person.
    approval: RwSignal<bool>,
    job: Job,
    id: StoredValue<String>,
    reason_first: bool,
}

impl Values {
    fn want(self, wish: Wish) {
        if self.reason_first {
            self.asks.set(Some(wish))
        } else {
            self.load(wish, None)
        }
    }

    fn load(self, wish: Wish, reason: Option<String>) {
        let path = self
            .id
            .with_value(|id| format!("/secrets/{}/reveal", crate::util::enc(id)));
        let body = Arc::new(RevealRequest {
            fields: vec![wish.field.clone()],
            reason,
            version: None,
        });
        let values = self;
        self.job.run(
            move || {
                let (path, body, asked) = (path.clone(), body.clone(), wish.clone());
                async move {
                    let answer: Result<Revealed, Fail> = api::post(&path, &*body).await;
                    match answer {
                        Ok(r) => Ok((asked, wrap(r))),
                        // These two are part of the flow, not failures.
                        Err(e) if e.is("approval_required") => {
                            values.asks.set(None);
                            values.approval.set(true);
                            Err(e)
                        }
                        Err(e) if e.is("reason_required") => {
                            values.asks.set(Some(asked));
                            Err(e)
                        }
                        Err(e) => Err(e),
                    }
                }
            },
            move |(asked, mut found)| {
                self.asks.set(None);
                if let Some(value) = found.remove(&asked.field) {
                    if asked.copy {
                        app().copy(&value);
                    } else {
                        self.shown.update(|s| {
                            s.insert(
                                asked.field.clone(),
                                Shown {
                                    value,
                                    since: crate::util::pc_now(),
                                },
                            );
                        });
                    }
                }
            },
        );
    }
}

fn wrap(mut r: Revealed) -> BTreeMap<String, Zeroizing<String>> {
    std::mem::take(&mut r.values)
        .into_iter()
        .map(|(k, v)| (k, Zeroizing::new(v)))
        .collect()
}

pub fn fields(meta: &SecretMeta) -> impl IntoView + use<> {
    let v = Values {
        shown: RwSignal::new(BTreeMap::new()),
        asks: RwSignal::new(None),
        approval: RwSignal::new(false),
        job: Job::new(),
        id: StoredValue::new(meta.id.clone()),
        reason_first: meta.require_reason,
    };
    Effect::new(move |_| {
        let now = app().pc.get();
        if v.shown
            .with_untracked(|s| s.values().any(|x| left(x.since, now, SHOW_MS) == 0))
        {
            v.shown
                .update(|s| s.retain(|_, x| left(x.since, now, SHOW_MS) > 0));
        }
    });
    // Dropping the entries wipes them.
    on_cleanup(move || {
        v.shown.try_update(BTreeMap::clear);
    });
    let allowed = may(meta, Capability::Reveal);
    view! {
        <div class="values">
            {meta.fields.iter().map(|f| value_row(f.clone(), v, allowed)).collect_view()}
        </div>
        {(!allowed).then(|| notice("info", t!(reveal_not_allowed)))}
        {move || v.job.err.get()
            .filter(|e| !e.is("approval_required") && !(e.is("reason_required") && v.asks.get().is_some()))
            .map(|e| notice("bad", fail_text(e)))}
        {move || v.approval.get().then(|| ask_approval(v))}
        {move || v.asks.get().map(|w| ask_reason(v, w))}
    }
}

fn value_row(name: String, v: Values, allowed: bool) -> impl IntoView {
    let key = StoredValue::new(name.clone());
    let since = Memo::new(move |_| {
        v.shown
            .with(|s| key.with_value(|k| s.get(k).map(|x| x.since)))
    });
    let wish = move |copy: bool| Wish {
        field: key.get_value(),
        copy,
    };
    let copy = move || {
        let known = v
            .shown
            .with_untracked(|s| key.with_value(|k| s.get(k).map(|x| x.value.clone())));
        match known {
            Some(value) => app().copy(&value),
            None => v.want(wish(true)),
        }
    };
    let hide = move || {
        v.shown.update(|s| {
            key.with_value(|k| {
                s.remove(k);
            })
        })
    };
    view! {
        <div class="value">
            <div class="value-name">
                <span class="mono">{name}</span>
                {move || since.get().map(|s| {
                    let rest = move || left(s, app().pc.get(), SHOW_MS);
                    view! {
                        <span class="left">
                            {countdown_ring(move || rest() as f64 / SHOW_MS as f64)}
                            <span>{move || fill(tx().hides_in, &[("n", &secs(rest()).to_string())])}</span>
                        </span>
                    }
                })}
            </div>
            <div class="value-line">
                {move || match since.get() {
                    // Read from the signal, not from a copy: when the entry goes, the text goes.
                    Some(_) => view! {
                        <pre class="shown" tabindex="0" aria-label=t!(value_shown)>{move || v.shown.with(|s| key.with_value(|k| s.get(k).map(|x| x.value.to_string())))}</pre>
                    }.into_any(),
                    None => view! { <span class="masked" role="img" aria-label=t!(value_masked)>"••••••••••••"</span> }.into_any(),
                }}
                {allowed.then(|| view! {
                    <span class="value-actions">
                        {move || if since.get().is_some() {
                            icon_text("btn small", Icon::EyeOff, k!(hide), hide).into_any()
                        } else {
                            icon_text("btn small", Icon::Eye, k!(show), move || v.want(wish(false))).into_any()
                        }}
                        {icon_text("btn small", Icon::Copy, k!(copy), copy)}
                    </span>
                })}
            </div>
        </div>
    }
}

fn ask_reason(v: Values, wish: Wish) -> impl IntoView {
    let reason = RwSignal::new(String::new());
    let tried = RwSignal::new(false);
    let ok = move || reason.with(|r| r.trim().chars().count() >= 5);
    let close = Callback::new(move |()| {
        v.asks.set(None);
        v.job.err.set(None);
    });
    let (title, yes) = if wish.copy {
        (k!(reason_copy_title), k!(copy))
    } else {
        (k!(reason_title), k!(show))
    };
    let send = move |e: leptos::ev::SubmitEvent| {
        e.prevent_default();
        tried.set(true);
        if ok() {
            v.load(wish.clone(), Some(reason.get_untracked().trim().to_owned()));
        }
    };
    dialog(
        title,
        "narrow",
        close,
        view! {
            <form on:submit=send novalidate>
                <p>{t!(reason_text)}</p>
                {field("reason", k!(reason), reason).hint(k!(reason_hint)).required().focus().view()}
                {problem(move || (tried.get() && !ok()).then_some(k!(reason_short)))}
                {dialog_end(v.job, yes, close)}
            </form>
        },
    )
}

fn ask_approval(v: Values) -> impl IntoView {
    let reason = RwSignal::new(String::new());
    let job = Job::new();
    let sent = RwSignal::new(false);
    let send = move |e: leptos::ev::SubmitEvent| {
        e.prevent_default();
        job.run(
            move || {
                let body = ApprovalInput {
                    secret_id: v.id.get_value(),
                    reason: reason.get_untracked().trim().to_owned(),
                };
                async move { api::post::<_, Approval>("/approvals", &body).await }
            },
            move |_| sent.set(true),
        );
    };
    view! {
        <div class="approval-ask">
            <h3>{icon(Icon::Lock)}{t!(approval_needed)}</h3>
            {move || if sent.get() {
                view! { <p role="status">{t!(approval_sent)}</p> }.into_any()
            } else {
                view! {
                    <form on:submit=send>
                        <p>{t!(approval_needed_text)}</p>
                        {field("approval-reason", k!(reason), reason).required().view()}
                        {job.error_line()}
                        <footer>
                            <button type="submit" class="btn primary" disabled=move || job.busy.get()>{t(k!(approval_send))}</button>
                        </footer>
                    </form>
                }.into_any()
            }}
        </div>
    }
}
