//! Recovery key shares: shown once, then entered back to prove that they were kept.
use crate::api;
use crate::forms::{check, field};
use crate::i18n::{L, fill, t, tx};
use crate::icons::{Icon, icon};
use crate::state::app;
use crate::ui::{Job, notice, submit};
use crate::{browser, k, t};
use leptos::prelude::*;
use sv_types::*;
use zeroize::Zeroize;

/// How many shares there are and how many open the vault, as typed.
#[derive(Clone, Copy)]
pub struct Counts {
    total: RwSignal<String>,
    need: RwSignal<String>,
}

impl Counts {
    pub fn new() -> Self {
        Counts {
            total: RwSignal::new("5".to_owned()),
            need: RwSignal::new("3".to_owned()),
        }
    }
    /// None while the numbers make no sense.
    pub fn get(self) -> Option<(u8, u8)> {
        let n = self.total.with(|t| t.parse::<u8>().ok())?;
        let k = self.need.with(|t| t.parse::<u8>().ok())?;
        ((2..=16).contains(&n) && (2..=n).contains(&k)).then_some((n, k))
    }
    pub fn fields(self) -> impl IntoView {
        view! {
            <div class="row">
                {field("shares", k!(setup_shares), self.total).number().required().view()}
                {field("threshold", k!(setup_threshold), self.need).number().required().view()}
            </div>
            {crate::forms::problem(move || self.get().is_none().then_some(k!(setup_counts_bad)))}
        }
    }
}

/// The new shares, once. `next` is reached only after the people said that they kept them.
pub fn shown(list: Vec<String>, next: Callback<()>) -> impl IntoView {
    let kept = RwSignal::new(false);
    // The row copied last says so.
    let last = RwSignal::new(None::<usize>);
    view! {
        <p class="lead">{t!(shares_text)}</p>
        {notice("warn", t!(shares_once))}
        <ol class="shares">
            {list.into_iter().enumerate().map(|(i, s)| {
                let value = StoredValue::new(s.clone());
                on_cleanup(move || { value.try_update_value(|v| v.zeroize()); });
                let copy = move |_| {
                    value.with_value(|v| app().copy_then(v, move || { last.try_set(Some(i)); }));
                };
                let label = move || -> L {
                    if last.get() == Some(i) { k!(copied_short) } else { k!(copy) }
                };
                view! { <li><code>{s}</code><button type="button" class="btn small" on:click=copy>{icon(Icon::Copy)}<span>{move || t(label())}</span></button></li> }
            }).collect_view()}
        </ol>
        {check("kept", k!(shares_kept), kept, None)}
        <footer>
            <button type="button" class="btn primary wide" disabled=move || !kept.get() on:click=move |_| next.run(())>
                {t!(back_next)}
            </button>
        </footer>
    }
}

/// Takes the shares one by one until the server has seen enough of them. `state` is filled here.
pub fn enter_back(
    path: &'static str,
    state: RwSignal<Option<ShareCheck>>,
    done: Callback<()>,
) -> impl IntoView {
    let share = RwSignal::new(String::new());
    let (ask, job) = (Job::new(), Job::new());
    on_cleanup(move || {
        share.try_update(|s| s.zeroize());
    });
    let got = move |c: ShareCheck| {
        let finished = c.done;
        state.set(Some(c));
        if finished {
            done.run(());
        }
    };
    ask.run(move || api::get::<ShareCheck>(path), got);
    let send = move |e: leptos::ev::SubmitEvent| {
        e.prevent_default();
        job.run(
            move || {
                let body = UnsealRequest {
                    share: share.get_untracked().trim().to_owned(),
                };
                async move { api::post::<_, ShareCheck>(path, &body).await }
            },
            move |c| {
                share.update(|s| s.zeroize());
                if !c.done {
                    app().say(true, k!(back_ok));
                    browser::focus_id("back-share");
                }
                got(c);
            },
        );
    };
    let count = move |f: fn(&ShareCheck) -> u8| {
        state
            .with(|s| s.as_ref().map(f))
            .map_or_else(|| "-".to_owned(), |n| n.to_string())
    };
    view! {
        <form on:submit=send>
            <p class="lead" aria-live="polite">{move || fill(tx().back_text, &[("n", &count(|c| c.needed)), ("given", &count(|c| c.given))])}</p>
            {field("back-share", k!(back_share), share).password().hint(k!(share_hint)).required().focus().view()}
            {ask.error_line()}
            {job.error_line()}
            <footer>{submit("btn primary wide", k!(back_send), job)}</footer>
        </form>
    }
}
