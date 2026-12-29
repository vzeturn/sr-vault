//! Bringing a vault back from a backup, without a sign-in. A new machine takes the backup with the setup code; over a
//! vault in use an owner begins on the System page. Either way the shares of that backup are then given here.
use crate::forms::field;
use crate::gate::frame;
use crate::i18n::{L, fill, t, tx};
use crate::state::{Away, app};
use crate::ui::{Job, fail_text, notice, submit};
use crate::{api, browser, k, t};
use leptos::ev::SubmitEvent;
use leptos::prelude::*;
use send_wrapper::SendWrapper;
use sv_types::{RestoreState, UnsealRequest};
use zeroize::Zeroize;

pub const HREF: &str = "#/restore";

/// What the page shows.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Step {
    Wait,
    Shares(u8),
    New,
    Nothing,
}

/// `set_up`: nothing while the state of the vault is unknown, and then no form for a new machine is shown.
/// `other`: the person asked to send another file in place of the waiting one, which only a new machine takes
/// from here.
pub fn step(state: Option<&RestoreState>, set_up: Option<bool>, other: bool) -> Step {
    match (state, set_up) {
        // The server ends: the waiting view takes the place of this page.
        (Some(s), _) if s.done => Step::Wait,
        (Some(s), Some(false)) if s.waiting && other => Step::New,
        (Some(s), _) if s.waiting => Step::Shares(s.given),
        (Some(_), Some(false)) => Step::New,
        (Some(_), Some(true)) => Step::Nothing,
        _ => Step::Wait,
    }
}

/// Own words for a share that was not taken; none: the usual words of the code.
pub fn share_words(code: &str) -> Option<L> {
    Some(match code {
        "bad_share" => k!(bak.again),
        "invalid" => k!(bak.damaged),
        "conflict" => k!(bak.gone),
        "sealed" => k!(bak.sealed),
        "forbidden" => k!(bak.owner_gone),
        _ => return None,
    })
}

/// The backup sent to a new machine.
pub fn new_words(code: &str) -> Option<L> {
    Some(match code {
        "conflict" => k!(bak.set_up),
        "invalid" => k!(bak.not_one),
        _ => return None,
    })
}

/// The backup that an owner sends over the vault in use.
pub fn owner_words(code: &str) -> Option<L> {
    Some(match code {
        "conflict" => k!(bak.foreign),
        "invalid" => k!(bak.not_one),
        "forbidden" => k!(bak.owner_only),
        _ => return None,
    })
}

/// The failure of the last call, in the words of this place.
pub fn said(job: Job, words: fn(&str) -> Option<L>) -> impl IntoView {
    move || {
        job.err.get().map(|e| match words(&e.code) {
            Some(l) => notice("bad", t(l)).into_any(),
            None => notice("bad", fail_text(e)).into_any(),
        })
    }
}

pub fn page() -> impl IntoView {
    let state = RwSignal::new(None::<RestoreState>);
    let unread = RwSignal::new(None::<api::Fail>);
    let ask = move || {
        leptos::task::spawn_local(async move {
            match api::get::<RestoreState>("/restore").await {
                Ok(s) => {
                    if s.done {
                        app().server_leaves(Away::Restore);
                    }
                    unread.try_set(None);
                    state.try_set(Some(s));
                }
                Err(e) if e.is("restarting") => app().server_leaves(Away::Restore),
                Err(e) => {
                    unread.try_set(Some(e));
                }
            }
        });
    };
    ask();
    let set_up = move || app().status.with(|s| s.as_ref().map(|s| s.initialised));
    let other = RwSignal::new(false);
    let now = Memo::new(move |_| state.with(|s| step(s.as_ref(), set_up(), other.get())));
    let share = RwSignal::new(String::new());
    let code = RwSignal::new(String::new());
    on_cleanup(move || {
        share.try_update(|s| s.zeroize());
        code.try_update(|s| s.zeroize());
    });
    let job = Job::new();
    // A refused share may have made the vault drop all of them, or the backup: ask again.
    Effect::new(move |_| {
        if let Some(e) = job.err.get() {
            share.update(|s| s.zeroize());
            if e.is("restarting") {
                app().server_leaves(Away::Restore);
            } else {
                ask();
            }
        }
    });
    // The last share is answered with "done" and no failure: the server ends now.
    Effect::new(move |_| {
        if state.with(|s| s.as_ref().is_some_and(|s| s.done)) {
            app().server_leaves(Away::Restore);
        }
    });
    let words = move || match now.get() {
        Step::New => new_words,
        _ => share_words,
    };
    frame(
        view! { <h2>{t!(bak.side_title)}</h2><p>{t!(bak.side_text)}</p> },
        view! {
            <div class="stack">
                {move || match now.get() {
                    Step::Wait => view! { <p class="quiet">{t!(working)}</p> }.into_any(),
                    Step::Shares(given) => {
                        shares_form(given, share, job, state, set_up(), other).into_any()
                    }
                    Step::New => new_form(code, job, state, other).into_any(),
                    Step::Nothing => view! {
                        <h1>{t!(bak.none_title)}</h1>
                        <p class="lead">{t!(bak.none_text)}</p>
                        <p><a class="btn" href="#/">{t!(bak.to_start)}</a></p>
                    }
                    .into_any(),
                }}
                {move || said(job, words())}
                {move || unread.get().map(|e| notice("bad", fail_text(e)))}
            </div>
        },
    )
}

fn shares_form(
    given: u8,
    share: RwSignal<String>,
    job: Job,
    state: RwSignal<Option<RestoreState>>,
    set_up: Option<bool>,
    other: RwSignal<bool>,
) -> impl IntoView {
    let send = move |e: SubmitEvent| {
        e.prevent_default();
        job.run(
            move || {
                let body = UnsealRequest {
                    share: share.get_untracked().trim().to_owned(),
                };
                async move { api::post::<_, RestoreState>("/restore/shares", &body).await }
            },
            move |s| {
                share.update(|s| s.zeroize());
                state.set(Some(s));
            },
        );
    };
    view! {
        <h1>{t!(bak.wait_title)}</h1>
        <p class="lead">{move || fill(tx().bak.wait_text, &[("given", &given.to_string())])}</p>
        <form on:submit=send>
            {field("share", k!(share), share).password().hint(k!(share_hint)).required().focus().view()}
            {submit("btn primary wide", k!(bak.send), job)}
        </form>
        <p class="quiet">{t!(bak.wait_one)}</p>
        {instead(set_up, share, job, other)}
    }
}

/// Under the waiting backup: on a new machine another file may be sent, over a vault in use an owner can cancel.
fn instead(
    set_up: Option<bool>,
    share: RwSignal<String>,
    job: Job,
    other: RwSignal<bool>,
) -> impl IntoView {
    set_up.map(|set_up| {
        if set_up {
            return view! { <p class="quiet">{t!(bak.to_cancel)}</p> }.into_any();
        }
        let again = move |_| {
            share.update(|s| s.zeroize());
            job.err.set(None);
            other.set(true);
        };
        view! {
            <p class="quiet">
                <button type="button" class="link" on:click=again>{t!(bak.other_file)}</button>
            </p>
        }
        .into_any()
    })
}

fn new_form(
    code: RwSignal<String>,
    job: Job,
    state: RwSignal<Option<RestoreState>>,
    other: RwSignal<bool>,
) -> impl IntoView {
    let file = RwSignal::new_local(None::<web_sys::File>);
    let picked = move |e: leptos::ev::Event| {
        let input: web_sys::HtmlInputElement = event_target(&e);
        file.set(browser::chosen_file(&input));
    };
    let send = move |e: SubmitEvent| {
        e.prevent_default();
        let Some(f) = file.get_untracked() else {
            return;
        };
        let f = SendWrapper::new(f);
        job.run(
            move || {
                let blob: web_sys::Blob = (*f).clone().into();
                let code = code.get_untracked().trim().to_owned();
                async move { api::upload_with_code::<RestoreState>("/restore/new", blob, code).await }
            },
            move |s| {
                code.update(|c| c.zeroize());
                other.set(false);
                state.set(Some(s));
            },
        );
    };
    view! {
        <h1>{t!(bak.new_title)}</h1>
        <p class="lead">{t!(bak.new_text)}</p>
        <form on:submit=send>
            {field("setup-code", k!(setup_code), code).mono().hint(k!(place.code_where)).required().focus().view()}
            <div class="field">
                <label for="restore-file">{t!(restore_file)}</label>
                <input id="restore-file" type="file" accept=".svbak" required on:change=picked />
            </div>
            {submit("btn primary wide", k!(bak.new_send), job)}
        </form>
        <p><a href="#/">{t!(bak.new_instead)}</a></p>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state(waiting: bool, given: u8, done: bool) -> RestoreState {
        RestoreState {
            waiting,
            given,
            done,
        }
    }

    #[test]
    fn the_page_follows_the_state_of_the_server() {
        let none = state(false, 0, false);
        assert_eq!(step(None, Some(false), false), Step::Wait);
        assert_eq!(step(Some(&none), None, false), Step::Wait);
        assert_eq!(step(Some(&none), Some(false), false), Step::New);
        assert_eq!(step(Some(&none), Some(true), false), Step::Nothing);
        let waiting = state(true, 2, false);
        assert_eq!(step(Some(&waiting), Some(true), false), Step::Shares(2));
        assert_eq!(step(Some(&waiting), None, false), Step::Shares(2));
        // Another file: only on a machine that is known to be new, never over a vault in use.
        assert_eq!(step(Some(&waiting), Some(false), true), Step::New);
        assert_eq!(step(Some(&waiting), Some(true), true), Step::Shares(2));
        assert_eq!(step(Some(&waiting), None, true), Step::Shares(2));
        let done = state(false, 0, true);
        assert_eq!(step(Some(&done), Some(true), false), Step::Wait);
        assert_eq!(step(Some(&done), Some(false), true), Step::Wait);
    }

    #[test]
    fn each_refusal_has_its_own_sentence() {
        let share = ["bad_share", "invalid", "conflict", "sealed", "forbidden"];
        let said: Vec<&str> = share
            .iter()
            .filter_map(|c| share_words(c))
            .map(|l| l(&crate::i18n::EN))
            .collect();
        let one: std::collections::BTreeSet<&&str> = said.iter().collect();
        assert_eq!((said.len(), one.len()), (5, 5));
        assert!(share_words("internal").is_none());
        assert!(new_words("bad_setup_code").is_none());
        assert!(new_words("conflict").is_some() && new_words("invalid").is_some());
        assert!(owner_words("conflict").is_some() && owner_words("step_up_required").is_none());
    }
}
