//! What an administrator hands to a person: the enrolment code and the text that goes with it.
use super::people::pick;
use crate::api::{self, Fail};
use crate::browser;
use crate::forms::{dialog_end, problem};
use crate::i18n::{fill, t, tx};
use crate::icons::Icon;
use crate::labels;
use crate::state::app;
use crate::ui::{Job, button, code_block, dialog, fetch, icon_text, notice, show};
use crate::util::date_time;
use crate::{k, t};
use leptos::prelude::*;
use sv_types::admin::LocalAccountMade;
use sv_types::*;
use zeroize::Zeroize;

/// By the id of the account: two accounts can have the same name, and a code ends the old factor of its account.
/// The server answers `invalid` for an account it has never seen. That gets its own sentence.
async fn ask(username: String) -> Result<EnrolCode, Fail> {
    let body = EnrolCodeRequest { username };
    api::post::<_, EnrolCode>("/auth/enrol-codes", &body)
        .await
        .map_err(|mut f| {
            if f.code == "invalid" {
                f.code = "unknown_person".into();
            }
            f
        })
}

/// An account that can be chosen.
#[derive(Clone)]
struct Account {
    id: Id,
    name: String,
    local: bool,
}

/// A code for a person who exists: a directory person, or somebody with a new phone.
pub fn enrol_code(close: Callback<()>) -> impl IntoView {
    let list = fetch::<Page<Person>>(|| "/people".into());
    let chosen = RwSignal::new(String::new());
    let tried = RwSignal::new(false);
    let accounts = StoredValue::new(Vec::<Account>::new());
    let made = RwSignal::new(None::<(LocalAccountMade, Account)>);
    let job = Job::new();
    let send = move |e: leptos::ev::SubmitEvent| {
        e.prevent_default();
        tried.set(true);
        let id = chosen.get_untracked();
        let Some(who) = accounts.with_value(|l| l.iter().find(|a| a.id == id).cloned()) else {
            return;
        };
        job.run(
            move || ask(id.clone()),
            move |mut c: EnrolCode| {
                let code = LocalAccountMade {
                    id: Default::default(),
                    username: who.name.clone(),
                    enrol_code: std::mem::take(&mut c.code),
                    expires_at: c.expires_at,
                };
                made.set(Some((code, who.clone())));
            },
        );
    };
    let choice = move |p: Page<Person>| {
        let mut options = Vec::new();
        accounts.update_value(|all| {
            all.clear();
            for person in p.items {
                for i in person.identities {
                    let way = t(labels::method(i.method))();
                    options.push((
                        i.id.clone(),
                        format!("{} · {way} · {}", i.account, person.display),
                    ));
                    all.push(Account {
                        id: i.id,
                        name: i.account,
                        local: i.method == AuthMethod::BreakGlass,
                    });
                }
            }
        });
        pick("e-user", k!(help.enrol_account), chosen, options)
    };
    move || {
        match made.get() {
        Some((m, who)) => handover(m, Some(who.id), who.local, k!(enrol_make), close).into_any(),
        None => dialog(
            k!(enrol_make),
            "narrow",
            close,
            view! {
                    <form on:submit=send novalidate>
                        <p>{t!(enrol_make_text)}</p>
                        <p class="hint">{t!(help.directory_first)}</p>
                        <p class="hint">{t!(help.replaces)}</p>
                        {show(list, choice)}
                        {problem(move || (tried.get() && chosen.with(String::is_empty)).then_some(k!(link_pick)))}
                        {dialog_end(job, k!(enrol_make_send), close)}
                    </form>
            },
        )
        .into_any(),
    }
    }
}

/// The code once, a way to make a new one, and a text to send to the person. The password is never in it.
/// `id`: the account, where it is known; a local account that was just made has its own name.
pub fn handover(
    made: LocalAccountMade,
    id: Option<Id>,
    local: bool,
    title: crate::i18n::L,
    close: Callback<()>,
) -> impl IntoView {
    let name = StoredValue::new(made.username.clone());
    let account = StoredValue::new(id.unwrap_or_else(|| made.username.clone()));
    let code = RwSignal::new((made.enrol_code.clone(), made.expires_at));
    drop(made);
    on_cleanup(move || {
        code.try_update(|c| c.0.zeroize());
    });
    let job = Job::new();
    let renew = move || {
        job.run(
            move || ask(account.get_value()),
            move |mut c: EnrolCode| {
                code.update(|old| {
                    old.0.zeroize();
                    *old = (std::mem::take(&mut c.code), c.expires_at);
                })
            },
        );
    };
    let until = move || date_time(code.with(|c| c.1), app().lang.get());
    let text = Signal::derive(move || {
        let time = until();
        let address = browser::origin();
        code.with(|c| {
            fill(
                if local {
                    tx().help.send_text
                } else {
                    tx().help.send_text_domain
                },
                &[
                    ("address", &address),
                    ("name", &name.get_value()),
                    ("code", &c.0),
                    ("time", &time),
                ],
            )
        })
    });
    dialog(
        title,
        "",
        close,
        view! {
                {notice("info", t!(help.two_ways))}
                {code_block(Signal::derive(move || code.with(|c| c.0.clone())), true)}
                <p class="quiet">{move || fill(tx().help.made_until, &[("time", &until())])}</p>
                <p>{button("btn", k!(help.new_code), renew)}</p>
                <p class="hint">{t!(help.new_code_note)}</p>
                {job.error_line()}
                <p><strong>{t!(help.send_label)}</strong></p>
                <pre class="send" tabindex="0">{move || text.get()}</pre>
                <p>{icon_text("btn small", Icon::Copy, k!(help.send_copy), move || {
                    let mut value = text.get_untracked();
                    app().copy(&value);
                    value.zeroize();
                })}</p>
                <footer>{button("btn primary", k!(close), move || close.run(()))}</footer>
        },
    )
}
