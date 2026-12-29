//! What an administrator hands to a person: the enrolment code and the text that goes with it.
use crate::api::{self, Fail};
use crate::browser;
use crate::forms::{dialog_end, field};
use crate::i18n::{fill, tx};
use crate::icons::Icon;
use crate::state::app;
use crate::ui::{Job, button, code_block, dialog, icon_text, notice};
use crate::util::date_time;
use crate::{k, t};
use leptos::prelude::*;
use sv_types::admin::LocalAccountMade;
use sv_types::*;
use zeroize::Zeroize;

/// The server answers `invalid` for a name it has never seen. That gets its own sentence.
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

/// A code for a person who exists: a directory person, or somebody with a new phone.
pub fn enrol_code(close: Callback<()>) -> impl IntoView {
    let user = RwSignal::new(String::new());
    let made = RwSignal::new(None::<LocalAccountMade>);
    let job = Job::new();
    let send = move |e: leptos::ev::SubmitEvent| {
        e.prevent_default();
        job.run(
            move || ask(user.get_untracked().trim().to_owned()),
            move |mut c: EnrolCode| {
                made.set(Some(LocalAccountMade {
                    id: Default::default(),
                    username: user.get_untracked().trim().to_owned(),
                    enrol_code: std::mem::take(&mut c.code),
                    expires_at: c.expires_at,
                }))
            },
        );
    };
    move || match made.get() {
        Some(m) => handover(m, k!(enrol_make), close).into_any(),
        None => dialog(
            k!(enrol_make),
            "narrow",
            close,
            view! {
                    <form on:submit=send>
                        <p>{t!(enrol_make_text)}</p>
                        <p class="hint">{t!(help.directory_first)}</p>
                        <p class="hint">{t!(help.replaces)}</p>
                        {field("e-user", k!(username), user).mono().required().focus().view()}
                        {dialog_end(job, k!(enrol_make_send), close)}
                    </form>
            },
        )
        .into_any(),
    }
}

/// The code once, a way to make a new one, and a text to send to the person. The password is never in it.
pub fn handover(
    made: LocalAccountMade,
    title: crate::i18n::L,
    close: Callback<()>,
) -> impl IntoView {
    let name = StoredValue::new(made.username.clone());
    let code = RwSignal::new((made.enrol_code.clone(), made.expires_at));
    drop(made);
    on_cleanup(move || {
        code.try_update(|c| c.0.zeroize());
    });
    let job = Job::new();
    let renew = move || {
        job.run(
            move || ask(name.get_value()),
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
                tx().help.send_text,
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
