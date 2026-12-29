//! Sign-in of the owner inside the guide: name, password, second factor. The page uses what it still
//! holds in memory and asks only for the rest; the setup code enrols the factor, never a code of an
//! administrator (docs/adr/0006).
use crate::api::{self, Fail};
use crate::forms::field;
use crate::guide;
use crate::i18n::{L, t};
use crate::k;
use crate::pages::guide::{Guide, head};
use crate::pages::guide_ways::{clock_block, setup_code, step_code};
use crate::signin::{Flow, code_form, scan};
use crate::state::app;
use crate::ui::{Job, submit};
use leptos::prelude::*;
use sv_types::*;
use zeroize::Zeroize;

#[derive(Clone)]
enum Stage {
    Ask,
    Code(String),
    Scan(TotpEnrolment),
}

/// Name and password, and for an owner without a factor the start of one.
async fn first_factor(
    username: String,
    password: String,
    code: String,
) -> Result<Option<Stage>, Fail> {
    let body = PasswordSignIn { username, password };
    let next = api::post::<_, NextFactor>("/auth/local", &body).await?;
    if next.enrolled {
        return Ok(Some(Stage::Code(next.ticket.clone())));
    }
    if code.is_empty() {
        return Ok(None);
    }
    let body = TotpEnrolRequest {
        ticket: next.ticket.clone(),
        enrol_code: Some(code),
    };
    let made = api::post::<_, TotpEnrolment>("/auth/totp/enrol", &body).await?;
    Ok(Some(Stage::Scan(made)))
}

/// `setting_up`: the step of the second factor, where the page signs in by itself. Afterwards it is
/// the proof that the person can sign in: the password is typed.
pub fn owner_sign_in(guide: Guide, setting_up: bool, heading: L) -> impl IntoView {
    let held = guide::held_owner();
    let name = held
        .as_ref()
        .map(|(n, _)| n.to_string())
        .unwrap_or_default();
    let by_itself = setting_up && held.is_some() && !guide::held_code().is_empty();
    let user = RwSignal::new(name);
    let pass = RwSignal::new(match (&held, setting_up) {
        (Some((_, p)), true) => p.to_string(),
        _ => String::new(),
    });
    if !setting_up {
        guide::forget_owner();
    }
    let need_code = RwSignal::new(setting_up && guide::held_code().is_empty());
    let stage = RwSignal::new(Stage::Ask);
    let job = Job::new();
    on_cleanup(move || {
        pass.try_update(|p| p.zeroize());
    });
    let ask = move || {
        job.run(
            move || {
                let code = setup_code(guide.code);
                first_factor(
                    user.get_untracked().trim().to_owned(),
                    pass.get_untracked(),
                    code,
                )
            },
            move |next| match next {
                Some(next) => stage.set(next),
                None => need_code.set(true),
            },
        );
    };
    if by_itself {
        ask();
    }
    let send = move |e: leptos::ev::SubmitEvent| {
        e.prevent_default();
        ask();
    };
    let flow = Flow {
        done: Callback::new(move |s: SignedIn| {
            app().set_me(s.me.clone());
            guide.moved_on();
        }),
        back: Callback::new(move |()| stage.set(Stage::Ask)),
        back_label: k!(setup.back_to_password),
        send_label: if setting_up {
            k!(setup.confirm_code)
        } else {
            k!(signin_send)
        },
    };
    let lead = if setting_up {
        k!(setup.factor_text)
    } else {
        k!(setup.owner_signin_text)
    };
    move || {
        match stage.get() {
        Stage::Ask => view! {
            <div class="stack">
                {head(guide, heading)}
                <form on:submit=send>
                    <p class="lead">{t(lead)}</p>
                    {field("guide-user", k!(username), user).auto("username").required().view()}
                    {field("guide-pass", k!(password), pass).password().auto("current-password").required().view()}
                    {move || need_code.get().then(|| step_code(guide, "guide-code", false))}
                    {job.error_line()}
                    <footer>{submit("btn primary wide", if setting_up { k!(setup.factor_start) } else { k!(go_on) }, job)}</footer>
                </form>
            </div>
        }
        .into_any(),
        Stage::Code(ticket) => view! {
            <div class="stack">{head(guide, heading)}{code_form(ticket, Some(k!(totp_title)), flow)}</div>
        }
        .into_any(),
        Stage::Scan(made) => scan(made, flow, Some(clock_block(guide).into_any())).into_any(),
    }
    }
}
