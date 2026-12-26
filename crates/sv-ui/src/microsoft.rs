//! The page "/signin/microsoft": finishes a sign-in, and lets this browser check the way to Microsoft. It is the only page
//! that may connect to Microsoft, so everything that does so happens here (docs/adr/0001-oidc-existing-app-registration.md).
//! The ID token goes to the vault and nowhere else; no other token is read, kept or logged.
use crate::api::{self, Fail};
use crate::entra::{self, Arrival, Trouble};
use crate::forms::field;
use crate::gate::frame;
use crate::i18n::{L, fill, t, tx};
use crate::icons::{Icon, icon};
use crate::outside::{self, Gone};
use crate::pages::readiness::state_tag;
use crate::state::{Phase, app};
use crate::ui::{Job, button, fail_text, notice, skeleton, submit};
use crate::util::pc_now;
use crate::{browser, k, signin, t};
use leptos::prelude::*;
use leptos::task::spawn_local;
use sv_types::*;
use zeroize::{Zeroize, Zeroizing};

/// The time of the last report of the signing keys from this browser, and how long it is good for.
const REPORTED: &str = "ms-keys";
const DAY: i64 = 86_400_000;
/// Clock differences: worth a look, and too much for codes and tokens.
const CLOCK_WARN_MS: i64 = 5_000;
const CLOCK_BAD_MS: i64 = 30_000;

#[derive(Clone)]
enum Stage {
    Working,
    /// Ticket and the page to go to afterwards.
    Link(String, String),
    Failed(Why),
}
#[derive(Clone)]
enum Why {
    Microsoft(Trouble),
    Vault(Fail),
}
impl From<Fail> for Why {
    fn from(f: Fail) -> Self {
        Why::Vault(f)
    }
}
impl From<Trouble> for Why {
    fn from(t: Trouble) -> Self {
        Why::Microsoft(t)
    }
}
impl From<Gone> for Trouble {
    fn from(_: Gone) -> Self {
        Trouble::Unreachable
    }
}

pub fn page(arrival: Arrival) -> impl IntoView {
    let stage = RwSignal::new(Stage::Working);
    match arrival {
        Arrival::Check { back, quiet } => return check_page(back, quiet).into_any(),
        Arrival::Trouble(why) => stage.set(Stage::Failed(why.into())),
        Arrival::Code { code, state } => spawn_local(async move {
            let answer = finish(Zeroizing::new(code), Zeroizing::new(state)).await;
            proceed(answer, stage).await;
        }),
    }
    frame(
        view! { <h2>{t!(ms.side_title)}</h2><p>{t!(ms.side_text)}</p> },
        move || match stage.get() {
            Stage::Working => view! {
                <div class="stack" role="status"><h1>{t!(ms.finishing)}</h1><p class="lead">{t!(ms.finishing_text)}</p></div>
            }
            .into_any(),
            Stage::Link(ticket, back) => link(ticket, back, stage).into_any(),
            Stage::Failed(why) => failed(why).into_any(),
        },
    )
    .into_any()
}

/// Code to ID token at Microsoft, ID token to session at the vault.
async fn finish(code: Zeroizing<String>, state: Zeroizing<String>) -> Result<MicrosoftSignIn, Why> {
    let body = MicrosoftRedeemRequest {
        state: state.to_string(),
    };
    let how: MicrosoftRedeem = api::post("/auth/microsoft/redeem", &body).await?;
    if !entra::token_url_ok(&how.token_url) {
        return Err(Trouble::Other(None).into());
    }
    let form = entra::token_form(&how.client_id, &how.redirect_uri, &code, &how.code_verifier);
    let (status, answer) = outside::call(&how.token_url, Some(&form))
        .await
        .map_err(Trouble::from)?;
    let token = entra::id_token(status, &answer)?;
    let body = MicrosoftFinish {
        state: state.to_string(),
        id_token: token.to_string(),
    };
    Ok(api::post("/auth/microsoft/finish", &body).await?)
}

async fn proceed(answer: Result<MicrosoftSignIn, Why>, stage: RwSignal<Stage>) {
    match answer {
        Ok(a) => {
            if let Some(ticket) = a.link_ticket.clone() {
                stage.set(Stage::Link(ticket, a.return_to.clone()));
            } else if let Some(me) = a.me.clone() {
                app().set_me(me);
                // This page may talk to Microsoft anyway, so the daily report costs an administrator nothing.
                if keys_are_due() {
                    let _ = report_keys().await;
                }
                browser::load(&a.return_to);
            } else {
                stage.set(Stage::Failed(Fail::new("bad_answer").into()));
            }
        }
        Err(why) => stage.set(Stage::Failed(why)),
    }
}

/// The first time only: the password of the directory account shows whose rights these are.
fn link(ticket: String, back: String, stage: RwSignal<Stage>) -> impl IntoView {
    let (user, pass) = (RwSignal::new(String::new()), RwSignal::new(String::new()));
    let job = Job::new();
    on_cleanup(move || {
        pass.try_update(|p| p.zeroize());
    });
    let send = move |e: leptos::ev::SubmitEvent| {
        e.prevent_default();
        let (ticket, back) = (ticket.clone(), back.clone());
        job.run(
            move || {
                let body = MicrosoftLinkRequest {
                    ticket: ticket.clone(),
                    username: user.get_untracked().trim().to_owned(),
                    password: pass.get_untracked(),
                };
                async move { api::post::<_, MicrosoftSignIn>("/auth/microsoft/link", &body).await }
            },
            move |mut a: MicrosoftSignIn| {
                pass.update(|p| p.zeroize());
                if !entra::own_page(&a.return_to) {
                    a.return_to = back.clone();
                }
                spawn_local(proceed(Ok(a), stage));
            },
        );
    };
    view! {
        <form on:submit=send>
            <h1>{t!(ms.link_title)}</h1>
            <p class="lead">{t!(ms.link_text)}</p>
            {field("user", k!(domain_user), user).auto("username").required().focus().view()}
            {field("pass", k!(password), pass).password().auto("current-password").required().view()}
            {job.error_line()}
            <footer>{submit("btn primary wide", k!(ms.link_send), job)}</footer>
            <p class="quiet"><button type="button" class="link" on:click=|_| browser::load("/signin?manual=1")>{t!(ms.other_way)}</button></p>
        </form>
    }
}

fn trouble_text(why: Trouble) -> L {
    match why {
        Trouble::Consent => k!(ms.not_consent),
        Trouble::Assignment => k!(ms.not_assigned),
        Trouble::Address => k!(ms.not_address),
        Trouble::NoSuchApp => k!(ms.not_app),
        Trouble::NoSuchTenant => k!(ms.not_tenant),
        Trouble::TooLate => k!(ms.not_in_time),
        Trouble::Cancelled => k!(ms.not_wanted),
        Trouble::Unreachable => k!(ms.not_reached),
        Trouble::Empty => k!(ms.not_started),
        Trouble::Other(_) => k!(ms.not_known),
    }
}

fn failed(why: Why) -> impl IntoView {
    let empty = matches!(why, Why::Microsoft(Trouble::Empty));
    let number = match why {
        Why::Microsoft(Trouble::Other(n)) => n,
        _ => None,
    };
    let text = match why {
        Why::Microsoft(m) => t(trouble_text(m)).into_any(),
        Why::Vault(f) => fail_text(f).into_any(),
    };
    view! {
        <div class="stack">
            <h1>{t!(ms.failed_title)}</h1>
            {notice("bad", text)}
            {number.map(|n| view! { <p class="hint">{move || fill(tx().ms.number, &[("n", &n.to_string())])}</p> })}
            {(!empty).then(|| button("btn primary wide", k!(ms.retry), || {
                browser::leave_for_start(&signin::provider_start(true, "/"));
            }))}
            {button("btn wide", k!(ms.other_way), || browser::load("/signin?manual=1"))}
        </div>
    }
}

fn keys_are_due() -> bool {
    let last: Option<i64> = browser::stored(REPORTED).and_then(|t| t.parse().ok());
    app().is_admin_now() && last.is_none_or(|t| !(0..DAY).contains(&(pc_now() - t)))
}

/// After a sign-in without Microsoft: once a day the browser of an administrator passes through the page that may read the
/// keys, and comes back to where it was. Without this, nobody would report a new key when Microsoft changes it.
pub fn keys_now_and_then() {
    if !crate::parts::on(crate::parts::Part::Microsoft) || !keys_are_due() {
        return;
    }
    spawn_local(async move {
        if api::get::<AuthMethods>("/auth/methods")
            .await
            .is_ok_and(|m| m.microsoft)
        {
            let here = browser::hash();
            let page = here.trim_start_matches('#');
            let back = if entra::own_page(page) { page } else { "/" };
            browser::load(&entra::check_address(back, true));
        }
    });
}
/// What one check found: the state, the sentence and its number.
#[derive(Clone)]
struct Found {
    code: &'static str,
    name: L,
    state: CheckState,
    text: L,
    n: Option<i64>,
    measured: Option<i64>,
}
impl Found {
    fn new(code: &'static str, name: L, state: CheckState, text: L) -> Self {
        Found {
            code,
            name,
            state,
            text,
            n: None,
            measured: None,
        }
    }
}

/// Reads the keys and hands them to the vault. The number of keys, or why there are none.
async fn report_keys() -> Result<usize, Gone> {
    // Written first: a report that hangs or fails must not come back at every page.
    browser::store(REPORTED, &pc_now().to_string());
    let Ok(s) = api::get::<MicrosoftSettings>("/settings/microsoft").await else {
        return Err(Gone::Forbidden);
    };
    send_keys(&s).await
}
async fn send_keys(s: &MicrosoftSettings) -> Result<usize, Gone> {
    if !(entra::guid_ok(&s.tenant_id) && entra::guid_ok(&s.client_id)) {
        return Err(Gone::Forbidden);
    }
    let (status, body) = outside::call(&entra::keys_url(&s.tenant_id, &s.client_id), None).await?;
    let keys = (status == 200)
        .then(|| entra::read_keys(&body))
        .flatten()
        .ok_or(Gone::Unreachable)?;
    let n = keys.len();
    let sent: Result<serde_json::Value, Fail> =
        api::post("/auth/microsoft/keys", &MicrosoftKeyReport { keys }).await;
    sent.map(|_| n).map_err(|_| Gone::Unreachable)
}

async fn look(found: RwSignal<Vec<Found>>) -> Result<(), Fail> {
    use CheckState::{Failed, NotTested, Ok as Good, Warning};
    let add = |f: Found| {
        found.try_update(|l| l.push(f));
    };
    // Clock: the middle of the call is taken as the moment the vault looked at its clock.
    let before = pc_now();
    let clock = match api::get::<Status>("/status").await {
        Ok(s) => {
            let apart = before + (pc_now() - before) / 2 - s.time;
            let (state, text) = match apart.abs() {
                0..=CLOCK_WARN_MS => (Good, k!(ms.c_clock_ok)),
                ..=CLOCK_BAD_MS => (Warning, k!(ms.c_clock_ok)),
                _ => (Failed, k!(ms.c_clock_bad)),
            };
            Found {
                n: Some(apart.abs() / 1000),
                measured: Some(apart),
                ..Found::new("ms_clock", k!(ms.c_clock), state, text)
            }
        }
        Err(_) => Found::new("ms_clock", k!(ms.c_clock), NotTested, k!(ms.c_no_clock)),
    };
    add(clock);

    let page = outside::call(&entra::config_url(None), None).await;
    let reached = page.is_ok();
    let (state, text) = match page {
        Ok(_) => (Good, k!(ms.c_page_ok)),
        Err(Gone::Forbidden) => (NotTested, k!(ms.c_blocked)),
        Err(Gone::Unreachable) => (Failed, k!(ms.c_page_bad)),
    };
    add(Found::new("ms_sign_in_page", k!(ms.c_page), state, text));

    let settings = api::get::<MicrosoftSettings>("/settings/microsoft").await?;
    let known = entra::guid_ok(&settings.tenant_id) && entra::guid_ok(&settings.client_id);
    let skipped = if reached {
        k!(ms.c_no_ids)
    } else {
        k!(ms.c_skipped)
    };
    let (state, text) = if reached && known {
        match outside::call(&entra::config_url(Some(&settings.tenant_id)), None).await {
            Ok((200, _)) => (Good, k!(ms.c_tenant_ok)),
            _ => (Failed, k!(ms.c_tenant_bad)),
        }
    } else {
        (NotTested, skipped)
    };
    add(Found::new("ms_tenant", k!(ms.c_tenant), state, text));

    let keys = if state == Good {
        browser::store(REPORTED, &pc_now().to_string());
        match send_keys(&settings).await {
            Ok(n) => Found {
                n: i64::try_from(n).ok(),
                measured: i64::try_from(n).ok(),
                ..Found::new("ms_keys", k!(ms.c_keys), Good, k!(ms.c_keys_ok))
            },
            Err(_) => Found::new("ms_keys", k!(ms.c_keys), Failed, k!(ms.c_keys_bad)),
        }
    } else {
        let why = if known { k!(ms.c_skipped) } else { skipped };
        Found::new("ms_keys", k!(ms.c_keys), NotTested, why)
    };
    add(keys);

    let results = found.with_untracked(|l| {
        l.iter()
            .map(|f| BrowserResult {
                code: f.code.into(),
                state: f.state,
                measured: f.measured,
            })
            .collect()
    });
    let _: serde_json::Value = api::post("/readiness/browser", &BrowserReport { results }).await?;
    Ok(())
}

fn check_page(back: String, quiet: bool) -> impl IntoView {
    let phase = Memo::new(|_| app().phase());
    move || match phase.get() {
        Phase::Open if quiet => {
            let back = back.clone();
            spawn_local(async move {
                let _ = report_keys().await;
                browser::load(&back);
            });
            crate::gate::starting().into_any()
        }
        Phase::Open => checks(back.clone()).into_any(),
        Phase::Starting => crate::gate::starting().into_any(),
        Phase::Unreachable => crate::gate::unreachable().into_any(),
        _ => {
            browser::load("/");
            crate::gate::starting().into_any()
        }
    }
}

fn checks(back: String) -> impl IntoView {
    let found = RwSignal::new(vec![]);
    let job = Job::new();
    let sent = RwSignal::new(false);
    let run = move || {
        found.set(vec![]);
        sent.set(false);
        job.run(move || look(found), move |()| sent.set(true));
    };
    run();
    view! {
        <main id="main" class="alone" tabindex="-1">
            <div class="gate-top">{crate::shell::preferences()}</div>
            <h1>{t!(ms.check_title)}</h1>
            <p class="lead">{t!(ms.check_lead)}</p>
            <ul class="results" aria-live="polite">
                {move || found.get().into_iter().map(|f| {
                    let n = f.n.map(|n| n.to_string()).unwrap_or_default();
                    view! {
                        <li class=crate::pages::readiness::state_class(f.state)>
                            {state_tag(f.state)}
                            <div><b>{t(f.name)}</b><p>{move || fill((f.text)(tx()), &[("n", &n)])}</p></div>
                        </li>
                    }
                }).collect_view()}
            </ul>
            {move || job.busy.get().then(|| view! { <p class="quiet" role="status">{t!(ms.check_running)}</p>{skeleton()} })}
            {move || sent.get().then(|| notice("good", t!(ms.check_saved)))}
            {move || job.err.get().map(|e| notice("bad", view! { {t!(ms.check_not_saved)}" "{fail_text(e)} }))}
            <footer class="actions">
                <button type="button" class="btn" disabled=move || job.busy.get() on:click=move |_| run()>
                    {icon(Icon::Rotate)}{t!(ms.check_again)}
                </button>
                <a class="btn primary" href=back>{t!(ms.check_back)}</a>
            </footer>
        </main>
    }
}
