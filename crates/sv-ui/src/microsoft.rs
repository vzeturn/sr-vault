//! The page "/signin/microsoft": finishes a sign-in, and lets this browser check the way to Microsoft. It is the only page
//! that may connect to Microsoft, so everything that does so happens here (docs/adr/0001-oidc-existing-app-registration.md).
//! The ID token goes to the vault and nowhere else; no other token is read, kept or logged.
use crate::api::{self, Fail};
use crate::entra::{self, Arrival, Reported, Trouble};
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
use serde::de::DeserializeOwned;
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
    /// The first time: which directory account is it?
    Link {
        ticket: String,
        back: String,
        name: Option<String>,
    },
    /// Microsoft named no proved second factor: the code of the vault's own app, and the page to go to.
    Second(NextFactor, String),
    /// The password was right. Both names, then the code; and the page to go to.
    Factor(MicrosoftLinkFactor, String),
    /// Signed in, but Microsoft counts only after an administrator has confirmed the link. Until when it waits.
    Waits(Option<i64>, String),
    /// The test sign-in passed, with this account.
    Tested(Option<String>),
    Failed(Why),
}
#[derive(Clone)]
enum Why {
    Microsoft(Trouble),
    Vault(Fail),
}

/// The two calls that end what was started at Microsoft.
#[derive(Clone, Copy)]
struct Calls {
    redeem: &'static str,
    finish: &'static str,
}
const SIGN_IN: Calls = Calls {
    redeem: "/auth/microsoft/redeem",
    finish: "/auth/microsoft/finish",
};
const TRIAL: Calls = Calls {
    redeem: "/settings/microsoft/test/redeem",
    finish: "/settings/microsoft/test/finish",
};
const SETTINGS: &str = "/settings/microsoft";
/// Note of this tab: the beginning of the state of a test sign-in. The way back is the same as that of a real sign-in.
const TEST: &str = "ms-test";

/// Goes to Microsoft for a test sign-in. False when the address is not one to go to.
pub fn go_to_test(url: &str) -> bool {
    let Some(mark) = entra::mark_of(url) else {
        return false;
    };
    browser::keep_once(TEST, &mark);
    browser::leave_for(url)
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
    let state = match &arrival {
        Arrival::Code { state, .. } => state.as_str(),
        Arrival::Trouble(_, said) => said.state.as_str(),
        Arrival::Check { .. } => "",
    };
    let trial = entra::mark(state).is_some_and(|m| browser::take_kept(TEST) == Some(m));
    match arrival {
        Arrival::Check { back, quiet } => return check_page(back, quiet).into_any(),
        Arrival::Trouble(why, said) => {
            stage.set(Stage::Failed(why.into()));
            spawn_local(async move {
                if !trial {
                    tell(SIGN_IN, said).await;
                } else if who_is_here().await.is_ok() {
                    tell(TRIAL, said).await;
                }
            });
        }
        Arrival::Code { code, state } => spawn_local(async move {
            let (code, state) = (Zeroizing::new(code), Zeroizing::new(state));
            let next = if trial {
                tried(code, state).await
            } else {
                signed_in(code, state).await
            };
            stage.set(next.unwrap_or_else(Stage::Failed));
        }),
    }
    frame(
        view! { <h2>{t!(ms.side_title)}</h2><p>{t!(ms.side_text)}</p> },
        move || match stage.get() {
            Stage::Working => {
                let (title, text) = if trial {
                    (k!(ms.testing), k!(ms.testing_text))
                } else {
                    (k!(ms.finishing), k!(ms.finishing_text))
                };
                view! { <div class="stack" role="status"><h1>{t(title)}</h1><p class="lead">{t(text)}</p></div> }.into_any()
            }
            Stage::Link { ticket, back, name } => link(ticket, back, name, stage).into_any(),
            Stage::Second(next, back) => second(next, back).into_any(),
            Stage::Factor(f, back) => factor(f, back, stage).into_any(),
            Stage::Waits(until, back) => waits(until, back).into_any(),
            Stage::Tested(account) => tested(account).into_any(),
            Stage::Failed(why) => failed(why, trial).into_any(),
        },
    )
    .into_any()
}

/// Reads the session of this browser: the page was loaded anew, and the calls of a test need it.
async fn who_is_here() -> Result<(), Fail> {
    let me: Me = api::get("/auth/me").await?;
    app().set_me(me);
    Ok(())
}

/// The audit of the vault gets to know why Microsoft said no, so that an administrator can help. The answer is a no as
/// well and changes nothing on this page.
async fn tell(calls: Calls, said: Reported) {
    if said.state.is_empty() {
        return;
    }
    let body = MicrosoftFinish {
        state: said.state,
        id_token: String::new(),
        error: Some(said.error),
        error_description: Some(said.description),
    };
    let _: Result<serde_json::Value, Fail> = api::post(calls.finish, &body).await;
}

/// Code to ID token at Microsoft, ID token to the vault.
async fn finish<T: DeserializeOwned>(
    calls: Calls,
    code: Zeroizing<String>,
    state: Zeroizing<String>,
) -> Result<T, Why> {
    let body = MicrosoftRedeemRequest {
        state: state.to_string(),
    };
    let how: MicrosoftRedeem = api::post(calls.redeem, &body).await?;
    if !entra::token_url_ok(&how.token_url) {
        return Err(Trouble::Other(None).into());
    }
    let form = entra::token_form(&how.client_id, &how.redirect_uri, &code, &how.code_verifier);
    let (status, answer) = outside::call(&how.token_url, Some(&form))
        .await
        .map_err(Trouble::from)?;
    let token = match entra::id_token(status, &answer) {
        Ok(token) => token,
        Err(why) => {
            tell(calls, entra::said_no(&state, &answer)).await;
            return Err(why.into());
        }
    };
    let body = MicrosoftFinish {
        state: state.to_string(),
        id_token: token.to_string(),
        error: None,
        error_description: None,
    };
    Ok(api::post(calls.finish, &body).await?)
}

async fn signed_in(code: Zeroizing<String>, state: Zeroizing<String>) -> Result<Stage, Why> {
    let a: MicrosoftSignIn = finish(SIGN_IN, code, state).await?;
    if let Some(ticket) = a.link_ticket.clone() {
        Ok(Stage::Link {
            ticket,
            back: a.return_to.clone(),
            name: a.microsoft_name.clone(),
        })
    } else if let Some(next) = a.factor.clone() {
        Ok(Stage::Second(next, a.return_to.clone()))
    } else if let Some(me) = a.me.clone() {
        enter(me, &a.return_to).await;
        Ok(Stage::Working)
    } else {
        Err(Fail::new("bad_answer").into())
    }
}

/// Nobody is signed in by a test, and the settings page reads its result from the vault.
async fn tried(code: Zeroizing<String>, state: Zeroizing<String>) -> Result<Stage, Why> {
    who_is_here().await?;
    let r: MicrosoftTestResult = finish(TRIAL, code, state).await?;
    if r.ok {
        Ok(Stage::Tested(r.account))
    } else {
        Err(Fail::new(r.code.as_deref().unwrap_or("oidc_other")).into())
    }
}

async fn enter(me: Me, back: &str) {
    app().set_me(me);
    // This page may talk to Microsoft anyway, so the daily report costs an administrator nothing.
    if keys_are_due() {
        let _ = report_keys().await;
    }
    browser::load(back);
}

fn second(next: NextFactor, back: String) -> impl IntoView {
    let flow = signin::Flow {
        done: Callback::new(move |s: SignedIn| {
            let back = back.clone();
            spawn_local(async move { enter(s.me.clone(), &back).await });
        }),
        back: Callback::new(|()| browser::load("/signin?manual=1")),
        back_label: k!(back_to_signin),
        send_label: k!(signin_send),
    };
    view! {
        <div class="stack">
            {if next.enrolled {
                signin::code_form(next.ticket.clone(), None, flow).into_any()
            } else {
                signin::enrol(next.ticket.clone(), flow).into_any()
            }}
            {signin::lost_help(signin::Kinds {
                directory: false,
                provider: Some("Microsoft".to_owned()),
            })}
        </div>
    }
}

/// The first time only: the password of the directory account shows whose rights these are.
fn link(
    ticket: String,
    back: String,
    name: Option<String>,
    stage: RwSignal<Stage>,
) -> impl IntoView {
    let (user, pass) = (RwSignal::new(String::new()), RwSignal::new(String::new()));
    let job = Job::new();
    on_cleanup(move || {
        pass.try_update(|p| p.zeroize());
    });
    let again = format!(
        "{}&account=ask",
        signin::provider_start(true, if entra::own_page(&back) { &back } else { "/" })
    );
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
                async move { api::post::<_, MicrosoftLinkFactor>("/auth/microsoft/link", &body).await }
            },
            move |f| {
                pass.update(|p| p.zeroize());
                stage.set(Stage::Factor(f, back.clone()));
            },
        );
    };
    view! {
        <form on:submit=send>
            <h1>{t!(ms.link_title)}</h1>
            <p class="lead">{t!(ms.link_text)}</p>
            {name.map(|n| view! { <p class="breaks">{move || fill(tx().ms.link_as, &[("name", &n)])}</p> })}
            {field("user", k!(domain_user), user).auto("username").required().focus().view()}
            {field("pass", k!(password), pass).password().auto("current-password").required().view()}
            {job.error_line()}
            <footer>{submit("btn primary wide", k!(go_on), job)}</footer>
            <p class="quiet"><button type="button" class="link" on:click=move |_| browser::leave_for_start(&again)>{t!(ms.link_other)}</button></p>
            <p class="quiet"><button type="button" class="link" on:click=|_| browser::load("/signin?manual=1")>{t!(ms.other_way)}</button></p>
        </form>
    }
}

/// Shows which two accounts become one before the code is typed, so that a wrong name is seen in time.
fn factor(f: MicrosoftLinkFactor, back: String, stage: RwSignal<Stage>) -> impl IntoView {
    let done = Callback::new(move |s: SignedIn| {
        let (me, back) = (s.me.clone(), back.clone());
        match &s.link {
            Some(l) if !l.made => {
                app().set_me(me);
                stage.set(Stage::Waits(l.waits_until, back));
            }
            _ => spawn_local(async move { enter(me, &back).await }),
        }
    });
    let flow = signin::Flow {
        done,
        back: Callback::new(|()| browser::load("/signin?manual=1")),
        back_label: k!(back_to_signin),
        send_label: k!(signin_send),
    };
    let ticket = f.ticket.clone();
    view! {
        <div class="stack">
            {f.enrolled.then(|| view! { <h1>{t!(ms.factor_title)}</h1> })}
            <dl class="facts">
                <dt>{t!(ms.l_microsoft)}</dt><dd>{f.microsoft.clone()}</dd>
                <dt>{t!(ms.l_directory)}</dt><dd>{f.directory.clone()}</dd>
            </dl>
            {f.needs_administrator.then(|| notice("warn", t!(ms.factor_admin)))}
            {if f.enrolled {
                signin::code_form(ticket, Some(k!(ms.factor_code)), flow).into_any()
            } else {
                signin::enrol(ticket, flow).into_any()
            }}
            {signin::lost_help(signin::Kinds {
                    directory: false,
                    provider: Some("Microsoft".to_owned()),
                })}
        </div>
    }
}

fn waits(until: Option<i64>, back: String) -> impl IntoView {
    view! {
        <div class="stack">
            <h1>{t!(ms.waits_title)}</h1>
            {notice("info", t!(ms.waits_text))}
            {until.map(|u| view! { <p>{t!(ms.waits_until)}" "<b>{crate::ui::when(u)}</b></p> })}
            {button("btn primary wide", k!(ms.waits_open), move || browser::load(&back))}
        </div>
    }
}

fn tested(account: Option<String>) -> impl IntoView {
    view! {
        <div class="stack">
            <h1>{t!(ms.tested_title)}</h1>
            {notice("good", t!(ms.tested_text))}
            {account.map(|a| view! { <dl class="facts"><dt>{t!(ms.l_microsoft)}</dt><dd>{a}</dd></dl> })}
            {button("btn primary wide", k!(ms.to_settings), || browser::load(SETTINGS))}
        </div>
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

fn failed(why: Why, trial: bool) -> impl IntoView {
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
            <h1>{t(if trial { k!(ms.test_failed) } else { k!(ms.failed_title) })}</h1>
            {notice("bad", text)}
            {number.map(|n| view! { <p class="hint">{move || fill(tx().ms.number, &[("n", &n.to_string())])}</p> })}
            {if trial {
                button("btn primary wide", k!(ms.to_settings), || browser::load(SETTINGS)).into_any()
            } else {
                view! {
                    {(!empty).then(|| button("btn primary wide", k!(ms.retry), || {
                        browser::leave_for_start(&signin::provider_start(true, "/"));
                    }))}
                    {button("btn wide", k!(ms.other_way), || browser::load("/signin?manual=1"))}
                }
                .into_any()
            }}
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
