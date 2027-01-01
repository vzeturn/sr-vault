//! The SFTP server of the customer, that gets the backups and the audit records (docs/outside-copies.md).
use crate::api::{self, Verb};
use crate::forms::{check, field, problem};
use crate::i18n::{Lang, fill, tx};
use crate::pages::settings::{form_then, s};
use crate::said::said;
use crate::state::app;
use crate::ui::{Job, code_block, fetch, notice, show, table, tag, when};
use crate::{k, t};
use leptos::prelude::*;
use sv_types::outside::{
    OutsideAddress, OutsideHostKey, OutsidePublicKey, OutsidePut, OutsideSettings, OutsideTest,
    OutsideView,
};

/// "step: why" of the server, each half in the words of the reader.
fn words(lang: Lang, text: &str) -> String {
    let say = |t: &str| said(lang, t).unwrap_or_else(|| t.to_owned());
    match text.split_once(": ") {
        Some((step, why)) => format!("{}: {}", say(step), say(why)),
        None => say(text),
    }
}

fn parse_port(text: &str) -> Option<u16> {
    text.trim().parse().ok().filter(|port| *port > 0)
}

pub fn card() -> impl IntoView {
    let now = fetch::<OutsideView>(|| "/outside".into());
    show(now, move |x: OutsideView| {
        view! {
            {settings(&x, Callback::new(move |()| now.reload()))}
            {state(x)}
        }
    })
}

fn settings(x: &OutsideView, saved: Callback<()>) -> impl IntoView + use<> {
    let old = &x.settings;
    let enabled = RwSignal::new(old.enabled);
    let by_key = RwSignal::new(old.by_key);
    let host = s(&old.host);
    let port = s(&if old.port == 0 { 22 } else { old.port }.to_string());
    let user = s(&old.user);
    let directory = s(&old.directory);
    let password = s("");
    let host_key = s(&old.host_key);
    let seen = RwSignal::new(None::<String>);
    let public = RwSignal::new(x.public_key.clone());
    let (asking, making, testing) = (Job::new(), Job::new(), Job::new());
    let tested = RwSignal::new(None::<OutsideTest>);

    let port_ok = move || port.with(|v| parse_port(v).is_some());
    let read = move || OutsidePut {
        settings: OutsideSettings {
            enabled: enabled.get_untracked(),
            host: host.with_untracked(|v| v.trim().to_owned()),
            port: port.with_untracked(|v| parse_port(v)).unwrap_or(22),
            user: user.with_untracked(|v| v.trim().to_owned()),
            directory: directory.with_untracked(|v| v.trim().to_owned()),
            by_key: by_key.get_untracked(),
            host_key: host_key.get_untracked(),
        },
        password: Some(password.get_untracked()).filter(|p| !p.is_empty()),
    };
    let ask = move |_| {
        seen.set(None);
        let at = OutsideAddress {
            host: host.with_untracked(|v| v.trim().to_owned()),
            port: port.with_untracked(|v| parse_port(v)).unwrap_or(22),
        };
        asking.run(
            move || {
                let at = at.clone();
                async move { api::post::<_, OutsideHostKey>("/outside/host-key", &at).await }
            },
            move |shown| seen.set(Some(shown.host_key)),
        );
    };
    let make = move |_| {
        making.run(
            || async { api::post::<_, OutsidePublicKey>("/outside/key", &()).await },
            move |made| public.set(Some(made.public_key)),
        );
    };
    let try_it = move |_| {
        tested.set(None);
        testing.run(
            || async { api::send::<_, OutsideTest>(Verb::Post, "/outside/test", &()).await },
            move |done| tested.set(Some(done)),
        );
    };
    let key_part = move || {
        view! {
            {move || public.get().map(|line| view! {
                <p class="hint">{t!(out.key_line)}</p>
                {code_block(Signal::derive(move || line.clone()), false)}
            })}
            <p><button type="button" class="btn small" disabled=move || making.busy.get() on:click=make>{t!(out.key_make)}</button></p>
            {making.error_line()}
        }
    };
    let password_part = move || {
        field("outside-password", k!(out.password), password)
            .password()
            .hint(k!(out.password_keep))
            .view()
    };
    view! {
        {form_then(
            k!(out.title),
            k!(out.lead),
            "/outside",
            false,
            port_ok,
            read,
            view! {
                {check("outside-enabled", k!(out.enabled), enabled, None)}
                <p class="hint">{t!(out.readable)}</p>
                {field("outside-host", k!(out.host), host).mono().view()}
                {field("outside-port", k!(out.port), port).number().required().view()}
                {problem(move || (!port_ok()).then_some(k!(out.port_bad)))}
                {field("outside-user", k!(out.user), user).mono().view()}
                {field("outside-directory", k!(out.directory), directory).mono().hint(k!(out.directory_hint)).view()}
                {check("outside-by-key", k!(out.by_key), by_key, None)}
                {move || if by_key.get() { key_part().into_any() } else { password_part().into_any() }}
                <h3>{t!(out.host_key)}</h3>
                <p class="mono breaks">{move || {
                    let pinned = host_key.get();
                    if pinned.is_empty() { tx().out.host_key_none.to_owned() } else { pinned }
                }}</p>
                <p><button type="button" class="btn small" disabled=move || asking.busy.get() on:click=ask>{t!(out.host_key_ask)}</button></p>
                {asking.error_line()}
                {move || seen.get().map(|fingerprint| {
                    let print = fingerprint.clone();
                    notice("warn", view! {
                        {t!(out.host_key_seen)}
                        <span class="mono breaks">" "{fingerprint}" "</span>
                        <button type="button" class="btn small" on:click=move |_| {
                            host_key.set(print.clone());
                            seen.set(None);
                        }>{t!(out.host_key_use)}</button>
                    })
                })}
            },
            saved,
        )}
        {app().is_owner().then(|| view! { <div class="sheet">
            <p class="hint">{t!(out.test_hint)}</p>
            <p><button type="button" class="btn" disabled=move || testing.busy.get() on:click=try_it>{t!(out.test)}</button></p>
            {testing.error_line()}
            {move || tested.get().map(|done| {
                let text = move || if !done.ok {
                    words(app().lang.get(), &done.message)
                } else if done.checked {
                    tx().out.test_good.to_owned()
                } else {
                    tx().out.test_size.to_owned()
                };
                notice(if done.ok { "good" } else { "bad" }, text)
            })}
        </div> })}
    }
}

/// What was sent, and what is wrong.
fn state(x: OutsideView) -> impl IntoView {
    let failing = (x.failures > 0).then(|| {
        let times = x.failures.to_string();
        let why = x.last_error.clone().unwrap_or_default();
        notice("bad", move || {
            let head = fill(tx().out.failing, &[("times", &times)]);
            format!("{head} {}", words(app().lang.get(), &why))
        })
    });
    let archived = x.archived.clone().map(|month| {
        view! { <p class="hint">{move || fill(tx().out.archived, &[("month", &month)])}</p> }
    });
    let rows: Vec<AnyView> = x
        .copies
        .iter()
        .rev()
        .map(|copy| {
            let (kind, label) = if copy.checked {
                ("good", k!(out.checked))
            } else {
                ("warn", k!(out.sized))
            };
            view! {
                <tr>
                    <td class="mono breaks">{copy.id.clone()}</td>
                    <td class="nowrap">{when(copy.at)}</td>
                    <td>{tag(kind, label)}</td>
                </tr>
            }
            .into_any()
        })
        .collect();
    let heads = vec![
        (k!(out.name), ""),
        (k!(col_time), ""),
        (k!(out.outside), ""),
    ];
    view! {
        {failing}
        <section>
            <h2>{t!(out.copies)}</h2>
            {archived}
            {if rows.is_empty() {
                view! { <p class="hint">{t!(out.copies_none)}</p> }.into_any()
            } else {
                table(k!(out.copies), heads, rows).into_any()
            }}
        </section>
    }
}
