//! Seal, backup, restore and update.
use crate::api::{self, Verb};
use crate::forms::{dialog_end, field, problem};
use crate::i18n::{L, fill, tx};
use crate::icons::Icon;
use crate::pages::restore;
use crate::parts::{Part, on};
use crate::shares::{Counts, enter_back, shown};
use crate::shell::admin_only;
use crate::signin::after_step_up;
use crate::state::app;
use crate::ui::{
    Job, Load, blank, button, confirm, dialog, fetch, icon_text, notice, page_head, show, table,
    when,
};
use crate::util::{bytes, enc};
use crate::{browser, k, t};
use leptos::prelude::*;
use send_wrapper::SendWrapper;
use sv_types::admin::BackupInfo;
use sv_types::*;
use wasm_bindgen::JsCast;
use zeroize::Zeroize;

pub fn page() -> impl IntoView {
    view! {
        {page_head(k!(nav_system), k!(system_lead), ())}
        {admin_only(|| view! { <div class="system">{on(Part::Update).then(update)}{on(Part::Backup).then(backup)}{on(Part::Restore).then(restore)}{on(Part::Rekey).then(rekey)}{auto_unseal()}{seal()}</div> })}
    }
}

/// New recovery shares. The old ones stay valid until enough new ones were entered back.
fn rekey() -> impl IntoView {
    let open = RwSignal::new(false);
    view! {
        <section class="sheet">
            <h2>{t!(rekey)}</h2>
            <p class="lead">{t!(rekey_text)}</p>
            <footer>{icon_text("btn", Icon::Key, k!(rekey_open), move || open.set(true))}</footer>
        </section>
        {move || open.get().then(|| rekey_dialog(Callback::new(move |()| open.set(false))))}
    }
}

enum RekeyStep {
    Ask,
    Shown(Vec<String>),
    Back,
}

fn rekey_dialog(close: Callback<()>) -> impl IntoView {
    let step = RwSignal::new(RekeyStep::Ask);
    let counts = Counts::new();
    let job = Job::new();
    let state = RwSignal::new(None::<ShareCheck>);
    let wipe = move |next: RekeyStep| {
        step.try_update(|s| {
            if let RekeyStep::Shown(list) = s {
                list.zeroize();
            }
            *s = next;
        });
    };
    on_cleanup(move || wipe(RekeyStep::Ask));
    let send = move |e: leptos::ev::SubmitEvent| {
        e.prevent_default();
        let Some((shares, threshold)) = counts.get() else {
            return;
        };
        job.run(
            move || async move {
                api::post::<_, InitResult>("/rekey", &RekeyRequest { shares, threshold }).await
            },
            move |mut r| step.set(RekeyStep::Shown(std::mem::take(&mut r.shares))),
        );
    };
    let next = Callback::new(move |()| wipe(RekeyStep::Back));
    let done = Callback::new(move |()| {
        app().say(true, k!(rekey_done));
        close.run(());
    });
    dialog(
        k!(rekey_open),
        "wide",
        close,
        view! {
            <div class="stack">
                {notice("info", t!(rekey_old_valid))}
                {move || step.with(|s| match s {
                    RekeyStep::Ask => view! {
                        <form on:submit=send>{counts.fields()}{dialog_end(job, k!(rekey_send), close)}</form>
                    }.into_any(),
                    RekeyStep::Shown(list) => shown(list.clone(), next).into_any(),
                    RekeyStep::Back => enter_back("/rekey/confirm", state, done).into_any(),
                })}
            </div>
        },
    )
}

/// The TPM opens the vault after a restart, or the shares do. The owner decides, the others see it.
fn auto_unseal() -> impl IntoView {
    let asking = RwSignal::new(false);
    let job = Job::new();
    let state = Memo::new(move |_| {
        app().status.with(|s| {
            s.as_ref()
                .map_or((false, false), |s| (s.auto_unseal, s.auto_unseal_possible))
        })
    });
    let owner = app().has_role(&[SystemRole::Owner]);
    let act = Callback::new(move |()| {
        let on = !state.get_untracked().0;
        job.run(
            move || async move {
                api::send::<_, Status>(Verb::Put, "/settings/auto-unseal", &AutoUnsealChange { on })
                    .await
            },
            move |s| {
                asking.set(false);
                app().say(
                    true,
                    if s.auto_unseal {
                        k!(live.auto_is_on)
                    } else {
                        k!(live.auto_is_off)
                    },
                );
                app().learned(s);
            },
        );
    });
    view! {
        <section class="sheet">
            <h2>{t!(live.auto_head)}</h2>
            <p>{move || match state.get() {
                (true, _) => tx().live.auto_on,
                (false, true) => tx().live.auto_off,
                (false, false) => tx().live.auto_none,
            }}</p>
            {move || {
                let (on, possible) = state.get();
                let label = if on { k!(live.auto_stop) } else { k!(live.auto_start) };
                (owner && (on || possible)).then(|| view! {
                    <footer>{icon_text("btn", Icon::Key, label, move || asking.set(true))}</footer>
                })
            }}
        </section>
        {move || asking.get().then(|| {
            let on = state.get_untracked().0;
            let (title, text, yes) = if on {
                (k!(live.auto_stop), k!(live.auto_stop_ask), k!(live.auto_stop))
            } else {
                (k!(live.auto_start), k!(live.auto_start_ask), k!(live.auto_start))
            };
            confirm(title, text, yes, job, Callback::new(move |()| asking.set(false)), act)
        })}
    }
}

fn seal() -> impl IntoView {
    let asking = RwSignal::new(false);
    let job = Job::new();
    let act = Callback::new(move |()| {
        job.run(
            || async { api::post::<_, Status>("/seal", &()).await },
            move |s| {
                asking.set(false);
                app().me.set(None);
                app().learned(s);
            },
        );
    });
    let needed = move || {
        app()
            .status
            .with(|s| s.as_ref().map_or(0, |s| s.shares_needed))
            .to_string()
    };
    view! {
        <section class="sheet">
            <h2>{t!(seal)}</h2>
            <p>{move || fill(tx().seal_text, &[("n", &needed())])}</p>
            <footer>{icon_text("btn danger", Icon::Lock, k!(seal_now), move || asking.set(true))}</footer>
        </section>
        {move || asking.get().then(|| confirm(k!(seal_title), k!(seal_confirm), k!(seal_now), job,
            Callback::new(move |()| asking.set(false)), act))}
    }
}

/// The file of a backup is answered only after a fresh second factor, so it is asked for first.
fn download_button(href: String) -> impl IntoView {
    let href = StoredValue::new(href);
    button("btn small", k!(download), move || {
        after_step_up(Callback::new(move |()| {
            if !href.with_value(|h| browser::download(h)) {
                app().say(false, k!(err_other));
            }
        }));
    })
}

/// A file field with one button that sends the chosen file.
fn file_send(
    id: &'static str,
    (label, yes): (L, L),
    accept: &'static str,
    path: &'static str,
    ready: impl Fn() -> bool + Send + Sync + Copy + 'static,
    job: Job,
    done: impl Fn(serde_json::Value) + Send + Sync + Copy + 'static,
) -> impl IntoView {
    let file = RwSignal::new_local(None::<web_sys::File>);
    let picked = move |e: leptos::ev::Event| {
        let input = e
            .target()
            .and_then(|t| t.dyn_into::<web_sys::HtmlInputElement>().ok());
        file.set(input.and_then(|i| browser::chosen_file(&i)));
    };
    let send = move |_| {
        let Some(f) = file.get_untracked() else {
            return;
        };
        let f = SendWrapper::new(f);
        job.run(
            move || {
                let blob: web_sys::Blob = (*f).clone().into();
                async move { api::upload::<serde_json::Value>(Verb::Post, path, blob).await }
            },
            done,
        );
    };
    view! {
        <div class="field">
            <label for=id>{crate::i18n::t(label)}</label>
            <span class="file-line">
                <input id=id type="file" accept=accept on:change=picked />
                <button type="button" class="btn" disabled=move || job.busy.get() || !ready() || file.with(Option::is_none) on:click=send>
                    {move || if job.busy.get() { tx().working } else { yes(tx()) }}
                </button>
            </span>
        </div>
    }
}

fn update() -> impl IntoView {
    let now = fetch::<UpdateInfo>(|| "/update".into());
    let job = Job::new();
    view! {
        <section class="sheet">
            <h2>{t!(update)}</h2>
            <p class="lead">{t!(update_text)}</p>
            {show(now, |u: UpdateInfo| {
                let staged = u.staged_version.clone();
                view! {
                    <dl class="facts wide">
                        <dt>{t!(update_current)}</dt><dd>{u.current_version}" ("{u.current_slot}")"</dd>
                        {u.previous_version.map(|p| view! { <dt>{t!(update_previous)}</dt><dd>{p}</dd> })}
                    </dl>
                    {staged.map(|v| notice("info", move || fill(tx().update_staged, &[("v", &v)])))}
                }
            })}
            {file_send("up-file", (k!(update_file), k!(update_send)), ".svup", "/update", || true, job, move |_| {
                app().say(true, k!(update_ok));
                now.reload();
            })}
            {job.error_line()}
        </section>
    }
}

fn backup() -> impl IntoView {
    let list = fetch::<Vec<BackupInfo>>(|| "/backups".into());
    let sent = fetch::<sv_types::outside::OutsideView>(|| "/outside".into());
    let make = Job::new();
    let start = move || {
        make.run(
            || async { api::post::<_, BackupInfo>("/backup", &()).await },
            move |_| {
                app().say(true, k!(backup_ok));
                list.reload();
            },
        );
    };
    view! {
        <section class="sheet">
            <div class="section-head">
                <h2>{t!(backup)}</h2>
                <button type="button" class="btn primary" disabled=move || make.busy.get() on:click=move |_| start()>
                    {move || if make.busy.get() { tx().working } else { tx().backup_now }}
                </button>
            </div>
            <p class="lead">{t!(backup_text)}</p>
            {make.error_line()}
            {show(list, move |l: Vec<BackupInfo>| {
                if l.is_empty() {
                    return blank(Icon::Disk, k!(backups_none), k!(backups_none_text), ()).into_any();
                }
                let rows = l.into_iter().map(|b| {
                    let id = b.id.clone();
                    let copied = move || sent.data.with(|d| matches!(d, Load::Ready(o) if o.copies.iter().any(|c| c.id == id)));
                    view! {
                    <tr>
                        <td class="nowrap">{when(b.created_at)}</td>
                        <td class="opt2">{b.created_by}</td>
                        <td class="nowrap num">{bytes(b.bytes)}</td>
                        <td class="opt mono breaks">{b.sha256}</td>
                        <td class="nowrap">{download_button(format!("/api/v1/backups/{}/file", enc(&b.id)))}</td>
                        <td class="opt">{move || copied().then(|| crate::ui::tag("good", k!(out.sent)))}</td>
                    </tr>
                }.into_any()}).collect();
                let heads = vec![(k!(col_time), ""), (k!(col_who), "opt2"), (k!(col_size), "num"), (k!(sha256), "opt"), (k!(file), ""), (k!(out.outside), "opt")];
                table(k!(backup), heads, rows).into_any()
            })}
        </section>
    }
}

/// A backup over the vault in use. One that already waits for its shares is named, with the way to them and back.
fn restore() -> impl IntoView {
    let job = Job::new();
    let word = RwSignal::new(String::new());
    let sure = move || word.with(|w| w.trim() == tx().restore_word);
    let state = fetch::<RestoreState>(|| "/restore".into());
    let waiting = Memo::new(move |_| {
        state
            .data
            .with(|d| matches!(d, Load::Ready(s) if s.waiting))
    });
    let cancel = move || {
        job.run(
            || api::delete("/restore"),
            move |()| {
                app().say(true, k!(bak.stopped));
                state.reload();
            },
        );
    };
    view! {
        <section class="sheet">
            {move || if waiting.get() {
                view! {
                    <h2>{t!(restore_title)}</h2>
                    {notice("warn", t!(bak.waiting))}
                    <footer>
                        <a class="btn" href=restore::HREF>{t!(bak.enter)}</a>
                        {button("btn quiet-danger", k!(bak.cancel), cancel)}
                    </footer>
                }.into_any()
            } else {
                view! {
                    <details class="restore">
                        <summary>{t!(restore_title)}</summary>
                        {notice("warn", t!(restore_text))}
                        {field("restore-word", k!(restore_type), word).mono().required().view()}
                        {problem(move || (!word.with(String::is_empty) && !sure()).then_some(k!(restore_word_bad)))}
                        {file_send("restore-file", (k!(restore_file), k!(restore_send)), ".svbak", "/restore", sure, job, |_| {
                            browser::go(restore::HREF);
                        })}
                    </details>
                }.into_any()
            }}
            {restore::said(job, restore::owner_words)}
        </section>
    }
}
