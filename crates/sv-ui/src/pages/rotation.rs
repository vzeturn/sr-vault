//! Every secret with a rotation, and the systems the vault can change passwords on.
use crate::api::{self, Verb};
use crate::forms::{choice, dialog_end, field, problem, segmented};
use crate::i18n::t;
use crate::icons::Icon;
use crate::labels;
use crate::logic::host_ok;
use crate::route::Route;
use crate::state::app;
use crate::ui::{
    Job, ago, blank, confirm, dialog, fetch, icon_text, page_head, secret_name, show, table, tag,
    when,
};
use crate::util::{enc, lines};
use crate::{browser, k, t};
use leptos::prelude::*;
use std::sync::Arc;
use sv_types::*;

pub fn page() -> impl IntoView {
    let secrets = RwSignal::new(true);
    view! {
        {page_head(k!(nav_rotation), k!(rotation_lead),
            segmented(k!(nav_rotation), secrets, vec![(true, k!(nav_secrets)), (false, k!(targets))]))}
        {move || if secrets.get() { schedule().into_any() } else { targets().into_any() }}
    }
}

fn schedule() -> impl IntoView {
    let list = fetch::<Page<SecretMeta>>(|| "/secrets?rotating=true&limit=200".into());
    show(list, |p: Page<SecretMeta>| {
        let mut items: Vec<(SecretMeta, RotationSummary)> = p
            .items
            .into_iter()
            .filter_map(|s| s.rotation.clone().map(|r| (s, r)))
            .collect();
        if items.is_empty() {
            return blank(
                Icon::Rotate,
                k!(rotations_none),
                k!(rotations_none_text),
                (),
            )
            .into_any();
        }
        // Failed ones first, then by the next run.
        items.sort_by_key(|(_, r)| {
            (
                r.state != RotationState::Failed,
                r.next_run.unwrap_or(i64::MAX),
            )
        });
        let rows = items
            .into_iter()
            .map(|(s, r)| {
                let href = Route::Secrets { folder: String::new(), id: Some(s.id.clone()) }.href();
                let to = href.clone();
                view! {
                    <tr class="opens" on:click=move |_| browser::go(&to)>
                        <td><a href=href>{secret_name(&s.name)}</a>
                            {r.last_error.clone().map(|e| view! { <p class="row-error">{e}</p> })}</td>
                        <td class="opt2">{t(labels::driver(r.driver))}</td>
                        <td>{tag(labels::rotation_tone(r.state), labels::rotation(r.state))}</td>
                        <td class="opt nowrap">{ago(r.last_success)}</td>
                        <td class="nowrap">{r.next_run.map(when)}</td>
                    </tr>
                }
                .into_any()
            })
            .collect();
        let heads = vec![
            (k!(col_name), ""),
            (k!(col_system), "opt2"),
            (k!(col_state), ""),
            (k!(last_success), "opt"),
            (k!(next_run), ""),
        ];
        table(k!(nav_rotation), heads, rows).into_any()
    })
}

fn targets() -> impl IntoView {
    let list = fetch::<Page<RotationTarget>>(|| "/rotation-targets".into());
    let editing = RwSignal::new(None::<Option<RotationTarget>>);
    let close = Callback::new(move |()| editing.set(None));
    let done = Callback::new(move |()| {
        editing.set(None);
        list.reload();
    });
    view! {
        <div class="section-head">
            <p class="hint">{t!(targets_text)}</p>
            {move || app().is_admin().then(|| icon_text("btn primary", Icon::Plus, k!(target_add), move || editing.set(Some(None))))}
        </div>
        {show(list, move |p: Page<RotationTarget>| {
            if p.items.is_empty() {
                return blank(Icon::Server, k!(targets_none), k!(targets_none_text), ()).into_any();
            }
            let rows = p.items.into_iter().map(|x| {
                let edit = x.clone();
                view! {
                    <tr>
                        <td><button type="button" class="link strong" on:click=move |_| editing.set(Some(Some(edit.clone())))>{x.name}</button></td>
                        <td>{t(labels::driver(x.driver))}</td>
                        <td class="mono">{format!("{}:{}", x.host, x.port)}</td>
                    </tr>
                }.into_any()
            }).collect();
            table(k!(targets), vec![(k!(col_name), ""), (k!(col_system), ""), (k!(host), "")], rows).into_any()
        })}
        {move || editing.get().map(|x| target_editor(x, close, done))}
    }
}

fn usual_port(d: RotationDriver) -> &'static str {
    match d {
        RotationDriver::Mssql => "1433",
        RotationDriver::Postgres => "5432",
        RotationDriver::Mysql => "3306",
        RotationDriver::ActiveDirectory => "636",
        RotationDriver::Linux => "22",
        RotationDriver::Webhook => "443",
    }
}

fn target_editor(
    old: Option<RotationTarget>,
    close: Callback<()>,
    done: Callback<()>,
) -> impl IntoView {
    let is_new = old.is_none();
    let id = StoredValue::new(old.as_ref().map(|x| x.id.clone()));
    let name = RwSignal::new(old.as_ref().map(|x| x.name.clone()).unwrap_or_default());
    let host = RwSignal::new(old.as_ref().map(|x| x.host.clone()).unwrap_or_default());
    let driver = RwSignal::new(old.as_ref().map_or(RotationDriver::Mssql, |x| x.driver));
    let port = RwSignal::new(old.as_ref().map_or_else(
        || usual_port(RotationDriver::Mssql).into(),
        |x| x.port.to_string(),
    ));
    let options = RwSignal::new(
        old.as_ref()
            .map(|x| {
                x.options
                    .iter()
                    .map(|(k, v)| format!("{k}={v}"))
                    .collect::<Vec<_>>()
                    .join("\n")
            })
            .unwrap_or_default(),
    );
    let admin = RwSignal::new(
        old.as_ref()
            .and_then(|x| x.admin_secret_id.clone())
            .unwrap_or_default(),
    );
    let secrets = fetch::<Page<SecretMeta>>(|| "/secrets?limit=200".into());
    let (job, gone, removing) = (Job::new(), Job::new(), RwSignal::new(false));
    Effect::new(move |before: Option<RotationDriver>| {
        let d = driver.get();
        if before.is_some_and(|b| b != d && port.with_untracked(|p| p == usual_port(b))) {
            port.set(usual_port(d).into());
        }
        d
    });
    let host_good =
        move || host.with(|h| host_ok(h.trim()) || h.trim().parse::<std::net::IpAddr>().is_ok());
    let port_good = move || port.with(|p| p.parse::<u16>().is_ok_and(|p| p > 0));
    let path = move || {
        id.get_value()
            .map(|i| format!("/rotation-targets/{}", enc(&i)))
    };
    let tried = RwSignal::new(false);
    let send = move |e: leptos::ev::SubmitEvent| {
        e.prevent_default();
        tried.set(true);
        if !(host_good() && port_good()) {
            return;
        }
        let secret = admin.get_untracked();
        let pairs = lines(&options.get_untracked());
        let body = Arc::new(RotationTargetInput {
            name: name.get_untracked().trim().to_owned(),
            driver: driver.get_untracked(),
            host: host.get_untracked().trim().to_owned(),
            port: port.get_untracked().parse().unwrap_or(0),
            options: pairs
                .iter()
                .filter_map(|l| l.split_once('='))
                .map(|(k, v)| (k.trim().into(), v.trim().into()))
                .collect(),
            admin_secret_id: (!secret.is_empty()).then_some(secret),
        });
        job.run(
            move || {
                let (body, path) = (body.clone(), path());
                async move {
                    match path {
                        Some(p) => api::send::<_, RotationTarget>(Verb::Put, &p, &*body).await,
                        None => api::post("/rotation-targets", &*body).await,
                    }
                }
            },
            move |_| {
                app().say(true, k!(saved));
                done.run(());
            },
        );
    };
    let remove = Callback::new(move |()| {
        gone.run(
            move || async move { api::delete(&path().unwrap_or_default()).await },
            move |()| {
                app().say(true, k!(removed));
                done.run(());
            },
        );
    });
    view! {
        {dialog(if is_new { k!(target_add) } else { k!(target_edit) }, "", close, view! {
            <form on:submit=send>
                {field("t-name", k!(col_name), name).required().focus().view()}
                {choice("t-driver", k!(col_system), driver, labels::options(labels::driver))}
                <div class="row">
                    {field("t-host", k!(host), host).mono().required().view()}
                    {field("t-port", k!(port), port).number().required().view()}
                </div>
                {problem(move || (tried.get() && !(host_good() && port_good())).then_some(k!(host_bad)))}
                <div class="field">
                    <label for="t-admin">{t!(target_admin)}</label>
                    <select id="t-admin" aria-describedby="t-admin-hint" on:change=move |e| admin.set(event_target_value(&e))>
                        <option value="">{t!(target_admin_none)}</option>
                        {move || secrets.ready().map(|p| p.items).unwrap_or_default().into_iter().map(|s| {
                            let here = admin.with_untracked(|a| *a == s.id);
                            view! { <option value=s.id selected=here>{s.name}</option> }
                        }).collect_view()}
                    </select>
                    <p class="hint" id="t-admin-hint">{t!(target_admin_hint)}</p>
                </div>
                {field("t-options", k!(target_options), options).area(3).mono().hint(k!(target_options_hint)).view()}
                {(!is_new).then(|| view! {
                    <div class="more">{icon_text("btn quiet-danger", Icon::Trash, k!(remove), move || removing.set(true))}</div>
                })}
                {dialog_end(job, k!(save), close)}
            </form>
        })}
        {move || removing.get().then(|| confirm(k!(target_remove_title), k!(target_remove_text), k!(remove), gone,
            Callback::new(move |()| removing.set(false)), remove))}
    }
}
