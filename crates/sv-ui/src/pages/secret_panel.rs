//! One secret: values, facts, versions, rotation.
use crate::api::{self, Verb};
use crate::forms::segmented;
use crate::i18n::{fill, t, tx};
use crate::icons::Icon;
use crate::labels;
use crate::live::{Place, refresh, watching};
use crate::logic::{Watch, asked_and_not_ended, change_now, rotation_reason};
use crate::pages::{
    changes, readers, reveal, rotation_edit, secret_delete, secret_edit, secret_rules,
    secret_versions, secret_who, use_in_code,
};
use crate::parts::{Part, on};
use crate::route::Route;
use crate::state::{app, may};
use crate::ui::{
    Fetch, Job, ago, fetch, icon_button, icon_text, notice, secret_name, show, tag, when,
};
use crate::{browser, k, t};
use leptos::prelude::*;
use sv_types::*;

/// The parts of the panel, in the order of the buttons.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Details,
    Versions,
    Code,
    Rules,
    Who,
}

pub fn panel(id: String, folder: String, changed: Callback<()>) -> impl IntoView {
    let path = format!("/secrets/{}", crate::util::enc(&id));
    let base = StoredValue::new(path.clone());
    let one = fetch::<SecretMeta>(move || path.clone());
    // Versions and history are kept here, so a change of the secret builds the content again with them in place.
    let versions = fetch::<Vec<VersionInfo>>(move || format!("{}/versions", base.get_value()));
    let has_history = Memo::new(move |_| {
        on(Part::Rotation) && one.ready().is_some_and(|m| may(&m, Capability::Rotate))
    });
    let log = fetch::<RotationView>(move || {
        if has_history.get() {
            format!("{}/rotation", base.get_value())
        } else {
            String::new()
        }
    });
    let at = RwSignal::new(Tab::Details);
    let back = Route::Secrets { folder, id: None }.href();
    let close = Callback::new(move |()| browser::go(&back));
    let updated = Callback::new(move |()| {
        one.reload();
        versions.reload();
        log.reload();
        changed.run(());
    });
    let running = Memo::new(move |_| {
        one.ready()
            .and_then(|m| m.rotation)
            .is_some_and(|r| busy(r.state))
            || log.ready().is_some_and(|v| asked_and_not_ended(&v.history))
    });
    watching(running, Place::Panel, move |step| {
        let at = base.get_value();
        refresh(one, at.clone(), Place::Panel, move || changed.run(()));
        refresh(versions, format!("{at}/versions"), Place::Panel, || {});
        if has_history.get_untracked() {
            refresh(log, format!("{at}/rotation"), Place::Panel, || {});
        }
        // The row in the list on the left, once more when the run is over.
        if step == Watch::Last {
            changed.run(());
        }
    });
    let before = StoredValue::new_local(browser::focused());
    Effect::new(move |_| request_animation_frame(|| browser::focus_id("panel")));
    on_cleanup(move || {
        if let Some(Some(e)) = before.try_get_value()
            && e.is_connected()
            && e.focus().is_err()
        {
            leptos::logging::warn!("focus could not return");
        }
    });
    let key = move |e: leptos::ev::KeyboardEvent| {
        // An open dialog has its own Escape.
        let in_dialog =
            browser::focused().is_some_and(|f| matches!(f.closest("dialog"), Ok(Some(_))));
        if e.key() == "Escape" && !in_dialog {
            close.run(());
        }
    };
    view! {
        <aside id="panel" class="panel" tabindex="-1" aria-label=t!(secret_details) on:keydown=key>
            <div class="panel-close">{icon_button(Icon::Close, k!(close), move || close.run(()))}</div>
            {show(one, move |m| details(m, close, updated, at, versions, log))}
        </aside>
    }
}

fn details(
    m: SecretMeta,
    close: Callback<()>,
    updated: Callback<()>,
    at: RwSignal<Tab>,
    versions: Fetch<Vec<VersionInfo>>,
    log: Fetch<RotationView>,
) -> impl IntoView {
    let editing = RwSignal::new(false);
    let removing = RwSignal::new(false);
    let rotating = RwSignal::new(false);
    let job = Job::new();
    let meta = StoredValue::new(m.clone());
    let path = StoredValue::new(format!("/secrets/{}", crate::util::enc(&m.id)));
    let write = may(&m, Capability::Write);
    let mut tabs = vec![
        (Tab::Details, k!(code.tab_details)),
        (Tab::Versions, k!(versions)),
    ];
    if on(Part::Samples) && m.deleted_at.is_none() {
        tabs.push((Tab::Code, k!(code.title)));
    }
    let manage = may(&m, Capability::Manage);
    if manage && m.deleted_at.is_none() {
        tabs.push((Tab::Rules, k!(rules.tab)));
    }
    if manage || app().has_role(&[SystemRole::Auditor]) {
        tabs.push((Tab::Who, k!(rules.who_tab)));
    }
    // The panel of another secret may not have the part that was open.
    if !tabs.iter().any(|(t, _)| *t == at.get_untracked()) {
        at.set(Tab::Details);
    }
    let restore = move || {
        job.run(
            move || async move {
                api::post::<_, SecretMeta>(&format!("{}/restore", path.get_value()), &()).await
            },
            move |_| {
                app().say(true, k!(restored));
                updated.run(());
            },
        );
    };
    view! {
        <header class="panel-head">
            <h2>{secret_name(&m.name)}</h2>
            <p class="tags">
                {tag(labels::sensitivity_tone(m.sensitivity), labels::sensitivity(m.sensitivity))}
                {tag("plain", labels::kind(m.kind))}
                {m.require_approval.then(|| tag("gold", k!(needs_approval)))}
            </p>
            {(!m.description.is_empty()).then(|| view! { <p>{m.description.clone()}</p> })}
        </header>
        {m.deleted_at.is_none().then(|| changes::waiting_for(&m.id))}
        {m.deleted_at.map(|_| view! {
            {notice("warn", t!(secret_is_removed))}
            {icon_text("btn", Icon::Rotate, k!(restore), restore)}
        })}
        {segmented(k!(code.tab_what), at, tabs)}
        {move || (at.get() == Tab::Code).then(|| meta.with_value(|m| view! { {use_in_code::section(m)} {readers::section(m)} }))}
        {move || (at.get() == Tab::Versions).then(|| meta.with_value(|m| secret_versions::section(m, versions, updated)))}
        {move || (at.get() == Tab::Rules).then(|| meta.with_value(|m| secret_rules::section(&m.id, updated)))}
        {move || (at.get() == Tab::Who).then(|| meta.with_value(|m| secret_who::section(&m.id)))}
        <div class="panel-part" hidden=move || at.get() != Tab::Details>
        {m.deleted_at.is_none().then(|| view! { <section><h3>{t!(values)}</h3>{reveal::fields(&m)}</section> })}
        <section>
            <h3>{t!(facts)}</h3>
            <dl class="facts">
                <dt>{t!(col_changed)}</dt><dd>{when(m.updated_at)}</dd>
                <dt>{t!(col_created)}</dt><dd>{when(m.created_at)}</dd>
                <dt>{t!(expires)}</dt><dd>{match m.expires_at { Some(e) => when(e).into_any(), None => t!(no_expiry).into_any() }}</dd>
                {m.tags.iter().map(|(k, v)| view! { <dt>{k.clone()}</dt><dd>{v.clone()}</dd> }).collect_view()}
            </dl>
        </section>
        {on(Part::Rotation).then(|| rotation(&m, rotating, updated, log))}
        {job.error_line()}
        {(write && m.deleted_at.is_none()).then(|| view! {
            <footer class="panel-end">
                {icon_text("btn", Icon::Edit, k!(edit), move || editing.set(true))}
                {icon_text("btn quiet-danger", Icon::Trash, k!(remove), move || removing.set(true))}
            </footer>
        })}
        </div>
        {move || editing.get().then(|| secret_edit::editor(Some(meta.get_value()), String::new(),
            Callback::new(move |()| editing.set(false)),
            Callback::new(move |_| { editing.set(false); updated.run(()); })))}
        {move || removing.get().then(|| secret_delete::dialog_for(path.get_value(),
            meta.with_value(|m| m.revision),
            Callback::new(move |()| removing.set(false)),
            Callback::new(move |()| { removing.set(false); updated.run(()); close.run(()); })))}
        {move || (on(Part::Rotation) && rotating.get()).then(|| rotation_edit::dialog_for(meta.get_value(),
            Callback::new(move |()| rotating.set(false)), updated))}
    }
}

fn rotation(
    m: &SecretMeta,
    open: RwSignal<bool>,
    updated: Callback<()>,
    log: Fetch<RotationView>,
) -> impl IntoView + use<> {
    let rotate = may(m, Capability::Rotate);
    let state = m.rotation.clone();
    let running = state.as_ref().is_some_and(|r| busy(r.state));
    // "Change now" beside the schedule. After a failure the block with "try again" below has this place.
    let idle = state.as_ref().is_some_and(|r| change_now(r.state));
    let path = format!("/secrets/{}", crate::util::enc(&m.id));
    let base = StoredValue::new(path.clone());
    let job = Job::new();
    let change = move || {
        rotation_edit::start(job, base, move || {
            app().say(true, k!(rotation_started));
            updated.run(());
        });
    };
    view! {
        <section>
            <div class="section-head">
                <h3>{t!(nav_rotation)}</h3>
                {rotate.then(|| view! {
                    <div class="section-tools">
                        {idle.then(|| view! {
                            <button type="button" class="btn small" disabled=move || job.busy.get() on:click=move |_| change()>{t!(rotate_now)}</button>
                        })}
                        {icon_text("btn small", Icon::Rotate, k!(rotation_open), move || open.set(true))}
                    </div>
                })}
            </div>
            {match state {
                None => view! { <p class="quiet">{t!(rot.is_off)}". "{t!(rotation_none)}</p> }.into_any(),
                Some(r) => view! {
                    <dl class="facts">
                        <dt>{t!(col_state)}</dt><dd>{tag(labels::rotation_tone(r.state), labels::rotation(r.state))}</dd>
                        <dt>{t!(last_success)}</dt><dd>{ago(r.last_success)}</dd>
                        <dt>{t!(next_run)}</dt><dd>{r.next_run.map(when)}</dd>
                        {r.rules.map(|rules| view! { <dt>{t!(plan.row)}</dt><dd>{move || match (&rules.expression, rules.days) {
                            (Some(e), _) => e.clone(),
                            (None, days) => fill(tx().plan.row_days, &[("n", &days.unwrap_or(0).to_string())]),
                        }}</dd> })}
                    </dl>
                    {r.paused.then(|| notice("warn", t!(plan.paused)))}
                    {r.last_error.map(|e| notice("bad", t(rotation_reason(&e))))}
                }.into_any(),
            }}
            {running.then(|| view! {
                <p role="status">{t!(rot.running)}</p>
                {icon_text("btn small", Icon::Rotate, k!(rot.refresh), move || updated.run(()))}
            })}
            {job.error_line()}
            {rotate.then(|| history(path, updated, log))}
        </section>
    }
}

/// The last run if it failed, and what the audit log says about the rotation of this secret.
fn history(base: String, updated: Callback<()>, log: Fetch<RotationView>) -> impl IntoView {
    show(log, move |v: RotationView| {
        view! {
            {rotation_edit::failed(base.clone(), &v, updated)}
            <h4>{t!(rot.history)}</h4>
            {v.history.is_empty().then(|| view! { <p class="quiet">{t!(rot.history_none)}</p> })}
            <ol class="versions">
                {v.history.into_iter().map(|e| {
                    let name = crate::actions::words(&e.action);
                    view! {
                        <li>
                            <b>{match name { Some(l) => t(l).into_any(), None => e.action.into_any() }}</b>
                            <span>{when(e.time)}" "{move || labels::author(&e.by)}</span>
                            {tag(labels::outcome_tone(e.outcome), labels::outcome(e.outcome))}
                            {e.problem.map(|p| view! { <p class="row-error">{t(rotation_reason(&p))}</p> })}
                        </li>
                    }
                }).collect_view()}
            </ol>
        }
    })
}

/// The vault is in the middle of a change.
fn busy(s: RotationState) -> bool {
    matches!(
        s,
        RotationState::Pending | RotationState::Set | RotationState::Tested
    )
}

pub async fn save(
    id: Option<String>,
    body: std::sync::Arc<SecretInput>,
) -> Result<SecretMeta, api::Fail> {
    match id {
        Some(id) => {
            api::send(
                Verb::Put,
                &format!("/secrets/{}", crate::util::enc(&id)),
                &*body,
            )
            .await
        }
        None => api::post("/secrets", &*body).await,
    }
}
