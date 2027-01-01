//! Who may do what: grants on folders, system roles, and local accounts.
use crate::api::{self, Verb};
use crate::forms::{check, choice, dialog_end, field, many, problem, segmented};
use crate::i18n::{fill, t, tx};
use crate::icons::Icon;
use crate::labels;
use crate::pages::{accounts, people, reviews};
use crate::parts::{Part, on};
use crate::state::app;
use crate::ui::{
    Fetch, Job, blank, confirm, dialog, fetch, icon_text, page_head, show, table, tag, when,
};
use crate::util::enc;
use crate::{k, t};
use leptos::prelude::*;
use std::sync::Arc;
use sv_types::*;

pub fn page() -> impl IntoView {
    let tab = RwSignal::new(0u8);
    // Only what the server shows to this person.
    let (admin, owner) = (app().is_admin(), app().is_owner());
    let tabs = [
        (true, 0, k!(grants)),
        (admin, 1, k!(people)),
        (owner, 2, k!(local_accounts)),
        (true, 3, k!(review.title)),
        (
            owner || app().has_role(&[SystemRole::Auditor]),
            4,
            k!(ctl.sep_tab),
        ),
    ];
    let tabs = tabs
        .into_iter()
        .filter(|(shown, _, _)| *shown)
        .map(|(_, n, label)| (n, label))
        .collect();
    view! {
        {page_head(k!(nav_access), k!(access_lead), segmented(k!(nav_access), tab, tabs))}
        {move || match tab.get() {
            0 => grants().into_any(),
            1 => people::list().into_any(),
            2 => accounts::list().into_any(),
            3 => reviews::page().into_any(),
            _ => crate::pages::controls::separation().into_any(),
        }}
    }
}

fn grants() -> impl IntoView {
    let list = fetch::<Page<Grant>>(|| "/grants".into());
    let editing = RwSignal::new(None::<Option<Grant>>);
    // The ticket of a right that a request for access made.
    let requests = fetch::<Page<AccessRequest>>(|| "/access-requests".into());
    let done = Callback::new(move |()| {
        editing.set(None);
        list.reload();
    });
    view! {
        <div class="section-head">
            <p class="hint">{t!(grants_text)}</p>
            {move || app().is_admin().then(|| icon_text("btn primary", Icon::Plus, k!(grant_add), move || editing.set(Some(None))))}
        </div>
        {show(list, move |p: Page<Grant>| {
            if p.items.is_empty() {
                return blank(Icon::People, k!(grants_none), k!(grants_none_text), ()).into_any();
            }
            let rows = p.items.into_iter().map(|g| row(g, editing, requests)).collect();
            let heads = vec![(k!(col_who), ""), (k!(col_kind), "opt2"), (k!(folder), ""), (k!(col_rights), ""), (k!(expires), "opt")];
            table(k!(grants), heads, rows).into_any()
        })}
        {move || editing.get().map(|g| editor(g, None, Callback::new(move |()| editing.set(None)), done))}
    }
}

fn row(
    g: Grant,
    editing: RwSignal<Option<Option<Grant>>>,
    requests: Fetch<Page<AccessRequest>>,
) -> AnyView {
    let edit = g.clone();
    let made = g.id.clone();
    let ticket = move || {
        let of = requests
            .ready()?
            .items
            .into_iter()
            .find(|r| r.grant_id.as_ref() == Some(&made));
        let t = of.map(|r| r.ticket).filter(|t| !t.is_empty())?;
        Some(view! { <p class="quiet">{move || fill(tx().req.ticket_is, &[("ticket", &t)])}</p> })
    };
    view! {
        <tr>
            <td><button type="button" class="link strong" on:click=move |_| editing.set(Some(Some(edit.clone())))>{g.subject_display}</button></td>
            <td class="opt2">{t(labels::subject(g.subject_kind))}</td>
            <td>{if g.system_role.is_some() { t!(whole_system).into_any() }
                else if matches!(g.folder.as_str(), "" | "/") { t!(all_folders).into_any() }
                else if let Some(one) = g.folder.strip_prefix('#') {
                    view! { <span class="mono">{one.to_owned()}</span>" "{tag("plain", k!(grant_one_tag))} }.into_any()
                } else { view! { <span class="mono">{g.folder}</span> }.into_any() }}</td>
            <td><span class="tags">
                {g.system_role.map(|r| tag("ink", labels::role(r)))}
                {g.capabilities.into_iter().map(|c| tag("plain", labels::capability(c))).collect_view()}
            </span></td>
            <td class="opt nowrap">{match g.expires_at { Some(e) => when(e).into_any(), None => t!(no_expiry).into_any() }}{ticket}</td>
        </tr>
    }
    .into_any()
}

/// An owner sees no secret without a right on its folder. The form for giving it to oneself, filled in: what is given
/// is on the screen, and nothing is given before the button is pressed.
pub fn for_myself(me: Me, close: Callback<()>, done: Callback<()>) -> impl IntoView {
    let start = Grant {
        id: Id::default(),
        subject_kind: SubjectKind::User,
        subject: match me.method {
            // The name of a local account belongs to one account only, and people know it.
            AuthMethod::BreakGlass => me.display.clone(),
            _ => me.id.clone(),
        },
        subject_display: me.display.clone(),
        folder: String::new(),
        capabilities: vec![Capability::List, Capability::Reveal, Capability::Write],
        system_role: None,
        expires_at: None,
    };
    editor(None, Some(start), close, done)
}

/// `old` is changed; `start` only fills in the form for a new one.
fn editor(
    old: Option<Grant>,
    start: Option<Grant>,
    close: Callback<()>,
    done: Callback<()>,
) -> impl IntoView {
    let is_new = old.is_none();
    let id = StoredValue::new(old.as_ref().map(|g| g.id.clone()));
    let old = old.or(start);
    let kind = RwSignal::new(old.as_ref().map_or(SubjectKind::User, |g| g.subject_kind));
    let subject = RwSignal::new(old.as_ref().map(|g| g.subject.clone()).unwrap_or_default());
    let shown = RwSignal::new(
        old.as_ref()
            .map(|g| g.subject_display.clone())
            .unwrap_or_default(),
    );
    let on_folder = RwSignal::new(old.as_ref().is_none_or(|g| g.system_role.is_none()));
    let folder = RwSignal::new(
        old.as_ref()
            .map(|g| g.folder.trim_matches(['/', '#']).to_owned())
            .unwrap_or_default(),
    );
    // Without its mark the name of one secret would be a folder, and the right wider than before.
    let one = RwSignal::new(old.as_ref().is_some_and(|g| g.folder.starts_with('#')));
    let caps = RwSignal::new(
        old.as_ref()
            .map(|g| g.capabilities.clone())
            .unwrap_or_else(|| vec![Capability::List]),
    );
    // A right that this release cannot use is shown only where somebody has it already.
    let rights: Vec<_> = labels::options(labels::capability)
        .into_iter()
        .filter(|(c, _)| {
            *c != Capability::Rotate
                || on(Part::Rotation)
                || caps.with_untracked(|has| has.contains(c))
        })
        .collect();
    let role = RwSignal::new(
        old.as_ref()
            .and_then(|g| g.system_role)
            .unwrap_or(SystemRole::Operator),
    );
    let expires = RwSignal::new(
        old.as_ref()
            .and_then(|g| g.expires_at)
            .map(super::secret_edit::day_text)
            .unwrap_or_default(),
    );
    let (job, gone, removing, tried) = (
        Job::new(),
        Job::new(),
        RwSignal::new(false),
        RwSignal::new(false),
    );
    let caps_ok = move || !on_folder.get() || caps.with(|c| !c.is_empty());
    let one_ok = move || {
        !on_folder.get() || !one.get() || folder.with(|f| !f.trim().trim_matches('/').is_empty())
    };
    let send = move |e: leptos::ev::SubmitEvent| {
        e.prevent_default();
        tried.set(true);
        if !caps_ok() || !one_ok() {
            return;
        }
        let on_folder = on_folder.get_untracked();
        let name = shown.get_untracked().trim().to_owned();
        let subject = subject.get_untracked().trim().to_owned();
        let body = Arc::new(GrantInput {
            subject_kind: kind.get_untracked(),
            subject_display: if name.is_empty() {
                subject.clone()
            } else {
                name
            },
            subject,
            folder: if on_folder {
                // The server wants "/" for everything, so an empty field cannot mean it by mistake.
                match folder.get_untracked().trim().trim_matches('/') {
                    "" => "/".to_owned(),
                    f if one.get_untracked() => format!("#{f}"),
                    f => f.to_owned(),
                }
            } else {
                String::new()
            },
            capabilities: if on_folder {
                caps.get_untracked()
            } else {
                vec![]
            },
            system_role: (!on_folder).then(|| role.get_untracked()),
            expires_at: super::secret_edit::day_end(&expires.get_untracked()),
        });
        job.run(
            move || {
                let body = body.clone();
                async move {
                    match id.get_value() {
                        Some(i) => {
                            api::send::<_, Grant>(
                                Verb::Put,
                                &format!("/grants/{}", enc(&i)),
                                &*body,
                            )
                            .await
                        }
                        None => api::post("/grants", &*body).await,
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
            move || async move {
                api::delete(&format!(
                    "/grants/{}",
                    enc(&id.get_value().unwrap_or_default())
                ))
                .await
            },
            move |()| {
                app().say(true, k!(removed));
                done.run(());
            },
        );
    });
    view! {
        {dialog(if is_new { k!(grant_add) } else { k!(grant_edit) }, "", close, view! {
            <form on:submit=send>
                {choice("g-kind", k!(col_kind), kind, labels::options(labels::subject))}
                {field("g-subject", k!(grant_subject), subject).mono().hint(k!(grant_subject_hint)).required().view()}
                {field("g-shown", k!(grant_shown), shown).view()}
                {segmented(k!(grant_scope), on_folder, vec![(true, k!(on_folder)), (false, k!(system_role))])}
                {move || if on_folder.get() {
                    view! {
                        {field("g-folder", k!(folder), folder).mono().hint(k!(grant_folder_hint)).view()}
                        {check("g-one", k!(grant_one), one, None)}
                        {problem(move || (tried.get() && !one_ok()).then_some(k!(grant_one_bad)))}
                        {many(k!(col_rights), caps, rights.clone())}
                        {problem(move || (tried.get() && !caps_ok()).then_some(k!(grant_caps_bad)))}
                    }.into_any()
                } else {
                    view! {
                        {choice("g-role", k!(system_role), role, labels::options(labels::role))}
                        <p class="hint">{move || t(role_text(role.get()))()}</p>
                    }.into_any()
                }}
                {field("g-exp", k!(expires), expires).date().hint(k!(expires_hint)).view()}
                {(!is_new).then(|| view! {
                    <div class="more">{icon_text("btn quiet-danger", Icon::Trash, k!(remove), move || removing.set(true))}</div>
                })}
                {dialog_end(job, k!(save), close)}
            </form>
        })}
        {move || removing.get().then(|| confirm(k!(grant_remove_title), k!(grant_remove_text), k!(remove), gone,
            Callback::new(move |()| removing.set(false)), remove))}
    }
}

fn role_text(r: SystemRole) -> crate::i18n::L {
    match r {
        SystemRole::Owner => k!(role_owner_text),
        SystemRole::Admin => k!(role_admin_text),
        SystemRole::Operator => k!(role_operator_text),
        SystemRole::Auditor => k!(role_auditor_text),
    }
}
