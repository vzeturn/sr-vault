//! Folder tree, list, and the panel with one secret.
use crate::forms::check;
use crate::i18n::{L, t};
use crate::icons::{Icon, icon};
use crate::labels::{self, wire};
use crate::pages::{access, secret_deleted, secret_edit, secret_panel};
use crate::parts::{Part, on};
use crate::route::Route;
use crate::secret_logic::list_query;
use crate::state::app;
use crate::ui::{
    Fetch, ago, blank, button, fetch, icon_text, page_head, secret_name, show, table, tag,
};
use crate::{browser, k, t};
use leptos::prelude::*;
use sv_types::*;

pub fn page() -> impl IntoView {
    let place = Memo::new(move |_| match app().route.get() {
        Route::Secrets { folder, id } => (folder, id),
        _ => (String::new(), None),
    });
    let folder = Memo::new(move |_| place.get().0);
    let open = Memo::new(move |_| place.get().1);
    let text = RwSignal::new(String::new());
    let kind = RwSignal::new(None::<SecretKind>);
    let tag_text = RwSignal::new(String::new());
    let words = RwSignal::new(String::new());
    let removed = RwSignal::new(false);
    let rotation = RwSignal::new(linked("rotation"));
    let cursors = RwSignal::new(Vec::<String>::new());
    Effect::new(move |_| {
        folder.track();
        text.track();
        kind.track();
        tag_text.track();
        words.track();
        removed.track();
        rotation.track();
        cursors.update_untracked(Vec::clear);
    });
    let list = fetch::<Page<SecretMeta>>(move || {
        let kind = kind.get().map(|k| wire(&k)).unwrap_or_default();
        let cursor = cursors.with(|c| c.last().cloned()).unwrap_or_default();
        let usual = [
            ("folder", folder.get()),
            ("q", text.get().trim().to_owned()),
            ("kind", kind),
            ("rotation", rotation.get()),
            ("cursor", cursor),
        ];
        let usual: Vec<(&str, &str)> = usual.iter().map(|(k, v)| (*k, v.as_str())).collect();
        let asked = list_query(&usual, &tag_text.get(), &words.get(), removed.get());
        format!("/secrets{asked}")
    });
    let folders = fetch::<Vec<Folder>>(|| "/folders".into());
    let adding = RwSignal::new(false);
    let changed = Callback::new(move |()| {
        list.reload();
        folders.reload();
    });
    let filtered = move || {
        kind.get().is_some()
            || [text, tag_text, words, rotation]
                .iter()
                .any(|s| !s.with(String::is_empty))
    };
    let clear = move || {
        text.set(String::new());
        kind.set(None);
        tag_text.set(String::new());
        words.set(String::new());
        rotation.set(String::new());
    };
    view! {
        {page_head(k!(nav_secrets), k!(secrets_lead),
            icon_text("btn primary", Icon::Plus, k!(secret_add), move || adding.set(true)))}
        <div class=move || if open.get().is_some() { "split with-panel" } else { "split" }>
            <nav class="tree" aria-label=t!(folders)>{show(folders, move |f| tree(f, folder))}</nav>
            <section class="list">
                <div class="filters">
                    <label class="search">
                        <span class="sr-only">{t!(filter_text)}</span>{icon(Icon::Search)}
                        <input type="search" placeholder=t!(filter_text) autocomplete="off" spellcheck="false" bind:value=text />
                    </label>
                    {folder_select(folders, folder)}
                    <label class="inline-select">
                        <span class="sr-only">{t!(col_kind)}</span>
                        <select prop:value=move || kind.get().map(|k| wire(&k)).unwrap_or_default() on:change=move |e| {
                            let v = event_target_value(&e);
                            kind.set(<SecretKind as labels::All>::ALL.iter().copied().find(|k| wire(k) == v));
                        }>
                            <option value="">{t!(all_kinds)}</option>
                            {labels::options(labels::kind).into_iter()
                                .map(|(k, l)| view! { <option value=wire(&k)>{t(l)}</option> }).collect_view()}
                        </select>
                    </label>
                    {extra_filter(tag_text, k!(life.filter_tag))}
                    {extra_filter(words, k!(life.filter_words))}
                    {check("f-removed", k!(life.removed_only), removed, None)}
                    {on(Part::Rotation).then(|| rotation_select(rotation))}
                </div>
                {show(list, move |p: Page<SecretMeta>| {
                    if p.items.is_empty() {
                        return if removed.get_untracked() && !filtered() {
                            blank(Icon::Trash, k!(life.removed_none), k!(life.removed_none_text), ()).into_any()
                        } else if filtered() {
                            blank(Icon::Search, k!(none_found), k!(none_found_text), button("btn", k!(filter_clear), clear)).into_any()
                        } else {
                            nothing_yet(adding).into_any()
                        };
                    }
                    let next = p.next_cursor.clone();
                    let found = if removed.get_untracked() {
                        secret_deleted::rows(p.items, changed).into_any()
                    } else {
                        rows(p.items, folder, open).into_any()
                    };
                    view! { {found}{pager(cursors, next)} }.into_any()
                })}
            </section>
            {move || open.get().map(|id| secret_panel::panel(id, folder.get_untracked(), changed))}
        </div>
        {move || adding.get().then(|| secret_edit::editor(None, folder.get_untracked(),
            Callback::new(move |()| adding.set(false)),
            Callback::new(move |m: SecretMeta| {
                adding.set(false);
                changed.run(());
                browser::go(&Route::Secrets { folder: folder.get_untracked(), id: Some(m.id) }.href());
            })))}
    }
}

fn extra_filter(value: RwSignal<String>, label: L) -> impl IntoView {
    view! {
        <label class="stacked">
            <span class="sr-only">{t(label)}</span>
            <input type="search" placeholder=move || t(label)() autocomplete="off" spellcheck="false" bind:value=value />
        </label>
    }
}

/// A value that a link on another page put behind the address of this one.
fn linked(name: &str) -> String {
    let hash = browser::hash();
    let (_, query) = hash.split_once('?').unwrap_or_default();
    query
        .split('&')
        .filter_map(|p| p.split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v.to_string())
        .unwrap_or_default()
}

fn rotation_select(at: RwSignal<String>) -> impl IntoView {
    view! {
        <label class="inline-select">
            <span class="sr-only">{t!(watch.rot_filter)}</span>
            <select prop:value=move || at.get() on:change=move |e| at.set(event_target_value(&e))>
                <option value="">{t!(watch.rot_all)}</option>
                <option value="auto">{t!(watch.rot_auto)}</option>
                <option value="manual">{t!(watch.rot_manual)}</option>
                <option value="overdue">{t!(watch.rot_overdue)}</option>
                <option value="failed">{t!(watch.rot_failed)}</option>
            </select>
        </label>
    }
}

pub fn pager(cursors: RwSignal<Vec<String>>, next: Option<String>) -> impl IntoView {
    let first = cursors.with_untracked(Vec::is_empty);
    (!first || next.is_some()).then(|| {
        view! {
            <div class="pager">
                <button type="button" class="btn small" disabled=first on:click=move |_| cursors.update(|c| { c.pop(); })>
                    {t!(page_before)}
                </button>
                <button type="button" class="btn small" disabled=next.is_none() on:click=move |_| {
                    if let Some(n) = next.clone() { cursors.update(|c| c.push(n)); }
                }>{t!(page_next)}</button>
            </div>
        }
    })
}

fn tree(list: Vec<Folder>, at: Memo<String>) -> impl IntoView {
    let total: u64 = list
        .iter()
        .filter(|f| !f.path.contains('/'))
        .map(|f| f.secrets)
        .sum();
    let link = move |path: String, name: AnyView, n: u64, depth: usize| {
        let here = path.clone();
        view! {
            <li class=format!("d{}", depth.min(5))>
                <a href=Route::Secrets { folder: path, id: None }.href()
                    aria-current=move || at.with(|a| *a == here).then_some("true")>
                    {icon(Icon::Folder)}<span>{name}</span><small>{n}</small>
                </a>
            </li>
        }
    };
    view! {
        <ul>
            {link(String::new(), t!(all_folders).into_any(), total, 0)}
            {list.into_iter().map(|f| {
                let depth = f.path.matches('/').count() + 1;
                let name = crate::util::split_name(&f.path).1.to_owned();
                link(f.path, name.into_any(), f.secrets, depth)
            }).collect_view()}
        </ul>
    }
}

/// Stands in for the tree on narrow windows.
fn folder_select(folders: Fetch<Vec<Folder>>, at: Memo<String>) -> impl IntoView {
    view! {
        <label class="inline-select folder-select">
            <span class="sr-only">{t!(folders)}</span>
            <select on:change=move |e| browser::go(&Route::Secrets { folder: event_target_value(&e), id: None }.href())>
                <option value="">{t!(all_folders)}</option>
                {move || folders.ready().unwrap_or_default().into_iter().map(|f| {
                    let here = f.path.clone();
                    view! { <option value=f.path.clone() selected=move || at.with(|a| *a == here)>{f.path.clone()}</option> }
                }).collect_view()}
            </select>
        </label>
    }
}

/// No secret in sight. An owner who has no right on any folder would fill in the form for nothing: the right comes first.
fn nothing_yet(adding: RwSignal<bool>) -> impl IntoView {
    let add = move || {
        blank(
            Icon::Key,
            k!(secrets_none),
            k!(secrets_none_text),
            button("btn primary", k!(secret_add), move || adding.set(true)),
        )
        .into_any()
    };
    let me = app().me.get_untracked();
    let Some(me) = me.filter(|m| m.roles.contains(&SystemRole::Owner)) else {
        // The server does not tell anybody else what they may not see, so the page must not say that there is nothing.
        return blank(
            Icon::Key,
            k!(secrets_none_seen),
            k!(secrets_none_seen_text),
            button("btn", k!(secret_add), move || adding.set(true)),
        )
        .into_any();
    };
    let grants = fetch::<Page<Grant>>(|| "/grants".into());
    let giving = RwSignal::new(false);
    let mine = StoredValue::new(me);
    let given = Callback::new(move |()| {
        giving.set(false);
        grants.reload();
    });
    view! {
        {show(grants, move |p: Page<Grant>| {
            if mine.with_value(|me| may_write(me, &p.items)) {
                return add();
            }
            blank(Icon::Lock, k!(first_right), k!(first_right_text),
                button("btn primary", k!(first_right_do), move || giving.set(true))).into_any()
        })}
        {move || giving.get().then(||
            access::for_myself(mine.get_value(), Callback::new(move |()| giving.set(false)), given))}
    }
    .into_any()
}

/// Whether the person may add a secret somewhere. In doubt yes: the server decides, and says so in the form.
fn may_write(me: &Me, grants: &[Grant]) -> bool {
    grants.iter().any(|g| {
        let of_me = match g.subject_kind {
            SubjectKind::User => g.subject == me.id,
            SubjectKind::Machine => false,
            SubjectKind::SamlGroup | SubjectKind::LdapGroup => me.groups.contains(&g.subject),
        };
        of_me && g.capabilities.contains(&Capability::Write)
    })
}

fn rows(list: Vec<SecretMeta>, folder: Memo<String>, open: Memo<Option<String>>) -> impl IntoView {
    let rows = list
        .into_iter()
        .map(|s| {
            let id = s.id.clone();
            let href = Route::Secrets { folder: folder.get_untracked(), id: Some(s.id.clone()) }.href();
            let to = href.clone();
            view! {
                <tr class="opens" class:chosen=move || open.with(|o| o.as_ref() == Some(&id)) on:click=move |_| browser::go(&to)>
                    <td><a href=href>{secret_name(&s.name)}</a>
                        {s.require_approval.then(|| view! { <span class="lock" title=t!(needs_approval)>{icon(Icon::Lock)}<span class="sr-only">{t!(needs_approval)}</span></span> })}
                    </td>
                    <td class="opt2">{t(labels::kind(s.kind))}</td>
                    <td class="opt2">{tag(labels::sensitivity_tone(s.sensitivity), labels::sensitivity(s.sensitivity))}</td>
                    {on(Part::Rotation).then(|| view! {
                        <td class="opt">{s.rotation.map(|r| tag(labels::rotation_tone(r.state), labels::rotation(r.state)))}</td>
                    })}
                    <td class="nowrap">{ago(Some(s.updated_at))}</td>
                </tr>
            }
            .into_any()
        })
        .collect();
    let mut heads = vec![
        (k!(col_name), ""),
        (k!(col_kind), "opt2"),
        (k!(col_sensitivity), "opt2"),
    ];
    if on(Part::Rotation) {
        heads.push((k!(nav_rotation), "opt"));
    }
    heads.push((k!(col_changed), ""));
    table(k!(nav_secrets), heads, rows)
}
