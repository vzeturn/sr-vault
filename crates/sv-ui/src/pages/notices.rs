//! What somebody should look at: a deleted secret that is still asked for, and unusual reading.
use crate::api;
use crate::i18n::t;
use crate::state::app;
use crate::ui::{Fetch, Job, button, fetch, show, table, tag, when};
use crate::{k, t};
use leptos::prelude::*;
use sv_types::watch::{Notice, NoticeKind, NoticeSeen};
use sv_types::*;

/// Nothing is shown when there is no notice.
pub fn section() -> impl IntoView {
    let data = fetch::<Vec<Notice>>(|| "/notices".into());
    view! { {show(data, move |list| content(list, data))} }
}

fn content(list: Vec<Notice>, data: Fetch<Vec<Notice>>) -> AnyView {
    if list.is_empty() {
        return ().into_any();
    }
    let keepers = [SystemRole::Owner, SystemRole::Admin, SystemRole::Auditor];
    let may = app().has_role(&keepers);
    let rows = list.into_iter().map(|n| row(n, may, data)).collect();
    let heads = vec![
        (k!(watch.col_what), ""),
        (k!(col_who), ""),
        (k!(col_target), "opt"),
        (k!(watch.col_times), ""),
        (k!(col_time), ""),
        (k!(watch.col_seen), ""),
    ];
    table(k!(watch.notices), heads, rows).into_any()
}

fn row(n: Notice, may: bool, data: Fetch<Vec<Notice>>) -> AnyView {
    let kind = match n.kind {
        NoticeKind::DeletedRead => k!(watch.kind_deleted),
        NoticeKind::NewAddress => k!(watch.kind_address),
        NoticeKind::ManySecrets => k!(watch.kind_many),
    };
    let tone = if n.seen_at.is_some() { "info" } else { "warn" };
    let seen = match n.seen_at {
        Some(at) => view! { {n.seen_by}" "{when(at)}<br />{n.note} }.into_any(),
        None if may => mark(n.id, data).into_any(),
        None => ().into_any(),
    };
    view! {
        <tr>
            <td>{tag(tone, kind)}</td>
            <td>{n.who}" "<span class="mono">{n.address}</span></td>
            <td class="opt mono">{n.secret_name}</td>
            <td>{n.count}</td>
            <td class="nowrap">{when(n.last_at)}</td>
            <td>{seen}</td>
        </tr>
    }
    .into_any()
}

fn mark(id: String, data: Fetch<Vec<Notice>>) -> impl IntoView {
    let job = Job::new();
    let note = RwSignal::new(String::new());
    let path = StoredValue::new(format!("/notices/{id}/seen"));
    let send = move || {
        let body = NoticeSeen {
            note: note.get_untracked().trim().to_owned(),
        };
        if body.note.is_empty() {
            return;
        }
        job.run(
            move || {
                let (path, body) = (path.get_value(), body.clone());
                async move { api::post::<_, serde_json::Value>(&path, &body).await }
            },
            move |_| data.reload(),
        );
    };
    view! {
        <input
            type="text"
            maxlength="200"
            aria-label=move || t(k!(watch.note))
            placeholder=move || t(k!(watch.note))
            prop:value=move || note.get()
            on:input=move |e| note.set(event_target_value(&e))
        />
        {button("btn small", k!(watch.mark_seen), send)}
        {job.error_line()}
    }
}
