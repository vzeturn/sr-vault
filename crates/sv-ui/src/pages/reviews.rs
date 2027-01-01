//! The periodic review of the access rights: every right is kept or taken away by an owner.
use crate::api;
use crate::forms::{choice, dialog_end, field};
use crate::i18n::{fill, t, tx};
use crate::icons::Icon;
use crate::labels;
use crate::state::app;
use crate::ui::{Job, ago, blank, button, dialog, fetch, icon_text, show, table, tag, when};
use crate::util::enc;
use crate::{browser, k, t};
use leptos::prelude::*;
use sv_types::*;

fn owner() -> bool {
    app().has_role(&[SystemRole::Owner])
}

pub fn page() -> impl IntoView {
    let open = RwSignal::new(None::<Id>);
    move || match open.get() {
        Some(id) => one(id, open).into_any(),
        None => list(open).into_any(),
    }
}

fn list(open: RwSignal<Option<Id>>) -> impl IntoView {
    let list = fetch::<Reviews>(|| "/reviews".into());
    let starting = RwSignal::new(false);
    view! {
        <div class="section-head">
            <p class="hint">{t!(review.lead)}</p>
            {move || owner().then(|| icon_text("btn primary", Icon::Plus, k!(review.start), move || starting.set(true)))}
        </div>
        {show(list, move |r: Reviews| {
            let reminder = reminder(r.settings.every_days, r.next_due, Callback::new(move |()| list.reload()));
            if r.items.is_empty() {
                return view! { {reminder} {blank(Icon::People, k!(review.none), k!(review.none_text), ())} }.into_any();
            }
            let rows = r.items.into_iter().map(|r| row(r, open)).collect();
            let heads = vec![(k!(review.name), ""), (k!(review.started), "opt"), (k!(review.due), "opt2"),
                (k!(review.decided), ""), (k!(col_state), "")];
            view! { {reminder} {table(k!(review.title), heads, rows)} }.into_any()
        })}
        {move || starting.get().then(|| start(Callback::new(move |()| starting.set(false)), open))}
    }
}

fn reminder(days: u32, next: Option<i64>, done: Callback<()>) -> impl IntoView {
    let every = RwSignal::new(days);
    let job = Job::new();
    let mut ways = vec![
        (0u32, k!(review.never)),
        (90, k!(review.every_90)),
        (180, k!(review.every_180)),
        (365, k!(review.every_365)),
    ];
    ways.retain(|w| owner() || w.0 == days);
    let save = move || {
        let every_days = every.get_untracked();
        job.run(
            move || async move {
                let body = ReviewSettings { every_days };
                api::send::<_, ReviewSettings>(api::Verb::Put, "/settings/reviews", &body).await
            },
            move |_| {
                app().say(true, k!(saved));
                done.run(());
            },
        );
    };
    view! {
        <div class="section-head">
            {choice("r-every", k!(review.every), every, ways)}
            {next.map(|n| view! { <p class="quiet">{t!(review.next)}" "{when(n)}</p> })}
            {move || (every.get() != days).then(|| button("btn", k!(save), save))}
        </div>
        {job.error_line()}
    }
}

fn row(r: ReviewRow, open: RwSignal<Option<Id>>) -> AnyView {
    let id = r.id.clone();
    let (all, left, removed) = (r.lines, r.open, r.removed);
    let count = move || {
        let done = all.saturating_sub(left).to_string();
        let (all, removed) = (all.to_string(), removed.to_string());
        fill(
            tx().review.decided_of,
            &[("done", &done), ("all", &all), ("removed", &removed)],
        )
    };
    view! {
        <tr>
            <td><button type="button" class="link strong" on:click=move |_| open.set(Some(id.clone()))>{r.title}</button></td>
            <td class="opt nowrap">{when(r.started_at)}</td>
            <td class="opt2 nowrap">{when(r.due_at)}</td>
            <td>{count}</td>
            <td>{state(r.finished_at)}</td>
        </tr>
    }
    .into_any()
}

fn state(finished: Option<i64>) -> impl IntoView {
    match finished {
        Some(_) => tag("good", k!(review.finished)).into_any(),
        None => tag("warn", k!(review.open)).into_any(),
    }
}

fn start(close: Callback<()>, open: RwSignal<Option<Id>>) -> impl IntoView {
    let title = RwSignal::new(String::new());
    let days = RwSignal::new(14u32);
    let job = Job::new();
    let send = move |e: leptos::ev::SubmitEvent| {
        e.prevent_default();
        job.run(
            move || {
                let body = ReviewStart {
                    title: title.get_untracked().trim().to_owned(),
                    days: days.get_untracked(),
                };
                async move { api::post::<_, Review>("/reviews", &body).await }
            },
            move |r| {
                close.run(());
                open.set(Some(r.id));
            },
        );
    };
    let ways = vec![
        (7, k!(review.days_7)),
        (14, k!(review.days_14)),
        (30, k!(review.days_30)),
    ];
    dialog(
        k!(review.start),
        "narrow",
        close,
        view! {
            <form on:submit=send>
                {field("r-name", k!(review.name), title).hint(k!(review.name_hint)).required().focus().view()}
                {choice("r-days", k!(review.days), days, ways)}
                {dialog_end(job, k!(review.start), close)}
            </form>
        },
    )
}

fn one(id: Id, open: RwSignal<Option<Id>>) -> impl IntoView {
    let path = StoredValue::new(format!("/reviews/{}", enc(&id)));
    let review = fetch::<Review>(move || path.get_value());
    let job = Job::new();
    // What was refused is often a right that changed since: the line then shows it as it is now.
    Effect::new(move |_| {
        if job.err.with(Option::is_some) {
            review.reload();
        }
    });
    let removing = RwSignal::new(None::<Grant>);
    let keep = Callback::new(move |grant: Grant| {
        job.run(
            move || {
                decide(
                    path.get_value(),
                    grant.clone(),
                    ReviewAnswer::Keep,
                    String::new(),
                )
            },
            move |_| review.reload(),
        );
    });
    let finish = move || {
        job.run(
            move || async move {
                api::post::<_, Review>(&format!("{}/finish", path.get_value()), &()).await
            },
            move |_| {
                app().say(true, k!(review.finish_done));
                review.reload();
            },
        );
    };
    let save = move || {
        job.run(
            move || async move { api::get_raw(&format!("{}/file", path.get_value())).await },
            move |body| {
                if browser::save("access-review.csv", &body) {
                    app().say(true, k!(exported));
                }
            },
        );
    };
    view! {
        <p>{button("link", k!(review.back), move || open.set(None))}</p>
        {job.error_line()}
        {show(review, move |r: Review| {
            let left = r.lines.iter().filter(|l| l.answer.is_none() && !l.gone).count();
            let running = r.finished_at.is_none();
            let may = running && owner();
            let rows = r.lines.into_iter().map(|l| line(l, may, job, keep, removing)).collect();
            let heads = vec![(k!(col_who), ""), (k!(folder), ""), (k!(col_rights), ""), (k!(expires), "opt2"),
                (k!(col_last_used), "opt"), (k!(review.answer), "")];
            view! {
                <div class="section-head">
                    <div><h2>{r.title}" "{state(r.finished_at)}</h2>
                        <p class="quiet">{t!(review.due)}" "{when(r.due_at)}
                            {(running && left > 0).then_some(move || format!(". {}", fill(tx().review.finish_wait, &[("n", &left.to_string())])))}</p></div>
                    <span class="actions">
                        {icon_text("btn", Icon::Download, k!(review.file), save)}
                        {(may && left == 0).then(|| button("btn primary", k!(review.finish), finish))}
                    </span>
                </div>
                {table(k!(review.title), heads, rows)}
            }
        })}
        {move || removing.get().map(|g| remove(g, path, Callback::new(move |()| removing.set(None)),
            Callback::new(move |()| { removing.set(None); review.reload(); })))}
    }
}

async fn decide(
    path: String,
    grant: Grant,
    answer: ReviewAnswer,
    note: String,
) -> Result<Review, api::Fail> {
    let note = note.trim().to_owned();
    let body = ReviewDecision {
        grant,
        answer,
        note: (!note.is_empty()).then_some(note),
    };
    api::post(&format!("{path}/decide"), &body).await
}

fn line(
    l: ReviewLine,
    may: bool,
    job: Job,
    keep: Callback<Grant>,
    removing: RwSignal<Option<Grant>>,
) -> AnyView {
    let g = l.grant;
    let (kept, whole) = (g.clone(), g.clone());
    let answer = if l.gone {
        tag("plain", k!(review.gone)).into_any()
    } else if let Some(a) = l.answer {
        let shown = match a {
            ReviewAnswer::Keep => tag("good", k!(review.kept)).into_any(),
            ReviewAnswer::Remove => tag("bad", k!(review.removed)).into_any(),
        };
        view! {
            {shown}
            {l.own.then(|| view! { " "{tag("warn", k!(review.own))} })}
            <p class="quiet">{l.decided_by}" "{l.decided_at.map(when)}</p>
            {l.note.map(|n| view! { <p class="quote">{n}</p> })}
        }
        .into_any()
    } else if may {
        view! {
            <span class="actions one-line">
                <button type="button" class="btn" disabled=move || job.busy.get() on:click=move |_| keep.run(kept.clone())>{t!(review.keep)}</button>
                <button type="button" class="btn" on:click=move |_| removing.set(Some(whole.clone()))>{t!(review.remove)}</button>
            </span>
        }
        .into_any()
    } else {
        tag("warn", k!(review.open)).into_any()
    };
    view! {
        <tr>
            <td><b>{g.subject_display}</b><p class="quiet">{t(labels::subject(g.subject_kind))}</p></td>
            <td>{if g.system_role.is_some() { t!(whole_system).into_any() }
                else if matches!(g.folder.as_str(), "" | "/") { t!(all_folders).into_any() }
                else { view! { <span class="mono breaks">{g.folder.trim_start_matches('#').to_owned()}</span> }.into_any() }}</td>
            <td><span class="tags">
                {g.system_role.map(|r| tag("ink", labels::role(r)))}
                {g.capabilities.into_iter().map(|c| tag("plain", labels::capability(c))).collect_view()}
            </span></td>
            <td class="opt2 nowrap">{match g.expires_at { Some(e) => when(e).into_any(), None => t!(no_expiry).into_any() }}</td>
            <td class="opt nowrap">{match l.last_used { Some(u) => ago(Some(u)).into_any(), None => "–".into_any() }}</td>
            <td>{answer}</td>
        </tr>
    }
    .into_any()
}

fn remove(
    g: Grant,
    path: StoredValue<String>,
    close: Callback<()>,
    done: Callback<()>,
) -> impl IntoView {
    let note = RwSignal::new(String::new());
    let job = Job::new();
    let shown = StoredValue::new(g.clone());
    let send = move |e: leptos::ev::SubmitEvent| {
        e.prevent_default();
        job.run(
            move || {
                decide(
                    path.get_value(),
                    shown.get_value(),
                    ReviewAnswer::Remove,
                    note.get_untracked(),
                )
            },
            move |_| done.run(()),
        );
    };
    dialog(
        k!(review.remove_title),
        "narrow",
        close,
        view! {
            <form on:submit=send>
                <p><b>{g.subject_display}</b>" "<span class="mono breaks">{g.folder}</span></p>
                <p>{t!(review.remove_text)}</p>
                {field("r-note", k!(review.note), note).view()}
                {dialog_end(job, k!(review.remove), close)}
            </form>
        },
    )
}
