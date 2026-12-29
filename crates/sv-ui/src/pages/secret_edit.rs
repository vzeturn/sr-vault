//! Create and edit. On an edit the stored values stay unless the user chooses to replace them.
use crate::forms::{check, choice, field, problem};
use crate::i18n::tx;
use crate::icons::Icon;
use crate::labels;
use crate::logic::{password_from, secret_name_ok, weakened};
use crate::pages::changes;
use crate::pages::secret_panel::save;
use crate::state::app;
use crate::ui::{Job, button, dialog, icon_button, icon_text, notice};
use crate::{browser, k, t};
use leptos::prelude::*;
use std::collections::BTreeMap;
use std::sync::Arc;
use sv_types::*;
use zeroize::Zeroize;

const DAY: i64 = 86_400_000;

#[derive(Clone, Copy)]
struct Row {
    n: u32,
    name: RwSignal<String>,
    value: RwSignal<String>,
}

fn usual_fields(kind: SecretKind) -> &'static [&'static str] {
    match kind {
        SecretKind::Login | SecretKind::ServiceAccount => &["username", "password"],
        SecretKind::ConnectionString => &["connection_string"],
        SecretKind::ApiKey => &["api_key"],
        SecretKind::Certificate => &["certificate", "private_key"],
        SecretKind::SshKey => &["username", "private_key"],
        SecretKind::KeyValue => &["key"],
        SecretKind::Note => &["text"],
    }
}

/// Values of these fields have several lines.
fn long(name: &str) -> bool {
    ["private_key", "certificate", "text"].contains(&name)
}

/// "2027-01-31" of a date field to the end of that day in UTC.
pub fn day_end(text: &str) -> Option<i64> {
    let mut p = text.split('-').map(|x| x.parse::<i64>().ok());
    let (y, m, d) = (p.next()??, p.next()??, p.next()??);
    if !(1970..=9999).contains(&y) || !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    let (y, m) = if m <= 2 { (y - 1, m + 9) } else { (y, m - 3) };
    let (era, yoe) = (y.div_euclid(400), y.rem_euclid(400));
    let days =
        era * 146_097 + yoe * 365 + yoe / 4 - yoe / 100 + (153 * m + 2) / 5 + d - 1 - 719_468;
    Some((days + 1) * DAY - 1)
}

/// The date a `day_end` value stands for, in the form a date field takes.
pub fn day_text(ms: i64) -> String {
    let [y, m, d, ..] = crate::util::utc_parts(ms);
    format!("{y}-{m:02}-{d:02}")
}

fn tags_of(text: &str) -> BTreeMap<String, String> {
    crate::util::lines(text)
        .into_iter()
        .map(|l| match l.split_once('=') {
            Some((k, v)) => (k.trim().to_owned(), v.trim().to_owned()),
            None => (l, String::new()),
        })
        .collect()
}

pub fn editor(
    old: Option<SecretMeta>,
    folder: String,
    close: Callback<()>,
    done: Callback<SecretMeta>,
) -> impl IntoView {
    let id = StoredValue::new(old.as_ref().map(|m| m.id.clone()));
    let is_new = old.is_none();
    let in_folder = if folder.is_empty() {
        folder
    } else {
        format!("{folder}/")
    };
    let text =
        |f: fn(&SecretMeta) -> String| RwSignal::new(old.as_ref().map(f).unwrap_or_default());
    let name = RwSignal::new(old.as_ref().map_or(in_folder, |m| m.name.clone()));
    let description = text(|m| m.description.clone());
    let tags = text(|m| {
        m.tags
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join("\n")
    });
    let expires = text(|m| m.expires_at.map(day_text).unwrap_or_default());
    let kind = RwSignal::new(old.as_ref().map_or(SecretKind::Login, |m| m.kind));
    let sensitivity = RwSignal::new(old.as_ref().map_or(Sensitivity::Normal, |m| m.sensitivity));
    let reason = RwSignal::new(old.as_ref().is_some_and(|m| m.require_reason));
    let approval = RwSignal::new(old.as_ref().is_some_and(|m| m.require_approval));
    let count = StoredValue::new(0u32);
    let row = move |name: &str| {
        count.update_value(|c| *c += 1);
        Row {
            n: count.get_value(),
            name: RwSignal::new(name.to_owned()),
            value: RwSignal::new(String::new()),
        }
    };
    let first: Vec<Row> = match &old {
        Some(m) => m.fields.iter().map(|f| row(f)).collect(),
        None => usual_fields(SecretKind::Login)
            .iter()
            .map(|f| row(f))
            .collect(),
    };
    let rows = RwSignal::new(first);
    let replace = RwSignal::new(is_new);
    let tried = RwSignal::new(false);
    let job = Job::new();
    on_cleanup(move || {
        rows.try_with_untracked(|r| {
            r.iter().for_each(|r| {
                r.value.try_update(|v| v.zeroize());
            })
        });
    });
    Effect::new(move |before: Option<SecretKind>| {
        let k = kind.get();
        // The usual fields of a kind come in only while nothing has been typed.
        let empty =
            rows.with_untracked(|r| r.iter().all(|r| r.value.with_untracked(String::is_empty)));
        if is_new && empty && before.is_some_and(|b| b != k) {
            rows.set(usual_fields(k).iter().map(|f| row(f)).collect());
        }
        k
    });
    let name_ok = move || name.with(|n| secret_name_ok(n.trim()));
    let rows_ok = move || {
        !replace.get()
            || rows.with(|r| {
                let mut names: Vec<String> = r
                    .iter()
                    .map(|r| r.name.with(|n| n.trim().to_owned()))
                    .collect();
                names.sort();
                names.dedup();
                let filled = r.iter().all(|r| !r.value.with(String::is_empty))
                    && names.iter().all(|n| !n.is_empty());
                !r.is_empty() && names.len() == r.len() && filled
            })
    };
    // Everything but the values.
    let input = move || SecretInput {
        name: name.get().trim().to_owned(),
        kind: kind.get(),
        sensitivity: sensitivity.get(),
        description: description.get().trim().to_owned(),
        tags: tags_of(&tags.get()),
        expires_at: day_end(&expires.get()),
        require_reason: reason.get(),
        require_approval: approval.get(),
        values: None,
    };
    let before = StoredValue::new(old.clone());
    let weak = Memo::new(move |_| {
        before.with_value(|o| o.as_ref().map_or_else(Vec::new, |o| weakened(o, &input())))
    });
    // The server knows more reasons, for example a protected folder.
    let refused = RwSignal::new(false);
    // Somebody approved an edit of this person: it is filled in, and saved once more in the usual way.
    let approved = RwSignal::new(false);
    if let Some(id) = id.get_value() {
        leptos::task::spawn_local(async move {
            let Some(c) = changes::approved(&id).await else {
                return;
            };
            let off = |w| c.weakens.contains(&w);
            // The editor may be closed by now.
            name.try_set(c.new_name.clone());
            sensitivity.try_set(c.new_sensitivity);
            if off(Weakening::ReasonOff) {
                reason.try_set(false);
            }
            if off(Weakening::ApprovalOff) {
                approval.try_set(false);
            }
            approved.try_set(true);
        });
    }
    Effect::new(move |_| {
        if job
            .err
            .with(|e| e.as_ref().is_some_and(|e| e.is("second_person_required")))
        {
            job.err.set(None);
            refused.set(true);
        }
    });
    let second = Memo::new(move |_| {
        !is_new && (refused.get() || (!approved.get() && weak.with(|w| !w.is_empty())))
    });
    let why = RwSignal::new(String::new());
    let why_ok = move || why.with(|w| w.trim().chars().count() >= 5);
    let ask = move || {
        let Some(old) = before.get_value() else {
            return;
        };
        let body = Arc::new(ChangeInput {
            secret_id: old.id.clone(),
            reason: why.get_untracked().trim().to_owned(),
            change: input(),
        });
        job.run(
            move || {
                let body = body.clone();
                async move { crate::api::post::<_, ChangeRequest>("/changes", &*body).await }
            },
            move |_| {
                app().say(true, k!(change_sent));
                done.run(old.clone());
            },
        );
    };
    let send = move |e: leptos::ev::SubmitEvent| {
        e.prevent_default();
        tried.set(true);
        if !(name_ok() && rows_ok()) {
            return;
        }
        if second.get_untracked() {
            if !replace.get_untracked() && why_ok() {
                ask();
            }
            return;
        }
        let values = replace.get_untracked().then(|| {
            rows.with_untracked(|r| {
                r.iter()
                    .map(|r| {
                        (
                            r.name.with_untracked(|n| n.trim().to_owned()),
                            r.value.get_untracked(),
                        )
                    })
                    .collect()
            })
        });
        let body = Arc::new(SecretInput { values, ..input() });
        job.run(
            move || save(id.get_value(), body.clone()),
            move |m| {
                app().say(true, k!(saved));
                done.run(m);
            },
        );
    };
    dialog(
        if is_new {
            k!(secret_add)
        } else {
            k!(secret_edit)
        },
        "wide",
        close,
        view! {
            <form on:submit=send novalidate>
                {move || (approved.get() && !second.get()).then(|| notice("good", t!(live.change_filled)))}
                {field("s-name", k!(col_name), name).mono().hint(k!(secret_name_hint)).required().focus().view()}
                {problem(move || (tried.get() && !name_ok()).then_some(k!(secret_name_bad)))}
                <div class="row">
                    {choice("s-kind", k!(col_kind), kind, labels::options(labels::kind))}
                    {choice("s-sens", k!(col_sensitivity), sensitivity, labels::options(labels::sensitivity))}
                </div>
                <fieldset class="rows">
                    <legend>{t!(values)}</legend>
                    {(!is_new).then(|| check("s-replace", k!(values_replace), replace, Some(k!(values_replace_hint))))}
                    {move || replace.get().then(|| view! {
                        <For each=move || rows.get() key=|r| r.n let(r)>{value_row(r, rows)}</For>
                        {icon_text("btn small", Icon::Plus, k!(value_add), move || rows.update(|x| x.push(row(""))))}
                    })}
                    {problem(move || (tried.get() && !rows_ok()).then_some(k!(values_bad)))}
                </fieldset>
                {field("s-desc", k!(description), description).view()}
                <div class="row">
                    {field("s-tags", k!(tags), tags).area(2).mono().hint(k!(tags_hint)).view()}
                    {field("s-exp", k!(expires), expires).date().hint(k!(expires_hint)).view()}
                </div>
                {check("s-reason", k!(need_reason), reason, None)}
                {check("s-approval", k!(need_approval), approval, Some(k!(need_approval_hint)))}
                {move || (sensitivity.get() == Sensitivity::Critical).then(|| notice("info", t!(critical_note)))}
                {move || second.get().then(|| view! {
                    {changes::explain(weak.get())}
                    {field("s-why", k!(change_reason), why).required().view()}
                    {problem(move || (tried.get() && !why_ok()).then_some(k!(reason_short)))}
                    {problem(move || replace.get().then_some(k!(change_values_apart)))}
                })}
                {job.error_line()}
                {move || job.err.get().is_some_and(|e| e.is("forbidden")).then(|| view! {
                    <p class="hint">{t!(secret_no_right)}</p>
                })}
                <footer>
                    {button("btn", k!(cancel), move || close.run(()))}
                    <button type="submit" class="btn primary" disabled=move || job.busy.get()>
                        {move || match (job.busy.get(), second.get()) {
                            (true, _) => tx().working,
                            (false, true) => tx().change_send,
                            (false, false) => tx().save,
                        }}
                    </button>
                </footer>
            </form>
        },
    )
}

fn value_row(r: Row, rows: RwSignal<Vec<Row>>) -> impl IntoView {
    let seen = RwSignal::new(false);
    let generate = move || match browser::random(256).and_then(|b| password_from(&b, 24)) {
        Some(p) => r.value.set(p),
        None => app().say(false, k!(random_failed)),
    };
    let many = Memo::new(move |_| r.name.with(|n| long(n)));
    view! {
        <div class="value-edit">
            <input class="mono" aria-label=t!(value_name) placeholder=t!(value_name) autocomplete="off" spellcheck="false" bind:value=r.name />
            {move || if many.get() {
                view! { <textarea class="mono" rows="4" aria-label=t!(value) placeholder=t!(value) spellcheck="false" autocomplete="off" bind:value=r.value></textarea> }.into_any()
            } else {
                view! {
                    <input class="mono" type=move || if seen.get() { "text" } else { "password" } aria-label=t!(value) placeholder=t!(value)
                        autocomplete="new-password" spellcheck="false" bind:value=r.value />
                }.into_any()
            }}
            <span class="value-actions">
                {move || (!many.get()).then(|| view! {
                    <button type="button" class="icon-btn" aria-label=t!(show_typed) title=t!(show_typed) aria-pressed=move || seen.get().to_string()
                        on:click=move |_| seen.update(|s| *s = !*s)>{move || crate::icons::icon(if seen.get() { Icon::EyeOff } else { Icon::Eye })}</button>
                    {icon_button(Icon::Rotate, k!(value_generate), generate)}
                })}
                {icon_button(Icon::Trash, k!(value_remove), move || {
                    r.value.update(|v| v.zeroize());
                    rows.update(|x| x.retain(|y| y.n != r.n));
                })}
            </span>
        </div>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_there_and_back() {
        assert_eq!(day_end("1970-01-01"), Some(DAY - 1));
        for d in ["2028-02-29", "2026-12-31", "2100-03-01"] {
            assert_eq!(day_end(d).map(day_text).as_deref(), Some(d));
        }
        for bad in ["", "x-1-2", "2026-13-01", "999999999999-1-1"] {
            assert_eq!(day_end(bad), None, "{bad}");
        }
    }

    #[test]
    fn tags_from_text() {
        let t = tags_of("team = erp\n\nprod\nurl=a=b");
        assert_eq!(t.get("team").map(String::as_str), Some("erp"));
        assert_eq!(t.get("prod").map(String::as_str), Some(""));
        assert_eq!(t.get("url").map(String::as_str), Some("a=b"));
    }
}
