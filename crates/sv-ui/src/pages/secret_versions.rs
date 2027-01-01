//! The versions of a secret: labels, who made them, "use this version again" and labels of one's own.
use crate::api;
use crate::forms::{dialog_end, field};
use crate::i18n::{fill, tx};
use crate::icons::{Icon, icon};
use crate::labels;
use crate::secret_logic::{own_label, use_again_notes};
use crate::state::{app, may};
use crate::ui::{Fetch, Job, confirm_with, dialog, icon_text, show, when};
use crate::{k, t};
use leptos::prelude::*;
use sv_types::*;

#[derive(Clone, serde::Serialize)]
struct Label {
    label: String,
    on: bool,
}

pub fn section(
    m: &SecretMeta,
    versions: Fetch<Vec<VersionInfo>>,
    updated: Callback<()>,
) -> impl IntoView + use<> {
    let write = may(m, Capability::Write) && m.deleted_at.is_none();
    let base = StoredValue::new(format!("/secrets/{}/versions", crate::util::enc(&m.id)));
    let job = Job::new();
    // What was shown: every change names it, so nobody changes what they have not seen.
    let (revision, rotated) = (m.revision, m.rotation.is_some());
    let using = RwSignal::new(None::<(u32, bool)>);
    let labelling = RwSignal::new(None::<u32>);
    let act = Callback::new(move |()| {
        let Some((v, _)) = using.get_untracked() else {
            return;
        };
        job.run(
            move || async move {
                let at = format!("{}/{v}/current", base.get_value());
                api::post_seen::<_, SecretMeta>(&at, &(), revision).await
            },
            move |_| {
                using.set(None);
                app().say(true, k!(life.used));
                updated.run(());
            },
        );
    });
    let take = move |version: u32, label: String| {
        let body = StoredValue::new(Label { label, on: false });
        job.run(
            move || async move {
                let at = format!("{}/{version}/labels", base.get_value());
                api::post_seen::<_, SecretMeta>(&at, &body.get_value(), revision).await
            },
            move |_| updated.run(()),
        );
    };
    view! {
        <section>
            <h3>{t!(versions)}</h3>
            {move || (using.get().is_none()).then(|| job.error_line())}
            {show(versions, move |list| view! {
                <ol class="versions">
                    {list.into_iter().map(|v| {
                        let n = v.version;
                        let current = v.stages.iter().any(|s| s == "AWSCURRENT");
                        let pending = v.stages.iter().any(|s| s == "AWSPENDING");
                        view! {
                            <li>
                                <b>{move || fill(tx().version_n, &[("n", &n.to_string())])}</b>
                                <span>{when(v.created_at)}" "{move || labels::author(&v.created_by)}</span>
                                {v.stages.into_iter().map(|s| {
                                    if write && own_label(&s) {
                                        let name = s.clone();
                                        view! {
                                            <code class="stage">{s}</code>
                                            {remover(name, move |label| take(n, label))}
                                        }.into_any()
                                    } else {
                                        view! { <code class="stage">{s}</code> }.into_any()
                                    }
                                }).collect_view()}
                                {write.then(|| view! {
                                    <div class="section-tools">
                                        {(!current).then(|| icon_text("btn small", Icon::Rotate, k!(life.use_again), move || using.set(Some((n, pending)))))}
                                        {icon_text("btn small", Icon::Plus, k!(life.label_add), move || labelling.set(Some(n)))}
                                    </div>
                                })}
                            </li>
                        }
                    }).collect_view()}
                </ol>
            })}
        </section>
        {move || using.get().map(|(_, pending)| {
            let stages: &[String] = if pending { &["AWSPENDING".to_owned()] } else { &[] };
            confirm_with(k!(life.use_title), k!(life.use_text), use_again_notes(stages, rotated),
                k!(life.use_again), job, Callback::new(move |()| using.set(None)), act)
        })}
        {move || labelling.get().map(|n| add(base.get_value(), n, revision,
            Callback::new(move |()| labelling.set(None)),
            Callback::new(move |()| { labelling.set(None); updated.run(()); })))}
    }
}

/// The small cross beside a label of one's own.
fn remover(name: String, take: impl Fn(String) + Send + Sync + 'static) -> impl IntoView {
    let shown = StoredValue::new(name);
    let label = move || fill(tx().life.label_remove, &[("name", &shown.get_value())]);
    view! {
        <button type="button" class="icon-btn" aria-label=label title=label
            on:click=move |_| take(shown.get_value())>{icon(Icon::Close)}</button>
    }
}

fn add(
    base: String,
    version: u32,
    revision: u64,
    close: Callback<()>,
    done: Callback<()>,
) -> impl IntoView {
    let job = Job::new();
    let name = RwSignal::new(String::new());
    let at = StoredValue::new(format!("{base}/{version}/labels"));
    let send = move |e: leptos::ev::SubmitEvent| {
        e.prevent_default();
        let body = StoredValue::new(Label {
            label: name.get_untracked().trim().to_owned(),
            on: true,
        });
        job.run(
            move || async move {
                api::post_seen::<_, SecretMeta>(&at.get_value(), &body.get_value(), revision).await
            },
            move |_| done.run(()),
        );
    };
    let body = view! {
        <form on:submit=send>
            {field("s-label", k!(life.label_name), name).required().hint(k!(life.label_hint)).mono().view()}
            {dialog_end(job, k!(life.label_add), close)}
        </form>
    };
    dialog(k!(life.label_add), "narrow", close, body)
}
