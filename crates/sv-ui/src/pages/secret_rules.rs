//! Rules for machines of one secret: what they say, a form for the usual cases and the text for the experts.
use crate::api::{self, Verb};
use crate::forms::{choice, field};
use crate::i18n::{Lang, fill, tx};
use crate::icons::Icon;
use crate::rules_logic::{place, sentence, words};
use crate::said::said;
use crate::state::app;
use crate::ui::{Fetch, Job, confirm, fetch, icon_text, notice, show};
use crate::{k, t};
use leptos::prelude::*;
use sv_types::*;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Machines,
    Networks,
    Label,
    Tag,
}

#[derive(Clone, Copy)]
struct Form {
    kind: RwSignal<Kind>,
    machines: RwSignal<Vec<String>>,
    networks: RwSignal<String>,
    label: RwSignal<String>,
    key: RwSignal<String>,
    value: RwSignal<String>,
    refused: RwSignal<Option<NotAdded>>,
}

impl Form {
    fn new() -> Self {
        Self {
            kind: RwSignal::new(Kind::Machines),
            machines: RwSignal::new(Vec::new()),
            networks: RwSignal::new(String::new()),
            label: RwSignal::new("AWSCURRENT".to_owned()),
            key: RwSignal::new(String::new()),
            value: RwSignal::new(String::new()),
            refused: RwSignal::new(None),
        }
    }

    fn rule(&self) -> RuleForm {
        let trim = |s: RwSignal<String>| s.get_untracked().trim().to_owned();
        match self.kind.get_untracked() {
            Kind::Machines => RuleForm::OnlyMachines(self.machines.get_untracked()),
            Kind::Networks => RuleForm::OnlyNetworks(words(&self.networks.get_untracked())),
            Kind::Label => RuleForm::OnlyLabel(trim(self.label)),
            Kind::Tag => RuleForm::NotTag(trim(self.key), trim(self.value)),
        }
    }
}

pub fn section(id: &str, updated: Callback<()>) -> impl IntoView + use<> {
    let path = StoredValue::new(format!("/secrets/{}/rules", crate::util::enc(id)));
    let rules = fetch::<Rules>(move || path.get_value());
    view! {
        <section>
            <h3>{t!(rules.tab)}</h3>
            {notice("info", t!(rules.note))}
            {show(rules, move |r| shown(path, r, rules, updated))}
        </section>
    }
}

fn shown(
    path: StoredValue<String>,
    r: Rules,
    rules: Fetch<Rules>,
    updated: Callback<()>,
) -> impl IntoView {
    let job = Job::new();
    let removing = RwSignal::new(false);
    let editing = RwSignal::new(!r.readable);
    let text = RwSignal::new(r.policy.clone().unwrap_or_default());
    let found = RwSignal::new(None::<RuleCheck>);
    let form = Form::new();
    let old = StoredValue::new(r.policy.clone());
    let readable = r.readable;
    let revision = r.revision;
    let stored = r.policy.is_some();
    // A check holds for the text that was checked, not for what is typed afterwards.
    Effect::new(move |_| {
        text.track();
        found.set(None);
    });
    let save = move |policy: String| {
        let body = StoredValue::new(RulesInput {
            policy,
            expected: Some(revision),
        });
        job.run(
            move || async move {
                api::send::<_, Rules>(Verb::Put, &path.get_value(), &body.get_value()).await
            },
            move |_| {
                app().say(true, k!(rules.saved));
                rules.reload();
                updated.run(());
            },
        );
    };
    let add = move |e: leptos::ev::SubmitEvent| {
        e.prevent_default();
        let written = add_rule(old.get_value().as_deref(), &form.rule());
        form.refused.set(written.as_ref().err().copied());
        if let Ok(policy) = written {
            save(policy);
        }
    };
    let check = move || {
        let body = StoredValue::new(RulesInput {
            policy: text.get_untracked(),
            expected: None,
        });
        job.run(
            move || async move {
                let at = format!("{}/check", path.get_value());
                api::post::<_, RuleCheck>(&at, &body.get_value()).await
            },
            move |answer| found.set(Some(answer)),
        );
    };
    let remove = Callback::new(move |()| {
        job.run(
            move || async move {
                api::delete(&format!("{}?revision={revision}", path.get_value())).await
            },
            move |()| {
                removing.set(false);
                app().say(true, k!(rules.removed));
                rules.reload();
                updated.run(());
            },
        );
    });
    view! {
        {(!r.readable).then(|| notice("bad", t!(rules.unreadable)))}
        {(!stored).then(|| view! { <p class="quiet">{t!(rules.none)}</p> })}
        {sentences(r.statements)}
        {move || (!removing.get()).then(|| job.error_line())}
        {readable.then(|| view! {
            <form on:submit=add>
                {choice("rule-kind", k!(rules.form), form.kind, vec![
                    (Kind::Machines, k!(rules.only_machines)),
                    (Kind::Networks, k!(rules.only_networks)),
                    (Kind::Label, k!(rules.only_label)),
                    (Kind::Tag, k!(rules.not_tag)),
                ])}
                {inputs(form, r.machines)}
                {move || form.refused.get().map(|why| notice("warn", match why {
                    NotAdded::Unfit => t!(rules.incomplete),
                    NotAdded::Twice => t!(rules.twice),
                }))}
                <div class="section-tools">
                    <button type="submit" class="btn small" disabled=move || job.busy.get()>{t!(rules.add)}</button>
                </div>
            </form>
        })}
        <div class="section-tools">
            {icon_text("btn small", Icon::Edit, k!(rules.edit), move || editing.update(|e| *e = !*e))}
            {stored.then(|| icon_text("btn small quiet-danger", Icon::Trash, k!(rules.remove), move || removing.set(true)))}
        </div>
        {move || editing.get().then(|| view! {
            <form on:submit=move |e: leptos::ev::SubmitEvent| { e.prevent_default(); save(text.get_untracked()); }>
                {field("rule-text", k!(rules.text), text).area(14).mono().required().view()}
                {move || found.get().map(checked)}
                <div class="section-tools">
                    <button type="button" class="btn small" disabled=move || job.busy.get() on:click=move |_| check()>{t!(rules.check)}</button>
                    <button type="submit" class="btn small primary" disabled=move || job.busy.get()>{t!(rules.save)}</button>
                </div>
            </form>
        })}
        {move || removing.get().then(|| confirm(k!(rules.remove_title), k!(rules.remove_text), k!(rules.remove), job,
            Callback::new(move |()| removing.set(false)), remove))}
    }
}

fn sentences(statements: Vec<RuleStatement>) -> impl IntoView {
    let list = StoredValue::new(statements);
    view! {
        <ul>
            {move || list.with_value(|l| l.iter().map(|s| view! { <li>{sentence(tx(), s)}</li> }).collect_view())}
        </ul>
    }
}

fn inputs(form: Form, machines: Vec<String>) -> impl IntoView {
    let machines = StoredValue::new(machines);
    move || {
        match form.kind.get() {
        Kind::Machines => view! {
            <fieldset class="many">
                <legend>{t!(rules.machines)}</legend>
                {machines.get_value().into_iter().map(|name| picker(form.machines, name)).collect_view()}
            </fieldset>
        }
        .into_any(),
        Kind::Networks => field("rule-nets", k!(rules.networks), form.networks)
            .mono()
            .view()
            .into_any(),
        Kind::Label => field("rule-label", k!(rules.label_name), form.label)
            .mono()
            .view()
            .into_any(),
        Kind::Tag => view! {
            {field("rule-key", k!(rules.tag_key), form.key).mono().view()}
            {field("rule-value", k!(rules.tag_value), form.value).mono().view()}
        }
        .into_any(),
    }
    }
}

fn picker(picked: RwSignal<Vec<String>>, name: String) -> impl IntoView {
    let own = StoredValue::new(name.clone());
    view! {
        <label class="pill">
            <input type="checkbox" prop:checked=move || picked.with(|p| p.contains(&own.get_value()))
                on:change=move |e| {
                    let on = event_target_checked(&e);
                    picked.update(|p| {
                        p.retain(|n| *n != own.get_value());
                        if on { p.push(own.get_value()); }
                    });
                } />
            <span>{name}</span>
        </label>
    }
}

/// What the check found: each finding with its place, or what the text says.
fn checked(c: RuleCheck) -> impl IntoView {
    if c.findings.is_empty() {
        return view! {
            {notice("good", t!(rules.accepted))}
            {sentences(c.statements)}
        }
        .into_any();
    }
    c.findings
        .into_iter()
        .map(|f| {
            let f = StoredValue::new(f);
            let words = move || {
                f.with_value(|f| {
                    let lang = app().lang.get();
                    let why = match lang {
                        Lang::En => f.message.clone(),
                        Lang::Vi => said(lang, &f.message).unwrap_or_else(|| f.message.clone()),
                    };
                    match place(tx(), f) {
                        Some(at) => fill("{at}: {why}", &[("at", &at), ("why", &why)]),
                        None => why,
                    }
                })
            };
            notice("bad", words)
        })
        .collect_view()
        .into_any()
}
