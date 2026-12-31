//! Form fields: label, hint and input belong together for screen readers.
use crate::i18n::{L, t, tx};
use crate::icons::{Icon, icon};
use crate::{k, t};
use leptos::prelude::*;

#[derive(Clone, Copy)]
pub struct Field {
    id: &'static str,
    label: L,
    value: RwSignal<String>,
    hint: Option<L>,
    kind: &'static str,
    auto: &'static str,
    mono: bool,
    rows: u32,
    required: bool,
    focus: bool,
}

/// One text field. `id` must be the only one on the page.
pub fn field(id: &'static str, label: L, value: RwSignal<String>) -> Field {
    Field {
        id,
        label,
        value,
        hint: None,
        kind: "text",
        auto: "off",
        mono: false,
        rows: 0,
        required: false,
        focus: false,
    }
}

/// The browser points at a field that is not filled in, but it cannot point at one in a closed part of the page.
fn show(e: leptos::ev::Event) {
    crate::browser::open_around(&event_target(&e));
}

impl Field {
    pub fn hint(self, l: L) -> Self {
        Field {
            hint: Some(l),
            ..self
        }
    }
    pub fn auto(self, auto: &'static str) -> Self {
        Field { auto, ..self }
    }
    pub fn number(self) -> Self {
        Field {
            kind: "number",
            ..self
        }
    }
    pub fn date(self) -> Self {
        Field {
            kind: "date",
            ..self
        }
    }
    /// Dots instead of characters, with a button to look.
    pub fn password(self) -> Self {
        Field {
            kind: "password",
            mono: true,
            ..self
        }
    }
    pub fn mono(self) -> Self {
        Field { mono: true, ..self }
    }
    pub fn area(self, rows: u32) -> Self {
        Field { rows, ..self }
    }
    pub fn required(self) -> Self {
        Field {
            required: true,
            ..self
        }
    }
    pub fn focus(self) -> Self {
        Field {
            focus: true,
            ..self
        }
    }

    pub fn view(self) -> impl IntoView {
        let Field {
            id,
            label,
            value,
            hint,
            kind,
            auto,
            mono,
            rows,
            required,
            focus,
        } = self;
        if focus {
            Effect::new(move |_| request_animation_frame(move || crate::browser::focus_id(id)));
        }
        let class = if mono { "mono" } else { "" };
        let hint_id = format!("{id}-hint");
        let described = hint.map(|_| hint_id.clone());
        let input = if rows > 0 {
            view! {
                <textarea id=id class=class rows=rows required=required autocomplete="off" spellcheck="false"
                    aria-describedby=described on:invalid=show bind:value=value></textarea>
            }
            .into_any()
        } else if kind == "password" {
            let seen = RwSignal::new(false);
            view! {
                <span class="with-eye">
                    <input id=id class=class required=required autocomplete=auto spellcheck="false" autocapitalize="off"
                        type=move || if seen.get() { "text" } else { "password" } autofocus=focus
                        aria-describedby=described on:invalid=show bind:value=value />
                    <button type="button" class="icon-btn" aria-pressed=move || seen.get().to_string()
                        aria-label=t!(show_typed) title=t!(show_typed) on:click=move |_| seen.update(|s| *s = !*s)>
                        {move || icon(if seen.get() { Icon::EyeOff } else { Icon::Eye })}
                    </button>
                </span>
            }
            .into_any()
        } else {
            let digits = auto == "one-time-code";
            view! {
                <input id=id class=class type=kind required=required autocomplete=auto spellcheck="false" autocapitalize="off"
                    inputmode=digits.then_some("numeric") maxlength=digits.then_some("6") autofocus=focus
                    aria-describedby=described on:invalid=show bind:value=value />
            }
            .into_any()
        };
        view! {
            <div class="field">
                <label for=id>{t(label)}{(!required).then(|| view! { <span class="optional">{t!(optional)}</span> })}</label>
                {input}
                {hint.map(|h| view! { <p class="hint" id=hint_id>{t(h)}</p> })}
            </div>
        }
    }
}

pub fn choice<T>(
    id: &'static str,
    label: L,
    value: RwSignal<T>,
    options: Vec<(T, L)>,
) -> impl IntoView
where
    T: Copy + PartialEq + Send + Sync + 'static,
{
    let list = StoredValue::new(options.clone());
    view! {
        <div class="field">
            <label for=id>{t(label)}</label>
            <select id=id
                prop:value=move || {
                    let v = value.get();
                    list.with_value(|l| l.iter().position(|(o, _)| *o == v)).unwrap_or(0).to_string()
                }
                on:change=move |e| {
                    let picked = event_target_value(&e).parse::<usize>().ok();
                    if let Some((v, _)) = picked.and_then(|i| list.with_value(|l| l.get(i).copied())) {
                        value.set(v);
                    }
                }>
                {options.into_iter().enumerate().map(|(i, (o, l))| view! {
                    <option value=i.to_string() selected=move || value.get_untracked() == o>{t(l)}</option>
                }).collect_view()}
            </select>
        </div>
    }
}

pub fn check(id: &'static str, label: L, value: RwSignal<bool>, hint: Option<L>) -> impl IntoView {
    let hint_id = format!("{id}-hint");
    view! {
        <div class="check">
            <input type="checkbox" id=id bind:checked=value aria-describedby=hint.map(|_| hint_id.clone()) />
            <label for=id>{t(label)}</label>
            {hint.map(|h| view! { <p class="hint" id=hint_id>{t(h)}</p> })}
        </div>
    }
}

/// Several values of one kind, as check boxes in a named group.
pub fn many<T>(legend: L, value: RwSignal<Vec<T>>, options: Vec<(T, L)>) -> impl IntoView
where
    T: Copy + PartialEq + Send + Sync + 'static,
{
    view! {
        <fieldset class="many">
            <legend>{t(legend)}</legend>
            {options.into_iter().map(|(o, l)| view! {
                <label class="pill">
                    <input type="checkbox" prop:checked=move || value.with(|v| v.contains(&o))
                        on:change=move |e| {
                            let on = event_target_checked(&e);
                            value.update(|v| {
                                v.retain(|x| *x != o);
                                if on { v.push(o); }
                            });
                        } />
                    <span>{t(l)}</span>
                </label>
            }).collect_view()}
        </fieldset>
    }
}

/// Text that appears only when the check found something. Read out at once.
pub fn problem(text: impl Fn() -> Option<L> + Send + Sync + 'static) -> impl IntoView {
    view! { <p class="problem" role="alert">{move || text().map(|l| l(tx()))}</p> }
}

pub fn segmented<T>(legend: L, value: RwSignal<T>, options: Vec<(T, L)>) -> impl IntoView
where
    T: Copy + PartialEq + Send + Sync + 'static,
{
    view! {
        <div class="segmented" role="group" aria-label=t(legend)>
            {options.into_iter().map(|(o, l)| view! {
                <button type="button" aria-pressed=move || (value.get() == o).to_string() on:click=move |_| value.set(o)>
                    {t(l)}
                </button>
            }).collect_view()}
        </div>
    }
}

/// Buttons at the end of a dialog.
pub fn dialog_end(job: crate::ui::Job, yes: L, close: Callback<()>) -> impl IntoView {
    view! {
        {job.error_line()}
        <footer>
            {crate::ui::button("btn", k!(cancel), move || close.run(()))}
            {crate::ui::submit("btn primary", yes, job)}
        </footer>
    }
}
