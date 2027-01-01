//! Who has rights on one secret, by which grant, until when, and what a rule for machines takes away.
use crate::i18n::{fill, t, tx};
use crate::icons::Icon;
use crate::state::app;
use crate::ui::{Job, fetch, icon_text, show, table, tag, when};
use crate::{api, browser, k, labels, t};
use leptos::prelude::*;
use sv_types::*;

pub fn section(id: &str) -> impl IntoView + use<> {
    let path = StoredValue::new(format!("/secrets/{}/who", crate::util::enc(id)));
    let who = fetch::<WhoMay>(move || path.get_value());
    let job = Job::new();
    let export = move || {
        job.run(
            move || async move { api::get_raw(&format!("{}/export", path.get_value())).await },
            move |body| {
                if browser::save("who-has-rights.csv", &body) {
                    app().say(true, k!(exported));
                }
            },
        );
    };
    view! {
        <section>
            <div class="section-head">
                <h3>{t!(rules.who_tab)}</h3>
                <div class="section-tools">{icon_text("btn small", Icon::Download, k!(rules.who_export), export)}</div>
            </div>
            {job.error_line()}
            {show(who, |w| {
                if w.rows.is_empty() {
                    return view! { <p class="quiet">{t!(rules.who_nobody)}</p> }.into_any();
                }
                let heads = vec![
                    (k!(rules.who_holder), ""),
                    (k!(rules.who_rights), ""),
                    (k!(rules.who_by), ""),
                    (k!(rules.who_taken), ""),
                ];
                table(k!(rules.who_tab), heads, w.rows.into_iter().map(row).collect()).into_any()
            })}
        </section>
    }
}

fn row(h: Holder) -> AnyView {
    let kind = labels::subject(h.kind);
    view! {
        <tr>
            <td>
                <b>{h.display}</b>
                <p class="hint">{t(kind)}</p>
                {h.off.then(|| tag("plain", k!(rules.who_off)))}
                {h.groups_unknown.then(|| view! { <p class="hint">{t!(rules.who_groups_unknown)}</p> })}
            </td>
            <td>{rights(h.capabilities)}</td>
            <td>{h.grants.into_iter().map(ground).collect_view()}</td>
            <td>
                {h.taken.into_iter().map(|taken| {
                    let action = StoredValue::new(taken.action);
                    let always = taken.always;
                    let words = move || {
                        let t = &tx().rules;
                        let form = if always { t.who_always } else { t.who_sometimes };
                        action.with_value(|a| fill(form, &[("action", a)]))
                    };
                    view! { <p>{words}</p> }
                }).collect_view()}
            </td>
        </tr>
    }
    .into_any()
}

fn rights(list: Vec<Capability>) -> impl IntoView {
    let list = StoredValue::new(list);
    move || {
        list.with_value(|l| {
            let names: Vec<&str> = l.iter().map(|c| labels::capability(*c)(tx())).collect();
            names.join(", ")
        })
    }
}

fn ground(g: Ground) -> impl IntoView {
    let folder = StoredValue::new(g.folder);
    let place = move || {
        folder.with_value(|f| match f.as_str() {
            "/" => tx().rules.who_all.to_owned(),
            f if f.starts_with('#') => tx().rules.who_here.to_owned(),
            f => fill(tx().rules.who_folder, &[("path", f)]),
        })
    };
    let kind = labels::subject(g.subject_kind);
    view! {
        <p>
            <span>{t(kind)}" "<b>{g.subject_display}</b>", "{place}": "</span>
            {rights(g.capabilities)}
            {g.system_role.map(|r| { let role = labels::role(r); view! { " "{t(role)} } })}
            <span class="hint">" ("{match g.expires_at {
                Some(at) => view! { {t!(rules.who_until)}" "{when(at)} }.into_any(),
                None => t!(rules.who_no_end).into_any(),
            }}")"</span>
        </p>
    }
}
