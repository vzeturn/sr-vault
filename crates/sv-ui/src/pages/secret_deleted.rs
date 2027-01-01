//! The removed secrets in the list, each with the day it is gone and "restore".
use crate::api;
use crate::icons::Icon;
use crate::k;
use crate::state::{app, may};
use crate::ui::{Job, icon_text, secret_name, table, when};
use leptos::prelude::*;
use sv_types::*;

pub fn rows(list: Vec<SecretMeta>, changed: Callback<()>) -> impl IntoView {
    let job = Job::new();
    let rows = list
        .into_iter()
        .map(|s| {
            let path = StoredValue::new(format!("/secrets/{}/restore", crate::util::enc(&s.id)));
            let restore = move || {
                job.run(
                    move || async move {
                        api::post::<_, SecretMeta>(&path.get_value(), &()).await
                    },
                    move |_| {
                        app().say(true, k!(restored));
                        changed.run(());
                    },
                );
            };
            view! {
                <tr>
                    <td>{secret_name(&s.name)}</td>
                    <td class="opt2">{s.deleted_at.map(when)}</td>
                    <td class="nowrap">{s.purge_at.map(when)}</td>
                    <td class="num">{may(&s, Capability::Manage).then(|| icon_text("btn small", Icon::Rotate, k!(restore), restore))}</td>
                </tr>
            }
            .into_any()
        })
        .collect();
    let heads = vec![
        (k!(col_name), ""),
        (k!(life.removed_on), "opt2"),
        (k!(life.gone_on), ""),
        (k!(restore), "num"),
    ];
    view! { {job.error_line()} {table(k!(life.removed_only), heads, rows)} }
}
