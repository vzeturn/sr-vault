//! Every secret with a rotation, and the services the vault can change passwords on.
use crate::forms::segmented;
use crate::i18n::t;
use crate::icons::Icon;
use crate::labels;
use crate::logic::rotation_reason;
use crate::pages::services;
use crate::route::Route;
use crate::ui::{ago, blank, fetch, page_head, secret_name, show, table, tag, when};
use crate::{browser, k};
use leptos::prelude::*;
use sv_types::*;

pub fn page() -> impl IntoView {
    // The link from a secret without a service lands on the list of services.
    let secrets = RwSignal::new(!browser::hash().ends_with("/services"));
    view! {
        {page_head(k!(nav_rotation), k!(rotation_lead),
            segmented(k!(nav_rotation), secrets, vec![(true, k!(nav_secrets)), (false, k!(rot.services))]))}
        {move || if secrets.get() { schedule().into_any() } else { services::list().into_any() }}
    }
}

fn schedule() -> impl IntoView {
    let list = fetch::<Page<SecretMeta>>(|| "/secrets?rotating=true&limit=200".into());
    show(list, |p: Page<SecretMeta>| {
        let mut items: Vec<(SecretMeta, RotationSummary)> = p
            .items
            .into_iter()
            .filter_map(|s| s.rotation.clone().map(|r| (s, r)))
            .collect();
        if items.is_empty() {
            return blank(
                Icon::Rotate,
                k!(rotations_none),
                k!(rotations_none_text),
                (),
            )
            .into_any();
        }
        // Failed ones first, then by the next run.
        items.sort_by_key(|(_, r)| {
            (
                r.state != RotationState::Failed,
                r.next_run.unwrap_or(i64::MAX),
            )
        });
        let rows = items
            .into_iter()
            .map(|(s, r)| {
                let href = Route::Secrets { folder: String::new(), id: Some(s.id.clone()) }.href();
                let to = href.clone();
                view! {
                    <tr class="opens" on:click=move |_| browser::go(&to)>
                        <td><a href=href>{secret_name(&s.name)}</a>
                            {r.last_error.as_deref().map(|e| view! { <p class="row-error">{t(rotation_reason(e))}</p> })}</td>
                        <td class="opt2">{t(labels::driver(r.driver))}</td>
                        <td>{tag(labels::rotation_tone(r.state), labels::rotation(r.state))}</td>
                        <td class="opt nowrap">{ago(r.last_success)}</td>
                        <td class="nowrap">{r.next_run.map(when)}</td>
                    </tr>
                }
                .into_any()
            })
            .collect();
        let heads = vec![
            (k!(col_name), ""),
            (k!(col_system), "opt2"),
            (k!(col_state), ""),
            (k!(last_success), "opt"),
            (k!(next_run), ""),
        ];
        table(k!(nav_rotation), heads, rows).into_any()
    })
}
