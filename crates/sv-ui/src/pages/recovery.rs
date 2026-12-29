//! After a recovery of the vault: the page that waits for the console, the note about ways that are off, and the rows
//! that an owner confirms or removes. No share of the recovery is ever entered here.
use crate::gate::frame;
use crate::i18n::{L, fill, t, tx};
use crate::signin::after_step_up;
use crate::state::app;
use crate::ui::{Job, Load, button, confirm, fail_text, fetch, notice};
use crate::{api, k, t};
use leptos::prelude::*;
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;
use sv_types::recovery::{OffChain, OffIds, OffItem, OffKind, OffResult};

/// The page while the server waits for its recovery. It asks for the state again until that is over.
pub fn waiting() -> impl IntoView {
    if let Ok(timer) = set_interval_with_handle(|| app().load_status(), Duration::from_secs(5)) {
        on_cleanup(move || timer.clear());
    }
    frame(
        view! { <h2>{t!(rec.side_title)}</h2><p>{t!(rec.side_text)}</p> },
        view! {
            <div class="stack">
                <h1>{t!(rec.wait_title)}</h1>
                {notice("warn", t!(place.recovery_wait))}
                <p class="quiet">{t!(rec.wait_after)}</p>
            </div>
        },
    )
}

/// The ways that are off, by their names on the pages. A way this page does not know is named as the server names it.
pub fn way_names(off: &[String], sso_label: &str, ldap: &str) -> String {
    let names: Vec<&str> = off
        .iter()
        .map(|w| match w.as_str() {
            "ldap" => ldap,
            "saml" if !sso_label.is_empty() => sso_label,
            "saml" => "SAML",
            "microsoft" => "Microsoft",
            other => other,
        })
        .collect();
    names.join(", ")
}

/// The sign-in page says which ways are off since the recovery, and what to use.
pub fn off_ways(off: Vec<String>, sso_label: String) -> Option<impl IntoView> {
    (!off.is_empty()).then(|| {
        notice("warn", move || {
            let ways = way_names(&off, &sso_label, tx().rec.way_ldap);
            fill(tx().rec.off_ways, &[("ways", &ways)])
        })
    })
}

/// One row. `lost`: its record is damaged or gone, so it can only be removed.
#[derive(Clone, Debug, PartialEq)]
pub struct Row {
    pub item: OffItem,
    pub lost: bool,
}

#[derive(serde::Deserialize)]
struct Answer {
    items: Vec<serde_json::Value>,
    most_ids: u32,
}

/// Reads the list of the server. A row that cannot be read makes the whole list fail, never a shorter list.
pub fn rows(answer: serde_json::Value) -> Result<(Vec<Row>, usize), serde_json::Error> {
    let answer: Answer = serde_json::from_value(answer)?;
    let row = |v: serde_json::Value| {
        serde_json::from_value(v).map(|item: OffItem| Row {
            lost: item.lost,
            item,
        })
    };
    let items = answer.items.into_iter().map(row);
    Ok((items.collect::<Result<_, _>>()?, answer.most_ids as usize))
}

/// The ids of one call: of the picked rows that the list still has, at most as many as the server takes. A lost row is
/// never sent to confirm.
pub fn to_send(list: &[Row], picked: &BTreeSet<String>, most: usize, confirm: bool) -> Vec<String> {
    list.iter()
        .filter(|r| picked.contains(&r.item.id) && !(confirm && r.lost))
        .map(|r| r.item.id.clone())
        .take(most)
        .collect()
}

/// What to say at a row that the server did not take.
pub fn refusal(code: &str) -> Option<L> {
    Some(match code {
        "conflict" => k!(rec.conflict),
        "not_found" => k!(rec.decided),
        _ => return None,
    })
}

pub fn kind_name(kind: OffKind) -> L {
    match kind {
        OffKind::Grant => k!(rec.k_grant),
        OffKind::Secret => k!(rec.k_secret),
        OffKind::Account => k!(rec.k_account),
        OffKind::SecondFactor => k!(rec.k_factor),
        OffKind::PersonLink => k!(rec.k_link),
        OffKind::Machine => k!(rec.k_machine),
        OffKind::MachineIndex => k!(rec.k_machine_index),
        OffKind::MachineKey => k!(rec.k_machine_key),
        OffKind::MicrosoftKeys => k!(rec.k_ms_keys),
        OffKind::Setting => k!(rec.k_setting),
        OffKind::Brand => k!(rec.k_brand),
        OffKind::Other => k!(rec.k_other),
    }
}

/// The owner's list on the overview. Nothing at all for others, and when nothing waits.
pub fn unproven() -> impl IntoView {
    if !app().me.with_untracked(|m| {
        m.as_ref()
            .is_some_and(|m| m.roles.contains(&sv_types::SystemRole::Owner))
    }) {
        return None;
    }
    let list = fetch::<serde_json::Value>(|| "/recovery/unproven".into());
    let picked = RwSignal::new(BTreeSet::<String>::new());
    let said = RwSignal::new(BTreeMap::<String, String>::new());
    let removing = RwSignal::new(None::<Vec<String>>);
    let job = Job::new();
    let send = Callback::new(move |(ids, confirming): (Vec<String>, bool)| {
        job.run(
            move || {
                let body = OffIds { ids: ids.clone() };
                let path = if confirming {
                    "/recovery/confirm"
                } else {
                    "/recovery/remove"
                };
                async move { api::post::<_, Vec<OffResult>>(path, &body).await }
            },
            move |results: Vec<OffResult>| {
                removing.set(None);
                let failed: BTreeMap<String, String> = results
                    .iter()
                    .filter(|r| !r.done)
                    .map(|r| (r.id.clone(), r.code.clone()))
                    .collect();
                if failed.is_empty() {
                    app().say(
                        true,
                        if confirming {
                            k!(rec.done_confirm)
                        } else {
                            k!(rec.done_remove)
                        },
                    );
                }
                said.set(failed);
                picked.set(BTreeSet::new());
                list.reload();
            },
        );
    });
    // Each call takes a fresh second factor.
    let confirm_ids = move |ids: Vec<String>| {
        if !ids.is_empty() {
            after_step_up(Callback::new(move |()| send.run((ids.clone(), true))));
        }
    };
    let ask_remove = move |ids: Vec<String>| {
        if !ids.is_empty() {
            after_step_up(Callback::new(move |()| removing.set(Some(ids.clone()))));
        }
    };
    Some(view! {
        {move || match list.data.get() {
            Load::Ready(v) => match rows(v) {
                Ok((items, _)) if items.is_empty() => None,
                Ok((items, most)) => Some(section(items, most, picked, said, confirm_ids, ask_remove).into_any()),
                Err(_) => Some(notice("bad", fail_text(api::Fail::new("bad_answer"))).into_any()),
            },
            Load::Fail(e) => Some(notice("bad", fail_text(e)).into_any()),
            Load::Wait => None,
        }}
        {job.error_line()}
        {move || removing.get().map(|ids| confirm(
            k!(rec.remove_title),
            k!(rec.remove_text),
            k!(rec.remove),
            job,
            Callback::new(move |()| removing.set(None)),
            Callback::new(move |()| send.run((ids.clone(), false))),
        ))}
    })
}

fn section(
    items: Vec<Row>,
    most: usize,
    picked: RwSignal<BTreeSet<String>>,
    said: RwSignal<BTreeMap<String, String>>,
    confirm_ids: impl Fn(Vec<String>) + Copy + Send + Sync + 'static,
    ask_remove: impl Fn(Vec<String>) + Copy + Send + Sync + 'static,
) -> impl IntoView {
    let all: BTreeSet<String> = items.iter().map(|r| r.item.id.clone()).collect();
    let list = StoredValue::new(items.clone());
    let chosen = move |confirming| {
        list.with_value(|l| picked.with_untracked(|p| to_send(l, p, most, confirming)))
    };
    let many = items.len() > most;
    view! {
        <section class="sheet waiting unproven">
            <h2>{t!(rec.title)}</h2>
            <p class="lead">{t!(rec.lead)}</p>
            {many.then(|| notice("info", move || fill(tx().rec.at_most, &[("n", &most.to_string())])))}
            <p><label class="pill">
                <input type="checkbox" on:change=move |e| {
                    picked.set(if event_target_checked(&e) { all.clone() } else { BTreeSet::new() });
                }/>
                <span>{t!(rec.all)}</span>
            </label></p>
            <ul class="keys">
                {items.into_iter().map(|r| row(r, picked, said, confirm_ids, ask_remove)).collect_view()}
            </ul>
            <div class="actions">
                {button("btn primary", k!(rec.confirm_picked), move || confirm_ids(chosen(true)))}
                {button("btn quiet-danger", k!(rec.remove_picked), move || ask_remove(chosen(false)))}
            </div>
        </section>
    }
}

fn row(
    r: Row,
    picked: RwSignal<BTreeSet<String>>,
    said: RwSignal<BTreeMap<String, String>>,
    confirm_ids: impl Fn(Vec<String>) + Copy + Send + Sync + 'static,
    ask_remove: impl Fn(Vec<String>) + Copy + Send + Sync + 'static,
) -> impl IntoView {
    let Row { item, lost } = r;
    let id = StoredValue::new(item.id.clone());
    let name = item.name.clone();
    let grant = item.grant.as_ref().map(|g| {
        let can: Vec<String> = g.capabilities.iter().map(|c| format!("{c:?}")).collect();
        let role = g.system_role.map(|r| format!("{r:?}"));
        let what: Vec<String> = role.into_iter().chain(can).collect();
        format!(
            "{} · /{} · {}",
            g.subject_display,
            g.folder,
            what.join(", ")
        )
    });
    let hint: Option<L> = match item.chain {
        OffChain::Nothing => None,
        OffChain::Changed => Some(k!(rec.hint_changed)),
        OffChain::Removed => Some(k!(rec.hint_removed)),
    };
    let details = (!lost).then(|| {
        item.details
            .into_iter()
            .map(|(k, v)| view! { <dt>{k}</dt><dd>{v}</dd> })
            .collect_view()
    });
    let is_picked = move || id.with_value(|id| picked.with(|p| p.contains(id)));
    view! {
        <li>
            <label class="pill">
                <input type="checkbox" prop:checked=is_picked on:change=move |e| {
                    let on = event_target_checked(&e);
                    picked.update(|p| {
                        let id = id.get_value();
                        if on { p.insert(id); } else { p.remove(&id); }
                    });
                }/>
                <span>{t(kind_name(item.kind))}</span>
            </label>
            <strong>{move || if name.is_empty() { tx().rec.no_name.to_owned() } else { name.clone() }}</strong>
            <dl class="facts">
                {grant.map(|g| view! { <dt>{t!(rec.k_grant)}</dt><dd>{g}</dd> })}
                {details}
            </dl>
            {lost.then(|| notice("bad", t!(rec.lost)))}
            {hint.map(|h| view! { <p class="quiet">{t(h)}</p> })}
            {move || id.with_value(|id| said.with(|s| s.get(id).cloned())).map(|code| match refusal(&code) {
                Some(words) => notice("warn", t(words)).into_any(),
                None => notice("warn", fail_text(api::Fail::new(&code))).into_any(),
            })}
            <div class="actions">
                {(!lost).then(|| button("btn", k!(rec.confirm), move || confirm_ids(vec![id.get_value()])))}
                {button("btn quiet-danger", k!(rec.remove), move || ask_remove(vec![id.get_value()]))}
            </div>
        </li>
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use serde_json::json;

    fn item(id: &str) -> serde_json::Value {
        json!({"id": id, "kind": "account", "name": "a", "chain": "nothing", "grant": null, "details": {}, "lost": false})
    }

    fn list(items: Vec<serde_json::Value>) -> (Vec<Row>, usize) {
        rows(json!({"items": items, "most_ids": 2})).unwrap()
    }

    #[test]
    fn a_row_that_is_lost_or_unclear_cannot_be_confirmed() {
        let mut marked = [item("1"), item("2"), item("3"), item("4")];
        marked[1]["lost"] = json!(true);
        marked[2]["lost"] = json!(true);
        let (got, _) = list(marked.to_vec());
        let lost: Vec<bool> = got.iter().map(|r| r.lost).collect();
        assert_eq!(lost, [false, true, true, false]);
        let all: BTreeSet<String> = got.iter().map(|r| r.item.id.clone()).collect();
        assert_eq!(to_send(&got, &all, 10, true), ["1", "4"]);
        assert_eq!(to_send(&got, &all, 10, false), ["1", "2", "3", "4"]);
        // Not a plain yes or no: the whole list fails, no row is shown as one that can be confirmed.
        for unclear in [json!("yes"), json!(null)] {
            marked[2]["lost"] = unclear;
            assert!(rows(json!({"items": marked, "most_ids": 2})).is_err());
        }
        marked[2].as_object_mut().unwrap().remove("lost");
        assert!(rows(json!({"items": marked, "most_ids": 2})).is_err());
    }

    #[test]
    fn one_call_takes_no_more_ids_than_the_server_says() {
        let (got, most) = list(vec![item("1"), item("2"), item("3")]);
        let picked: BTreeSet<String> = ["1", "2", "3", "gone"].map(String::from).into();
        assert_eq!(to_send(&got, &picked, most, true), ["1", "2"]);
        assert!(to_send(&got, &BTreeSet::new(), most, false).is_empty());
    }

    #[test]
    fn a_row_that_cannot_be_read_fails_the_list() {
        let bad = json!({"items": [item("1"), {"id": "2"}], "most_ids": 2});
        assert!(rows(bad).is_err());
    }

    #[test]
    fn every_way_that_is_off_is_named() {
        let off = ["saml", "ldap", "microsoft", "later"].map(String::from);
        assert_eq!(
            way_names(&off, "Company", "domain account"),
            "Company, domain account, Microsoft, later"
        );
    }
}
