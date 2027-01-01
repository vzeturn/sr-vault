//! Evidence of the controls: the regular chain check, drills of the restore, separation of duties.
use crate::api;
use crate::i18n::{L, fill, tx};
use crate::state::app;
use crate::ui::{Job, button, fetch, show, table, tag, when};
use crate::{k, t};
use leptos::ev::SubmitEvent;
use leptos::prelude::*;
use sv_types::*;
use zeroize::Zeroize;

/// The last check with its time, as the audit page and the first page show it.
pub fn chain_line(last: Option<ChainCheck>) -> impl IntoView {
    match last {
        None => view! { <p class="hint">{t!(ctl.chain_never)}</p> }.into_any(),
        Some(c) => {
            let n = c.first_bad_seq.unwrap_or(0);
            let stale = untrack(|| app().now()) - c.time > 48 * 3_600_000;
            let words = move || {
                if c.ok {
                    fill(tx().ctl.chain_ok, &[("n", &c.checked.to_string())])
                } else {
                    fill(tx().ctl.chain_bad, &[("n", &n.to_string())])
                }
            };
            view! {
                <p class=if c.ok && !stale { "hint" } else { "warn" }>
                    {t!(ctl.chain_title)}": "{when(c.time)}" "{words}
                    {(!c.compared).then(|| view! { " "{t!(ctl.chain_not_compared)} })}
                    {stale.then(|| view! { " "{t!(ctl.chain_stale)} })}
                </p>
            }
            .into_any()
        }
    }
}

pub fn chain_panel() -> impl IntoView {
    let found = fetch::<ChainCheckState>(|| "/audit/check".into());
    show(found, |x: ChainCheckState| chain_line(x.last))
}

const EVERY: [(u32, L); 4] = [
    (0, k!(ctl.every_off)),
    (30, k!(ctl.every_30)),
    (90, k!(ctl.every_90)),
    (180, k!(ctl.every_180)),
];

/// Part of the backup settings. The shares go the same way as for a restore.
pub fn drills() -> impl IntoView {
    let list = fetch::<Drills>(|| "/drills".into());
    let waiting = fetch::<RestoreState>(|| "/restore".into());
    let share = RwSignal::new(String::new());
    on_cleanup(move || {
        share.try_update(|s| s.zeroize());
    });
    let job = Job::new();
    let both = move || {
        waiting.reload();
        list.reload();
    };
    // A refused share may have made the vault drop the drill: ask again.
    Effect::new(move |_| {
        if job.err.get().is_some() {
            share.update(|s| s.zeroize());
            both();
        }
    });
    let owner = app().has_role(&[SystemRole::Owner]);
    let start = move || {
        job.run(
            || async { api::post::<_, RestoreState>("/drills", &serde_json::json!({})).await },
            move |_| both(),
        );
    };
    let cancel = move || {
        job.run(|| async { api::delete("/restore").await }, move |_| both());
    };
    let send = move |e: SubmitEvent| {
        e.prevent_default();
        job.run(
            move || {
                let body = admin::RestoreShareRequest {
                    share: share.get_untracked().trim().to_owned(),
                    drill: true,
                };
                async move { api::post::<_, RestoreState>("/restore/shares", &body).await }
            },
            move |_| {
                share.update(|s| s.zeroize());
                both();
            },
        );
    };
    let shares = move |x: RestoreState| {
        if !owner {
            return ().into_any();
        }
        if !(x.waiting && x.drill) {
            return button("btn", k!(ctl.drill_start), start).into_any();
        }
        let given = x.given.to_string();
        view! {
            <form class="stack" on:submit=send>
                <p>{move || fill(tx().ctl.drill_given, &[("n", &given)])}</p>
                <label for="drill-share">{t!(ctl.drill_share)}</label>
                <input id="drill-share" type="password" class="mono" autocomplete="off"
                    prop:value=move || share.get()
                    on:input=move |e| share.set(event_target_value(&e)) />
                <button type="submit" class="btn primary">{t!(ctl.drill_send)}</button>
                {button("btn", k!(ctl.drill_cancel), cancel)}
            </form>
        }
        .into_any()
    };
    let records = move |x: Drills| {
        let every = x.every_days;
        let choose = move |e: leptos::ev::Event| {
            let every_days = event_target_value(&e).parse().unwrap_or(30);
            job.run(
                move || async move {
                    let body = DrillSettings { every_days };
                    api::send::<_, DrillSettings>(crate::api::Verb::Put, "/settings/drill", &body)
                        .await
                },
                move |_| list.reload(),
            );
        };
        let options = EVERY
            .into_iter()
            .map(|(n, label)| {
                view! { <option value=n.to_string() selected=n == every>{crate::i18n::t(label)}</option> }
            })
            .collect_view();
        let rows: Vec<AnyView> = x.records.into_iter().map(row).collect();
        view! {
            <div class="filters">
                <label class="stacked">
                    <span>{t!(ctl.drill_every)}</span>
                    <select disabled=!owner on:change=choose>{options}</select>
                </label>
            </div>
            {if rows.is_empty() {
                view! { <p class="hint">{t!(ctl.drill_none)}</p> }.into_any()
            } else {
                let heads = vec![
                    (k!(ctl.col_time), ""),
                    (k!(ctl.col_who), "opt"),
                    (k!(ctl.col_backup), "opt"),
                    (k!(ctl.col_result), ""),
                    (k!(ctl.col_counts), "opt2"),
                    (k!(ctl.col_seconds), "num opt"),
                ];
                table(k!(ctl.drill_title), heads, rows).into_any()
            }}
        }
    };
    view! {
        <section class="part">
            <h2>{t!(ctl.drill_title)}</h2>
            <p class="hint">{t!(ctl.drill_lead)}</p>
            {show(waiting, shares)}
            {job.error_line()}
            {show(list, records)}
        </section>
    }
}

fn row(r: DrillRecord) -> AnyView {
    let why = r.why;
    let counts = format!(
        "{} / {} / {} / {} / {}",
        r.secrets, r.versions, r.grants, r.accounts, r.audit_records
    );
    let (tone, result) = if r.ok {
        ("good", k!(ctl.passed))
    } else {
        ("bad", k!(ctl.failed))
    };
    view! {
        <tr>
            <td>{when(r.time)}</td>
            <td class="opt">{r.who}</td>
            <td class="opt">{when(r.backup_time)}</td>
            <td>{tag(tone, result)}" "{move || crate::said::said(app().lang.get(), &why).unwrap_or_else(|| why.clone())}</td>
            <td class="opt2 mono">{counts}</td>
            <td class="num opt">{r.duration_ms.div_ceil(1000)}</td>
        </tr>
    }
    .into_any()
}

/// A rule the page does not know is shown by its name.
fn rule_words(rule: &str) -> Option<L> {
    Some(match rule {
        "owner_auditor" => k!(ctl.rule_owner_auditor),
        "admin_reads" => k!(ctl.rule_admin_reads),
        "services_approver" => k!(ctl.rule_services_approver),
        "own_requests" => k!(ctl.rule_own_requests),
        "one_owner" => k!(ctl.rule_one_owner),
        _ => return None,
    })
}

pub fn separation() -> impl IntoView {
    let found = fetch::<Separation>(|| "/separation".into());
    let table_of = |x: Separation| {
        if x.lines.is_empty() {
            return view! { <p class="hint">{t!(ctl.sep_none)}</p> }.into_any();
        }
        let rows: Vec<AnyView> = x
            .lines
            .into_iter()
            .map(|l| {
                let words = rule_words(&l.rule);
                let rule = l.rule;
                let since = match l.since {
                    Some(at) => when(at).into_any(),
                    None => view! { {t!(ctl.unknown)} }.into_any(),
                };
                let kept = match l.kept_at {
                    Some(at) => when(at).into_any(),
                    None => view! { {t!(ctl.not_kept)} }.into_any(),
                };
                view! {
                    <tr>
                        <td>{l.person}</td>
                        <td>
                            {move || words.map_or_else(|| rule.clone(), |w| w(tx()).to_owned())}
                            " "<span class="mono">{l.detail}</span>
                        </td>
                        <td class="opt">{since}</td>
                        <td class="opt">{kept}</td>
                    </tr>
                }
                .into_any()
            })
            .collect();
        let heads = vec![
            (k!(ctl.col_person), ""),
            (k!(ctl.col_rule), ""),
            (k!(ctl.col_since), "opt"),
            (k!(ctl.col_kept), "opt"),
        ];
        table(k!(ctl.sep_tab), heads, rows).into_any()
    };
    view! {
        <section class="part">
            <p class="hint">{t!(ctl.sep_lead)}</p>
            {show(found, table_of)}
        </section>
    }
}
