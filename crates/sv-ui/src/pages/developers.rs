//! "For developers": the ways in, the code, what protects a secret, cutting access, the reads and the errors.
use crate::forms::{field, segmented};
use crate::i18n::{L, t};
use crate::route::Route;
use crate::state::{app, may};
use crate::ui::{fetch, page_head, show, table};
use crate::util::{enc, query};
use crate::{browser, k, t};
use leptos::prelude::*;
use sv_samples::{Engine, Lang, Request, Way};
use sv_types::*;

/// The made-up name in the code. The person puts in their own, or opens the secret for code that fits it.
const EXAMPLE: &str = "app/database";

pub fn page() -> impl IntoView {
    let search = RwSignal::new(String::new());
    let list =
        fetch::<Page<SecretMeta>>(move || format!("/secrets{}", query(&[("q", &search.get())])));
    view! {
        {page_head(k!(dev.title), k!(dev.lead), ())}
        {ways()}
        {code()}
        {protects()}
        {cut(list)}
        {reads(search, list)}
        {failures()}
    }
}

fn ways() -> impl IntoView {
    let way = |title: L, when: L| view! { <li><b>{t(title)}</b><p>{t(when)}</p></li> };
    view! {
        <section class="sheet">
            <h2>{t!(dev.ways)}</h2>
            <ol class="stack">
                {way(k!(dev.way_token), k!(dev.way_token_when))}
                {way(k!(dev.way_aws), k!(dev.way_aws_when))}
                {way(k!(dev.way_secret), k!(dev.way_secret_when))}
            </ol>
            {move || if Route::Machines.open_to(&app().roles.get()) {
                view! { <p><a class="btn" href=Route::Machines.href()>{t!(dev.make_here)}</a></p> }.into_any()
            } else {
                view! { <p class="hint">{t!(dev.make_ask)}</p> }.into_any()
            }}
        </section>
    }
}

/// The code for the example login, made here from the same source as the one of a secret.
fn made(lang: Lang, way: Way, origin: &str) -> Option<SecretSample> {
    let made = sv_samples::sample(&Request {
        lang,
        way,
        kind: SecretKind::Login,
        engine: Some(Engine::Postgres),
        origin,
        name: EXAMPLE,
        fields: &["username", "password"],
        rotating: true,
    })
    .ok()?;
    Some(SecretSample {
        file: made.file,
        code: made.code,
        install: made.install,
        notes: made.notes.iter().map(|n| n.key().to_owned()).collect(),
    })
}

/// The address in the code. The mock is served without TLS, which no sample takes.
fn origin() -> String {
    if cfg!(feature = "mock") {
        "https://vault.corp.example".into()
    } else {
        browser::origin()
    }
}

fn code() -> impl IntoView {
    let lang = RwSignal::new(Lang::CSharp);
    let way = RwSignal::new(Way::Rest);
    let langs: Vec<(Lang, L)> = vec![
        (Lang::CSharp, |_| Lang::CSharp.label()),
        (Lang::CSharpFramework, |_| Lang::CSharpFramework.label()),
        (Lang::Java, |_| Lang::Java.label()),
        (Lang::Python, |_| Lang::Python.label()),
        (Lang::Node, |_| Lang::Node.label()),
        (Lang::Go, |_| Lang::Go.label()),
        (Lang::Php, |_| Lang::Php.label()),
        (Lang::Rust, |_| Lang::Rust.label()),
        (Lang::PowerShell, |_| Lang::PowerShell.label()),
        (Lang::Bash, |_| Lang::Bash.label()),
    ];
    let secrets = Route::Secrets {
        folder: String::new(),
        id: None,
    }
    .href();
    view! {
        <section class="sheet use-code">
            <h2>{t!(dev.code)}</h2>
            <p class="hint">{t!(dev.code_lead)}</p>
            {segmented(k!(code.lang), lang, langs)}
            {segmented(k!(code.way), way, vec![(Way::Rest, k!(code.way_rest)), (Way::Aws, k!(code.way_aws))])}
            {move || {
                let lang = lang.get();
                made(lang, way.get(), &origin())
                    .map(|s| crate::pages::use_in_code::sample(lang, s))
            }}
            <h3>{t!(dev.cache)}</h3>
            <p>{t!(dev.cache_text)}</p>
            <ul><li>{t!(dev.cache_one)}</li><li>{t!(dev.cache_two)}</li></ul>
            <p><a href=secrets>{t!(dev.open_secrets)}</a></p>
        </section>
    }
}

fn protects() -> impl IntoView {
    let layers: [(L, L); 6] = [
        (k!(dev.l_tls), k!(dev.l_tls_text)),
        (k!(dev.l_rights), k!(dev.l_rights_text)),
        (k!(dev.l_address), k!(dev.l_address_text)),
        (k!(dev.l_life), k!(dev.l_life_text)),
        (k!(dev.l_crypt), k!(dev.l_crypt_text)),
        (k!(dev.l_record), k!(dev.l_record_text)),
    ];
    let rows = layers
        .into_iter()
        .map(|(name, does)| {
            view! { <tr><th scope="row">{t(name)}</th><td>{t(does)}</td></tr> }.into_any()
        })
        .collect();
    view! {
        <section class="sheet">
            <h2>{t!(dev.protects)}</h2>
            {table(k!(dev.protects), vec![(k!(dev.layer), ""), (k!(dev.does), "")], rows)}
        </section>
    }
}

fn link(m: &SecretMeta) -> String {
    Route::Secrets {
        folder: String::new(),
        id: Some(m.id.clone()),
    }
    .href()
}

fn cut(list: crate::ui::Fetch<Page<SecretMeta>>) -> impl IntoView {
    view! {
        <section class="sheet">
            <h2>{t!(dev.cut)}</h2>
            {move || if app().is_admin() {
                view! {
                    <ul><li>{t!(dev.cut_lock)}</li><li>{t!(dev.cut_tokens)}</li></ul>
                    <p><a class="btn" href=Route::Machines.href()>{t!(dev.cut_open)}</a></p>
                }.into_any()
            } else {
                view! { <p>{t!(dev.cut_ask)}</p> }.into_any()
            }}
            <p>{t!(dev.cut_change)}</p>
            {show(list, |p: Page<SecretMeta>| {
                let turning: Vec<_> = p.items.iter()
                    .filter(|m| m.rotation.is_some() && may(m, Capability::Rotate))
                    .map(|m| view! { <li><a class="mono" href=link(m)>{m.name.clone()}</a></li> })
                    .collect();
                if turning.is_empty() {
                    view! { <p class="quiet">{t!(dev.cut_none)}</p> }.into_any()
                } else {
                    view! { <ul>{turning}</ul> }.into_any()
                }
            })}
        </section>
    }
}

/// The history of a secret is for who manages it: the server refuses everybody else.
fn managed(allowed: &[Capability]) -> bool {
    allowed.contains(&Capability::Manage)
}

/// The events of the person, and those of the applications that may read the secret. Nobody else's.
fn split(
    events: Vec<SecretUse>,
    readers: &[SecretReader],
    me: &str,
) -> (Vec<SecretUse>, Vec<SecretUse>) {
    let mut mine = Vec::new();
    let mut machines = Vec::new();
    for e in events {
        match e.kind {
            ActorKind::User if !me.is_empty() && e.who_id == me => mine.push(e),
            ActorKind::Machine if readers.iter().any(|r| r.id == e.who_id) => machines.push(e),
            _ => {}
        }
    }
    (mine, machines)
}

fn records(title: L, events: Vec<SecretUse>) -> impl IntoView {
    view! {
        <h3>{t(title)}</h3>
        {if events.is_empty() {
            view! { <p class="quiet">{t!(dev.none)}</p> }.into_any()
        } else {
            view! { <ol class="uses">{events.into_iter().map(crate::pages::readers::event).collect_view()}</ol> }.into_any()
        }}
    }
}

fn reads(search: RwSignal<String>, list: crate::ui::Fetch<Page<SecretMeta>>) -> impl IntoView {
    let chosen = RwSignal::new(String::new());
    let uses = fetch::<SecretUses>(move || {
        let id = chosen.get();
        if id.is_empty() {
            String::new()
        } else {
            format!("/secrets/{}/uses", enc(&id))
        }
    });
    view! {
        <section class="sheet">
            <h2>{t!(dev.reads)}</h2>
            <p class="hint">{t!(dev.reads_lead)}</p>
            {field("dev-find", k!(dev.find), search).view()}
            {show(list, move |p: Page<SecretMeta>| {
                let more = p.next_cursor.is_some();
                let offered: Vec<(String, String)> = p.items.into_iter()
                    .filter(|m| managed(&m.allowed))
                    .map(|m| (m.id, m.name))
                    .collect();
                // A choice that the search took away shows nothing.
                if !offered.iter().any(|(id, _)| *id == chosen.get_untracked()) {
                    chosen.set(String::new());
                }
                view! {
                    {if offered.is_empty() {
                        view! { <p class="quiet">{t!(dev.no_managed)}</p> }.into_any()
                    } else {
                        view! {
                            <div class="field">
                                <label for="dev-secret">{t!(dev.choose)}</label>
                                <select id="dev-secret" on:change=move |e| chosen.set(event_target_value(&e))>
                                    <option value="" selected=move || chosen.get().is_empty()>"—"</option>
                                    {offered.into_iter().map(|(id, name)| {
                                        let value = id.clone();
                                        view! { <option value=value selected=move || chosen.get() == id>{name}</option> }
                                    }).collect_view()}
                                </select>
                            </div>
                        }.into_any()
                    }}
                    {more.then(|| view! { <p class="hint">{t!(dev.more_secrets)}</p> })}
                }
            })}
            {move || (!chosen.get().is_empty()).then(|| show(uses, |u: SecretUses| {
                let me = app().me.with_untracked(|m| m.as_ref().map(|m| m.id.clone()).unwrap_or_default());
                let (mine, machines) = split(u.events, &u.readers, &me);
                view! { {records(k!(dev.mine), mine)} {records(k!(dev.machines), machines)} }
            }))}
            {move || Route::Audit.open_to(&app().roles.get())
                .then(|| view! { <p><a href=Route::Audit.href()>{t!(dev.audit)}</a></p> })}
        </section>
    }
}

fn errors() -> [(u16, L, L); 6] {
    [
        (401, k!(dev.e401), k!(dev.e401_do)),
        (403, k!(dev.e403), k!(dev.e403_do)),
        (404, k!(dev.e404), k!(dev.e404_do)),
        (409, k!(dev.e409), k!(dev.e409_do)),
        (429, k!(dev.e429), k!(dev.e429_do)),
        (503, k!(dev.e503), k!(dev.e503_do)),
    ]
}

fn failures() -> impl IntoView {
    let rows = errors()
        .into_iter()
        .map(|(code, means, todo)| {
            view! {
            <tr><th scope="row" class="mono">{code}</th><td>{t(means)}</td><td>{t(todo)}</td></tr>
        }.into_any()
        })
        .collect();
    view! {
        <section class="sheet">
            <h2>{t!(dev.errors)}</h2>
            {table(k!(dev.errors), vec![(k!(dev.code_col), ""), (k!(dev.means), ""), (k!(dev.todo), "")], rows)}
        </section>
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::i18n::{EN, VI};
    use crate::route::Route;
    use sv_samples::{Lang, Way};
    use sv_types::SystemRole::{Admin, Auditor, Owner};

    const ORIGIN: &str = "https://vault.corp.example";

    #[test]
    fn every_language_and_way_has_code_with_this_address_and_the_rotation_sentence() {
        for lang in Lang::ALL {
            for way in Way::ALL {
                let s = made(*lang, *way, ORIGIN).expect("a sample");
                assert!(s.code.contains(ORIGIN), "{lang:?}");
                assert!(s.notes.iter().any(|n| n == "note_rotation"), "{lang:?}");
            }
        }
    }

    #[test]
    fn the_sample_holds_names_of_variables_and_no_value() {
        for lang in Lang::ALL {
            let rest = made(*lang, Way::Rest, ORIGIN).expect("a sample").code;
            assert!(rest.contains("SRV_SECRET_ID"), "{lang:?}");
            let aws = made(*lang, Way::Aws, ORIGIN).expect("a sample").code;
            assert!(!aws.contains("AKIA"), "{lang:?}");
        }
    }

    fn used(who_id: &str, kind: ActorKind) -> SecretUse {
        SecretUse {
            time: 1,
            who_id: who_id.into(),
            who: "Lan".into(),
            kind,
            source_ip: None,
            action: "secret.reveal".into(),
            outcome: Outcome::Success,
            why: None,
        }
    }

    fn reader(id: &str) -> SecretReader {
        SecretReader {
            id: id.into(),
            name: id.into(),
            enabled: true,
            allowed_cidrs: Vec::new(),
            last_used: None,
        }
    }

    #[test]
    fn my_reads_hold_no_other_person_and_my_machines_only_readers() {
        let events = vec![
            used("u-1", ActorKind::User),
            used("u-2", ActorKind::User),
            used("m-1", ActorKind::Machine),
            used("m-9", ActorKind::Machine),
            used("u-1", ActorKind::Machine),
        ];
        let (mine, machines) = split(events, &[reader("m-1")], "u-1");
        assert_eq!(mine.len(), 1);
        assert_eq!(mine[0].kind, ActorKind::User);
        assert_eq!(machines.len(), 1);
        assert_eq!(machines[0].who_id, "m-1");
        let (mine, _) = split(vec![used("", ActorKind::User)], &[], "");
        assert!(mine.is_empty(), "nobody is signed in");
    }

    #[test]
    fn only_managed_secrets_are_offered() {
        assert!(managed(&[Capability::List, Capability::Manage]));
        assert!(!managed(&[
            Capability::List,
            Capability::Use,
            Capability::Reveal
        ]));
    }

    #[test]
    fn every_error_has_both_sentences() {
        let codes: Vec<u16> = errors().iter().map(|e| e.0).collect();
        assert_eq!(codes, [401, 403, 404, 409, 429, 503]);
        for (_, means, todo) in errors() {
            for t in [&VI, &EN] {
                assert!(!means(t).is_empty() && !todo(t).is_empty());
            }
        }
    }

    #[test]
    fn the_seconds_are_the_measured_ones() {
        let parity = include_str!("../../../../docs/aws-parity.md");
        assert!(parity.contains("1.8 s"));
        assert!(EN.dev.cache_one.contains("1.8 s"));
        assert!(VI.dev.cache_one.contains("1,8 giây"));
    }

    #[test]
    fn every_role_has_the_page_and_its_address_leads_back() {
        for role in [Owner, Admin, Auditor] {
            assert!(Route::Developers.open_to(&[role]));
        }
        assert!(Route::Developers.open_to(&[]));
        assert_eq!(Route::parse(&Route::Developers.href()), Route::Developers);
    }
}
