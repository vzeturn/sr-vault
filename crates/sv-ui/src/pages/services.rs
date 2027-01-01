//! The database servers that passwords can be changed on: registration, trust, check and trial run.
use crate::api::{self, Verb};
use crate::forms::{dialog_end, field, problem};
use crate::i18n::{L, t};
use crate::icons::Icon;
use crate::labels;
use crate::live::{Place, refresh, watching};
use crate::logic::{host_ok, rotation_reason};
use crate::state::app;
use crate::ui::{
    Fetch, Job, blank, code_block, confirm, dialog, fetch, icon_text, notice, show, table, tag,
    when,
};
use crate::util::enc;
use crate::{k, t};
use leptos::prelude::*;
use std::sync::Arc;
use sv_types::*;

pub fn state_tag(s: ServiceState) -> impl IntoView {
    let (tone, label) = match s {
        ServiceState::Draft => ("plain", k!(rot.st_draft)),
        ServiceState::Reachable => ("info", k!(rot.st_reachable)),
        ServiceState::Prepared => ("info", k!(rot.st_prepared)),
        ServiceState::Ready => ("good", k!(rot.st_ready)),
        ServiceState::NeedsCheck => ("warn", k!(rot.st_needs_check)),
    };
    tag(tone, label)
}

fn line_name(code: &str) -> L {
    match code {
        "settings" => k!(rot.ln_settings),
        "reachable" => k!(rot.ln_reachable),
        "trust" => k!(rot.ln_trust),
        "encryption" => k!(rot.ln_encryption),
        "sign_in" => k!(rot.ln_sign_in),
        "version" => k!(rot.ln_version),
        "rights" => k!(rot.ln_rights),
        "trial_account" => k!(rot.ln_trial_account),
        "policy" => k!(rot.ln_policy),
        "clock" => k!(rot.ln_clock),
        "change" => k!(rot.ln_change),
        "sign_in_new" => k!(rot.ln_sign_in_new),
        "old_refused" => k!(rot.ln_old_refused),
        "change_again" => k!(rot.ln_change_again),
        "sign_in_again" => k!(rot.ln_sign_in_again),
        "interrupted" => k!(rot.ln_interrupted),
        _ => k!(rot.ln_other),
    }
}

fn line_state(s: CheckState) -> (&'static str, L) {
    match s {
        CheckState::Ok => ("good", k!(rot.ok)),
        CheckState::Warning => ("warn", k!(rot.warning)),
        CheckState::Failed => ("bad", k!(rot.failed)),
        CheckState::NotTested => ("plain", k!(rot.not_tested)),
        CheckState::NotNeeded => ("plain", k!(rot.not_needed)),
    }
}

fn address(i: &ServiceInstance) -> String {
    match i.port {
        Some(p) => format!("{}:{p}", i.host),
        None => i.host.clone(),
    }
}

/// The list, with the registration and one service in dialogs.
pub fn list() -> impl IntoView {
    let services = fetch::<Page<ServiceItem>>(|| "/services".into());
    let open = RwSignal::new(None::<String>);
    let editing = RwSignal::new(None::<Option<Service>>);
    let close = Callback::new(move |()| {
        open.set(None);
        services.reload();
    });
    let close_edit = Callback::new(move |()| editing.set(None));
    let saved = Callback::new(move |id: String| {
        editing.set(None);
        services.reload();
        open.set(Some(id));
    });
    view! {
        <div class="section-head">
            <p class="hint">{t!(rot.services_text)}</p>
            {move || app().is_admin().then(|| icon_text("btn primary", Icon::Plus, k!(rot.add), move || editing.set(Some(None))))}
        </div>
        {show(services, move |p: Page<ServiceItem>| {
            if p.items.is_empty() {
                return blank(Icon::Server, k!(rot.services_none), k!(rot.services_none_text), ()).into_any();
            }
            let rows = p.items.into_iter().map(|x| {
                let ServiceItem { id, name, driver, state } = x;
                view! {
                    <tr>
                        <td>{move || if app().is_admin() {
                            let (id, name) = (id.clone(), name.clone());
                            view! { <button type="button" class="link strong" on:click=move |_| open.set(Some(id.clone()))>{name}</button> }.into_any()
                        } else {
                            name.clone().into_any()
                        }}</td>
                        <td>{t(labels::driver(driver))}</td>
                        <td>{state_tag(state)}</td>
                    </tr>
                }.into_any()
            }).collect();
            table(k!(rot.services), vec![(k!(col_name), ""), (k!(col_system), ""), (k!(col_state), "")], rows).into_any()
        })}
        {move || open.get().map(|id| detail(id, close, editing, open, services))}
        {move || editing.get().map(|x| editor(x, close_edit, saved))}
    }
}

/// The kinds that ran against a real server, with their usual port and newest tested version.
const KINDS: [(RotationDriver, &str, &str, &str); 5] = [
    (RotationDriver::Mssql, "mssql", "1433", "2022"),
    (RotationDriver::Postgres, "postgres", "5432", "17"),
    // MariaDB 11.4 ran too.
    (RotationDriver::Mysql, "mysql", "3306", "8.4"),
    // Samba 4.22 is what ran; Windows Server did not.
    (RotationDriver::ActiveDirectory, "ad", "636", "4.22"),
    // Debian 13 and AlmaLinux 9 ran.
    (RotationDriver::Linux, "linux", "22", "13"),
];

/// The rotation account of PostgreSQL. No password is written here: psql asks for it.
const PG_SCRIPT: &str = "CREATE ROLE sr_rotate WITH LOGIN CREATEROLE;\n\\password sr_rotate\n\
    CREATE ROLE sr_trial WITH LOGIN;\n\\password sr_trial\n\
    -- PostgreSQL 16+:\nGRANT sr_trial, app_login TO sr_rotate WITH ADMIN TRUE, INHERIT FALSE, SET FALSE;";

/// The rotation account of MySQL and MariaDB. The passwords are typed at the prompt, not kept in a
/// file; the address of the vault is an example.
const MYSQL_SCRIPT: &str = "CREATE USER 'sr_rotate'@'192.0.2.10' IDENTIFIED BY '...' REQUIRE SSL;\n\
    GRANT CREATE USER ON *.* TO 'sr_rotate'@'192.0.2.10';\n\
    GRANT SELECT ON mysql.* TO 'sr_rotate'@'192.0.2.10';\n\
    CREATE USER 'sr_trial'@'192.0.2.10' IDENTIFIED BY '...' REQUIRE SSL;";

/// The rotation account of Active Directory: "Reset password" on the users of one unit, nothing else.
/// PowerShell asks for the passwords. Names and domain are examples.
const AD_SCRIPT: &str = "New-ADUser sr_rotate -Enabled $true -AccountPassword (Read-Host -AsSecureString)\n\
    New-ADUser sr_trial -Path \"OU=Apps,DC=example,DC=test\" -Enabled $true \
    -AccountPassword (Read-Host -AsSecureString)\n\
    dsacls \"OU=Apps,DC=example,DC=test\" /I:S /G \"EXAMPLE\\sr_rotate:CA;Reset Password;user\"";

/// The rotation account of a Linux server, as root on that server. `passwd` asks for the passwords; the
/// names are examples. The last line shows the fingerprint to compare.
const LINUX_SCRIPT: &str = r#"useradd -m -s /bin/sh sr_rotate && passwd sr_rotate
useradd -m -s /bin/sh sr_trial && passwd sr_trial
cat > /etc/sudoers.d/sr-rotate <<'END'
Defaults!/usr/sbin/chpasswd !log_input
sr_rotate ALL=(root) NOPASSWD: /usr/sbin/chpasswd "", /usr/bin/passwd -S *, \
    /usr/bin/chage -i -l *, /usr/bin/sudo -n -l -U *
END
chmod 440 /etc/sudoers.d/sr-rotate && visudo -c
ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub"#;

fn editor(old: Option<Service>, close: Callback<()>, saved: Callback<String>) -> impl IntoView {
    let first = old.as_ref().and_then(|s| s.instances.first().cloned());
    let meta = StoredValue::new(old.as_ref().map(|s| (s.id.clone(), s.revision)));
    let text = |v: Option<String>, or: &str| RwSignal::new(v.unwrap_or_else(|| or.to_owned()));
    let name = text(old.as_ref().map(|s| s.name.clone()), "");
    let host = text(first.as_ref().map(|i| i.host.clone()), "");
    let kind = RwSignal::new(old.as_ref().map_or(RotationDriver::Mssql, |s| s.driver));
    let usual = KINDS.into_iter().find(|k| k.0 == kind.get_untracked());
    let (_, _, port_of, version_of) = usual.unwrap_or(KINDS[0]);
    let port = text(
        first.as_ref().and_then(|i| i.port).map(|p| p.to_string()),
        port_of,
    );
    let version = text(old.as_ref().map(|s| s.version.clone()), version_of);
    let choose = move |value: String| {
        let Some(new) = KINDS.iter().find(|k| k.1 == value) else {
            return;
        };
        // A port or version that somebody typed stays.
        for old in KINDS {
            if port.get_untracked() == old.2 {
                port.set(new.2.to_owned());
            }
            if version.get_untracked() == old.3 {
                version.set(new.3.to_owned());
            }
        }
        kind.set(new.0);
    };
    let admin = text(old.as_ref().map(|s| s.admin_secret.clone()), "");
    let trial = text(old.as_ref().map(|s| s.trial_secret.clone()), "");
    let secrets = fetch::<Page<SecretMeta>>(|| "/secrets?limit=200".into());
    let (job, tried) = (Job::new(), RwSignal::new(false));
    let good = move || {
        let h = host.with(|h| host_ok(h.trim()) || h.trim().parse::<std::net::IpAddr>().is_ok());
        h && port.with(|p| p.trim().parse::<u16>().is_ok_and(|p| p > 0))
    };
    let send = move |e: leptos::ev::SubmitEvent| {
        e.prevent_default();
        tried.set(true);
        let (a, b) = (admin.get_untracked(), trial.get_untracked());
        if !good() || a.is_empty() || b.is_empty() || a == b {
            return;
        }
        let at = meta.get_value();
        let body = Arc::new(ServiceInput {
            name: name.get_untracked().trim().to_owned(),
            driver: kind.get_untracked(),
            version: version.get_untracked().trim().to_owned(),
            way: PasswordWay::RotationAccount,
            instances: vec![ServiceInstance {
                host: host.get_untracked().trim().to_owned(),
                port: port.get_untracked().trim().parse().ok(),
                named_instance: None,
            }],
            options: Default::default(),
            admin_secret: a,
            trial_secret: b,
            revision: at.as_ref().map(|x| x.1),
        });
        job.run(
            move || {
                let (body, id) = (body.clone(), meta.get_value().map(|x| x.0));
                async move {
                    match id {
                        Some(id) => {
                            let path = format!("/services/{}", enc(&id));
                            api::send::<_, Service>(Verb::Put, &path, &*body).await
                        }
                        None => api::post("/services", &*body).await,
                    }
                }
            },
            move |s: Service| {
                app().say(true, k!(saved));
                saved.run(s.id);
            },
        );
    };
    let pick = move |id: &'static str, label: L, hint: L, value: RwSignal<String>| {
        view! {
            <div class="field">
                <label for=id>{t(label)}</label>
                <select id=id on:change=move |e| value.set(event_target_value(&e))>
                    <option value="">{t!(rot.secret_pick)}</option>
                    {move || secrets.ready().map(|p| p.items).unwrap_or_default().into_iter().map(|s| {
                        let here = value.with_untracked(|a| *a == s.id);
                        view! { <option value=s.id selected=here>{s.name}</option> }
                    }).collect_view()}
                </select>
                <p class="hint">{t(hint)}</p>
            </div>
        }
    };
    let title = if meta.get_value().is_some() {
        k!(rot.edit)
    } else {
        k!(rot.add)
    };
    dialog(
        title,
        "",
        close,
        view! {
            <form on:submit=send>
                {notice("info", t!(rot.kinds_ran))}
                <div class="field">
                    <label for="t-kind">{t!(rot.kind)}</label>
                    <select id="t-kind" on:change=move |e| choose(event_target_value(&e))>
                        {KINDS.map(|k| {
                            let here = kind.get_untracked() == k.0;
                            view! { <option value=k.1 selected=here>{t(labels::driver(k.0))}</option> }
                        }).collect_view()}
                    </select>
                </div>
                {field("t-name", k!(col_name), name).required().focus().view()}
                <div class="row">
                    {field("t-host", k!(host), host).mono().required().view()}
                    {field("t-port", k!(port), port).number().required().view()}
                </div>
                {field("t-version", k!(rot.version), version).required().view()}
                {pick("t-admin", k!(rot.admin_secret), k!(rot.admin_hint), admin)}
                {pick("t-trial", k!(rot.trial_secret), k!(rot.trial_hint), trial)}
                {move || (kind.get() == RotationDriver::Postgres).then(|| view! {
                    <p class="hint">{t!(rot.pg_guide)}</p>
                    {code_block(Signal::derive(|| PG_SCRIPT.to_owned()), false)}
                })}
                {move || (kind.get() == RotationDriver::Mysql).then(|| view! {
                    <p class="hint">{t!(rot.mysql_guide)}</p>
                    {code_block(Signal::derive(|| MYSQL_SCRIPT.to_owned()), false)}
                })}
                {move || (kind.get() == RotationDriver::ActiveDirectory).then(|| view! {
                    <p class="hint">{t!(rot.ad_guide)}</p>
                    {code_block(Signal::derive(|| AD_SCRIPT.to_owned()), false)}
                })}
                {move || (kind.get() == RotationDriver::Linux).then(|| view! {
                    <p class="hint">{t!(rot.linux_guide)}</p>
                    {code_block(Signal::derive(|| LINUX_SCRIPT.to_owned()), false)}
                })}
                {problem(move || (tried.get() && !good()).then_some(k!(host_bad)))}
                {problem(move || {
                    let same = admin.with(|a| a.is_empty() || trial.with(|b| a == b || b.is_empty()));
                    (tried.get() && same).then_some(k!(rot.secret_pick))
                })}
                {dialog_end(job, k!(save), close)}
            </form>
        },
    )
}

/// One service: what the administrator confirms and runs, in order.
fn detail(
    id: String,
    close: Callback<()>,
    editing: RwSignal<Option<Option<Service>>>,
    open: RwSignal<Option<String>>,
    services: Fetch<Page<ServiceItem>>,
) -> impl IntoView {
    let base = StoredValue::new(format!("/services/{}", enc(&id)));
    let service = fetch::<Service>(move || base.get_value());
    let reports = fetch::<Page<ServiceReport>>(move || format!("{}/reports", base.get_value()));
    let seen = RwSignal::new(Vec::<ServiceProbe>::new());
    let ca = RwSignal::new(String::new());
    let (probing, trusting, checking, gone) = (Job::new(), Job::new(), Job::new(), Job::new());
    let removing = RwSignal::new(false);
    // A trial goes on in the vault: ask again until it ended, also for the state here and in the list behind.
    let running = Memo::new(move |_| {
        reports
            .ready()
            .is_some_and(|p| p.items.iter().any(|r| r.finished_at == 0))
    });
    watching(running, Place::Dialog, move |_| {
        let at = base.get_value();
        refresh(reports, format!("{at}/reports"), Place::Dialog, || {});
        refresh(service, at, Place::Dialog, || {});
        refresh(services, "/services".into(), Place::Dialog, || {});
    });
    let again = move || {
        service.reload();
        reports.reload();
        services.reload();
    };
    let probe = move || {
        probing.run(
            move || async move {
                let path = format!("{}/probe", base.get_value());
                api::post::<_, Vec<ServiceProbe>>(&path, &()).await
            },
            move |found| seen.set(found),
        );
    };
    let confirm_trust = move |instance: String, fingerprint: Option<String>| {
        let ca_pem = fingerprint.is_none().then(|| ca.get_untracked());
        let body = Arc::new(ServiceTrustInput {
            instance,
            fingerprint,
            ca_pem,
        });
        trusting.run(
            move || {
                let body = body.clone();
                async move {
                    let path = format!("{}/trust", base.get_value());
                    api::post::<_, Service>(&path, &*body).await
                }
            },
            move |_| {
                app().say(true, k!(saved));
                seen.set(Vec::new());
                again();
            },
        );
    };
    let run = move |what: &'static str| {
        checking.run(
            move || async move {
                let path = format!("{}/{what}", base.get_value());
                api::post::<_, ServiceReport>(&path, &()).await
            },
            move |_| again(),
        );
    };
    let remove = Callback::new(move |()| {
        gone.run(
            move || async move { api::delete(&base.get_value()).await },
            move |()| {
                app().say(true, k!(removed));
                close.run(());
            },
        );
    });
    let found = move || {
        seen.get().into_iter().map(|p| {
            let (instance, print) = (p.instance.clone(), p.fingerprint.clone());
            let other = instance.clone();
            // A host key is confirmed by its fingerprint only; there is no CA to paste.
            let by_key = p.kind == Some(TrustKind::HostKey);
            view! {
                <dl class="facts">
                    <dt>{t!(host)}</dt><dd class="mono">{p.instance}</dd>
                    {p.fingerprint.map(|f| view! { <dt>{t!(rot.fingerprint)}</dt><dd class="mono">{f}</dd> })}
                    {p.subject.map(|s| view! { <dt>{t!(rot.subject)}</dt><dd>{s}</dd> })}
                    {p.issuer.map(|s| view! { <dt>{t!(rot.issuer)}</dt><dd>{s}</dd> })}
                    {p.not_after.map(|at| view! { <dt>{t!(rot.until)}</dt><dd>{when(at)}</dd> })}
                </dl>
                {(!p.reachable).then(|| notice("bad", rotation_reason("unreachable")(crate::i18n::tx())))}
                {p.reachable.then(|| view! {
                    <p class="hint">{if by_key { t!(rot.compare_key) } else { t!(rot.compare) }}</p>
                    <button type="button" class="btn dark" disabled=move || trusting.busy.get()
                        on:click=move |_| confirm_trust(instance.clone(), print.clone())>
                        {if by_key { t!(rot.trust_key) } else { t!(rot.trust) }}
                    </button>
                })}
                {(!by_key).then(|| view! {
                    <details class="more">
                        <summary>{t!(rot.trust_ca)}</summary>
                        {field("t-ca", k!(rot.ca_pem), ca).area(4).mono().view()}
                        <button type="button" class="btn" disabled=move || trusting.busy.get() || ca.with(|c| c.trim().is_empty())
                            on:click=move |_| confirm_trust(other.clone(), None)>{t!(rot.trust_ca)}</button>
                    </details>
                })}
            }
        }).collect_view()
    };
    dialog(
        k!(rot.service),
        "wide",
        close,
        view! {
            {show(service, move |s: Service| {
                let edit = s.clone();
                let trusted = !s.trust.is_empty();
                let checked = s.last_check.is_some() && matches!(s.state, ServiceState::Prepared | ServiceState::Ready);
                let by_key = s.driver.trust_kind() == TrustKind::HostKey;
                view! {
                    <p><strong>{s.name}</strong>" "{state_tag(s.state)}</p>
                    <p class="mono">{s.instances.iter().map(address).collect::<Vec<_>>().join(", ")}</p>
                    {s.trust.into_iter().map(|x| view! {
                        <p class="hint">{t!(rot.trusted)}": "<span class="mono">{x.fingerprint.or(x.ca_subject).unwrap_or_default()}</span></p>
                    }).collect_view()}
                    <p class="hint">{if by_key { t!(rot.steps_key) } else { t!(rot.steps) }}</p>
                    <div class="actions">
                        <button type="button" class="btn" disabled=move || probing.busy.get() on:click=move |_| probe()>
                            {if by_key { t!(rot.host_key) } else { t!(rot.certificate) }}
                        </button>
                        <button type="button" class="btn" disabled=move || !trusted || checking.busy.get() on:click=move |_| run("check")>{t!(rot.check)}</button>
                        <button type="button" class="btn" disabled=move || !checked || checking.busy.get() on:click=move |_| run("trial")>{t!(rot.trial)}</button>
                        {icon_text("btn", Icon::Edit, k!(rot.edit), move || {
                            open.set(None);
                            editing.set(Some(Some(edit.clone())));
                        })}
                        {icon_text("btn quiet-danger", Icon::Trash, k!(remove), move || removing.set(true))}
                    </div>
                }
            })}
            {probing.error_line()}
            {found}
            {trusting.error_line()}
            {move || checking.busy.get().then(|| view! { <p role="status">{t!(rot.working)}</p> })}
            {checking.error_line()}
            {show(reports, move |p: Page<ServiceReport>| {
                let newest = |kind| p.items.iter().find(|r| r.kind == kind).cloned();
                [newest(ServiceReportKind::Trial), newest(ServiceReportKind::Check)]
                    .into_iter()
                    .flatten()
                    .map(|r| report(r, again))
                    .collect_view()
            })}
            {move || removing.get().then(|| confirm(k!(rot.remove_title), k!(rot.remove_text), k!(remove), gone,
                Callback::new(move |()| removing.set(false)), remove))}
        },
    )
}

fn report(r: ServiceReport, again: impl Fn() + Copy + Send + Sync + 'static) -> impl IntoView {
    let name = if r.kind == ServiceReportKind::Trial {
        k!(rot.trial)
    } else {
        k!(rot.check)
    };
    let running = r.finished_at == 0;
    let (tone, state) = match (running, r.passed) {
        (true, _) => ("info", k!(rot.running)),
        (false, true) => ("good", k!(rot.passed)),
        (false, false) => ("bad", k!(rot.not_passed)),
    };
    view! {
        <h3>{t(name)}" "{tag(tone, state)}</h3>
        <p class="hint">{when(r.started_at)}" · "{r.by}</p>
        {running.then(|| icon_text("btn", Icon::Rotate, k!(rot.refresh), again))}
        {r.instances.into_iter().map(|i| {
            let rows = i.lines.into_iter().map(|l| {
                let (tone, state) = line_state(l.state);
                // Only the trial run gives a reason code; the other texts of the server are not shown.
                let why = (r.kind == ServiceReportKind::Trial && l.state == CheckState::Failed)
                    .then(|| rotation_reason(&l.message));
                view! {
                    <tr>
                        <td>{t(line_name(&l.code))}{why.map(|w| view! { <p class="row-error">{t(w)}</p> })}</td>
                        <td>{tag(tone, state)}</td>
                    </tr>
                }.into_any()
            }).collect();
            table(name, vec![(k!(col_name), ""), (k!(col_state), "")], rows)
        }).collect_view()}
    }
}
