//! What is set on one secret for machines, and who has a right on it. A rule only narrows the grants and holds for
//! machines only.
use super::reviews::{cell, utc, word};
use super::secrets::{demand, meta};
use super::{Access, Route};
use crate::aws::{UNKNOWN_MACHINE, WRONG_RESOURCE, arn_end, known_machines};
use crate::dispatch::{Req, ok};
use crate::error::Fail;
use crate::identity::local_id;
use crate::people;
use crate::state::App;
use axum::http::header;
use axum::response::{IntoResponse, Response};
use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;
use sv_core::resource_policy::Policy;
use sv_core::{Actor, AuditEvent, Candidate, SecretRef};
use sv_types::{
    AuthMethod, Capability, Holder, Outcome, RuleCheck, RuleFinding, Rules, RulesInput, SecretMeta,
    WhoMay,
};

/// A change names the revision that its writer has read.
const CHANGED: &str = "Somebody else changed this secret. Open it again and repeat your change.";

const CHECKED: Access = Access::Person("sv-core checks the grants of the person");
const SET: &str = "secret.policy";
const REMOVE: &str = "secret.policy_delete";
const CHECK: &str = "secret.policy_check";

pub static ROUTES: &[Route] = &[
    Route::get("/api/v1/secrets/{id}/rules", CHECKED, read),
    Route::put("/api/v1/secrets/{id}/rules", CHECKED, SET, set).step_up(),
    Route::delete("/api/v1/secrets/{id}/rules", CHECKED, REMOVE, remove).step_up(),
    Route::post("/api/v1/secrets/{id}/rules/check", CHECKED, CHECK, check).json(super::NORMAL),
    Route::get("/api/v1/secrets/{id}/who", CHECKED, who),
    Route::get("/api/v1/secrets/{id}/who/export", CHECKED, export),
];

/// The secret, for somebody who manages it. Anybody else is refused before a text of theirs is read.
fn managed(app: &App, req: &Req, action: &'static str) -> Result<SecretMeta, Fail> {
    let on = meta(app, req)?;
    demand(app, req, &on, Capability::Manage, action)?;
    Ok(on)
}

/// The rules as they are now. A stored text that this version cannot read is shown as it is, and marked.
fn rules(app: &App, req: &Req, on: &SecretMeta) -> Result<Response, Fail> {
    // The revision first: a change in between then leaves an old number, and the save is refused.
    let id = SecretRef::Id(on.id.clone());
    let revision = app.vault.get_secret(&req.ctx, &id)?.revision;
    let policy = app.vault.aws_meta(&req.ctx, &on.id)?.policy;
    let read = policy.as_deref().map(Policy::parse);
    let machines = app.auth()?.machines.list()?;
    let mut machines: Vec<String> = machines.into_iter().map(|m| m.name).collect();
    machines.sort();
    ok(&Rules {
        readable: !matches!(read, Some(Err(_))),
        statements: read
            .and_then(Result::ok)
            .map_or_else(Vec::new, |p| p.statements()),
        policy,
        machines,
        revision,
    })
}

/// A change on top of another person's change, said as such.
pub(super) fn changed(e: sv_core::Error) -> Fail {
    match e {
        sv_core::Error::StaleRevision => Fail::conflict_because(CHANGED),
        other => other.into(),
    }
}

/// Writes or takes away the rules, on top of the revision that the writer has read and of no other.
fn write(
    app: &App,
    req: &Req,
    on: &SecretMeta,
    policy: Option<String>,
    machines: BTreeMap<String, String>,
    expected: u64,
) -> Result<(), Fail> {
    let done = app
        .vault
        .set_resource_policy_at(&req.ctx, &on.id, policy, machines, Some(expected));
    done.map(drop).map_err(changed)
}

fn read(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let on = managed(app, req, SET)?;
    rules(app, req, &on)
}

/// The text and the machines that it names, or what is wrong with it.
type Judged = Result<(Policy, BTreeMap<String, String>), RuleFinding>;

/// The same checks as PutResourcePolicy.
fn judge(app: &App, on: &SecretMeta, text: &str) -> Result<Judged, Fail> {
    if let Some(finding) = Policy::finding(text) {
        return Ok(Err(finding));
    }
    let policy = Policy::parse(text).map_err(Fail::invalid_because)?;
    let whole = |message: &str| RuleFinding {
        message: message.to_owned(),
        statement: None,
        line: None,
        column: None,
    };
    if !policy.fits(&arn_end(&on.name, &on.id)) {
        return Ok(Err(whole(WRONG_RESOURCE)));
    }
    Ok(match known_machines(app, &policy)? {
        Some(machines) => Ok((policy, machines)),
        None => Err(whole(UNKNOWN_MACHINE)),
    })
}

fn check(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let on = managed(app, req, CHECK)?;
    let input: RulesInput = req.json()?;
    let answer = match judge(app, &on, &input.policy)? {
        Ok((policy, _)) => RuleCheck {
            findings: Vec::new(),
            statements: policy.statements(),
        },
        Err(finding) => RuleCheck {
            findings: vec![finding],
            statements: Vec::new(),
        },
    };
    let event = AuditEvent::new(CHECK, Outcome::Success).target(&on.id, Some(&on.name));
    app.vault.record(&req.ctx, event)?;
    ok(&answer)
}

/// A text that does not pass is not stored: the screen asks for the check first, which says where.
fn set(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let on = managed(app, req, SET)?;
    let input: RulesInput = req.json()?;
    let expected = input.expected.ok_or_else(Fail::invalid)?;
    let machines = match judge(app, &on, &input.policy)? {
        Ok((_, machines)) => machines,
        Err(finding) => return Err(Fail::invalid_text(finding.message)),
    };
    write(app, req, &on, Some(input.policy), machines, expected)?;
    rules(app, req, &on)
}

fn remove(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let on = managed(app, req, REMOVE)?;
    let expected = req.query("revision").and_then(|v| v.parse().ok());
    let expected = expected.ok_or_else(Fail::invalid)?;
    write(app, req, &on, None, BTreeMap::new(), expected)?;
    rules(app, req, &on)
}

/// Every account and machine of the server. Who may see the answer is decided by the core, which gets them.
fn candidates(app: &App) -> Result<Vec<Candidate>, Fail> {
    let auth = app.auth()?;
    let disabled: HashSet<String> = auth
        .local
        .list()?
        .into_iter()
        .filter(|a| !a.enabled)
        .map(|a| local_id(&a.id))
        .collect();
    let mut out = Vec::new();
    for known in people::all(&app.vault)? {
        let (actor, groups_unknown) = people::last_seen_actor(&known);
        out.push(Candidate {
            off: disabled.contains(&known.id),
            actor,
            groups_unknown,
        });
    }
    for m in auth.machines.list()? {
        out.push(Candidate {
            actor: Actor::machine(&m.id, &m.name, AuthMethod::MachineSecret),
            groups_unknown: false,
            off: !m.enabled,
        });
    }
    Ok(out)
}

fn may(app: &App, req: &Req) -> Result<WhoMay, Fail> {
    let known = candidates(app)?;
    Ok(app.vault.who_may(&req.ctx, req.param("id"), &known)?)
}

fn who(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    ok(&may(app, req)?)
}

/// One line for each grant of each holder.
fn table(rows: &[Holder]) -> String {
    let mut out = String::from(
        "\u{feff}kind,name,identity,all_rights,grant_to,grant_name,folder,role,rights_of_grant,expires,taken_by_rule,note\r\n",
    );
    for r in rows {
        let rights: Vec<_> = r.capabilities.iter().map(word).collect();
        let taken: Vec<_> = r
            .taken
            .iter()
            .map(|t| match t.always {
                true => t.action.clone(),
                false => format!("{} (sometimes)", t.action),
            })
            .collect();
        let mut note = Vec::new();
        if r.off {
            note.push("switched off");
        }
        if r.groups_unknown {
            note.push("groups not known");
        }
        for g in &r.grants {
            let given: Vec<_> = g.capabilities.iter().map(word).collect();
            let cells = [
                word(&r.kind),
                r.display.clone(),
                r.subject.clone(),
                rights.join(" "),
                word(&g.subject_kind),
                g.subject_display.clone(),
                g.folder.clone(),
                g.system_role.as_ref().map(word).unwrap_or_default(),
                given.join(" "),
                g.expires_at.map(utc).unwrap_or_default(),
                taken.join(" "),
                note.join("; "),
            ];
            out += &cells.iter().map(|c| cell(c)).collect::<Vec<_>>().join(",");
            out += "\r\n";
        }
    }
    out
}

fn export(app: &Arc<App>, req: &Req) -> Result<Response, Fail> {
    let answer = may(app, req)?;
    let head = [
        (header::CONTENT_TYPE, "text/csv; charset=utf-8".to_owned()),
        (
            header::CONTENT_DISPOSITION,
            format!(
                "attachment; filename=\"who-has-rights-{}.csv\"",
                req.param("id")
            ),
        ),
    ];
    Ok((head, table(&answer.rows)).into_response())
}
