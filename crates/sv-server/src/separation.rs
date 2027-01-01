//! Rights that should not be in one hand, by fixed rules (docs/tests/sv-server.md, V9). It reads only; nothing changes.
use crate::error::Fail;
use crate::people;
use crate::routes::reviews;
use crate::state::App;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use sv_core::{AuditFilter, Context, SecretFilter, policy};
use sv_types::{
    Capability, Grant, Review, ReviewAnswer, Separation, SeparationLine, SystemRole, TimeMs,
};

const PAGE: usize = 1000;

struct Who {
    id: String,
    display: String,
    roles: BTreeSet<SystemRole>,
    grants: Vec<Grant>,
}

impl Who {
    fn role_grants(&self, roles: &[SystemRole]) -> Vec<&Grant> {
        let held = |g: &&Grant| g.system_role.is_some_and(|r| roles.contains(&r));
        self.grants.iter().filter(held).collect()
    }
    fn giving(&self, capability: Capability) -> Vec<&Grant> {
        let with = |g: &&Grant| g.capabilities.contains(&capability);
        self.grants.iter().filter(with).collect()
    }
    /// Where this person can ask for a value that needs an approval, and decide about such a request.
    fn both_sides(&self, approved: &[String]) -> Option<(Vec<&Grant>, String)> {
        let owner = self.roles.contains(&SystemRole::Owner);
        approved.iter().find_map(|name| {
            let here = |g: &&Grant| policy::covers(&g.folder, name);
            let asks: Vec<_> = self
                .giving(Capability::Reveal)
                .into_iter()
                .filter(here)
                .collect();
            let decides: Vec<_> = match owner {
                true => self.role_grants(&[SystemRole::Owner]),
                false => self
                    .giving(Capability::Manage)
                    .into_iter()
                    .filter(here)
                    .collect(),
            };
            let both = !asks.is_empty() && !decides.is_empty();
            both.then(|| ([asks, decides].concat(), name.clone()))
        })
    }
}

fn everybody(app: &App, ctx: &Context) -> Result<Vec<Who>, Fail> {
    let now = app.now();
    let mut grants = app.vault.list_grants(ctx)?;
    grants.retain(|g| policy::active(g, now));
    let auth = app.auth()?;
    let links = auth.sign_in.people();
    let mut out: BTreeMap<String, Who> = BTreeMap::new();
    for known in people::all(&app.vault)? {
        let id = links.person_of(&known.id)?;
        if out.contains_key(&id) {
            continue;
        }
        let mut held = Vec::new();
        for g in &grants {
            if people::reached_by(app, &known.id, None, g)? {
                held.push(g.clone());
            }
        }
        let who = Who {
            id: id.clone(),
            display: known.display.clone(),
            roles: people::roles(app, &known.id)?,
            grants: held,
        };
        out.insert(id, who);
    }
    Ok(out.into_values().collect())
}

/// Names of the secrets whose value is shown only after an approval.
fn approved(app: &App) -> Result<Vec<String>, Fail> {
    let (mut out, mut cursor) = (Vec::new(), None::<String>);
    loop {
        let system = Context::system("separation");
        let filter = SecretFilter::default();
        let page = app
            .vault
            .list_secrets(&system, &filter, cursor.as_deref(), PAGE)?;
        let need = page.items.into_iter().filter(|s| s.require_approval);
        out.extend(need.map(|s| s.name));
        cursor = page.next_cursor;
        if cursor.is_none() {
            return Ok(out);
        }
    }
}

/// When each grant got the form it has now, as far as the audit still says.
fn given_at(app: &App, ctx: &Context) -> Result<HashMap<String, TimeMs>, Fail> {
    let filter = AuditFilter {
        action: Some("grant".to_owned()),
        outcome: Some(sv_types::Outcome::Success),
        ..AuditFilter::default()
    };
    let (mut out, mut cursor) = (HashMap::new(), None::<String>);
    loop {
        let page = app
            .vault
            .audit_query(ctx, &filter, cursor.as_deref(), PAGE)?;
        // The newest comes first.
        for r in page.items {
            if let Some(id) = r.target_id {
                out.entry(id).or_insert(r.time);
            }
        }
        cursor = page.next_cursor;
        if cursor.is_none() {
            return Ok(out);
        }
    }
}

/// For each grant the last time that a review kept it just as it is.
fn kept_at(all: &[Review], grants: &[&Grant]) -> Option<TimeMs> {
    let kept = |g: &&Grant| {
        let lines = all.iter().flat_map(|r| &r.lines);
        lines
            .filter(|l| l.answer == Some(ReviewAnswer::Keep) && l.grant == **g)
            .filter_map(|l| l.decided_at)
            .max()
    };
    // One grant that no review kept: the combination was not kept.
    let each: Option<Vec<TimeMs>> = grants.iter().map(kept).collect();
    each.and_then(|all| all.into_iter().min())
}

pub fn table(app: &App, ctx: &Context) -> Result<Separation, Fail> {
    let all = everybody(app, ctx)?;
    let times = given_at(app, ctx)?;
    let approved = approved(app)?;
    let reviewed = reviews::all(app)?;
    let mut lines = Vec::new();
    let mut add = |who: &Who, rule: &str, detail: String, grants: &[&Grant]| {
        let since: Option<Vec<TimeMs>> = grants.iter().map(|g| times.get(&g.id).copied()).collect();
        lines.push(SeparationLine {
            person_id: who.id.clone(),
            person: who.display.clone(),
            rule: rule.to_owned(),
            detail,
            since: since.and_then(|all| all.into_iter().max()),
            kept_at: kept_at(&reviewed, grants),
        });
        Ok::<(), Fail>(())
    };
    use SystemRole::{Admin, Auditor, Owner};
    for who in &all {
        let has = |r: SystemRole| who.roles.contains(&r);
        if has(Owner) && has(Auditor) {
            let grants = who.role_grants(&[Owner, Auditor]);
            add(who, "owner_auditor", String::new(), &grants)?;
        }
        let reads = who.giving(Capability::Reveal);
        if has(Admin) && !reads.is_empty() {
            let grants = [who.role_grants(&[Admin]), reads].concat();
            add(who, "admin_reads", folders(&grants), &grants)?;
        }
        let decides = who.giving(Capability::Manage);
        if has(Admin) && !decides.is_empty() {
            let grants = [who.role_grants(&[Admin]), decides].concat();
            add(who, "services_approver", folders(&grants), &grants)?;
        }
        if let Some((grants, name)) = who.both_sides(&approved) {
            add(who, "own_requests", name, &grants)?;
        }
    }
    let owners: Vec<&Who> = all.iter().filter(|w| w.roles.contains(&Owner)).collect();
    if let [only] = owners[..] {
        add(
            only,
            "one_owner",
            String::new(),
            &only.role_grants(&[Owner]),
        )?;
    }
    Ok(Separation {
        as_of: app.now(),
        lines,
    })
}

fn folders(grants: &[&Grant]) -> String {
    let all = grants.iter().filter(|g| g.system_role.is_none());
    let all: BTreeSet<&str> = all.map(|g| g.folder.as_str()).collect();
    all.into_iter().collect::<Vec<_>>().join(", ")
}
