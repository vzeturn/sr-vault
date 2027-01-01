//! Who has a right on one secret. Nothing here decides: each answer is asked from the function that decides a
//! request (`Rights` for the grants, the resource policy for machines).
use crate::{
    access::parse_id,
    error::{Error, Result},
    model::*,
    policy::Rights,
    vault::Vault,
};
use std::collections::BTreeMap;
use sv_types::*;

/// An account or a machine as a request of it would look, with what only the server knows about it.
#[derive(Debug, Clone)]
pub struct Candidate {
    pub actor: Actor,
    pub groups_unknown: bool,
    pub off: bool,
}

const ACTION: &str = "secret.who";

/// The operations that a resource policy can keep a machine from, and the right each of them needs.
const OPERATIONS: [(&str, Capability); 9] = [
    ("DescribeSecret", Capability::List),
    ("GetSecretValue", Capability::Use),
    ("BatchGetSecretValue", Capability::Use),
    ("PutSecretValue", Capability::Write),
    ("UpdateSecret", Capability::Write),
    ("UpdateSecretVersionStage", Capability::Write),
    ("RotateSecret", Capability::Rotate),
    ("DeleteSecret", Capability::Manage),
    ("PutResourcePolicy", Capability::Manage),
];

impl Vault {
    /// People, machines and groups with a right on the secret. For its managers and for the auditor; somebody
    /// without any right on it learns nothing, not even that it is there.
    pub fn who_may(&self, ctx: &Context, id: &str, known: &[Candidate]) -> Result<WhoMay> {
        let view = self.shared.view()?;
        let rec = view.secrets.get(&parse_id(id)?).ok_or(Error::NotFound)?;
        let grants: Vec<&Grant> = view.grants.values().map(|g| g.as_ref()).collect();
        let now = self.shared.now();
        let asker = Rights::new(grants.iter().copied(), &ctx.actor, now);
        let held = asker.on(&rec.name);
        let auditor = asker.roles().contains(&SystemRole::Auditor);
        if !auditor && !held.contains(&Capability::Manage) {
            let refused = AuditEvent::new(ACTION, Outcome::Denied)
                .target(&rec.id, Some(&rec.name))
                .detail("why", "no_capability");
            if self.shared.refusal(ctx, &refused) {
                self.record(ctx, refused)?;
            }
            return Err(match held.is_empty() {
                true => Error::NotFound,
                false => Error::Denied,
            });
        }

        let mut rows = Vec::new();
        for (kind, subject, who, display) in candidates(&grants, known) {
            let on = |grants: &[&Grant]| {
                Rights::new(grants.iter().copied(), &who.actor, now).on(&rec.name)
            };
            let capabilities = on(&grants);
            if capabilities.is_empty() {
                continue;
            }
            let grounds = grants.iter().filter_map(|g| {
                let given = on(std::slice::from_ref(g));
                (!given.is_empty()).then(|| Ground {
                    folder: g.folder.clone(),
                    subject_kind: g.subject_kind,
                    subject_display: g.subject_display.clone(),
                    capabilities: given.into_iter().collect(),
                    system_role: g.system_role,
                    expires_at: g.expires_at,
                })
            });
            let grounds: Vec<Ground> = grounds.collect();
            let taken = OPERATIONS
                .iter()
                .filter(|(_, needed)| capabilities.contains(needed))
                .filter_map(|(action, _)| {
                    let always = rec.aws.keeps(&who.actor, action)?;
                    Some(Taken {
                        action: (*action).to_owned(),
                        always,
                    })
                });
            rows.push(Holder {
                kind,
                subject,
                display,
                taken: taken.collect(),
                capabilities: capabilities.into_iter().collect(),
                grants: grounds,
                groups_unknown: who.groups_unknown,
                off: who.off,
            });
        }
        rows.sort_by_cached_key(|r| (r.kind, r.display.to_lowercase(), r.subject.clone()));
        Ok(WhoMay {
            name: rec.name.clone(),
            rows,
        })
    }
}

/// Everybody who could be named: the accounts and machines of the server, and every subject of a grant. A group
/// stands as an account that is in this group and in nothing else.
fn candidates(
    grants: &[&Grant],
    known: &[Candidate],
) -> Vec<(SubjectKind, String, Candidate, String)> {
    let mut out = BTreeMap::new();
    for who in known {
        let kind = match who.actor.kind {
            ActorKind::Machine => SubjectKind::Machine,
            _ => SubjectKind::User,
        };
        let row = (who.clone(), who.actor.display.clone());
        out.insert((kind, who.actor.id.clone()), row);
    }
    for g in grants {
        let method = AuthMethod::BreakGlass;
        let mut actor = Actor::user("", &g.subject_display, method);
        let subject = match g.subject_kind {
            SubjectKind::User => {
                actor.id.clone_from(&g.subject);
                g.subject.clone()
            }
            SubjectKind::Machine => {
                actor = Actor::machine(&g.subject, &g.subject_display, method);
                g.subject.clone()
            }
            SubjectKind::SamlGroup => {
                actor.saml_groups.push(g.subject.clone());
                g.subject.clone()
            }
            // The directory compares these without regard to case, so one row for all spellings.
            SubjectKind::LdapGroup => {
                actor.ldap_groups.push(g.subject.clone());
                g.subject.to_lowercase()
            }
        };
        let who = Candidate {
            actor,
            groups_unknown: false,
            off: false,
        };
        out.entry((g.subject_kind, subject))
            .or_insert_with(|| (who, g.subject_display.clone()));
    }
    out.into_iter()
        .map(|((kind, subject), (who, display))| (kind, subject, who, display))
        .collect()
}
