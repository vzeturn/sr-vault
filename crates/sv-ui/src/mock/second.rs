//! Made-up answers for everything that needs proof or a second person: shares entered back, changes that
//! weaken a secret, and people with several accounts.
use super::answer::{MISSING, NONE, Out, at, body, ok, page};
use super::data::{DAY, MINUTE, PEOPLE, Store};
use crate::api::Verb::{self, Get, Post};
use std::collections::BTreeMap;
use sv_types::*;

/// Questions about a restore until the new server answers: one to the old one, one to nobody, then the new one.
pub const AWAY: u8 = 3;

#[derive(Default)]
pub struct Second {
    /// Shares that were shown and how many of them have to come back.
    issued: Vec<String>,
    needed: u8,
    given: Vec<String>,
    /// After a setup nothing else works until the shares came back.
    pub blocked: bool,
    pub setup: super::setup::Setup,
    /// Questions about a restore that are still answered as by a server that ends: the first says it is done.
    pub away: u8,
    /// None until asked: then the situation says what it is.
    pub acme: Option<AcmeState>,
    changes: Vec<ChangeRequest>,
    waiting: BTreeMap<Id, SecretInput>,
    people: Vec<Person>,
}

impl Second {
    pub fn new(empty: bool, secrets: &[SecretMeta], now: i64) -> Self {
        if empty {
            return Self::default();
        }
        let input = |s: &SecretMeta| SecretInput {
            name: s.name.clone(),
            kind: s.kind,
            sensitivity: s.sensitivity,
            description: s.description.clone(),
            tags: s.tags.clone(),
            expires_at: s.expires_at,
            require_reason: s.require_reason,
            require_approval: s.require_approval,
            values: None,
        };
        let mut waiting = BTreeMap::new();
        let mut changes = vec![];
        let guarded = secrets.iter().filter(|s| s.require_approval);
        let texts = [
            (1, "Ứng dụng báo cáo chạy ban đêm, không có ai để duyệt"),
            (2, "Chuyển tài khoản này sang nhóm vận hành quản lý"),
        ];
        for (n, (s, (who, reason))) in guarded.cycle().zip(texts).enumerate() {
            let id = format!("c-{n}");
            let mut to = input(s);
            let weakens = if n == 0 {
                (to.require_approval, to.sensitivity) = (false, Sensitivity::Normal);
                vec![Weakening::ApprovalOff, Weakening::SensitivityDown]
            } else {
                to.name = "ops/moved".into();
                vec![Weakening::LeavesProtectedFolder]
            };
            changes.push(ChangeRequest {
                id: id.clone(),
                secret_id: s.id.clone(),
                secret_name: s.name.clone(),
                new_name: to.name.clone(),
                new_sensitivity: to.sensitivity,
                weakens,
                requester: PEOPLE[who].1.into(),
                reason: reason.into(),
                state: ApprovalState::Waiting,
                created_at: now - 14 * MINUTE * (n as i64 + 1),
                decided_by: None,
            });
            waiting.insert(id, to);
        }
        // Asked by the one who is signed in, approved, and not made yet.
        let high = |s: &&SecretMeta| !s.require_approval && s.sensitivity == Sensitivity::High;
        if let Some(s) = secrets.iter().rev().find(high) {
            let to = SecretInput {
                sensitivity: Sensitivity::Normal,
                ..input(s)
            };
            changes.push(ChangeRequest {
                id: "c-ready".into(),
                secret_id: s.id.clone(),
                secret_name: s.name.clone(),
                new_name: to.name.clone(),
                new_sensitivity: to.sensitivity,
                weakens: vec![Weakening::SensitivityDown],
                requester: PEOPLE[0].1.into(),
                reason: "Tài khoản này chỉ còn dùng cho máy thử".into(),
                state: ApprovalState::Approved,
                created_at: now - 40 * MINUTE,
                decided_by: Some(PEOPLE[1].1.into()),
            });
            waiting.insert("c-ready".into(), to);
        }
        Self {
            changes,
            waiting,
            people: people(now),
            ..Self::default()
        }
    }
}

/// The first two have linked accounts. The third signs in both ways without a link, so nobody can say that
/// these are not two people.
fn people(now: i64) -> Vec<Person> {
    let one = |id: &str, who: usize, method, linked, days: i64| Identity {
        id: id.into(),
        method,
        account: if method == AuthMethod::Saml {
            format!("{}@corp.example", PEOPLE[who].0)
        } else {
            format!("CORP\\{}", PEOPLE[who].0)
        },
        last_used: Some(now - days * DAY),
        linked,
    };
    let person = |id: &str, who: usize, identities| Person {
        id: id.into(),
        display: PEOPLE[who].1.into(),
        identities,
    };
    use AuthMethod::{Ldap, Saml};
    let (claim, hand) = (Some(LinkSource::Claim), Some(LinkSource::Administrator));
    vec![
        person(
            "u-1",
            0,
            vec![one("i-1", 0, Saml, claim, 0), one("i-2", 0, Ldap, claim, 9)],
        ),
        person(
            "u-2",
            1,
            vec![one("i-3", 1, Saml, hand, 1), one("i-4", 1, Ldap, hand, 30)],
        ),
        person("u-3", 2, vec![one("i-5", 2, Saml, None, 40)]),
        person("u-4", 2, vec![one("i-6", 2, Ldap, None, 2)]),
        person("u-5", 3, vec![one("i-7", 3, Saml, None, 3)]),
    ]
}

/// In this story everything below erp/prod is protected.
fn weakens(old: &SecretMeta, new: &SecretInput) -> Vec<Weakening> {
    let mut w = crate::logic::weakened(old, new);
    if old.name.starts_with("erp/prod/") && !new.name.starts_with("erp/prod/") {
        w.push(Weakening::LeavesProtectedFolder);
    }
    w
}

impl Store {
    pub fn issue(&mut self, shares: u8, needed: u8) -> Out {
        let list: Vec<String> = (0..shares).map(|_| self.made_up(44)).collect();
        (self.second.issued, self.second.needed) = (list.clone(), needed);
        self.second.given.clear();
        ok(&InitResult { shares: list })
    }

    /// GET and POST of /init/confirm and /rekey/confirm.
    pub fn share_back(&mut self, verb: Verb, json: &str) -> Out {
        let s = &mut self.second;
        if s.issued.is_empty() {
            return Err(MISSING);
        }
        if verb == Post {
            let share = body::<UnsealRequest>(json)?.share.clone();
            if !s.issued.contains(&share) || s.given.contains(&share) {
                return Err((400, "bad_share"));
            }
            s.given.push(share);
        }
        let check = ShareCheck {
            needed: s.needed,
            given: s.given.len().min(usize::from(u8::MAX)) as u8,
            done: s.given.len() >= usize::from(s.needed),
        };
        if check.done {
            s.issued.clear();
            s.given.clear();
            s.blocked = false;
        }
        ok(&check)
    }

    /// As the vault: an approval lets the one who asked make the same edit once.
    pub fn may_edit(
        &mut self,
        old: &SecretMeta,
        new: &SecretInput,
    ) -> Result<(), (u16, &'static str)> {
        if weakens(old, new).is_empty() {
            return Ok(());
        }
        let what = |i: &SecretInput| {
            let switches = (i.require_reason, i.require_approval);
            (i.name.clone(), i.sensitivity, switches)
        };
        let me = self.my_name();
        let s = &mut self.second;
        let found = s.changes.iter_mut().find(|c| {
            c.secret_id == old.id
                && c.requester == me
                && c.state == ApprovalState::Approved
                && s.waiting.get(&c.id).is_some_and(|w| what(w) == what(new))
        });
        let c = found.ok_or((403, "second_person_required"))?;
        c.state = ApprovalState::Expired;
        Ok(())
    }

    pub fn change_routes(
        &mut self,
        verb: Verb,
        parts: &[&str],
        query: &BTreeMap<String, String>,
        json: &str,
        now: i64,
    ) -> Out {
        let me = self.my_name();
        match (verb, parts) {
            (Get, []) => {
                let found: Vec<&ChangeRequest> = self
                    .second
                    .changes
                    .iter()
                    .filter(|c| query.get("secret").is_none_or(|s| *s == c.secret_id))
                    .collect();
                page(&found)
            }
            (Post, []) => {
                let r: ChangeInput = body(json)?;
                if r.change.values.is_some() {
                    return Err((400, "invalid"));
                }
                let i = at(&mut self.secrets, &r.secret_id, |s| &s.id)?;
                let new = ChangeRequest {
                    id: format!("c-{}", self.number() % 100_000 + 10),
                    secret_name: self.secrets[i].name.clone(),
                    new_name: r.change.name.clone(),
                    new_sensitivity: r.change.sensitivity,
                    weakens: weakens(&self.secrets[i], &r.change),
                    secret_id: r.secret_id.clone(),
                    requester: me,
                    reason: r.reason.clone(),
                    state: ApprovalState::Waiting,
                    created_at: now,
                    decided_by: None,
                };
                self.second.waiting.insert(new.id.clone(), r.change.clone());
                self.second.changes.insert(0, new.clone());
                ok(&new)
            }
            (Post, [id, "decide"]) => {
                let r: ChangeDecision = body(json)?;
                let i = at(&mut self.second.changes, id, |c| &c.id)?;
                let c = self.second.changes[i].clone();
                if c.state != ApprovalState::Waiting {
                    return Err((409, "conflict"));
                }
                if c.requester == me {
                    return Err((403, "own_request"));
                }
                let proved = self
                    .second
                    .people
                    .iter()
                    .filter(|p| p.display == c.requester)
                    .count()
                    < 2;
                if r.approve && !proved {
                    return Err((403, "persons_not_linked"));
                }
                let c = &mut self.second.changes[i];
                c.state = if r.approve {
                    ApprovalState::Approved
                } else {
                    ApprovalState::Refused
                };
                c.decided_by = Some(me);
                ok(c)
            }
            _ => Err(MISSING),
        }
    }

    pub fn people_routes(&mut self, verb: Verb, parts: &[&str], json: &str) -> Out {
        let people = &mut self.second.people;
        match (verb, parts) {
            (Get, []) => page(people),
            (Post, ["link"]) => {
                let r: LinkInput = body(json)?;
                let of = |people: &[Person], id: &str| {
                    people
                        .iter()
                        .position(|p| p.identities.iter().any(|i| i.id == id))
                        .ok_or(MISSING)
                };
                let (a, b) = (of(people, &r.ldap)?, of(people, &r.saml)?);
                if a == b {
                    return ok(&people[a]);
                }
                if people[a].identities.len() + people[b].identities.len() > 2 {
                    return Err((409, "person_conflict"));
                }
                let more = std::mem::take(&mut people[b].identities);
                people[a].identities.extend(more);
                for i in &mut people[a].identities {
                    i.linked = Some(LinkSource::Administrator);
                }
                let joined = people[a].clone();
                people.remove(b);
                ok(&joined)
            }
            (Post, ["unlink"]) => {
                let r: UnlinkInput = body(json)?;
                let of = people
                    .iter()
                    .position(|p| p.identities.iter().any(|i| i.id == r.identity))
                    .ok_or(MISSING)?;
                if people[of]
                    .identities
                    .iter()
                    .any(|i| i.linked != Some(LinkSource::Administrator))
                {
                    return Err((409, "link_not_allowed"));
                }
                for i in &mut people[of].identities {
                    i.linked = None;
                }
                let rest = people[of].identities.split_off(1);
                let display = people[of].display.clone();
                people.extend(rest.into_iter().map(|i| Person {
                    id: format!("u-{}", i.id),
                    display: display.clone(),
                    identities: vec![i],
                }));
                NONE
            }
            _ => Err(MISSING),
        }
    }
}
