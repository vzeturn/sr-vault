//! Made-up rules for machines and made-up holders, for the two parts of the secret panel.
use super::answer::{MISSING, NONE, Out, body, ok};
use super::data::{DAY, Store};
use crate::api::Verb::{self, Delete, Get, Post, Put};
use std::cell::RefCell;
use std::collections::BTreeMap;
use sv_types::*;

thread_local! { static TEXTS: RefCell<BTreeMap<String, String>> = const { RefCell::new(BTreeMap::new()) }; }

/// The mock cannot read a policy: every stored text is said like this one.
fn example(machine: String) -> RuleStatement {
    RuleStatement {
        deny: true,
        everybody: false,
        except: false,
        machines: vec![machine],
        actions: vec!["GetSecretValue".into()],
        conditions: vec![RuleCondition {
            kind: "network".into(),
            key: None,
            not: true,
            like: false,
            values: vec!["192.0.2.0/24".into()],
        }],
    }
}

impl Store {
    pub(super) fn rule_routes(
        &mut self,
        i: usize,
        verb: Verb,
        rest: &[&str],
        json: &str,
        now: i64,
    ) -> Out {
        let id = self.secrets[i].id.clone();
        let machines: Vec<String> = self.machines.iter().map(|m| m.name.clone()).collect();
        let first = machines
            .first()
            .cloned()
            .unwrap_or_else(|| "build-1".into());
        match (verb, rest) {
            (Get, ["rules"]) => ok(&rules(&id, machines, first)),
            (Put, ["rules"]) => {
                let input: RulesInput = body(json)?;
                readable(&input.policy).ok_or((400, "invalid"))?;
                TEXTS.with(|t| t.borrow_mut().insert(id.clone(), input.policy));
                ok(&rules(&id, machines, first))
            }
            (Delete, ["rules"]) => {
                TEXTS.with(|t| t.borrow_mut().remove(&id));
                NONE
            }
            (Post, ["rules", "check"]) => {
                let input: RulesInput = body(json)?;
                let good = readable(&input.policy).is_some();
                let wrong = RuleFinding {
                    message: "the policy is not valid JSON".into(),
                    statement: None,
                    line: Some(1),
                    column: Some(1),
                };
                ok(&RuleCheck {
                    findings: if good { Vec::new() } else { vec![wrong] },
                    statements: if good {
                        vec![example(first)]
                    } else {
                        Vec::new()
                    },
                })
            }
            (Get, ["who"]) => ok(&self.holders(i, first, now)),
            (Get, ["who", "export"]) => Ok(
                "\u{feff}kind,name,rights_of_grant\r\nuser,Trần Quốc Bảo,list reveal\r\n".into(),
            ),
            _ => Err(MISSING),
        }
    }

    fn holders(&self, i: usize, machine: String, now: i64) -> WhoMay {
        let ground = |folder: &str, kind, display: &str, until| Ground {
            folder: folder.into(),
            subject_kind: kind,
            subject_display: display.into(),
            capabilities: vec![Capability::List, Capability::Reveal],
            system_role: None,
            expires_at: until,
        };
        let person = |subject: &str, grant: Ground| Holder {
            kind: SubjectKind::User,
            subject: subject.into(),
            display: subject.into(),
            capabilities: grant.capabilities.clone(),
            grants: vec![grant],
            taken: Vec::new(),
            groups_unknown: false,
            off: false,
        };
        let group = ground("/", SubjectKind::SamlGroup, "vault-admins", None);
        let mut unknown = person(
            "Nguyễn Minh Anh",
            ground(
                "app",
                SubjectKind::User,
                "Nguyễn Minh Anh",
                Some(now + 30 * DAY),
            ),
        );
        unknown.groups_unknown = true;
        let mut kept = person(
            &machine,
            ground("app", SubjectKind::Machine, &machine, None),
        );
        kept.kind = SubjectKind::Machine;
        kept.taken = vec![Taken {
            action: "GetSecretValue".into(),
            always: false,
        }];
        WhoMay {
            name: self.secrets[i].name.clone(),
            rows: vec![person("Trần Quốc Bảo", group), unknown, kept],
        }
    }
}

fn readable(text: &str) -> Option<serde_json::Value> {
    serde_json::from_str(text)
        .ok()
        .filter(serde_json::Value::is_object)
}

fn rules(id: &str, machines: Vec<String>, first: String) -> Rules {
    let policy = TEXTS.with(|t| t.borrow().get(id).cloned());
    Rules {
        statements: policy.iter().map(|_| example(first.clone())).collect(),
        policy,
        readable: true,
        machines,
        revision: 1,
    }
}
