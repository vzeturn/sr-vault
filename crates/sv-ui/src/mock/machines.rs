//! Made-up machine identities.
use super::answer::{NONE, Out, at, body, merge, ok, page};
use super::data::{DAY, HOUR, MINUTE, Store, hash, list};
use crate::api::Verb::{self, Delete, Get, Post, Put};
use serde_json::json;
use sv_types::*;

pub fn machines(now: i64) -> Vec<Machine> {
    let one = |id: &str,
               name: &str,
               cidrs: &[&str],
               cert: bool,
               key: bool,
               on: bool,
               used: Option<i64>| Machine {
        id: id.into(),
        name: name.into(),
        allowed_cidrs: list(cidrs),
        cert_fingerprints: if cert {
            vec![hash(id.len() as u64)]
        } else {
            vec![]
        },
        access_key_id: key.then(|| format!("SRV{}", hash(name.len() as u64)[..13].to_uppercase())),
        token_ttl_secs: 900,
        enabled: on,
        last_used: used.map(|m| now - m * MINUTE),
        secret_days: 90,
        secret_expires_at: Some(now + 60 * DAY),
        secret_max_uses: 0,
        secret_uses: 0,
        previous_secret_until: None,
        jwt: None,
    };
    vec![
        one(
            "m-1",
            "erp-web-01",
            &["10.0.4.11"],
            false,
            true,
            true,
            Some(2),
        ),
        one(
            "m-2",
            "erp-web-02",
            &["10.0.4.12"],
            false,
            true,
            true,
            Some(3),
        ),
        one(
            "m-3",
            "erp-worker",
            &["10.0.4.0/28"],
            true,
            false,
            true,
            Some(18),
        ),
        one(
            "m-4",
            "bao-cao-python",
            &["10.0.7.0/24", "10.0.8.15"],
            false,
            true,
            true,
            Some(410),
        ),
        one("m-5", "ci-runner", &[], false, true, true, Some(1500)),
        one(
            "m-6",
            "cong-thong-tin-cu",
            &["10.0.9.3"],
            false,
            true,
            false,
            None,
        ),
    ]
}

impl Store {
    pub fn machine_routes(&mut self, verb: Verb, rest: &[&str], json: &str, now: i64) -> Out {
        match (verb, rest) {
            (Get, []) => page(&self.machines),
            (Post, []) => {
                let id = format!("m-{}", self.number() % 100_000);
                let m = merge(
                    json,
                    json!({ "id": id, "access_key_id": null, "last_used": null }),
                )?;
                self.machines.push(m);
                self.credentials(&id)
            }
            (Post, [id, "credentials"]) => self.credentials(id),
            (Post, [id, "secret"]) => {
                let input: MachineSecretInput = body(json)?;
                let i = at(&mut self.machines, id, |m| &m.id)?;
                let until =
                    (input.overlap_hours > 0).then(|| now + i64::from(input.overlap_hours) * HOUR);
                let m = &mut self.machines[i];
                m.secret_expires_at =
                    (m.secret_days > 0).then(|| now + i64::from(m.secret_days) * DAY);
                m.secret_uses = 0;
                m.previous_secret_until = until;
                let role_id = m.id.clone();
                ok(&MachineSecret {
                    role_id,
                    secret_id: self.made_up(43),
                    previous_until: until,
                })
            }
            (Put, [id]) => {
                let i = at(&mut self.machines, id, |m| &m.id)?;
                let old = &self.machines[i];
                self.machines[i] = merge(
                    json,
                    json!({
                        "id": id,
                        "access_key_id": old.access_key_id,
                        "last_used": old.last_used,
                        "secret_expires_at": old.secret_expires_at,
                        "secret_uses": old.secret_uses,
                    }),
                )?;
                ok(&self.machines[i])
            }
            (Delete, [id]) => {
                let i = at(&mut self.machines, id, |m| &m.id)?;
                self.machines.remove(i);
                NONE
            }
            _ => Err(super::answer::MISSING),
        }
    }

    fn credentials(&mut self, id: &str) -> Out {
        let i = at(&mut self.machines, id, |m| &m.id)?;
        let access_key_id = format!(
            "SRV{}",
            self.made_up(17)
                .to_uppercase()
                .replace(['-', '_', '+', '='], "7")
        );
        self.machines[i].access_key_id = Some(access_key_id.clone());
        let machine = self.machines[i].clone();
        let credentials = MachineCredentials {
            role_id: machine.id.clone(),
            secret_id: self.made_up(43),
            access_key_id,
            secret_access_key: self.made_up(40),
        };
        ok(&MachineCreated {
            machine,
            credentials,
        })
    }
}
