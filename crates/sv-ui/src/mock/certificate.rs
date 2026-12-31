//! The certificate of the made-up vault: an imported one, and the one by ACME.
//! ?mock=acmeon has it in use, ?mock=acmefail has a renewal that fails; any other situation starts with ACME off.
use super::answer::{MISSING, Out, ok};
use super::data::{DAY, HOUR, Store};
use crate::api::Verb::{self, Delete, Get, Put};
use sv_types::*;

impl Store {
    pub fn imported(&mut self, now: i64) -> Out {
        (self.tls.self_issued, self.tls.not_after) = (false, now + 365 * DAY);
        self.tls.issuer = "CN=Corp Issuing CA".into();
        ok(&self.tls)
    }

    pub fn acme(&mut self, verb: Verb, json: &str, now: i64) -> Out {
        match verb {
            Get => {}
            Put => {
                self.stepped_up(now)?;
                let new: AcmeInput = serde_json::from_str(json).map_err(|_| (400, "invalid"))?;
                self.second.acme = Some(AcmeState {
                    on: true,
                    has_eab_key: !new.eab_key_id.is_empty(),
                    directory_url: new.directory_url.clone(),
                    email: new.email.clone(),
                    eab_key_id: new.eab_key_id.clone(),
                    ca_pem: new.ca_pem.clone(),
                    ..AcmeState::default()
                });
            }
            Delete => {
                self.stepped_up(now)?;
                self.second.acme = Some(AcmeState::default());
            }
            _ => return Err(MISSING),
        }
        let first = || first(&self.scene, now);
        ok(self.second.acme.get_or_insert_with(first))
    }
}

fn first(scene: &str, now: i64) -> AcmeState {
    let failing = scene == "acmefail";
    if !failing && scene != "acmeon" {
        return AcmeState::default();
    }
    AcmeState {
        on: true,
        directory_url: "https://ca.corp.example/acme/acme/directory".into(),
        email: "it@corp.example".into(),
        ca_pem: "-----BEGIN CERTIFICATE-----\nmade up\n-----END CERTIFICATE-----".into(),
        in_use: true,
        next_order: Some(now + if failing { 3 * HOUR } else { 40 * DAY }),
        failing_since: failing.then_some(now - 2 * DAY),
        error: if failing { "challenge" } else { "" }.into(),
        problem: if failing { "connection" } else { "" }.into(),
        ..AcmeState::default()
    }
}
