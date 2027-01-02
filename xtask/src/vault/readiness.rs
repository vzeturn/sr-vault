//! The environment check, asked over the web as its page does.
use super::{Vault, call, raw, session, text};
use crate::Res;
use crate::vm::Host;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::thread::sleep;
use std::time::Duration;

const RUN: &str = "readiness/run";

impl Vault {
    /// Runs every check and allows every address of the settings, or none. Gives the state of every check as the page
    /// shows it after the run.
    pub fn environment(&self, h: &Host, allowed: bool) -> Res<BTreeMap<String, String>> {
        let (_, csrf) = session(h, self.password.expose(), self.factor.expose(), &self.step)?;
        let targets = if allowed {
            call(h, "readiness", None)?["entered"].take()
        } else {
            json!([])
        };
        let ask = json!({ "checks": [], "targets": targets });
        let (status, answer) = raw(h, "POST", RUN, Some(&ask), &csrf)?;
        if status != "200" {
            return Err(format!("the environment check over the web: status {status}").into());
        }
        let answer: Value = serde_json::from_str(&answer)?;
        let run = format!("readiness/runs/{}", text(&answer, "id")?);
        for _ in 0..60 {
            if call(h, &run, None)?["state"] != "running" {
                break;
            }
            sleep(Duration::from_secs(1));
        }
        let state = call(h, &run, None)?;
        if state["state"] != "finished" {
            return Err(format!("the environment check is {}", state["state"]).into());
        }
        let page = call(h, "readiness", None)?;
        let results = page["results"].as_array().ok_or("no results")?;
        results
            .iter()
            .map(|r| Ok((text(r, "code")?.to_owned(), text(r, "state")?.to_owned())))
            .collect()
    }
}
