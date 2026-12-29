//! The servers that the vault itself may contact (SPEC, D9).
//!
//! The firewall lets nothing out but questions to the name and time servers. The administrator names every other server in
//! the settings of the vault, so the vault tells the helper their addresses. They are kept beside the settings of the
//! machine and not inside them: they lock nobody out, so they need no confirmation, and a network change that is taken
//! back does not take them back.
use super::core::{Answer, Core, done, error, failed};
use super::note;
use crate::cmd::Runner;
use crate::config::{MAX_SERVERS, Outbound, SystemConfig};
use crate::proto::{ErrorCode, Response};
use crate::store;
use std::collections::BTreeSet;

const DETAIL: usize = 200;

fn sorted(list: impl IntoIterator<Item = Outbound>) -> Vec<Outbound> {
    let mut seen = BTreeSet::new();
    let mut out: Vec<Outbound> = list
        .into_iter()
        .filter(|o| seen.insert((o.net, o.port)))
        .collect();
    out.sort_by_key(|o| (o.net, o.port));
    out
}

/// For the audit: which servers, as far as they fit.
fn describe(list: &[Outbound]) -> String {
    let mut text = format!("{} servers", list.len());
    for o in list {
        let one = format!(" {} port {}", o.net.addr(), o.port);
        if text.len() + one.len() > DETAIL {
            text.push_str(" ...");
            break;
        }
        text.push_str(&one);
    }
    text
}

impl<R: Runner> Core<R> {
    /// The settings that are in effect.
    pub(super) fn active(&self) -> Result<SystemConfig, Response> {
        let commit = self.commit.as_ref();
        let active = commit.map(|c| c.active().clone());
        active.ok_or_else(|| failed("the settings are damaged"))
    }

    /// At the start, before the settings are applied. A damaged file opens nothing; the vault sends its list again.
    pub(super) fn load_outbound(&mut self) {
        match store::read_json::<Vec<Outbound>>(&self.state_file("outbound.json")) {
            Ok(None) => {}
            Ok(Some(l)) if l.len() <= MAX_SERVERS && l.iter().all(Outbound::is_server) => {
                self.outbound = l
            }
            Ok(Some(_)) => note("the list of servers holds an address that is not allowed"),
            Err(e) => note(&format!("the list of servers: {e}")),
        }
    }

    /// Holds at once and takes the place of the list before.
    pub(super) fn set_outbound(&mut self, by: &str, list: Vec<Outbound>) -> Answer {
        if list.len() > MAX_SERVERS || !list.iter().all(Outbound::is_server) {
            return Err(error(
                ErrorCode::Invalid,
                "each entry is one server and one port",
            ));
        }
        let new = sorted(list);
        if new == self.outbound {
            return done();
        }
        let active = self.active()?;
        let old = std::mem::replace(&mut self.outbound, new);
        let result = self.with_host(|h| h.load_firewall(&active)).and_then(|()| {
            store::write_json(&self.state_file("outbound.json"), &self.outbound)
                .map_err(|e| e.to_string())
        });
        if let Err(e) = result {
            // What is loaded and what is stored say the same again.
            self.outbound = old;
            if let Err(e) = self.with_host(|h| h.load_firewall(&active)) {
                note(&format!("firewall: {e}"));
            }
            self.event("firewall.outbound", by, false, e.clone());
            return Err(failed(e));
        }
        let what = describe(&self.outbound);
        self.event("firewall.outbound", by, true, what);
        done()
    }
}
