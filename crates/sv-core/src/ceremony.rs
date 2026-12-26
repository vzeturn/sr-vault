//! Shares given one by one. Every session collects its own set, so a forged share that joins to nonsense
//! spoils only the set of whoever gave it.
use crate::{
    error::{Error, Result},
    model::Context,
    seal::{RawShare, SealConfig},
};
use std::collections::BTreeMap;
use sv_types::TimeMs;

/// Half given sets are forgotten after this time.
const KEPT: i64 = 15 * 60_000;
const MAX_SETS: usize = 64;
/// Open sets from one address; the oldest of them goes when there is one more.
const PER_SOURCE: usize = 4;

struct Set {
    shares: Vec<RawShare>,
    since: TimeMs,
    source: Option<String>,
}
/// Sets by session id. Everything without a session, such as the console, is one set.
#[derive(Default)]
pub(crate) struct Sets(BTreeMap<String, Set>);

impl Sets {
    /// Adds a share. Returns the set when it has enough; right or wrong, it is used up then.
    pub fn add(
        &mut self,
        ctx: &Context,
        now: TimeMs,
        config: &SealConfig,
        share: RawShare,
    ) -> Result<Option<Vec<RawShare>>> {
        self.0.retain(|_, s| now - s.since < KEPT);
        let id = ctx.session_id.clone().unwrap_or_default();
        if let Some(set) = self.0.get(&id) {
            config.accept(&set.shares, &share)?;
        } else {
            config.accept(&[], &share)?;
            self.make_room(ctx)?;
        }
        let set = self.0.entry(id.clone()).or_insert_with(|| Set {
            shares: Vec::new(),
            since: now,
            source: ctx.source_ip.clone(),
        });
        set.shares.push(share);
        if set.shares.len() < usize::from(config.threshold) {
            return Ok(None);
        }
        Ok(self.0.remove(&id).map(|s| s.shares))
    }
    fn make_room(&mut self, ctx: &Context) -> Result<()> {
        let mine = || self.0.iter().filter(|(_, s)| s.source == ctx.source_ip);
        if ctx.source_ip.is_some() && mine().count() >= PER_SOURCE {
            let oldest = mine().min_by_key(|(_, s)| s.since);
            if let Some(id) = oldest.map(|(id, _)| id.clone()) {
                self.0.remove(&id);
            }
        }
        // The console always finds a place.
        match self.0.len() >= MAX_SETS && ctx.source_ip.is_some() {
            true => Err(Error::Busy),
            false => Ok(()),
        }
    }
    /// Shares in the set of one session, or in the fullest set.
    pub fn given(&self, ctx: Option<&Context>, now: TimeMs) -> u8 {
        let id = ctx.map(|c| c.session_id.as_deref().unwrap_or_default());
        self.0
            .iter()
            .filter(|(k, s)| now - s.since < KEPT && id.is_none_or(|id| id == *k))
            .map(|(_, s)| s.shares.len() as u8)
            .max()
            .unwrap_or(0)
    }
}
