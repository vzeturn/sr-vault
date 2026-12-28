//! What a vault holds, told as names and numbers only. The server asks it whether a vault is still as empty as its
//! setup left it. A collection this crate has never heard of is told as well, so nothing new is overlooked.
use crate::{Error, Result, Vault, engine::rd};
use sv_types::Grant;

/// Every count takes in what is deleted, decided or switched off: a vault that held something once is not empty.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Contents {
    pub secrets: usize,
    pub approvals: usize,
    pub grants: Vec<Grant>,
    pub rows: Vec<RowName>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RowName {
    pub collection: String,
    pub key: String,
    /// The row ends by itself: a session, a counter, a ticket.
    pub ends: bool,
}

impl Vault {
    /// `Integrity`: something is switched off or lost, so nobody can say what the vault holds.
    pub fn contents(&self) -> Result<Contents> {
        self.shared.trusted_ring()?;
        let now = self.shared.now();
        let cache = rd(&self.shared.cache).clone();
        if !cache.off.is_empty() || !cache.kv_off.is_empty() || !cache.kv_lost.rows().is_empty() {
            return Err(Error::Integrity);
        }
        let rows = rd(&self.shared.kv)
            .iter()
            .filter(|(_, i)| i.expires_at.is_none_or(|end| now < end))
            .map(|((collection, key), i)| RowName {
                collection: collection.clone(),
                key: key.clone(),
                ends: i.expires_at.is_some(),
            })
            .collect();
        Ok(Contents {
            secrets: cache.secrets.len(),
            approvals: cache.approvals.len(),
            grants: cache.grants.values().map(|g| Grant::clone(g)).collect(),
            rows,
        })
    }
}
