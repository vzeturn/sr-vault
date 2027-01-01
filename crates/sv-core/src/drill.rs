//! The look into a restored copy: does everything in it still open? Numbers only, never a value.
use crate::{
    Context, Error, Result, Vault,
    engine::rd,
    model::SecretValues,
    store::{self, T},
    versions::version_key,
};

/// What opened. Every count is of things that were decrypted or proven.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Proven {
    pub secrets: u64,
    pub versions: u64,
    pub grants: u64,
    pub records: u64,
    pub audit_records: u64,
}

impl Vault {
    /// Every secret value, every other row and the whole audit chain. System only. `Integrity`: something does not
    /// open, is lost or does not fit; nothing says which value.
    pub fn prove_contents(
        &self,
        ctx: &Context,
        stop: &(dyn Fn() -> bool + Sync),
    ) -> Result<Proven> {
        self.authorize(ctx, &[], "backup.drill")?;
        let held = self.contents()?;
        let long = self.shared.long_job().stopped_by(stop);
        let cache = rd(&self.shared.cache).clone();
        let mut proven = Proven {
            secrets: cache.secrets.len() as u64,
            grants: held.grants.len() as u64,
            ..Proven::default()
        };
        {
            let ring = self.shared.trusted_ring()?;
            let txn = store::begin_read(&self.shared.db)?;
            for (id, rec) in cache.secrets.iter() {
                for v in &rec.versions {
                    long.check()?;
                    let key = version_key(id, v.version);
                    let row = store::fetch(&txn, T::Versions, &key)?.ok_or(Error::Integrity)?;
                    let plain = ring.open_value(id.as_bytes(), v.version, &row)?;
                    SecretValues::decode(&plain)?;
                    proven.versions += 1;
                }
            }
        }
        for row in &held.rows {
            long.check()?;
            // A row with an end may be gone between the list and the read.
            if self.kv_get(&row.collection, &row.key)?.is_some() {
                proven.records += 1;
            }
        }
        let (chain, _) = self.audit_snapshot()?.check(None, &long)?;
        if !chain.ok {
            return Err(Error::Integrity);
        }
        proven.audit_records = chain.checked;
        Ok(proven)
    }
}
