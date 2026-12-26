//! Second half of giving out shares: the new set counts only after people proved that they hold it.
use crate::{
    crypto::{Key, KeyRing},
    engine::{Engine, lock},
    error::{Error, Result},
    model::*,
    rekey::sealed_by,
    seal::{RawShare, SealConfig},
    vault::Vault,
};
use aws_lc_rs::constant_time::verify_slices_are_equal as same;
use sv_types::*;
use zeroize::Zeroizing;

const CONFIRM: &str = "vault.confirm_share";
/// Rows of one step of the root key rotation, so that others get their turn in between.
const STEP: usize = 1000;

/// The proven key of a new set.
struct Proven {
    set_id: u32,
    unseal: Key,
}

/// Are these the root keys of this vault? Shares of another vault open their own seal record just as well.
pub(crate) fn our_roots(ring: &KeyRing, roots: &[(u32, Key)]) -> bool {
    let ours: Vec<_> = std::iter::once(&ring.current).chain(&ring.older).collect();
    let known = |(epoch, root): &(u32, Key)| {
        ours.iter()
            .any(|k| k.epoch == *epoch && same(k.root.bytes(), root.bytes()).is_ok())
    };
    ours.len() == roots.len() && roots.iter().all(known)
}

impl Vault {
    /// Gives back one of the new shares, after `init` or `rekey_shares`. When enough of them came back in
    /// one session (`Context::session_id`) the new set counts: after `init` secrets can be stored; after
    /// `rekey_shares` the old set ends and the root key is replaced in the same call, so that old shares
    /// with an old backup open only that backup. If this is cut off, `SealStatus::root_rotation` stays true
    /// and `root_rotation_step` finishes it. Give `auto` when automatic unseal is on, otherwise it is
    /// switched off. Owner or system.
    pub fn confirm_share(
        &self,
        ctx: &Context,
        share: &str,
        auto: Option<&dyn AutoUnseal>,
    ) -> Result<SealStatus> {
        self.authorize(ctx, &[SystemRole::Owner], CONFIRM)?;
        let (c, share) = (ctx.clone(), RawShare::parse(share));
        let Some(proven) = self.writer.alone(move |e| e.confirm_share(&c, share))? else {
            return Ok(self.status_for(Some(ctx)));
        };
        // Outside of the writer: the machine's key store may be slow.
        let root = Key::random()?;
        let blob = auto.map(|a| sealed_by(a, &root)).transpose()?;
        let c = ctx.clone();
        self.writer.alone(move |e| {
            let config = e.config()?;
            let new = config.pending.filter(|p| p.set_id == proven.set_id);
            let mut new = *new.ok_or(Error::Conflict("the new shares were replaced again"))?;
            new.confirmed = true;
            if blob.is_some()
                && let (Some(new), Some(old)) = (new.roots.first_mut(), config.roots.first())
            {
                new.by_auto = old.by_auto.clone();
            }
            let event = AuditEvent::new("vault.root_rotation", Outcome::Success)
                .detail("because", "new shares confirmed");
            e.begin_rotation(c, new, &proven.unseal, root, blob, event)
        })?;
        while !self.root_rotation_step(STEP)?.finished {}
        Ok(self.status())
    }

    /// Do these shares, given all at once, open the seal record of this vault as it is now? Changes nothing and does
    /// not collect. Shares that were replaced, and shares of another vault, do not, whatever the record says.
    pub fn proves_shares(&self, shares: &[&str]) -> Result<()> {
        let shares: Vec<_> = shares
            .iter()
            .map(|s| Zeroizing::new((*s).to_owned()))
            .collect();
        self.writer.alone_urgent(move |e| {
            let ring = e.shared.trusted_ring()?;
            let texts: Vec<&str> = shares.iter().map(|s| s.as_str()).collect();
            let (_, roots) = e.config()?.open_texts(&texts)?;
            match our_roots(&ring, &roots) {
                true => Ok(()),
                false => Err(Error::Integrity),
            }
        })
    }

    /// The time that decides about end dates: it never goes below the newest time seen.
    pub fn now(&self) -> TimeMs {
        self.shared.now()
    }
}

impl Engine {
    /// Some when the new set is proven and still needs its root key.
    fn confirm_share(&mut self, ctx: &Context, share: Result<RawShare>) -> Result<Option<Proven>> {
        let shared = self.shared.clone();
        let mut config = self.config()?;
        let new: SealConfig = match &config.pending {
            Some(p) => p.as_ref().clone(),
            None if !config.confirmed => config.clone(),
            None => return Err(Error::Conflict("no new shares are waiting")),
        };
        let (now, ring) = (shared.now(), shared.trusted_ring()?);
        let add = || {
            let all = lock(&shared.confirming).add(ctx, now, &new, share?)?;
            let opened = all.map(|all| new.open(&all)).transpose()?;
            match opened.as_ref().is_none_or(|(_, r)| our_roots(&ring, r)) {
                true => Ok(opened),
                // Whoever wrote this set does not hold our key.
                false => Err(Error::Integrity),
            }
        };
        let event = |outcome| AuditEvent::new(CONFIRM, outcome);
        let c = ctx.clone();
        match add() {
            Ok(None) => {
                let given = lock(&shared.confirming).given(Some(ctx), now);
                let event = event(Outcome::Success)
                    .detail("given", given)
                    .detail("needed", new.threshold);
                self.run_now(move |tx| Ok(tx.log(&c, event)))?;
                Ok(None)
            }
            Ok(Some((unseal, _))) if config.confirmed => {
                let event = event(Outcome::Success).detail("state", "confirmed");
                self.run_now(move |tx| Ok(tx.log(&c, event)))?;
                Ok(Some(Proven {
                    set_id: new.set_id,
                    unseal,
                }))
            }
            Ok(Some(_)) => {
                config.confirmed = true;
                let event = event(Outcome::Success).detail("state", "confirmed");
                self.save_config(c, config, event)?;
                Ok(None)
            }
            Err(e) => {
                let event = event(Outcome::Denied).detail("why", e.code());
                self.run_now(move |tx| Ok(tx.log(&c, event)))?;
                Err(e)
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::engine::wr;

    fn made(dir: &std::path::Path) -> (Vault, Vec<Share>) {
        let options = Options {
            reserve_bytes: 0,
            ..Options::default()
        };
        let v = Vault::open(&dir.join("vault.db"), options).unwrap();
        let shares = v.init(&Context::system("t"), ShareOptions::default());
        (v, shares.unwrap())
    }

    /// However a set of another vault got into the seal row: its shares prove another root key.
    #[test]
    fn a_waiting_set_of_another_vault_is_refused() {
        let ctx = Context::system("t");
        let (a, b) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let ((v, ours), (other, theirs)) = (made(a.path()), made(b.path()));
        for s in &ours[..3] {
            v.confirm_share(&ctx, s.expose(), None).unwrap();
        }
        let foreign = other.shared.config.read().unwrap().clone().unwrap();
        let mut planted = v.shared.config.read().unwrap().clone().unwrap();
        planted.pending = Some(Box::new(foreign));
        *wr(&v.shared.config) = Some(planted);
        let give = |n: usize| v.confirm_share(&ctx, theirs[n].expose(), None);
        assert!(give(0).is_ok() && give(1).is_ok());
        assert_eq!(give(2).err(), Some(Error::Integrity));
        v.seal(&ctx).unwrap();
        for s in &ours[..3] {
            v.unseal_share(&ctx, s.expose()).unwrap();
        }
        assert!(!v.status().sealed);
    }
}
