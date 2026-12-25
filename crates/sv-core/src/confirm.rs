//! Second half of giving out shares, and the way back from a state that cannot be proven.
use crate::{
    access::denied,
    collection,
    crypto::Key,
    engine::{Engine, lock, place, rd},
    error::{Error, Result},
    model::*,
    rekey::{own, sealed_by},
    seal::{RawShare, SealConfig},
    state::State,
    store::{T, row},
    vault::Vault,
};
use sv_types::*;

const CONFIRM: &str = "vault.confirm_share";
const ACCEPT: &str = "vault.accept_state";
/// Rows of one step of the root key rotation, so that others get their turn in between.
const STEP: usize = 1000;

/// The proven key of a new set.
struct Proven {
    set_id: u32,
    unseal: Key,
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

    /// Takes the stored state as it is, after `SealStatus::recovery` or a wrong clock. Console only
    /// (`Context::system`), with enough recovery shares. Look at grants and protection afterwards.
    pub fn accept_state(&self, ctx: &Context, shares: &[&str]) -> Result<SealStatus> {
        let (ctx, shares) = (ctx.clone(), own(shares));
        self.writer.alone_urgent(move |e| {
            let config = rd(&e.shared.config).clone();
            let config = config.ok_or(Error::NotInitialised)?;
            if ctx.actor.kind != ActorKind::System {
                return e.run_now(move |tx| Err(denied(tx, &ctx, ACCEPT, "not_the_console")));
            }
            e.prove(&ctx, &config, &shares, ACCEPT)?;
            e.accept_state(&ctx, &config)
        })?;
        Ok(self.status())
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
        let now = shared.now();
        let add = || {
            let all = lock(&shared.confirming).add(ctx, now, &new, share?)?;
            all.map(|all| new.open(&all)).transpose()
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

    fn accept_state(&mut self, ctx: &Context, config: &SealConfig) -> Result<()> {
        let shared = self.shared.clone();
        let ring = shared.ring()?;
        let json = serde_json::to_vec(config).map_err(|_| Error::Crypto)?;
        lock(&shared.newest).reset();
        let now = shared.now();
        let opens = |t: T, k: &[u8], v: &[u8]| match t {
            T::Meta if k == row::SEAL => true,
            T::Versions => k.split_last_chunk::<4>().is_some_and(|(id, n)| {
                let value = ring.open_value(id, u32::from_be_bytes(*n), v);
                value.is_ok_and(|v| SecretValues::decode(&v).is_ok())
            }),
            T::Kv => ring
                .open_meta(place(t, k), v)
                .is_ok_and(|p| collection::decode(&p).is_ok()),
            _ => ring.open_meta(place(t, k), v).is_ok(),
        };
        let (chain, state) = self.transact(|e, txn| {
            let (mut chain, _) = e.parts()?;
            crate::store::write(txn, T::Meta, row::SEAL, Some(&json))?;
            let (mut state, damaged) = State::accept(txn, &ring.current.state, opens)?;
            let was = chain
                .recovery
                .take()
                .unwrap_or_else(|| "nothing".to_owned());
            chain.latest = now;
            let event = AuditEvent::new(ACCEPT, Outcome::Success)
                .detail("was", was)
                .detail("unreadable_rows", damaged);
            let rows = vec![chain.append(ctx, &event, now)?];
            let due = chain.checkpoint_due(now, &shared.options);
            chain.finish(txn, &ring, &mut state, rows, now, due)?;
            Ok((chain, state))
        })?;
        *crate::engine::wr(&shared.head) = Some(chain.clone());
        (self.chain, self.state) = (Some(chain), Some(state));
        self.reload()?;
        Ok(())
    }
}
