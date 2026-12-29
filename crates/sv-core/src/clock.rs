//! The clock of the machine was set while the vault was still being set up.
//!
//! The vault never takes a time before the newest one it has seen. That keeps end dates honest, but a machine that was
//! started with a clock hours ahead would then live in the future until the hours have passed. While the vault holds no
//! secret nothing depends on that, so the time may begin again.
use crate::{
    AuditEvent, Context, Error, Result, Vault,
    engine::{Engine, lock, rd, wr},
};

impl Vault {
    /// Takes the clock of the machine as it is now. The system only, and only while there is no secret.
    pub fn clock_was_set(&self, ctx: &Context, event: AuditEvent) -> Result<()> {
        self.authorize(ctx, &[], "vault.clock")?;
        let ctx = ctx.clone();
        self.writer.alone(move |e| e.clock_was_set(&ctx, &event))
    }
}

impl Engine {
    fn clock_was_set(&mut self, ctx: &Context, event: &AuditEvent) -> Result<()> {
        let shared = self.shared.clone();
        let ring = shared.trusted_ring()?;
        if !rd(&shared.cache).secrets.is_empty() {
            return Err(Error::Conflict("the vault holds secrets"));
        }
        let now = shared.seen();
        let (chain, state) = self.transact(|e, txn| {
            let (mut chain, mut state) = e.parts()?;
            chain.latest = now;
            let rows = vec![chain.append(ctx, event, now)?];
            chain.finish(txn, &ring, &mut state, rows, now, true)?;
            Ok((chain, state))
        })?;
        *wr(&shared.head) = Some(chain.clone());
        (self.chain, self.state) = (Some(chain), Some(state));
        lock(&shared.newest).reset();
        Ok(())
    }
}
