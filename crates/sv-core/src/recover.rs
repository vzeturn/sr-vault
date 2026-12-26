//! The way back from a state that cannot be proven. Nothing from the file is trusted there except what the
//! audit chain proves: every record of a change names the content of the changed row (`RowMark`), so the last
//! record of a grant or secret tells whether its row is the one that was written last. Everything else gives
//! no right: grants and rows of the collection (settings, accounts) are switched off, secrets get the full
//! protection, requests, releases and sessions go, and an owner decides one by one. Owners come from the people with the recovery shares, not from the file.
use crate::{
    access::{self, StoredGrant, denied, lasting, parse_id},
    audit::{AuditEpoch, Chain, HEAD_LOST, Row, RowChange, SPOOLED, epoch_of, seq_of},
    collection,
    confirm::our_roots,
    engine::{Engine, lock, place, rd, wr},
    error::{Error, Result},
    model::*,
    protect,
    rekey::own,
    seal::SealConfig,
    secrets::{Doubt, SecretRec, done},
    state::State,
    store::{self, T, row},
    vault::Vault,
};
use aws_lc_rs::constant_time::verify_slices_are_equal as same;
use redb::ReadTransaction;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, atomic::Ordering},
};
use sv_types::*;
use uuid::Uuid;
use zeroize::Zeroizing;

const ACCEPT: &str = "vault.accept_state";
/// Detail of `ACCEPT`: could the end of the chain have been cut off? Then no older record proves anything.
const CHAIN: &str = "chain";
const CUT: &str = "the end may be missing";

/// The last record of every grant, secret and lasting row of the collection.
struct History {
    epochs: Arc<Vec<AuditEpoch>>,
    /// Only records from here on prove something: from there to the end none is missing.
    from: u64,
    last: BTreeMap<(u8, String), (u64, Option<String>)>,
}
impl History {
    fn read(txn: &ReadTransaction, chain: &Chain) -> Result<Self> {
        let epochs = chain.epochs.clone();
        let (mut from, mut last) = (chain.base.seq + 1, BTreeMap::new());
        let (mut seq, mut prev) = (chain.base.seq, Some(chain.base.hash.to_vec()));
        store::scan(txn, T::Audit, |k, v| {
            let found = seq_of(k)?;
            let good = Row::open(&epochs, k, v).and_then(|r| {
                let mac = epoch_of(&epochs, found)?.mac(&[r.prev(), r.json()]);
                same(&mac, r.hash()).map_err(|_| Error::Integrity)?;
                Ok((r.body()?, r))
            });
            let follows = found == seq + 1;
            seq = found;
            let Ok((body, r)) = good else {
                (from, prev) = (found + 1, None);
                return Ok(());
            };
            if !follows || prev.as_deref() != Some(r.prev()) {
                from = found;
            }
            prev = Some(r.hash().to_vec());
            if body.details.contains_key(SPOOLED) {
                return Ok(());
            }
            if body.action == ACCEPT && body.details.get(CHAIN).is_some_and(|c| c == CUT) {
                from = found;
            }
            for m in body.rows {
                last.insert((m.table, m.id), (found, m.mac));
            }
            Ok(())
        })?;
        if end_lost(chain) || (seq, prev.as_deref()) != (chain.seq, Some(&chain.hash[..])) {
            from = u64::MAX;
        }
        Ok(Self { epochs, from, last })
    }

    /// None: the chain proves this content.
    fn judge(&self, t: T, id: &Uuid, plain: &[u8]) -> Option<ChainSays> {
        let Some((seq, mac)) = self.last.get(&(t as u8, id.to_string())) else {
            return Some(ChainSays::Nothing);
        };
        let Some(mac) = mac else {
            return Some(ChainSays::Removed);
        };
        let keys = epoch_of(&self.epochs, *seq).ok();
        let same = keys.is_some_and(|k| k.row_mac(t, id, plain) == *mac);
        match (same, *seq >= self.from) {
            (true, true) => None,
            (true, false) => Some(ChainSays::Nothing),
            (false, _) => Some(ChainSays::Changed),
        }
    }
}
fn end_lost(chain: &Chain) -> bool {
    chain.recovery.as_deref() == Some(HEAD_LOST)
}

/// What the accepted state will be. Made before anything is written.
#[derive(Default)]
struct Plan {
    /// Rows to write, each with the record that names it.
    rows: Vec<(RowChange, AuditEvent)>,
    approvals: Vec<Vec<u8>>,
    /// Rows of the collection with an end: sessions, codes and the like.
    ended: Vec<Vec<u8>>,
    owner_stays: bool,
    grants_off: u64,
    secrets_closed: u64,
    collection: u64,
    missing: u64,
}

fn plan(
    txn: &ReadTransaction,
    ring: &crate::crypto::KeyRing,
    chain: &Chain,
    state: &State,
) -> Result<Plan> {
    let mut plan = Plan::default();
    let all = chain.recovery.is_some();
    let wrong: BTreeSet<(T, Vec<u8>)> = match all {
        true => BTreeSet::new(),
        false => state
            .compare(txn)?
            .into_iter()
            .map(|(t, k, _)| (t, k))
            .collect(),
    };
    let doubted = |t: T, k: &[u8]| all || wrong.contains(&(t, k.to_vec()));
    let history = match all || !wrong.is_empty() {
        true => Some(History::read(txn, chain)?),
        false => None,
    };
    let judge = |t: T, k: &[u8], id: &Uuid, plain: &[u8]| {
        let history = history.as_ref().filter(|_| doubted(t, k))?;
        history.judge(t, id, plain)
    };
    let mut seen = BTreeSet::new();

    store::scan(txn, T::Grants, |k, v| {
        let Some((id, plain, mut g)) = open::<StoredGrant>(ring, T::Grants, k, v) else {
            return Ok(());
        };
        seen.insert((T::Grants as u8, id.to_string()));
        let Some(says) = judge(T::Grants, k, &id, &plain) else {
            plan.owner_stays |= g.unproven.is_none() && lasting(&g.grant);
            return Ok(());
        };
        g.unproven = Some(says);
        let event = access::describe(&g.grant, "grant.unproven", Outcome::Failure);
        plan.add(T::Grants, id, json(&g)?, event.detail("chain", said(says)));
        plan.grants_off += 1;
        Ok(())
    })?;
    store::scan(txn, T::Secrets, |k, v| {
        let Some((id, plain, mut rec)) = open::<SecretRec>(ring, T::Secrets, k, v) else {
            return Ok(());
        };
        seen.insert((T::Secrets as u8, id.to_string()));
        let Some(says) = judge(T::Secrets, k, &id, &plain) else {
            return Ok(());
        };
        let old = rec.clone();
        let stored = rec
            .unproven
            .take()
            .map_or_else(|| protect::now(&old), |d| d.stored);
        rec.unproven = Some(Doubt {
            chain: says,
            stored,
        });
        rec.sensitivity = Sensitivity::Critical;
        (rec.require_reason, rec.require_approval) = (true, true);
        rec.revision += 1;
        let event = AuditEvent::new("secret.unproven", Outcome::Failure)
            .target(&rec.id, Some(&rec.name))
            .detail("chain", said(says));
        plan.add(
            T::Secrets,
            id,
            json(&rec)?,
            protect::describe(event, &old, &rec),
        );
        plan.secrets_closed += 1;
        Ok(())
    })?;
    store::scan(txn, T::Approvals, |k, _| {
        if doubted(T::Approvals, k) {
            plan.approvals.push(k.to_vec());
        }
        Ok(())
    })?;
    store::scan(txn, T::Kv, |k, v| {
        let Some((id, plain)) = plain_of(ring, T::Kv, k, v) else {
            return Ok(());
        };
        let Ok(mut r) = collection::decode(&plain) else {
            return Ok(());
        };
        seen.insert((T::Kv as u8, id.to_string()));
        if r.expires_at.is_some() {
            if doubted(T::Kv, k) {
                plan.ended.push(k.to_vec());
            }
            return Ok(());
        }
        let Some(says) = judge(T::Kv, k, &id, &plain) else {
            return Ok(());
        };
        r.unproven = Some(says);
        let event = collection::describe("collection.unproven", &id, &r, Outcome::Failure);
        let plain = collection::encode(&r);
        plan.add(T::Kv, id, plain, event.detail("chain", said(says)));
        plan.collection += 1;
        Ok(())
    })?;
    if let Some(h) = &history {
        let there = |(id, (_, mac)): &(&(u8, String), &(u64, Option<String>))| {
            mac.is_some() && !seen.contains(*id)
        };
        plan.missing = h.last.iter().filter(there).count() as u64;
    }
    Ok(plan)
}
impl Plan {
    fn add(&mut self, t: T, id: Uuid, plain: Zeroizing<Vec<u8>>, e: AuditEvent) {
        let change = RowChange {
            table: t,
            id,
            plain: Some(plain),
        };
        self.rows.push((change, e));
    }
}
fn json(row: &impl serde::Serialize) -> Result<Zeroizing<Vec<u8>>> {
    let json = serde_json::to_vec(row).map_err(|_| Error::Crypto)?;
    Ok(Zeroizing::new(json))
}
fn said(says: ChainSays) -> &'static str {
    match says {
        ChainSays::Nothing => "nothing",
        ChainSays::Changed => "changed later",
        ChainSays::Removed => "removed later",
    }
}

/// A row that does not open stays as it is: it is not used, and the count names it.
fn plain_of(
    ring: &crate::crypto::KeyRing,
    t: T,
    k: &[u8],
    v: &[u8],
) -> Option<(Uuid, Zeroizing<Vec<u8>>)> {
    let id = Uuid::from_slice(k).ok()?;
    Some((id, ring.open_meta(place(t, k), v).ok()?))
}
fn open<R: serde::de::DeserializeOwned>(
    ring: &crate::crypto::KeyRing,
    t: T,
    k: &[u8],
    v: &[u8],
) -> Option<(Uuid, Zeroizing<Vec<u8>>, R)> {
    let (id, plain) = plain_of(ring, t, k, v)?;
    let row = serde_json::from_slice(&plain).ok()?;
    Some((id, plain, row))
}

impl Vault {
    /// Ends `SealStatus::recovery`, or a time that a wrong clock put too far ahead. Console only
    /// (`Context::system`), with enough recovery shares.
    ///
    /// Only what the audit chain proves stays in force. Every other grant is switched off, every other secret
    /// gets the full protection, every other setting and account of the collection is switched off, requests,
    /// releases and rows with an end (sessions) are removed, automatic unseal and new shares that wait are gone.
    /// The answer and the audit chain name each of them; an owner then calls `confirm_unproven` or
    /// removes it. When no owner is proven the call is refused with `Conflict` until `owner` names one: a
    /// grant with the role Owner and without end date. It counts at once, because the shares stand for it.
    pub fn accept_state(
        &self,
        ctx: &Context,
        shares: &[&str],
        owner: Option<&Grant>,
    ) -> Result<Accepted> {
        let owner = owner.cloned().map(|mut g| {
            g.id = Uuid::new_v4().to_string();
            access::check(&g, self.shared.now())?;
            match lasting(&g) && g.capabilities.is_empty() {
                true => Ok(g),
                false => Err(Error::Invalid(
                    "the grant of a new owner has the role and no end date",
                )),
            }
        });
        let (owner, shares) = (owner.transpose()?, own(shares));
        let ctx = ctx.clone();
        let (approvals_removed, collection_unproven, missing, unreadable) =
            self.writer.alone_urgent(move |e| {
                let config = rd(&e.shared.config).clone();
                let config = config.ok_or(Error::NotInitialised)?;
                if ctx.actor.kind != ActorKind::System {
                    return e.run_now(move |tx| Err(denied(tx, &ctx, ACCEPT, "not_the_console")));
                }
                let (_, roots) = e.prove(&ctx, &config, &shares, ACCEPT)?;
                if !our_roots(e.shared.ring()?.as_ref(), &roots) {
                    return e.run_now(move |tx| {
                        denied(tx, &ctx, ACCEPT, "other_root_key");
                        Err(Error::WrongShares)
                    });
                }
                e.accept_state(&ctx, config, owner)
            })?;
        Ok(Accepted {
            status: self.status(),
            unproven: self.list_unproven()?,
            approvals_removed,
            collection_unproven,
            missing,
            unreadable,
        })
    }

    /// Grants and secrets that came through a recovery without proof. Owner, auditor or system.
    pub fn unproven(&self, ctx: &Context) -> Result<Vec<Unproven>> {
        use SystemRole::*;
        self.authorize(ctx, &[Owner, Auditor], "vault.unproven")?;
        self.list_unproven()
    }
    fn list_unproven(&self) -> Result<Vec<Unproven>> {
        let view = self.shared.view()?;
        let grants = view.off.values().filter_map(|g| {
            Some(Unproven {
                id: g.grant.id.clone(),
                chain: g.unproven?,
                item: UnprovenItem::Grant(g.grant.clone()),
            })
        });
        let secrets = view.secrets.values().filter_map(|r| {
            let doubt = r.unproven.as_ref()?;
            Some(Unproven {
                id: r.id.clone(),
                chain: doubt.chain,
                item: UnprovenItem::Secret {
                    name: r.name.clone(),
                    stored: doubt.stored.clone(),
                },
            })
        });
        Ok(grants.chain(secrets).collect())
    }

    /// Turns one grant or one row of the collection on again, or lets programs use one secret again under its
    /// name. The protection of the secret stays as the recovery set it. Owner or system. To refuse it, remove
    /// the grant or the secret, or call `remove_unproven_row`.
    pub fn confirm_unproven(&self, ctx: &Context, id: &str) -> Result<()> {
        let id = parse_id(id)?;
        let ctx = ctx.clone();
        self.writer.submit(move |tx| {
            const ACTION: &str = "vault.confirm_unproven";
            tx.trusted()?;
            tx.need_role(&ctx, &[SystemRole::Owner], ACTION)?;
            tx.writable()?;
            if let Some(g) = tx.cache.off.get(&id).map(|g| g.grant.clone()) {
                access::check(&g, tx.now)?;
                tx.put_record(T::Grants, &id, &g)?;
                tx.log(
                    &ctx,
                    access::describe(&g, "grant.confirm", Outcome::Success),
                );
                Arc::make_mut(&mut tx.cache.off).remove(&id);
                Arc::make_mut(&mut tx.cache.grants).insert(id, Arc::new(g));
                return Ok(());
            }
            if tx.cache.kv_off.contains_key(&id) {
                return collection::confirm(tx, &ctx, id);
            }
            let rec = tx.cache.secrets.get(&id).filter(|r| r.unproven.is_some());
            let mut rec = rec.ok_or(Error::NotFound)?.as_ref().clone();
            if tx.cache.names.get(&rec.name) != Some(&id) {
                return Err(Error::Conflict("the name is taken"));
            }
            rec.unproven = None;
            let rec = tx.save(id, rec)?;
            let event = done("secret.confirm", &rec);
            tx.log(&ctx, protect::describe(event, &rec, &rec));
            Ok(())
        })
    }
}

impl Engine {
    /// Approvals removed, unproven collection rows, missing rows, unreadable rows.
    fn accept_state(
        &mut self,
        ctx: &Context,
        mut config: SealConfig,
        owner: Option<Grant>,
    ) -> Result<(u64, u64, u64, u64)> {
        let shared = self.shared.clone();
        let ring = shared.ring()?;
        let (chain, state) = (self.chain.take(), self.state.take());
        let (chain, state) = chain.zip(state).ok_or(Error::Sealed)?;
        let made = self.reading(|txn| plan(txn, &ring, &chain, &state));
        let recovery = chain.recovery.is_some();
        if !shared.failed.load(Ordering::Acquire) {
            (self.chain, self.state) = (Some(chain), Some(state));
        }
        let mut plan = made?;
        if owner.is_none() && !plan.owner_stays && (recovery || plan.grants_off > 0) {
            let event = AuditEvent::new(ACCEPT, Outcome::Failure).detail("why", "no_proven_owner");
            let c = ctx.clone();
            self.run_now(move |tx| Ok(tx.log(&c, event)))?;
            return Err(Error::Conflict(
                "no owner is proven: name one, the recovery shares stand for him",
            ));
        }
        if let Some(g) = &owner {
            let event = access::describe(g, "grant.create", Outcome::Success);
            let event = event.detail("by", "recovery shares");
            plan.add(T::Grants, parse_id(&g.id)?, json(g)?, event);
        }
        if recovery {
            config.only_proven();
        }
        let json = serde_json::to_vec(&config).map_err(|_| Error::Crypto)?;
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
        let (chain, state, unreadable) = self.transact(|e, txn| {
            let (mut chain, _) = e.parts()?;
            store::write(txn, T::Meta, row::SEAL, Some(&json))?;
            for (c, _) in &plan.rows {
                let id = c.id.as_bytes();
                let plain = c.plain.as_ref().map_or(&[][..], |p| p);
                store::write(
                    txn,
                    c.table,
                    id,
                    Some(&ring.seal_meta(place(c.table, id), plain)?),
                )?;
            }
            for (t, gone) in [(T::Approvals, &plan.approvals), (T::Kv, &plan.ended)] {
                for k in gone {
                    store::write(txn, t, k, None)?;
                }
            }
            let (mut state, unreadable) = State::accept(txn, &ring.current.state, opens)?;
            let end = match end_lost(&chain) {
                true => CUT,
                false => "read to its end",
            };
            let was = chain.recovery.take();
            chain.latest = now;
            let event = AuditEvent::new(ACCEPT, Outcome::Success)
                .detail("was", was.as_deref().unwrap_or("nothing"))
                .detail(CHAIN, end)
                .detail("grants_off", plan.grants_off)
                .detail("secrets_closed", plan.secrets_closed)
                .detail("approvals_removed", plan.approvals.len())
                .detail("collection_unproven", plan.collection)
                .detail("sessions_removed", plan.ended.len())
                .detail("missing", plan.missing)
                .detail("unreadable_rows", unreadable);
            let mut rows = vec![chain.append(ctx, &event, now)?];
            for (change, event) in &plan.rows {
                rows.push(chain.append_with(ctx, event, now, std::slice::from_ref(change))?);
            }
            let due = chain.checkpoint_due(now, &shared.options);
            chain.finish(txn, &ring, &mut state, rows, now, due)?;
            Ok((chain, state, unreadable))
        })?;
        *wr(&shared.config) = Some(config);
        *wr(&shared.head) = Some(chain.clone());
        (self.chain, self.state) = (Some(chain), Some(state));
        self.reload()?;
        Ok((
            plan.approvals.len() as u64,
            plan.collection,
            plan.missing,
            unreadable,
        ))
    }
}
