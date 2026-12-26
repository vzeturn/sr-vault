//! The way back from a state that cannot be proven. Nothing from the file is trusted there, whatever its head
//! or its audit chain says: somebody with an old copy can put back an old head together with the records that
//! fit it, and all of it is genuine. So no row gives a right: grants and rows of the collection (settings,
//! accounts) are switched off, secrets get the full protection, requests, releases and sessions go. The people
//! with the recovery shares name an owner, and he decides one by one. What the chain holds about a row is
//! shown to him; it decides nothing.
use crate::{
    access::{self, StoredGrant, denied, lasting, parse_id},
    audit::{AuditEpoch, Chain, HEAD_LOST, Row, RowChange, SPOOLED, epoch_of, seq_of},
    collection,
    confirm::our_roots,
    engine::{Engine, lock, place, rd, wr},
    error::{Error, Result},
    lost::{self, Lost, Name},
    model::*,
    protect,
    rekey::own,
    seal::SealConfig,
    secrets::{Doubt, SecretRec, done},
    state::State,
    store::{self, T, row},
    vault::Vault,
};
use redb::ReadTransaction;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, atomic::Ordering},
};
use sv_types::*;
use uuid::Uuid;
use zeroize::Zeroizing;

const ACCEPT: &str = "vault.accept_state";

pub(crate) struct Mark {
    seq: u64,
    /// None: the row was removed, or has an end since then.
    pub mac: Option<String>,
    pub name: Option<Name>,
}
/// The last readable record of every grant, secret and lasting row of the collection. For the list that the
/// owner reads, and for the names of rows that are gone.
pub(crate) struct History {
    epochs: Arc<Vec<AuditEpoch>>,
    last: BTreeMap<(u8, String), Mark>,
    /// Every record since the first one was there and could be read.
    pub whole: bool,
}
impl History {
    pub fn read(txn: &ReadTransaction, chain: &Chain) -> Result<Self> {
        let epochs = chain.epochs.clone();
        let mut last: BTreeMap<_, Mark> = BTreeMap::new();
        let mut count = 0;
        store::scan(txn, T::Audit, |k, v| {
            let seq = seq_of(k)?;
            let Ok(body) = Row::open(&epochs, k, v).and_then(|r| r.body()) else {
                return Ok(());
            };
            count += 1;
            // Everybody who can write the file can write into the spool.
            if !body.details.contains_key(SPOOLED) {
                for m in body.rows {
                    let id = (m.table, m.id);
                    // A row keeps its name for its whole life.
                    let name = m.name.or_else(|| last.get(&id)?.name.clone());
                    let mac = m.mac;
                    last.insert(id, Mark { seq, mac, name });
                }
            }
            Ok(())
        })?;
        // Without the head the end may have been cut off.
        let cut = chain.recovery.as_deref() == Some(HEAD_LOST);
        let whole = !cut && chain.base.seq == 0 && count == chain.seq;
        Ok(Self {
            epochs,
            last,
            whole,
        })
    }
    pub fn mark(&self, t: T, id: &Uuid) -> Option<&Mark> {
        self.last.get(&(t as u8, id.to_string()))
    }
    pub fn names(&self) -> impl Iterator<Item = &Name> {
        self.last.values().filter_map(|m| m.name.as_ref())
    }

    /// `before` is what an earlier recovery found: its own record of the row must not hide that.
    fn says(&self, t: T, id: &Uuid, plain: &[u8], before: Option<ChainSays>) -> ChainSays {
        let Some(Mark { seq, mac, .. }) = self.mark(t, id) else {
            return before.unwrap_or(ChainSays::Nothing);
        };
        let Some(mac) = mac else {
            return ChainSays::Removed;
        };
        let keys = epoch_of(&self.epochs, *seq).ok();
        match keys.is_some_and(|k| k.row_mac(t, id, plain) == *mac) {
            true => before.unwrap_or(ChainSays::Nothing),
            false => ChainSays::Changed,
        }
    }
}

/// What the accepted state will be. Made before anything is written.
#[derive(Default)]
struct Plan {
    /// Rows to write, each with the record that names it.
    rows: Vec<(RowChange, AuditEvent)>,
    approvals: Vec<Vec<u8>>,
    /// Rows of the collection with an end: sessions, codes and the like.
    ended: Vec<Vec<u8>>,
    grants_off: u64,
    secrets_closed: u64,
    collection: u64,
    missing: u64,
    /// A lasting row is gone, or may be gone, and nobody can say which one.
    unnamed: bool,
}

/// `known` is what the vault found lost with the old tree. None: the old tree cannot be used.
fn plan(
    txn: &ReadTransaction,
    ring: &crate::crypto::KeyRing,
    chain: &Chain,
    known: Option<&Lost>,
) -> Result<Plan> {
    let mut plan = Plan::default();
    let mut gone = known.map(|l| l.rows().clone()).unwrap_or_default();
    let history = History::read(txn, chain)?;
    let (mut seen, mut unread) = (BTreeSet::new(), BTreeSet::new());

    store::scan(txn, T::Grants, |k, v| {
        let Some((id, plain, mut g)) = open::<StoredGrant>(ring, T::Grants, k, v) else {
            return Ok(());
        };
        seen.insert((T::Grants as u8, id.to_string()));
        let says = history.says(T::Grants, &id, &plain, g.unproven);
        g.unproven = Some(says);
        let event = access::describe(&g.grant, "grant.unproven", Outcome::Failure);
        plan.add(
            T::Grants,
            id,
            None,
            json(&g)?,
            event.detail("chain", said(says)),
        );
        plan.grants_off += 1;
        Ok(())
    })?;
    store::scan(txn, T::Secrets, |k, v| {
        let Some((id, plain, mut rec)) = open::<SecretRec>(ring, T::Secrets, k, v) else {
            return Ok(());
        };
        seen.insert((T::Secrets as u8, id.to_string()));
        let before = rec.unproven.as_ref().map(|d| d.chain);
        let says = history.says(T::Secrets, &id, &plain, before);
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
            None,
            json(&rec)?,
            protect::describe(event, &old, &rec),
        );
        plan.secrets_closed += 1;
        Ok(())
    })?;
    store::scan(txn, T::Approvals, |k, _| {
        plan.approvals.push(k.to_vec());
        Ok(())
    })?;
    store::scan(txn, T::Kv, |k, v| {
        let row = plain_of(ring, T::Kv, k, v);
        let row = row.and_then(|(id, p)| Some((id, collection::decode(&p).ok()?, p)));
        let Some((id, mut r, plain)) = row else {
            unread.extend(Uuid::from_slice(k).ok());
            return Ok(());
        };
        if let Some(name) = lost::marked(&r) {
            // Of an earlier accept, also when its record is in the archive.
            gone.insert(id, name);
            return Ok(());
        }
        let marked = history.mark(T::Kv, &id).is_some_and(|m| m.mac.is_some());
        if r.expires_at.is_some() && (marked || gone.contains_key(&id)) {
            // A version from before the row lasted: the row is gone.
            gone.insert(id, Some((r.collection, r.key)));
            return Ok(());
        }
        seen.insert((T::Kv as u8, id.to_string()));
        if r.expires_at.is_some() {
            plan.ended.push(k.to_vec());
            return Ok(());
        }
        // An older version put back. The old tree knew another one.
        let older = gone.remove(&id).map(|_| ChainSays::Changed);
        let says = history.says(T::Kv, &id, &plain, r.unproven.or(older));
        r.unproven = Some(says);
        let event = collection::describe("collection.unproven", &id, &r, Outcome::Failure);
        let event = event.detail("chain", said(says));
        let plain = collection::encode(&r);
        plan.add(T::Kv, id, Some((r.collection, r.key)), plain, event);
        plan.collection += 1;
        Ok(())
    })?;
    for (key, mark) in &history.last {
        if mark.mac.is_none() || seen.contains(key) {
            continue;
        }
        let id = Uuid::parse_str(&key.1).ok();
        match id.filter(|id| key.0 == T::Kv as u8 && !unread.contains(id)) {
            Some(id) => {
                let name = gone.entry(id).or_default();
                *name = name.take().or_else(|| mark.name.clone());
            }
            None => plan.missing += 1,
        }
    }
    // A damaged row stays as it is. Each unseal finds it again.
    gone.retain(|id, _| !unread.contains(id));
    plan.missing += gone.len() as u64;
    // Neither the old tree nor the records can say that no other row is gone.
    let guess = known.is_none() && !history.whole && gone.values().all(Option::is_some);
    let guess = guess.then(Uuid::new_v4);
    gone.extend(guess.map(|id| (id, None)));
    plan.unnamed = gone.values().any(Option::is_none);
    // The new tree does not know these rows, so markers keep what is known.
    for (id, name) in gone {
        let r = lost::marker(name.clone());
        let mut event = collection::describe("collection.lost", &id, &r, Outcome::Failure);
        if name.is_none() {
            let why = match guess == Some(id) {
                true => "the records are not whole, a row may be gone",
                false => "no record names the row",
            };
            event.target_name = None;
            event = event.detail("why", why);
        }
        plan.add(T::Kv, id, name, collection::encode(&r), event);
    }
    Ok(plan)
}
impl Plan {
    fn add(
        &mut self,
        t: T,
        id: Uuid,
        name: Option<Name>,
        plain: Zeroizing<Vec<u8>>,
        e: AuditEvent,
    ) {
        let change = RowChange {
            table: t,
            id,
            name,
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
    /// Nothing from the file stays in force, also when it was only the clock. Every grant is switched off, every
    /// secret gets the full protection, every setting and account of the collection is switched off, requests,
    /// releases and rows with an end (sessions) are removed, automatic unseal and new shares that wait are gone.
    /// The answer and the audit chain name each of them; an owner then calls `confirm_unproven` or
    /// removes it. `owner` is always needed: a grant with the role Owner and without end date. It counts at
    /// once, because the shares stand for it. Without one the call is refused with `Conflict`.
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
        let (approvals_removed, collection_unproven, missing, lost_unnamed, unreadable) =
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
                let Some(owner) = owner else {
                    let event = AuditEvent::new(ACCEPT, Outcome::Failure);
                    let event = event.detail("why", "no_owner_named");
                    e.run_now(move |tx| Ok(tx.log(&ctx, event)))?;
                    return Err(Error::Conflict(
                        "name an owner: nothing in the file proves one, the recovery shares stand for him",
                    ));
                };
                e.accept_state(&ctx, config, &owner)
            })?;
        Ok(Accepted {
            status: self.status(),
            unproven: self.list_unproven()?,
            approvals_removed,
            collection_unproven,
            missing,
            lost_unnamed,
            unreadable,
        })
    }

    /// Grants and secrets that came through a recovery and wait for an owner. Owner, auditor or system.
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
        owner: &Grant,
    ) -> Result<(u64, u64, u64, bool, u64)> {
        let shared = self.shared.clone();
        let ring = shared.ring()?;
        let (chain, state) = (self.chain.take(), self.state.take());
        let (chain, state) = chain.zip(state).ok_or(Error::Sealed)?;
        // In a recovery nothing was loaded, so nothing is known.
        let known = rd(&shared.cache).kv_lost.clone();
        let known = chain.recovery.is_none().then_some(&*known);
        let made = self.reading(|txn| plan(txn, &ring, &chain, known));
        if !shared.failed.load(Ordering::Acquire) {
            (self.chain, self.state) = (Some(chain), Some(state));
        }
        let mut plan = made?;
        let event = access::describe(owner, "grant.create", Outcome::Success);
        let event = event.detail("by", "recovery shares");
        plan.add(T::Grants, parse_id(&owner.id)?, None, json(owner)?, event);
        config.only_proven();
        let json = serde_json::to_vec(&config).map_err(|_| Error::Crypto)?;
        lock(&shared.newest).reset();
        let now = shared.now();
        let opens = |t: T, k: &[u8], v: &[u8]| match t {
            T::Meta if k == row::SEAL => true,
            T::Versions => k.split_last_chunk::<4>().is_some_and(|(id, n)| {
                let value = ring.open_value(id, u32::from_be_bytes(*n), v);
                value.is_ok_and(|v| SecretValues::decode(&v).is_ok())
            }),
            // The same types that `plan` reads: what it leaves out as not understood gets no proof either.
            T::Grants => open::<StoredGrant>(&ring, t, k, v).is_some(),
            T::Secrets => open::<SecretRec>(&ring, t, k, v).is_some(),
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
            let was = chain.recovery.take();
            chain.latest = now;
            let event = AuditEvent::new(ACCEPT, Outcome::Success)
                .detail("was", was.as_deref().unwrap_or("nothing"))
                .detail("grants_off", plan.grants_off)
                .detail("secrets_closed", plan.secrets_closed)
                .detail("approvals_removed", plan.approvals.len())
                .detail("collection_unproven", plan.collection)
                .detail("sessions_removed", plan.ended.len())
                .detail("missing", plan.missing)
                .detail("lost_unnamed", plan.unnamed)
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
            plan.unnamed,
            unreadable,
        ))
    }
}

#[cfg(test)]
mod review_fifth {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use sv_types::{SubjectKind, SystemRole};

    fn role(subject: &str) -> Grant {
        Grant {
            id: String::new(),
            subject_kind: SubjectKind::User,
            subject: subject.into(),
            subject_display: subject.into(),
            folder: "/".into(),
            capabilities: Vec::new(),
            system_role: Some(SystemRole::Owner),
            expires_at: None,
        }
    }

    /// A grant of a newer version: this one opens it and does not know the role. The accept may not give it a
    /// fresh proof without a mark, or it is in force after the next update and no owner ever saw it.
    #[test]
    fn a_grant_that_is_not_understood_gets_no_new_proof() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.db");
        let options = Options {
            reserve_bytes: 0,
            ..Options::default()
        };
        let sys = Context::system("test");
        let v = Vault::open(&path, options.clone()).unwrap();
        let shares = v.init(&sys, ShareOptions::default()).unwrap();
        for s in &shares[..3] {
            v.confirm_share(&sys, s.expose(), None).unwrap();
        }
        v.put_grant(&sys, role("owner")).unwrap();
        let id = Uuid::new_v4();
        let c = sys.clone();
        v.writer
            .submit(move |tx| {
                let g = Grant {
                    id: id.to_string(),
                    ..role("eve")
                };
                let text = String::from_utf8(json(&g)?.to_vec()).unwrap();
                let text = text.replace("\"owner\"", "\"super_owner\"");
                assert!(text.contains("super_owner"));
                tx.put_sealed(T::Grants, id.as_bytes(), text.as_bytes())?;
                tx.log(&c, AuditEvent::new("grant.create", Outcome::Success));
                Ok(())
            })
            .unwrap();
        drop(v);
        let db = redb::Database::open(&path).unwrap();
        let txn = db.begin_write().unwrap();
        let meta: redb::TableDefinition<'_, &[u8], &[u8]> = redb::TableDefinition::new("meta");
        let gone = txn
            .open_table(meta)
            .unwrap()
            .remove(&b"audit_head"[..])
            .unwrap()
            .is_some();
        assert!(gone);
        txn.commit().unwrap();
        drop(db);
        let v = Vault::open(&path, options).unwrap();
        let texts: Vec<&str> = shares[..3].iter().map(|s| s.expose()).collect();
        for s in &texts {
            v.unseal_share(&sys, s).unwrap();
        }
        assert!(v.status().recovery.is_some());
        let got = v.accept_state(&sys, &texts, Some(&role("new"))).unwrap();
        let seen = got.unproven.iter().any(|u| u.id == id.to_string());
        let ring = v.shared.ring().unwrap();
        let (proven, plain) = v
            .writer
            .alone(move |e| {
                let shared = e.shared.clone();
                let txn = store::begin_read(&shared.db)?;
                let row = store::fetch(&txn, T::Grants, id.as_bytes())?.unwrap();
                let proven = e
                    .state
                    .as_ref()
                    .unwrap()
                    .check(T::Grants, id.as_bytes(), &row);
                let plain = ring.open_meta(place(T::Grants, id.as_bytes()), &row)?;
                Ok((proven.is_ok(), String::from_utf8(plain.to_vec()).unwrap()))
            })
            .unwrap();
        let marked = plain.contains("unproven");
        assert!(!proven || marked, "a fresh proof without a mark");
        assert!(seen || got.unreadable > 0, "nobody is told");
    }
}
