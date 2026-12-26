//! From root keys to a running vault: reads everything once, compares it with the authenticated head row
//! and leaves out what is not proven.
use crate::{
    access::StoredGrant,
    audit::{Chain, Head, absorb_spool},
    collection::{self, KvOff},
    crypto::{Key, KeyRing, Subkeys, hex},
    engine::{Cache, Engine, KvIndex, KvMap, Map, lock, place, rd, wr},
    error::{Error, Result},
    lost::{self, Lost},
    model::*,
    secrets::SecretRec,
    state::State,
    store::{self, T, row},
};
use redb::ReadTransaction;
use serde::de::DeserializeOwned;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, atomic::Ordering},
};
use sv_types::Outcome;
use uuid::Uuid;

/// Damaged rows that get an audit record of their own; the rest is counted.
const NAMED: usize = 100;

/// Keys from the root keys of one or two epochs, newest last.
pub(crate) fn ring_of(mut roots: Vec<(u32, Key)>) -> Result<KeyRing> {
    roots.sort_by_key(|(epoch, _)| *epoch);
    let mut keys = roots
        .into_iter()
        .rev()
        .map(|(epoch, root)| Subkeys::new(epoch, root));
    Ok(KeyRing {
        current: keys.next().ok_or(Error::Integrity)??,
        older: keys.next().transpose()?,
    })
}

/// A stored row that is not used, and why.
pub(crate) type Fault = (T, Vec<u8>, &'static str);

struct Found {
    chain: Chain,
    state: State,
    keys_lost: bool,
    cache: Cache,
    kv: KvMap,
    faults: Vec<Fault>,
}
impl Found {
    /// In the recovery state nothing proves the row, so it is not looked at any further.
    fn seal_row_good(&self) -> bool {
        let seal = |(t, k, _): &Fault| *t == T::Meta && k == row::SEAL;
        self.chain.recovery.is_none() && !self.faults.iter().any(seal)
    }
}

fn read_all(txn: &ReadTransaction, ring: &KeyRing, lasting: &[String]) -> Result<Found> {
    let head = Head::read(txn, ring)?;
    let had_head = head.is_some();
    let root = head.as_ref().and_then(Head::root);
    let (state, whole) = State::load(txn, &ring.current.state, root)?;
    let proven = |v: &[u8]| !whole || state.check(T::Meta, row::EPOCHS, v).is_ok();
    let loaded = Chain::load(txn, ring, head, proven)?;
    let mut chain = loaded.chain;
    if !had_head && loaded.keys_lost && !any_opens(txn, ring)? {
        // Good keys of another time, for example from an old seal record: nothing here is theirs.
        return Err(Error::Integrity);
    }
    if !(whole && loaded.head_good) {
        chain.recovery.get_or_insert_with(|| "state".to_owned());
    }
    let (mut faults, mut data) = (Vec::new(), (Cache::default(), KvMap::new()));
    if chain.recovery.is_none() {
        // The tree is good, so each row can be judged alone.
        faults = state.compare(txn)?;
        data = load(txn, ring, Some(&chain), &mut faults, lasting)?;
    }
    Ok(Found {
        chain,
        state,
        keys_lost: loaded.keys_lost,
        cache: data.0,
        kv: data.1,
        faults,
    })
}

fn any_opens(txn: &ReadTransaction, ring: &KeyRing) -> Result<bool> {
    let mut any = false;
    for t in [T::Secrets, T::Grants, T::Approvals, T::Kv] {
        store::scan(txn, t, |k, v| {
            any = any || ring.open_meta(place(t, k), v).is_ok();
            Ok(())
        })?;
    }
    Ok(any)
}

/// Decrypts all metadata. One bad row must not lock everybody out of the other secrets. A grant or approval
/// that is left out only takes rights away.
fn load(
    txn: &ReadTransaction,
    ring: &KeyRing,
    chain: Option<&Chain>,
    faults: &mut Vec<Fault>,
    lasting: &[String],
) -> Result<(Cache, KvMap)> {
    let secrets = load_table(txn, ring, T::Secrets, |r: &SecretRec| &r.id, faults)?;
    // A name belongs to the proven secret, when an old row claims it too.
    let (doubted, good): (Vec<_>, Vec<_>) = secrets.iter().partition(|(_, r)| r.unproven.is_some());
    let names = doubted.into_iter().chain(good);
    let names = names.map(|(id, r)| (r.name.clone(), *id));
    let stored = load_table(txn, ring, T::Grants, |g: &StoredGrant| &g.grant.id, faults)?;
    let (off, on): (Vec<_>, Vec<_>) = stored.iter().partition(|(_, g)| g.unproven.is_some());
    let on = on
        .into_iter()
        .map(|(id, g)| (*id, Arc::new(g.grant.clone())));
    let mut cache = Cache {
        names: Arc::new(names.collect()),
        grants: Arc::new(on.collect()),
        off: Arc::new(off.into_iter().map(|(id, g)| (*id, g.clone())).collect()),
        secrets,
        approvals: load_table(txn, ring, T::Approvals, |a: &ApprovalRecord| &a.id, faults)?,
        kv_off: Arc::default(),
        kv_lost: Arc::default(),
    };
    let (mut kv, mut kv_off) = (KvMap::new(), BTreeMap::new());
    let mut lost = Lost::with_lasting(lasting);
    scan_good(txn, T::Kv, faults, |k, v| {
        let row = Uuid::from_slice(k).ok()?;
        let r = collection::decode(&ring.open_meta(place(T::Kv, k), v).ok()?).ok()?;
        if let Some(name) = lost::marked(&r) {
            lost.insert(row, name);
            return Some(());
        }
        if r.unproven.is_some() {
            lost.has_lasting(&r.collection);
            let (collection, key) = (r.collection, r.key);
            kv_off.insert(row, Arc::new(KvOff { collection, key }));
            return Some(());
        }
        let index = KvIndex {
            row,
            revision: r.revision,
            expires_at: r.expires_at,
        };
        kv.insert((r.collection, r.key), index);
        Some(())
    })?;
    cache.kv_off = Arc::new(kv_off);
    cache.kv_lost = Arc::new(lost::find(txn, ring, chain, faults, &kv, lost)?);
    Ok((cache, kv))
}

/// Calls `f` for the proven rows. None from `f` is a fault too.
fn scan_good(
    txn: &ReadTransaction,
    t: T,
    faults: &mut Vec<Fault>,
    mut f: impl FnMut(&[u8], &[u8]) -> Option<()>,
) -> Result<()> {
    let wrong = faults.iter().filter(|(of, _, _)| *of == t);
    let wrong: BTreeSet<Vec<u8>> = wrong.map(|(_, k, _)| k.clone()).collect();
    store::scan(txn, t, |k, v| {
        if !wrong.contains(k) && f(k, v).is_none() {
            faults.push((t, k.to_vec(), "unreadable"));
        }
        Ok(())
    })
}

fn load_table<R: DeserializeOwned>(
    txn: &ReadTransaction,
    ring: &KeyRing,
    t: T,
    id_of: impl Fn(&R) -> &String,
    faults: &mut Vec<Fault>,
) -> Result<Map<Uuid, Arc<R>>> {
    let mut out = BTreeMap::new();
    scan_good(txn, t, faults, |k, v| {
        let id = Uuid::from_slice(k).ok()?;
        let r: R = serde_json::from_slice(&ring.open_meta(place(t, k), v).ok()?).ok()?;
        if *id_of(&r) != id.to_string() {
            return None;
        }
        out.insert(id, Arc::new(r));
        Some(())
    })?;
    Ok(Arc::new(out))
}

impl Engine {
    /// `by_shares`: people gave enough shares, so the set is proven. Otherwise the machine opened it, and
    /// then the seal record itself must be proven.
    pub fn unlock(&mut self, ctx: &Context, roots: Vec<(u32, Key)>, by_shares: bool) -> Result<()> {
        let shared = self.shared.clone();
        if shared.failed.load(Ordering::Acquire) {
            return Err(Error::Storage);
        }
        let mut config = rd(&shared.config).clone().ok_or(Error::NotInitialised)?;
        let ring = ring_of(roots)?;
        let found = self.reading(|txn| read_all(txn, &ring, &shared.options.lasting))?;
        let seal_good = found.seal_row_good();
        if !by_shares && !seal_good {
            return Err(Error::AutoUnseal);
        }
        let confirms = by_shares && !config.confirmed;
        if confirms || !seal_good {
            if !seal_good {
                config.only_proven();
            }
            config.confirmed = true;
        }
        let Found {
            mut chain,
            mut state,
            keys_lost,
            cache,
            kv,
            faults,
        } = found;
        lock(&shared.newest).at_least(chain.latest);
        let (now, seen) = (shared.now(), shared.seen());
        let seal = serde_json::to_vec(&config).map_err(|_| Error::Crypto)?;
        let (chain, state) = self.transact(|_, txn| {
            if keys_lost {
                chain.write_epochs(txn, &ring, &mut state)?;
                txn.open_table(T::Checkpoints.def())?.retain(|_, _| false)?;
            }
            if confirms || !seal_good {
                state.put(txn, T::Meta, row::SEAL, Some(&seal))?;
            }
            let mut rows = absorb_spool(txn, &mut chain, seen)?;
            let mut event = AuditEvent::new("vault.unseal", Outcome::Success)
                .detail("how", if by_shares { "shares" } else { "auto" })
                .detail("damaged_rows", faults.len());
            if confirms {
                event = event.detail("shares_confirmed", true);
            }
            rows.push(chain.append(ctx, &event, seen)?);
            let store = Context::system("store");
            if let Some(why) = chain.recovery.clone() {
                let event = AuditEvent::new("vault.recovery", Outcome::Failure).detail("why", why);
                rows.push(chain.append(&store, &event, seen)?);
            }
            for (t, key, what) in faults.iter().take(NAMED) {
                tracing::error!(table = t.name(), row = %hex(key), what, "a stored record failed its integrity check");
                let event = AuditEvent::new("store.damaged_row", Outcome::Failure)
                    .detail("table", t.name())
                    .detail("row", hex(key))
                    .detail("what", what);
                let id = Uuid::from_slice(key).ok().filter(|_| *t == T::Kv);
                let name = id.and_then(|id| cache.kv_lost.rows().get(&id)?.as_ref());
                let event = match name {
                    Some((c, k)) => event.target(&hex(key), Some(&format!("{c}/{k}"))),
                    None => event,
                };
                rows.push(chain.append(&store, &event, seen)?);
            }
            let due = chain.checkpoint_due(now, &shared.options);
            chain.finish(txn, &ring, &mut state, rows, now, due)?;
            Ok((chain, state))
        })?;
        *wr(&shared.config) = Some(config);
        self.publish(ring, chain, state, cache, kv);
        Ok(())
    }

    /// Reads the data again, after somebody took the stored state as it is.
    pub fn reload(&mut self) -> Result<u64> {
        let ring = self.shared.ring()?;
        let mut faults = Vec::new();
        let (cache, kv) = {
            let (chain, shared) = (self.chain.clone(), self.shared.clone());
            let lasting = &shared.options.lasting;
            self.reading(|txn| load(txn, &ring, chain.as_ref(), &mut faults, lasting))?
        };
        *wr(&self.shared.cache) = cache;
        *wr(&self.shared.kv) = kv;
        Ok(faults.len() as u64)
    }

    pub fn publish(&mut self, ring: KeyRing, chain: Chain, state: State, cache: Cache, kv: KvMap) {
        let s = self.shared.clone();
        *wr(&s.cache) = cache;
        *wr(&s.kv) = kv;
        *lock(&s.unsealing) = Default::default();
        *lock(&s.confirming) = Default::default();
        self.spooled = Default::default();
        self.set_keys(ring, chain, state);
    }
    /// New keys and chain, same data.
    pub fn set_keys(&mut self, ring: KeyRing, chain: Chain, state: State) {
        let s = self.shared.clone();
        *wr(&s.head) = Some(chain.clone());
        self.chain = Some(chain);
        self.state = Some(state);
        self.cursor = (0, Vec::new());
        *wr(&s.keys) = Some(Arc::new(ring));
        if s.failed.load(Ordering::Acquire) {
            // Somebody gave up on this thread in between.
            self.wipe();
        }
    }
}
