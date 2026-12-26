//! Proof that the stored rows are the newest ones. The seal of a row shows that this vault wrote it, not
//! that it is still valid: without more, an old row put back would give back a removed right.
//!
//! A Merkle tree over every row outside the audit chain. Each row has a proof, kept beside it in the table
//! `proofs`; the proofs are the leaves of a tree with a fixed shape, and its root is in the encrypted head
//! row of the chain, written in the same transaction. All nodes are HMAC-SHA-256 under a subkey of the root
//! key, with a different first byte for leaves, slots, nodes and the choice of the slot, and with their
//! position. If the root fits, the proofs are right, and each row can be judged alone.
//!
//! What this cannot show: an older copy of the whole file. That needs a record kept outside.
use crate::{
    crypto::Key,
    error::{Error, Result},
    store::{self, T, row},
};
use aws_lc_rs::constant_time::verify_slices_are_equal as same;
use redb::{ReadTransaction, ReadableTable, WriteTransaction};
use std::collections::{BTreeMap, BTreeSet};

pub(crate) type Mac = [u8; 32];

/// 4096 slots: a change costs 14 short HMACs, 100,000 rows give 25 rows per slot.
const BITS: usize = 12;
const SLOTS: usize = 1 << BITS;
const LEAF: &[u8] = &[0];
const SLOT: &[u8] = &[1];
const NODE: &[u8] = &[2];
const CHOICE: &[u8] = &[3];

/// Tables whose rows all have a proof. From the meta table only two rows have one.
const TABLES: [T; 6] = [
    T::Meta,
    T::Secrets,
    T::Versions,
    T::Grants,
    T::Approvals,
    T::Kv,
];
pub(crate) fn covered(t: T, key: &[u8]) -> bool {
    match t {
        T::Meta => key == row::SEAL || key == row::EPOCHS,
        _ => TABLES.contains(&t),
    }
}
/// Number of the table | key of the row.
fn proof_key(t: T, key: &[u8]) -> Vec<u8> {
    [&[t as u8], key].concat()
}
fn split(proof_key: &[u8]) -> Option<(T, &[u8])> {
    let (number, key) = proof_key.split_first()?;
    let t = *T::ALL.get(usize::from(*number))?;
    covered(t, key).then_some((t, key))
}

pub(crate) struct State {
    key: Key,
    slots: Vec<BTreeMap<Vec<u8>, Mac>>,
    /// Heap order: the root is 1, the slots start at SLOTS.
    nodes: Vec<Mac>,
    dirty: BTreeSet<usize>,
}

impl State {
    pub fn new(key: &Key) -> Self {
        Self {
            key: key.clone(),
            slots: vec![BTreeMap::new(); SLOTS],
            nodes: vec![[0; 32]; 2 * SLOTS],
            dirty: (0..SLOTS).collect(),
        }
    }
    /// The stored proofs, and whether they are the ones that the head row names.
    pub fn load(txn: &ReadTransaction, key: &Key, root: Option<Mac>) -> Result<(Self, bool)> {
        let mut state = Self::new(key);
        let mut whole = true;
        store::scan(txn, T::Proofs, |k, v| {
            match (split(k), Mac::try_from(v)) {
                (Some(_), Ok(mac)) => state.set(k, Some(mac)),
                _ => whole = false,
            }
            Ok(())
        })?;
        let fits = root.is_some_and(|r| same(&r, &state.root()).is_ok());
        Ok((state, whole && fits))
    }

    fn slot(&self, proof_key: &[u8]) -> usize {
        let h = self.key.mac(&[CHOICE, proof_key]);
        usize::from(u16::from_be_bytes([h[0], h[1]])) >> (16 - BITS)
    }
    fn leaf(&self, t: T, key: &[u8], value: &[u8]) -> Mac {
        let n = (key.len() as u32).to_be_bytes();
        self.key.mac(&[LEAF, &[t as u8], &n, key, value])
    }
    fn set(&mut self, proof_key: &[u8], mac: Option<Mac>) {
        let slot = self.slot(proof_key);
        match mac {
            Some(m) => self.slots[slot].insert(proof_key.to_vec(), m),
            None => self.slots[slot].remove(proof_key),
        };
        self.dirty.insert(slot);
    }

    pub fn root(&mut self) -> Mac {
        let mut up = BTreeSet::new();
        for slot in std::mem::take(&mut self.dirty) {
            let rows = &self.slots[slot];
            let mut data = Vec::with_capacity(6 + rows.len() * 60);
            data.extend((slot as u16).to_be_bytes());
            data.extend((rows.len() as u32).to_be_bytes());
            for (k, mac) in rows {
                data.extend((k.len() as u32).to_be_bytes());
                data.extend(k);
                data.extend(mac);
            }
            self.nodes[SLOTS + slot] = self.key.mac(&[SLOT, &data]);
            up.insert((SLOTS + slot) / 2);
        }
        while !up.is_empty() {
            for at in std::mem::take(&mut up) {
                let place = (at as u32).to_be_bytes();
                let (left, right) = (self.nodes[2 * at], self.nodes[2 * at + 1]);
                self.nodes[at] = self.key.mac(&[NODE, &place, &left, &right]);
                if at > 1 {
                    up.insert(at / 2);
                }
            }
        }
        self.nodes[1]
    }

    /// Writes or removes a row together with its proof.
    pub fn put(
        &mut self,
        txn: &WriteTransaction,
        t: T,
        key: &[u8],
        value: Option<&[u8]>,
    ) -> Result<()> {
        store::write(txn, t, key, value)?;
        if covered(t, key) {
            let mac = value.map(|v| self.leaf(t, key, v));
            self.prove(txn, &proof_key(t, key), mac)?;
        }
        Ok(())
    }
    fn prove(&mut self, txn: &WriteTransaction, proof_key: &[u8], mac: Option<Mac>) -> Result<()> {
        self.set(proof_key, mac);
        store::write(txn, T::Proofs, proof_key, mac.as_ref().map(|m| &m[..]))
    }

    /// Is this the row that was written last?
    pub fn check(&self, t: T, key: &[u8], value: &[u8]) -> Result<()> {
        let k = proof_key(t, key);
        let proof = self.slots[self.slot(&k)].get(&k).ok_or(Error::Integrity)?;
        same(proof, &self.leaf(t, key, value)).map_err(|_| Error::Integrity)
    }

    /// A row that is gone although its proof says that it was written.
    pub fn check_absent(&self, t: T, key: &[u8]) -> Result<()> {
        let k = proof_key(t, key);
        match self.slots[self.slot(&k)].contains_key(&k) {
            true => Err(Error::Integrity),
            false => Ok(()),
        }
    }

    /// Compares every stored row with its proof. Returns the wrong ones, with the fault.
    pub fn compare(&self, txn: &ReadTransaction) -> Result<Vec<(T, Vec<u8>, &'static str)>> {
        let mut wrong = Vec::new();
        let mut seen: BTreeMap<T, BTreeSet<Vec<u8>>> = BTreeMap::new();
        for t in TABLES {
            let seen = seen.entry(t).or_default();
            store::scan(txn, t, |k, v| {
                if !covered(t, k) {
                    return Ok(());
                }
                let key = proof_key(t, k);
                let known = self.slots[self.slot(&key)].contains_key(&key);
                if self.check(t, k, v).is_err() {
                    let what = if known { "changed" } else { "unknown" };
                    wrong.push((t, k.to_vec(), what));
                }
                seen.insert(k.to_vec());
                Ok(())
            })?;
        }
        for k in self.slots.iter().flat_map(BTreeMap::keys) {
            if let Some((t, key)) = split(k)
                && !seen.get(&t).is_some_and(|s| s.contains(key))
            {
                wrong.push((t, key.to_vec(), "missing"));
            }
        }
        Ok(wrong)
    }

    /// The same proofs under a new key. A row that is wrong now stays wrong.
    pub fn with_key(&self, txn: &WriteTransaction, key: &Key) -> Result<Self> {
        let mut new = Self::new(key);
        for k in self.slots.iter().flat_map(BTreeMap::keys) {
            let (t, id) = split(k).ok_or(Error::Integrity)?;
            let good = store::read(txn, t, id)?.filter(|v| self.check(t, id, v).is_ok());
            let mac = match good {
                Some(v) => new.leaf(t, id, &v),
                None => {
                    let mut never = [0; 32];
                    aws_lc_rs::rand::fill(&mut never)?;
                    never
                }
            };
            new.prove(txn, k, Some(mac))?;
        }
        Ok(new)
    }

    /// New proofs for what is stored now, as far as it opens. Returns the rows that do not.
    pub fn accept(
        txn: &WriteTransaction,
        key: &Key,
        opens: impl Fn(T, &[u8], &[u8]) -> bool,
    ) -> Result<(Self, u64)> {
        let mut new = Self::new(key);
        let mut damaged = 0;
        txn.open_table(T::Proofs.def())?.retain(|_, _| false)?;
        for t in TABLES {
            let mut proofs = Vec::new();
            for item in txn.open_table(t.def())?.iter()? {
                let (k, v) = item?;
                if !covered(t, k.value()) {
                    continue;
                }
                match opens(t, k.value(), v.value()) {
                    true => {
                        proofs.push((proof_key(t, k.value()), new.leaf(t, k.value(), v.value())))
                    }
                    false => damaged += 1,
                }
            }
            for (k, mac) in proofs {
                new.prove(txn, &k, Some(mac))?;
            }
        }
        Ok((new, damaged))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn state() -> State {
        State::new(&Key::from_slice(&[7; 32]).unwrap())
    }

    #[test]
    fn the_root_depends_on_the_rows_only() {
        let (mut a, mut b) = (state(), state());
        assert_eq!(a.root(), b.root());
        let macs: Vec<_> = (0..50u8).map(|i| (vec![1, i], [i; 32])).collect();
        for (k, m) in &macs {
            a.set(k, Some(*m));
            a.root();
        }
        for (k, m) in macs.iter().rev() {
            b.set(k, Some(*m));
        }
        let full = a.root();
        assert_eq!(full, b.root());
        a.set(&[1, 3], None);
        let less = a.root();
        assert_ne!(full, less);
        a.set(&[1, 3], Some([4; 32]));
        assert_ne!(full, a.root());
        a.set(&[1, 3], Some([3; 32]));
        assert_eq!(full, a.root());
        let mut other = State::new(&Key::from_slice(&[8; 32]).unwrap());
        for (k, m) in &macs {
            other.set(k, Some(*m));
        }
        assert_ne!(full, other.root());
    }

    #[test]
    fn a_leaf_names_table_key_and_row() {
        let s = state();
        let leaf = s.leaf(T::Grants, b"ab", b"cd");
        for other in [
            s.leaf(T::Secrets, b"ab", b"cd"),
            s.leaf(T::Grants, b"abc", b"d"),
            s.leaf(T::Grants, b"a", b"bcd"),
            s.leaf(T::Grants, b"ab", b"ce"),
        ] {
            assert_ne!(leaf, other);
        }
    }
}
