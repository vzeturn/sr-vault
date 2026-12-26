//! Lasting rows of the collection that are damaged or gone in the file. "Was never set" would be a wrong answer
//! for them: it brings back a default, or hides an account. So each one is known here by its name, which the
//! audit chain holds, and the caller gets `Integrity` until the row is written again or an owner removes it.
//!
//! Nothing is stored for this at an unseal: the proof of the row stays in the tree, so each unseal finds it
//! again. Only an accept makes a new tree. It leaves a marker in the place of the row then (`marker`), and one
//! without a name when neither the old tree nor the records can say that nothing else is gone.
use crate::{
    audit::Chain,
    collection::{self, KvRow},
    crypto::{KeyRing, SecretBytes},
    engine::{KvMap, place},
    error::Result,
    model::ChainSays,
    recover::History,
    store::{self, T},
    unlock::Fault,
};
use redb::ReadTransaction;
use std::{
    collections::{BTreeMap, BTreeSet},
    ops::Bound,
};
use uuid::Uuid;

/// Collection and key.
pub(crate) type Name = (String, String);

#[derive(Clone, Default)]
pub(crate) struct Lost {
    /// None: nobody can say which row it was.
    rows: BTreeMap<Uuid, Option<Name>>,
    names: BTreeSet<(Name, Uuid)>,
    unnamed: usize,
    /// Collections with lasting rows, those of the options included. Read only when a row without a name is lost:
    /// it may be in each of them.
    lasting: BTreeSet<String>,
}
impl Lost {
    /// With the collections that the program says to have rows without an end in.
    pub fn with_lasting(collections: &[String]) -> Self {
        Self {
            lasting: collections.iter().cloned().collect(),
            ..Self::default()
        }
    }
    pub fn insert(&mut self, id: Uuid, name: Option<Name>) {
        self.remove(&id);
        match &name {
            Some(n) => _ = self.names.insert((n.clone(), id)),
            None => self.unnamed += 1,
        }
        self.rows.insert(id, name);
    }
    pub fn remove(&mut self, id: &Uuid) {
        match self.rows.remove(id) {
            Some(Some(n)) => _ = self.names.remove(&(n, *id)),
            Some(None) => self.unnamed -= 1,
            None => {}
        }
    }
    /// A collection with a lasting row, which is switched off, so the index does not have it.
    pub fn has_lasting(&mut self, collection: &str) {
        if !self.lasting.contains(collection) {
            self.lasting.insert(collection.to_owned());
        }
    }
    pub fn rows(&self) -> &BTreeMap<Uuid, Option<Name>> {
        &self.rows
    }
    /// The lost row of this name: a new value takes its place.
    pub fn row_of(&self, name: &Name) -> Option<Uuid> {
        let from = (name.clone(), Uuid::nil());
        let mut rest = self.names.range(from..);
        rest.next().filter(|(n, _)| n == name).map(|(_, id)| *id)
    }
    /// A row without a name is lost: any lasting row that is not there may be the one.
    pub fn unnamed(&self) -> bool {
        self.unnamed > 0
    }
    /// True when "there is no such row" would not be proven.
    pub fn hides(&self, name: &Name) -> bool {
        self.row_of(name).is_some() || self.may_hide_in(&name.0)
    }
    /// True when a list of the collection may not be whole.
    pub fn hides_in(&self, collection: &str) -> bool {
        let from = ((collection.to_owned(), String::new()), Uuid::nil());
        let mut rest = self.names.range((Bound::Included(from), Bound::Unbounded));
        let named = rest.next().is_some_and(|((c, _), _)| c == collection);
        named || self.may_hide_in(collection)
    }
    fn may_hide_in(&self, collection: &str) -> bool {
        self.unnamed() && self.lasting.contains(collection)
    }
}

/// What an accept writes in the place of a lasting row that is gone. Real rows start with revision 1.
pub(crate) fn marker(name: Option<Name>) -> KvRow {
    let (collection, key) = name.unwrap_or_default();
    KvRow {
        collection,
        key,
        revision: 0,
        expires_at: None,
        value: SecretBytes::new(Vec::new()),
        unproven: Some(ChainSays::Changed),
    }
}
/// The name in a marker, or None when the row is no marker.
pub(crate) fn marked(r: &KvRow) -> Option<Option<Name>> {
    let name = || (r.collection.clone(), r.key.clone());
    (r.revision == 0).then(|| (!r.key.is_empty()).then(name))
}

/// Which of the faults are lasting rows. A row with an end has no mark, so it stays left out as nothing. That
/// needs the whole chain: without it a row that nobody knows counts as a lasting one.
pub(crate) fn find(
    txn: &ReadTransaction,
    ring: &KeyRing,
    chain: Option<&Chain>,
    faults: &[Fault],
    kv: &KvMap,
    mut lost: Lost,
) -> Result<Lost> {
    let ids = faults.iter().filter(|(t, _, _)| *t == T::Kv);
    let ids: Vec<_> = ids
        .filter_map(|(_, k, what)| Some((Uuid::from_slice(k).ok()?, *what)))
        .collect();
    if ids.is_empty() && !lost.unnamed() {
        return Ok(lost);
    }
    let history = chain.map(|c| History::read(txn, c)).transpose()?;
    let whole = history.as_ref().is_some_and(|h| h.whole);
    for (id, what) in ids {
        let mark = history.as_ref().and_then(|h| h.mark(T::Kv, &id));
        let gone = mark.is_some_and(|m| m.mac.is_none());
        // "unknown": the tree is good and says that the row is not there.
        if gone && (whole || what == "unknown") || mark.is_none() && whole {
            continue;
        }
        let name = match mark.and_then(|m| m.name.clone()) {
            Some(n) => Some(n),
            None => own_name(txn, ring, &id)?,
        };
        lost.insert(id, name);
    }
    if lost.unnamed() {
        let there = kv.iter().filter(|(_, i)| i.expires_at.is_none());
        lost.lasting.extend(there.map(|((c, _), _)| c.clone()));
        lost.lasting
            .extend(lost.names.iter().map(|((c, _), _)| c.clone()));
        let marks = history.iter().flat_map(|h| h.names());
        lost.lasting.extend(marks.map(|(c, _)| c.clone()));
    }
    Ok(lost)
}
/// An older version put back opens and says its name. The name of a row never changes.
fn own_name(txn: &ReadTransaction, ring: &KeyRing, id: &Uuid) -> Result<Option<Name>> {
    let key = id.as_bytes();
    let sealed = store::fetch(txn, T::Kv, key)?;
    let plain = sealed.and_then(|v| ring.open_meta(place(T::Kv, key), &v).ok());
    let row = plain.and_then(|p| collection::decode(&p).ok());
    Ok(row
        .filter(|r| !r.key.is_empty())
        .map(|r| (r.collection, r.key)))
}
