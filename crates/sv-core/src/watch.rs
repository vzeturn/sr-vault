//! What is watched while secrets are read: a deleted secret that is still asked for, and unusual reading
//! (docs/tests/watch.md, DR and UR). Nothing here refuses or delays a read. The memory is bounded; a read changes
//! it only in memory, and [`Vault::watch_save`] writes what changed.
use crate::engine::{Engine, Need, Tx, lock};
use crate::secrets::SecretRec;
use crate::{AuditEvent, Context, Error, KvOp, Result, SecretBytes, Vault};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use sv_types::watch::{Notice, NoticeKind};
use sv_types::{ActorKind, Outcome, TimeMs};

const HOUR: i64 = 3_600_000;
const DAY: i64 = 24 * HOUR;
/// A new person or machine is only learnt for this long.
const LEARNING: i64 = 7 * DAY;
const ADDRESS_MEMORY: i64 = 30 * DAY;
const AT_LEAST: usize = 20;
const TIMES_THE_MEAN: u64 = 5;
const DAYS: usize = 14;

const IDENTITIES: usize = 1000;
const ADDRESSES: usize = 16;
/// Different secrets that are counted in an hour and in a day; no limit is above this.
const COUNTED: usize = 2000;
const NOTICES: usize = 500;
const PAIRS: usize = 10_000;

const ROWS: &str = "watch";
/// Each kind of notice has a row of its own: this, a colon and the kind.
const NOTICE_ROW: &str = "notices";
const PAIR_ROW: &str = "pairs";
const PERSON: &str = "i:";
/// A row that nothing changed for so long goes by itself. The rows have an end, so that a write of every minute
/// makes no record of its own in the audit chain.
const ROW_LIFE: i64 = 400 * DAY;

/// The row of one kind of notice.
fn notice_row(kind: NoticeKind) -> String {
    format!("{NOTICE_ROW}:{kind:?}")
}

/// The id of a notice stands in the address of a page, and the id of a person may hold any sign.
fn notice_id(parts: [&str; 3]) -> String {
    let text = parts.join("\n");
    let sum = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, text.as_bytes());
    crate::crypto::hex(&sum.as_ref()[..16])
}

/// A short key of a secret: the random end of its id.
fn short(id: &str) -> u64 {
    uuid::Uuid::parse_str(id).map_or(0, |u| u.as_u64_pair().1)
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
struct Identity {
    first: TimeMs,
    last: TimeMs,
    /// Address and when it was last seen.
    addresses: BTreeMap<String, TimeMs>,
    /// Secrets read in the last hour.
    hour: BTreeMap<u64, TimeMs>,
    day: i64,
    today: BTreeSet<u64>,
    /// Different secrets of each day before `day`, the newest last.
    history: Vec<u32>,
    /// The day of the last notice of each kind.
    noted: BTreeMap<NoticeKind, i64>,
}

impl Identity {
    fn roll(&mut self, day: i64) {
        if day <= self.day {
            return;
        }
        let count = u32::try_from(self.today.len()).unwrap_or(u32::MAX);
        self.history.push(count);
        let idle = usize::try_from(day - self.day - 1)
            .unwrap_or(DAYS)
            .min(DAYS);
        self.history.extend(std::iter::repeat_n(0, idle));
        let over = self.history.len().saturating_sub(DAYS);
        self.history.drain(..over);
        self.today.clear();
        self.day = day;
    }

    /// More different secrets than this in one hour are unusual.
    fn limit(&self) -> usize {
        let sum: u64 = self.history.iter().map(|n| u64::from(*n)).sum();
        let days = self.history.len().max(1) as u64;
        let usual = usize::try_from(TIMES_THE_MEAN * sum / days).unwrap_or(usize::MAX);
        usual.clamp(AT_LEAST, COUNTED - 1)
    }

    /// True the first time of the day for this kind.
    fn once(&mut self, kind: NoticeKind) -> bool {
        self.noted.insert(kind, self.day) != Some(self.day)
    }
}

#[derive(Debug, Default)]
pub(crate) struct Watch {
    loaded: bool,
    identities: BTreeMap<String, Identity>,
    notices: BTreeMap<String, Notice>,
    /// Caller and deleted secret, and when the last record of the pair was made.
    pairs: BTreeMap<String, TimeMs>,
    changed: BTreeSet<String>,
    /// Successful reads of a person or machine since the start.
    reads: u64,
}

/// One read or try to read, as far as the watch cares.
pub(crate) struct Reader<'a> {
    pub kind: ActorKind,
    pub id: &'a str,
    pub name: &'a str,
    pub address: Option<&'a str>,
}

impl<'a> Reader<'a> {
    fn of(ctx: &'a Context) -> Self {
        Self {
            kind: ctx.actor.kind,
            id: &ctx.actor.id,
            name: &ctx.actor.display,
            address: ctx.source_ip.as_deref(),
        }
    }
    fn key(&self) -> String {
        let kind = match self.kind {
            ActorKind::User => 'u',
            ActorKind::Machine => 'm',
            ActorKind::System => 's',
        };
        format!("{PERSON}{kind}:{}", self.id)
    }
    fn notice(&self, id: String, kind: NoticeKind, now: TimeMs) -> Notice {
        Notice {
            id,
            kind,
            who_id: self.id.to_owned(),
            who: self.name.to_owned(),
            who_kind: self.kind,
            address: self.address.map(str::to_owned),
            secret_id: None,
            secret_name: None,
            count: 0,
            first_at: now,
            last_at: now,
            seen_by: None,
            seen_at: None,
            note: None,
        }
    }
}

impl Watch {
    /// A try to read a secret that waits for its removal. True: it gets a record, at most one per caller, secret
    /// and hour.
    pub(crate) fn deleted_read(&mut self, who: &Reader, id: &str, name: &str, now: TimeMs) -> bool {
        let pair = format!("{}|{id}", who.key());
        let mut record = self.pairs.get(&pair).is_none_or(|t| now - t >= HOUR);
        if record {
            if self.pairs.len() >= PAIRS {
                self.pairs.retain(|_, t| now - *t < HOUR);
            }
            // With no room left, nobody new gets a record; the notice still counts.
            record = self.pairs.len() < PAIRS;
            if record {
                self.pairs.insert(pair, now);
                self.changed.insert(PAIR_ROW.into());
            }
        }
        let key = notice_id(["deleted", id, &who.key()]);
        if !self.notices.contains_key(&key) {
            self.room_for_a_notice(NoticeKind::DeletedRead);
        }
        let new = who.notice(key.clone(), NoticeKind::DeletedRead, now);
        let notice = self.notices.entry(key).or_insert(new);
        notice.count = notice.count.saturating_add(1);
        notice.last_at = now;
        notice.who = who.name.to_owned();
        notice.address = who.address.map(str::to_owned);
        notice.secret_id = Some(id.to_owned());
        notice.secret_name = Some(name.to_owned());
        if record {
            // Somebody who marked it as seen looks again.
            (notice.seen_by, notice.seen_at, notice.note) = (None, None, None);
        }
        self.changed.insert(notice_row(NoticeKind::DeletedRead));
        record
    }

    /// A value was given. Returns what is unusual about it, once per identity, kind and day.
    pub(crate) fn read(&mut self, who: &Reader, secret: &str, now: TimeMs) -> Vec<NoticeKind> {
        if who.kind == ActorKind::System {
            return Vec::new();
        }
        self.reads = self.reads.saturating_add(1);
        let key = who.key();
        if !self.identities.contains_key(&key) && self.identities.len() >= IDENTITIES {
            let oldest = self.identities.iter().min_by_key(|(_, i)| i.last);
            if let Some(gone) = oldest.map(|(k, _)| k.clone()) {
                self.identities.remove(&gone);
                self.changed.insert(gone);
            }
        }
        let me = self
            .identities
            .entry(key.clone())
            .or_insert_with(|| Identity {
                first: now,
                day: now.div_euclid(DAY),
                ..Identity::default()
            });
        me.roll(now.div_euclid(DAY));
        me.last = now;
        let learnt = now - me.first >= LEARNING;
        let mut found = Vec::new();

        if let Some(address) = who.address {
            let known = me.addresses.get(address);
            let fresh = known.is_none_or(|t| now - t > ADDRESS_MEMORY);
            if known.is_none() && me.addresses.len() >= ADDRESSES {
                let oldest = me.addresses.iter().min_by_key(|(_, t)| **t);
                if let Some(gone) = oldest.map(|(a, _)| a.clone()) {
                    me.addresses.remove(&gone);
                }
            }
            me.addresses.insert(address.to_owned(), now);
            if fresh && learnt && me.once(NoticeKind::NewAddress) {
                found.push((NoticeKind::NewAddress, 1));
            }
        }

        let secret = short(secret);
        if me.today.len() < COUNTED {
            me.today.insert(secret);
        }
        me.hour.retain(|_, t| now - *t < HOUR);
        if me.hour.len() < COUNTED || me.hour.contains_key(&secret) {
            me.hour.insert(secret, now);
        }
        let many = me.hour.len();
        if learnt && many > me.limit() && me.once(NoticeKind::ManySecrets) {
            found.push((NoticeKind::ManySecrets, many));
        }

        let day = me.day;
        self.changed.insert(key);
        for (kind, count) in &found {
            let id = notice_id([&format!("{kind:?}"), &who.key(), &day.to_string()]);
            self.room_for_a_notice(*kind);
            let mut notice = who.notice(id.clone(), *kind, now);
            notice.count = *count as u64;
            self.notices.insert(id, notice);
            self.changed.insert(notice_row(*kind));
        }
        found.into_iter().map(|(kind, _)| kind).collect()
    }

    /// Each kind has its own places, so that many of one kind push out no other. The oldest goes, one that
    /// somebody saw before one that nobody saw.
    fn room_for_a_notice(&mut self, kind: NoticeKind) {
        while self.notices.values().filter(|n| n.kind == kind).count() >= NOTICES {
            let oldest = self
                .notices
                .values()
                .filter(|n| n.kind == kind)
                .min_by_key(|n| (n.seen_at.is_none(), n.last_at));
            let Some(gone) = oldest.map(|n| n.id.clone()) else {
                return;
            };
            self.notices.remove(&gone);
        }
    }

    /// Takes what is stored. A row that cannot be read is left out, so its identity is learnt again.
    fn load(&mut self, rows: impl IntoIterator<Item = (String, SecretBytes)>) {
        for (key, value) in rows {
            let read = match key.as_str() {
                _ if key.starts_with(NOTICE_ROW) => {
                    serde_json::from_slice::<Vec<Notice>>(value.expose()).map(|all| {
                        let all = all.into_iter().take(NOTICES);
                        self.notices.extend(all.map(|n| (n.id.clone(), n)));
                    })
                }
                PAIR_ROW => serde_json::from_slice(value.expose()).map(|p| self.pairs = p),
                _ if key.starts_with(PERSON) => serde_json::from_slice(value.expose()).map(|i| {
                    if self.identities.len() < IDENTITIES {
                        self.identities.insert(key.clone(), i);
                    }
                }),
                _ => Ok(()),
            };
            if read.is_err() {
                tracing::warn!("a stored row of the watch cannot be read; it starts anew");
            }
        }
        self.loaded = true;
    }

    /// The rows that changed, with their new content; none: the row goes.
    fn take_changed(&mut self) -> Vec<(String, Option<Vec<u8>>)> {
        let changed = std::mem::take(&mut self.changed);
        let rows = changed.into_iter().filter_map(|key| {
            let value = match key.as_str() {
                _ if key.starts_with(NOTICE_ROW) => {
                    let of_kind = self.notices.values().filter(|n| notice_row(n.kind) == key);
                    serde_json::to_vec(&of_kind.collect::<Vec<_>>()).ok()
                }
                PAIR_ROW => serde_json::to_vec(&self.pairs).ok(),
                _ => match self.identities.get(&key) {
                    Some(i) => serde_json::to_vec(i).ok(),
                    None => return Some((key, None)),
                },
            };
            value.map(|v| (key, Some(v)))
        });
        rows.collect()
    }
}

impl Tx<'_> {
    /// For [`Tx::secret_for`]: somebody tries to read a secret that waits for its removal.
    pub(crate) fn watch_deleted(&mut self, ctx: &Context, rec: &SecretRec, action: &str) {
        let read = matches!(action, "secret.use" | "secret.reveal");
        if !read || rec.deleted_at.is_none() || ctx.actor.kind == ActorKind::System {
            return;
        }
        let who = Reader::of(ctx);
        let record = lock(&self.shared.watch).deleted_read(&who, &rec.id, &rec.name, self.now);
        if record {
            let event = AuditEvent::new("secret.deleted_read", Outcome::Denied)
                .target(&rec.id, Some(&rec.name));
            self.log(ctx, event);
        }
    }

    /// After a value was given.
    pub(crate) fn watch_read(&mut self, ctx: &Context, rec: &SecretRec) {
        let who = Reader::of(ctx);
        let found = lock(&self.shared.watch).read(&who, &rec.id, self.now);
        for kind in found {
            let kind = match kind {
                NoticeKind::NewAddress => "new_address",
                _ => "many_secrets",
            };
            let mut event =
                AuditEvent::new("secret.unusual_read", Outcome::Success).detail("kind", kind);
            event.target_id = Some(ctx.actor.id.clone());
            event.target_name = Some(ctx.actor.display.clone());
            self.log(ctx, event);
        }
    }
}

impl Watch {
    /// The changed rows as writes of the store.
    fn writes(rows: Vec<(String, Option<Vec<u8>>)>, ends: TimeMs) -> Vec<KvOp> {
        let ops = rows.into_iter().map(|(key, value)| {
            let collection = ROWS.to_owned();
            match value {
                Some(value) => KvOp::Put {
                    collection,
                    key,
                    value: SecretBytes::new(value),
                    expires_at: Some(ends),
                    expected: None,
                },
                None => KvOp::Delete {
                    collection,
                    key,
                    expected: None,
                },
            }
        });
        ops.collect()
    }

    /// Empties the memory. The count of the reads since the start stays.
    fn forget(&mut self) {
        *self = Self {
            reads: self.reads,
            ..Self::default()
        };
    }
}

/// One row of the store: its key and value.
type Row = (String, SecretBytes);

/// All stored rows. None when one page cannot be read: a memory that looks read but is empty would be written over
/// what is stored.
fn stored(mut page: impl FnMut(Option<&str>) -> Result<Vec<Row>>) -> Option<Vec<Row>> {
    let mut rows: Vec<Row> = Vec::new();
    loop {
        match page(rows.last().map(|r| r.0.as_str())) {
            Ok(next) if next.is_empty() => return Some(rows),
            Ok(next) => rows.extend(next),
            Err(Error::Sealed | Error::NotInitialised) => return None,
            Err(e) => {
                tracing::warn!(
                    code = e.code(),
                    "the watch cannot be read; it is tried again"
                );
                return None;
            }
        }
    }
}

impl Engine {
    /// What changed since the last save, written before the keys go; then the memory is empty. What cannot be
    /// written is lost.
    pub(crate) fn watch_last(&mut self) {
        let rows = {
            let mut watch = lock(&self.shared.watch);
            let rows = watch.loaded.then(|| watch.take_changed());
            watch.forget();
            rows.unwrap_or_default()
        };
        if rows.is_empty() {
            return;
        }
        let ops = Watch::writes(rows, self.shared.now() + ROW_LIFE);
        let written = self.run_with(Need::Later, |tx| {
            tx.trusted()?;
            tx.kv_apply(ops).map(drop)
        });
        if let Err(e) = written {
            tracing::warn!(code = e.code(), "the watch was not saved at sealing");
        }
    }
}

impl Vault {
    /// Reads the stored state once. Does nothing while the vault cannot be read.
    pub fn watch_load(&self) {
        if lock(&self.shared.watch).loaded {
            return;
        }
        let page = |after: Option<&str>| {
            let page = self.kv_list(ROWS, after, 500)?;
            Ok(page.into_iter().map(|r| (r.key, r.value)).collect())
        };
        let Some(rows) = stored(page) else { return };
        let mut watch = lock(&self.shared.watch);
        if !watch.loaded {
            watch.load(rows);
        }
    }

    /// Writes what changed since the last call. What cannot be written stays for the next one.
    pub fn watch_save(&self) -> Result<()> {
        self.watch_load();
        let rows = {
            let mut watch = lock(&self.shared.watch);
            // Before the stored state was read, a write would put less in its place.
            if !watch.loaded {
                return Ok(());
            }
            watch.take_changed()
        };
        if rows.is_empty() {
            return Ok(());
        }
        let keys: Vec<String> = rows.iter().map(|(k, _)| k.clone()).collect();
        let ops = Watch::writes(rows, self.shared.now() + ROW_LIFE);
        let system = Context::system("watch");
        if let Err(e) = self.kv_write(&system, ops, Vec::new()) {
            lock(&self.shared.watch).changed.extend(keys);
            return Err(e);
        }
        Ok(())
    }

    /// All notices. Who may see which one is asked by the server.
    pub fn watch_notices(&self) -> Vec<Notice> {
        self.watch_load();
        lock(&self.shared.watch).notices.values().cloned().collect()
    }

    /// Marks a notice as seen and records it.
    pub fn watch_seen(&self, ctx: &Context, id: &str, note: &str) -> Result<()> {
        self.watch_load();
        let now = self.shared.now();
        let (target, by, note) = (id.to_owned(), ctx.actor.display.clone(), note.to_owned());
        {
            let mut watch = lock(&self.shared.watch);
            let notice = watch.notices.get_mut(&target).ok_or(Error::NotFound)?;
            notice.seen_by = Some(by);
            notice.seen_at = Some(now);
            notice.note = Some(note.clone());
            let row = notice_row(notice.kind);
            watch.changed.insert(row);
        }
        let event = AuditEvent::new("notice.seen", Outcome::Success)
            .target(&target, None)
            .reason(Some(&note));
        self.kv_write(ctx, Vec::new(), vec![event])?;
        self.watch_save()
    }

    /// The name of a secret that waits for its removal. Leaves no record.
    pub fn watch_waiting(&self, id: &str) -> Result<Option<String>> {
        let view = self.shared.view()?;
        let id = uuid::Uuid::parse_str(id).ok();
        let rec = id.and_then(|id| view.secrets.get(&id));
        Ok(rec
            .filter(|r| r.deleted_at.is_some())
            .map(|r| r.name.clone()))
    }

    /// Values given to people and machines since the start.
    pub fn watch_reads(&self) -> u64 {
        lock(&self.shared.watch).reads
    }
}

#[cfg(test)]
#[path = "watch_tests.rs"]
mod tests;
