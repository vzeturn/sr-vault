//! Every refusal goes through here. A flood of them must not fill the disk through the audit chain, so they are merged
//! as the core does it (SPEC section 4): one actor gets `SINGLE` records of its own in a minute, the others are counted and
//! written as one record with their number, at the latest after a minute. Somebody without an identity is the address,
//! IPv6 as its /64. Everything works in fixed memory.
//!
//! A crash of the process loses the numbers of the last minute, never the first records of a caller.
use crate::identity;
use crate::state::App;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};
use sv_auth::throttle::counted_address;
use sv_core::{AuditEvent, Context, Vault};
use sv_types::{ActorKind, Outcome};

const WINDOW: Duration = Duration::from_secs(60);
/// Records of one caller in a window.
const SINGLE: u32 = 20;
/// Records of all callers without an identity together: they can come from any number of addresses.
const SINGLE_STRANGERS: u32 = 200;
const MAX_STRANGERS: usize = 250;
/// Accounts of the vault, so there are never many. More of them share one count.
const MAX_ACTORS: usize = 10_000;
/// Merged records that wait, also when the disk refuses them for a long time.
const MAX_WAITING: usize = 5_000;
/// Reasons and targets that one merged record names.
const LISTED: usize = 10;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum Caller {
    Actor(ActorKind, String),
    Address(IpAddr),
    /// More callers than the table holds.
    Others,
}

#[derive(Debug)]
struct Window {
    since: Instant,
    singles: u32,
}
impl Window {
    fn new(now: Instant) -> Self {
        Self {
            since: now,
            singles: 0,
        }
    }
    fn over(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.since) >= WINDOW
    }
    fn one_more(&mut self, max: u32, now: Instant) -> bool {
        if self.over(now) {
            *self = Self::new(now);
        }
        let room = self.singles < max;
        self.singles += u32::from(room);
        room
    }
}

/// What a merged record says.
#[derive(Debug, Clone)]
struct Merged {
    ctx: Context,
    count: u64,
    why: BTreeMap<String, u64>,
    targets: BTreeSet<String>,
    more_targets: bool,
    since: Instant,
}

impl Merged {
    fn new(ctx: Context, now: Instant) -> Self {
        Self {
            ctx,
            count: 0,
            why: BTreeMap::new(),
            targets: BTreeSet::new(),
            more_targets: false,
            since: now,
        }
    }
    fn belongs_to_many(&mut self) {
        self.ctx.source_ip = None;
        self.ctx.actor = identity::nobody();
    }
    fn reason(&mut self, why: &str, n: u64) {
        let key = if self.why.contains_key(why) || self.why.len() < LISTED {
            why
        } else {
            "other"
        };
        *self.why.entry(key.to_owned()).or_default() += n;
    }
    fn target(&mut self, id: String) {
        if self.targets.contains(&id) {
            return;
        }
        if self.targets.len() < LISTED {
            self.targets.insert(id);
        } else {
            self.more_targets = true;
        }
    }
    fn join(&mut self, other: Self) {
        self.count += other.count;
        for (why, n) in other.why {
            self.reason(&why, n);
        }
        for id in other.targets {
            self.target(id);
        }
        self.more_targets |= other.more_targets;
        self.since = self.since.min(other.since);
        if self.ctx.source_ip != other.ctx.source_ip {
            self.ctx.source_ip = None;
        }
    }
    fn event(&self, kind: &Kind, now: Instant) -> AuditEvent {
        let why = match self.why.first_key_value() {
            Some((only, _)) if self.why.len() == 1 => only.clone(),
            _ => {
                let all = self.why.iter().map(|(why, n)| format!("{why} {n}"));
                all.collect::<Vec<_>>().join(", ")
            }
        };
        let outcome = if kind.failure {
            Outcome::Failure
        } else {
            Outcome::Denied
        };
        let seconds = now.saturating_duration_since(self.since).as_secs();
        let mut event = AuditEvent::new(&kind.action, outcome)
            .detail("why", why)
            .detail("count", self.count)
            .detail("seconds", seconds);
        if kind.caller == Caller::Others {
            event = event.detail("callers", "many");
        }
        if !self.targets.is_empty() {
            let all: Vec<_> = self.targets.iter().map(String::as_str).collect();
            event = event.detail("targets", all.join(", "));
        }
        if self.more_targets {
            event = event.detail("more_targets", true);
        }
        event
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Kind {
    caller: Caller,
    /// Names of this program, never text of a caller.
    action: String,
    failure: bool,
}

#[derive(Default)]
struct Table {
    callers: HashMap<Caller, Window>,
    strangers: usize,
    /// Single records of all strangers.
    all_strangers: Option<Window>,
    merged: HashMap<Kind, Merged>,
}

impl Table {
    fn sweep(&mut self, now: Instant) {
        self.callers.retain(|_, w| !w.over(now));
        let strangers = self.callers.keys();
        self.strangers = strangers
            .filter(|c| matches!(c, Caller::Address(_)))
            .count();
    }

    /// The caller under which this counts. A new one gets a place as long as there is one.
    fn place(&mut self, wanted: Caller, now: Instant) -> Caller {
        if self.callers.contains_key(&wanted) {
            return wanted;
        }
        let full = |t: &Self| match wanted {
            Caller::Address(_) => t.strangers >= MAX_STRANGERS,
            _ => t.callers.len() - t.strangers >= MAX_ACTORS,
        };
        if full(self) {
            self.sweep(now);
        }
        if full(self) {
            return Caller::Others;
        }
        self.strangers += usize::from(matches!(wanted, Caller::Address(_)));
        self.callers.insert(wanted.clone(), Window::new(now));
        wanted
    }

    /// Whether this refusal gets a record of its own.
    fn single(&mut self, wanted: Caller, now: Instant) -> bool {
        let stranger = matches!(wanted, Caller::Address(_));
        let caller = self.place(wanted, now);
        if let Some(own) = self.callers.get_mut(&caller)
            && !own.one_more(SINGLE, now)
        {
            return false;
        }
        // Actors that find no place are as many as strangers can be.
        if stranger || caller == Caller::Others {
            let all = self.all_strangers.get_or_insert_with(|| Window::new(now));
            return all.one_more(SINGLE_STRANGERS, now);
        }
        true
    }

    fn put(&mut self, mut kind: Kind, mut new: Merged) {
        if self.merged.len() >= MAX_WAITING && !self.merged.contains_key(&kind) {
            kind.caller = Caller::Others;
            new.belongs_to_many();
        }
        match self.merged.get_mut(&kind) {
            Some(old) => old.join(new),
            None => {
                self.merged.insert(kind, new);
            }
        }
    }

    fn merge(&mut self, wanted: Caller, ctx: &Context, event: AuditEvent, now: Instant) {
        let caller = self.place(wanted, now);
        let mut ctx = ctx.clone();
        // The record is about many requests.
        ctx.session_id = None;
        ctx.actor.saml_groups.clear();
        ctx.actor.ldap_groups.clear();
        if let Caller::Address(ip) = &caller {
            ctx.source_ip = Some(ip.to_string());
        }
        let mut new = Merged::new(ctx, now);
        if caller == Caller::Others {
            new.belongs_to_many();
        }
        new.count = 1;
        new.reason(event.details.get("why").map_or("unknown", |w| w), 1);
        if let Some(id) = event.target_id {
            new.target(id);
        }
        let kind = Kind {
            caller,
            action: event.action,
            failure: event.outcome == Outcome::Failure,
        };
        self.put(kind, new);
    }
}

fn caller(ctx: &Context) -> Caller {
    if !ctx.actor.id.is_empty() {
        return Caller::Actor(ctx.actor.kind, ctx.actor.id.clone());
    }
    let ip = ctx.source_ip.as_ref().and_then(|t| t.parse().ok());
    ip.map_or(Caller::Others, |ip| Caller::Address(counted_address(ip)))
}

#[derive(Default)]
pub struct Denials(Mutex<Table>);

impl Denials {
    fn lock(&self) -> MutexGuard<'_, Table> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Records a refusal, or a change that failed. The answer of the caller does not depend on it: a record that cannot
    /// be written now is counted and written later.
    pub fn refused(&self, vault: &Vault, ctx: &Context, event: AuditEvent) {
        self.refused_at(vault, ctx, event, Instant::now());
    }

    fn refused_at(&self, vault: &Vault, ctx: &Context, event: AuditEvent, now: Instant) {
        if self.lock().single(caller(ctx), now) {
            match vault.record(ctx, event.clone()) {
                Ok(_) => return,
                Err(e) => tracing::error!(
                    code = e.code(),
                    "a refusal cannot be written to the audit chain now"
                ),
            }
        }
        self.lock().merge(caller(ctx), ctx, event, now);
    }

    /// A refusal that is only counted, because nobody looked at the request closely. Never waits for the disk.
    pub fn count(&self, ctx: &Context, event: AuditEvent) {
        self.lock().merge(caller(ctx), ctx, event, Instant::now());
    }

    /// As [`Self::count`], for an address. It takes only an address that the limiter has looked up, so that every place
    /// counts one caller as one.
    pub fn add(&self, who: crate::limits::Caller, action: &'static str, why: &'static str) {
        self.add_at(who.address(), action, why, Instant::now());
    }

    fn add_at(&self, ip: IpAddr, action: &'static str, why: &'static str, now: Instant) {
        let ctx = identity::context(identity::nobody(), ip, None, "");
        let event = AuditEvent::new(action, Outcome::Denied).detail("why", why);
        self.lock().merge(caller(&ctx), &ctx, event, now);
    }

    /// Writes what was counted. What cannot be written is kept.
    pub fn flush(&self, vault: &Vault) {
        let now = Instant::now();
        let all = {
            let mut t = self.lock();
            t.sweep(now);
            std::mem::take(&mut t.merged)
        };
        for (kind, merged) in all {
            if let Err(e) = vault.record(&merged.ctx, merged.event(&kind, now)) {
                tracing::error!(
                    code = e.code(),
                    count = merged.count,
                    "refusals could not be written to the audit chain"
                );
                self.lock().put(kind, merged);
            }
        }
    }
}

impl App {
    /// See [`Denials::refused`].
    pub fn refused(&self, ctx: &Context, event: AuditEvent) {
        self.denials.refused(&self.vault, ctx, event);
    }
}

#[cfg(test)]
#[path = "denials_tests.rs"]
mod tests;
