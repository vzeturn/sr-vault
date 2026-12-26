//! Token buckets and gates (SPEC section 9). All of them work in fixed memory: a flood from invented addresses
//! must not become a flood of memory.
use crate::config::Limits;
use serde::Deserialize;
use std::collections::HashMap;
use std::hash::Hash;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};
use sv_auth::throttle::counted_address;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rate {
    pub per_second: u32,
    pub burst: u32,
}
impl Rate {
    #[must_use]
    pub const fn new(per_second: u32, burst: u32) -> Self {
        Self { per_second, burst }
    }
}

#[derive(Debug, Clone, Copy)]
struct Bucket {
    tokens: f64,
    at: Instant,
}

impl Bucket {
    fn refill(&mut self, rate: Rate, now: Instant) {
        let passed = now.saturating_duration_since(self.at).as_secs_f64();
        self.tokens =
            (self.tokens + passed * f64::from(rate.per_second)).min(f64::from(rate.burst));
        self.at = now;
    }
    fn take(&mut self, rate: Rate, now: Instant) -> Result<(), Duration> {
        self.refill(rate, now);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            Ok(())
        } else {
            let wait = (1.0 - self.tokens) / f64::from(rate.per_second);
            Err(Duration::from_secs_f64(wait.max(0.001)))
        }
    }
}

struct Table<K> {
    map: HashMap<K, Bucket>,
    /// Shared by everybody who finds no free place in the map.
    rest: Bucket,
    swept: Instant,
}

/// One token bucket per key, for at most `capacity` keys.
pub struct Buckets<K> {
    rate: Rate,
    capacity: usize,
    table: Mutex<Table<K>>,
}

impl<K: Hash + Eq> Buckets<K> {
    #[must_use]
    pub fn new(rate: Rate, capacity: usize) -> Self {
        let now = Instant::now();
        Self {
            rate,
            capacity,
            table: Mutex::new(Table {
                map: HashMap::new(),
                rest: Bucket {
                    tokens: f64::from(rate.burst),
                    at: now,
                },
                swept: now,
            }),
        }
    }

    /// Takes a token, or says how long to wait.
    pub fn take(&self, key: K, now: Instant) -> Result<(), Duration> {
        self.take_or(key, now, || false)
    }

    /// As [`Self::take`]. A key that is `known` has a place of its own also when the table is full.
    /// The caller says so for a small number of keys only.
    pub fn take_or(
        &self,
        key: K,
        now: Instant,
        known: impl FnOnce() -> bool,
    ) -> Result<(), Duration> {
        let mut t = lock(&self.table);
        if !t.map.contains_key(&key) && t.map.len() >= self.capacity {
            // At most once a second, because it looks at every entry.
            if now.saturating_duration_since(t.swept) >= Duration::from_secs(1) {
                self.sweep_table(&mut t, now);
            }
            if t.map.len() >= self.capacity && !known() {
                return t.rest.take(self.rate, now);
            }
        }
        t.map
            .entry(key)
            .or_insert(Bucket {
                tokens: f64::from(self.rate.burst),
                at: now,
            })
            .take(self.rate, now)
    }

    fn sweep_table(&self, t: &mut Table<K>, now: Instant) {
        t.swept = now;
        t.map.retain(|_, b| {
            b.refill(self.rate, now);
            b.tokens < f64::from(self.rate.burst)
        });
    }

    /// Forgets full buckets.
    pub fn sweep(&self, now: Instant) {
        self.sweep_table(&mut lock(&self.table), now);
    }

    #[must_use]
    pub fn len(&self) -> usize {
        lock(&self.table).map.len()
    }
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Full {
    Total,
    Address,
}

struct GateState {
    total: usize,
    by_ip: HashMap<IpAddr, usize>,
}

/// Counts what runs now, in all and per address. Never waits: full means no.
pub struct Gate {
    max: usize,
    max_per_ip: usize,
    state: Mutex<GateState>,
}

/// A taken place. Free again when dropped.
pub struct Place {
    gate: Arc<Gate>,
    ip: Option<IpAddr>,
}

impl Gate {
    #[must_use]
    pub fn new(max: usize, max_per_ip: usize) -> Arc<Self> {
        Arc::new(Self {
            max,
            max_per_ip,
            state: Mutex::new(GateState {
                total: 0,
                by_ip: HashMap::new(),
            }),
        })
    }

    /// `None` counts only in the total: for trusted proxies, which stand for many clients.
    pub fn enter(self: &Arc<Self>, ip: Option<IpAddr>) -> Result<Place, Full> {
        let mut s = lock(&self.state);
        if s.total >= self.max {
            return Err(Full::Total);
        }
        if let Some(ip) = ip {
            let n = s.by_ip.entry(ip).or_default();
            if *n >= self.max_per_ip {
                return Err(Full::Address);
            }
            *n += 1;
        }
        s.total += 1;
        Ok(Place {
            gate: Arc::clone(self),
            ip,
        })
    }

    #[must_use]
    pub fn used(&self) -> usize {
        lock(&self.state).total
    }
    #[must_use]
    pub fn under_pressure(&self) -> bool {
        self.used() * 4 >= self.max * 3
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let mut s = lock(&self.gate.state);
        s.total = s.total.saturating_sub(1);
        if let Some(ip) = self.ip
            && let Some(n) = s.by_ip.get_mut(&ip)
        {
            *n -= 1;
            if *n == 0 {
                s.by_ip.remove(&ip);
            }
        }
    }
}

/// Addresses that broke a protocol limit and may not connect for a moment.
pub struct Penalties {
    length: Duration,
    until: Mutex<HashMap<IpAddr, Instant>>,
}
const MAX_PENALTIES: usize = 50_000;

impl Penalties {
    #[must_use]
    pub fn new(length: Duration) -> Self {
        Self {
            length,
            until: Mutex::new(HashMap::new()),
        }
    }
    pub fn add(&self, ip: IpAddr, now: Instant) {
        let mut m = lock(&self.until);
        if m.len() >= MAX_PENALTIES {
            m.retain(|_, t| *t > now);
        }
        if m.len() < MAX_PENALTIES {
            m.insert(ip, now + self.length);
        }
    }
    #[must_use]
    pub fn holds(&self, ip: IpAddr, now: Instant) -> bool {
        let mut m = lock(&self.until);
        match m.get(&ip) {
            Some(t) if *t > now => true,
            Some(_) => {
                m.remove(&ip);
                false
            }
            None => false,
        }
    }
}

/// Addresses from which somebody signed in not long ago. They have some places for signing in that no stranger can take,
/// so people still get in while guesses come from many addresses.
#[derive(Default)]
pub struct Known(Mutex<HashMap<IpAddr, Instant>>);

const MAX_KNOWN: usize = 4096;
const KNOWN_FOR: Duration = Duration::from_secs(30 * 86_400);
/// Together with the pool they fit in the line for password hashes of `sv-auth` (4 at work and 32 waiting).
const KNOWN_PLACES: usize = 8;
/// Connections and TLS handshakes kept for known addresses.
const KNOWN_CONNECTIONS: usize = 128;
const KNOWN_HANDSHAKES: usize = 16;
/// Memory for the bodies of known addresses that sign in.
const KNOWN_BODIES_KIB: usize = 4 * 1024;

impl Known {
    pub fn add(&self, ip: IpAddr, now: Instant) {
        let mut m = lock(&self.0);
        if m.len() >= MAX_KNOWN
            && !m.contains_key(&ip)
            && let Some(oldest) = m.iter().min_by_key(|(_, t)| **t).map(|(ip, _)| *ip)
        {
            m.remove(&oldest);
        }
        m.insert(ip, now);
    }
    #[must_use]
    pub fn holds(&self, ip: IpAddr, now: Instant) -> bool {
        let at = lock(&self.0).get(&ip).copied();
        at.is_some_and(|t| now.saturating_duration_since(t) < KNOWN_FOR)
    }
}

/// Which part of the server does the work. A flood of one leaves the others working.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pool {
    /// Health, status, brand, files.
    Open,
    Ui,
    Machine,
    SignIn,
    /// Only the seal: it has to work during a flood.
    Seal,
}

const KEYS: usize = 100_000;

/// Request bodies that are being received.
pub struct Intake {
    /// One permit is one KiB. Taken as the data arrives, so an announced length costs nothing.
    pub memory: Arc<Semaphore>,
    pub places: Arc<Gate>,
}
impl Intake {
    fn new(l: &Limits) -> Self {
        let kib = (l.bodies_total_bytes / 4).max(l.body_bytes).div_ceil(1024);
        // One address can hold at most half of the memory.
        let each = (kib / 2 / l.body_bytes.div_ceil(1024)).max(1);
        Self {
            memory: Arc::new(Semaphore::new(kib)),
            places: Gate::new(256, each),
        }
    }
}

/// All limits of a running server.
pub struct Limiter {
    pub connections: Arc<Gate>,
    pub handshakes: Arc<Gate>,
    pub new_connections: Buckets<IpAddr>,
    pub requests: Buckets<IpAddr>,
    pub sign_ins: Buckets<IpAddr>,
    pub machine_sign_ins: Buckets<IpAddr>,
    pub people: Buckets<String>,
    pub machines: Buckets<String>,
    pub penalties: Penalties,
    pub known: Known,
    /// Places for known addresses, for every step on the way to a sign-in: connection, handshake, body, work.
    known_connections: Arc<Gate>,
    known_handshakes: Arc<Gate>,
    known_bodies: Arc<Gate>,
    known_memory: Arc<Semaphore>,
    known_sign_ins: Arc<Gate>,
    intake: [Intake; 5],
    open: Arc<Gate>,
    ui: Arc<Gate>,
    machine: Arc<Gate>,
    sign_in: Arc<Gate>,
    seal: Arc<Gate>,
}

impl Limiter {
    #[must_use]
    pub fn new(l: &Limits) -> Self {
        // One address gets at most half of a pool.
        let pool = |n: usize| Gate::new(n, n.div_ceil(2));
        Self {
            connections: Gate::new(l.connections, l.connections_per_ip),
            handshakes: Gate::new(l.handshakes, l.handshakes_per_ip),
            new_connections: Buckets::new(l.new_connections, KEYS),
            requests: Buckets::new(l.requests, KEYS),
            sign_ins: Buckets::new(l.sign_ins, KEYS),
            machine_sign_ins: Buckets::new(l.machine_sign_ins, KEYS),
            people: Buckets::new(l.person, KEYS),
            machines: Buckets::new(l.machine, KEYS),
            penalties: Penalties::new(Duration::from_millis(l.penalty_ms)),
            known: Known::default(),
            known_connections: pool(KNOWN_CONNECTIONS),
            known_handshakes: pool(KNOWN_HANDSHAKES),
            known_bodies: pool(4 * KNOWN_PLACES),
            known_memory: Arc::new(Semaphore::new(
                KNOWN_BODIES_KIB.max(l.body_bytes.div_ceil(1024)),
            )),
            known_sign_ins: pool(KNOWN_PLACES),
            intake: std::array::from_fn(|_| Intake::new(l)),
            open: pool(l.pool_open),
            ui: pool(l.pool_ui),
            machine: pool(l.pool_machine),
            sign_in: pool(l.pool_sign_in),
            seal: pool(4),
        }
    }

    /// Takes a token of an address. Known addresses keep their own bucket when strangers fill the table.
    pub fn take(&self, table: &Buckets<IpAddr>, ip: IpAddr, now: Instant) -> Result<(), Duration> {
        table.take_or(ip, now, || self.known.holds(ip, now))
    }

    /// A place for a connection. `None`: a trusted proxy.
    pub fn connect(&self, ip: Option<IpAddr>) -> Result<Place, Full> {
        self.or_reserve(&self.connections, &self.known_connections, ip)
    }
    /// A place for a TLS handshake.
    pub fn handshake(&self, ip: IpAddr) -> Result<Place, Full> {
        self.or_reserve(&self.handshakes, &self.known_handshakes, Some(ip))
    }
    /// The reserve is for the case that strangers took everything, not for an address that has its own share.
    fn or_reserve(
        &self,
        all: &Arc<Gate>,
        reserve: &Arc<Gate>,
        ip: Option<IpAddr>,
    ) -> Result<Place, Full> {
        match (all.enter(ip), ip) {
            (Err(Full::Total), Some(a)) if self.known.holds(a, Instant::now()) => reserve.enter(ip),
            (r, _) => r,
        }
    }

    /// Memory for a body of `kib` in all, of which the caller has `have` already. `None`: nothing is left.
    pub fn body_memory(
        &self,
        pool: Pool,
        ip: IpAddr,
        have: Option<OwnedSemaphorePermit>,
        kib: usize,
    ) -> Option<OwnedSemaphorePermit> {
        let take = |from: &Arc<Semaphore>, n: usize| {
            let n = u32::try_from(n).ok()?;
            Arc::clone(from).try_acquire_many_owned(n).ok()
        };
        let more = match &have {
            None => take(&self.intake(pool).memory, kib),
            Some(p) if p.num_permits() >= kib => return have,
            Some(p) => take(p.semaphore(), kib - p.num_permits()),
        };
        match (have, more) {
            (Some(mut all), Some(more)) => {
                all.merge(more);
                Some(all)
            }
            (None, Some(more)) => Some(more),
            // Moves the whole body to the reserve.
            (_, None) if pool == Pool::SignIn && self.known.holds(ip, Instant::now()) => {
                take(&self.known_memory, kib)
            }
            (_, None) => None,
        }
    }

    /// A place to work in a pool.
    pub fn enter(&self, pool: Pool, ip: IpAddr) -> Result<Place, Full> {
        self.or_known(self.pool(pool), &self.known_sign_ins, pool, ip)
    }
    /// A place to send a body.
    pub fn receive(&self, pool: Pool, ip: IpAddr) -> Result<Place, Full> {
        self.or_known(&self.intake(pool).places, &self.known_bodies, pool, ip)
    }
    fn or_known(
        &self,
        all: &Arc<Gate>,
        known: &Arc<Gate>,
        pool: Pool,
        ip: IpAddr,
    ) -> Result<Place, Full> {
        all.enter(Some(ip)).or_else(|full| {
            if pool == Pool::SignIn && self.known.holds(ip, Instant::now()) {
                return known.enter(Some(ip));
            }
            Err(full)
        })
    }

    /// Every pool has its own share of the memory for request bodies.
    #[must_use]
    pub fn intake(&self, pool: Pool) -> &Intake {
        &self.intake[pool as usize]
    }

    #[must_use]
    pub fn pool(&self, pool: Pool) -> &Arc<Gate> {
        match pool {
            Pool::Open => &self.open,
            Pool::Ui => &self.ui,
            Pool::Machine => &self.machine,
            Pool::SignIn => &self.sign_in,
            Pool::Seal => &self.seal,
        }
    }

    pub fn sweep(&self) {
        let now = Instant::now();
        self.new_connections.sweep(now);
        self.requests.sweep(now);
        self.sign_ins.sweep(now);
        self.machine_sign_ins.sweep(now);
        self.people.sweep(now);
        self.machines.sweep(now);
    }
}

/// IPv4 written as IPv6 is the same client as the plain IPv4 address.
#[must_use]
pub fn plain(ip: IpAddr) -> IpAddr {
    ip.to_canonical()
}
/// Key for the limits: IPv6 clients count per /64.
#[must_use]
pub fn counted(ip: IpAddr) -> IpAddr {
    counted_address(plain(ip))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn ip(n: u32) -> IpAddr {
        IpAddr::V4(n.into())
    }

    #[test]
    fn bucket_gives_the_burst_then_the_rate() {
        let b = Buckets::new(Rate::new(10, 3), 10);
        let t = Instant::now();
        for _ in 0..3 {
            b.take("a", t).unwrap();
        }
        let wait = b.take("a", t).unwrap_err();
        assert!(wait <= Duration::from_millis(101), "{wait:?}");
        b.take("b", t).unwrap();
        b.take("a", t + Duration::from_millis(101)).unwrap();
        assert!(b.take("a", t + Duration::from_millis(102)).is_err());
        // A long rest never gives more than the burst.
        let later = t + Duration::from_secs(3600);
        assert_eq!((0..9).filter(|_| b.take("a", later).is_ok()).count(), 3);
        // A clock that goes back gives nothing.
        assert!(b.take("a", t).is_err());
    }

    #[test]
    fn invented_keys_do_not_grow_the_table_and_known_keys_keep_their_bucket() {
        let b = Buckets::new(Rate::new(1, 2), 100);
        let t = Instant::now();
        b.take(ip(1), t).unwrap();
        let let_in = (2..100_000).filter(|n| b.take(ip(*n), t).is_ok()).count();
        assert_eq!(b.len(), 100);
        assert!(let_in <= 99 + 2, "{let_in}");
        b.take(ip(1), t).unwrap();
        assert!(b.take(ip(1), t).is_err());
        b.sweep(t + Duration::from_secs(10));
        assert!(b.is_empty());
    }

    #[test]
    fn gate_counts_total_and_per_address_and_frees_on_drop() {
        let g = Gate::new(3, 2);
        let a = g.enter(Some(ip(1))).unwrap();
        let _b = g.enter(Some(ip(1))).unwrap();
        assert_eq!(g.enter(Some(ip(1))).err(), Some(Full::Address));
        let _c = g.enter(None).unwrap();
        assert_eq!(g.enter(Some(ip(2))).err(), Some(Full::Total));
        drop(a);
        assert_eq!(g.used(), 2);
        let _d = g.enter(Some(ip(1))).unwrap();
        assert!(g.under_pressure());
    }

    #[test]
    fn a_known_address_gets_in_while_strangers_fill_the_pool() {
        let l = Limiter::new(&Limits::default());
        let strangers: Vec<_> = (100..400)
            .filter_map(|n| l.enter(Pool::SignIn, ip(n)).ok())
            .collect();
        assert_eq!(strangers.len(), Limits::default().pool_sign_in);
        assert!(l.enter(Pool::SignIn, ip(1)).is_err());
        l.known.add(ip(1), Instant::now());
        let mine: Vec<_> = (0..20)
            .filter_map(|_| l.enter(Pool::SignIn, ip(1)).ok())
            .collect();
        assert_eq!(mine.len(), KNOWN_PLACES / 2);
        assert!(l.enter(Pool::SignIn, ip(2)).is_err());
        // Only for signing in.
        let _all: Vec<_> = (100..400)
            .filter_map(|n| l.enter(Pool::Ui, ip(n)).ok())
            .collect();
        assert!(l.enter(Pool::Ui, ip(1)).is_err());
    }

    #[test]
    fn a_known_address_keeps_its_rate_while_strangers_fill_the_table() {
        let l = Limiter::new(&Limits::default());
        let table = Buckets::new(Rate::new(1, 2), 100);
        let t = Instant::now();
        l.known.add(ip(1), t);
        for n in 100..100_000 {
            let _ = l.take(&table, ip(n), t);
        }
        assert!(l.take(&table, ip(2), t).is_err());
        l.take(&table, ip(1), t).unwrap();
        l.take(&table, ip(1), t).unwrap();
        // It has a rate as everybody else, and costs one more place.
        assert!(l.take(&table, ip(1), t).is_err());
        assert_eq!(table.len(), 101);
    }

    #[test]
    fn the_reserve_is_for_known_addresses_and_ends_too() {
        let l = Limiter::new(&Limits::default());
        l.known.add(ip(1), Instant::now());
        let fill = |all: &Arc<Gate>| -> Vec<Place> {
            (100..100_000)
                .map_while(|n| all.enter(Some(ip(n))).ok())
                .collect()
        };
        let _held = (fill(&l.connections), fill(&l.handshakes));
        assert!(l.connect(Some(ip(2))).is_err() && l.handshake(ip(2)).is_err());
        assert!(l.connect(None).is_err());
        let mine: Vec<_> = (0..1000)
            .map_while(|_| l.connect(Some(ip(1))).ok())
            .collect();
        assert_eq!(mine.len(), KNOWN_CONNECTIONS / 2);
        let mine: Vec<_> = (0..1000).map_while(|_| l.handshake(ip(1)).ok()).collect();
        assert_eq!(mine.len(), KNOWN_HANDSHAKES / 2);
    }

    #[test]
    fn an_address_with_its_full_share_does_not_get_the_reserve() {
        let l = Limiter::new(&Limits::default());
        l.known.add(ip(1), Instant::now());
        let mine: Vec<_> = (0..1000)
            .map_while(|_| l.connect(Some(ip(1))).ok())
            .collect();
        assert_eq!(mine.len(), Limits::default().connections_per_ip);
    }

    #[test]
    fn a_body_of_a_known_address_moves_to_the_reserve_when_memory_is_gone() {
        let l = Limiter::new(&Limits::default());
        l.known.add(ip(1), Instant::now());
        let all = Arc::clone(&l.intake(Pool::SignIn).memory);
        let size = all.available_permits();
        // Begun with common memory, then strangers take the rest.
        let begun = l.body_memory(Pool::SignIn, ip(1), None, 2);
        let theirs = l.body_memory(Pool::SignIn, ip(2), None, 2);
        let rest = u32::try_from(all.available_permits()).unwrap();
        let _rest = Arc::clone(&all).try_acquire_many_owned(rest).unwrap();
        let moved = l.body_memory(Pool::SignIn, ip(1), begun, 3).unwrap();
        assert_eq!(moved.num_permits(), 3);
        // It gave back what it had of the common memory. A stranger can take that, but not more.
        assert_eq!(all.available_permits(), 2);
        assert!(l.body_memory(Pool::SignIn, ip(2), theirs, 5).is_none());
        assert_eq!(all.available_permits(), 4);
        let grown = l.body_memory(Pool::SignIn, ip(1), Some(moved), 10).unwrap();
        assert_eq!(
            l.known_memory.available_permits(),
            KNOWN_BODIES_KIB - grown.num_permits()
        );
        drop((grown, _rest));
        assert_eq!(all.available_permits(), size);
        assert_eq!(l.known_memory.available_permits(), KNOWN_BODIES_KIB);
        // Other pools have no reserve, and the reserve ends as well.
        assert!(l.body_memory(Pool::SignIn, ip(1), None, size + 1).is_none());
        assert!(l.body_memory(Pool::Ui, ip(1), None, size + 1).is_none());
    }

    #[test]
    fn known_addresses_are_few_and_end() {
        let k = Known::default();
        let t = Instant::now();
        for n in 0..5000 {
            k.add(ip(n), t + Duration::from_millis(n.into()));
        }
        assert_eq!(lock(&k.0).len(), MAX_KNOWN);
        assert!(!k.holds(ip(0), t) && k.holds(ip(4999), t));
        assert!(!k.holds(ip(4999), t + KNOWN_FOR + Duration::from_secs(10)));
    }

    #[test]
    fn a_refused_address_leaves_no_entry_behind() {
        let g = Gate::new(1, 1);
        let held = g.enter(Some(ip(1))).unwrap();
        for n in 2..1000 {
            assert!(g.enter(Some(ip(n))).is_err());
        }
        drop(held);
        assert_eq!(lock(&g.state).by_ip.len(), 0);
    }

    #[test]
    fn penalties_end() {
        let p = Penalties::new(Duration::from_secs(1));
        let t = Instant::now();
        p.add(ip(1), t);
        assert!(p.holds(ip(1), t));
        assert!(!p.holds(ip(2), t));
        assert!(!p.holds(ip(1), t + Duration::from_secs(1)));
    }

    #[test]
    fn mapped_and_neighbour_addresses_are_one_client() {
        let mapped: IpAddr = "::ffff:10.0.0.7".parse().unwrap();
        assert_eq!(counted(mapped), "10.0.0.7".parse::<IpAddr>().unwrap());
        let (a, b): (IpAddr, IpAddr) = (
            "2001:db8:1:2::1".parse().unwrap(),
            "2001:db8:1:2:ffff::9".parse().unwrap(),
        );
        assert_eq!(counted(a), counted(b));
    }
}
