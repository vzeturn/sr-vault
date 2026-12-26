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

/// Who is counted in a table: an address from which somebody signed in for itself, a stranger with its whole /64.
///
/// A type of its own, so that a table cannot be asked with an address that nobody looked up, and so that the known
/// address "x::" is not taken for the strangers of x::/64. Only [`Limiter::caller`] makes one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Caller {
    ip: IpAddr,
    known: bool,
}

impl Caller {
    fn stranger(ip: IpAddr) -> Self {
        Self {
            ip: counted(ip),
            known: false,
        }
    }
    /// For the audit log.
    #[must_use]
    pub const fn address(self) -> IpAddr {
        self.ip
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Full {
    Total,
    Address,
}

struct GateState {
    total: usize,
    by_ip: HashMap<Caller, usize>,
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
    ip: Option<Caller>,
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
    pub fn enter(self: &Arc<Self>, ip: Option<Caller>) -> Result<Place, Full> {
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
    until: Mutex<HashMap<Caller, Instant>>,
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
    pub fn add(&self, ip: Caller, now: Instant) {
        let mut m = lock(&self.until);
        if m.len() >= MAX_PENALTIES {
            m.retain(|_, t| *t > now);
        }
        if m.len() < MAX_PENALTIES {
            m.insert(ip, now + self.length);
        }
    }
    #[must_use]
    pub fn holds(&self, ip: Caller, now: Instant) -> bool {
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

/// Addresses from which a person or a machine signed in not long ago. They have some places that no stranger can take,
/// so they still get in while guesses come from many addresses. Kept as single addresses, also for IPv6: one sign-in
/// must not make a friend of everybody in the same network, and nobody there can use up the share of another.
#[derive(Default)]
pub struct Known(Mutex<HashMap<IpAddr, Instant>>);

const MAX_KNOWN: usize = 4096;
/// Of one IPv6 network. Whoever can sign in can do so from any number of addresses of a /64, and must not push
/// everybody else out of the list with them.
const MAX_KNOWN_PER_NETWORK: usize = 256;
const KNOWN_FOR: Duration = Duration::from_secs(30 * 86_400);
/// Together with the pool they fit in the line for password hashes of `sv-auth` (4 at work and 32 waiting).
const KNOWN_PLACES: usize = 8;
const KNOWN_MACHINE_PLACES: usize = 16;
/// Connections and TLS handshakes kept for known addresses.
const KNOWN_CONNECTIONS: usize = 128;
const KNOWN_HANDSHAKES: usize = 16;
/// Memory for the bodies of known addresses, once for people that sign in and once for machines.
const KNOWN_BODIES_KIB: usize = 4 * 1024;

impl Known {
    pub fn add(&self, ip: IpAddr, now: Instant) {
        let ip = plain(ip);
        let mut m = lock(&self.0);
        if !m.contains_key(&ip) {
            let network = counted(ip);
            let near = |a: &IpAddr| counted(*a) == network;
            let crowded = m.keys().filter(|a| near(a)).count() >= MAX_KNOWN_PER_NETWORK;
            if crowded || m.len() >= MAX_KNOWN {
                let oldest = m
                    .iter()
                    .filter(|(a, _)| !crowded || near(a))
                    .min_by_key(|(_, t)| **t)
                    .map(|(a, _)| *a);
                if let Some(oldest) = oldest {
                    m.remove(&oldest);
                }
            }
        }
        m.insert(ip, now);
    }
    #[must_use]
    pub fn holds(&self, ip: IpAddr, now: Instant) -> bool {
        let at = lock(&self.0).get(&plain(ip)).copied();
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
    /// Sign-in of a machine. It works in the pool of the machines, but its bodies have places and memory of their own:
    /// they come before anybody knows who sends them, and must not stand in the way of signed calls.
    MachineSignIn,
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

/// What nobody but known addresses gets, when the common part is full.
struct Reserve {
    work: Arc<Gate>,
    bodies: Arc<Gate>,
    memory: Arc<Semaphore>,
}
impl Reserve {
    fn new(places: usize, l: &Limits) -> Self {
        let kib = KNOWN_BODIES_KIB.max(l.body_bytes.div_ceil(1024));
        Self {
            work: Gate::new(places, places.div_ceil(2)),
            bodies: Gate::new(4 * places, 2 * places),
            memory: Arc::new(Semaphore::new(kib)),
        }
    }
}

/// All limits of a running server.
pub struct Limiter {
    pub connections: Arc<Gate>,
    pub handshakes: Arc<Gate>,
    pub new_connections: Buckets<Caller>,
    pub requests: Buckets<Caller>,
    pub sign_ins: Buckets<Caller>,
    pub machine_sign_ins: Buckets<Caller>,
    pub people: Buckets<String>,
    pub machines: Buckets<String>,
    pub penalties: Penalties,
    pub known: Known,
    /// Places for known addresses, for every step on the way to a sign-in: connection, handshake, body, work.
    known_connections: Arc<Gate>,
    known_handshakes: Arc<Gate>,
    known_people: Reserve,
    known_machines: Reserve,
    intake: [Intake; 6],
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
            known_people: Reserve::new(KNOWN_PLACES, l),
            known_machines: Reserve::new(KNOWN_MACHINE_PLACES, l),
            intake: std::array::from_fn(|_| Intake::new(l)),
            open: pool(l.pool_open),
            ui: pool(l.pool_ui),
            machine: pool(l.pool_machine),
            sign_in: pool(l.pool_sign_in),
            seal: pool(4),
        }
    }

    /// The key of an address in every table. All methods here take the whole address and look it up themselves.
    #[must_use]
    pub fn caller(&self, ip: IpAddr) -> Caller {
        if self.known.holds(ip, Instant::now()) {
            let (ip, known) = (plain(ip), true);
            Caller { ip, known }
        } else {
            Caller::stranger(ip)
        }
    }

    /// Takes a token of an address. Known addresses keep their own bucket when strangers fill the table.
    pub fn take(&self, table: &Buckets<Caller>, ip: IpAddr, now: Instant) -> Result<(), Duration> {
        let who = self.caller(ip);
        table.take_or(who, now, || who.known)
    }

    /// The address broke a limit of the protocol.
    pub fn punish(&self, ip: IpAddr, now: Instant) {
        self.penalties.add(self.caller(ip), now);
    }
    #[must_use]
    pub fn punished(&self, ip: IpAddr, now: Instant) -> bool {
        self.penalties.holds(self.caller(ip), now)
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
    /// In a reserve everybody is known, and a whole /64 has one share: otherwise one member of a network could take all
    /// of it with many addresses.
    fn or_reserve(
        &self,
        all: &Arc<Gate>,
        reserve: &Arc<Gate>,
        ip: Option<IpAddr>,
    ) -> Result<Place, Full> {
        let who = ip.map(|ip| self.caller(ip));
        match (all.enter(who), who) {
            (Err(Full::Total), Some(a)) if a.known => reserve.enter(Some(Caller::stranger(a.ip))),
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
            (_, None) => take(&self.reserve(pool, self.caller(ip))?.memory, kib),
        }
    }

    /// A place to work in a pool.
    pub fn enter(&self, pool: Pool, ip: IpAddr) -> Result<Place, Full> {
        self.or_known(self.pool(pool), |r| &r.work, pool, ip)
    }
    /// A place to send a body.
    pub fn receive(&self, pool: Pool, ip: IpAddr) -> Result<Place, Full> {
        self.or_known(&self.intake(pool).places, |r| &r.bodies, pool, ip)
    }
    fn or_known(
        &self,
        all: &Arc<Gate>,
        part: impl FnOnce(&Reserve) -> &Arc<Gate>,
        pool: Pool,
        ip: IpAddr,
    ) -> Result<Place, Full> {
        let who = self.caller(ip);
        all.enter(Some(who))
            .or_else(|full| match self.reserve(pool, who) {
                Some(r) => part(r).enter(Some(Caller::stranger(who.ip))),
                None => Err(full),
            })
    }
    /// The pools in which work is done or a body is taken for somebody whose name is not proven yet.
    fn reserve(&self, pool: Pool, who: Caller) -> Option<&Reserve> {
        match pool {
            _ if !who.known => None,
            Pool::SignIn => Some(&self.known_people),
            Pool::Machine | Pool::MachineSignIn => Some(&self.known_machines),
            Pool::Open | Pool::Ui | Pool::Seal => None,
        }
    }
    /// Known addresses of this pool find a place when strangers have all others.
    #[must_use]
    pub const fn has_reserve(pool: Pool) -> bool {
        matches!(pool, Pool::SignIn | Pool::Machine | Pool::MachineSignIn)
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
            Pool::Machine | Pool::MachineSignIn => &self.machine,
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
/// Strangers: IPv6 clients count per /64. Not public: outside of this file the question is [`Limiter::caller`].
fn counted(ip: IpAddr) -> IpAddr {
    counted_address(plain(ip))
}

#[cfg(test)]
#[path = "limits_tests.rs"]
mod tests;
