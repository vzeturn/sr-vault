//! Slows down guessing. No account is ever locked from outside: that would be a denial of service.
//!
//! An attempt is counted as failed when it starts and the count is taken back on success, so guesses
//! sent in parallel cannot slip through together. Memory is bounded.
use crate::clock::Clock;
use crate::crypto::{hmac_sha256, random};
use crate::error::AuthError;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use zeroize::Zeroizing;

#[derive(Debug, Clone, Copy)]
pub struct ThrottleConfig {
    /// Failures without delay.
    pub account_free: u32,
    pub ip_free: u32,
    /// First delay; doubles with every further failure.
    pub base_ms: i64,
    /// Ceiling for an account. Kept low, so strangers cannot keep a person out for long. A break-glass
    /// account is counted per address, see [`Throttle::begin_per_address`].
    pub account_max_ms: i64,
    pub ip_max_ms: i64,
    /// Failures are forgotten after this time without another one.
    pub forget_ms: i64,
    /// How long an address counts as known for an account after a good sign-in.
    pub known_ms: i64,
    /// Entries per map.
    pub capacity: usize,
}

impl Default for ThrottleConfig {
    fn default() -> Self {
        Self {
            account_free: 3,
            ip_free: 20,
            base_ms: 1_000,
            account_max_ms: 30_000,
            ip_max_ms: 15 * 60_000,
            forget_ms: 60 * 60_000,
            known_ms: 30 * 24 * 60 * 60_000,
            capacity: 50_000,
        }
    }
}

/// Wrong passwords of a break-glass account, over all addresses, at the first alert. The next ones come
/// each time the number has doubled.
const WRONG_PASSWORDS_ALERT: u32 = 10;
/// The number starts again after this time without a wrong password.
const WRONG_PASSWORDS_FORGET_MS: i64 = 24 * 60 * 60_000;

type Key = [u8; 16];

/// What an attempt counts for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Counts {
    /// The name, whatever the address, and the address.
    NameAndAddress,
    /// The name alone.
    Name,
    /// The name at this address, and the address.
    NamePerAddress,
}

#[derive(Debug, Clone, Copy, Default)]
struct Entry {
    failures: u32,
    blocked_until: i64,
    last: i64,
}

#[derive(Default)]
struct State {
    accounts: HashMap<Key, Entry>,
    ips: HashMap<Key, Entry>,
    /// Account and address that had a good sign-in; `last` is the time of it.
    known: HashMap<Key, Entry>,
    /// Wrong passwords per break-glass account. Makes nobody wait.
    wrong_passwords: HashMap<Key, Entry>,
}

/// One running attempt. Dropping it leaves the attempt counted as a failure.
#[must_use]
#[derive(Debug)]
pub struct Attempt {
    account: Key,
    /// None: the address is counted by another attempt of the same sign-in.
    ip: Option<Key>,
    pair: Key,
    known: bool,
    account_delay: Delay,
    ip_delay: Delay,
}

/// End of the waiting time before and after an attempt was counted, to undo exactly this one.
#[derive(Debug, Clone, Copy, Default)]
struct Delay {
    before: i64,
    set: i64,
}

pub struct Throttle {
    config: ThrottleConfig,
    clock: Arc<dyn Clock>,
    /// Names are kept only as keyed hashes of a fixed size.
    hash_key: Zeroizing<[u8; 32]>,
    state: Mutex<State>,
}

/// The address that is counted: IPv4 as it is, IPv6 as its /64 network.
#[must_use]
pub fn counted_address(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) => {
            let s = v6.segments();
            IpAddr::V6(Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
        }
        v4 @ IpAddr::V4(_) => v4,
    }
}

impl Throttle {
    pub fn new(config: ThrottleConfig, clock: Arc<dyn Clock>) -> Result<Self, AuthError> {
        Ok(Self {
            config,
            clock,
            hash_key: random::<32>()?,
            state: Mutex::default(),
        })
    }

    fn key(&self, kind: u8, text: &str) -> Key {
        let mut data = vec![kind];
        data.extend_from_slice(text.as_bytes());
        let full = hmac_sha256(self.hash_key.as_slice(), &data);
        let mut out = [0u8; 16];
        out.copy_from_slice(&full[..16]);
        out
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn delay(&self, failures: u32, free: u32, max: i64) -> i64 {
        let over = failures.saturating_sub(free);
        if over == 0 {
            return 0;
        }
        self.config
            .base_ms
            .saturating_mul(1i64 << (over - 1).min(40))
            .min(max)
    }

    /// Asks for permission to try. Refused attempts are not counted, so they do not make the wait longer.
    pub fn begin(&self, account: &str, ip: IpAddr) -> Result<Attempt, AuthError> {
        self.start(account, ip, Counts::NameAndAddress)
    }

    /// For the password of a break-glass account, the last way in: strangers do not know the password,
    /// so what they type must not make its owner wait at another address. Each address still has its own
    /// limits, and the hashes that run at the same time are limited where they are made.
    pub(crate) fn begin_per_address(
        &self,
        account: &str,
        ip: IpAddr,
    ) -> Result<Attempt, AuthError> {
        self.start(account, ip, Counts::NamePerAddress)
    }

    /// Notes a wrong password of an account that exists. Returns the number of them over all addresses
    /// when it is time for an alert.
    pub(crate) fn wrong_password(&self, account: &str) -> Option<u32> {
        let now = self.clock.now_ms();
        let key = self.key(b'w', &account.trim().to_ascii_lowercase());
        let mut guard = self.state();
        let map = &mut guard.wrong_passwords;
        let forget = WRONG_PASSWORDS_FORGET_MS;
        make_room(map, &key, now, forget, self.config.capacity);
        let e = map.entry(key).or_default();
        if e.last.saturating_add(forget) < now {
            *e = Entry::default();
        }
        e.failures = e.failures.saturating_add(1);
        e.last = now;
        let n = e.failures;
        let due = n.is_multiple_of(WRONG_PASSWORDS_ALERT)
            && (n / WRONG_PASSWORDS_ALERT).is_power_of_two();
        due.then_some(n)
    }

    /// A second count inside a running attempt, for the account that the typed name led to. The address
    /// is counted already.
    pub(crate) fn begin_inner(&self, account: &str, ip: IpAddr) -> Result<Attempt, AuthError> {
        self.start(account, ip, Counts::Name)
    }

    fn start(&self, account: &str, ip: IpAddr, counts: Counts) -> Result<Attempt, AuthError> {
        let c = &self.config;
        let name = account.trim().to_ascii_lowercase();
        let address = counted_address(ip).to_string();
        let pair = self.key(b'p', &format!("{address} {name}"));
        let mut attempt = Attempt {
            account: match counts {
                Counts::NamePerAddress => pair,
                Counts::NameAndAddress | Counts::Name => self.key(b'a', &name),
            },
            ip: (counts != Counts::Name).then(|| self.key(b'i', &address)),
            pair,
            known: false,
            account_delay: Delay::default(),
            ip_delay: Delay::default(),
        };
        let mut guard = self.state();
        // Read under the lock: a try that waited for it must not look like a clock that went back.
        let now = self.clock.now_ms();
        let state = &mut *guard;
        for (map, key, free, max) in [
            (
                &mut state.known,
                Some(attempt.pair),
                c.account_free,
                c.account_max_ms,
            ),
            (
                &mut state.accounts,
                Some(attempt.account),
                c.account_free,
                c.account_max_ms,
            ),
            (&mut state.ips, attempt.ip, c.ip_free, c.ip_max_ms),
        ] {
            if let Some(e) = key.and_then(|k| map.get_mut(&k)) {
                self.after_a_step_back(e, now, free, max);
            }
        }
        attempt.known = state
            .known
            .get(&attempt.pair)
            .is_some_and(|e| e.last.saturating_add(c.known_ms) > now);
        let (map, key) = if attempt.known {
            (&mut state.known, attempt.pair)
        } else {
            (&mut state.accounts, attempt.account)
        };
        let from_ip = attempt.ip.and_then(|k| state.ips.get(&k));
        let wait = [map.get(&key), from_ip]
            .into_iter()
            .flatten()
            .map(|e| e.blocked_until - now)
            .max()
            .unwrap_or(0);
        if wait > 0 {
            return Err(AuthError::Throttled {
                retry_after_ms: wait.unsigned_abs(),
            });
        }
        if attempt.known {
            // `last` stays the time of the good sign-in here.
            if let Some(e) = map.get_mut(&key) {
                if e.blocked_until.saturating_add(c.forget_ms) < now {
                    e.failures = 0;
                }
                e.failures = e.failures.saturating_add(1);
                let set = now + self.delay(e.failures, c.account_free, c.account_max_ms);
                attempt.account_delay = Delay {
                    before: e.blocked_until,
                    set,
                };
                e.blocked_until = set;
            }
        } else {
            attempt.account_delay = self.count(map, key, now, c.account_free, c.account_max_ms);
        }
        if let Some(ip) = attempt.ip {
            attempt.ip_delay = self.count(&mut state.ips, ip, now, c.ip_free, c.ip_max_ms);
        }
        Ok(attempt)
    }

    /// The clock was put right and is now before the time of the entry: nobody waits until the clock has caught up.
    /// The failures stay, and the wait they cost begins again.
    fn after_a_step_back(&self, e: &mut Entry, now: i64, free: u32, max: i64) {
        if e.last > now || e.blocked_until.saturating_sub(now) > max {
            e.blocked_until = e
                .blocked_until
                .min(now.saturating_add(self.delay(e.failures, free, max)));
            e.last = e.last.min(now);
        }
    }

    fn count(
        &self,
        map: &mut HashMap<Key, Entry>,
        key: Key,
        now: i64,
        free: u32,
        max: i64,
    ) -> Delay {
        make_room(map, &key, now, self.config.forget_ms, self.config.capacity);
        let e = map.entry(key).or_default();
        if e.last.saturating_add(self.config.forget_ms) < now {
            *e = Entry::default();
        }
        e.failures = e.failures.saturating_add(1);
        e.last = now;
        let before = e.blocked_until;
        e.blocked_until = now + self.delay(e.failures, free, max);
        Delay {
            before,
            set: e.blocked_until,
        }
    }

    /// The sign-in was good: clears the account and remembers the address. The address itself only gets
    /// this one attempt back, so an attacker cannot reset it with an account of its own.
    pub fn succeeded(&self, attempt: Attempt) {
        let now = self.clock.now_ms();
        let mut guard = self.state();
        let state = &mut *guard;
        if !attempt.known {
            state.accounts.remove(&attempt.account);
        }
        make_room(
            &mut state.known,
            &attempt.pair,
            now,
            self.config.known_ms,
            self.config.capacity,
        );
        state.known.insert(
            attempt.pair,
            Entry {
                failures: 0,
                blocked_until: 0,
                last: now,
            },
        );
        if let Some(ip) = attempt.ip {
            give_back(&mut state.ips, &ip, attempt.ip_delay);
        }
    }

    /// The attempt never reached a decision (directory down, server busy): it does not count.
    pub fn undecided(&self, attempt: Attempt) {
        let mut guard = self.state();
        let state = &mut *guard;
        if attempt.known {
            give_back(&mut state.known, &attempt.pair, attempt.account_delay);
        } else {
            give_back(&mut state.accounts, &attempt.account, attempt.account_delay);
        }
        if let Some(ip) = attempt.ip {
            give_back(&mut state.ips, &ip, attempt.ip_delay);
        }
    }

    /// Entries held now, for the metrics.
    #[must_use]
    pub fn entries(&self) -> usize {
        let s = self.state();
        s.accounts.len() + s.ips.len() + s.known.len() + s.wrong_passwords.len()
    }
}

/// Takes one attempt back and nothing else: the failures before it still count, with their times.
fn give_back(map: &mut HashMap<Key, Entry>, key: &Key, delay: Delay) {
    if let Some(e) = map.get_mut(key) {
        e.failures = e.failures.saturating_sub(1);
        if e.blocked_until == delay.set {
            e.blocked_until = delay.before;
        }
    }
}

/// Keeps the map under `capacity`: first the forgotten entries go, then the eighth with the fewest
/// failures. A flood of invented names pushes out itself and not the entry of an account under attack.
fn make_room(map: &mut HashMap<Key, Entry>, key: &Key, now: i64, keep_ms: i64, capacity: usize) {
    if map.len() < capacity || map.contains_key(key) {
        return;
    }
    map.retain(|_, e| e.last.saturating_add(keep_ms) >= now);
    if map.len() < capacity {
        return;
    }
    let mut order: Vec<_> = map.iter().map(|(k, e)| (e.failures, e.last, *k)).collect();
    let cut = (capacity / 8).max(1).min(order.len());
    order.select_nth_unstable(cut - 1);
    for (_, _, k) in &order[..cut] {
        map.remove(k);
    }
}
