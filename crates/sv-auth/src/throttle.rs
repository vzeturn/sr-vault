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

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::clock::ManualClock;
    use std::net::Ipv4Addr;

    const T0: i64 = 1_800_000_000_000;

    fn ip(n: u32) -> IpAddr {
        IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + n))
    }

    fn make(config: ThrottleConfig) -> (Throttle, Arc<ManualClock>) {
        let clock = Arc::new(ManualClock::new(T0));
        (Throttle::new(config, clock.clone()).unwrap(), clock)
    }

    fn wait_of(r: Result<Attempt, AuthError>) -> u64 {
        match r {
            Err(AuthError::Throttled { retry_after_ms }) => retry_after_ms,
            _ => 0,
        }
    }

    #[test]
    fn delay_doubles_up_to_the_ceiling_and_never_locks() {
        let (t, clock) = make(ThrottleConfig::default());
        let mut waits = Vec::new();
        for n in 0..12 {
            let w = wait_of(t.begin("alice", ip(n)));
            waits.push(w);
            if w > 0 {
                clock.advance(i64::try_from(w).unwrap());
                let _ = t.begin("Alice ", ip(100 + n)).unwrap();
            }
        }
        assert_eq!(
            waits,
            [
                0, 0, 0, 0, 1000, 2000, 4000, 8000, 16000, 30000, 30000, 30000
            ]
        );
    }

    #[test]
    fn refused_attempts_do_not_extend_the_wait() {
        let (t, clock) = make(ThrottleConfig::default());
        for n in 0..4 {
            let _ = t.begin("alice", ip(n)).unwrap();
        }
        for _ in 0..1000 {
            assert_eq!(wait_of(t.begin("alice", ip(9))), 1000);
        }
        clock.advance(1000);
        assert!(t.begin("alice", ip(9)).is_ok());
    }

    #[test]
    fn address_is_slowed_across_accounts() {
        let (t, _) = make(ThrottleConfig::default());
        for n in 0..21 {
            let _ = t.begin(&format!("user{n}"), ip(1)).unwrap();
        }
        assert!(wait_of(t.begin("fresh", ip(1))) > 0);
        assert_eq!(wait_of(t.begin("fresh", ip(2))), 0);
    }

    #[test]
    fn own_account_does_not_reset_the_address() {
        let (t, clock) = make(ThrottleConfig::default());
        for n in 0..60 {
            let _ = t.begin(&format!("victim{n}"), ip(1)).unwrap();
            clock.advance(i64::try_from(wait_of(t.begin("mallory", ip(1)))).unwrap());
            if let Ok(a) = t.begin("mallory", ip(1)) {
                t.succeeded(a);
            }
        }
        let _ = t.begin("victim", ip(1)).unwrap();
        assert!(wait_of(t.begin("victim", ip(1))) >= 15 * 60_000);
    }

    #[test]
    fn success_clears_the_account_and_a_known_address_is_not_slowed_by_strangers() {
        let (t, _) = make(ThrottleConfig::default());
        let a = t.begin("alice", ip(1)).unwrap();
        t.succeeded(a);
        for n in 10..14 {
            let _ = t.begin("alice", ip(n)).unwrap();
        }
        assert!(wait_of(t.begin("alice", ip(50))) > 0, "strangers wait");
        assert!(
            t.begin("alice", ip(1)).is_ok(),
            "the known address does not"
        );
        // but guessing from the known address is slowed as well
        for _ in 0..3 {
            let _ = t.begin("alice", ip(1));
        }
        assert!(wait_of(t.begin("alice", ip(1))) > 0);
    }

    #[test]
    fn undecided_attempts_do_not_count() {
        let (t, _) = make(ThrottleConfig::default());
        for _ in 0..100 {
            let a = t.begin("alice", ip(1)).unwrap();
            t.undecided(a);
        }
        assert!(t.begin("alice", ip(1)).is_ok());
    }

    /// R20.
    #[test]
    fn an_undecided_attempt_gives_back_only_itself() {
        for known in [true, false] {
            let (t, _) = make(ThrottleConfig::default());
            if known {
                let a = t.begin("alice", ip(1)).unwrap();
                t.succeeded(a);
            }
            let mut guesses = 0;
            for _ in 0..100 {
                for _ in 0..3 {
                    guesses += u32::from(t.begin("alice", ip(1)).is_ok());
                }
                if let Ok(a) = t.begin("alice", ip(1)) {
                    t.undecided(a);
                }
            }
            assert_eq!(guesses, 4, "known: {known}");
        }
    }

    #[test]
    fn an_inner_attempt_counts_the_account_and_not_the_address() {
        let (t, _) = make(ThrottleConfig {
            ip_free: 1,
            ..Default::default()
        });
        let _ = t.begin("typed", ip(1)).unwrap();
        for _ in 0..4 {
            let _ = t.begin_inner("alice", ip(1)).unwrap();
        }
        assert!(wait_of(t.begin_inner("alice", ip(1))) > 0);
        assert!(t.begin("other", ip(1)).is_ok(), "one count for the address");
    }

    /// R39: strangers at other addresses do not make the owner wait, and gain nothing from a good sign-in.
    #[test]
    fn a_break_glass_name_is_counted_per_address() {
        let (t, clock) = make(ThrottleConfig::default());
        let fill = |n: u32| {
            while let Ok(a) = t.begin_per_address("local:root", ip(n)) {
                drop(a);
            }
        };
        for n in 0..200 {
            fill(n);
            assert!(wait_of(t.begin_per_address("local:ROOT ", ip(n))) > 0);
        }
        let own = t.begin_per_address("local:root", ip(999)).unwrap();
        t.succeeded(own);
        assert!(wait_of(t.begin_per_address("local:root", ip(7))) > 0);
        // An undecided attempt gives back the count of its own address.
        let before = t.state().accounts.clone();
        for _ in 0..50 {
            t.undecided(t.begin_per_address("local:root", ip(500)).unwrap());
        }
        for (key, e) in &before {
            assert_eq!(t.state().accounts[key].failures, e.failures);
        }
        // The address has its limit over all names, now as before.
        clock.advance(30_000);
        for n in 0..40 {
            let _ = t.begin_per_address(&format!("local:x{n}"), ip(3));
        }
        assert!(wait_of(t.begin_per_address("local:fresh", ip(3))) > 0);
    }

    /// R40.
    #[test]
    fn wrong_passwords_over_all_addresses_are_told_now_and_then() {
        let (t, clock) = make(ThrottleConfig::default());
        let told = |n: u32| -> Vec<u32> {
            (0..n)
                .filter_map(|_| t.wrong_password("local:root"))
                .collect()
        };
        assert_eq!(told(100), [10, 20, 40, 80]);
        assert_eq!(t.wrong_password("local:other"), None);
        // Not forgotten while they go on, forgotten after a day without one.
        clock.advance(WRONG_PASSWORDS_FORGET_MS);
        assert_eq!(told(60), [160]);
        clock.advance(WRONG_PASSWORDS_FORGET_MS + 1);
        assert_eq!(told(10), [10]);
    }

    #[test]
    fn parallel_guesses_do_not_pass_together() {
        let (t, _) = make(ThrottleConfig::default());
        let passed = std::thread::scope(|s| {
            let hs: Vec<_> = (0..64)
                .map(|n| {
                    let t = &t;
                    s.spawn(move || u32::from(t.begin("alice", ip(n)).is_ok()))
                })
                .collect();
            hs.into_iter().map(|h| h.join().unwrap()).sum::<u32>()
        });
        assert_eq!(
            passed, 4,
            "three free tries and the one that starts the delay"
        );
    }

    #[test]
    fn memory_is_bounded_and_the_attacked_account_stays_slowed() {
        let (t, _) = make(ThrottleConfig {
            capacity: 1000,
            ..Default::default()
        });
        for n in 0..12 {
            let _ = t.begin("alice", ip(n));
        }
        for n in 0..1_000_000u32 {
            let _ = t.begin(&format!("nobody{n}"), ip(1000 + n));
        }
        assert!(t.entries() <= 3000);
        assert!(wait_of(t.begin("alice", ip(999))) > 0);
    }

    #[test]
    fn ipv6_is_counted_per_64_and_mapped_ipv4_as_ipv4() {
        let a: IpAddr = "2001:db8:1:2:aaaa::1".parse().unwrap();
        let b: IpAddr = "2001:db8:1:2:bbbb::9".parse().unwrap();
        let c: IpAddr = "2001:db8:1:3::1".parse().unwrap();
        assert_eq!(counted_address(a), counted_address(b));
        assert_ne!(counted_address(a), counted_address(c));
        let m: IpAddr = "::ffff:10.0.0.1".parse().unwrap();
        assert_eq!(counted_address(m), ip(1));
    }

    /// A machine that was hours ahead gets the right time while people already tried to sign in.
    #[test]
    fn a_clock_that_is_put_right_keeps_nobody_out() {
        const AHEAD: i64 = 10 * 60 * 60_000;
        let (t, clock) = make(ThrottleConfig::default());
        // The address is known from a good sign-in, the other one is not.
        t.succeeded(t.begin("known", ip(1)).unwrap());
        clock.advance(AHEAD);
        for (name, from) in [("known", ip(1)), ("new", ip(2))] {
            for _ in 0..4 {
                let _ = t.begin(name, from).unwrap();
            }
            assert_eq!(wait_of(t.begin(name, from)), 1_000);
        }
        clock.advance(-AHEAD);
        for (name, from) in [("known", ip(1)), ("new", ip(2))] {
            // Not free of the wait, and not kept out for the ten hours.
            assert_eq!(wait_of(t.begin(name, from)), 1_000, "{name}");
        }
        clock.advance(1_000);
        for (name, from) in [("known", ip(1)), ("new", ip(2))] {
            let _ = t.begin(name, from).unwrap();
            assert_eq!(
                wait_of(t.begin(name, from)),
                2_000,
                "{name}: failures count on"
            );
        }
    }

    /// One wrong try on the wrong clock costs nothing, also when the clock is put right after it.
    #[test]
    fn one_wrong_try_before_the_clock_is_put_right_costs_nothing() {
        let (t, clock) = make(ThrottleConfig::default());
        let _ = t.begin("owner", ip(1)).unwrap();
        clock.advance(-10 * 60 * 60_000);
        let _ = t.begin("owner", ip(1)).unwrap();
    }

    /// The same for an address that has been slowed down.
    #[test]
    fn a_clock_that_is_put_right_frees_the_address_after_its_own_wait() {
        let (t, clock) = make(ThrottleConfig::default());
        for n in 0..21 {
            let _ = t.begin(&format!("user{n}"), ip(1)).unwrap();
        }
        assert_eq!(wait_of(t.begin("other", ip(1))), 1_000);
        clock.advance(-10 * 60 * 60_000);
        assert_eq!(wait_of(t.begin("other", ip(1))), 1_000);
        clock.advance(1_000);
        let _ = t.begin("other", ip(1)).unwrap();
    }

    #[test]
    fn failures_are_forgotten() {
        let (t, clock) = make(ThrottleConfig::default());
        for n in 0..4 {
            let _ = t.begin("alice", ip(n)).unwrap();
        }
        clock.advance(61 * 60_000);
        for n in 0..3 {
            assert!(t.begin("alice", ip(n)).is_ok());
        }
    }
}
