#![allow(clippy::unwrap_used)]
use super::*;

fn ip(n: u32) -> IpAddr {
    IpAddr::V4(n.into())
}
fn who(n: u32) -> Caller {
    Caller::stranger(ip(n))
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
    let a = g.enter(Some(who(1))).unwrap();
    let _b = g.enter(Some(who(1))).unwrap();
    assert_eq!(g.enter(Some(who(1))).err(), Some(Full::Address));
    let _c = g.enter(None).unwrap();
    assert_eq!(g.enter(Some(who(2))).err(), Some(Full::Total));
    drop(a);
    assert_eq!(g.used(), 2);
    let _d = g.enter(Some(who(1))).unwrap();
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
    // Only where nobody has shown who they are yet.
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
            .map_while(|n| all.enter(Some(who(n))).ok())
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
        l.known_people.memory.available_permits(),
        KNOWN_BODIES_KIB - grown.num_permits()
    );
    drop((grown, _rest));
    assert_eq!(all.available_permits(), size);
    assert_eq!(l.known_people.memory.available_permits(), KNOWN_BODIES_KIB);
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
    let held = g.enter(Some(who(1))).unwrap();
    for n in 2..1000 {
        assert!(g.enter(Some(who(n))).is_err());
    }
    drop(held);
    assert_eq!(lock(&g.state).by_ip.len(), 0);
}

#[test]
fn penalties_end() {
    let p = Penalties::new(Duration::from_secs(1));
    let t = Instant::now();
    p.add(who(1), t);
    assert!(p.holds(who(1), t));
    assert!(!p.holds(who(2), t));
    assert!(!p.holds(who(1), t + Duration::from_secs(1)));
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

fn v6(text: &str) -> IpAddr {
    text.parse().unwrap()
}

/// X4: every table, asked by a stranger from the same /64 until nothing is left.
#[test]
fn a_stranger_next_door_takes_nothing_from_a_known_address() {
    let limits = Limits {
        connections_per_ip: 2,
        handshakes_per_ip: 2,
        requests: Rate::new(1, 2),
        sign_ins: Rate::new(1, 2),
        new_connections: Rate::new(1, 2),
        ..Limits::default()
    };
    let l = Limiter::new(&limits);
    let (known, stranger) = (v6("fd00:1::600d"), v6("fd00:1::bad"));
    let t = Instant::now();
    l.known.add(known, t);
    assert!(!l.known.holds(stranger, t) && !l.known.holds(v6("fd00:1::"), t));

    l.punish(stranger, t);
    assert!(l.punished(stranger, t) && l.punished(v6("fd00:1::bae"), t));
    assert!(!l.punished(known, t));
    for table in [&l.new_connections, &l.requests, &l.sign_ins] {
        while l.take(table, stranger, t).is_ok() {}
        assert!(l.take(table, v6("fd00:1::bae"), t).is_err());
        l.take(table, known, t).unwrap();
    }
    let all = |f: &dyn Fn() -> Result<Place, Full>| -> Vec<Place> {
        (0..1000).map_while(|_| f().ok()).collect()
    };
    let _connections = all(&|| l.connect(Some(stranger)));
    l.connect(Some(known)).unwrap();
    let _handshakes = all(&|| l.handshake(stranger));
    l.handshake(known).unwrap();
    for pool in [
        Pool::Ui,
        Pool::Machine,
        Pool::MachineSignIn,
        Pool::SignIn,
        Pool::Open,
        Pool::Seal,
    ] {
        let _work = all(&|| l.enter(pool, stranger));
        l.enter(pool, known).unwrap();
        let _bodies = all(&|| l.receive(pool, stranger));
        l.receive(pool, known).unwrap();
    }
    // And the other way round: what a known address does wrong is its own.
    l.punish(known, t);
    assert!(l.punished(known, t) && !l.punished(v6("fd00:1::600e"), t + limits_penalty()));
}
fn limits_penalty() -> Duration {
    Duration::from_millis(Limits::default().penalty_ms)
}

/// X5
#[test]
fn one_network_neither_fills_the_list_nor_takes_the_whole_reserve() {
    let l = Limiter::new(&Limits::default());
    let t = Instant::now();
    l.known.add(ip(1), t);
    l.known.add(v6("fd00:2::1"), t);
    let own = |n: u32| IpAddr::V6((0xfd00_0001_u128 << 96 | u128::from(n)).into());
    for n in 0..5000 {
        l.known.add(own(n), t + Duration::from_millis(n.into()));
    }
    let later = t + Duration::from_secs(5);
    assert!(l.known.holds(ip(1), later) && l.known.holds(v6("fd00:2::1"), later));
    assert_eq!(lock(&l.known.0).len(), MAX_KNOWN_PER_NETWORK + 2);
    assert!(l.known.holds(own(4999), later) && !l.known.holds(own(0), later));

    let _strangers: Vec<_> = (100..400)
        .filter_map(|n| l.enter(Pool::SignIn, ip(n)).ok())
        .collect();
    let _insider: Vec<_> = (4900..5000)
        .filter_map(|n| l.enter(Pool::SignIn, own(n)).ok())
        .collect();
    l.enter(Pool::SignIn, ip(1)).unwrap();
}

/// H2
#[test]
fn known_machines_have_a_reserve_for_work_bodies_and_memory() {
    let l = Limiter::new(&Limits::default());
    l.known.add(ip(1), Instant::now());
    for pool in [Pool::Machine, Pool::MachineSignIn] {
        let _work: Vec<_> = (100..4000)
            .filter_map(|n| l.enter(pool, ip(n)).ok())
            .collect();
        let _bodies: Vec<_> = (100..4000)
            .filter_map(|n| l.receive(pool, ip(n)).ok())
            .collect();
        let memory = Arc::clone(&l.intake(pool).memory);
        let n = u32::try_from(memory.available_permits()).unwrap();
        let _memory = memory.try_acquire_many_owned(n).unwrap();
        assert!(l.enter(pool, ip(2)).is_err() && l.receive(pool, ip(2)).is_err());
        assert!(l.body_memory(pool, ip(2), None, 1).is_none());
        let _mine = (l.enter(pool, ip(1)).unwrap(), l.receive(pool, ip(1)));
        assert!(_mine.1.is_ok());
        assert!(l.body_memory(pool, ip(1), None, 256).is_some());
    }
    // Sign-ins of people have another one.
    let _people: Vec<_> = (0..100)
        .filter_map(|_| l.enter(Pool::SignIn, ip(1)).ok())
        .collect();
    l.enter(Pool::Machine, ip(1)).unwrap();
}
