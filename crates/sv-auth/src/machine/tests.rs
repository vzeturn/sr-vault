//! Cases M1 to M10 of docs/tests/sv-auth.md.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use super::*;
use crate::clock::ManualClock;
use crate::store::MemoryStore;

const NOW: i64 = 1_800_000_000_000;
const HOUR: i64 = 3_600_000;
const DAY: i64 = 24 * HOUR;

pub(super) struct World {
    pub clock: Arc<ManualClock>,
    pub store: Arc<MemoryStore>,
    pub machines: Machines,
}

pub(super) fn world() -> World {
    let clock = Arc::new(ManualClock::new(NOW));
    let store = Arc::new(MemoryStore::default());
    let machines = Machines::new(store.clone(), clock.clone());
    World {
        clock,
        store,
        machines,
    }
}

pub(super) fn ip() -> IpAddr {
    "10.0.0.5".parse().unwrap()
}

pub(super) fn input(name: &str) -> MachineInput {
    MachineInput {
        name: name.into(),
        allowed_cidrs: vec!["10.0.0.0/8".into()],
        cert_fingerprints: Vec::new(),
        token_ttl_secs: 900,
        secret_days: None,
        secret_max_uses: None,
        jwt: None,
    }
}

fn limited(days: Option<u32>, max: Option<u32>) -> MachineInput {
    MachineInput {
        secret_days: days,
        secret_max_uses: max,
        jwt: None,
        ..input("app")
    }
}

fn sign(w: &World, role: &str, secret: &str) -> Result<MachineIdentity, AuthError> {
    w.machines.check_secret(role, &Secret::from(secret), ip())
}

fn why(found: Result<MachineIdentity, AuthError>) -> &'static str {
    match found {
        Ok(_) => "in",
        Err(AuthError::Refused(r)) => r.code(),
        Err(_) => "error",
    }
}

#[test]
fn m1_a_new_secret_ends_after_90_days_unless_said_otherwise() {
    let w = world();
    let (m, _) = w.machines.create(&input("a")).unwrap();
    assert_eq!(m.secret_expires_at, Some(NOW + 90 * DAY));
    assert_eq!(m.secret_days, 90);
    let none = MachineInput {
        secret_days: Some(0),
        ..input("b")
    };
    let (m, c) = w.machines.create(&none).unwrap();
    assert_eq!(m.secret_expires_at, None);
    w.clock.advance(4000 * DAY);
    assert_eq!(why(sign(&w, &c.role_id, &c.secret_id)), "in");
    let long = MachineInput {
        secret_days: Some(3651),
        ..input("c")
    };
    assert!(matches!(
        w.machines.create(&long),
        Err(AuthError::Config(_))
    ));
}

#[test]
fn m2_the_secret_ends_at_its_end_date() {
    let w = world();
    let (_, c) = w.machines.create(&limited(Some(1), None)).unwrap();
    w.clock.advance(DAY - 1);
    assert_eq!(why(sign(&w, &c.role_id, &c.secret_id)), "in");
    w.clock.advance(1);
    assert_eq!(why(sign(&w, &c.role_id, &c.secret_id)), "secret_expired");
}

#[test]
fn m3_no_more_sign_ins_than_the_number_also_at_once() {
    let w = world();
    let (m, c) = w.machines.create(&limited(None, Some(2))).unwrap();
    assert_eq!(why(sign(&w, &c.role_id, &c.secret_id)), "in");
    assert_eq!(why(sign(&w, &c.role_id, &c.secret_id)), "in");
    assert_eq!(why(sign(&w, &c.role_id, &c.secret_id)), "secret_used_up");
    assert_eq!(w.machines.get(&m.id).unwrap().unwrap().secret_uses, 2);

    for _ in 0..20 {
        let w = world();
        let (_, c) = w.machines.create(&limited(None, Some(3))).unwrap();
        let gate = std::sync::Barrier::new(16);
        let got = std::thread::scope(|s| {
            let all: Vec<_> = (0..16)
                .map(|_| {
                    s.spawn(|| {
                        gate.wait();
                        why(sign(&w, &c.role_id, &c.secret_id))
                    })
                })
                .collect();
            all.into_iter()
                .map(|t| t.join().unwrap())
                .collect::<Vec<_>>()
        });
        assert_eq!(got.iter().filter(|g| **g == "in").count(), 3, "{got:?}");
    }
}

#[test]
fn m4_a_refused_sign_in_uses_nothing() {
    let w = world();
    let (m, c) = w.machines.create(&limited(None, Some(1))).unwrap();
    assert_eq!(why(sign(&w, &c.role_id, "wrong")), "bad_credentials");
    let away = w.machines.check_secret(
        &c.role_id,
        &Secret::from(c.secret_id.as_str()),
        "192.0.2.1".parse().unwrap(),
    );
    assert_eq!(why(away), "address_not_allowed");
    w.machines
        .update(&m.id, &limited(None, None), false)
        .unwrap();
    assert_eq!(why(sign(&w, &c.role_id, &c.secret_id)), "machine_disabled");
    w.machines
        .update(&m.id, &limited(None, None), true)
        .unwrap();
    assert_eq!(why(sign(&w, &c.role_id, &c.secret_id)), "in");
}

#[test]
fn m5_a_record_without_the_new_fields_goes_on_as_before() {
    let w = world();
    let (m, c) = w.machines.create(&input("old")).unwrap();
    let raw = w.store.get(Table::Machine, &m.id, NOW).unwrap().unwrap();
    let mut old: serde_json::Value = serde_json::from_slice(&raw).unwrap();
    assert!(old.as_object_mut().unwrap().remove("secret").is_some());
    let new = serde_json::to_vec(&old).unwrap();
    assert!(
        w.store
            .replace(Table::Machine, &m.id, &raw, &new, NOW)
            .unwrap()
    );
    w.clock.advance(4000 * DAY);
    for _ in 0..3 {
        assert_eq!(why(sign(&w, &c.role_id, &c.secret_id)), "in");
    }
    let m = w.machines.get(&m.id).unwrap().unwrap();
    assert_eq!((m.secret_expires_at, m.secret_max_uses), (None, 0));
    // Saved again without the fields: still no end.
    let m = w.machines.update(&m.id, &input("old"), true).unwrap();
    assert_eq!(m.secret_expires_at, None);
}

#[test]
fn m6_old_and_new_secret_work_during_the_overlap() {
    let w = world();
    let (m, c) = w.machines.create(&input("a")).unwrap();
    let before = sign(&w, &c.role_id, &c.secret_id).unwrap().generation;
    let new = w.machines.rotate_secret(&m.id, 1).unwrap();
    assert_eq!(new.role_id, c.role_id);
    assert_eq!(new.previous_until, Some(NOW + HOUR));
    assert!(w.machines.has_key(&c.access_key_id).unwrap());
    w.clock.advance(HOUR - 1);
    let old = sign(&w, &c.role_id, &c.secret_id).unwrap();
    // Tokens made before stay good.
    assert_eq!(old.generation, before);
    assert_eq!(why(sign(&w, &c.role_id, new.secret_id.expose())), "in");
    w.clock.advance(1);
    assert_eq!(why(sign(&w, &c.role_id, &c.secret_id)), "bad_credentials");
    assert_eq!(why(sign(&w, &c.role_id, new.secret_id.expose())), "in");
}

#[test]
fn m7_no_overlap_ends_at_once_and_only_one_old_secret_is_kept() {
    let w = world();
    let (m, c) = w.machines.create(&input("a")).unwrap();
    let before = sign(&w, &c.role_id, &c.secret_id).unwrap().generation;
    let second = w.machines.rotate_secret(&m.id, 0).unwrap();
    assert_eq!(second.previous_until, None);
    assert_eq!(why(sign(&w, &c.role_id, &c.secret_id)), "bad_credentials");
    let in_second = sign(&w, &c.role_id, second.secret_id.expose()).unwrap();
    assert_ne!(in_second.generation, before);
    assert!(matches!(
        w.machines.rotate_secret(&m.id, 25),
        Err(AuthError::Config(_))
    ));
    let third = w.machines.rotate_secret(&m.id, 24).unwrap();
    let fourth = w.machines.rotate_secret(&m.id, 24).unwrap();
    let is = |s: &RotatedSecret| why(sign(&w, &c.role_id, s.secret_id.expose()));
    assert_eq!(is(&second), "bad_credentials");
    assert_eq!((is(&third), is(&fourth)), ("in", "in"));
}

#[test]
fn m8_the_overlap_does_not_lengthen_the_old_secret() {
    let w = world();
    let (m, c) = w.machines.create(&limited(Some(1), Some(1))).unwrap();
    assert_eq!(why(sign(&w, &c.role_id, &c.secret_id)), "in");
    w.clock.advance(DAY - HOUR);
    let new = w.machines.rotate_secret(&m.id, 24).unwrap();
    assert_eq!(new.previous_until, Some(NOW + DAY));
    assert_eq!(why(sign(&w, &c.role_id, &c.secret_id)), "secret_used_up");
    assert_eq!(why(sign(&w, &c.role_id, new.secret_id.expose())), "in");
    w.clock.advance(HOUR);
    assert_eq!(why(sign(&w, &c.role_id, &c.secret_id)), "bad_credentials");
}

#[test]
fn m9_full_renewal_and_switching_off_end_the_old_secret() {
    let w = world();
    assert!(w.machines.rotate_secret("nobody", 1).is_err());
    let (m, c) = w.machines.create(&input("a")).unwrap();
    w.machines.rotate_secret(&m.id, 24).unwrap();
    w.machines.update(&m.id, &input("a"), false).unwrap();
    w.machines.update(&m.id, &input("a"), true).unwrap();
    assert_eq!(why(sign(&w, &c.role_id, &c.secret_id)), "bad_credentials");
    let second = w.machines.rotate_secret(&m.id, 24).unwrap();
    let third = w.machines.rotate_secret(&m.id, 24).unwrap();
    let all = w.machines.renew_credentials(&m.id).unwrap();
    for gone in [second, third] {
        let found = sign(&w, &c.role_id, gone.secret_id.expose());
        assert_eq!(why(found), "bad_credentials");
    }
    assert_eq!(why(sign(&w, &c.role_id, &all.secret_id)), "in");
}

#[test]
fn m10_days_count_from_the_day_the_secret_was_made() {
    let w = world();
    let (m, _) = w.machines.create(&input("a")).unwrap();
    w.clock.advance(10 * DAY);
    let set = |days| {
        let input = MachineInput {
            secret_days: days,
            ..input("a")
        };
        let m = w.machines.update(&m.id, &input, true).unwrap();
        m.secret_expires_at
    };
    assert_eq!(set(None), Some(NOW + 90 * DAY));
    assert_eq!(set(Some(30)), Some(NOW + 30 * DAY));
    assert_eq!(set(Some(30)), Some(NOW + 30 * DAY));
    assert_eq!(set(Some(0)), None);
}
