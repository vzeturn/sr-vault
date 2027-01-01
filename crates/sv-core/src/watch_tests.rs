//! docs/tests/watch.md, DR and UR: the rules, with made-up times.
use super::*;

const T0: TimeMs = 1_000 * DAY;

fn reader<'a>(id: &'a str, address: Option<&'a str>) -> Reader<'a> {
    Reader {
        kind: ActorKind::Machine,
        id,
        name: id,
        address,
    }
}

fn secret(n: usize) -> String {
    uuid::Uuid::from_u64_pair(1, n as u64 + 1).to_string()
}

/// A watch in which "app" has been known for eight days.
fn learnt() -> (Watch, TimeMs) {
    let mut w = Watch::default();
    let who = reader("app", Some("192.0.2.1"));
    assert!(w.read(&who, &secret(0), T0).is_empty());
    (w, T0 + 8 * DAY)
}

#[test]
fn a_deleted_secret_gets_one_record_per_caller_and_hour() {
    let mut w = Watch::default();
    let who = reader("app", None);
    assert!(w.deleted_read(&who, &secret(1), "erp/a", T0));
    assert!(!w.deleted_read(&who, &secret(1), "erp/a", T0 + HOUR - 1));
    assert!(w.deleted_read(&who, &secret(1), "erp/a", T0 + HOUR));
    assert!(w.deleted_read(&reader("other", None), &secret(1), "erp/a", T0 + HOUR));
    let mut all: Vec<_> = w
        .notices
        .values()
        .map(|n| (n.who.as_str(), n.count))
        .collect();
    all.sort_unstable();
    assert_eq!(all, [("app", 3), ("other", 1)]);
}

#[test]
fn a_flood_stays_bounded() {
    let mut w = Watch::default();
    let mut records = 0;
    for n in 0..PAIRS + 100 {
        let id = format!("c{n}");
        records += usize::from(w.deleted_read(&reader(&id, None), &secret(n), "x", T0));
    }
    assert_eq!(records, PAIRS);
    assert_eq!(w.notices.len(), NOTICES);
    assert_eq!(w.pairs.len(), PAIRS);
}

#[test]
fn nothing_while_learning() {
    let mut w = Watch::default();
    for n in 0..100 {
        let address = format!("192.0.2.{}", n % 30);
        let who = reader("app", Some(&address));
        assert!(w.read(&who, &secret(n), T0 + n as i64).is_empty());
    }
}

#[test]
fn a_new_address_once_a_day() {
    let (mut w, now) = learnt();
    let known = reader("app", Some("192.0.2.1"));
    assert!(w.read(&known, &secret(0), now).is_empty());
    let new = reader("app", Some("192.0.2.2"));
    assert_eq!(w.read(&new, &secret(0), now), [NoticeKind::NewAddress]);
    let third = reader("app", Some("192.0.2.3"));
    assert!(w.read(&third, &secret(0), now).is_empty());
    assert_eq!(w.notices.len(), 1);
    let fourth = reader("app", Some("192.0.2.4"));
    assert_eq!(
        w.read(&fourth, &secret(0), now + DAY),
        [NoticeKind::NewAddress]
    );
    // Not seen for more than 30 days is new again.
    let later = now + DAY + ADDRESS_MEMORY + 1;
    assert_eq!(w.read(&new, &secret(0), later), [NoticeKind::NewAddress]);
    assert!(w.read(&reader("app", None), &secret(0), later).is_empty());
}

#[test]
fn many_secrets_in_one_hour() {
    let (mut w, now) = learnt();
    let who = reader("app", Some("192.0.2.1"));
    for n in 0..AT_LEAST {
        assert!(w.read(&who, &secret(n), now).is_empty(), "{n}");
        assert!(w.read(&who, &secret(n), now).is_empty(), "again {n}");
    }
    assert_eq!(
        w.read(&who, &secret(AT_LEAST), now),
        [NoticeKind::ManySecrets]
    );
    assert!(w.read(&who, &secret(AT_LEAST + 1), now).is_empty());
    // One such day among nine leaves the mean low: the next day has the same limit and a notice of its own.
    let next = now + DAY;
    for n in 0..AT_LEAST {
        assert!(w.read(&who, &secret(n), next).is_empty(), "{n}");
    }
    assert_eq!(
        w.read(&who, &secret(AT_LEAST), next),
        [NoticeKind::ManySecrets]
    );
}

#[test]
fn the_limit_follows_the_mean() {
    let mut i = Identity {
        history: vec![10; 14],
        ..Identity::default()
    };
    assert_eq!(i.limit(), 50);
    i.history = vec![1; 14];
    assert_eq!(i.limit(), AT_LEAST);
    i.history = vec![u32::MAX; 14];
    assert_eq!(i.limit(), COUNTED - 1);
    i.roll(i.day + 100);
    assert_eq!((i.history.len(), i.limit()), (DAYS, AT_LEAST));
}

#[test]
fn the_server_itself_is_not_watched() {
    let mut w = Watch::default();
    let who = Reader {
        kind: ActorKind::System,
        ..reader("rotation", None)
    };
    assert!(w.read(&who, &secret(1), T0).is_empty());
    assert!(w.identities.is_empty() && w.reads == 0);
}

#[test]
fn identities_and_addresses_are_bounded() {
    let mut w = Watch::default();
    for n in 0..IDENTITIES + 5 {
        let id = format!("m{n}");
        w.read(&reader(&id, None), &secret(0), T0 + n as i64);
    }
    assert_eq!(w.identities.len(), IDENTITIES);
    for n in 0..ADDRESSES + 5 {
        let address = format!("192.0.2.{n}");
        w.read(
            &reader("m900", Some(&address)),
            &secret(0),
            T0 + DAY + n as i64,
        );
    }
    assert_eq!(w.identities["i:m:m900"].addresses.len(), ADDRESSES);
}

#[test]
fn what_is_stored_is_read_again_and_damage_starts_anew() {
    let (mut w, now) = learnt();
    w.deleted_read(&reader("app", None), &secret(1), "erp/a", now);
    let rows = w.take_changed();
    assert_eq!(rows.len(), 3);
    assert!(w.take_changed().is_empty());
    let stored = rows
        .into_iter()
        .filter_map(|(k, v)| Some((k, SecretBytes::new(v?))));
    let mut again = Watch::default();
    again.load(stored);
    assert!(!again.deleted_read(&reader("app", None), &secret(1), "erp/a", now + 1));
    let new = reader("app", Some("192.0.2.9"));
    assert_eq!(again.read(&new, &secret(0), now), [NoticeKind::NewAddress]);

    let mut damaged = Watch::default();
    damaged.load([("i:m:app".to_owned(), SecretBytes::new(b"{".to_vec()))]);
    assert!(damaged.loaded && damaged.read(&new, &secret(0), now).is_empty());
}

/// DR9: "saml:ISSUER|ID" is the id of a person, and the issuer is an address.
#[test]
fn the_id_of_a_notice_can_stand_in_an_address() {
    let mut w = Watch::default();
    let who = reader("saml:https://idp.example.test/a?b#c|1", None);
    w.deleted_read(&who, &secret(1), "erp/a", T0);
    let ids: Vec<&String> = w.notices.keys().collect();
    assert_eq!(ids.len(), 1);
    assert!(ids[0].len() == 32 && ids[0].chars().all(|c| c.is_ascii_hexdigit()));
}

#[test]
fn notices_of_one_kind_push_out_no_other() {
    let (mut w, now) = learnt();
    let new = reader("app", Some("192.0.2.2"));
    assert_eq!(w.read(&new, &secret(0), now), [NoticeKind::NewAddress]);
    for n in 0..NOTICES + 10 {
        let id = format!("c{n}");
        w.deleted_read(&reader(&id, None), &secret(n), "x", now + 1);
    }
    let of = |kind| w.notices.values().filter(|n| n.kind == kind).count();
    assert_eq!(of(NoticeKind::NewAddress), 1);
    assert_eq!(of(NoticeKind::DeletedRead), NOTICES);

    // A row for each kind, and both come back.
    let stored = w.take_changed();
    let stored = stored
        .into_iter()
        .filter_map(|(k, v)| Some((k, SecretBytes::new(v?))));
    let mut again = Watch::default();
    again.load(stored);
    assert_eq!(again.notices.len(), NOTICES + 1);
}

#[test]
fn a_page_that_cannot_be_read_is_no_empty_memory() {
    let row = |key: &str| (key.to_owned(), SecretBytes::new(Vec::new()));
    let all = stored(|after| {
        Ok(match after {
            None => vec![row("a")],
            Some("a") => vec![row("b")],
            _ => Vec::new(),
        })
    });
    assert_eq!(all.map(|r| r.len()), Some(2));
    assert!(stored(|_| Err(Error::Storage)).is_none());
    assert!(stored(|_| Err(Error::Sealed)).is_none());
    let broken_later = stored(|after| match after {
        None => Ok(vec![row("a")]),
        Some(_) => Err(Error::Storage),
    });
    assert!(broken_later.is_none());
}
