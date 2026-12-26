#![allow(clippy::unwrap_used)]
use super::*;
use redb::{BackendError, StorageBackend, backends::InMemoryBackend};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use sv_core::{Actor, AuditFilter, Options, ShareOptions};
use sv_types::{AuditRecord, AuthMethod};

fn vault() -> (tempfile::TempDir, Vault) {
    let dir = tempfile::tempdir().unwrap();
    let vault = Vault::open(&dir.path().join("v.db"), Options::default()).unwrap();
    vault
        .init(&Context::system("test"), ShareOptions::default())
        .unwrap();
    (dir, vault)
}
fn records(vault: &Vault, action: &str) -> Vec<AuditRecord> {
    let filter = AuditFilter {
        action: Some(action.into()),
        ..AuditFilter::default()
    };
    let (ctx, mut out, mut at) = (Context::system("test"), Vec::new(), None);
    loop {
        let page = vault
            .audit_query(&ctx, &filter, at.as_deref(), 500)
            .unwrap();
        out.extend(page.items);
        at = page.next_cursor;
        if at.is_none() {
            return out;
        }
    }
}
/// How many refusals the records stand for.
fn number(all: &[AuditRecord]) -> u64 {
    let of = |r: &AuditRecord| r.details.get("count").map_or(1, |n| n.parse().unwrap());
    all.iter().map(of).sum()
}
fn stranger(ip: &str) -> Context {
    identity::context(identity::nobody(), ip.parse().unwrap(), None, "r")
}
fn person(id: &str) -> Context {
    let actor = Actor::user(id, "Made Up", AuthMethod::Ldap);
    identity::context(actor, "192.0.2.1".parse().unwrap(), Some("s"), "r")
}
fn event(why: &str) -> AuditEvent {
    AuditEvent::new("auth.machine", Outcome::Denied).detail("why", why)
}

#[test]
fn a_flood_of_one_caller_is_one_record_with_its_number() {
    let (_dir, v) = vault();
    let d = Denials::default();
    for ctx in [stranger("192.0.2.7"), person("ldap:d|1")] {
        let before = records(&v, "auth.machine");
        for n in 0..4000 {
            let why = if n % 2 == 0 { "bad" } else { "worse" };
            d.refused(&v, &ctx, event(why).target(&format!("t{}", n % 50), None));
        }
        d.flush(&v);
        let mut all = records(&v, "auth.machine");
        all.retain(|r| before.iter().all(|b| b.seq != r.seq));
        assert_eq!(all.len(), 21);
        assert_eq!(number(&all), 4000);
        let merged = all
            .iter()
            .find(|r| r.details.contains_key("count"))
            .unwrap();
        assert_eq!(merged.details["why"], "bad 1990, worse 1990");
        assert_eq!(merged.details["more_targets"], "true");
        assert_eq!(merged.actor_id, ctx.actor.id);
        assert_eq!(merged.source_ip, ctx.source_ip);
        assert_eq!(merged.session_id, None);
    }
}

#[test]
fn a_new_minute_gives_new_records_and_callers_do_not_hide_each_other() {
    let (_dir, v) = vault();
    let d = Denials::default();
    let now = Instant::now();
    let (a, b) = (stranger("192.0.2.7"), stranger("192.0.2.8"));
    for _ in 0..100 {
        d.refused_at(&v, &a, event("bad"), now);
    }
    assert_eq!(records(&v, "auth.machine").len(), 20);
    d.refused_at(&v, &b, event("bad"), now);
    d.refused_at(&v, &person("ldap:d|1"), event("bad"), now);
    assert_eq!(records(&v, "auth.machine").len(), 22);
    d.refused_at(&v, &a, event("bad"), now + WINDOW);
    assert_eq!(records(&v, "auth.machine").len(), 23);
    d.flush(&v);
    assert_eq!(number(&records(&v, "auth.machine")), 103);
}

#[test]
fn one_network_of_ipv6_is_one_caller() {
    let (_dir, v) = vault();
    let d = Denials::default();
    for n in 0..500 {
        d.refused(&v, &stranger(&format!("2001:db8:1:2::{n:x}")), event("bad"));
    }
    d.flush(&v);
    let all = records(&v, "auth.machine");
    assert_eq!((all.len(), number(&all)), (21, 500));
    let merged = all
        .iter()
        .find(|r| r.details.contains_key("count"))
        .unwrap();
    assert_eq!(merged.source_ip.as_deref(), Some("2001:db8:1:2::"));
}

#[test]
fn many_addresses_get_a_fixed_number_of_records() {
    let (_dir, v) = vault();
    let d = Denials::default();
    let now = Instant::now();
    for n in 0..3_000_u32 {
        let ip = IpAddr::V4((0x0a00_0000 + n).into()).to_string();
        d.refused_at(&v, &stranger(&ip), event("bad"), now);
        d.add_at(ip.parse().unwrap(), "http.refused", "no_session", now);
    }
    {
        let t = d.lock();
        assert_eq!(
            (t.callers.len(), t.strangers),
            (MAX_STRANGERS, MAX_STRANGERS)
        );
        assert!(t.merged.len() <= 2 * MAX_STRANGERS + 2);
    }
    d.flush(&v);
    for action in ["auth.machine", "http.refused"] {
        let all = records(&v, action);
        assert!(all.len() <= MAX_STRANGERS + SINGLE_STRANGERS as usize + 1);
        assert_eq!(number(&all), 3_000);
        let many: Vec<_> = all
            .iter()
            .filter(|r| r.details.contains_key("callers"))
            .collect();
        assert_eq!(many.len(), 1);
        assert_eq!(many[0].source_ip, None);
    }
    // The places are free again in the next minute.
    let mut t = d.lock();
    t.sweep(now + WINDOW);
    assert_eq!((t.callers.len(), t.strangers), (0, 0));
}

/// A disk that refuses for hours: the numbers stay, the memory does not grow.
#[test]
fn what_waits_for_the_disk_stays_small() {
    let mut t = Table::default();
    let mut now = Instant::now();
    for n in 0..20_000_u32 {
        if n % 200 == 0 {
            now += WINDOW;
        }
        let ctx = stranger(&IpAddr::V4(n.into()).to_string());
        t.merge(caller(&ctx), &ctx, event("bad"), now);
    }
    assert_eq!(t.merged.len(), MAX_WAITING + 1);
    assert_eq!(t.merged.values().map(|m| m.count).sum::<u64>(), 20_000);
}

/// A disk in memory that can stop to accept changes.
#[derive(Debug, Default, Clone)]
struct Disk(Arc<InMemoryBackend>, Arc<AtomicBool>);
impl Disk {
    fn ok(&self) -> Result<(), BackendError> {
        if self.1.load(SeqCst) {
            return Err(BackendError::Io(std::io::Error::other("disk failure")));
        }
        Ok(())
    }
}
impl StorageBackend for Disk {
    fn len(&self) -> Result<u64, BackendError> {
        self.0.len()
    }
    fn read(&self, offset: u64, out: &mut [u8]) -> Result<(), BackendError> {
        self.0.read(offset, out)
    }
    fn set_len(&self, len: u64) -> Result<(), BackendError> {
        self.ok()?;
        self.0.set_len(len)
    }
    fn write(&self, offset: u64, data: &[u8]) -> Result<(), BackendError> {
        self.ok()?;
        self.0.write(offset, data)
    }
    fn sync_data(&self) -> Result<(), BackendError> {
        self.ok()?;
        self.0.sync_data()
    }
}

#[test]
fn a_record_that_cannot_be_written_waits() {
    let disk = Disk::default();
    let db = redb::Database::builder()
        .create_with_backend(disk.clone())
        .unwrap();
    let broken = Vault::from_database(db, Options::default()).unwrap();
    broken
        .init(&Context::system("test"), ShareOptions::default())
        .unwrap();
    disk.1.store(true, SeqCst);
    let d = Denials::default();
    for _ in 0..7 {
        d.refused(&broken, &stranger("192.0.2.7"), event("bad"));
    }
    d.flush(&broken);
    d.refused(&broken, &stranger("192.0.2.7"), event("worse"));
    let (_dir, v) = vault();
    d.flush(&v);
    let all = records(&v, "auth.machine");
    assert_eq!(all.len(), 1);
    assert_eq!(all[0].details["why"], "bad 7, worse 1");
    d.flush(&v);
    assert_eq!(number(&records(&v, "auth.machine")), 8);
}
