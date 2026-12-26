use super::*;
use crate::config::tests::sample;
use std::fs;

struct Fake {
    now: u64,
    boot: String,
    fail: Vec<String>,
    applied: Vec<String>,
    ids: std::cell::Cell<u32>,
}

fn addr(c: &SystemConfig) -> String {
    c.network.static_ip().unwrap().to_string()
}

impl Host for Fake {
    fn apply(&mut self, c: &SystemConfig) -> Result<(), String> {
        if self.fail.contains(&addr(c)) {
            return Err("no".into());
        }
        self.applied.push(addr(c));
        Ok(())
    }
    fn boot_ms(&self) -> u64 {
        self.now
    }
    fn boot_id(&self) -> String {
        self.boot.clone()
    }
    fn wall_ms(&self) -> i64 {
        1_000_000 - self.now as i64 // a clock that runs backwards must not matter
    }
    fn new_id(&self) -> Result<String, String> {
        self.ids.set(self.ids.get() + 1);
        Ok(format!("c{}", self.ids.get()))
    }
}

const OLD: &str = "10.0.0.20";
const NEW: &str = "10.0.0.99";

fn start() -> (tempfile::TempDir, Fake, Commit) {
    let d = tempfile::tempdir().unwrap();
    store::write_json(&d.path().join("config.json"), &sample("10.0.0.20/24")).unwrap();
    let mut h = Fake {
        now: 5_000,
        boot: "b1".into(),
        fail: vec![],
        applied: vec![],
        ids: 0.into(),
    };
    let (c, ev) = Commit::load(d.path().into(), &mut h).unwrap();
    assert!(ev.is_empty());
    (d, h, c)
}
fn new() -> SystemConfig {
    sample("10.0.0.99/24")
}
fn reload(d: &tempfile::TempDir, h: &mut Fake) -> (Commit, Vec<Outcome>) {
    Commit::load(d.path().into(), h).unwrap()
}
fn ip(s: &str) -> Option<IpAddr> {
    Some(s.parse().unwrap())
}

#[test]
fn confirmed_change_stays_after_a_restart() {
    let (d, mut h, mut c) = start();
    let p = c.begin(&mut h, new()).unwrap();
    assert_eq!(addr(c.active()), NEW);
    c.confirm(&mut h, &p.change_id, ip(NEW)).unwrap();
    assert!(c.confirm(&mut h, &p.change_id, ip(NEW)).is_err(), "twice");
    h.now += WINDOW_MS * 2;
    assert!(c.tick(&mut h).is_none());
    h.boot = "b2".into();
    let (c, ev) = reload(&d, &mut h);
    assert_eq!((addr(c.active()), ev.len()), (NEW.into(), 0));
}

#[test]
fn unconfirmed_change_returns_after_120_s_not_before() {
    let (d, mut h, mut c) = start();
    c.begin(&mut h, new()).unwrap();
    h.now += WINDOW_MS - 1;
    assert!(c.tick(&mut h).is_none());
    assert_eq!(h.applied.last().unwrap(), NEW);
    h.now += 1;
    assert_eq!(
        c.tick(&mut h),
        Some(Outcome::Returned {
            change_id: "c1".into()
        })
    );
    assert_eq!(h.applied.last().unwrap(), OLD);
    assert!(!d.path().join("pending.json").exists());
    assert!(c.begin(&mut h, new()).is_ok(), "a new change is possible");
}

#[test]
fn bad_confirmations() {
    let (_d, mut h, mut c) = start();
    let p = c.begin(&mut h, new()).unwrap();
    assert!(matches!(
        c.confirm(&mut h, "c9", ip(NEW)),
        Err(CommitError::NoSuchChange)
    ));
    assert!(matches!(
        c.confirm(&mut h, &p.change_id, ip(OLD)),
        Err(CommitError::WrongAddress)
    ));
    assert!(matches!(
        c.confirm(&mut h, &p.change_id, ip("127.0.0.1")),
        Err(CommitError::WrongAddress)
    ));
    assert!(matches!(c.begin(&mut h, new()), Err(CommitError::Busy)));
    assert!(matches!(c.set_now(&mut h, new()), Err(CommitError::Busy)));
    h.now += WINDOW_MS;
    assert!(matches!(
        c.confirm(&mut h, &p.change_id, ip(NEW)),
        Err(CommitError::NoSuchChange)
    ));
    assert_eq!(h.applied.last().unwrap(), OLD, "too late also returns");
}

#[test]
fn mapped_address_and_console_confirm() {
    let (_d, mut h, mut c) = start();
    let p = c.begin(&mut h, new()).unwrap();
    c.confirm(&mut h, &p.change_id, ip("::ffff:10.0.0.99"))
        .unwrap();
    let p = c.begin(&mut h, sample("10.0.0.50/24")).unwrap();
    c.confirm(&mut h, &p.change_id, None).unwrap();
    assert_eq!(addr(c.committed()), "10.0.0.50");
}

#[test]
fn helper_crash_goes_on_with_the_rest_of_the_time() {
    let (d, mut h, mut c) = start();
    let p = c.begin(&mut h, new()).unwrap();
    drop(c);
    h.now += 60_000;
    let (mut c, ev) = reload(&d, &mut h);
    assert!(ev.is_empty());
    assert_eq!(addr(c.active()), NEW);
    h.now += 60_000;
    assert!(c.tick(&mut h).is_some());
    assert_eq!(h.applied.last().unwrap(), OLD);
    // The same, but the helper comes back too late.
    let p2 = c.begin(&mut h, new()).unwrap();
    assert_ne!(p.change_id, p2.change_id);
    drop(c);
    h.now += WINDOW_MS + 1;
    let (c, ev) = reload(&d, &mut h);
    assert_eq!(
        ev,
        vec![Outcome::Returned {
            change_id: p2.change_id
        }]
    );
    assert_eq!(
        (addr(c.active()), h.applied.last().unwrap().as_str()),
        (OLD.into(), OLD)
    );
}

#[test]
fn power_cut_returns_at_once() {
    let (d, mut h, mut c) = start();
    c.begin(&mut h, new()).unwrap();
    drop(c);
    h.boot = "b2".into();
    h.now = 3_000; // the boot clock starts again, long before the old deadline
    let (c, ev) = reload(&d, &mut h);
    assert_eq!(
        ev,
        vec![Outcome::Returned {
            change_id: "c1".into()
        }]
    );
    assert_eq!(
        (addr(c.active()), h.applied.last().unwrap().as_str()),
        (OLD.into(), OLD)
    );
    assert!(c.pending().is_none());
}

#[test]
fn power_cut_after_saving_a_confirmed_change_keeps_it() {
    let (d, mut h, mut c) = start();
    c.begin(&mut h, new()).unwrap();
    let left = fs::read(d.path().join("pending.json")).unwrap();
    c.confirm(&mut h, "c1", None).unwrap();
    fs::write(d.path().join("pending.json"), left).unwrap();
    h.boot = "b2".into();
    let (c, ev) = reload(&d, &mut h);
    assert_eq!(
        ev,
        vec![Outcome::Finished {
            change_id: "c1".into()
        }]
    );
    assert_eq!(addr(c.active()), NEW);
}

#[test]
fn failing_apply() {
    let (_d, mut h, mut c) = start();
    h.fail = vec![NEW.into()];
    assert!(matches!(c.begin(&mut h, new()), Err(CommitError::Apply(_))));
    assert!(c.pending().is_none());
    assert_eq!(h.applied.last().unwrap(), OLD);
    assert!(matches!(
        c.set_now(&mut h, new()),
        Err(CommitError::Apply(_))
    ));
    assert_eq!(addr(c.committed()), OLD);
    // The way back fails too: tried again until it works.
    h.fail.clear();
    c.begin(&mut h, new()).unwrap();
    h.fail = vec![OLD.into()];
    h.now += WINDOW_MS;
    assert!(c.tick(&mut h).is_some());
    assert!(!c.applied());
    h.fail.clear();
    c.tick(&mut h);
    assert!(c.applied());
    assert_eq!(h.applied.last().unwrap(), OLD);
}

#[test]
fn invalid_change_is_refused_before_anything_happens() {
    let (d, mut h, mut c) = start();
    let n = h.applied.len();
    let mut bad = new();
    bad.network.vlan = Some(0);
    assert!(matches!(c.begin(&mut h, bad), Err(CommitError::Invalid(_))));
    assert_eq!(h.applied.len(), n);
    assert!(!d.path().join("pending.json").exists());
}

#[test]
fn damaged_files() {
    let (d, mut h, mut c) = start();
    c.set_now(&mut h, new()).unwrap();
    fs::write(d.path().join("config.json"), "{\"net").unwrap();
    let (c, ev) = reload(&d, &mut h);
    assert_eq!(
        (addr(c.active()), ev),
        (OLD.into(), vec![Outcome::Recovered])
    );
    fs::write(d.path().join("config.prev.json"), "").unwrap();
    assert!(Commit::load(d.path().into(), &mut h).is_err());
    store::write_json(&d.path().join("config.json"), &new()).unwrap();
    fs::write(d.path().join("pending.json"), "garbage").unwrap();
    let (c, _) = reload(&d, &mut h);
    assert_eq!(addr(c.active()), NEW);
}
