//! The servers that the vault itself may contact.
use super::*;
use crate::config::{Outbound, Proto};

const DIRECTORY: &str = "ip daddr 10.0.0.30/32 tcp dport 636 accept";
const LOG: &str = "ip daddr 10.0.0.31/32 tcp dport 6514 accept";

fn to(net: &str, port: u16) -> Outbound {
    Outbound {
        proto: Proto::Tcp,
        net: net.parse().unwrap(),
        port,
    }
}
fn tell(t: &T, list: &[Outbound]) -> Response {
    let list = list.to_vec();
    ask(t, Role::Vault, &mut 0, Request::Outbound { list })
}
/// The rules that were loaded last, and how often rules were loaded.
fn rules(t: &T) -> (String, usize) {
    let c = lock(&t.core);
    let lines = c.runner.lines.borrow();
    let nft = |(_, l): &(usize, &String)| l.starts_with("nft");
    let all: Vec<usize> = lines.iter().enumerate().filter(nft).map(|x| x.0).collect();
    let last = all.last().map(|&i| c.runner.inputs.borrow()[i].clone());
    (last.unwrap_or_default(), all.len())
}
fn events(t: &T) -> Vec<(bool, String)> {
    let Response::Events(ev) = ask(t, Role::Vault, &mut 0, Request::Events { after: 0 }) else {
        panic!()
    };
    ev.into_iter()
        .filter(|e| e.action == "firewall.outbound")
        .map(|e| (e.ok, e.detail))
        .collect()
}

#[test]
fn only_the_named_servers_are_let_through() {
    let t = t(|_| None);
    lock(&t.core).opened();
    assert!(!rules(&t).0.contains("dport 636"));
    let two = [to("10.0.0.31/32", 6514), to("10.0.0.30/32", 636)];
    assert!(matches!(tell(&t, &two), Response::Done));
    let (text, n) = rules(&t);
    assert!(text.contains(DIRECTORY) && text.contains(LOG), "{text}");
    // The same list again, in another order and with an entry twice: nothing is loaded and nothing is written.
    let same = [two[1].clone(), two[0].clone(), two[1].clone()];
    assert!(matches!(tell(&t, &same), Response::Done));
    assert_eq!(rules(&t).1, n);
    let text = "2 servers 10.0.0.30 port 636 10.0.0.31 port 6514";
    assert_eq!(events(&t), [(true, text.to_owned())]);
}

#[test]
fn a_new_list_closes_the_old_ways() {
    let t = t(|_| None);
    lock(&t.core).opened();
    tell(&t, &[to("10.0.0.30/32", 636)]);
    tell(&t, &[to("10.0.0.31/32", 6514)]);
    let text = rules(&t).0;
    assert!(!text.contains(DIRECTORY) && text.contains(LOG), "{text}");
    tell(&t, &[]);
    assert!(!rules(&t).0.contains(LOG));
}

#[test]
fn the_list_stays_after_a_start_and_a_network_change() {
    let t = t(|_| None);
    lock(&t.core).opened();
    tell(&t, &[to("10.0.0.30/32", 636)]);
    let config = Box::new(sample("10.0.0.99/24"));
    ask(&t, Role::Vault, &mut 0, Request::SetConfig { config });
    assert!(rules(&t).0.contains(DIRECTORY));
    let mut c = lock(&t.core);
    c.outbound.clear();
    c.opened();
    drop(c);
    assert!(rules(&t).0.contains(DIRECTORY));
}

#[test]
fn attack_a_network_or_the_machine_itself_is_refused() {
    let t = t(|_| None);
    lock(&t.core).opened();
    tell(&t, &[to("10.0.0.30/32", 636)]);
    let before = rules(&t);
    let udp = Outbound {
        proto: Proto::Udp,
        ..to("10.0.0.40/32", 636)
    };
    let many: Vec<Outbound> = (1..=129).map(|p| to("10.0.0.40/32", p)).collect();
    for bad in [
        vec![to("10.0.0.0/24", 636)],
        vec![to("10.0.0.40/32", 0)],
        vec![to("127.0.0.1/32", 636)],
        vec![to("::1/128", 636)],
        vec![to("::ffff:127.0.0.1/128", 636)],
        vec![to("0.0.0.0/32", 636)],
        vec![to("224.0.0.1/32", 636)],
        vec![to("255.255.255.255/32", 636)],
        vec![to("169.254.169.254/32", 80)],
        vec![to("fe80::1/128", 636)],
        vec![to("2001:db8::/64", 636)],
        vec![to("10.0.0.40/32", 636), to("10.0.0.0/8", 636)],
        vec![udp],
        many,
    ] {
        let r = tell(&t, &bad);
        assert_eq!(code_of(&r), Some(ErrorCode::Invalid), "{bad:?}");
    }
    assert_eq!(rules(&t), before);
    assert_eq!(events(&t).len(), 1);
}

#[test]
fn rules_that_cannot_be_loaded_change_nothing() {
    let t = t(|_| None);
    lock(&t.core).opened();
    tell(&t, &[to("10.0.0.30/32", 636)]);
    lock(&t.core).runner.answer = Some(Box::new(|l| l.starts_with("nft").then_some(Err(1))));
    let r = tell(&t, &[to("10.0.0.31/32", 6514)]);
    assert_eq!(code_of(&r), Some(ErrorCode::Failed));
    assert_eq!(lock(&t.core).outbound, [to("10.0.0.30/32", 636)]);
    let stored = fs::read_to_string(t.dir.path().join("state/outbound.json")).unwrap();
    assert!(stored.contains("10.0.0.30") && !stored.contains("10.0.0.31"));
    assert!(!events(&t)[1].0);
}

#[test]
fn a_damaged_list_opens_nothing_and_stops_nothing() {
    for bad in [
        "{",
        "[{\"proto\":\"tcp\",\"net\":\"0.0.0.0/8\",\"port\":636}]",
    ] {
        let t = t(|_| None);
        fs::write(t.dir.path().join("state/outbound.json"), bad).unwrap();
        lock(&t.core).opened();
        assert!(!rules(&t).0.contains("dport 636"));
        assert!(lock(&t.core).data_open());
        assert!(matches!(
            tell(&t, &[to("10.0.0.30/32", 636)]),
            Response::Done
        ));
    }
}
