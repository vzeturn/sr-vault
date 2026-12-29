//! Which servers the machine lets the vault contact (docs/tests/sv-server.md, OUT).
use crate::backup::{RESTORE, finish, make, send};
use crate::people::Person;
use crate::samples::{ldap, syslog};
use crate::setting_up::TestMachine;
use crate::support::{OWNER, PASSWORD, Server};
use serde_json::json;
use std::sync::Arc;
use std::sync::atomic::Ordering::SeqCst;

const LDAP: &str = "/api/v1/settings/ldap";
const SYSLOG: &str = "/api/v1/settings/syslog";

async fn ready() -> (Server, Arc<TestMachine>, Person) {
    let (s, machine) = Server::on_a_machine().await;
    let code = s.setup_code();
    s.set_up().await;
    let owner = s.enrol("local", OWNER, PASSWORD, &code).await;
    owner.step_up(&s).await;
    (s, machine, owner)
}
async fn minute(s: &Server) {
    let app = Arc::clone(s.app());
    let work = tokio::task::spawn_blocking(move || sv_server::background::minute(&app));
    work.await.unwrap();
}
fn last(m: &TestMachine) -> Vec<String> {
    let ways = m.ways.lock().unwrap();
    let last = ways.last().cloned().unwrap_or_default();
    last.iter().map(ToString::to_string).collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn the_saved_servers_and_only_these_can_be_contacted() {
    let (s, machine, o) = ready().await;
    minute(&s).await;
    assert!(last(&machine).is_empty());
    let mut directory = ldap();
    directory["urls"] = json!(["ldaps://10.0.0.30", "ldaps://[2001:db8::30]:3269"]);
    o.put(LDAP, &directory).await.is(200);
    let two = ["10.0.0.30:636", "[2001:db8::30]:3269"];
    assert_eq!(last(&machine), two);
    let ca = directory["ca_pem"].as_str().unwrap();
    let mut log = syslog(6514, ca);
    log["host"] = json!("10.0.0.31");
    o.put(SYSLOG, &log).await.is(200);
    assert_eq!(last(&machine), [two[0], two[1], "10.0.0.31:6514"]);
    minute(&s).await;
    assert_eq!(last(&machine), [two[0], two[1], "10.0.0.31:6514"]);
    // Off: closed.
    directory["mode"] = json!("off");
    o.put(LDAP, &directory).await.is(200);
    assert_eq!(last(&machine), ["10.0.0.31:6514"]);
    log["enabled"] = json!(false);
    o.put(SYSLOG, &log).await.is(200);
    assert!(last(&machine).is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_test_opens_the_way_first_and_saves_nothing() {
    let (s, machine, o) = ready().await;
    let mut directory = ldap();
    directory["urls"] = json!(["ldaps://127.0.0.1:1", "ldaps://[2001:db8::30]:636"]);
    let r = o.post(&format!("{LDAP}/test"), &directory).await.is(200);
    assert_eq!(r.json()["ok"], false);
    let says = r.json()["message"].as_str().unwrap().to_owned();
    for part in ["the name 127.0.0.1", "port 1,", "port 636,", "firewall"] {
        assert!(says.contains(part), "{says}");
    }
    // The machine itself needs no way out.
    assert_eq!(last(&machine), ["[2001:db8::30]:636"]);
    let ca = directory["ca_pem"].as_str().unwrap();
    let mut log = syslog(6514, ca);
    log["host"] = json!("2001:db8::31");
    let r = o.post(&format!("{SYSLOG}/test"), &log).await.is(200);
    let says = r.json()["message"].as_str().unwrap().to_owned();
    for part in ["the name 2001:db8::31", "port 6514", "firewall"] {
        assert!(says.contains(part), "{says}");
    }
    // The servers of the test before are closed again.
    assert_eq!(last(&machine), ["[2001:db8::31]:6514"]);
    // Refused values open nothing.
    let before = machine.ways.lock().unwrap().len();
    log["ca_pem"] = json!("");
    log["host"] = json!("10.0.0.99");
    o.post(&format!("{SYSLOG}/test"), &log).await.is(200);
    directory["urls"] = json!(["ldap://10.0.0.98"]);
    o.post(&format!("{LDAP}/test"), &directory).await.is(200);
    assert_eq!(machine.ways.lock().unwrap().len(), before);
    drop(s);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_machine_that_does_not_do_it_is_asked_again() {
    let (s, machine, o) = ready().await;
    machine.broken.store(true, SeqCst);
    let mut directory = ldap();
    directory["urls"] = json!(["ldaps://10.0.0.30"]);
    // The settings are saved all the same.
    o.put(LDAP, &directory).await.is(200);
    assert!(last(&machine).is_empty());
    machine.broken.store(false, SeqCst);
    minute(&s).await;
    assert_eq!(last(&machine), ["10.0.0.30:636"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_sealed_vault_changes_nothing() {
    let (s, machine, o) = ready().await;
    let mut directory = ldap();
    directory["urls"] = json!(["ldaps://10.0.0.30"]);
    o.put(LDAP, &directory).await.is(200);
    o.post("/api/v1/seal", &json!({})).await.is(200);
    let before = machine.ways.lock().unwrap().len();
    minute(&s).await;
    assert_eq!(machine.ways.lock().unwrap().len(), before);
}

/// The restored vault speaks for itself: the servers of its settings, not the ones of the vault before.
#[tokio::test(flavor = "multi_thread")]
async fn after_a_restore_the_servers_of_the_backup_can_be_contacted() {
    let (s, _) = Server::on_a_machine().await;
    let code = s.setup_code();
    let shares = s.set_up().await;
    let o = s.enrol("local", OWNER, PASSWORD, &code).await;
    o.step_up(&s).await;
    let mut directory = ldap();
    directory["urls"] = json!(["ldaps://10.0.0.30"]);
    o.put(LDAP, &directory).await.is(200);
    let (_, file) = make(&s, &o).await;
    directory["urls"] = json!(["ldaps://10.0.0.99"]);
    o.put(LDAP, &directory).await.is(200);
    send(&o.client, RESTORE, &file).await.is(200);
    let s = finish(s, &shares[..3]).await;
    let machine = Arc::new(TestMachine::default());
    let hook = Arc::clone(&machine);
    let s = s.again_with(|_| {}, |h| h.machine = Some(hook)).await;
    assert!(machine.clock.set(s.clock.clone()).is_ok());
    s.shares("/api/v1/unseal", &shares[..3]).await;
    minute(&s).await;
    assert_eq!(last(&machine), ["10.0.0.30:636"]);
}
