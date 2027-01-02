//! Network settings in the browser. Cases NW1 to NW11 and NW13 to NW15 of docs/tests/sv-server.md.
use crate::people::Person;
use crate::samples::World;
use crate::support::Server;
use serde_json::{Value, json};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use sv_server::machine::{Machine, MachineError, Network};
use sv_types::{NetworkSettings, SystemRole, TimeMs};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

const NETWORK: &str = "/api/v1/settings/network";
const CONFIRM: &str = "/api/v1/settings/network/confirm";
const TAKEN: &str = "192.0.2.99/24";

/// What the helper of the machine does, without a machine.
struct Net {
    kept: Mutex<NetworkSettings>,
    waits: Mutex<Option<(NetworkSettings, String)>>,
    /// Where confirmations arrived.
    came_to: Mutex<Vec<IpAddr>>,
    /// The browser has not reached the new address.
    old_way: AtomicBool,
    broken: AtomicBool,
}

impl Net {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            kept: Mutex::new(serde_json::from_value(settings("192.0.2.10/24")).unwrap()),
            waits: Mutex::default(),
            came_to: Mutex::default(),
            old_way: AtomicBool::default(),
            broken: AtomicBool::default(),
        })
    }
    fn address(&self) -> Option<String> {
        self.kept.lock().unwrap().address.clone()
    }
    fn waiting(&self) -> bool {
        self.waits.lock().unwrap().is_some()
    }
    /// The change is in use: the server asks for it after its answer.
    async fn applied(&self) {
        for _ in 0..100 {
            if self.waiting() {
                // The server notes it right after that.
                return tokio::time::sleep(Duration::from_millis(100)).await;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("the machine was not asked");
    }
}

impl Machine for Net {
    fn restart(&self) -> Result<(), MachineError> {
        Ok(())
    }
    fn set_clock(&self, _: TimeMs) -> Result<(), MachineError> {
        Ok(())
    }
    fn network(&self) -> Result<Network, MachineError> {
        let waits = self.waits.lock().unwrap();
        Ok(Network {
            settings: match &*waits {
                Some((new, _)) => new.clone(),
                None => self.kept.lock().unwrap().clone(),
            },
            waits_until: waits.is_some().then_some(7),
        })
    }
    fn try_network(&self, new: &NetworkSettings) -> Result<(), MachineError> {
        if new.hostname.contains(' ') {
            return Err(MachineError::Refused);
        }
        if new.address.as_deref() == Some(TAKEN) {
            return Err(MachineError::Taken);
        }
        Ok(())
    }
    fn change_network(&self, new: &NetworkSettings) -> Result<String, MachineError> {
        if self.broken.load(SeqCst) {
            return Err(MachineError::Failed);
        }
        *self.waits.lock().unwrap() = Some((new.clone(), "change-1".to_owned()));
        Ok("change-1".to_owned())
    }
    fn confirm_network(&self, change: &str, local: IpAddr) -> Result<(), MachineError> {
        if self.old_way.load(SeqCst) {
            return Err(MachineError::Refused);
        }
        let mut waits = self.waits.lock().unwrap();
        let (new, _) = waits
            .take_if(|(_, id)| id == change)
            .ok_or(MachineError::Over)?;
        *self.kept.lock().unwrap() = new;
        self.came_to.lock().unwrap().push(local);
        Ok(())
    }
}

fn settings(address: &str) -> Value {
    json!({
        "interface": "eth0", "hostname": "vault", "dhcp": false, "address": address,
        "gateway": "192.0.2.1", "dns": ["192.0.2.2"], "search_domains": [], "ntp": [], "vlan": null,
    })
}

async fn server() -> (Server, Arc<Net>, Person) {
    let net = Net::new();
    let hook = net.clone();
    let s = Server::with_hooks(|_| {}, move |h| h.machine = Some(hook)).await;
    let owner = s.owner().await;
    owner.step_up(&s).await;
    (s, net, owner)
}

/// The owner asks for the address. Returns the token.
async fn ask(owner: &Person, address: &str) -> String {
    let r = owner.put(NETWORK, &settings(address)).await.is(200).json();
    assert_eq!(r["pending"]["settings"]["address"], address);
    r["confirm_token"].as_str().unwrap().to_owned()
}

/// NW1, NW3, NW11.
#[tokio::test(flavor = "multi_thread")]
async fn a_change_holds_after_the_confirmation_with_its_token() {
    let (s, net, owner) = server().await;
    let now = owner.get(NETWORK).await.is(200).json();
    assert_eq!(now["current"], settings("192.0.2.10/24"));
    assert_eq!(now["pending"], Value::Null);

    let token = ask(&owner, "192.0.2.20/24").await;
    // The answer came first: the old address still works for it.
    assert!(!net.waiting());
    let now = owner.get(NETWORK).await.is(200).json();
    assert_eq!(now["current"]["address"], "192.0.2.10/24");
    assert_eq!(now["pending"]["settings"]["address"], "192.0.2.20/24");
    let stranger = s.client();
    let right = json!({ "token": token });
    let r = stranger.post(CONFIRM, &right).await;
    r.fails(409, "conflict");

    net.applied().await;
    for wrong in ["", "x", &token[1..], &format!("{token}x")] {
        let r = stranger.post(CONFIRM, &json!({ "token": wrong })).await;
        r.fails(409, "conflict");
    }
    assert!(net.waiting());
    let now = owner.get(NETWORK).await.is(200).json();
    assert_eq!(now["current"]["address"], "192.0.2.10/24");
    assert_eq!(now["pending"]["confirm_before"], 7);

    // No session, no cookie: on the new address the browser has none.
    stranger.post(CONFIRM, &right).await.is(204);
    assert_eq!(net.address().as_deref(), Some("192.0.2.20/24"));
    let here: IpAddr = "127.0.0.1".parse().unwrap();
    assert_eq!(*net.came_to.lock().unwrap(), [here]);
    stranger.post(CONFIRM, &right).await.fails(409, "conflict");
    let now = owner.get(NETWORK).await.is(200).json();
    assert_eq!(now["current"]["address"], "192.0.2.20/24");
    assert_eq!(now["pending"], Value::Null);

    let asked = serde_json::to_string(&s.audit("settings.change")).unwrap();
    assert!(
        asked.contains("192.0.2.10/24") && asked.contains("192.0.2.20/24"),
        "{asked}"
    );
    let kept = s.audit("network.confirm");
    assert_eq!(kept.len(), 1);
    let kept = serde_json::to_string(&kept).unwrap();
    assert!(kept.contains("asked_by"), "{kept}");
    assert!(!asked.contains(&token) && !kept.contains(&token));
}

/// NW2, NW3, NW4, NW6.
#[tokio::test(flavor = "multi_thread")]
async fn without_a_confirmation_the_old_settings_are_back() {
    let (s, net, owner) = server().await;
    let first = ask(&owner, "192.0.2.20/24").await;
    let other = settings("192.0.2.30/24");
    owner.put(NETWORK, &other).await.fails(409, "conflict");
    net.applied().await;
    owner.put(NETWORK, &other).await.fails(409, "conflict");

    net.old_way.store(true, SeqCst);
    let right = json!({ "token": first });
    s.client()
        .post(CONFIRM, &right)
        .await
        .fails(409, "conflict");
    assert!(net.waiting());
    net.old_way.store(false, SeqCst);

    // The time is over.
    *net.waits.lock().unwrap() = None;
    s.client()
        .post(CONFIRM, &right)
        .await
        .fails(409, "conflict");
    let now = owner.get(NETWORK).await.is(200).json();
    assert_eq!(now["current"]["address"], "192.0.2.10/24");
    assert_eq!(now["pending"], Value::Null);

    // The token of the change before does not confirm the next one.
    let second = ask(&owner, "192.0.2.30/24").await;
    net.applied().await;
    s.client()
        .post(CONFIRM, &right)
        .await
        .fails(409, "conflict");
    assert!(net.waiting());
    s.client()
        .post(CONFIRM, &json!({ "token": second }))
        .await
        .is(204);
    assert_eq!(net.address().as_deref(), Some("192.0.2.30/24"));
}

/// NW13, NW14: the address stays, the gateway is wrong. Who is connected still reaches the vault, nobody else does.
#[tokio::test(flavor = "multi_thread")]
async fn a_connection_from_before_the_change_proves_nothing() {
    let (s, net, owner) = server().await;
    let mut new = settings("192.0.2.10/24");
    new["gateway"] = json!("192.0.2.77");
    let r = owner.put(NETWORK, &new).await.is(200).json();
    let right = json!({ "token": r["confirm_token"] });

    // One connection with a request on its way, and one that does nothing.
    let body = right.to_string();
    let (first, rest) = body.split_at(10);
    let mut old = s.client().tls(false).await.unwrap();
    let head = format!(
        "POST {CONFIRM} HTTP/1.1\r\nhost: localhost\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{first}",
        body.len()
    );
    old.write_all(head.as_bytes()).await.unwrap();
    let mut idle = s.client().connect2().await;
    idle.ready().await.unwrap();

    net.applied().await;
    old.write_all(rest.as_bytes()).await.unwrap();
    let mut answer = String::new();
    let _ = old.read_to_string(&mut answer).await;
    assert!(answer.starts_with("HTTP/1.1 409 "), "{answer}");
    assert!(answer.contains("older than the change"), "{answer}");
    assert!(net.waiting() && net.came_to.lock().unwrap().is_empty());
    let end = async {
        while idle.ready().await.is_ok() && !idle.is_closed() {
            tokio::time::sleep(Duration::from_millis(20)).await
        }
    };
    tokio::time::timeout(Duration::from_secs(5), end)
        .await
        .expect("an idle connection ends with the old network");

    s.client().post(CONFIRM, &right).await.is(204);
    assert!(!net.waiting());
}

/// NW15.
#[tokio::test(flavor = "multi_thread")]
async fn a_network_with_dhcp_is_left_to_the_console() {
    let (s, net, owner) = server().await;
    let mut new = settings("192.0.2.20/24");
    new["dhcp"] = json!(true);
    for address in [json!("192.0.2.20/24"), Value::Null] {
        new["address"] = address;
        new["gateway"] = Value::Null;
        let r = owner.put(NETWORK, &new).await;
        assert!(r.text().contains("console"), "{}", r.text());
        r.fails(400, "invalid");
    }
    // Also when the machine has DHCP already. A fixed address takes its place.
    net.kept.lock().unwrap().dhcp = true;
    new["dns"] = json!(["192.0.2.3"]);
    owner.put(NETWORK, &new).await.fails(400, "invalid");
    assert!(s.audit("settings.change").is_empty());
    let token = ask(&owner, "192.0.2.20/24").await;
    net.applied().await;
    let right = json!({ "token": token });
    s.client().post(CONFIRM, &right).await.is(204);
    assert_eq!(net.address().as_deref(), Some("192.0.2.20/24"));
}

/// NW6: a change that somebody made at the console.
#[tokio::test(flavor = "multi_thread")]
async fn a_change_of_the_console_is_shown_and_not_disturbed() {
    let (_s, net, owner) = server().await;
    let new = serde_json::from_value(settings("192.0.2.40/24")).unwrap();
    net.change_network(&new).unwrap();
    let now = owner.get(NETWORK).await.is(200).json();
    assert_eq!(now["pending"]["settings"]["address"], "192.0.2.40/24");
    let r = owner.put(NETWORK, &settings("192.0.2.30/24")).await;
    r.fails(409, "conflict");
    let r = owner.post(CONFIRM, &json!({ "token": "change-1" })).await;
    r.fails(409, "conflict");
    assert!(net.waiting());
}

/// NW7, NW10.
#[tokio::test(flavor = "multi_thread")]
async fn what_the_machine_would_not_take_changes_nothing() {
    let (s, net, owner) = server().await;
    owner
        .put(NETWORK, &settings(TAKEN))
        .await
        .fails(409, "conflict");
    let mut card = settings("192.0.2.20/24");
    card["interface"] = json!("eth1");
    owner.put(NETWORK, &card).await.fails(400, "invalid");
    let mut name = settings("192.0.2.20/24");
    name["hostname"] = json!("two words");
    owner.put(NETWORK, &name).await.fails(400, "invalid");
    let same = settings("192.0.2.10/24");
    owner.put(NETWORK, &same).await.fails(400, "invalid");
    assert!(s.audit("settings.change").is_empty());

    net.broken.store(true, SeqCst);
    let token = ask(&owner, "192.0.2.20/24").await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    let now = owner.get(NETWORK).await.is(200).json();
    assert_eq!(now["pending"], Value::Null);
    let r = s.client().post(CONFIRM, &json!({ "token": token })).await;
    r.fails(409, "conflict");
    assert_eq!(net.address().as_deref(), Some("192.0.2.10/24"));
}

/// NW5, NW8, NW9.
#[tokio::test(flavor = "multi_thread")]
async fn only_an_owner_with_a_fresh_factor_changes_the_network() {
    // This one has no helper.
    let w = World::new().await;
    let new = settings("192.0.2.20/24");
    w.owner.step_up(&w.s).await;
    w.owner.get(NETWORK).await.fails(409, "conflict");
    w.owner.put(NETWORK, &new).await.fails(409, "conflict");
    w.bob.get(NETWORK).await.fails(403, "forbidden");
    w.bob.put(NETWORK, &new).await.fails(403, "forbidden");

    let net = Net::new();
    let hook = net.clone();
    let w = World::hooked(move |h| h.machine = Some(hook)).await;
    let (s, owner) = (&w.s, &w.owner);
    s.client().get(NETWORK).await.fails(401, "unauthenticated");
    s.clock.advance(6 * 60_000);
    owner
        .put(NETWORK, &new)
        .await
        .fails(403, "step_up_required");
    owner.step_up(s).await;
    w.s.give_role(&s.person("eve").await, SystemRole::Owner);
    let on = json!({ "required": true });
    owner
        .put("/api/v1/settings/second-person", &on)
        .await
        .is(200);
    owner.put(NETWORK, &new).await.fails(409, "conflict");
    assert!(!net.waiting());
}
