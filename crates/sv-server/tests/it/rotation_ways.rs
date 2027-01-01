//! The firewall of the appliance and the services for rotation (OUT7..OUT10 in docs/tests/sv-server.md).
//! No server is reached: the addresses are those of documentation.
use crate::rotation::login;
use crate::setting_up::TestMachine;
use crate::support::Server;
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::sync::Arc;
use sv_core::Context;
use sv_server::services::{SERVICE, put};
use sv_types::Capability;

fn at(text: &str) -> SocketAddr {
    text.parse().unwrap()
}
fn open(machine: &TestMachine, to: &str) -> bool {
    let ways = machine.ways.lock().unwrap();
    ways.last().is_some_and(|w| w.contains(&at(to)))
}

// OUT7, OUT8, OUT9, OUT10
#[tokio::test(flavor = "multi_thread")]
async fn the_firewall_opens_for_exactly_the_servers_of_the_services() {
    let machine = Arc::new(TestMachine::default());
    let hook = machine.clone();
    let s = Server::with_hooks(|_| {}, move |h| h.machine = Some(hook)).await;
    let owner = s.owner().await;
    s.give(&owner, "sql", &[Capability::List, Capability::Reveal]);
    let (admin, trial) = (
        login(&s, "sql/a", "made_up_a"),
        login(&s, "sql/t", "made_up_t"),
    );
    owner.step_up(&s).await;
    let input = |instances: Value, revision: &Value| {
        json!({"name": "made-up", "driver": "mssql", "version": "2022",
            "way": "rotation_account", "instances": instances, "options": {},
            "admin_secret": admin, "trial_secret": trial, "revision": revision})
    };
    let one = |host: &str, port: u16| json!({"host": host, "port": port, "named_instance": null});
    let (first, second) = ("192.0.2.20:1433", "[2001:db8::20]:1444");

    // OUT9: what is refused opens nothing.
    let refused = input(json!([one("127.0.0.1", 1433)]), &json!(0));
    owner.post("/api/v1/services", &refused).await.is(400);
    assert!(!open(&machine, "127.0.0.1:1433") && !open(&machine, first));

    // OUT7: every instance, at once, and no other port.
    let both = json!([one("192.0.2.20", 1433), one("[2001:db8::20]", 1444)]);
    let made = owner
        .post("/api/v1/services", &input(both, &json!(0)))
        .await;
    let made = made.is(200).json();
    assert!(
        open(&machine, first),
        "the server of the service is shut out"
    );
    assert!(open(&machine, second), "the second instance is shut out");
    assert_eq!(machine.ways.lock().unwrap().last().unwrap().len(), 2);

    // OUT8: another address takes the place of the old one; a deleted service leaves nothing open.
    let path = format!("/api/v1/services/{}", made["id"].as_str().unwrap());
    let moved = input(json!([one("192.0.2.21", 1433)]), &made["revision"]);
    owner.put(&path, &moved).await.is(200);
    assert!(open(&machine, "192.0.2.21:1433"));
    assert!(!open(&machine, first) && !open(&machine, second));

    // CC3: the change of the service is kept and can be put back, also the servers it opens.
    let kept = owner.get("/api/v1/config-changes").await.is(200).json();
    let newest = &kept["items"][0];
    let id = made["id"].as_str().unwrap();
    assert_eq!(newest["what"], format!("service:{id}"));
    let back = format!(
        "/api/v1/config-changes/{}/restore",
        newest["id"].as_str().unwrap()
    );
    owner.post(&back, &json!({})).await.is(200);
    assert!(open(&machine, first) && open(&machine, second));
    assert!(!open(&machine, "192.0.2.21:1433"));
    owner.put(&path, &moved).await.is(409);
    let now = owner.get(&path).await.is(200).json();
    let moved = input(json!([one("192.0.2.21", 1433)]), &now["revision"]);
    owner.put(&path, &moved).await.is(200);
    owner.delete(&path).await.is(204);
    assert!(!open(&machine, "192.0.2.21:1433"));

    // OUT10: a row of a newer version is still let out, a damaged one shuts out only itself.
    let newer = json!({"driver": "not known here", "instances": [one("192.0.2.22", 1433)]});
    let rows = [("newer", newer), ("damaged", json!({"instances": 7}))];
    let ops = rows.map(|(id, row)| put(SERVICE, id, &row, None).unwrap());
    let vault = &s.app().vault;
    vault
        .kv_write(&Context::system("test"), ops.into(), vec![])
        .unwrap();
    tokio::task::block_in_place(|| sv_server::outbound::refresh(s.app()));
    assert!(open(&machine, "192.0.2.22:1433"));
}
