//! What the review of the environment check found, one test each. Cases S18 to S30 in docs/tests/sv-readiness.md.
use crate::readiness::{
    NoNetwork, Reached, asking, directory, report, run, server_on, start, state_of,
};
use crate::setting_up::TestMachine;
use crate::support::Server;
use serde_json::json;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use sv_core::{AuditEvent, Context, KvOp, SecretBytes};
use sv_readiness::Fault;
use sv_readiness::checks::Wire;
use sv_types::{Capability, CheckState, LdapSettings, Outcome, SubjectKind, SystemRole};

fn put(s: &Server, key: &str, value: &serde_json::Value) {
    let event = AuditEvent::new("settings.test", Outcome::Success);
    let ctx = Context::system("test");
    sv_server::settings::put(&s.app().vault, &ctx, key, value, event).unwrap();
}

#[tokio::test]
async fn an_account_that_cannot_act_counts_for_nothing() {
    let (s, _, _) = start().await;
    let boss = s.person("boss").await;
    s.give_role(&boss, SystemRole::Owner);
    let mut c = boss.client;
    let auth = s.app().auth().unwrap();
    let password = sv_auth::Secret::new("made up, long enough 7!".to_owned());
    let carol = auth.local.create("carol", password).await.unwrap();
    let id = format!("local:{}", carol.id);
    s.put_grant((SubjectKind::User, &id), "/", &[Capability::Manage], None);
    assert_eq!(state_of(&mut c, "approvers").await, Some(CheckState::Ok));
    assert_eq!(state_of(&mut c, "break_glass").await, Some(CheckState::Ok));

    // The only local account with a second factor loses its role: it is no way back any more.
    let ctx = Context::system("test");
    let grants = s.app().vault.list_grants(&ctx).unwrap();
    let first = grants
        .iter()
        .find(|g| g.system_role.is_some() && g.subject.starts_with("local:"))
        .unwrap();
    s.app().vault.delete_grant(&ctx, &first.id).unwrap();
    assert_eq!(
        state_of(&mut c, "break_glass").await,
        Some(CheckState::Failed)
    );

    // A disabled account decides nothing.
    let body = json!({ "username": carol.username, "display": "", "roles": [],
        "password": null, "enabled": false });
    assert_eq!(state_of(&mut c, "approvers").await, Some(CheckState::Ok));
    let mut boss = crate::people::Person {
        client: c,
        id: boss.id,
        totp: boss.totp,
    };
    boss.step_up(&s).await;
    let path = format!("/api/v1/local-accounts/{}", carol.id);
    boss.put(&path, &body).await.is(200);
    let after = state_of(&mut boss.client, "approvers").await;
    assert_eq!(
        after,
        Some(CheckState::Warning),
        "a disabled account counted"
    );
}

#[tokio::test]
async fn a_microsoft_proof_counts_only_while_it_is_on_and_for_a_day() {
    let (s, mut c, _) = start().await;
    let settings = |enabled: bool| {
        json!({ "enabled": enabled, "label": "Microsoft",
            "tenant_id": "11111111-1111-1111-1111-111111111111",
            "client_id": "22222222-2222-2222-2222-222222222222",
            "redirect_uri": "https://vault.example.test/signin/microsoft", "fetch_keys": false })
    };
    let proof = |at: i64| json!({ "of": settings(false), "at": at });
    put(&s, "microsoft-test", &proof(s.now()));
    put(&s, "microsoft", &settings(false));
    let off = state_of(&mut c, "ms_test_sign_in").await;
    assert_ne!(off, Some(CheckState::Ok), "switched off");
    put(&s, "microsoft", &settings(true));
    let on = state_of(&mut c, "ms_test_sign_in").await;
    assert_eq!(on, Some(CheckState::Ok));
    put(&s, "microsoft-test", &proof(s.now() - 25 * 3_600_000));
    let old = state_of(&mut c, "ms_test_sign_in").await;
    assert_ne!(old, Some(CheckState::Ok), "older than a day");
}

#[tokio::test]
async fn the_directory_test_proves_the_service_account_for_the_tested_settings() {
    let (s, mut c, _) = start().await;
    let time = |r: &sv_types::Readiness| {
        r.results
            .iter()
            .find(|x| x.code == "time_server")
            .map(|x| (x.state, x.blocking))
    };
    // Nothing to compare the clock with: an open point that does not block.
    let none = time(&report(&mut c).await);
    assert_eq!(none, Some((CheckState::NotTested, false)));

    directory(&s, "dc1.corp.example");
    let not_run = time(&report(&mut c).await);
    assert!(not_run.is_some_and(|t| t.1), "{not_run:?}");
    assert_ne!(
        state_of(&mut c, "service_account").await,
        Some(CheckState::Ok)
    );

    let saved: LdapSettings = sv_server::settings::readable(&s.app().vault, "ldap")
        .ok()
        .flatten()
        .unwrap();
    let tell = |fault| {
        let ctx = Context::system("test");
        sv_server::readiness::directory_tested(s.app(), &ctx, &saved, fault)
            .ok()
            .unwrap();
    };
    tell(None);
    assert_eq!(
        state_of(&mut c, "service_account").await,
        Some(CheckState::Ok)
    );
    tell(Some(Fault::SignInRefused));
    assert_eq!(
        state_of(&mut c, "service_account").await,
        Some(CheckState::Failed)
    );
    directory(&s, "dc2.corp.example");
    assert_ne!(
        state_of(&mut c, "service_account").await,
        Some(CheckState::Failed),
        "a result of other settings"
    );
}

#[tokio::test]
async fn a_run_takes_as_many_directory_servers_as_the_settings_hold() {
    let (s, mut c, _) = start().await;
    directory(&s, "dc0.corp.example");
    let mut saved: serde_json::Value = sv_server::settings::readable(&s.app().vault, "ldap")
        .ok()
        .flatten()
        .unwrap();
    let urls: Vec<String> = (0..sv_readiness::MAX_DIRECTORY_SERVERS)
        .map(|n| format!("ldaps://dc{n}.corp.example:636"))
        .collect();
    saved["urls"] = json!(urls);
    put(&s, "ldap", &saved);
    let body = asking(&mut c, &["ldaps"]).await;
    run(&mut c, body).await;
}

#[tokio::test]
async fn every_run_takes_the_network_of_now() {
    let built = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&built);
    let wire: Arc<dyn Wire> = Arc::new(NoNetwork(Arc::new(Reached::default())));
    let s = Server::with_hooks(
        |_| {},
        move |h| {
            h.wire = Some(Arc::new(move || {
                count.fetch_add(1, Ordering::SeqCst);
                Arc::clone(&wire)
            }));
        },
    )
    .await;
    let mut c = s.owner().await.client;
    let body = asking(&mut c, &["memory"]).await;
    run(&mut c, body.clone()).await;
    let first = built.load(Ordering::SeqCst);
    run(&mut c, body).await;
    assert!(built.load(Ordering::SeqCst) > first, "the old one was kept");
}

#[tokio::test]
async fn a_check_opens_without_asking_names_and_one_bad_address_fails_alone() {
    let machine = Arc::new(TestMachine::default());
    let (s, _) = server_on(Some(Arc::clone(&machine))).await;
    let _c = s.owner().await.client;
    // Saved without a turn of its own: the name is not known yet.
    directory(&s, "10.1.2.3");
    let saved: SocketAddr = "10.1.2.3:636".parse().unwrap();
    let bad: SocketAddr = "127.0.0.1:636".parse().unwrap();
    let good: SocketAddr = "192.0.2.10:636".parse().unwrap();
    let lasts = Duration::from_secs(30);
    let app = Arc::clone(s.app());
    let (first, second) = tokio::task::spawn_blocking(move || {
        let check =
            |n, at| sv_server::outbound::for_check(&app, uuid::Uuid::from_u128(n), at, lasts);
        (check(1, bad), check(2, good))
    })
    .await
    .unwrap();
    assert!(!first, "a loopback address was opened");
    assert!(second, "the bad address of one check failed another");
    let last = machine.ways.lock().unwrap().last().cloned().unwrap();
    assert!(last.contains(&good));
    assert!(!last.contains(&saved), "a name was looked up in the turn");
}

#[tokio::test]
async fn sealing_and_starting_close_the_ways_of_checks() {
    let machine = Arc::new(TestMachine::default());
    let (s, _) = server_on(Some(Arc::clone(&machine))).await;
    // The start sends the list, also before there is anything to open.
    for _ in 0..200 {
        if !machine.ways.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(!machine.ways.lock().unwrap().is_empty(), "nothing at start");
    let c = s.owner().await.client;
    let at: SocketAddr = "192.0.2.10:636".parse().unwrap();
    let app = Arc::clone(s.app());
    let open = tokio::task::spawn_blocking(move || {
        let id = uuid::Uuid::from_u128(1);
        sv_server::outbound::for_check(&app, id, at, Duration::from_secs(30))
    });
    assert!(open.await.unwrap());
    c.post("/api/v1/seal", &json!({})).await.is(200);
    assert!(closed(&machine, at).await, "left open by sealing");
}

/// Whether the last list of the machine is soon without this address.
async fn closed(machine: &TestMachine, at: SocketAddr) -> bool {
    for _ in 0..800 {
        if !machine.ways.lock().unwrap().last().unwrap().contains(&at) {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    false
}

/// A machine that is busy or silent does not keep the keys in memory: the way of the check closes when it answers again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_machine_that_hangs_or_fails_does_not_hold_up_sealing() {
    let machine = Arc::new(TestMachine::default());
    let (s, _) = server_on(Some(Arc::clone(&machine))).await;
    let c = s.owner().await.client;
    let at: SocketAddr = "192.0.2.10:636".parse().unwrap();
    let app = Arc::clone(s.app());
    let open = tokio::task::spawn_blocking(move || {
        let id = uuid::Uuid::from_u128(1);
        sv_server::outbound::for_check(&app, id, at, Duration::from_secs(300))
    });
    assert!(open.await.unwrap());
    machine.hangs.store(true, Ordering::SeqCst);
    let app = Arc::clone(s.app());
    let turn = tokio::task::spawn_blocking(move || sv_server::outbound::refresh(&app));
    tokio::time::sleep(Duration::from_millis(200)).await;
    let asked = std::time::Instant::now();
    let nothing = json!({});
    let seal = c.post("/api/v1/seal", &nothing);
    let answer = tokio::time::timeout(Duration::from_secs(8), seal).await;
    let sealed = s.app().vault.status().sealed;
    machine.broken.store(true, Ordering::SeqCst);
    machine.hangs.store(false, Ordering::SeqCst);
    answer.expect("sealing waited for the machine").is(200);
    assert!(sealed, "after {:?}", asked.elapsed());
    turn.await.unwrap();
    let has = || machine.ways.lock().unwrap().last().unwrap().contains(&at);
    assert!(has(), "the machine refused every list since");
    machine.broken.store(false, Ordering::SeqCst);
    assert!(closed(&machine, at).await, "nobody asked again");
}

/// An open vault whose settings cannot be read leaves the ways as they are; only a sealed one closes all.
#[tokio::test(flavor = "multi_thread")]
async fn a_start_with_damaged_settings_closes_no_saved_way() {
    let machine = Arc::new(TestMachine::default());
    let (s, _) = server_on(Some(Arc::clone(&machine))).await;
    let c = s.owner().await.client;
    let op = KvOp::Put {
        collection: "service".into(),
        key: "x".into(),
        value: SecretBytes::new(b"not json".to_vec()),
        expires_at: None,
        expected: None,
    };
    let event = AuditEvent::new("test", Outcome::Success);
    let ctx = Context::system("test");
    s.app().vault.kv_write(&ctx, vec![op], vec![event]).unwrap();
    let count = || machine.ways.lock().unwrap().len();
    let start = async || {
        let app = Arc::clone(s.app());
        let started = tokio::task::spawn_blocking(move || sv_server::outbound::at_start(&app));
        started.await.unwrap();
    };
    let before = count();
    start().await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(count(), before, "a list was sent");
    c.post("/api/v1/seal", &json!({})).await.is(200);
    start().await;
    for _ in 0..200 {
        if count() > before {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(machine.ways.lock().unwrap().last().unwrap().is_empty());
}
