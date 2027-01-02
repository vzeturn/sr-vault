//! Readiness over real TLS. The network is a stand-in that reaches nothing and writes down every address
//! the vault wanted to reach. Cases: docs/tests/sv-readiness.md, "In the server".
use crate::setting_up::TestMachine;
use crate::support::{Client, OWNER, PASSWORD, Server};
use serde_json::{Value, json};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use sv_core::{AuditEvent, Context, KvOp, SecretBytes};
use sv_readiness::checks::{ServiceHost, Wire};
use sv_readiness::{Check, Fault};
use sv_server::services::ServiceRow;
use sv_types::outside::OutsideSettings;
use sv_types::{
    Capability, CheckState, Outcome, PasswordWay, Readiness, ReadinessArea, ReadinessDraft,
    ReadinessOrigin, ReadinessRun, ReadinessRunState, RotationDriver, ServiceState, SubjectKind,
    SystemRole,
};
use tokio::net::{TcpStream, UdpSocket};

/// What the vault tried to reach, and whether names take long.
#[derive(Default)]
pub(crate) struct Reached(Mutex<Vec<String>>, AtomicBool);

impl Reached {
    fn note(&self, what: String) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(what);
    }
    fn all(&self) -> Vec<String> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

pub(crate) struct NoNetwork(pub(crate) Arc<Reached>);

fn refused<T>() -> io::Result<T> {
    Err(io::Error::from(io::ErrorKind::ConnectionRefused))
}

#[async_trait::async_trait]
impl Wire for NoNetwork {
    async fn tcp(&self, to: SocketAddr) -> io::Result<TcpStream> {
        self.0.note(format!("tcp {to}"));
        refused()
    }
    async fn udp(&self, to: SocketAddr) -> io::Result<UdpSocket> {
        self.0.note(format!("udp {to}"));
        refused()
    }
    async fn addresses(&self, name: &str) -> Result<Vec<IpAddr>, Fault> {
        self.0.note(format!("name {name}"));
        if self.0.1.load(Ordering::SeqCst) {
            tokio::time::sleep(std::time::Duration::from_secs(30)).await;
        }
        Ok(vec![IpAddr::from([192, 0, 2, 10])])
    }
    async fn services(&self, name: &str) -> Result<Vec<ServiceHost>, Fault> {
        self.0.note(format!("services {name}"));
        Ok(Vec::new())
    }
    async fn names(&self, address: IpAddr) -> Result<Vec<String>, Fault> {
        self.0.note(format!("names {address}"));
        Ok(Vec::new())
    }
    fn own_addresses(&self) -> io::Result<Vec<IpAddr>> {
        Ok(vec![IpAddr::from([192, 0, 2, 1])])
    }
}

async fn server() -> (Server, Arc<Reached>) {
    server_on(None).await
}

pub(crate) async fn server_on(machine: Option<Arc<TestMachine>>) -> (Server, Arc<Reached>) {
    let reached = Arc::new(Reached::default());
    let wire = Arc::new(NoNetwork(Arc::clone(&reached)));
    let s = Server::with_hooks(
        |_| {},
        move |h| {
            if let Some(m) = machine {
                h.machine = Some(m);
            }
            let wire: Arc<dyn Wire> = wire;
            h.wire = Some(Arc::new(move || Arc::clone(&wire)));
            h.directory = Some(Arc::new(crate::people::Directory));
        },
    )
    .await;
    (s, reached)
}

/// A server that is set up, its owner signed in, and the stand-in for the network.
pub(crate) async fn start() -> (Server, Client, Arc<Reached>) {
    let (s, reached) = server().await;
    let owner = s.owner().await.client;
    (s, owner, reached)
}

/// A directory in the settings, at made-up addresses.
pub(crate) fn directory(s: &Server, host: &str) {
    let app = s.app();
    let value = json!({ "mode": "always",
        "start_tls": false,
        "ca_pem": "",
        "group_base_dn": "", "urls": [format!("ldaps://{host}:636")],
        "base_dn": "dc=corp,dc=example", "bind_dn": "cn=reader,dc=corp,dc=example",
        "bind_password": "made up, never sent", "user_filter": "(uid={username})",
        "group_attribute": "memberOf" });
    let settings: sv_types::LdapSettings = serde_json::from_value(value).unwrap();
    let event = AuditEvent::new("settings.ldap", Outcome::Success);
    sv_server::settings::put(
        &app.vault,
        &Context::system("test"),
        "ldap",
        &settings,
        event,
    )
    .unwrap();
}

pub(crate) async fn run(c: &mut Client, body: Value) -> ReadinessRun {
    let mut run: ReadinessRun = c.post("/api/v1/readiness/run", &body).await.is(200).to();
    for _ in 0..600 {
        if run.state != ReadinessRunState::Running {
            return run;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        let path = format!("/api/v1/readiness/runs/{}", run.id);
        run = c.get(&path).await.is(200).to();
    }
    panic!("the run did not end");
}

pub(crate) async fn report(c: &mut Client) -> Readiness {
    c.get("/api/v1/readiness").await.is(200).to()
}

/// What the page sends: these checks (none: all) and every configured address that it showed.
pub(crate) async fn asking(c: &mut Client, checks: &[&str]) -> Value {
    let targets = report(c).await.entered;
    json!({ "checks": checks, "targets": targets })
}

#[tokio::test]
async fn before_a_run_nothing_of_the_surroundings_is_passed() {
    let (_s, mut c, reached) = start().await;
    let r = report(&mut c).await;
    assert!(!r.may_go_live);
    assert_eq!(r.run, None);
    // Only what the vault knows about itself may be passed without a run.
    let own = ["administrators", "break_glass", "key_shares"];
    for result in &r.results {
        assert!(
            result.state != CheckState::Ok || own.contains(&result.code.as_str()),
            "{} passed without a run",
            result.code
        );
    }
    for code in [
        "ldaps",
        "certificate",
        "ms_vault_direct",
        "log_target",
        "processor",
    ] {
        if let Some(found) = r.results.iter().find(|x| x.code == code) {
            assert_eq!(found.state, CheckState::NotTested, "{code}");
        }
    }
    assert!(r.results.iter().any(|x| x.state == CheckState::NotTested));
    assert!(!r.recommendations.is_empty());
    for card in &r.recommendations {
        assert!(
            !card.title.is_empty() && !card.reason.is_empty(),
            "{}",
            card.id
        );
    }
    assert_eq!(
        reached.all(),
        Vec::<String>::new(),
        "a look must not reach out"
    );
}

#[tokio::test]
async fn a_request_allows_a_configured_target_and_never_adds_one() {
    let (s, mut c, reached) = start().await;
    directory(&s, "dc1.corp.example");

    // Targets that are not configured: nothing is asked, the directory stays not checked.
    let body = json!({ "checks": [],
        "targets": ["other.example:636", "10.0.0.1:22", "login.microsoftonline.com:443"] });
    let first = run(&mut c, body).await;
    assert_eq!(first.state, ReadinessRunState::Finished);
    let asked = reached.all().join("\n");
    for never in [
        "other.example",
        "10.0.0.1",
        "microsoftonline",
        "dc1.corp.example",
    ] {
        assert!(!asked.contains(never), "{never} was asked: {asked}");
    }
    let r = report(&mut c).await;
    assert!(
        r.results
            .iter()
            .filter(|x| x.area == ReadinessArea::Directory)
            .all(|x| x.state != CheckState::Ok)
    );

    // All that is configured, and no more. Microsoft is not configured: it is not asked.
    let body = asking(&mut c, &[]).await;
    run(&mut c, body).await;
    let asked = reached.all().join("\n");
    assert!(asked.contains("name dc1.corp.example"), "{asked}");
    assert!(asked.contains("tcp 192.0.2.10:636"), "{asked}");
    assert!(!asked.contains("microsoftonline"), "{asked}");
    let r = report(&mut c).await;
    assert_eq!(r.run, None, "no run is under way");
    let ldaps = r
        .results
        .iter()
        .find(|x| x.code == "ldaps")
        .expect("an ldaps result");
    assert_eq!(ldaps.state, CheckState::Failed);
    assert!(!ldaps.message.is_empty());
    assert!(ldaps.repair.as_deref().is_some_and(|r| !r.is_empty()));
    // The certificate of the vault is checked without a target from the request.
    assert!(
        r.results
            .iter()
            .any(|x| x.area == ReadinessArea::Certificate && x.state != CheckState::NotTested)
    );

    // The password of the directory account is in no answer and in no stored result.
    let shown = c.get("/api/v1/readiness").await.is(200).text();
    assert!(!shown.contains("made up, never sent"));
    let stored = s.app().vault.kv_get("readiness", "last").unwrap();
    let stored = stored.expect("a stored result");
    let stored = String::from_utf8_lossy(stored.value.expose()).into_owned();
    assert!(stored.contains("ldaps") && !stored.contains("made up, never sent"));
}

#[tokio::test]
async fn a_changed_setting_drops_its_old_result_and_a_restart_keeps_the_last() {
    let (s, _) = server().await;
    let code = s.setup_code();
    let shares = s.set_up().await;
    let mut c = s.enrol("local", OWNER, PASSWORD, &code).await.client;
    directory(&s, "dc1.corp.example");
    let body = asking(&mut c, &[]).await;
    run(&mut c, body).await;

    let s = s.again().await;
    s.shares("/api/v1/unseal", &shares[..3]).await;
    let ldaps = |s: &Server| {
        let known = sv_server::readiness::known(s.app()).unwrap();
        known.into_iter().find(|o| o.check == Check::Ldaps)
    };
    assert!(ldaps(&s).is_some(), "kept over the restart");

    directory(&s, "dc2.corp.example");
    assert!(ldaps(&s).is_none(), "another setting, another result");
}

#[tokio::test]
async fn one_run_at_a_time_and_an_unfinished_run_passes_nothing() {
    let (s, mut c, reached) = start().await;
    directory(&s, "dc1.corp.example");
    reached.1.store(true, Ordering::SeqCst);
    let body = asking(&mut c, &[]).await;
    let first: ReadinessRun = c.post("/api/v1/readiness/run", &body).await.is(200).to();
    assert_eq!(first.state, ReadinessRunState::Running);
    c.post("/api/v1/readiness/run", &body).await.is(409);
    let r = report(&mut c).await;
    assert!(
        r.results
            .iter()
            .filter(|x| x.area == ReadinessArea::Directory)
            .all(|x| x.state != CheckState::Ok && x.state != CheckState::Failed)
    );
    assert!(!r.may_go_live);

    let unknown = "/api/v1/readiness/runs/00000000-0000-0000-0000-000000000000";
    c.get(unknown).await.is(404);
    c.post("/api/v1/readiness/run", &json!({ "checks": ["nonsense"] }))
        .await
        .is(400);
}

#[tokio::test]
async fn apply_gives_no_right_that_the_settings_route_does_not_give() {
    let (s, boss, _) = start().await;
    let admin = s.person("admin").await;
    s.give_role(&admin, SystemRole::Admin);
    let admin = admin.client;

    // What a browser saw: Microsoft answers there. The vault has no way of its own to Microsoft.
    let seen = json!({ "results": [{ "code": "ms_sign_in_page", "state": "ok" }] });
    let after: Readiness = admin
        .post("/api/v1/readiness/browser", &seen)
        .await
        .is(200)
        .to();
    let page = after
        .results
        .iter()
        .find(|x| x.code == "ms_sign_in_page")
        .expect("kept");
    assert_eq!(page.origin, ReadinessOrigin::Browser);
    assert!(page.reported_by.is_some());
    assert!(!after.may_go_live, "a browser cannot pass a blocking item");
    let card = after
        .recommendations
        .iter()
        .find(|x| x.id == "keys_by_administrators")
        .expect("proposed");
    assert!(card.can_apply);

    let body = json!({ "recommendation": "keys_by_administrators" });
    // An administrator may turn this switch in the settings route too, so here as well.
    admin.post("/api/v1/readiness/apply", &body).await.is(200);
    let before = boss.get("/api/v1/settings/microsoft").await.is(200).text();
    let draft: ReadinessDraft = boss
        .post("/api/v1/readiness/apply", &body)
        .await
        .is(200)
        .to();
    assert_eq!(draft.path, "/settings/microsoft");
    assert_eq!(
        draft.fields.get("fetch_keys").map(String::as_str),
        Some("false")
    );
    let now = boss.get("/api/v1/settings/microsoft").await.is(200).text();
    assert_eq!(now, before, "apply saves nothing");

    // Not proposed, without a setting, unknown.
    for id in ["keys_by_vault", "microsoft_test_first", "nonsense"] {
        boss.post("/api/v1/readiness/apply", &json!({ "recommendation": id }))
            .await
            .is(400);
    }
    // A browser speaks only for the checks a browser can make.
    let vault_only = json!({ "results": [{ "code": "ldaps", "state": "ok" }] });
    admin
        .post("/api/v1/readiness/browser", &vault_only)
        .await
        .is(400);
}

#[tokio::test]
async fn only_administrators_run_and_apply() {
    let (s, _, reached) = start().await;
    let auditor = s.person("auditor").await;
    s.give_role(&auditor, SystemRole::Auditor);
    let mut auditor = auditor.client;
    let mut user = s.person("bob").await.client;
    auditor.get("/api/v1/readiness").await.is(200);
    user.get("/api/v1/readiness").await.is(403);
    for c in [&mut auditor, &mut user] {
        c.post("/api/v1/readiness/run", &json!({ "checks": [] }))
            .await
            .is(403);
        let body = json!({ "recommendation": "keys_by_administrators" });
        c.post("/api/v1/readiness/apply", &body).await.is(403);
        c.post("/api/v1/readiness/browser", &json!({ "results": [] }))
            .await
            .is(403);
    }
    s.client().get("/api/v1/readiness").await.is(401);
    assert_eq!(reached.all(), Vec::<String>::new());
}

/// What the report says about one check.
pub(crate) async fn state_of(c: &mut Client, code: &str) -> Option<CheckState> {
    let r = report(c).await;
    r.results.iter().find(|x| x.code == code).map(|x| x.state)
}

fn store<T: serde::Serialize>(s: &Server, collection: &str, key: &str, value: &T) {
    let op = KvOp::Put {
        collection: collection.into(),
        key: key.into(),
        value: SecretBytes::new(serde_json::to_vec(value).unwrap()),
        expires_at: None,
        expected: None,
    };
    let vault = &s.app().vault;
    vault
        .kv_write(&Context::system("test"), vec![op], Vec::new())
        .unwrap();
}

fn setting<T: serde::Serialize>(s: &Server, key: &str, value: &T) {
    let event = AuditEvent::new("settings.test", Outcome::Success);
    sv_server::settings::put(&s.app().vault, &Context::system("test"), key, value, event).unwrap();
}

#[tokio::test]
async fn the_way_out_is_open_for_the_check_only() {
    let machine = Arc::new(TestMachine::default());
    let (s, reached) = server_on(Some(Arc::clone(&machine))).await;
    let mut c = s.owner().await.client;
    directory(&s, "dc1.corp.example");
    let at: SocketAddr = "192.0.2.10:636".parse().unwrap();
    let body = asking(&mut c, &["ldaps"]).await;
    run(&mut c, body).await;
    let ways = machine.ways.lock().unwrap().clone();
    assert!(ways.iter().any(|w| w.contains(&at)), "never opened");
    assert!(!ways.last().unwrap().contains(&at), "left open");

    // A way that nobody closes ends by itself: the next turn of anybody drops it.
    let short = std::time::Duration::from_millis(50);
    let app = Arc::clone(s.app());
    let opened = tokio::task::spawn_blocking(move || {
        sv_server::outbound::for_check(&app, uuid::Uuid::from_u128(1), at, short)
    });
    assert!(opened.await.unwrap());
    assert!(machine.ways.lock().unwrap().last().unwrap().contains(&at));
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    let app = Arc::clone(s.app());
    tokio::task::spawn_blocking(move || {
        sv_server::outbound::after_check(&app, uuid::Uuid::from_u128(2));
    })
    .await
    .unwrap();
    assert!(!machine.ways.lock().unwrap().last().unwrap().contains(&at));

    // The machine does not open the way: nothing is contacted and nothing is passed.
    machine.broken.store(true, Ordering::SeqCst);
    let before = reached.all().len();
    let body = asking(&mut c, &["ldaps"]).await;
    run(&mut c, body).await;
    let asked = reached.all().split_off(before).join("\n");
    assert!(!asked.contains("tcp "), "{asked}");
    assert_ne!(state_of(&mut c, "ldaps").await, Some(CheckState::Ok));
}

#[tokio::test]
async fn copies_outside_count_as_the_server_knows_them() {
    let (s, mut c, _) = start().await;
    let not_tested = Some(CheckState::NotTested);
    assert_eq!(state_of(&mut c, "backup_write").await, not_tested);
    let target = OutsideSettings {
        enabled: true,
        host: "backup.corp.example".into(),
        port: 22,
        user: "copies".into(),
        ..OutsideSettings::default()
    };
    setting(&s, "outside", &target);
    setting(
        &s,
        "outside_secret",
        &json!({ "password": "made up outside password" }),
    );
    assert_eq!(state_of(&mut c, "backup_write").await, not_tested);

    let copy = |at: i64| json!({ "copies": [{ "id": "c1", "at": at, "checked": true }] });
    setting(&s, "outside_state", &copy(s.now()));
    assert_eq!(state_of(&mut c, "backup_write").await, Some(CheckState::Ok));
    assert_eq!(
        state_of(&mut c, "backup_target").await,
        Some(CheckState::Ok)
    );

    setting(&s, "outside_state", &copy(s.now() - 4 * 86_400_000));
    assert_eq!(state_of(&mut c, "backup_write").await, not_tested);

    let failed = json!({ "failures": 1, "last_error": "text of another server" });
    setting(&s, "outside_state", &failed);
    let failed = Some(CheckState::Failed);
    assert_eq!(state_of(&mut c, "backup_write").await, failed);

    // Neither the password nor what the other server said is in the answer.
    let shown = c.get("/api/v1/readiness").await.is(200).text();
    assert!(!shown.contains("made up outside password"));
    assert!(!shown.contains("text of another server"));
}

#[tokio::test]
async fn the_restore_drill_counts() {
    let (s, mut c, _) = start().await;
    let warning = Some(CheckState::Warning);
    assert_eq!(state_of(&mut c, "restore_test").await, warning);
    let record = |time: i64, ok: bool| {
        json!({ "time": time, "who": "test", "backup_id": "b", "backup_time": time, "ok": ok,
            "why": "text of a failure", "secrets": 0, "versions": 0, "grants": 0, "accounts": 0,
            "audit_records": 0, "duration_ms": 1 })
    };
    store(&s, "controls", "drills", &json!([record(s.now(), true)]));
    assert_eq!(state_of(&mut c, "restore_test").await, Some(CheckState::Ok));
    let old = s.now() - 400 * 86_400_000;
    store(&s, "controls", "drills", &json!([record(old, true)]));
    assert_eq!(state_of(&mut c, "restore_test").await, warning);
    let both = json!([record(s.now(), false), record(old, true)]);
    store(&s, "controls", "drills", &both);
    assert_eq!(
        state_of(&mut c, "restore_test").await,
        Some(CheckState::Failed)
    );
}

#[tokio::test]
async fn rotation_services_count_by_what_they_proved() {
    let (s, mut c, _) = start().await;
    assert_eq!(
        state_of(&mut c, "services").await,
        Some(CheckState::NotNeeded)
    );
    let mut row = ServiceRow {
        id: "s1".into(),
        name: "made up".into(),
        driver: RotationDriver::Postgres,
        version: String::new(),
        way: PasswordWay::Own,
        admin_secret: "none".into(),
        trial_secret: "none".into(),
        instances: Vec::new(),
        options: Default::default(),
        state: ServiceState::Draft,
        state_since: 0,
        state_reason: None,
        trust: Vec::new(),
        checked_for: None,
        ready_for: None,
        epoch: 0,
        last_check: None,
        last_trial: None,
        open_trial: None,
    };
    let warning = Some(CheckState::Warning);
    // A draft is work in hand: only a service that needs a check warns.
    store(&s, "service", "s1", &row);
    assert_eq!(state_of(&mut c, "services").await, Some(CheckState::Ok));

    row.state = ServiceState::Ready;
    row.ready_for = Some(row.settings());
    store(&s, "service", "s1", &row);
    assert_eq!(state_of(&mut c, "services").await, Some(CheckState::Ok));

    // The word "ready" with settings that changed after the trial.
    row.version = "another".into();
    row.way = PasswordWay::RotationAccount;
    store(&s, "service", "s1", &row);
    assert_eq!(state_of(&mut c, "services").await, warning);
}

#[tokio::test]
async fn a_second_person_who_may_decide_counts() {
    let (s, mut c, _) = start().await;
    let warning = Some(CheckState::Warning);
    assert_eq!(state_of(&mut c, "approvers").await, warning);
    let machine = (SubjectKind::Machine, "made-up-machine");
    s.put_grant(machine, "/", &[Capability::Manage], None);
    assert_eq!(state_of(&mut c, "approvers").await, warning);
    let bob = s.person("bob").await;
    s.give(&bob, "/", &[Capability::Manage]);
    assert_eq!(state_of(&mut c, "approvers").await, Some(CheckState::Ok));
}

async fn ended(current: Option<Arc<sv_server::readiness::Current>>) {
    let current = current.expect("due");
    for _ in 0..600 {
        if current.end.get().is_some() {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    panic!("the run did not end");
}

#[tokio::test]
async fn the_background_run_takes_the_configured_targets_in_turn() {
    let (s, _, reached) = start().await;
    directory(&s, "dc1.corp.example");
    let app = s.app();
    // On a blocking thread, as the real background task does it.
    let due = || {
        let app = Arc::clone(app);
        async move {
            tokio::task::spawn_blocking(move || {
                sv_server::readiness::background_run(&app).ok().flatten()
            })
            .await
            .unwrap()
        }
    };
    let records = || s.audit(sv_server::readiness::RUN).len();
    ended(due().await).await;
    assert!(reached.all().iter().any(|a| a == "name dc1.corp.example"));
    assert!(due().await.is_none(), "too soon");
    assert_eq!(records(), 1);

    s.clock.advance(21 * 60_000);
    ended(due().await).await;
    assert_eq!(records(), 1, "the same addresses on the same day");

    directory(&s, "dc2.corp.example");
    s.clock.advance(21 * 60_000);
    ended(due().await).await;
    assert_eq!(records(), 2, "another address is recorded");

    s.clock.advance(24 * 3_600_000);
    ended(due().await).await;
    assert_eq!(records(), 3, "once a day");
}

/// D2: the vault asks Microsoft only when a person allowed the address in this run.
#[tokio::test]
async fn the_vault_never_asks_microsoft_by_itself() {
    const SIGN_IN_HOST: &str = "login.microsoftonline.com:443";
    let (s, mut c, reached) = start().await;
    setting(
        &s,
        "microsoft",
        &json!({ "enabled": false, "label": "", "tenant_id": "11111111-2222-4333-8444-555555555555",
            "client_id": "66666666-7777-4888-9999-000000000000", "redirect_uri": "", "fetch_keys": false }),
    );
    let asked = |r: &Reached| {
        let all = r.all();
        all.iter().filter(|a| a.contains("microsoft")).count()
    };
    assert_eq!(report(&mut c).await.entered, [SIGN_IN_HOST]);
    let body = asking(&mut c, &[]).await;
    run(&mut c, body).await;
    let by_a_person = asked(&reached);
    assert!(by_a_person > 0, "a person allowed it");

    for _ in 0..3 {
        s.clock.advance(25 * 3_600_000);
        let app = Arc::clone(s.app());
        let run = tokio::task::spawn_blocking(move || {
            sv_server::readiness::background_run(&app).ok().flatten()
        });
        ended(run.await.unwrap()).await;
    }
    assert_eq!(asked(&reached), by_a_person, "{:?}", reached.all());
}

#[tokio::test]
async fn damaged_stored_results_count_as_nothing_checked() {
    let (s, mut c, _) = start().await;
    directory(&s, "dc1.corp.example");
    let body = asking(&mut c, &[]).await;
    run(&mut c, body).await;
    assert_eq!(state_of(&mut c, "ldaps").await, Some(CheckState::Failed));
    store(&s, "readiness", "last", &"not a list of results");
    assert!(
        sv_server::readiness::known(s.app())
            .is_ok_and(|k| { k.iter().all(|o| o.check != Check::Ldaps) })
    );
}
