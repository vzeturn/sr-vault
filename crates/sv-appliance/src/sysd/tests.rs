use super::host::{Paths, boot_ms};
use super::*;
use crate::cmd::testing::Recorder;
use crate::config::tests::sample;
use crate::proto::{DataState, UpdateSource, UpdateState};
use crate::secret::{SecretText, code, password};
use crate::store::write_json;

#[path = "tests/outbound.rs"]
mod outbound;

const LINKS: &str = r#"[{"ifname":"lo","link_type":"loopback"},{"ifname":"eth0","link_type":"ether","address":"02:00:00:00:00:01","flags":["UP","LOWER_UP"],"addr_info":[{"scope":"global","local":"10.0.0.20","prefixlen":24}]}]"#;

struct T {
    dir: tempfile::TempDir,
    core: Mutex<Core<Recorder>>,
    password: SecretText,
}

fn t(answer: fn(&str) -> Option<Result<String, i32>>) -> T {
    let dir = tempfile::tempdir().unwrap();
    let p = |n: &str| {
        let d = dir.path().join(n);
        fs::create_dir_all(&d).unwrap();
        d.to_str().unwrap().to_owned()
    };
    let paths = Paths {
        state: p("state"),
        run: p("run"),
        staging: p("staging"),
        vault: p("vault"),
        networkd: p("networkd"),
        timesyncd: p("timesyncd"),
        kept_time: p("kept") + "/clock",
        netif: p("x") + "/state",
        zoneinfo: p("zone"),
        esp: p("esp"),
        update_key: p("x") + "/key",
        version: p("x") + "/version",
        boot_id: p("x") + "/boot_id",
    };
    fs::create_dir_all(dir.path().join("zone/Asia")).unwrap();
    fs::write(dir.path().join("zone/Asia/Ho_Chi_Minh"), "z").unwrap();
    fs::write(&paths.version, "1.0.0\n").unwrap();
    fs::write(&paths.boot_id, "b1\n").unwrap();
    let password = code(4).unwrap();
    write_json(
        &dir.path().join("state/config.json"),
        &sample("10.0.0.20/24"),
    )
    .unwrap();
    write_json(
        &dir.path().join("state/console.json"),
        &password::hash(password.expose()).unwrap(),
    )
    .unwrap();
    let runner = Recorder {
        answer: Some(Box::new(move |l| {
            answer(l).or_else(|| l.starts_with("ip -json").then(|| Ok(LINKS.into())))
        })),
        ..Default::default()
    };
    let boot = Boot::from_cmdline("sv.id=0123abcd-1111-4222-8333-444455556660 sv.slot=a").unwrap();
    let mut core = Core::new(runner, paths, boot);
    core.live = false;
    core.step = |_| Ok(());
    T {
        dir,
        core: Mutex::new(core),
        password,
    }
}

fn ask(t: &T, role: Role, login: &mut u64, r: Request) -> Response {
    lock(&t.core).handle(role, login, r).0
}
fn code_of(r: &Response) -> Option<ErrorCode> {
    if let Response::Error { code, .. } = r {
        Some(*code)
    } else {
        None
    }
}

#[test]
fn locked_data_allows_only_the_way_out() {
    let t = t(|_| None);
    let mut login = u64::MAX;
    let Response::Status(s) = ask(&t, Role::Console, &mut login, Request::Status) else {
        panic!()
    };
    assert_eq!(s.data, DataState::Locked);
    assert!(!s.setup_open);
    for r in [
        Request::GetConfig,
        Request::PreviousSlot,
        Request::SetupCode,
        Request::Bans,
    ] {
        assert_eq!(
            code_of(&ask(&t, Role::Console, &mut login, r)),
            Some(ErrorCode::Locked)
        );
    }
    assert_eq!(
        code_of(&ask(&t, Role::Vault, &mut 0, Request::Events { after: 0 })),
        Some(ErrorCode::Locked)
    );
    let started = || {
        let core = lock(&t.core);
        let lines = core.runner.lines.borrow();
        lines
            .iter()
            .filter(|l| *l == "systemctl --no-block start sr-vaultd.service")
            .count()
    };
    assert_eq!(started(), 0, "the server has no data to work with");
    lock(&t.core).opened();
    assert_eq!(started(), 1);
}

#[test]
fn login_delay_and_rights() {
    let t = t(|_| None);
    lock(&t.core).opened();
    let mut login = 0;
    assert_eq!(
        code_of(&ask(&t, Role::Console, &mut login, Request::Restart)),
        Some(ErrorCode::LoginNeeded)
    );
    let wrong = Request::Login {
        password: code(4).unwrap(),
    };
    assert_eq!(
        code_of(&ask(&t, Role::Console, &mut login, wrong)),
        Some(ErrorCode::WrongPassword)
    );
    let right = Request::Login {
        password: t.password.clone(),
    };
    assert_eq!(
        code_of(&ask(&t, Role::Console, &mut login, right.clone())),
        Some(ErrorCode::Busy),
        "no second try at once"
    );
    std::thread::sleep(Duration::from_millis(1100));
    assert!(matches!(
        ask(&t, Role::Console, &mut login, right),
        Response::Done
    ));
    assert!(matches!(
        ask(&t, Role::Console, &mut login, Request::GetConfig),
        Response::Config(_)
    ));
    login = 1; // long ago
    assert_eq!(
        code_of(&ask(&t, Role::Console, &mut login, Request::GetConfig)),
        Some(ErrorCode::LoginNeeded)
    );
}

/// The menu stands open and nobody is there: its own questions keep nothing open.
#[test]
fn only_a_person_keeps_the_login_open() {
    let t = t(|_| None);
    lock(&t.core).opened();
    let soon = boot_ms() + 60_000;
    for r in [Request::Status, Request::Interfaces, Request::SetupCode] {
        let mut login = soon;
        assert_eq!(code_of(&ask(&t, Role::Console, &mut login, r)), None);
        assert_eq!(login, soon);
    }
    for r in [Request::Present, Request::GetConfig] {
        let mut login = soon;
        let before = boot_ms();
        assert_eq!(code_of(&ask(&t, Role::Console, &mut login, r)), None);
        assert!((before + 300_000..=boot_ms() + 300_000).contains(&login));
    }

    // Left alone, with the question of the menu coming all the time.
    let mut login = boot_ms() + 150;
    while boot_ms() < login {
        let r = ask(&t, Role::Console, &mut login, Request::Status);
        assert_eq!(code_of(&r), None);
        std::thread::sleep(Duration::from_millis(10));
    }
    // A key is too late now and opens nothing, neither for itself nor for what comes after it.
    for r in [Request::Present, Request::GetConfig, Request::Restart] {
        assert_eq!(
            code_of(&ask(&t, Role::Console, &mut login, r)),
            Some(ErrorCode::LoginNeeded)
        );
    }
}

/// Keys all the time, for longer than a login without a key lasts.
#[test]
fn a_person_who_goes_on_is_not_asked_again() {
    let t = t(|_| None);
    lock(&t.core).opened();
    let mut login = boot_ms() + 150;
    let end = boot_ms() + 400;
    while boot_ms() < end {
        let r = ask(&t, Role::Console, &mut login, Request::Present);
        assert_eq!(code_of(&r), None);
        std::thread::sleep(Duration::from_millis(20));
    }
    let r = ask(&t, Role::Console, &mut login, Request::GetConfig);
    assert_eq!(code_of(&r), None);
}

/// The server has no login to keep open.
#[test]
fn the_server_cannot_say_that_a_person_is_there() {
    let t = t(|_| None);
    lock(&t.core).opened();
    let mut login = boot_ms() + 60_000;
    let r = ask(&t, Role::Vault, &mut login, Request::Present);
    assert_eq!(code_of(&r), Some(ErrorCode::Denied));
}

#[test]
fn network_change_from_the_server() {
    let t = t(|_| None);
    lock(&t.core).opened();
    let change = Request::SetConfig {
        config: Box::new(sample("10.0.0.99/24")),
    };
    let Response::Pending(p) = ask(&t, Role::Vault, &mut 0, change.clone()) else {
        panic!()
    };
    let file = t.dir.path().join("networkd/30-sv.network");
    assert!(
        fs::read_to_string(&file)
            .unwrap()
            .contains("Address=10.0.0.99/24")
    );
    assert_eq!(
        code_of(&ask(&t, Role::Vault, &mut 0, change)),
        Some(ErrorCode::Busy)
    );
    let confirm = |ip: &str| Request::Confirm {
        change_id: p.change_id.clone(),
        local_ip: Some(ip.parse().unwrap()),
    };
    assert_eq!(
        code_of(&ask(&t, Role::Vault, &mut 0, confirm("10.0.0.20"))),
        Some(ErrorCode::Invalid)
    );
    assert!(matches!(
        ask(&t, Role::Vault, &mut 0, confirm("10.0.0.99")),
        Response::Done
    ));
    let Response::Events(ev) = ask(&t, Role::Vault, &mut 0, Request::Events { after: 0 }) else {
        panic!()
    };
    assert_eq!(
        ev.iter().map(|e| e.action.as_str()).collect::<Vec<_>>(),
        ["network.change", "network.change", "network.confirm"]
    );
}

#[test]
fn address_in_use_is_refused() {
    let t = t(|l| l.starts_with("arping").then_some(Err(1)));
    lock(&t.core).opened();
    let r = ask(
        &t,
        Role::Vault,
        &mut 0,
        Request::SetConfig {
            config: Box::new(sample("10.0.0.99/24")),
        },
    );
    assert_eq!(code_of(&r), Some(ErrorCode::Invalid));
    assert!(!t.dir.path().join("state/pending.json").exists());
}

#[test]
fn firewall_change_leaves_the_links_alone() {
    let t = t(|_| None);
    lock(&t.core).opened();
    let restarts = || {
        lock(&t.core)
            .runner
            .lines
            .borrow()
            .iter()
            .filter(|l| l.contains("restart systemd-networkd"))
            .count()
    };
    let before = restarts();
    let mut c = sample("10.0.0.20/24");
    c.firewall.clients = vec!["10.0.0.0/24".parse().unwrap()];
    assert!(matches!(
        ask(
            &t,
            Role::Vault,
            &mut 0,
            Request::SetConfig {
                config: Box::new(c)
            }
        ),
        Response::Pending(_)
    ));
    assert_eq!(restarts(), before);
    assert!(
        lock(&t.core)
            .runner
            .inputs
            .borrow()
            .iter()
            .any(|i| i.contains("@clients4"))
    );
}

#[test]
fn setup_code_is_the_file_of_the_server() {
    let t = t(|_| None);
    let file = t.dir.path().join("vault/setup-code");
    let shown = || {
        let Response::Status(s) = ask(&t, Role::Console, &mut 0, Request::Status) else {
            panic!()
        };
        let Response::SetupCode(c) = ask(&t, Role::Console, &mut 0, Request::SetupCode) else {
            panic!()
        };
        assert_eq!(s.setup_open, c.is_some());
        c.map(|c| c.expose().to_owned())
    };
    fs::write(&file, "ABCDE-FGH23-JKLMN-PQRST\n").unwrap();
    assert_eq!(
        code_of(&ask(&t, Role::Console, &mut 0, Request::SetupCode)),
        Some(ErrorCode::Locked)
    );
    lock(&t.core).opened();
    assert_eq!(shown().as_deref(), Some("ABCDE-FGH23-JKLMN-PQRST"));
    // Attack: the folder belongs to the server, the reader is root.
    for bad in ["", "\x1b[2J", "ABCDE FGH23", "abc", &"A".repeat(65)] {
        fs::write(&file, bad).unwrap();
        assert_eq!(shown(), None, "{bad:?}");
    }
    fs::remove_file(&file).unwrap();
    assert_eq!(shown(), None, "the vault is set up");
    let other = t.dir.path().join("other");
    fs::write(&other, "SECRET").unwrap();
    std::os::unix::fs::symlink(&other, &file).unwrap();
    assert_eq!(shown(), None, "a link is not followed");
}

#[test]
fn the_server_gets_its_settings_before_it_starts() {
    let read = |t: &T| fs::read_to_string(t.dir.path().join("run/sr-vaultd.toml")).unwrap();
    let t1 = t(|_| None);
    lock(&t1.core).opened();
    assert!(read(&t1).contains("\"10.0.0.20\""));
    let config = Box::new(sample("10.0.0.21/24"));
    ask(&t1, Role::Vault, &mut 0, Request::SetConfig { config });
    assert!(read(&t1).contains("\"10.0.0.21\""));
    // Damaged settings: the server still starts, the console repairs them.
    let t2 = t(|_| None);
    fs::write(t2.dir.path().join("state/config.json"), "x").unwrap();
    lock(&t2.core).opened();
    assert!(read(&t2).contains("tls_names = [\"localhost\"]"));
}

#[test]
fn damaged_settings_can_be_set_again_at_the_console() {
    let t = t(|_| None);
    fs::write(t.dir.path().join("state/config.json"), "x").unwrap();
    lock(&t.core).opened();
    let mut login = u64::MAX;
    let Response::Status(s) = ask(&t, Role::Console, &mut login, Request::Status) else {
        panic!()
    };
    assert_eq!(s.data, DataState::Damaged);
    let set = Request::SetConfigNow {
        config: Box::new(sample("10.0.0.30/24")),
    };
    assert!(matches!(
        ask(&t, Role::Console, &mut login, set),
        Response::Done
    ));
    assert!(lock(&t.core).data_open());
}

#[test]
fn bans_and_updates() {
    let t = t(|_| None);
    lock(&t.core).opened();
    let ban = |ip: &str| Request::Ban {
        ip: ip.parse().unwrap(),
        seconds: 60,
    };
    assert_eq!(
        code_of(&ask(&t, Role::Vault, &mut 0, ban("10.0.0.20"))),
        Some(ErrorCode::Invalid),
        "own address"
    );
    assert_eq!(
        code_of(&ask(&t, Role::Vault, &mut 0, ban("::ffff:127.0.0.1"))),
        Some(ErrorCode::Invalid)
    );
    assert!(matches!(
        ask(&t, Role::Vault, &mut 0, ban("::ffff:10.0.0.66")),
        Response::Done
    ));
    let Response::Bans(l) = ask(&t, Role::Vault, &mut 0, Request::Bans) else {
        panic!()
    };
    assert_eq!(l[0].0.to_string(), "10.0.0.66");
    let up = |n: &str| Request::ApplyUpdate {
        source: UpdateSource::Uploaded(n.into()),
        allow_downgrade: false,
    };
    assert_eq!(
        code_of(&ask(&t, Role::Vault, &mut 0, up("../x"))),
        Some(ErrorCode::Invalid)
    );
    assert!(matches!(
        ask(&t, Role::Vault, &mut 0, up("x.svu")),
        Response::Done
    ));
    assert_eq!(
        code_of(&ask(&t, Role::Vault, &mut 0, up("x.svu"))),
        Some(ErrorCode::Busy)
    );
    assert_eq!(
        code_of(&ask(&t, Role::Vault, &mut 0, Request::Restart)),
        Some(ErrorCode::Busy),
        "no restart while writing"
    );
    assert_eq!(
        code_of(&ask(
            &t,
            Role::Console,
            &mut u64::MAX.clone(),
            Request::PreviousSlot
        )),
        Some(ErrorCode::Failed)
    );
}

#[test]
fn update_state_after_a_restart() {
    let saved = |s: &str, slot_started: Slot| {
        let t = t(|_| None);
        write_json(
            &t.dir.path().join("state/update.json"),
            &serde_json::json!({ s: { "version": "1.1.0" } }),
        )
        .unwrap();
        lock(&t.core).boot.slot = slot_started;
        lock(&t.core).opened();
        let Response::Status(st) = ask(&t, Role::Console, &mut 0, Request::Status) else {
            panic!()
        };
        serde_json::to_value(&st.update)
            .unwrap()
            .as_object()
            .unwrap()
            .keys()
            .next()
            .unwrap()
            .clone()
    };
    use crate::slots::Slot;
    assert_eq!(saved("ready", Slot::B), "trial");
    assert_eq!(saved("trial", Slot::A), "returned");
    assert_eq!(saved("ready", Slot::A), "returned");
    assert_eq!(saved("writing", Slot::A), "failed");
    assert_eq!(saved("active", Slot::A), "active");
}

fn talk(role: Option<Role>, send: &[u8]) -> String {
    let t = t(|_| None);
    let (a, mut b) = UnixStream::pair().unwrap();
    b.write_all(send).unwrap();
    b.shutdown(std::net::Shutdown::Write).unwrap();
    serve_one(&t.core, a, role, &|_| {}).ok();
    // Linux reports a reset behind the answer when the other side closed with unread input.
    let mut s = Vec::new();
    match b.read_to_end(&mut s) {
        Err(e) if e.kind() != io::ErrorKind::ConnectionReset => panic!("{e}"),
        _ => String::from_utf8(s).unwrap(),
    }
}

#[test]
fn socket_input() {
    assert!(talk(None, b"\"status\"\n").contains("denied"));
    assert!(talk(Some(Role::Console), b"\"status\"\n").contains("hostname"));
    let marker = code(4).unwrap();
    let bad = format!(
        "{{\"login\":{{\"password\":\"x\",\"{}\":1}}}}\n\"status\"\n",
        marker.expose()
    );
    let out = talk(Some(Role::Console), bad.as_bytes());
    assert!(
        out.contains("bad_request") && out.contains("hostname") && !out.contains(marker.expose())
    );
    assert!(
        talk(Some(Role::Console), b"\"status\"").contains("bad_request"),
        "no end of line"
    );
    let long = vec![b' '; MAX_LINE as usize + 10];
    let (a, mut b) = UnixStream::pair().unwrap();
    let w = std::thread::spawn(move || {
        let _ = b.write_all(&long);
        let _ = b.shutdown(std::net::Shutdown::Write);
        let mut s = String::new();
        let _ = b.read_to_string(&mut s);
        s
    });
    let t = t(|_| None);
    serve_one(&t.core, a, Some(Role::Console), &|_| {}).unwrap();
    drop(t);
    let _ = w.join().unwrap();
    assert_eq!(role_of(0), None);
    assert_eq!(
        (role_of(UID_VAULT), role_of(UID_CONSOLE), role_of(1000)),
        (Some(Role::Vault), Some(Role::Console), None)
    );
}

#[test]
fn peer_is_read_from_the_socket() {
    let (a, _b) = UnixStream::pair().unwrap();
    assert_eq!(peer_uid(&a).unwrap(), nix::unistd::getuid().as_raw());
}

/// Version 1.1.0 is confirmed in slot a, but slot b with 1.0.0 runs, without an update that waits.
fn other_slot_runs(saved: UpdateState) -> T {
    let mut t = t(|_| None);
    let esp = t.dir.path().join("esp");
    fs::create_dir_all(esp.join("sv")).unwrap();
    let mut env = crate::slots::GrubEnv::first(crate::slots::Slot::A);
    env.set_slot(crate::slots::Slot::A, true);
    crate::sysd::update::write_env(&esp, &env).unwrap();
    write_json(&t.dir.path().join("state/update.json"), &saved).unwrap();
    let c = t.core.get_mut().unwrap();
    c.boot = Boot::from_cmdline("sv.id=0123abcd-1111-4222-8333-444455556660 sv.slot=b").unwrap();
    c.slot = crate::slots::Slot::A;
    t
}

fn confirmed_slot(t: &T) -> Option<crate::slots::Slot> {
    crate::sysd::update::read_env(&t.dir.path().join("esp"))
        .unwrap()
        .slot()
}

#[test]
fn a_start_that_no_update_asked_for_is_never_confirmed() {
    let version = || "1.1.0".to_string();
    for saved in [
        UpdateState::None,
        UpdateState::Active { version: version() },
        UpdateState::Returned { version: version() },
        UpdateState::Writing { version: version() },
        UpdateState::Failed { message: version() },
    ] {
        let t = other_slot_runs(saved.clone());
        let mut c = lock(&t.core);
        c.opened();
        assert!(!c.in_trial(), "{saved:?}");
        assert!(c.keep_trial().is_err(), "{saved:?}");
        assert_eq!(confirmed_slot(&t), Some(crate::slots::Slot::A), "{saved:?}");
        assert!(
            c.events
                .after(0)
                .iter()
                .any(|e| e.action == "update.previous_once"),
            "{saved:?}"
        );
        // The good slot must not be overwritten from here.
        let (r, _) = c.handle(
            Role::Vault,
            &mut 0,
            Request::ApplyUpdate {
                source: UpdateSource::Uploaded("u".into()),
                allow_downgrade: false,
            },
        );
        assert_eq!(code_of(&r), Some(ErrorCode::Busy), "{saved:?}");
    }
}

#[test]
fn the_start_that_an_update_asked_for_is_confirmed() {
    let t = other_slot_runs(UpdateState::Ready {
        version: "1.0.0".into(),
    });
    let mut c = lock(&t.core);
    c.opened();
    assert!(c.in_trial());
    c.keep_trial().unwrap();
    assert_eq!(confirmed_slot(&t), Some(crate::slots::Slot::B));
}

#[test]
fn an_event_that_cannot_be_saved_reaches_the_audit_chain() {
    let t = t(|_| None);
    let mut c = lock(&t.core);
    c.opened();
    let file = t.dir.path().join("state/events.jsonl");
    let _ = fs::remove_file(&file);
    fs::create_dir(&file).unwrap(); // every write fails, as on a damaged or full disk
    let (r, _) = c.handle(
        Role::Console,
        &mut u64::MAX.clone(),
        Request::ApplyUpdate {
            source: UpdateSource::Medium,
            allow_downgrade: true,
        },
    );
    let known = c.events.after(0).iter().any(|e| e.action == "update.start");
    assert!(
        known || !matches!(r, Response::Done),
        "an older version may be installed and no event says so"
    );
}

#[test]
fn what_happens_at_the_console_has_a_name() {
    let t = t(|l| l.starts_with("cryptsetup").then_some(Err(2)));
    let wrong = code(4).unwrap();
    // While the data partition is locked: kept until it is open.
    let unlock = Request::UnlockData {
        recovery_key: wrong.clone(),
    };
    assert_eq!(
        code_of(&ask(&t, Role::Console, &mut 0, unlock)),
        Some(ErrorCode::WrongPassword)
    );
    let mut c = lock(&t.core);
    c.opened();
    drop(c);
    std::thread::sleep(Duration::from_millis(1100));
    let login = Request::Login { password: wrong };
    assert_eq!(
        code_of(&ask(&t, Role::Console, &mut 0, login)),
        Some(ErrorCode::WrongPassword)
    );
    let mut config = sample("10.0.0.20/24");
    config.firewall.clients = vec!["10.9.0.0/16".parse().unwrap()];
    let set = Request::SetConfig {
        config: Box::new(config),
    };
    ask(&t, Role::Console, &mut u64::MAX.clone(), set);
    let older = Request::ApplyUpdate {
        source: UpdateSource::Medium,
        allow_downgrade: true,
    };
    ask(&t, Role::Console, &mut u64::MAX.clone(), older);
    let events = lock(&t.core).events.after(0);
    let has = |action: &str, ok: bool, detail: &str| {
        events
            .iter()
            .any(|e| e.action == action && e.ok == ok && e.detail.contains(detail))
    };
    assert!(
        has("data.unlock", false, "wrong recovery key"),
        "{events:?}"
    );
    assert!(has("console.login", false, ""), "{events:?}");
    assert!(
        has("network.change", true, "1 client networks"),
        "{events:?}"
    );
    assert!(
        has("update.start", true, "downgrade allowed: true"),
        "{events:?}"
    );
}

#[test]
fn one_bad_line_does_not_lose_the_events() {
    let t = t(|_| None);
    let file = t.dir.path().join("state/events.jsonl");
    let mut earlier = crate::sysd::events::Events::load(file.clone()).unwrap();
    earlier
        .add(1, "earlier", "system", true, String::new())
        .unwrap();
    let mut bytes = fs::read(&file).unwrap();
    bytes.extend([0xff, b'\n']);
    fs::write(&file, bytes).unwrap();
    let mut c = lock(&t.core);
    c.opened();
    c.event("console.login", "console", false, String::new());
    let all = c.events.after(0);
    assert!(all.iter().any(|e| e.action == "earlier"), "{all:?}");
    let text = fs::read(&file).unwrap();
    assert!(String::from_utf8_lossy(&text).contains("console.login"));
}

#[test]
fn a_locked_machine_can_be_restarted_at_the_console() {
    let t = t(|_| None);
    for r in [Request::Restart, Request::PowerOff] {
        let answer = ask(&t, Role::Console, &mut 0, r);
        assert!(matches!(answer, Response::Done), "{answer:?}");
    }
    // Nothing else opens without the password, and an open machine still asks for it.
    let r = ask(&t, Role::Console, &mut 0, Request::PreviousSlot);
    assert_eq!(code_of(&r), Some(ErrorCode::LoginNeeded));
    lock(&t.core).opened();
    let r = ask(&t, Role::Console, &mut 0, Request::Restart);
    assert_eq!(code_of(&r), Some(ErrorCode::LoginNeeded));
}

/// What SetClock answered, what ran, and what the machine tells of it: (ok, detail).
fn clock_set(t: &T, time: i64) -> (Response, Vec<String>, Vec<(bool, String)>) {
    lock(&t.core).runner.lines.borrow_mut().clear();
    let answer = ask(t, Role::Vault, &mut 0, Request::SetClock { time });
    let lines = lock(&t.core).runner.lines.borrow().clone();
    let Response::Events(events) = ask(t, Role::Vault, &mut 0, Request::Events { after: 0 }) else {
        panic!()
    };
    let told = events
        .into_iter()
        .filter(|e| e.action.contains("clock"))
        .map(|e| (e.ok, e.detail))
        .collect();
    (answer, lines, told)
}
const CLOCK_COMMANDS: [&str; 3] = [
    "systemctl stop systemd-timesyncd.service",
    "systemctl start systemd-timesyncd.service",
    "hwclock --systohc --utc --noadjfile",
];

#[test]
fn the_vault_sets_the_clock_only_while_there_is_a_setup_code() {
    use crate::proto::{CLOCK_FROM_MS, CLOCK_UNTIL_MS};
    let t = t(|_| None);
    lock(&t.core).opened();
    let (answer, lines, told) = clock_set(&t, CLOCK_FROM_MS);
    assert_eq!(code_of(&answer), Some(ErrorCode::Denied));
    assert!(lines.is_empty(), "{lines:?}");
    assert!(told.iter().all(|(ok, _)| !ok));

    let file = t.dir.path().join("vault/setup-code");
    fs::write(file, "ABCDE-FGH23-JKLMN-PQRST\n").unwrap();
    for bad in [i64::MIN, 0, CLOCK_FROM_MS - 1, CLOCK_UNTIL_MS, i64::MAX] {
        let (answer, lines, told) = clock_set(&t, bad);
        assert_eq!(code_of(&answer), Some(ErrorCode::Invalid), "{bad}");
        assert!(lines.is_empty(), "{lines:?}");
        assert!(told.iter().all(|(ok, _)| !ok));
    }
    let kept = t.dir.path().join("kept/clock");
    fs::write(&kept, "").unwrap();
    let (answer, lines, told) = clock_set(&t, CLOCK_FROM_MS);
    assert_eq!(code_of(&answer), None);
    assert_eq!(lines, CLOCK_COMMANDS);
    assert!(!kept.exists(), "the time service would move the clock back");
    assert!(told.last().unwrap().0);
}

/// "Done" for a clock that is still wrong would send the person looking for the fault in the phone.
#[test]
fn a_clock_that_was_not_set_is_an_error_and_is_told() {
    for (refused, why) in [
        (true, "the system refused it"),
        (false, "something moved the clock back"),
    ] {
        let t = t(|_| None);
        lock(&t.core).opened();
        let file = t.dir.path().join("vault/setup-code");
        fs::write(file, "ABCDE-FGH23-JKLMN-PQRST\n").unwrap();
        {
            let mut core = lock(&t.core);
            if refused {
                core.step = |_| Err(nix::errno::Errno::EPERM);
            } else {
                // The step says yes and the clock stays where it was, twenty years from the wanted time.
                core.live = true;
            }
        }
        let (answer, lines, told) = clock_set(&t, crate::proto::CLOCK_UNTIL_MS - 1);
        assert_eq!(code_of(&answer), Some(ErrorCode::Failed), "{why}");
        // The time service runs again, and a wrong time does not go into the hardware clock.
        assert_eq!(lines, CLOCK_COMMANDS[..2], "{why}");
        assert_eq!(told.last().unwrap(), &(false, why.to_owned()));
    }
}

#[test]
fn a_machine_without_a_hardware_clock_gets_its_time_all_the_same() {
    let t = t(|l| l.starts_with("hwclock").then_some(Err(1)));
    lock(&t.core).opened();
    let file = t.dir.path().join("vault/setup-code");
    fs::write(file, "ABCDE-FGH23-JKLMN-PQRST\n").unwrap();
    let (answer, lines, told) = clock_set(&t, crate::proto::CLOCK_FROM_MS);
    assert_eq!(code_of(&answer), None);
    assert_eq!(lines, CLOCK_COMMANDS);
    let (ok, detail) = told.last().unwrap();
    assert!(ok);
    assert!(detail.contains("hardware clock was not set"), "{detail}");
}
