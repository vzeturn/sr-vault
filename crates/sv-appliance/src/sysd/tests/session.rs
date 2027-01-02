//! The login of the console, and the clock that the setup sets.
use super::super::host::Paths;
use super::super::*;
use crate::cmd::testing::Recorder;
use crate::config::{FirewallConfig, Ipv4, NetConfig, SystemConfig};
use crate::secret::{SecretText, code, password};
use crate::store::write_json;
use crate::values::{DnsName, HostName, IfName, TimeZone};

/// Made-up settings of a machine.
fn settings() -> SystemConfig {
    SystemConfig {
        network: NetConfig {
            interface: IfName::parse("eth0").unwrap(),
            hostname: HostName::parse("vault").unwrap(),
            ipv4: Ipv4::Static {
                address: "10.0.0.20/24".parse().unwrap(),
                gateway: None,
            },
            ipv6: None,
            dns: vec!["10.0.0.2".parse().unwrap()],
            search_domains: vec![DnsName::parse("corp.example.test").unwrap()],
            ntp: vec!["10.0.0.3".parse().unwrap()],
            vlan: None,
        },
        firewall: FirewallConfig::default(),
        timezone: TimeZone::parse("Asia/Ho_Chi_Minh").unwrap(),
    }
}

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
    write_json(&dir.path().join("state/config.json"), &settings()).unwrap();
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

/// Signs in at the console; gives the end of the login.
fn signed_in(t: &T) -> u64 {
    lock(&t.core).opened();
    let mut login = 0;
    let right = Request::Login {
        password: t.password.clone(),
    };
    assert!(matches!(
        ask(t, Role::Console, &mut login, right),
        Response::Done
    ));
    login
}

/// The clock of the test: the end of the login comes nearer by what has passed.
fn pass(login: &mut u64, ms: u64) {
    *login = login.saturating_sub(ms);
}

const MINUTE: u64 = 60_000;

#[test]
fn a_menu_left_alone_for_five_minutes_asks_for_the_password_again() {
    let t = t(|_| None);
    let mut login = signed_in(&t);
    // The menu asks for the state all the time: that is nobody.
    for _ in 0..6 {
        pass(&mut login, MINUTE);
        let r = ask(&t, Role::Console, &mut login, Request::Status);
        assert_eq!(code_of(&r), None);
    }
    for r in [Request::Present, Request::GetConfig, Request::Restart] {
        let r = ask(&t, Role::Console, &mut login, r);
        assert_eq!(code_of(&r), Some(ErrorCode::LoginNeeded));
    }
}

#[test]
fn somebody_who_presses_keys_is_not_asked_again() {
    let t = t(|_| None);
    let mut login = signed_in(&t);
    for minute in 1..=10 {
        pass(&mut login, MINUTE);
        let r = ask(&t, Role::Console, &mut login, Request::Present);
        assert_eq!(code_of(&r), None, "minute {minute}");
    }
    let r = ask(&t, Role::Console, &mut login, Request::GetConfig);
    assert!(matches!(r, Response::Config(_)), "{r:?}");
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

/// A refusal of the system, and a clock that something moves back.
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
