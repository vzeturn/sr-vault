use super::*;
use crate::client::ClientError;
use crate::console;
use crate::console::tests::{Fake, fake};
use crate::proto::{DataState, Request, Response};
use crate::secret::SecretText;
use crate::ui::testing::Script;
use serde_json::{Value, json};
use std::collections::VecDeque;
use std::os::unix::net::UnixListener;
use std::path::PathBuf;

const SHARES: [&str; 3] = ["share-one", "share-two", "share-three"];
const PASSWORD: &str = "a made up password of the new owner";
/// Go on, three shares, the name, the password twice.
const ALL: [&str; 7] = [
    "1",
    SHARES[0],
    SHARES[1],
    SHARES[2],
    "new.owner",
    PASSWORD,
    PASSWORD,
];

fn status(sealed: bool, recovery: Option<&str>) -> Value {
    json!({ "initialised": true, "sealed": sealed, "version": "1.0.0", "shares_needed": 3,
        "shares_given": 0, "auto_unseal": false, "time": 0, "recovery": recovery })
}

fn answer(recovered: Value, code: Option<&str>) -> io::Result<ConsoleAnswer> {
    let message = code.map(|_| "words of the server");
    let all = json!({ "status": status(false, Some("audit_head")), "recovered": recovered,
        "code": code, "message": message });
    Ok(serde_json::from_value(all).unwrap())
}

fn asked() -> io::Result<ConsoleAnswer> {
    answer(Value::Null, None)
}

fn done() -> io::Result<ConsoleAnswer> {
    let done = json!({ "owner_username": "new.owner", "enrol_code": "MADE-UP-CODE", "off": 12 });
    answer(done, None)
}

struct Vault {
    machine: Fake,
    /// The status of the server. None: it does not answer.
    state: Option<Value>,
    answers: VecDeque<io::Result<ConsoleAnswer>>,
    /// Set: the calls go to this socket.
    socket: Option<PathBuf>,
    sent: Vec<String>,
}

fn vault(answers: Vec<io::Result<ConsoleAnswer>>) -> Vault {
    Vault {
        machine: fake(DataState::Open),
        state: Some(status(false, Some("audit_head"))),
        answers: answers.into(),
        socket: None,
        sent: vec![],
    }
}

impl Backend for Vault {
    fn call(&mut self, r: Request) -> Result<Response, ClientError> {
        self.machine.call(r)
    }
    fn vault(&mut self) -> io::Result<(sv_types::Status, String)> {
        let s = self.state.clone().ok_or(ErrorKind::ConnectionRefused)?;
        Ok((serde_json::from_value(s)?, "AA:BB".into()))
    }
    fn unseal(&mut self, s: &SecretText) -> io::Result<bool> {
        self.machine.unseal(s)
    }
    fn recovery(&mut self, r: &ConsoleRequest) -> io::Result<ConsoleAnswer> {
        self.sent.push(serde_json::to_string(r)?);
        match &self.socket {
            Some(path) => super::call(path, r),
            None => self.answers.pop_front().unwrap(),
        }
    }
}

fn screens(b: &mut Vault, l: Lang, answers: &[&str]) -> Vec<String> {
    let mut ui = Script::new(answers);
    run(&mut ui, b, l).unwrap();
    assert!(ui.answers.is_empty(), "not all was asked: {:?}", ui.seen);
    ui.seen
}

#[test]
fn the_menu_offers_it_as_the_vault_says() {
    let items = |state: Option<Value>| {
        let mut b = vault(vec![]);
        b.state = state;
        let mut ui = Script::new(&["0"]);
        console::round(&mut ui, &mut b).unwrap();
        ui.seen.remove(0)
    };
    let needed = items(Some(status(false, Some("audit_head"))));
    assert!(
        needed.contains("! The vault needs recovery: audit_head"),
        "{needed}"
    );
    assert!(needed.contains("|Show the state again|Recovery: make a new emergency account|"));
    let fine = items(Some(status(false, None)));
    assert!(!fine.contains("Recovery: make") && !fine.contains("needs recovery"));
    assert!(
        fine.ends_with("|Lost the recovery code? Do the recovery again"),
        "{fine}"
    );
    for state in [None, Some(status(true, None))] {
        let shown = items(state);
        assert!(!shown.contains("Recovery: make") && !shown.contains("Lost the recovery"));
    }
}

#[test]
#[expect(
    clippy::print_stdout,
    reason = "the text of the screens, seen with --nocapture"
)]
fn the_step_shows_the_code_once_and_clears_the_screen() {
    for l in [Lang::En, Lang::Vi] {
        let mut b = vault(vec![asked(), done()]);
        let seen = screens(&mut b, l, &ALL);
        let with_code: Vec<_> = (0..seen.len())
            .filter(|i| seen[*i].contains("MADE-UP-CODE"))
            .collect();
        assert_eq!(with_code, [seen.len() - 2], "{seen:?}");
        assert_eq!(seen.last().unwrap(), "clear");
        let all = seen.join("\n");
        assert!(SHARES.iter().all(|s| !all.contains(s)) && !all.contains(PASSWORD));
        assert_eq!(b.sent[0], "{\"recover\":null}");
        for s in SHARES {
            assert!(b.sent[1].contains(s));
        }
        // For the report: the screens as text.
        println!("{all}\n");
    }
}

#[test]
fn going_back_at_any_step_sends_nothing() {
    for step in 0..ALL.len() {
        let mut answers = ALL[..step].to_vec();
        answers.push(if step == 0 { "0" } else { "<back>" });
        let mut b = vault(vec![asked()]);
        let seen = screens(&mut b, Lang::En, &answers);
        assert_eq!(b.sent.len(), 1, "step {step}");
        assert_eq!(seen.len(), step + 1, "step {step}: {seen:?}");
    }
}

#[test]
fn empty_and_different_texts_are_asked_again() {
    let mut b = vault(vec![asked(), done()]);
    let [one, two, three] = SHARES;
    let typed = [
        "1",
        "  ",
        one,
        two,
        three,
        "",
        "new.owner",
        PASSWORD,
        "other",
        PASSWORD,
        PASSWORD,
    ];
    let seen = screens(&mut b, Lang::En, &typed);
    assert!(seen.iter().any(|s| s.contains("! The two are different.")));
    assert!(b.sent[1].contains(PASSWORD) && !b.sent[1].contains("other"));
}

#[test]
fn every_refusal_says_that_nothing_was_changed() {
    let codes = [
        "invalid",
        "too_large",
        "not_initialised",
        "sealed",
        "conflict",
        "restarting",
        "bad_share",
        "new_one",
    ];
    let mut words = std::collections::BTreeSet::new();
    for code in codes {
        let mut b = vault(vec![asked(), answer(Value::Null, Some(code))]);
        let seen = screens(&mut b, Lang::En, &ALL);
        let last = seen.last().unwrap();
        assert!(
            last.contains("Nothing was changed.|words of the server"),
            "{code}: {last}"
        );
        words.insert(last.clone());
        assert_ne!(refusal(Lang::Vi, code), refusal(Lang::En, code));
    }
    assert_eq!(words.len(), codes.len());
}

#[test]
fn a_sealed_or_silent_vault_is_asked_for_nothing_more() {
    let sealed = serde_json::from_value(json!({ "status": status(true, Some("audit_head")),
        "recovered": null, "code": null, "message": null }))
    .unwrap();
    for (first, word) in [
        (Ok(sealed), "sealed"),
        (Err(ErrorKind::NotFound.into()), "cannot be reached"),
    ] {
        let mut b = vault(vec![first]);
        let seen = screens(&mut b, Lang::En, &[]);
        assert!(seen.len() == 1 && seen[0].contains(word), "{seen:?}");
    }
}

#[test]
fn no_answer_after_the_step_is_not_called_refused_or_done() {
    let mut b = vault(vec![asked(), Err(ErrorKind::UnexpectedEof.into())]);
    let seen = screens(&mut b, Lang::En, &ALL);
    assert!(
        seen.last()
            .unwrap()
            .contains("it is not known whether the step was done")
    );
}

#[test]
fn an_answer_that_is_too_long_or_no_json_is_an_error_without_its_content() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("s");
    assert!(super::call(&path, &ConsoleRequest::default()).is_err());
    let listener = UnixListener::bind(&path).unwrap();
    let replies: [Vec<u8>; 4] = [
        vec![b' '; MOST_ANSWERED + 1],
        b"not-json-MADE-UP-CODE".to_vec(),
        br#"{"status":"#.to_vec(),
        vec![],
    ];
    let count = replies.len();
    let server = std::thread::spawn(move || {
        for reply in replies {
            let (mut c, _) = listener.accept().unwrap();
            let mut line = [0u8; 64];
            let _ = c.read(&mut line).unwrap();
            // The caller may have hung up already.
            let _ = c.write_all(&reply);
        }
    });
    for _ in 0..count {
        let e = super::call(&path, &ConsoleRequest::default())
            .err()
            .unwrap();
        assert_eq!(e.kind(), ErrorKind::InvalidData);
        assert!(!e.to_string().contains("MADE-UP"));
    }
    server.join().unwrap();
}

struct Real {
    dir: tempfile::TempDir,
    running: sv_server::Running,
    shares: Vec<String>,
}

/// A server with a new vault, whose owner has no second factor yet.
fn real(rt: &tokio::runtime::Runtime) -> Real {
    let dir = tempfile::tempdir().unwrap();
    let config = sv_server::Config {
        listen: "127.0.0.1:0".parse().unwrap(),
        listen_client_cert: Some("127.0.0.1:0".parse().unwrap()),
        data_dir: dir.path().join("data"),
        temp_dir: dir.path().join("temp"),
        temp_on_data_disk: true,
        tls_names: vec!["localhost".into(), "127.0.0.1".into()],
        memory_lock: false,
        ..sv_server::Config::default()
    };
    let running = rt
        .block_on(sv_server::start(config, sv_server::Hooks::default()))
        .unwrap();
    let code = std::fs::read_to_string(dir.path().join("data/setup-code")).unwrap();
    let body = json!({ "setup_code": code.trim(), "shares": 5, "threshold": 3, "auto_unseal": false,
        "owner_username": "first.owner", "owner_password": "correct horse battery staple" });
    let port = running.address.port();
    let a = crate::https::call(
        port,
        "POST",
        "/api/v1/init",
        None,
        body.to_string().as_bytes(),
    )
    .unwrap();
    assert_eq!(a.status, 200);
    let a: Value = serde_json::from_slice(&a.body).unwrap();
    let shares = serde_json::from_value(a["shares"].clone()).unwrap();
    Real {
        dir,
        running,
        shares,
    }
}

/// Go on, the three shares, the name, the password twice.
fn typed(shares: [&String; 3]) -> [&str; 7] {
    let [a, b, c] = shares.map(String::as_str);
    ["1", a, b, c, "new.owner", PASSWORD, PASSWORD]
}

#[test]
fn against_the_console_socket_of_the_real_server() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (here, other) = (real(&rt), real(&rt));
    let mut b = vault(vec![]);
    b.socket = Some(sv_server::console::socket(&here.dir.path().join("data")));
    let s = &here.shares;
    let wrong = "no share at all".to_owned();
    for shares in [
        [&s[0], &s[1], &wrong],
        [&other.shares[0], &other.shares[1], &other.shares[2]],
        [&s[0], &s[0], &s[1]],
    ] {
        let seen = screens(&mut b, Lang::En, &typed(shares));
        assert!(
            seen.last().unwrap().contains("A share is wrong"),
            "{seen:?}"
        );
    }
    let code = |seen: Vec<String>| {
        let last = &seen[seen.len() - 2];
        assert!(
            last.contains("Account: new.owner|Enrolment code"),
            "not done: {last}"
        );
        last.clone()
    };
    let first = code(screens(&mut b, Lang::En, &typed([&s[0], &s[1], &s[2]])));
    // The code was lost: the step again, and another code.
    let second = code(screens(&mut b, Lang::En, &typed([&s[2], &s[3], &s[4]])));
    assert!(first != second);
    rt.block_on(here.running.stop());
    rt.block_on(other.running.stop());
    // The server is gone: said at once, nothing is asked.
    let seen = screens(&mut b, Lang::En, &[]);
    assert!(seen[0].contains("cannot be reached"), "{seen:?}");
}
