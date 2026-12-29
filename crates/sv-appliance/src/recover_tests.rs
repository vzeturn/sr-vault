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

/// Made up, with the right check at the end.
pub(crate) const SHARES: [&str; 3] = [
    "SRV1-9N0M8-H8304-PC0WG-QDTET-FGCTV-0M69G-PS6GY-W9GDQ-KQ705-MAQ4K-2221Q-QJ7CZ-Q19V3-Y6G",
    "SRV1-9N0M8-H830B-4BMCX-8S1HM-C6WJN-EX5YB-JC96W-B5DTY-KQ6ZQ-WXKHH-27JF8-DTQJB-47SKW-YR0",
    "SRV1-9N0M8-H830D-4HPGR-GV89N-2YD5R-VTP57-ZWTQQ-RXV3G-8290T-1AXVH-WPYE7-0F6NH-8AX3T-X00",
];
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

/// The setup is not over.
fn setting_up() -> Value {
    let mut s = status(false, None);
    s["setup_open"] = true.into();
    s
}

/// Whoever updated a stuck vault waits for the setup code at the console, and a sealed vault cannot say that there is one.
#[test]
fn a_sealed_vault_says_when_the_setup_code_comes() {
    let shown = |state: Value| {
        let mut b = vault(vec![]);
        b.state = Some(state);
        console::view(&mut b, crate::ui::Lang::En).join("\n")
    };
    let words = "its code shows here once the vault is open";
    assert!(shown(status(true, None)).contains(words));
    assert!(!shown(status(false, None)).contains(words));
    assert!(!shown(status(true, Some("audit_head"))).contains(words));
    let mut open = setting_up();
    open["sealed"] = true.into();
    assert!(!shown(open).contains(words));
}

fn answer(recovered: Value, code: Option<&str>) -> io::Result<ConsoleAnswer> {
    let message = code.map(|_| "words of the server");
    let all = json!({ "status": status(false, Some("audit_head")), "recovered": recovered,
        "code": code, "message": message, "ways": { "recover": true, "reset_owner": false } });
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
    /// `recover` and `reset_owner`, said when no answer is left. None: the socket is silent.
    ways: Option<(bool, bool)>,
    /// After that many looks at the vault: its next status and ways. Somebody works in the browser meanwhile.
    later: Option<(usize, Value, (bool, bool))>,
    /// Set: the calls go to this socket, and the status comes from there.
    socket: Option<PathBuf>,
    sent: Vec<String>,
    /// How often the status of the server was asked.
    looks: usize,
}

fn vault(answers: Vec<io::Result<ConsoleAnswer>>) -> Vault {
    Vault {
        machine: fake(DataState::Open),
        state: Some(status(false, Some("audit_head"))),
        answers: answers.into(),
        ways: None,
        later: None,
        socket: None,
        sent: vec![],
        looks: 0,
    }
}

impl Backend for Vault {
    fn call(&mut self, r: Request) -> Result<Response, ClientError> {
        self.machine.call(r)
    }
    fn vault(&mut self) -> io::Result<(sv_types::Status, String)> {
        self.looks += 1;
        if let Some(path) = &self.socket {
            let now = super::call(path, &ConsoleRequest::default())?;
            return Ok((now.status.clone(), "AA:BB".into()));
        }
        if let Some((looks, state, ways)) = self.later.take() {
            if looks == 0 {
                (self.state, self.ways) = (Some(state), Some(ways));
            } else {
                self.later = Some((looks - 1, state, ways));
            }
        }
        let s = self.state.clone().ok_or(ErrorKind::ConnectionRefused)?;
        Ok((serde_json::from_value(s)?, "AA:BB".into()))
    }
    fn unseal(&mut self, s: &SecretText) -> io::Result<bool> {
        self.machine.unseal(s)
    }
    fn recovery(&mut self, r: &ConsoleRequest) -> io::Result<ConsoleAnswer> {
        self.sent.push(serde_json::to_string(r)?);
        if let Some(path) = &self.socket {
            return super::call(path, r);
        }
        if let Some(a) = self.answers.pop_front() {
            return a;
        }
        let (recover, reset_owner) = self.ways.ok_or(ErrorKind::ConnectionRefused)?;
        let ways = json!({ "recover": recover, "reset_owner": reset_owner });
        Ok(serde_json::from_value(
            json!({ "status": self.state, "ways": ways }),
        )?)
    }
}

fn screens(b: &mut Vault, l: Lang, answers: &[&str]) -> Vec<String> {
    let mut ui = Script::new(answers);
    run(&mut ui, b, l).unwrap();
    assert!(ui.answers.is_empty(), "not all was asked: {:?}", ui.seen);
    ui.seen
}

/// The menu of this moment: the lines above it and the entries.
fn menu(b: &mut Vault) -> String {
    let mut ui = Script::new(&["0"]);
    console::round(&mut ui, b).unwrap();
    ui.seen.remove(0)
}

const FIRST: &str = "|Show the state again";
const RECOVERY: &str = "|Recovery: make a new local account";
const RESET: &str = "|Owner lost the phone or the password";

/// What the server says in each state is tested there (tests/it/ways_back.rs); the same rows meet the menu here.
#[test]
fn the_menu_offers_it_as_the_vault_says() {
    let recover = (true, false);
    let reset = (false, true);
    let both = (true, true);
    let states = [
        ("nothing is wrong", None, reset),
        ("the second factor was never set up", None, both),
        ("the record of the account is damaged", None, recover),
        ("the record of the second factor is damaged", None, recover),
        ("both records are damaged", None, recover),
        ("the row of the person is damaged", None, reset),
        ("the first of two owners is damaged", None, reset),
        ("the account is switched off", None, recover),
        ("the role of the only owner ends", None, recover),
        ("the owners come only from elsewhere", None, recover),
        ("a recovery stopped at write 1 to 5", None, recover),
        ("a recovery stopped at write 6 to 8", None, both),
        ("the vault asks for it", Some("audit_head"), recover),
    ];
    for (state, asks, ways) in states {
        let mut b = vault(vec![]);
        b.state = Some(status(false, asks));
        b.ways = Some(ways);
        let shown = menu(&mut b);
        let here = |what: String| shown.contains(&what);
        assert_eq!(here("needs recovery".into()), asks.is_some(), "{shown}");
        match ways {
            // At the end: the numbers of the other entries stay what they are.
            (true, false) => assert!(shown.ends_with(RECOVERY), "{state}: {shown}"),
            // Nothing else is switched off by the first of the two.
            (true, true) => assert!(
                shown.ends_with(&format!("{RESET}{RECOVERY}")),
                "{state}: {shown}"
            ),
            _ => assert!(shown.ends_with(RESET), "{state}: {shown}"),
        }
        assert_eq!(here(RESET.into()), ways.1, "{state}: {shown}");
        assert_eq!(here(RECOVERY.into()), ways.0, "{state}: {shown}");
    }
}

/// Who knows that "Restart" is number 9 must not hit another step because the vault offers one more.
#[test]
fn a_way_back_that_appears_changes_no_number_of_the_menu() {
    let entries = |ways| {
        let mut b = vault(vec![]);
        b.state = Some(status(false, None));
        b.ways = Some(ways);
        let shown = menu(&mut b);
        let from = shown.rfind(FIRST).unwrap();
        shown[from + 1..]
            .split('|')
            .map(str::to_owned)
            .collect::<Vec<_>>()
    };
    let plain = entries((false, false));
    for ways in [(true, false), (false, true), (true, true)] {
        let more = entries(ways);
        assert!(more.len() > plain.len(), "{ways:?}");
        assert_eq!(more[..plain.len()], plain[..], "{ways:?}");
    }
}

/// The vault has taken the call and says nothing more: the menu gives up, the step with the shares may take its time.
#[test]
fn a_vault_that_hangs_is_not_waited_for_by_the_menu() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("recover.sock");
    let hangs = std::os::unix::net::UnixListener::bind(&path).unwrap();
    let since = std::time::Instant::now();
    assert!(super::call(&path, &ConsoleRequest::default()).is_err());
    assert!(since.elapsed() < std::time::Duration::from_millis(2500));
    drop(hangs);
}

#[test]
fn the_menu_follows_a_vault_that_changes_while_it_stands_on_the_screen() {
    let closed = (false, false);
    // One look for the list and the lines above it; at the second the vault is another.
    let looks = 1;
    let changes = [
        (
            "opened",
            status(true, None),
            status(false, None),
            (false, true),
        ),
        (
            "the setup ends",
            setting_up(),
            status(false, None),
            (false, true),
        ),
        ("closed", status(false, None), status(true, None), closed),
    ];
    for (what, before, after, ways) in changes {
        let mut b = vault(vec![]);
        b.ways = Some(if what == "closed" {
            (false, true)
        } else {
            closed
        });
        b.state = Some(before);
        b.later = Some((looks, after, ways));
        let mut ui = Script::new(&["<wait>", "0"]);
        // Nothing is chosen from the old list, and nobody has pressed a key. The new list stands there at once.
        console::round(&mut ui, &mut b).unwrap();
        assert_eq!(ui.seen.len(), 2, "{what}: {:?}", ui.seen);
        assert_eq!(ui.seen[0].contains(RESET), what == "closed", "{what}");
        assert_eq!(ui.seen[1].contains(RESET), what != "closed", "{what}");
        // A slow vault is asked once for each picture, also when its answer changes the list.
        assert_eq!(b.looks, 2, "{what}");
    }
    // Nothing has changed: the same menu stays, and what is chosen then is done.
    let mut b = vault(vec![]);
    (b.state, b.ways) = (Some(status(false, None)), Some((false, true)));
    let mut ui = Script::new(&["<wait>", "<wait>", "0"]);
    console::round(&mut ui, &mut b).unwrap();
    assert!(ui.answers.is_empty() && ui.seen.len() == 3, "{:?}", ui.seen);
}

#[test]
fn no_way_back_is_offered_that_the_vault_did_not_open() {
    let fine = Some(status(false, None));
    for (what, state, ways) in [
        ("silent", None, Some((true, true))),
        ("the socket is silent", fine.clone(), None),
        ("sealed", Some(status(true, None)), Some((false, false))),
        ("neither", fine, Some((false, false))),
        ("setting up", Some(setting_up()), Some((true, false))),
    ] {
        let mut b = vault(vec![]);
        (b.state, b.ways) = (state, ways);
        let shown = menu(&mut b);
        assert!(shown.contains(FIRST), "{what}: {shown}");
        assert!(
            !shown.contains(RECOVERY) && !shown.contains(RESET),
            "{what}: {shown}"
        );
    }
}

#[test]
fn the_server_says_whether_the_setup_is_open_and_the_file_only_without_it() {
    // (the file with the code is there, what the server says) -> (the code is shown, the ways back are offered)
    for (file, state, (code, ways)) in [
        // The file came back after the finish, with an old copy of the folder.
        (true, Some(status(false, None)), (false, true)),
        (false, Some(status(false, None)), (false, true)),
        (true, Some(setting_up()), (true, false)),
        (false, Some(setting_up()), (false, false)),
        (true, None, (true, false)),
        (false, None, (false, false)),
    ] {
        let mut b = vault(vec![]);
        b.machine.status.setup_open = file;
        b.ways = Some((true, true));
        b.state = state.clone();
        let shown = menu(&mut b);
        assert_eq!(shown.contains("Setup code"), code, "{state:?}: {shown}");
        assert_eq!(
            shown.contains(&format!("{RESET}{RECOVERY}")),
            ways,
            "{state:?}: {shown}"
        );
    }
}

#[test]
fn the_step_says_why_it_is_offered_when_the_vault_asks_for_nothing() {
    let no_owner = [
        "No owner can sign in with a local account of the vault.",
        "Không chủ sở hữu nào đăng nhập được bằng tài khoản nội bộ của Kho.",
    ];
    for (l, no_owner) in [Lang::En, Lang::Vi].into_iter().zip(no_owner) {
        for reset in [true, false] {
            let mut b = vault(vec![]);
            b.state = Some(status(false, None));
            b.ways = Some((true, reset));
            let shown = screens(&mut b, l, &["0"]).remove(0);
            assert!(shown.contains(no_owner), "{shown}");
            // The entry that does less is named when it is open, and never when it would be refused.
            let other = crate::owner_reset::name(l);
            assert_eq!(shown.contains(other), reset, "{shown}");
            assert_eq!(shown.contains("SAML"), !reset, "{shown}");
            for no in ["needs recovery", "cần khôi phục", "null", "None"] {
                assert!(!shown.contains(no), "{no}: {shown}");
            }
        }
        let mut b = vault(vec![asked()]);
        let shown = screens(&mut b, l, &["0"]).remove(0);
        assert!(shown.contains(": audit_head") && !shown.contains(no_owner));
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
        assert_eq!(b.sent[0], "{\"recover\":null,\"reset_owner\":null}");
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

/// Nothing is sent before it can be right, and only the text that was wrong is typed again.
#[test]
fn a_mistyped_share_and_a_weak_password_are_asked_again_at_once() {
    let mut b = vault(vec![asked(), done()]);
    let [one, two, three] = SHARES;
    let mistyped = two.replacen("4BM", "4BN", 1);
    let typed = [
        "1",
        one,
        &mistyped,
        &two[..two.len() - 1],
        &one.to_lowercase(),
        two,
        three,
        "new.owner",
        "too short",
        "the sign-in New.Owner is in this one",
        PASSWORD,
        PASSWORD,
    ];
    let seen = screens(&mut b, Lang::En, &typed);
    let count = |words: &str| seen.iter().filter(|s| s.contains(words)).count();
    assert_eq!(count("A letter of this share is wrong or missing"), 2);
    assert_eq!(count("This share was typed already"), 1);
    assert_eq!(count("Key share 2/3"), 4);
    assert_eq!(count("too short or holds the sign-in name"), 2);
    assert_eq!(b.sent.len(), 2);
    let sent = &b.sent[1];
    assert!(sent.contains(PASSWORD) && !sent.contains(&mistyped) && !sent.contains("too short"));
}

/// The server does not take the name: the shares of three people are not asked again.
#[test]
fn a_refused_name_costs_only_the_name_and_the_password() {
    let refused = answer(Value::Null, Some("invalid"));
    let mut b = vault(vec![asked(), refused, done()]);
    let mut typed = ALL.to_vec();
    typed.extend(["0", "first.owner", PASSWORD, PASSWORD]);
    let seen = reset_screens(&mut b, Lang::En, &typed);
    assert!(
        seen.iter()
            .any(|s| s.contains("Nothing was changed.") && s.contains("Keep the shares")),
        "{seen:?}"
    );
    assert_eq!(b.sent.len(), 3);
    assert!(SHARES.iter().all(|s| b.sent[2].contains(s)));
    assert!(b.sent[2].contains("first.owner") && !b.sent[2].contains("new.owner"));
}

/// What the server really says to a mistyped name. It does not say whether the name or a share was wrong, so the
/// person chooses what is typed again.
#[test]
fn after_a_name_or_a_share_that_is_not_right_the_person_chooses_what_to_type_again() {
    let refused = || answer(Value::Null, Some("owner_not_proven"));
    for l in [Lang::En, Lang::Vi] {
        // Only the name and the password.
        let mut b = vault(vec![asked(), refused(), refused(), done()]);
        let mut typed = ALL.to_vec();
        typed.extend(["0", "first.ownr", PASSWORD, PASSWORD]);
        typed.extend(["0", "first.owner", PASSWORD, PASSWORD]);
        let seen = reset_screens(&mut b, l, &typed);
        assert_eq!(b.sent.len(), 4, "{seen:?}");
        for sent in &b.sent[1..] {
            assert!(SHARES.iter().all(|s| sent.contains(s)));
        }
        assert!(b.sent[3].contains("first.owner") && !b.sent[3].contains("new.owner"));
        let all = seen.join("\n");
        assert!(all.contains(l.t("Hãy kiểm tra tên trước", "Check the name first")));
        assert!(SHARES.iter().all(|s| !all.contains(s)) && !all.contains(PASSWORD));

        // Everything: the shares of before are gone.
        let [one, two, three] = SHARES;
        let mut b = vault(vec![asked(), refused(), done()]);
        let mut typed = ALL.to_vec();
        typed.extend(["1", three, two, one, "first.owner", PASSWORD, PASSWORD]);
        reset_screens(&mut b, l, &typed);
        assert_eq!(b.sent.len(), 3);
        let at = |s: &str| b.sent[2].find(s).unwrap();
        assert!(at(three) < at(two) && at(two) < at(one));
        assert_eq!(b.sent[2].matches("SRV1-").count(), 3);

        // Going back, in the menu and at the first share, sends nothing more.
        for back in [&["2"][..], &["1", "<back>"]] {
            let mut b = vault(vec![asked(), refused()]);
            let mut typed = ALL.to_vec();
            typed.extend(back);
            reset_screens(&mut b, l, &typed);
            assert_eq!(b.sent.len(), 2);
        }
    }
}

type Run = fn(&mut dyn Ui, &mut dyn Backend, Lang) -> io::Result<()>;
/// The two steps that hold the shares of several people.
const HOLDING: [(Run, &str); 2] = [(run, "invalid"), (owner_reset::run, "owner_not_proven")];

/// The holders have typed their shares and left. Whoever comes next finds none of them (attack).
#[test]
fn shares_do_not_wait_at_a_console_that_nobody_uses() {
    for (step, code) in HOLDING {
        for l in [Lang::En, Lang::Vi] {
            // From the second share on, at every question, also after a refusal.
            let mut all = ALL.to_vec();
            all.extend(["0", "first.owner", PASSWORD, PASSWORD]);
            for left_at in 2..all.len() {
                let mut b = vault(vec![asked(), answer(Value::Null, Some(code))]);
                let mut ui = Script::new(&all[..left_at]);
                ui.answers.push_back("<wait>".into());
                step(&mut ui, &mut b, l).unwrap();
                assert!(ui.answers.is_empty() && !ui.held);
                let sent = if left_at < ALL.len() { 1 } else { 2 };
                assert_eq!(b.sent.len(), sent, "left at {left_at}");
                let [.., cleared, last] = &ui.seen[..] else {
                    panic!("{:?}", ui.seen)
                };
                assert_eq!(cleared, "clear");
                assert!(
                    last.contains(l.t("trong 5 phút", "for 5 minutes")),
                    "{last}"
                );
                assert!(last.contains(l.t("Chưa có gì thay đổi", "Nothing was changed")));
            }
        }
    }
}

/// The code has to be typed somewhere else: its screen stays, and so does every screen outside of the step.
#[test]
fn only_the_part_with_the_shares_ends_when_nobody_is_there() {
    struct Watch(Script, Vec<(String, bool)>);
    impl Ui for Watch {
        fn menu_while(
            &mut self,
            t: &str,
            v: &mut dyn FnMut(bool) -> Option<Vec<String>>,
            i: &[String],
        ) -> io::Result<Option<usize>> {
            self.1.push(("menu".into(), self.0.held));
            self.0.menu_while(t, v, i)
        }
        fn input(&mut self, t: &str, h: &[String], s: &str, x: bool) -> io::Result<Option<String>> {
            self.1.push(("input".into(), self.0.held));
            self.0.input(t, h, s, x)
        }
        fn message(&mut self, t: &str, lines: &[String]) -> io::Result<()> {
            self.1.push(("message".into(), self.0.held));
            self.0.message(t, lines)
        }
        fn progress(&mut self, t: &str, line: &str) -> io::Result<()> {
            self.0.progress(t, line)
        }
        fn end_when_idle(&mut self, on: bool) {
            self.0.end_when_idle(on);
        }
    }
    for (step, _) in HOLDING {
        let mut b = vault(vec![asked(), done()]);
        let mut ui = Watch(Script::new(&ALL), vec![]);
        step(&mut ui, &mut b, Lang::En).unwrap();
        assert_eq!(ui.1.first().unwrap(), &("menu".into(), false));
        assert_eq!(ui.1.last().unwrap(), &("message".into(), false));
        let asked = &ui.1[1..ui.1.len() - 1];
        assert_eq!(asked.len(), ALL.len() - 1);
        assert!(asked.iter().all(|(what, held)| what == "input" && *held));
    }
}

/// Guessing the name with the shares of somebody else (attack): five tries, then the shares are gone.
#[test]
fn after_five_refusals_the_shares_have_to_be_typed_again() {
    for (step, code) in HOLDING {
        let mut answers = vec![asked()];
        answers.extend((0..6).map(|_| answer(Value::Null, Some(code))));
        let mut b = vault(answers);
        let mut typed = ALL.to_vec();
        for name in ["guess.2", "guess.3", "guess.4", "guess.5"] {
            typed.extend(["0", name, PASSWORD, PASSWORD]);
        }
        // The first entry is now "Type everything again"; the count starts again with the shares.
        typed.push("0");
        typed.extend(&ALL[1..]);
        typed.push("2");
        let mut ui = Script::new(&typed);
        step(&mut ui, &mut b, Lang::En).unwrap();
        assert!(ui.answers.is_empty(), "{:?}", ui.seen);
        assert_eq!(b.sent.len(), 7);
        let menus: Vec<bool> = ui
            .seen
            .iter()
            .filter(|s| s.contains("Type everything again"))
            .map(|s| s.contains("Keep the shares"))
            .collect();
        assert_eq!(menus, [true, true, true, true, false, true]);
        assert_eq!(
            ui.seen
                .iter()
                .filter(|s| s.contains("the shares are gone"))
                .count(),
            1
        );
    }
}

#[test]
fn the_words_of_the_server_are_shown_only_where_they_are_understood() {
    for (l, shown) in [(Lang::En, true), (Lang::Vi, false)] {
        let mut b = vault(vec![asked(), answer(Value::Null, Some("bad_share"))]);
        let seen = reset_screens(&mut b, l, &ALL);
        assert_eq!(seen.last().unwrap().contains("words of the server"), shown);
    }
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
        let mut typed = ALL.to_vec();
        // Here the person chooses what comes next.
        typed.extend((code == "invalid").then_some("2"));
        let seen = screens(&mut b, Lang::En, &typed);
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
    // What the vault prints is what the console can check.
    assert!(s.iter().all(|s| crate::share::read(s).is_some()));
    let foreign = [&other.shares[0], &other.shares[1], &other.shares[2]];
    let seen = screens(&mut b, Lang::En, &typed(foreign));
    assert!(
        seen.last().unwrap().contains("A share is wrong"),
        "{seen:?}"
    );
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

impl Real {
    /// The shares are confirmed and the setup is over.
    fn finish(&self) {
        let mut set = None;
        for share in &self.shares[..3] {
            let body = json!({ "share": share }).to_string();
            let port = self.running.address.port();
            let path = "/api/v1/init/confirm";
            let a = crate::https::call(port, "POST", path, set.as_ref(), body.as_bytes()).unwrap();
            assert_eq!(a.status, 200);
            set = a.share_set;
        }
        sv_server::first_owner::end(&self.running.app, &sv_core::Context::system("tests")).unwrap();
    }
    /// The only owner gets an end date. The core wants one owner without: here a group of a way that is not set up.
    fn end_the_role(&self) {
        let (vault, by) = (&self.running.app.vault, sv_core::Context::system("tests"));
        let mut role = vault.list_grants(&by).unwrap().remove(0);
        let mut group = role.clone();
        group.id = String::new();
        group.subject_kind = sv_types::SubjectKind::SamlGroup;
        group.subject = "vault-admins".into();
        vault.put_grant(&by, group).unwrap();
        role.expires_at = Some(i64::MAX);
        vault.put_grant(&by, role).unwrap();
    }
}

/// From the menu to the new owner, against the real server: the entry that is shown is the one that is accepted.
#[test]
fn the_entry_of_the_menu_leads_to_the_accepted_recovery() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    for (state, reset) in [
        ("no second factor", true),
        ("switched off", false),
        ("the role ends", false),
    ] {
        let here = real(&rt);
        here.finish();
        let auth = here.running.app.auth().ok().unwrap();
        match state {
            "switched off" => auth
                .sign_in
                .set_local_enabled("first.owner", false)
                .unwrap(),
            "the role ends" => here.end_the_role(),
            _ => {}
        }
        let mut b = vault(vec![]);
        b.socket = Some(sv_server::console::socket(&here.dir.path().join("data")));
        let shown = menu(&mut b);
        assert_eq!(shown.contains(RESET), reset, "{state}: {shown}");
        // The number of the entry, counted from the first one.
        let entries = &shown[shown.rfind(FIRST).unwrap() + 1..];
        let number = entries
            .split('|')
            .position(|e| RECOVERY.ends_with(e))
            .unwrap_or_else(|| panic!("{state}: {shown}"))
            .to_string();
        let [one, two, three, ..] = here.shares.as_slice() else {
            panic!("shares")
        };
        let mut answers = vec![number.as_str()];
        answers.extend(typed([one, two, three]));
        let mut ui = Script::new(&answers);
        console::round(&mut ui, &mut b).unwrap();
        let seen = ui.seen;
        assert!(
            seen[1].contains("No owner can sign in with a local account of the vault."),
            "{state}: {}",
            seen[1]
        );
        assert!(
            seen[seen.len() - 2].contains("Account: new.owner|Enrolment code"),
            "{state}: {}",
            seen[seen.len() - 2]
        );
        rt.block_on(here.running.stop());
    }
}

/// Go on, three shares, the name of the owner, the password twice.
fn reset_screens(b: &mut Vault, l: Lang, answers: &[&str]) -> Vec<String> {
    let mut ui = Script::new(answers);
    crate::owner_reset::run(&mut ui, b, l).unwrap();
    assert!(ui.answers.is_empty(), "not all was asked: {:?}", ui.seen);
    ui.seen
}

#[test]
fn during_the_setup_the_console_shows_the_code_and_no_recovery() {
    let mut b = vault(vec![]);
    b.machine.status.setup_open = true;
    b.state = Some(setting_up());
    let mut ui = Script::new(&["0"]);
    console::round(&mut ui, &mut b).unwrap();
    let shown = &ui.seen[0];
    assert!(shown.contains("Setup code: "), "{shown}");
    assert!(
        shown.contains("Open https://10.0.0.20/ and type this code."),
        "{shown}"
    );
    assert!(
        shown.contains("good until the setup is finished"),
        "{shown}"
    );
    for gone in ["needs recovery", "Recovery: make", "Owner lost"] {
        assert!(!shown.contains(gone), "{gone}: {shown}");
    }
}

#[test]
fn a_reset_of_the_owner_sends_its_own_request_and_shows_the_code_once() {
    let mut b = vault(vec![asked(), done()]);
    let seen = reset_screens(&mut b, Lang::En, &ALL);
    let shown = &seen[seen.len() - 2];
    assert!(
        shown.contains("Account: new.owner|Enrolment code, shown only once: MADE-UP-CODE"),
        "{shown}"
    );
    assert!(
        shown.contains("sign in with this name and the new password"),
        "{shown}"
    );
    assert_eq!(
        seen.iter().filter(|s| s.contains("MADE-UP-CODE")).count(),
        1
    );
    assert_eq!(b.sent.len(), 2);
    assert!(b.sent[1].contains("\"reset_owner\":{") && b.sent[1].contains("\"recover\":null"));
    // What was typed is on no screen.
    assert!(
        !seen
            .iter()
            .any(|s| s.contains(PASSWORD) || s.contains(SHARES[0]))
    );
}

#[test]
fn going_back_from_the_reset_sends_nothing_but_the_question() {
    for answers in [&["0"][..], &["1", SHARES[0], "<back>"][..]] {
        let mut b = vault(vec![asked()]);
        let mut ui = Script::new(answers);
        crate::owner_reset::run(&mut ui, &mut b, Lang::En).unwrap();
        assert_eq!(b.sent.len(), 1, "{:?}", ui.seen);
    }
}

#[test]
fn every_refused_reset_names_the_next_step() {
    let codes = [
        "invalid",
        "owner_not_proven",
        "too_large",
        "not_initialised",
        "setup_not_finished",
        "sealed",
        "restarting",
        "bad_share",
        "something_new",
    ];
    let mut seen_words = std::collections::BTreeSet::new();
    for code in codes {
        let all = json!({ "status": status(false, None), "code": code });
        let mut b = vault(vec![asked(), Ok(serde_json::from_value(all).unwrap())]);
        let mut typed = ALL.to_vec();
        if ["invalid", "owner_not_proven"].contains(&code) {
            // The person chooses what comes next.
            typed.push("2");
        }
        let seen = reset_screens(&mut b, Lang::En, &typed);
        let last = seen
            .iter()
            .rfind(|s| s.contains("Nothing was changed."))
            .unwrap_or_else(|| panic!("{code}: {seen:?}"));
        seen_words.insert(last.clone());
    }
    assert_eq!(seen_words.len(), codes.len());
}

#[test]
fn a_reset_of_a_sealed_silent_or_mute_vault_says_so() {
    for (state, word) in [
        (status(true, None), "open it with the shares first"),
        (Value::Null, "cannot be reached"),
    ] {
        let mut b = vault(vec![]);
        b.answers.push_back(if state.is_null() {
            Err(ErrorKind::ConnectionRefused.into())
        } else {
            Ok(serde_json::from_value(json!({ "status": state })).unwrap())
        });
        let seen = reset_screens(&mut b, Lang::En, &[]);
        assert!(seen.len() == 1 && seen[0].contains(word), "{seen:?}");
    }
    let mut b = vault(vec![asked(), Err(ErrorKind::TimedOut.into())]);
    let seen = reset_screens(&mut b, Lang::En, &ALL);
    assert!(
        seen.last().unwrap().contains("it is not known whether"),
        "{seen:?}"
    );
}
