//! The events of the root helper in the audit chain. The cases are listed in docs/tests/sv-appliance.md.
use crate::samples::World;
use crate::support::Server;
use crate::syslog::{LogServer, codes, content, head, switch_on};
use serde_json::Value;
use std::io::{BufRead as _, BufReader, Write as _};
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use sv_appliance::proto::{Event, Request, Response};
use sv_server::appliance::{Fault, fetch, run, store, take, turn};

#[derive(Default)]
struct Held {
    events: Vec<Event>,
    /// Sent instead of a proper answer.
    raw: Option<Vec<u8>>,
    asked: usize,
}

/// A stand-in for the root helper: the same protocol on a socket, with a list of the test.
struct Helper {
    socket: PathBuf,
    held: Arc<Mutex<Held>>,
    _dir: tempfile::TempDir,
}

impl Helper {
    fn start() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("s");
        let listener = UnixListener::bind(&socket).unwrap();
        let held = Arc::new(Mutex::new(Held::default()));
        let shared = Arc::clone(&held);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let shared = Arc::clone(&shared);
                std::thread::spawn(move || {
                    let mut lines = BufReader::new(stream.try_clone().unwrap()).lines();
                    while let Some(Ok(line)) = lines.next() {
                        let Ok(Request::Events { after }) = serde_json::from_str(&line) else {
                            return;
                        };
                        let answer = {
                            let mut h = shared.lock().unwrap();
                            h.asked += 1;
                            h.raw.clone().unwrap_or_else(|| {
                                let page = h.events.iter().filter(|e| e.seq > after);
                                answer(page.take(500).cloned().collect())
                            })
                        };
                        if stream.write_all(&answer).is_err() || !answer.ends_with(b"\n") {
                            return;
                        }
                    }
                });
            }
        });
        Self {
            socket,
            held,
            _dir: dir,
        }
    }

    fn add(&self, time: i64, action: &str, ok: bool, detail: &str) {
        let mut h = self.held.lock().unwrap();
        let seq = h.events.last().map_or(1, |e| e.seq + 1);
        h.events.push(Event {
            seq,
            time,
            action: action.into(),
            by: "console".into(),
            ok,
            detail: detail.into(),
        });
    }

    /// Another list, as of a new installation: the numbers start at 1 again.
    fn replace(&self, time: i64, count: usize) {
        self.held.lock().unwrap().events.clear();
        for i in 0..count {
            self.add(time, "power.restart", true, &i.to_string());
        }
    }

    fn raw(&self, raw: Option<Vec<u8>>) {
        self.held.lock().unwrap().raw = raw;
    }
}

fn answer(events: Vec<Event>) -> Vec<u8> {
    let mut line = serde_json::to_vec(&Response::Events(events)).unwrap();
    line.push(b'\n');
    line
}

async fn set_up() -> (Server, Helper) {
    let s = Server::start().await;
    s.set_up().await;
    (s, Helper::start())
}

/// What happened at the console arrives once, under its name, is there for the auditor and goes to the log server.
#[tokio::test(flavor = "multi_thread")]
async fn what_happens_at_the_console_is_in_the_audit_once() {
    let w = World::new().await;
    let log = LogServer::start("localhost").await;
    switch_on(&w, &log).await;
    let h = Helper::start();
    let cases = [
        ("console.login", false, ""),
        ("data.unlock", false, "wrong recovery key"),
        ("network.change", true, "1 client networks"),
        ("update.start", true, "downgrade allowed: true"),
    ];
    for (action, ok, detail) in cases {
        h.add(w.s.now(), action, ok, detail);
    }
    assert_eq!(take(w.s.app(), &h.socket), Ok(4));
    assert_eq!(take(w.s.app(), &h.socket), Ok(0));
    for (action, ok, detail) in cases {
        let outcome = if ok { "success" } else { "failure" };
        let path = format!("/api/v1/audit?action=appliance.{action}&outcome={outcome}");
        let found: Value = w.auditor.get(&path).await.is(200).json();
        let items = found["items"].as_array().unwrap();
        assert_eq!(items.len(), 1, "{path}: {found}");
        assert!(items[0].to_string().contains(detail), "{found}");
    }
    log.until(head(&w.s)).await;
    let sent: Vec<String> = log
        .lines
        .lock()
        .unwrap()
        .iter()
        .filter_map(|l| content(l)["action"].as_str().map(str::to_owned))
        .filter(|a| a.starts_with("appliance."))
        .collect();
    assert_eq!(sent, cases.map(|c| format!("appliance.{}", c.0)));
}

/// A stop after the answer, after the write, and two readers at once.
#[tokio::test(flavor = "multi_thread")]
async fn a_stop_between_the_steps_neither_loses_nor_doubles() {
    let s = Server::start().await;
    let shares = s.set_up().await;
    let h = Helper::start();
    let start = head(&s);
    h.add(1, "a.one", true, "");
    h.add(2, "a.two", true, "");
    // Stopped after the answer, before the write.
    drop(fetch(s.app(), &h.socket).unwrap());
    assert_eq!(head(&s), start);
    // Stopped after the write, before the next question.
    let batch = fetch(s.app(), &h.socket).unwrap();
    assert_eq!(store(s.app(), batch), Ok(2));
    let s = s.again().await;
    // Sealed after the restart: the helper is not asked and nothing is a fault.
    let asked = h.held.lock().unwrap().asked;
    h.add(3, "a.three", true, "");
    assert!(turn(s.app(), &h.socket));
    assert_eq!(h.held.lock().unwrap().asked, asked);
    s.shares("/api/v1/unseal", &shares[..3]).await;
    let opened = head(&s);
    assert_eq!(take(s.app(), &h.socket), Ok(1));
    assert_eq!(head(&s), opened + 1);
    // Two at once: the second write is refused as a whole.
    h.add(4, "a.four", true, "");
    let first = fetch(s.app(), &h.socket).unwrap();
    let second = fetch(s.app(), &h.socket).unwrap();
    assert_eq!(store(s.app(), first), Ok(1));
    assert_eq!(store(s.app(), second), Err(Fault::Vault));
    assert_eq!(head(&s), opened + 2);
    assert_eq!(take(s.app(), &h.socket), Ok(0));
}

/// Pages: far more than one answer holds.
#[tokio::test(flavor = "multi_thread")]
async fn five_thousand_events_arrive_once() {
    let (s, h) = set_up().await;
    let long = "\u{10ffff}\"".repeat(128);
    for i in 0..5000 {
        h.add(i, "console.login", false, &long);
    }
    let start = head(&s);
    assert_eq!(take(s.app(), &h.socket), Ok(5000));
    assert_eq!(take(s.app(), &h.socket), Ok(0));
    assert_eq!(head(&s), start + 5000);
}

/// A new installation, a restored backup, a lost end of the file: nothing new is held back and nothing repeats.
#[tokio::test(flavor = "multi_thread")]
async fn numbers_that_start_again() {
    let (s, h) = set_up().await;
    h.replace(10, 3);
    assert_eq!(take(s.app(), &h.socket), Ok(3));
    // A shorter list, then a longer one of yet another installation.
    for (time, count) in [(20, 1), (30, 7)] {
        h.replace(time, count);
        assert_eq!(take(s.app(), &h.socket), Ok(count));
        assert_eq!(take(s.app(), &h.socket), Ok(0));
    }
    // The end of the file is lost and its number used again.
    h.held.lock().unwrap().events.pop();
    h.add(31, "power.shutdown", true, "");
    let held = h.held.lock().unwrap().events.len();
    assert_eq!(take(s.app(), &h.socket), Ok(held));
    assert_eq!(take(s.app(), &h.socket), Ok(0));
}

/// Damaged, endless, too large or out of order: nothing is stored, the server goes on, the dashboard warns after
/// some minutes, and everything arrives when the helper answers again.
#[tokio::test(flavor = "multi_thread")]
async fn an_answer_that_cannot_be_trusted() {
    let w = World::new().await;
    let h = Helper::start();
    h.add(
        1,
        "network.change\n../x",
        true,
        &format!("a\r\nb{}", "c".repeat(4000)),
    );
    let good = h.held.lock().unwrap().events[0].clone();
    let many = (1..=501).map(|seq| Event {
        seq,
        ..good.clone()
    });
    let start = head(&w.s);
    let bad = [
        b"not an answer\n".to_vec(),
        vec![b'['; 5 * 1024 * 1024],
        b"{\"error\":{\"code\":\"denied\",\"message\":\"no\"}}\n".to_vec(),
        answer(vec![good.clone(), good.clone()]),
        answer(many.collect()),
    ];
    for raw in bad {
        h.raw(Some(raw));
        assert_eq!(take(w.s.app(), &h.socket), Err(Fault::Answer));
    }
    let away = h.socket.with_file_name("nobody");
    assert_eq!(take(w.s.app(), &away), Err(Fault::Helper));
    assert!(!turn(w.s.app(), &h.socket));
    assert_eq!(head(&w.s), start);
    let code = "appliance_events".to_owned();
    assert!(!codes(&w).await.contains(&code));
    w.s.clock.advance(6 * 60 * 1000);
    assert!(!turn(w.s.app(), &away));
    assert!(codes(&w).await.contains(&code));
    h.raw(None);
    let start = head(&w.s);
    assert!(turn(w.s.app(), &h.socket));
    assert!(!codes(&w).await.contains(&code));
    assert_eq!(head(&w.s), start + 1);
    let path = "/api/v1/audit?action=appliance.network.change..x";
    let found: Value = w.auditor.get(path).await.is(200).json();
    let items = found["items"].as_array().unwrap();
    assert_eq!(items.len(), 1, "{found}");
    let text = items[0].to_string();
    assert!(!text.contains("\\n") && text.len() < 2000, "{text}");
}

/// The task itself: it takes over without being asked and ends with the server.
#[tokio::test(flavor = "multi_thread")]
async fn the_task_takes_over_and_stops() {
    let (s, h) = set_up().await;
    let start = head(&s);
    h.add(1, "console.login", true, "");
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let task = tokio::spawn(run(Arc::clone(s.app()), h.socket.clone(), stopped));
    for _ in 0..200 {
        if head(&s) > start {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(head(&s), start + 1);
    stop.send_replace(true);
    task.await.unwrap();
}
