//! The copies outside the machine (docs/tests/outside.md, S). The server there is a list in memory; the way over
//! SSH is tested in `sv-rotate`.
use crate::people::Person;
use crate::support::Server;
use hyper::Method;
use serde_json::{Value, json};
use std::sync::{Arc, Mutex};
use sv_core::Context;
use sv_rotate::sftp::Failed;
use sv_server::config_changes::{Change, Step, Write};
use sv_server::error::Fail;
use sv_server::outside::{Sink, due, failing, note_failure, save, send, view};
use sv_server::state::App;
use sv_types::outside::OutsidePut;
use time::OffsetDateTime;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncSeek, AsyncSeekExt as _};

const DAY: i64 = 86_400_000;

/// On the third day of a month: no test crosses the end of a month that it does not mean.
async fn started() -> Server {
    let s = Server::start().await;
    let day = || {
        OffsetDateTime::from_unix_timestamp(s.now() / 1000)
            .unwrap()
            .day()
    };
    while day() != 3 {
        s.clock.advance(DAY);
    }
    s
}

/// Saved without a second person.
fn alone(_: Change<'_, OutsidePut>) -> Result<Step, Fail> {
    Ok(Step::Write(Write::default()))
}

#[derive(Default)]
struct Files {
    there: Mutex<Vec<(String, Vec<u8>)>>,
    away: Mutex<bool>,
}

impl Sink for Files {
    async fn put<R>(
        &self,
        name: &str,
        _stamp: i64,
        data: &mut R,
        size: u64,
        _sha256: &str,
    ) -> Result<bool, Failed>
    where
        R: AsyncRead + AsyncSeek + Unpin + Send,
    {
        if *self.away.lock().unwrap() {
            return Err(Failed {
                step: "write",
                why: "the disk there is full".to_owned(),
            });
        }
        data.rewind().await.unwrap();
        let mut all = Vec::new();
        data.read_to_end(&mut all).await.unwrap();
        assert_eq!(all.len() as u64, size);
        self.there.lock().unwrap().push((name.to_owned(), all));
        Ok(true)
    }
}

impl Files {
    fn names(&self) -> Vec<String> {
        let there = self.there.lock().unwrap();
        there.iter().map(|(n, _)| n.clone()).collect()
    }
}

pub fn target(host: &str, directory: &str) -> Value {
    json!({
        "enabled": true, "host": host, "port": 22, "user": "vault", "directory": directory,
        "by_key": false, "host_key": "ssh-ed25519 SHA256:madeUpForATest",
        "password": "made up sftp password",
    })
}

async fn set(s: &Server, owner: &Person, body: &Value) -> u16 {
    owner.step_up(s).await;
    let r = owner.client.json(Method::PUT, "/api/v1/outside", body);
    r.await.status.as_u16()
}

fn backup(s: &Server) {
    let ctx = Context::system("test");
    sv_server::backup::create(s.app(), &ctx, Some(7)).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn the_owner_sets_the_target_and_no_secret_comes_back() {
    let s = Server::with_directory().await;
    let owner = s.owner().await;
    let ann = s.person("ann").await;
    let body = target("files.example.test", "in/vault");
    assert_eq!(set(&s, &ann, &body).await, 403);
    s.clock.advance(6 * 60_000);
    let without = owner.client.json(Method::PUT, "/api/v1/outside", &body);
    assert_eq!(without.await.status.as_u16(), 403);
    assert_eq!(set(&s, &owner, &body).await, 200);
    let text = owner.get("/api/v1/outside").await.is(200).text();
    assert!(!text.contains("made up sftp password"));
    assert!(text.contains("\"has_password\":true"));
    // Another server gets the password only if it is typed for it.
    let mut other = target("other.example.test", "in/vault");
    other["password"] = Value::Null;
    assert_eq!(set(&s, &owner, &other).await, 400);
    other["enabled"] = json!(false);
    assert_eq!(set(&s, &owner, &other).await, 200);
    assert!(!view(s.app()).unwrap().has_password);
}

#[tokio::test(flavor = "multi_thread")]
async fn bad_places_and_the_vault_itself_are_refused() {
    let s = started().await;
    let owner = s.owner().await;
    for (host, directory) in [
        ("files.example.test", "in/../../etc"),
        ("files.example.test", "a\nb"),
        ("files example", "in"),
        ("user@files.example.test", "in"),
    ] {
        assert_eq!(set(&s, &owner, &target(host, directory)).await, 400);
    }
    assert_eq!(set(&s, &owner, &target("localhost", "in")).await, 200);
    owner.step_up(&s).await;
    let r = owner.post("/api/v1/outside/test", &json!({})).await.is(200);
    assert_eq!(r.json()["ok"], false);
    let why = r.json()["message"].as_str().unwrap().to_owned();
    assert!(why.contains("leads back"), "{why}");
}

#[tokio::test(flavor = "multi_thread")]
async fn backups_go_oldest_first_and_a_failure_waits_longer_each_time() {
    let s = started().await;
    let owner = s.owner().await;
    assert_eq!(
        set(&s, &owner, &target("files.example.test", "in")).await,
        200
    );
    let (app, files) = (s.app(), Arc::new(Files::default()));
    backup(&s);
    s.clock.advance(DAY);
    backup(&s);
    *files.away.lock().unwrap() = true;
    let minute = 60_000;
    for wait in [1, 2, 4] {
        assert!(due(app).unwrap());
        let why = send(app, files.as_ref()).await.unwrap_err();
        note_failure(app, &why).unwrap();
        s.clock.advance(wait * minute - 1);
        assert!(!due(app).unwrap());
        s.clock.advance(1);
    }
    assert_eq!(failing(app).unwrap(), Some(3));
    for _ in 0..20 {
        let why = send(app, files.as_ref()).await.unwrap_err();
        note_failure(app, &why).unwrap();
    }
    s.clock.advance(DAY);
    assert!(due(app).unwrap(), "never longer than a day");
    *files.away.lock().unwrap() = false;
    send(app, files.as_ref()).await.unwrap();
    let names = files.names();
    assert_eq!(names.len(), 2, "{names:?}");
    assert!(names[0] < names[1] && names[0].ends_with(".svbak"));
    assert_eq!(failing(app).unwrap(), None);
    let seen = view(app).unwrap();
    assert!(seen.copies.len() == 2 && seen.copies.iter().all(|c| c.checked));
    // Sent once.
    send(app, files.as_ref()).await.unwrap();
    assert_eq!(files.names().len(), 2);
    assert!(!due(app).unwrap());
}

/// The first line of an export names the key that signed it.
fn verifies(file: &[u8]) -> u64 {
    let head = file.split(|b| *b == b'\n').next().unwrap();
    let head: Value = serde_json::from_slice(head).unwrap();
    let key = head["public_key"].as_str().unwrap();
    let info = sv_core::verify_archive(&mut &file[..], key).unwrap();
    info.records
}

#[tokio::test(flavor = "multi_thread")]
async fn months_are_archived_in_order_and_once() {
    let s = started().await;
    let owner = s.owner().await;
    assert_eq!(
        set(&s, &owner, &target("files.example.test", "in")).await,
        200
    );
    let (app, files) = (s.app(), Arc::new(Files::default()));
    send(app, files.as_ref()).await.unwrap();
    assert!(files.names().is_empty(), "no month is over");
    assert!(!due(app).unwrap());
    // The server there is away over two ends of a month.
    *files.away.lock().unwrap() = true;
    for _ in 0..2 {
        s.clock.advance(31 * DAY);
        backup(&s);
        assert!(send(app, files.as_ref()).await.is_err());
    }
    *files.away.lock().unwrap() = false;
    send(app, files.as_ref()).await.unwrap();
    let there = files.there.lock().unwrap().clone();
    let months: Vec<_> = there
        .iter()
        .filter(|(n, _)| n.starts_with("sr-vault-audit-"))
        .collect();
    assert_eq!(months.len(), 2, "{:?}", files.names());
    assert!(months[0].0 < months[1].0);
    for (_, file) in &months {
        assert!(verifies(file) > 0);
    }
    assert!(view(app).unwrap().archived.is_some());
    send(app, files.as_ref()).await.unwrap();
    assert_eq!(files.names().len(), there.len());
}

/// While a file is on its way, the owner saves other settings.
struct Moves {
    app: Arc<App>,
    to: Value,
    refuse: bool,
    files: Files,
}

impl Sink for Moves {
    async fn put<R>(
        &self,
        name: &str,
        stamp: i64,
        data: &mut R,
        size: u64,
        sha256: &str,
    ) -> Result<bool, Failed>
    where
        R: AsyncRead + AsyncSeek + Unpin + Send,
    {
        let new = serde_json::from_value(self.to.clone()).unwrap();
        save(&self.app, &Context::system("test"), &new, alone).unwrap();
        if self.refuse {
            return Err(Failed {
                step: "write",
                why: "made up".to_owned(),
            });
        }
        self.files.put(name, stamp, data, size, sha256).await
    }
}

/// S6
#[tokio::test(flavor = "multi_thread")]
async fn another_target_or_switching_off_ends_a_run_without_a_note() {
    let s = started().await;
    // Sets the vault up. The settings are saved directly: a sign-in does not last a month.
    s.owner().await;
    let first = target("files.example.test", "in");
    let second = target("other.example.test", "in");
    let mut off = first.clone();
    off["enabled"] = json!(false);
    let app = s.app();
    let set = |body: &Value| {
        let new = serde_json::from_value(body.clone()).unwrap();
        save(app, &Context::system("test"), &new, alone).unwrap();
    };
    set(&first);
    backup(&s);
    s.clock.advance(33 * DAY);
    backup(&s);
    for (to, refuse) in [(&off, false), (&second, true), (&second, false)] {
        set(&first);
        let sink = Moves {
            app: app.clone(),
            to: to.clone(),
            refuse,
            files: Files::default(),
        };
        send(app, &sink).await.unwrap();
        assert_eq!(sink.files.names().len(), usize::from(!refuse));
        let seen = view(app).unwrap();
        assert_eq!((seen.copies.len(), seen.failures), (0, 0));
        assert_eq!(seen.archived, None);
    }
    let files = Arc::new(Files::default());
    send(app, files.as_ref()).await.unwrap();
    let names = files.names();
    let months = names.iter().filter(|n| n.ends_with(".jsonl")).count();
    assert_eq!((names.len(), months), (3, 1), "{names:?}");
}

/// S10
#[tokio::test(flavor = "multi_thread")]
async fn a_server_built_again_gets_all_files_again() {
    let s = started().await;
    let owner = s.owner().await;
    let mut body = target("files.example.test", "in");
    assert_eq!(set(&s, &owner, &body).await, 200);
    backup(&s);
    send(s.app(), &Files::default()).await.unwrap();
    body["host_key"] = json!("ssh-ed25519 SHA256:anotherOneForATest");
    // The same server still has the same password.
    body["password"] = Value::Null;
    assert_eq!(set(&s, &owner, &body).await, 200);
    assert!(view(s.app()).unwrap().has_password);
    let files = Files::default();
    send(s.app(), &files).await.unwrap();
    assert_eq!(files.names().len(), 1);
}

/// A server that never takes the file of the first name that it sees, until it is repaired.
#[derive(Default)]
struct Stuck {
    name: Mutex<Option<String>>,
    repaired: Mutex<bool>,
    files: Files,
}

impl Sink for Stuck {
    async fn put<R>(
        &self,
        name: &str,
        stamp: i64,
        data: &mut R,
        size: u64,
        sha256: &str,
    ) -> Result<bool, Failed>
    where
        R: AsyncRead + AsyncSeek + Unpin + Send,
    {
        let stuck = self
            .name
            .lock()
            .unwrap()
            .get_or_insert_with(|| name.to_owned())
            == name;
        if stuck && !*self.repaired.lock().unwrap() {
            return Err(Failed {
                step: "rename",
                why: "made up".to_owned(),
            });
        }
        self.files.put(name, stamp, data, size, sha256).await
    }
}

/// S7
#[tokio::test(flavor = "multi_thread")]
async fn one_file_that_cannot_be_sent_holds_no_other_back() {
    let s = started().await;
    let owner = s.owner().await;
    let there = target("files.example.test", "in");
    assert_eq!(set(&s, &owner, &there).await, 200);
    let (app, sink) = (s.app(), Arc::new(Stuck::default()));
    backup(&s);
    for run in 1..=2 {
        s.clock.advance(DAY);
        backup(&s);
        let why = send(app, sink.as_ref()).await.unwrap_err();
        note_failure(app, &why).unwrap();
        assert_eq!(sink.files.names().len(), run);
        assert_eq!(view(app).unwrap().failures as usize, run);
    }
    *sink.repaired.lock().unwrap() = true;
    send(app, sink.as_ref()).await.unwrap();
    assert_eq!(sink.files.names().len(), 3);
    assert_eq!(view(app).unwrap().failures, 0);
}

/// S8
#[tokio::test(flavor = "multi_thread")]
async fn sign_in_with_the_key_and_no_key_is_an_error_and_not_the_password() {
    let s = started().await;
    let owner = s.owner().await;
    let mut body = target("files.example.test", "in");
    body["by_key"] = json!(true);
    body["enabled"] = json!(false);
    assert_eq!(set(&s, &owner, &body).await, 200);
    owner.step_up(&s).await;
    let r = owner.post("/api/v1/outside/test", &json!({})).await.is(200);
    let why = r.json()["message"].as_str().unwrap().to_owned();
    assert!(why.contains("no key of the vault"), "{why}");
}

/// S9, a try that waits
#[tokio::test(flavor = "multi_thread")]
async fn a_failure_noted_while_the_clock_ran_ahead_holds_nothing_back() {
    let s = started().await;
    let owner = s.owner().await;
    let there = target("files.example.test", "in");
    assert_eq!(set(&s, &owner, &there).await, 200);
    let app = s.app();
    backup(&s);
    s.clock.advance(365 * DAY);
    let why = Failed {
        step: "write",
        why: "made up".to_owned(),
    };
    note_failure(app, &why).unwrap();
    assert!(!due(app).unwrap());
    s.clock.advance(-365 * DAY);
    assert!(due(app).unwrap());
}

/// S9, the months
#[tokio::test(flavor = "multi_thread")]
async fn the_months_go_on_after_a_clock_that_ran_ahead() {
    let s = started().await;
    let owner = s.owner().await;
    let there = target("files.example.test", "in");
    assert_eq!(set(&s, &owner, &there).await, 200);
    let (app, files) = (s.app(), Arc::new(Files::default()));
    s.clock.advance(365 * DAY);
    backup(&s);
    send(app, files.as_ref()).await.unwrap();
    s.clock.advance(-365 * DAY);
    backup(&s);
    s.clock.advance(62 * DAY);
    let months = || {
        let names = files.names();
        names.iter().filter(|n| n.ends_with(".jsonl")).count()
    };
    let before = months();
    send(app, files.as_ref()).await.unwrap();
    assert!(months() > before, "{:?}", files.names());
}
