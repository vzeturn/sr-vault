//! Setting up first, then strict (docs/tests/sv-server.md, P1 to P11 and P13): every way of a first owner into the vault, and what
//! does not change for a vault in use. The attacks are in setting_up_attacks.rs.
use crate::auth::{ENROL, TOTP};
use crate::people::Person;
use crate::recovery::console;
use crate::samples::{Disk, VALUE, World, on_disk};
use crate::support::*;
use hyper::Method;
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Mutex, OnceLock};
use sv_auth::Secret;
use sv_auth::clock::ManualClock;
use sv_auth::totp::code_for_tests;
use sv_core::{Context, KvOp, SecretBytes, ShareOptions};
use sv_server::machine::{Machine, MachineError};
use sv_types::{SubjectKind, SystemRole};

pub const PROGRESS: &str = "/api/v1/setup/progress";
pub const SETUP_OWNER: &str = "/api/v1/setup/owner";
pub const CLOCK: &str = "/api/v1/setup/clock";
pub const AGAIN: &str = "/api/v1/setup/again";
pub const RESTART: &str = "/api/v1/setup/restart";
pub const FINISH: &str = "/api/v1/setup/finish";
const ME: &str = "/api/v1/auth/me";
pub const HOUR_MS: i64 = 3_600_000;
pub const OTHER: &str = "right.owner";
pub const OTHER_PASSWORD: &str = "another made up password of an owner";

/// A machine with a clock that can be set, as the appliance has one.
#[derive(Default)]
pub struct TestMachine {
    pub clock: OnceLock<Arc<ManualClock>>,
    pub restarts: AtomicUsize,
    /// The lists of servers, in order.
    pub ways: Mutex<Vec<Vec<SocketAddr>>>,
    /// The machine does not do what it is asked.
    pub broken: AtomicBool,
}
impl TestMachine {
    pub fn of(clock: Arc<ManualClock>) -> Self {
        Self {
            clock: OnceLock::from(clock),
            ..Self::default()
        }
    }
}
impl Machine for TestMachine {
    fn restart(&self) -> Result<(), MachineError> {
        self.restarts.fetch_add(1, SeqCst);
        Ok(())
    }
    fn set_clock(&self, time: i64) -> Result<(), MachineError> {
        self.clock.get().ok_or(MachineError::Failed)?.set(time);
        Ok(())
    }
    fn let_out(&self, servers: &[SocketAddr]) -> Result<(), MachineError> {
        if self.broken.load(SeqCst) {
            return Err(MachineError::Failed);
        }
        self.ways.lock().unwrap().push(servers.to_vec());
        Ok(())
    }
}

impl Server {
    pub async fn on_a_machine() -> (Self, Arc<TestMachine>) {
        let machine = Arc::new(TestMachine::default());
        let hook = Arc::clone(&machine);
        let s = Self::with_hooks(|_| {}, |h| h.machine = Some(hook)).await;
        assert!(machine.clock.set(s.clock.clone()).is_ok());
        (s, machine)
    }
    pub fn file(&self, name: &str) -> PathBuf {
        self.dir.path().join("data").join(name)
    }
    /// The second factor with the setup code, also when there is one already.
    pub async fn enrol_anew(&self, name: &str, password: &str, code: &str) -> Person {
        let c = self.client();
        let first = self.password("local", name, password).await.is(200).json();
        let body = json!({ "ticket": first["ticket"], "enrol_code": code });
        let begun = c.post(ENROL, &body).await.is(200).json();
        let secret = begun["secret_base32"].as_str().unwrap().to_owned();
        let digits = code_for_tests(&secret, self.now()).unwrap();
        let body = json!({ "ticket": begun["ticket"], "code": digits });
        let r = c.post(TOTP, &body).await.is(200);
        Person::from(&c, &r, secret)
    }
    pub async fn owner_again(&self, name: &str, password: &str, p: &Person) -> Person {
        let r = self.sign_in("local", name, password, p).await.is(200);
        Person::from(&self.client(), &r, p.totp.clone())
    }
    /// Another process on the same files, opened again.
    pub async fn reopened(self, shares: &[String]) -> Self {
        let s = self.again().await;
        let last = s.shares("/api/v1/unseal", &shares[..3]).await;
        assert_eq!(last.json()["sealed"], false);
        s
    }
    /// What the first page of the setup shows, to anybody.
    pub async fn setup_is_at(&self, done: &[&str], next: Option<&str>) {
        let p = self.client().get(PROGRESS).await.is(200).json();
        assert_eq!(p["open"], true, "{p}");
        assert_eq!(p["done"], json!(done), "{p}");
        assert_eq!(p["next"], json!(next), "{p}");
    }
    pub async fn setup_is_over(&self) {
        assert!(!self.file("setup-code").exists());
        let p = self.client().get(PROGRESS).await.is(200).json();
        let closed = json!({ "open": false, "done": [], "next": null, "can_restart": false,
            "can_set_clock": false });
        assert_eq!(p, closed);
        let status = self.client().get("/api/v1/status").await.is(200).json();
        assert_eq!(status["setup_open"], false);
    }
    pub fn vaults_beside(&self) -> Vec<PathBuf> {
        let all = std::fs::read_dir(self.dir.path().join("data")).unwrap();
        all.map(|e| e.unwrap().path())
            .filter(|p| p.to_string_lossy().contains("vault.redb.before"))
            .collect()
    }
}

pub fn new_owner_body(code: &str, name: &str, password: &str) -> Value {
    json!({ "setup_code": code, "owner_username": name, "owner_password": password })
}

const SHARES: &str = "shares";
const FACTOR: &str = "second_factor";
const REOPENED: &str = "reopened";
const SIGNED_IN: &str = "signed_in_again";

/// All the way to the last step of the setup.
pub async fn ready(s: Server) -> (Server, Person, Vec<String>) {
    let code = s.setup_code();
    let shares = s.set_up_open().await;
    let owner = s.enrol("local", OWNER, PASSWORD, &code).await;
    let s = s.reopened(&shares).await;
    let owner = s.owner_again(OWNER, PASSWORD, &owner).await;
    (s, owner, shares)
}

/// The same on a disk that can be looked at and can fail.
pub async fn ready_on(disk: &Disk) -> (Server, Person, Vec<String>) {
    let s = on_disk(disk).await;
    let code = s.setup_code();
    let shares = s.set_up_open().await;
    let owner = s.enrol("local", OWNER, PASSWORD, &code).await;
    let now = s.now();
    s.running.stop().await;
    let s = crate::recovery::start(disk, now, &shares).await;
    let owner = s.owner_again(OWNER, PASSWORD, &owner).await;
    (s, owner, shares)
}

/// What a route that takes the setup code is asked.
pub fn body_of(route: &str, code: &str, time: i64) -> Value {
    match route {
        SETUP_OWNER => new_owner_body(code, OTHER, OTHER_PASSWORD),
        CLOCK => json!({ "setup_code": code, "time": time }),
        AGAIN | RESTART => json!({ "setup_code": code }),
        other => panic!("{other} takes no setup code"),
    }
}

/// P1, P3 and P8: the whole way, each step asked by somebody who was not there before.
#[tokio::test(flavor = "multi_thread")]
async fn the_first_owner_comes_all_the_way_with_the_setup_code() {
    let s = Server::start().await;
    s.setup_is_at(&[], Some(SHARES)).await;
    let code = s.setup_code();
    // The browser was closed before the shares were written down: once more from the start.
    s.init().await;
    s.setup_is_at(&[], Some(SHARES)).await;
    assert_eq!(s.setup_code(), code);
    let shares = s.set_up_open().await;
    s.setup_is_at(&[SHARES], Some(FACTOR)).await;

    // Closed with the picture of the second factor on the screen.
    let first = s.password("local", OWNER, PASSWORD).await.is(200).json();
    let body = json!({ "ticket": first["ticket"], "enrol_code": code });
    s.client().post(ENROL, &body).await.is(200);
    s.setup_is_at(&[SHARES], Some(FACTOR)).await;
    let owner = s.enrol("local", OWNER, PASSWORD, &code).await;
    s.setup_is_at(&[SHARES, FACTOR], Some(REOPENED)).await;
    // A sign-in without a restart shows nothing new.
    s.owner_again(OWNER, PASSWORD, &owner).await;
    s.setup_is_at(&[SHARES, FACTOR], Some(REOPENED)).await;

    let s = s.again().await;
    s.setup_is_at(&[SHARES], Some(REOPENED)).await;
    s.shares("/api/v1/unseal", &shares[..3]).await;
    s.setup_is_at(&[SHARES, FACTOR, REOPENED], Some(SIGNED_IN))
        .await;
    let owner = s.owner_again(OWNER, PASSWORD, &owner).await;
    s.setup_is_at(&[SHARES, FACTOR, REOPENED, SIGNED_IN], None)
        .await;
    assert_eq!(s.setup_code(), code);

    owner.post(FINISH, &Value::Null).await.is(204);
    s.setup_is_over().await;
    assert_eq!(s.audit("setup.finish").len(), 1);
    // The session goes on, and the vault is in use.
    owner.get("/api/v1/dashboard").await.is(200);

    // P8: a further person gets the code from an administrator, not from the console.
    owner.step_up(&s).await;
    let body = json!({ "username": "ann.admin", "display": "", "roles": ["admin"], "password": OTHER_PASSWORD,
        "enabled": true });
    let made = owner.post("/api/v1/local-accounts", &body).await.is(200);
    let made = made.json();
    assert_eq!(made["username"], "ann.admin");
    assert!(made["expires_at"].as_i64().unwrap() > s.now());
    let one = made["enrol_code"].as_str().unwrap();

    // P11: a second code ends the first one.
    owner.step_up(&s).await;
    let ask = json!({ "username": "ann.admin" });
    let two = owner.post("/api/v1/auth/enrol-codes", &ask).await.is(200);
    let two = two.json()["code"].as_str().unwrap().to_owned();
    let t = s.password("local", "ann.admin", OTHER_PASSWORD).await;
    let body = json!({ "ticket": t.is(200).json()["ticket"], "enrol_code": one });
    s.client().post(ENROL, &body).await.fails(401, "bad_code");
    s.enrol("local", "ann.admin", OTHER_PASSWORD, &two).await;

    // It stays finished.
    let s = s.reopened(&shares).await;
    s.setup_is_over().await;
}

/// P11: the code in the answer works.
#[tokio::test]
async fn a_new_account_starts_with_the_code_of_its_answer() {
    let s = Server::start().await;
    let owner = s.owner().await;
    owner.step_up(&s).await;
    let body = json!({ "username": "ann.admin", "display": "", "roles": ["admin"], "password": OTHER_PASSWORD,
        "enabled": true });
    let made = owner.post("/api/v1/local-accounts", &body).await.is(200);
    let code = made.json()["enrol_code"].as_str().unwrap().to_owned();
    s.enrol("local", "ann.admin", OTHER_PASSWORD, &code).await;
}

/// P2: any time, after a restart, and again. Only the newest second factor is good.
#[tokio::test(flavor = "multi_thread")]
async fn the_setup_code_has_no_end_and_works_again() {
    let s = Server::start().await;
    let code = s.setup_code();
    let shares = s.set_up_open().await;
    s.clock.advance(25 * HOUR_MS);
    let mut before = s.enrol_anew(OWNER, PASSWORD, &code).await;
    let mut s = s;
    for later in [HOUR_MS, 30 * 24 * HOUR_MS] {
        s.clock.advance(later);
        s = s.reopened(&shares).await;
        assert_eq!(s.setup_code(), code);
        let now = s.enrol_anew(OWNER, PASSWORD, &code).await;
        let r = s.sign_in("local", OWNER, PASSWORD, &before).await;
        r.fails(401, "bad_code");
        s.clock.advance(HOUR_MS);
        s.owner_again(OWNER, PASSWORD, &now).await;
        before = now;
    }
}

/// P4: a wrong name, a forgotten password, a lost phone. The one before is nobody after it, whatever it had.
#[tokio::test(flavor = "multi_thread")]
async fn the_setup_code_makes_the_owner_anew() {
    for (name, password) in [
        (OWNER, OTHER_PASSWORD),
        (OTHER, OTHER_PASSWORD),
        (OTHER, PASSWORD),
    ] {
        let s = Server::start().await;
        let code = s.setup_code();
        let shares = s.set_up_open().await;
        let old = s.enrol("local", OWNER, PASSWORD, &code).await;
        let half = s.password("local", OWNER, PASSWORD).await.is(200).json();
        // Somebody tried until the address had to wait. The console knows better.
        let mut last = 0;
        for _ in 0..40 {
            let r = s.password("local", OWNER, "not the password at all").await;
            last = r.status.as_u16();
        }
        assert_eq!(last, 429);
        let body = new_owner_body(&code, name, password);
        s.client().post(SETUP_OWNER, &body).await.is(204);
        s.setup_is_at(&[SHARES], Some(FACTOR)).await;
        assert_eq!(s.setup_code(), code);

        // The session, the open step and the account of before give nothing.
        old.get(ME).await.fails(401, "unauthenticated");
        let body = json!({ "ticket": half["ticket"], "code": old.code(&s) });
        let r = s.client().post(TOTP, &body).await;
        assert_eq!(r.status.as_u16(), 401);
        s.password("local", OWNER, PASSWORD)
            .await
            .fails(401, "bad_credentials");

        let ctx = Context::system("test");
        let auth = s.app().auth().unwrap();
        let accounts = auth.local.list().unwrap();
        assert_eq!(accounts.len(), 1);
        assert_eq!(accounts[0].username, name);
        let grants = s.app().vault.list_grants(&ctx).unwrap();
        assert_eq!(grants.len(), 1);
        assert!(grants[0].subject.ends_with(&accounts[0].id));
        assert_eq!(grants[0].system_role, Some(SystemRole::Owner));
        drop(auth);

        // And the way goes on to its end.
        let new = s.enrol("local", name, password, &code).await;
        let s = s.reopened(&shares).await;
        let new = s.owner_again(name, password, &new).await;
        new.post(FINISH, &json!({})).await.is(204);
        s.setup_is_over().await;
    }
}

/// P4: a password that is too short changes nothing.
#[tokio::test]
async fn a_new_owner_with_a_bad_password_leaves_the_old_one() {
    let s = Server::start().await;
    let code = s.setup_code();
    s.set_up_open().await;
    let old = s.enrol("local", OWNER, PASSWORD, &code).await;
    for (name, password) in [(OTHER, "short"), ("", OTHER_PASSWORD), (OWNER, "")] {
        let body = new_owner_body(&code, name, password);
        let r = s.client().post(SETUP_OWNER, &body).await;
        assert_eq!(r.status.as_u16(), 400, "{}", r.text());
    }
    old.get(ME).await.is(200);
}

/// P5: with an open vault and with a sealed one, as when the shares are lost.
#[tokio::test(flavor = "multi_thread")]
async fn the_setup_starts_again_from_nothing() {
    for sealed in [false, true] {
        let mut s = Server::start().await;
        let code = s.setup_code();
        let shares = s.set_up_open().await;
        s.enrol("local", OWNER, PASSWORD, &code).await;
        if sealed {
            s = s.again().await;
        }
        let body = json!({ "setup_code": code });
        s.client().post(AGAIN, &body).await.is(204);
        // Until the restart nothing more happens to this vault.
        let body = new_owner_body(&code, OTHER, OTHER_PASSWORD);
        let r = s.client().post(SETUP_OWNER, &body).await;
        r.fails(503, "restarting");

        let s = s.again().await;
        let status = s.client().get("/api/v1/status").await.is(200).json();
        assert_eq!(status["initialised"], false);
        s.setup_is_at(&[], Some(SHARES)).await;
        assert_ne!(s.setup_code(), code);
        let beside = s.vaults_beside();
        assert_eq!(beside.len(), 1, "{sealed}");
        // PA2: the code of before is worth nothing now.
        let body = json!({ "setup_code": code });
        let r = s.client().post(AGAIN, &body).await;
        assert_eq!(r.code(), "bad_setup_code");

        // The old file is whole: its shares open it.
        let copy = tempfile::tempdir().unwrap();
        std::fs::copy(&beside[0], copy.path().join("vault.redb")).unwrap();
        let options = sv_core::Options {
            lasting: sv_server::state::lasting(),
            ..Default::default()
        };
        let vault = sv_server::setup::open_vault(copy.path(), options).unwrap();
        for share in &shares[..3] {
            vault.unseal_share(&Context::system("test"), share).unwrap();
        }
        assert!(!vault.status().sealed);

        let (s, owner, _) = ready(s).await;
        owner.post(FINISH, &Value::Null).await.is(204);
        s.setup_is_over().await;
        assert_eq!(s.vaults_beside().len(), 1);
    }
}

/// P13: the way back of the manual. Who can write to the disk of the machine puts the code file of a finished setup back
/// while the vault is sealed, and has it put aside. Under the name of a restored vault it takes its place again.
#[tokio::test(flavor = "multi_thread")]
async fn a_vault_that_was_put_aside_comes_back() {
    let (s, owner, shares) = ready(Server::start().await).await;
    let code = s.setup_code();
    let file = std::fs::read(s.file("setup-code")).unwrap();
    owner.post(FINISH, &Value::Null).await.is(204);
    let write = |dir: &Path| std::fs::write(dir.join("setup-code"), &file).unwrap();
    let s = s.again_after(write).await;
    let body = json!({ "setup_code": code });
    s.client().post(AGAIN, &body).await.is(204);
    let s = s.again().await;
    let status = s.client().get("/api/v1/status").await.is(200).json();
    assert_eq!(status["initialised"], false);

    let beside = s.vaults_beside();
    assert_eq!(beside.len(), 1);
    let back = |dir: &Path| std::fs::rename(&beside[0], dir.join("vault.redb.restored")).unwrap();
    let s = s.again_after(back).await.reopened(&shares).await;
    s.setup_is_over().await;
    s.owner_again(OWNER, PASSWORD, &owner).await;
}

/// P5: before the shares are confirmed too.
#[tokio::test(flavor = "multi_thread")]
async fn a_vault_without_confirmed_shares_can_be_put_aside() {
    let s = Server::start().await;
    s.init().await;
    let body = json!({ "setup_code": s.setup_code() });
    s.client().post(AGAIN, &body).await.is(204);
    let s = s.again().await;
    s.setup_is_at(&[], Some(SHARES)).await;
    s.set_up_open().await;
}

/// P6: the clock of the machine is hours wrong, to both sides, at the first code and at a later one.
#[tokio::test(flavor = "multi_thread")]
async fn a_wrong_clock_is_named_and_set() {
    for wrong in [7 * HOUR_MS, -7 * HOUR_MS] {
        let (s, _) = Server::on_a_machine().await;
        let code = s.setup_code();
        s.set_up_open().await;
        let at_phone = s.now();
        s.clock.set(at_phone + wrong);
        let begin = async || {
            let first = s.password("local", OWNER, PASSWORD).await;
            let body = json!({ "ticket": first.is(200).json()["ticket"], "enrol_code": code });
            s.client().post(ENROL, &body).await.is(200).json()
        };
        let begun = begin().await;
        let secret = begun["secret_base32"].as_str().unwrap().to_owned();
        let digits = code_for_tests(&secret, at_phone).unwrap();
        let body = json!({ "ticket": begun["ticket"], "code": digits });
        let r = s.client().post(TOTP, &body).await;
        assert_eq!(r.header("set-cookie"), "");
        let r = r.fails(409, "clock_differs");
        let said = r.json()["message"].as_str().unwrap().to_owned();
        let off: i64 = said
            .split(|c: char| c != '-' && !c.is_ascii_digit())
            .find_map(|w| w.parse().ok())
            .unwrap_or_else(|| panic!("{said}"));
        assert!((off * 1000 + wrong).abs() <= 60_000, "{said}");

        let body = json!({ "setup_code": code, "time": s.now() + off * 1000 });
        s.client().post(CLOCK, &body).await.is(204);
        assert!((s.now() - at_phone).abs() <= 60_000);
        // The vault followed the clock that went back already before the enrolment.
        assert_eq!(s.audit("setup.clock").len(), if wrong < 0 { 2 } else { 1 });
        let owner = s.enrol_anew(OWNER, PASSWORD, &code).await;

        // A later sign-in hears nothing of it: with the password alone these are only wrong digits (PA15). The page sees
        // the difference in the time of the status, and the setup code repairs it.
        let at_phone = s.now() + 60_000;
        s.clock.set(at_phone - wrong);
        let first = s.password("local", OWNER, PASSWORD).await.is(200).json();
        let digits = code_for_tests(&owner.totp, at_phone).unwrap();
        let body = json!({ "ticket": first["ticket"], "code": digits });
        let r = s.client().post(TOTP, &body).await;
        r.fails(401, "bad_code");
        let status = s.client().get("/api/v1/status").await.is(200).json();
        assert_eq!(status["time"], at_phone - wrong);
        let body = json!({ "setup_code": code, "time": at_phone });
        s.client().post(CLOCK, &body).await.is(204);
        s.clock.advance(60_000);
        let owner = s.owner_again(OWNER, PASSWORD, &owner).await;
        owner.get(ME).await.is(200);
    }
}

/// P6: digits that fit no time are only wrong, and in a vault in use nobody hears of the clock.
#[tokio::test(flavor = "multi_thread")]
async fn other_wrong_digits_are_only_wrong() {
    let s = Server::start().await;
    let code = s.setup_code();
    s.set_up_open().await;
    let ask = async |hours: i64| {
        let first = s.password("local", OWNER, PASSWORD).await.is(200).json();
        let body = json!({ "ticket": first["ticket"], "enrol_code": code });
        let begun = s.client().post(ENROL, &body).await.is(200).json();
        let secret = begun["secret_base32"].as_str().unwrap();
        let digits = code_for_tests(secret, s.now() + hours * HOUR_MS).unwrap();
        let body = json!({ "ticket": begun["ticket"], "code": digits });
        s.client().post(TOTP, &body).await.code()
    };
    // Two days are no wrong time zone.
    assert_eq!(ask(48).await, "bad_code");
    assert_eq!(ask(5).await, "clock_differs");
    // An enrolment in a vault in use, with the code of an administrator.
    let owner = s.enrol_anew(OWNER, PASSWORD, &code).await;
    sv_server::first_owner::end(s.app(), &Context::system("test")).unwrap();
    owner.step_up(&s).await;
    let body = json!({ "username": "second", "display": "Second", "password": "another made up passphrase",
        "roles": ["auditor"], "enabled": true });
    let made = owner
        .post("/api/v1/local-accounts", &body)
        .await
        .is(200)
        .json();
    let first = s
        .password("local", "second", "another made up passphrase")
        .await;
    let body =
        json!({ "ticket": first.is(200).json()["ticket"], "enrol_code": made["enrol_code"] });
    let begun = s.client().post(ENROL, &body).await.is(200).json();
    let secret = begun["secret_base32"].as_str().unwrap();
    let digits = code_for_tests(secret, s.now() + 5 * HOUR_MS).unwrap();
    let body = json!({ "ticket": begun["ticket"], "code": digits });
    assert_eq!(s.client().post(TOTP, &body).await.code(), "bad_code");
}

/// P7: each missing step is named, and a second finish changes nothing.
#[tokio::test(flavor = "multi_thread")]
async fn the_setup_ends_only_when_all_steps_are_done() {
    let s = Server::start().await;
    let code = s.setup_code();
    let shares = s.set_up_open().await;
    let owner = s.enrol("local", OWNER, PASSWORD, &code).await;
    let r = owner.post(FINISH, &Value::Null).await;
    let r = r.fails(409, "setup_not_finished");
    assert!(r.text().contains(REOPENED), "{}", r.text());
    assert!(s.file("setup-code").exists());

    // The vault is open again, and the second factor is new since then: that one has to be shown once more.
    let s = s.reopened(&shares).await;
    let owner = s.enrol_anew(OWNER, PASSWORD, &code).await;
    let r = owner.post(FINISH, &Value::Null).await;
    let r = r.fails(409, "setup_not_finished");
    assert!(r.text().contains(REOPENED), "{}", r.text());
    let s = s.reopened(&shares).await;
    let owner = s.owner_again(OWNER, PASSWORD, &owner).await;
    owner.post(FINISH, &Value::Null).await.is(204);
    s.setup_is_over().await;
    let row = s.app().vault.kv_get("setup", "phase").unwrap().unwrap();
    owner.step_up(&s).await;
    owner
        .post(FINISH, &Value::Null)
        .await
        .fails(409, "conflict");
    let after = s.app().vault.kv_get("setup", "phase").unwrap().unwrap();
    assert_eq!(row.revision, after.revision);
    assert_eq!(s.audit("setup.finish").len(), 1);
}

/// The vault as version 0.1.0-rc.2 left it: an owner who never signed in, a note about the setup code with an end, and no
/// word about a phase. `made` changes it before the update.
pub async fn of_an_earlier_version(
    after: i64,
    made: impl FnOnce(&Server),
) -> (Server, Vec<String>) {
    let s = Server::start().await;
    let ctx = Context::system("setup");
    let vault = &s.app().vault;
    let shares = vault.init(&ctx, ShareOptions::default()).unwrap();
    let shares: Vec<String> = shares.iter().map(|x| x.expose().to_owned()).collect();
    for share in &shares[..3] {
        vault.confirm_share(&ctx, share, None).unwrap();
    }
    let s = s.reopened(&shares).await;
    let auth = s.app().auth().unwrap();
    let account = auth
        .local
        .create(OWNER, Secret::new(PASSWORD.to_owned()))
        .await
        .unwrap();
    drop(auth);
    let id = sv_server::identity::local_id(&account.id);
    s.put_grant((SubjectKind::User, &id), "", &[], Some(SystemRole::Owner));
    let note = json!({ "owner": id, "hash": "00", "until": s.now() + 24 * HOUR_MS });
    let op = KvOp::Put {
        collection: "setup".into(),
        key: "owner_code".into(),
        value: SecretBytes::new(note.to_string().into_bytes()),
        expires_at: Some(s.now() + 24 * HOUR_MS),
        expected: None,
    };
    s.app().vault.kv_write(&ctx, vec![op], vec![]).unwrap();
    assert!(s.app().vault.kv_get("setup", "phase").unwrap().is_none());
    assert!(!s.file("setup-code").exists());
    made(&s);
    s.clock.advance(after);
    (s.reopened(&shares).await, shares)
}

/// P9: the owner of an earlier version who never came in gets the setup code again, and loses nothing.
#[tokio::test(flavor = "multi_thread")]
async fn an_owner_of_an_earlier_version_gets_in() {
    for after in [HOUR_MS, 25 * HOUR_MS] {
        let (s, shares) = of_an_earlier_version(after, |_| {}).await;
        s.setup_is_at(&[SHARES], Some(FACTOR)).await;
        let code = s.setup_code();
        let owner = s.enrol("local", OWNER, PASSWORD, &code).await;
        let s = s.reopened(&shares).await;
        let owner = s.owner_again(OWNER, PASSWORD, &owner).await;
        owner.post(FINISH, &Value::Null).await.is(204);
        s.setup_is_over().await;
    }
}

/// The parts of a vault in use that nobody may lose.
async fn inventory(w: &World, p: &Person) -> Vec<Value> {
    let mut all = Vec::new();
    for path in [
        "/api/v1/grants",
        "/api/v1/machines",
        "/api/v1/settings/ldap",
        "/api/v1/settings/saml",
        "/api/v1/settings/session",
        "/api/v1/secrets",
        "/api/v1/local-accounts",
    ] {
        let mut seen = p.get(path).await.is(200).json();
        // Only the times of the last sign-in may move.
        strip(
            &mut seen,
            &[
                "last_seen_at",
                "last_used_at",
                "last_used",
                "second_factor",
                "enrolled",
            ],
        );
        all.push(seen);
    }
    p.step_up(&w.s).await;
    let value = p
        .post(&w.path("/api/v1/secrets/{id}/reveal"), &json!({}))
        .await;
    all.push(json!(value.text().contains(VALUE)));
    all
}
fn strip(v: &mut Value, names: &[&str]) {
    match v {
        Value::Object(o) => {
            o.retain(|k, _| !names.contains(&k.as_str()));
            o.values_mut().for_each(|v| strip(v, names));
        }
        Value::Array(a) => a.iter_mut().for_each(|v| strip(v, names)),
        _ => {}
    }
}

/// P9: a vault in use of an earlier version, which has no word about a phase either.
#[tokio::test(flavor = "multi_thread")]
async fn an_update_changes_nothing_in_a_vault_in_use() {
    let disk = Disk::default();
    let w = World::on(on_disk(&disk).await, disk.clone()).await;
    let before = inventory(&w, &w.owner).await;
    let op = KvOp::Delete {
        collection: "setup".into(),
        key: "phase".into(),
        expected: None,
    };
    let ctx = Context::system("test");
    w.s.app().vault.kv_write(&ctx, vec![op], vec![]).unwrap();
    w.owner.post("/api/v1/seal", &json!({})).await.is(200);
    w.unseal().await;
    w.s.setup_is_over().await;
    let owner = w.s.owner_again(OWNER, PASSWORD, &w.owner).await;
    for (now, before) in inventory(&w, &owner).await.iter().zip(&before) {
        assert_eq!(now, before);
    }
}

/// P10: the only owner lost the phone or the password. The shares and a new password bring the owner back, and all the rest
/// goes on without a stop.
#[tokio::test(flavor = "multi_thread")]
async fn the_shares_bring_the_only_owner_back() {
    let w = World::new().await;
    let before = inventory(&w, &w.owner).await;
    let half = w.s.password("local", OWNER, PASSWORD).await.is(200).json();
    let done = console(
        &w.s,
        json!({ "reset_owner": { "shares": w.shares[..3], "owner_username": OWNER,
            "owner_password": OTHER_PASSWORD } }),
    )
    .await;
    let done = &done["recovered"];
    assert_eq!(done["owner_username"], OWNER);
    let code = done["enrol_code"].as_str().unwrap();

    w.owner.get(ME).await.fails(401, "unauthenticated");
    let body = json!({ "ticket": half["ticket"], "code": w.owner.code(&w.s) });
    let r = w.s.client().post(TOTP, &body).await;
    assert_eq!(r.status.as_u16(), 401);
    w.s.password("local", OWNER, PASSWORD)
        .await
        .fails(401, "bad_credentials");
    // Others work on.
    w.admin.get(ME).await.is(200);
    let c = w.machine.clone();
    let r = c.send(Method::GET, "/api/v1/app/secrets/erp/db", "").await;
    assert!(r.is(200).text().contains(VALUE));

    let owner = w.s.enrol("local", OWNER, OTHER_PASSWORD, code).await;
    assert_eq!(owner.id, w.owner.id);
    for (now, before) in inventory(&w, &owner).await.iter().zip(&before) {
        assert_eq!(now, before);
    }
    assert_eq!(w.s.audit("auth.owner_reset").len(), 1);
    assert_eq!(w.s.audit("owner.reset").len(), 2);
    assert!(w.s.app().vault.status().recovery.is_none());
}

/// The machine goes down only for somebody at it.
#[tokio::test]
async fn the_setup_code_restarts_the_machine() {
    let (s, machine) = Server::on_a_machine().await;
    let p = s.client().get(PROGRESS).await.is(200).json();
    assert_eq!(
        (&p["can_restart"], &p["can_set_clock"]),
        (&json!(true), &json!(true))
    );
    let ask = |code: &str| json!({ "setup_code": code });
    let r = s
        .client()
        .post(RESTART, &ask("AAAAA-AAAAA-AAAAA-AAAAA"))
        .await;
    assert_eq!(r.code(), "bad_setup_code");
    assert_eq!(machine.restarts.load(SeqCst), 0);
    s.client()
        .post(RESTART, &ask(&s.setup_code()))
        .await
        .is(204);
    assert_eq!(machine.restarts.load(SeqCst), 1);
    // Without such a machine the server says so.
    let s = Server::start().await;
    let body = ask(&s.setup_code());
    s.client().post(RESTART, &body).await.fails(409, "conflict");
    let body = json!({ "setup_code": s.setup_code(), "time": s.now() });
    s.client().post(CLOCK, &body).await.fails(409, "conflict");
}
