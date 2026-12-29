//! Attacks on the setup (docs/tests/sv-server.md, PA1 to PA7, PA9, PA11, PA13 to PA15 and PA17 to
//! PA19). The attacks on the owner of a
//! vault in use are in owner_attacks.rs.
use crate::auth::{ENROL, TOTP};
use crate::aws::{Key, sign};
use crate::backup::{NEW as RESTORE_NEW, finish as finish_restore, make, send, with_secret};
use crate::lost::{lose, open, rows};
use crate::people::Person;
use crate::recovery::{NEW, NEW_PASSWORD, lose_the_head, recover, start};
use crate::samples::{Disk, World};
use crate::setting_up::*;
use crate::support::*;
use crate::table::code as code_of;
use crate::withdrawals::moved;
use bytes::Bytes;
use hyper::Method;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::sync::atomic::Ordering::SeqCst;
use sv_auth::Secret;
use sv_auth::machine::MachineInput;
use sv_auth::store::Table;
use sv_auth::totp::code_for_tests;
use sv_core::{AuditEvent, Context, KvOp, SecretBytes};
use sv_server::authstore::collection;
use sv_server::routes::{self, Access};
use sv_types::{Outcome, SecretInput, SecretKind, Sensitivity};

const ME: &str = "/api/v1/auth/me";
const INIT: &str = "/api/v1/init";
/// Every step that asks for the setup code.
const STEPS: [&str; 4] = [SETUP_OWNER, CLOCK, AGAIN, RESTART];
const WRONG: &str = "AAAAA-AAAAA-AAAAA-AAAAA";

fn system() -> Context {
    Context::system("test")
}
fn count(s: &Server, table: Table) -> usize {
    let all = s.app().vault.contents().unwrap().rows;
    let name = collection(table);
    all.iter().filter(|r| r.collection == name).count()
}
fn phase_row(s: &Server) -> u64 {
    let row = s.app().vault.kv_get("setup", "phase").unwrap();
    row.unwrap().revision
}
fn secret(name: &str) -> SecretInput {
    SecretInput {
        name: name.into(),
        kind: SecretKind::Login,
        sensitivity: Sensitivity::Normal,
        description: String::new(),
        tags: BTreeMap::new(),
        expires_at: None,
        require_reason: false,
        require_approval: false,
        values: Some(BTreeMap::from([("password".into(), "made up".into())])),
    }
}
fn put(collection: String, key: &str, value: &Value) -> KvOp {
    KvOp::Put {
        collection,
        key: key.into(),
        value: SecretBytes::new(value.to_string().into_bytes()),
        expires_at: None,
        expected: None,
    }
}
/// A session of before, at the process that runs now.
fn carried(p: &Person, s: &Server) -> Person {
    Person {
        client: moved(&p.client, s),
        ..p.clone()
    }
}

/// PA1: who has the password of an account without a second factor gets neither a factor nor a session.
#[tokio::test(flavor = "multi_thread")]
async fn a_password_alone_gives_nothing() {
    let first = Server::start().await;
    first.set_up_open().await;
    let later = World::new().await;
    let auth = later.s.app().auth().unwrap();
    let password = Secret::new(PASSWORD.to_owned());
    auth.local.create("new.person", password).await.unwrap();
    drop(auth);
    for (s, name) in [(&first, OWNER), (&later.s, "new.person")] {
        let before = (count(s, Table::Session), count(s, Table::Totp));
        for code in [Value::Null, json!(""), json!(WRONG), json!("123456")] {
            let c = s.client();
            let half = s.password("local", name, PASSWORD).await.is(200).json();
            assert_eq!(half["enrolled"], false, "{half}");
            let body = json!({ "ticket": half["ticket"], "enrol_code": code });
            let r = c.post(ENROL, &body).await;
            assert!(r.status.is_client_error(), "{}: {}", r.status, r.text());
            assert!(!r.text().contains("secret_base32"));
            assert!(r.header("set-cookie").is_empty());
            let body = json!({ "ticket": half["ticket"], "code": "123456" });
            let r = c.post(TOTP, &body).await;
            assert!(r.status.is_client_error(), "{}: {}", r.status, r.text());
            assert!(r.header("set-cookie").is_empty());
        }
        let after = (count(s, Table::Session), count(s, Table::Totp));
        assert_eq!(before, after);
    }
}

/// PA2: a code that is not the one of this machine changes nothing, and every try is on record.
#[tokio::test(flavor = "multi_thread")]
async fn a_wrong_setup_code_opens_nothing() {
    let (s, machine) = Server::on_a_machine().await;
    let other = Server::start().await.setup_code();
    let right = s.setup_code();
    s.set_up_open().await;
    let owner = s.enrol("local", OWNER, PASSWORD, &right).await;
    let (row, time) = (phase_row(&s), s.now());
    let wrong = [
        String::new(),
        WRONG.to_owned(),
        right[..right.len() - 1].to_owned(),
        format!("{right}A"),
        other,
    ];
    for route in STEPS {
        for code in &wrong {
            let body = body_of(route, code, time + HOUR_MS);
            let r = s.client().post(route, &body).await;
            r.fails(403, "bad_setup_code");
        }
        let mut bare = body_of(route, &right, time + HOUR_MS);
        bare.as_object_mut().unwrap().remove("setup_code");
        s.client().post(route, &bare).await.fails(400, "invalid");
        s.app().denials.flush(&s.app().vault);
        let action = route.replace("/api/v1/setup/", "setup.");
        let seen = s.audit(&action);
        assert!(seen.iter().all(|r| r.outcome == Outcome::Denied));
        let tries = |r: &sv_types::AuditRecord| -> usize {
            r.details.get("count").map_or(1, |n| n.parse().unwrap())
        };
        assert_eq!(
            seen.iter().map(tries).sum::<usize>(),
            wrong.len(),
            "{route}"
        );
    }
    for code in &wrong {
        let half = s.password("local", OWNER, PASSWORD).await.is(200).json();
        let body = json!({ "ticket": half["ticket"], "enrol_code": code });
        let r = s.client().post(ENROL, &body).await;
        assert!(r.status.is_client_error(), "{}", r.text());
    }
    owner.get(ME).await.is(200);
    assert_eq!((phase_row(&s), s.now()), (row, time));
    assert_eq!(machine.restarts.load(SeqCst), 0);
    assert_eq!(s.setup_code(), right);
}

/// PA3: what is open during the setup. A new route is closed until it is named here too.
const IN_SETUP: &[&str] = &[
    "GET /api/v1/auth/me",
    "GET /api/v1/auth/methods",
    "GET /api/v1/brand",
    "GET /api/v1/health",
    "GET /api/v1/init/confirm",
    "GET /api/v1/restore",
    "GET /api/v1/setup/progress",
    "GET /api/v1/status",
    "GET /brand/{*file}",
    "POST /api/v1/auth/local",
    "POST /api/v1/auth/logout",
    "POST /api/v1/auth/step-up",
    "POST /api/v1/auth/totp",
    "POST /api/v1/auth/totp/enrol",
    "POST /api/v1/init",
    "POST /api/v1/init/confirm",
    "POST /api/v1/restore/new",
    "POST /api/v1/restore/shares",
    "POST /api/v1/setup/again",
    "POST /api/v1/setup/clock",
    "POST /api/v1/setup/finish",
    "POST /api/v1/setup/owner",
    "POST /api/v1/setup/restart",
    "POST /api/v1/unseal",
];

/// PA3: before the finish nothing of the vault answers, whoever asks.
#[tokio::test(flavor = "multi_thread")]
async fn before_the_finish_only_the_setup_answers() {
    let mut there: Vec<String> = routes::all()
        .filter(|r| r.in_setup)
        .map(|r| format!("{} {}", r.method, r.path))
        .collect();
    there.sort();
    assert_eq!(there, IN_SETUP);

    let (s, owner, _) = ready(Server::start().await).await;
    owner.step_up(&s).await;
    let machine = s.client().with("authorization", "Bearer made-up-token");
    let key = Key {
        id: "AKIAMADEUPKEYOFNOBODY".into(),
        secret: "made up".into(),
    };
    for r in routes::all().filter(|r| !r.in_setup) {
        let path = r.path.replace("{id}", "0").replace("{kid}", "0");
        let path = path.replace("{*name}", "erp/db").replace("{slot}", "0");
        let aws = sign(
            &s.client(),
            &key,
            s.now(),
            "secretsmanager.GetSecretValue",
            "{}",
        );
        let json = |c: &Client| c.with("content-type", "application/json");
        for (who, c) in [
            ("nobody", json(&s.client())),
            ("the owner", json(&owner.client)),
            ("a machine", json(&machine)),
            ("a program with an AWS key", aws),
        ] {
            let reply = c.send(r.method.clone(), &path, "{}").await;
            // The words of AWS have one status for all that a program has to change.
            let status = match r.access {
                Access::Signed(_) => 400,
                _ => 409,
            };
            assert_eq!(
                (reply.status.as_u16(), code_of(r, &reply).as_str()),
                (status, "setup_not_finished"),
                "{} {} as {who}",
                r.method,
                r.path
            );
        }
    }
    owner.post(FINISH, &Value::Null).await.is(204);
    owner.get("/api/v1/dashboard").await.is(200);
}

/// PA4: the setup code is worth nothing after the finish, also when somebody puts the file back.
#[tokio::test(flavor = "multi_thread")]
async fn the_setup_code_is_worth_nothing_after_the_finish() {
    let (s, owner, shares) = ready(Server::start().await).await;
    let code = s.setup_code();
    let file = std::fs::read(s.file("setup-code")).unwrap();
    owner.post(FINISH, &Value::Null).await.is(204);
    s.setup_is_over().await;
    let refused = async |s: &Server| {
        for route in STEPS {
            let r = s.client().post(route, &body_of(route, &code, 1)).await;
            r.fails(409, "conflict");
        }
        let half = s.password("local", OWNER, PASSWORD).await.is(200).json();
        let body = json!({ "ticket": half["ticket"], "enrol_code": code });
        let r = s.client().post(ENROL, &body).await;
        assert_eq!(r.status.as_u16(), 401, "{}", r.text());
        let body = json!({ "setup_code": code, "shares": 5, "threshold": 3, "auto_unseal": false,
            "owner_username": OTHER, "owner_password": OTHER_PASSWORD });
        s.client().post(INIT, &body).await.fails(409, "conflict");
        let c = s.client().with("x-setup-code", &code);
        let r = send(&c, RESTORE_NEW, &Bytes::from_static(b"no backup")).await;
        assert!(r.status.is_client_error(), "{}", r.text());
        assert_eq!(s.app().auth().unwrap().local.list().unwrap().len(), 1);
    };
    refused(&s).await;
    std::fs::write(s.file("setup-code"), &file).unwrap();
    refused(&s).await;
    owner.get(ME).await.is(200);

    // Another process finds the file. While the vault is sealed nobody gets in with it either.
    let put_back = |dir: &std::path::Path| std::fs::write(dir.join("setup-code"), &file).unwrap();
    let s = s.again_after(put_back).await;
    for route in [SETUP_OWNER, CLOCK] {
        let r = s.client().post(route, &body_of(route, &code, 1)).await;
        r.fails(503, "sealed");
    }
    let s = s.reopened(&shares).await;
    s.setup_is_over().await;
    refused(&s).await;
    s.owner_again(OWNER, PASSWORD, &owner).await;
}

/// PA17: the code file cannot be removed when the setup ends. Then it is empty, and the setup is over all the same. A
/// file that somebody puts back while this process runs says nothing either, also after the vault is sealed.
#[tokio::test(flavor = "multi_thread")]
async fn a_code_file_that_stays_opens_nothing() {
    use std::os::unix::fs::PermissionsExt as _;
    let (s, owner, shares) = ready(Server::start().await).await;
    let code = s.setup_code();
    let file = std::fs::read(s.file("setup-code")).unwrap();
    let dir = s.app().config.data_dir.clone();
    let mode = |m| std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(m)).unwrap();
    mode(0o500);
    let done = owner.post(FINISH, &Value::Null).await;
    mode(0o700);
    done.is(204);
    // An administrator of the machine removes files also there.
    let left = std::fs::read(s.file("setup-code")).unwrap_or_default();
    assert!(left.is_empty());
    let open = async |s: &Server| {
        let status = s.client().get("/api/v1/status").await.is(200).json();
        status["setup_open"].clone()
    };
    assert_eq!(open(&s).await, false);
    for route in STEPS {
        let r = s.client().post(route, &body_of(route, &code, 1)).await;
        r.fails(409, "conflict");
    }

    std::fs::write(s.file("setup-code"), &file).unwrap();
    owner.step_up(&s).await;
    owner.post("/api/v1/seal", &json!({})).await.is(200);
    assert_eq!(open(&s).await, false);
    for route in STEPS {
        let r = s.client().post(route, &body_of(route, &code, 1)).await;
        assert!(!r.status.is_success(), "{route}: {}", r.text());
    }
    assert!(s.vaults_beside().is_empty());
    let last = s.shares("/api/v1/unseal", &shares[..3]).await;
    assert_eq!(last.json()["sealed"], false);
    assert_eq!(open(&s).await, false);

    // The next process finds the empty file while the vault is sealed.
    let empty = |dir: &std::path::Path| std::fs::write(dir.join("setup-code"), b"").unwrap();
    let s = s.again_after(empty).await;
    assert_eq!(open(&s).await, false);
    let s = s.reopened(&shares).await;
    s.setup_is_over().await;
}

/// PA18: an account whose code or roles cannot be written is taken back, and its name is free again. Here the
/// vault takes no new right, as on a disk that is nearly full, while rows of the sign-in part still find room.
#[tokio::test(flavor = "multi_thread")]
async fn an_account_that_is_made_half_goes_again() {
    const ACCOUNTS: &str = "/api/v1/local-accounts";
    let w = World::new().await;
    let o = &w.owner;
    o.step_up(&w.s).await;
    let auth = w.s.app().auth().unwrap();
    let accounts = || auth.local.list().unwrap().len();
    let grants = || w.s.app().vault.list_grants(&system()).unwrap().len();
    let codes = || count(&w.s, Table::EnrolCode);
    let before = (accounts(), grants(), codes());
    let said = || ["account.create", "account.delete"].map(|a| w.s.audit(a).len());
    let [made_before, gone_before] = said();
    let body = |display: &str| {
        json!({ "username": "c.new", "display": display, "roles": ["auditor"],
            "password": "a made up passphrase", "enabled": true })
    };
    w.s.app().vault.set_read_only(true);
    let made = o.post(ACCOUNTS, &body("Made Up")).await;
    assert!(!made.status.is_success(), "{}", made.status);
    w.s.app().vault.set_read_only(false);
    // The account was there, and went again.
    assert_eq!(said(), [made_before + 1, gone_before + 1]);
    assert_eq!((accounts(), grants(), codes()), before);
    let made = o.post(ACCOUNTS, &body("Made Up")).await.is(200).json();
    let code = made["enrol_code"].as_str().unwrap();
    let new =
        w.s.enrol("local", "c.new", "a made up passphrase", code)
            .await;
    let me = new.get(ME).await.is(200).json();
    assert_eq!(me["roles"], json!(["auditor"]));
}

/// PA19: whoever changes the address inside one network counts as one caller, at the first step as at the others.
#[tokio::test(flavor = "multi_thread")]
async fn wrong_setup_codes_of_one_network_are_counted_together() {
    let s = Server::with(|c| c.trusted_proxies = vec!["127.0.0.1".into()]).await;
    let guess = async |route: &str, body: &Value| {
        for ip in ["2001:db8:0:7::1", "2001:db8:0:7:8000::2"] {
            let c = s.client().with("x-forwarded-for", ip);
            c.post(route, body).await.fails(403, "bad_setup_code");
        }
    };
    let init = json!({ "setup_code": WRONG, "shares": 5, "threshold": 3, "auto_unseal": false,
        "owner_username": OWNER, "owner_password": PASSWORD });
    guess(INIT, &init).await;
    s.set_up_open().await;
    guess(SETUP_OWNER, &body_of(SETUP_OWNER, WRONG, 1)).await;
    s.app().denials.flush(&s.app().vault);
    for action in ["vault.init", "setup.owner"] {
        let all = s.audit(action);
        let mut denied = all.iter().filter(|r| r.outcome == Outcome::Denied);
        let one = denied.next().unwrap();
        assert_eq!(one.source_ip.as_deref(), Some("2001:db8:0:7::"), "{action}");
        assert_eq!(one.details["count"], "2", "{action}");
        assert!(denied.next().is_none(), "{action}");
    }
}

async fn stays_over(s: &Server, code: &str) {
    s.setup_is_over().await;
    for route in STEPS {
        let r = s.client().post(route, &body_of(route, code, s.now())).await;
        r.fails(409, "conflict");
    }
}

/// PA5: a row of the setup that is gone or damaged is a finished setup.
#[tokio::test(flavor = "multi_thread")]
async fn a_doubtful_row_is_a_finished_setup() {
    for gone in [true, false] {
        let disk = Disk::default();
        let (s, _owner, shares) = ready_on(&disk).await;
        let code = s.setup_code();
        let s = lose(s, &disk, &shares, ("setup", "phase"), gone).await;
        stays_over(&s, &code).await;
    }
}

/// PA5: rows of the time of the setup, put back into the file of a vault in use, do not open the setup again.
#[tokio::test(flavor = "multi_thread")]
async fn an_older_row_does_not_open_the_setup_again() {
    let disk = Disk::default();
    let (s, owner, shares) = ready_on(&disk).await;
    let code = s.setup_code();
    let now = s.now();
    s.running.stop().await;
    let before = rows(&disk);
    let s = start(&disk, now, &shares).await;
    let owner = s.owner_again(OWNER, PASSWORD, &owner).await;
    owner.post(FINISH, &Value::Null).await.is(204);
    let now = s.now();
    s.running.stop().await;
    let after = rows(&disk);
    let old: Vec<_> = before
        .iter()
        .filter(|(k, v)| after.get(*k).is_some_and(|new| new != *v))
        .collect();
    assert!(!old.is_empty());
    {
        let db = open(&disk);
        let tx = db.begin_write().unwrap();
        let mut table = tx.open_table(crate::lost::KV).unwrap();
        for (k, v) in &old {
            table.insert(k.as_slice(), v.as_slice()).unwrap();
        }
        drop(table);
        tx.commit().unwrap();
    }
    let s = start(&disk, now, &shares).await;
    stays_over(&s, &code).await;
}

/// PA5: a recovery ends the setup, and its new owner has nothing to do with the setup code.
#[tokio::test(flavor = "multi_thread")]
async fn a_recovery_ends_the_setup() {
    let disk = Disk::default();
    let (s, _owner, shares) = ready_on(&disk).await;
    let code = s.setup_code();
    let s = lose_the_head(s, &disk, &shares).await;
    stays_over(&s, &code).await;
    let done = recover(&s, &shares[..3], NEW, NEW_PASSWORD).await;
    assert!(done["recovered"].is_object(), "{}", done["code"]);
    stays_over(&s, &code).await;
}

/// PA6: the row says "not finished", but there is more in the vault than a setup leaves: it counts as finished.
#[tokio::test(flavor = "multi_thread")]
async fn a_vault_that_holds_something_is_not_in_its_setup() {
    for more in ["secret", "grant", "account", "machine", "setting"] {
        let s = Server::start().await;
        let code = s.setup_code();
        let shares = s.set_up_open().await;
        let owner = s.enrol("local", OWNER, PASSWORD, &code).await;
        s.setup_is_at(&["shares", "second_factor"], Some("reopened"))
            .await;
        let vault = &s.app().vault;
        match more {
            "secret" => {
                vault
                    .create_secret(&system(), secret("erp/db"), None)
                    .unwrap();
            }
            "grant" => {
                s.give(&owner, "/", &[sv_types::Capability::List]);
            }
            "account" => {
                let auth = s.app().auth().unwrap();
                let password = Secret::new(OTHER_PASSWORD.to_owned());
                auth.local.create(OTHER, password).await.unwrap();
            }
            "machine" => {
                let input = MachineInput {
                    name: "erp".into(),
                    allowed_cidrs: vec!["127.0.0.0/8".into()],
                    cert_fingerprints: vec![],
                    token_ttl_secs: 600,
                };
                let auth = s.app().auth().unwrap();
                auth.machines.create(&input).unwrap();
            }
            _ => {
                let event = AuditEvent::new("settings.test", Outcome::Success);
                let value = json!({ "idle_minutes": 5 });
                sv_server::settings::put(vault, &system(), "session", &value, event).unwrap();
            }
        }
        let body = new_owner_body(&code, OTHER, OTHER_PASSWORD);
        let r = s.client().post(SETUP_OWNER, &body).await;
        assert_eq!(r.status.as_u16(), 409, "{more}: {}", r.text());
        r.fails(409, "conflict");
        owner.get(ME).await.is(200);
        let s = s.reopened(&shares).await;
        stays_over(&s, &code).await;
        s.owner_again(OWNER, PASSWORD, &owner).await;
    }
}

/// PA7: a vault of an earlier version that was in use shows no setup code, whatever is left of the use.
#[tokio::test(flavor = "multi_thread")]
async fn a_used_vault_of_an_earlier_version_gets_no_setup_code() {
    let (s, _) = of_an_earlier_version(HOUR_MS, |s| {
        let vault = &s.app().vault;
        vault
            .create_secret(&system(), secret("erp/db"), None)
            .unwrap();
    })
    .await;
    stays_over(&s, WRONG).await;
    let (s, _) = of_an_earlier_version(HOUR_MS, |s| {
        let event = AuditEvent::new("auth.factor_enrolled", Outcome::Success);
        s.app().vault.record(&system(), event).unwrap();
    })
    .await;
    stays_over(&s, WRONG).await;
    let (s, _) = of_an_earlier_version(HOUR_MS, |s| {
        let row = put(collection(Table::Totp).to_owned(), "somebody", &json!({}));
        s.app()
            .vault
            .kv_write(&system(), vec![row], vec![])
            .unwrap();
    })
    .await;
    stays_over(&s, WRONG).await;
}

/// PA9: finish and a new owner at once. One of them wins, and the vault is wholly in its state.
#[tokio::test(flavor = "multi_thread")]
async fn a_finish_and_a_new_owner_at_once() {
    for round in 0..4 {
        let (s, owner, _) = ready(Server::start().await).await;
        let c = s.client();
        let body = new_owner_body(&s.setup_code(), OTHER, OTHER_PASSWORD);
        let (end, new) = if round % 2 == 0 {
            tokio::join!(owner.post(FINISH, &Value::Null), c.post(SETUP_OWNER, &body))
        } else {
            let (new, end) =
                tokio::join!(c.post(SETUP_OWNER, &body), owner.post(FINISH, &Value::Null));
            (end, new)
        };
        let accounts = s.app().auth().unwrap().local.list().unwrap();
        assert_eq!(accounts.len(), 1);
        if end.status.as_u16() == 204 {
            new.fails(409, "conflict");
            s.setup_is_over().await;
            assert_eq!(accounts[0].username, OWNER);
            owner.get(ME).await.is(200);
        } else {
            new.is(204);
            assert!(end.status.is_client_error(), "{}", end.text());
            s.setup_is_at(&["shares"], Some("second_factor")).await;
            assert_eq!(accounts[0].username, OTHER);
            owner.get(ME).await.fails(401, "unauthenticated");
            assert!(s.file("setup-code").exists());
        }
    }
}

/// PA9: finish and start again at once. Either the vault is in use, or it is put aside and an empty one starts.
#[tokio::test(flavor = "multi_thread")]
async fn a_finish_and_a_new_start_at_once() {
    for round in 0..4 {
        let (s, owner, shares) = ready(Server::start().await).await;
        let c = s.client();
        let body = json!({ "setup_code": s.setup_code() });
        let (end, new) = if round % 2 == 0 {
            tokio::join!(owner.post(FINISH, &Value::Null), c.post(AGAIN, &body))
        } else {
            let (new, end) = tokio::join!(c.post(AGAIN, &body), owner.post(FINISH, &Value::Null));
            (end, new)
        };
        if end.status.as_u16() == 204 {
            new.fails(409, "conflict");
            s.setup_is_over().await;
            let s = s.reopened(&shares).await;
            s.setup_is_over().await;
            assert!(s.vaults_beside().is_empty());
        } else {
            new.is(204);
            let s = s.again().await;
            assert!(!s.app().vault.status().initialised);
            assert_eq!(s.vaults_beside().len(), 1);
            s.set_up_open().await;
        }
    }
}

/// PA9: two new owners at once. Exactly one account stays, and the way goes on with it.
#[tokio::test(flavor = "multi_thread")]
async fn two_new_owners_at_once() {
    for _ in 0..3 {
        let s = Server::start().await;
        let code = s.setup_code();
        s.set_up_open().await;
        let (one, two) = (s.client(), s.client());
        let first = new_owner_body(&code, OTHER, OTHER_PASSWORD);
        let second = new_owner_body(&code, "left.owner", OTHER_PASSWORD);
        let (a, b) = tokio::join!(
            one.post(SETUP_OWNER, &first),
            two.post(SETUP_OWNER, &second)
        );
        assert!([&a, &b].iter().any(|r| r.status.as_u16() == 204));
        let accounts = s.app().auth().unwrap().local.list().unwrap();
        assert_eq!(accounts.len(), 1);
        assert_eq!(s.app().vault.list_grants(&system()).unwrap().len(), 1);
        let name = accounts[0].username.clone();
        let new = s.enrol("local", &name, OTHER_PASSWORD, &code).await;
        new.get(ME).await.is(200);
    }
}

/// PA11: only a page of the owner with a second factor of now, after the vault was opened again, ends the setup.
#[tokio::test(flavor = "multi_thread")]
async fn the_finish_asks_for_a_fresh_second_factor() {
    let (s, owner, _) = ready(Server::start().await).await;
    let bare = Person {
        client: owner.client.without("x-csrf-token"),
        ..owner.clone()
    };
    bare.post(FINISH, &Value::Null).await.fails(403, "csrf");
    let nobody = s.client().post(FINISH, &Value::Null).await;
    nobody.fails(401, "unauthenticated");
    s.clock.advance(6 * 60_000);
    let late = owner.post(FINISH, &Value::Null).await;
    late.fails(403, "step_up_required");
    assert!(s.file("setup-code").exists());
    owner.step_up(&s).await;
    owner.post(FINISH, &Value::Null).await.is(204);
    s.setup_is_over().await;
}

/// PA11: a session of before the restart does not show that the owner can come in again.
#[tokio::test(flavor = "multi_thread")]
async fn a_session_of_before_the_restart_does_not_finish() {
    let s = Server::start().await;
    let code = s.setup_code();
    let shares = s.set_up_open().await;
    let owner = s.enrol("local", OWNER, PASSWORD, &code).await;
    let s = s.reopened(&shares).await;
    let old = carried(&owner, &s);
    for path in [FINISH, "/api/v1/auth/logout"] {
        let r = old.post(path, &Value::Null).await;
        r.fails(401, "unauthenticated");
    }
    assert_eq!(count(&s, Table::Session), 0);
    s.setup_is_at(
        &["shares", "second_factor", "reopened"],
        Some("signed_in_again"),
    )
    .await;
}

/// PA13: nobody sets the clock of a vault in use, and no setup sets it to a time that cannot be.
#[tokio::test(flavor = "multi_thread")]
async fn the_clock_is_set_only_in_the_setup_and_to_a_time_that_can_be() {
    let (s, _machine) = Server::on_a_machine().await;
    let code = s.setup_code();
    s.set_up_open().await;
    let now = s.now();
    let year = 365 * 24 * HOUR_MS;
    for time in [0, -1, 1, i64::MIN, i64::MAX, 10 * year, 230 * year] {
        let r = s.client().post(CLOCK, &body_of(CLOCK, &code, time)).await;
        r.fails(400, "invalid");
        assert_eq!(s.now(), now);
    }

    let (s, _machine) = Server::on_a_machine().await;
    let code = s.setup_code();
    s.set_up().await;
    let now = s.now();
    let body = body_of(CLOCK, &code, now + HOUR_MS);
    s.client().post(CLOCK, &body).await.fails(409, "conflict");
    assert_eq!(s.now(), now);
}

/// PA14: a vault from a backup is finished. The setup code of the machine it comes to does not open it.
#[tokio::test(flavor = "multi_thread")]
async fn the_code_of_the_machine_does_not_open_a_restored_vault() {
    let (old, shares, owner, _) = with_secret().await;
    let (_, file) = make(&old, &owner).await;
    for began in [false, true] {
        let mut n = Server::start().await;
        if began {
            // There was a vault in its setup on this machine.
            n.set_up_open().await;
            let body = json!({ "setup_code": n.setup_code() });
            let c = n.client().with("x-setup-code", &n.setup_code());
            let r = send(&c, RESTORE_NEW, &file).await;
            assert!(r.status.is_client_error(), "{}", r.text());
            n.client().post(AGAIN, &body).await.is(204);
            n = n.again().await;
        }
        let code = n.setup_code();
        let put_back = std::fs::read(n.file("setup-code")).unwrap();
        let c = n.client().with("x-setup-code", &code);
        send(&c, RESTORE_NEW, &file).await.is(200);
        let n = finish_restore(n, &shares[..3]).await;
        assert!(!n.file("setup-code").exists());
        n.shares("/api/v1/unseal", &shares[..3]).await;
        stays_over(&n, &code).await;
        std::fs::write(n.file("setup-code"), &put_back).unwrap();
        let n = n.reopened(&shares).await;
        stays_over(&n, &code).await;
        let half = n.password("local", OWNER, PASSWORD).await.is(200).json();
        let body = json!({ "ticket": half["ticket"], "enrol_code": code });
        let r = n.client().post(ENROL, &body).await;
        assert_eq!(r.status.as_u16(), 401, "{}", r.text());
    }
    // It is a copy for the whole time: the machine it came from is as it was.
    old.client()
        .send(Method::GET, "/api/v1/health", "")
        .await
        .is(200);
}

/// PA15: the password of the owner is known, the second factor is not. Whoever learns that a guess fits another hour
/// has a code for that hour, and pairs can be tried without a limit. So wrong is wrong, whatever it would fit.
#[tokio::test(flavor = "multi_thread")]
async fn a_guess_at_a_factor_in_use_never_tells_which_hour_it_fits() {
    let s = Server::start().await;
    let code = s.setup_code();
    s.set_up_open().await;
    let owner = s.enrol("local", OWNER, PASSWORD, &code).await;
    let at = |hours: i64| code_for_tests(&owner.totp, s.now() + hours * HOUR_MS).unwrap();
    let guess = async |first: String, next: Option<String>| {
        let half = s.password("local", OWNER, PASSWORD).await.is(200).json();
        let mut body = json!({ "ticket": half["ticket"], "code": first });
        if let Some(next) = next {
            body["next_code"] = json!(next);
        }
        let r = s.client().post(TOTP, &body).await;
        assert_eq!(r.header("set-cookie"), "");
        // Every answer has a number of its own. Everything else is compared.
        let number = r.json()["request_id"].as_str().unwrap().to_owned();
        (r.status.as_u16(), r.text().replace(&number, "number"))
    };
    for open in [true, false] {
        if !open {
            sv_server::first_owner::end(s.app(), &system()).unwrap();
        }
        // Two days ahead: outside of everything that a wrong clock could explain.
        let wrong = guess(at(48), None).await;
        assert_eq!(wrong.0, 401, "{}", wrong.1);
        assert!(wrong.1.contains("bad_code"), "{}", wrong.1);
        for hours in [5, -7] {
            assert_eq!(guess(at(hours), None).await, wrong, "{open} {hours}");
        }
        // The attack of the reader: the second of the two is the guess, the first is anything.
        let pair = guess("000000".into(), Some(at(48))).await;
        assert_eq!(pair, wrong, "{open}");
        for hours in [1, 5, 11, 25, -7] {
            let nothing = "000000".to_owned();
            let r = guess(nothing.clone(), Some(at(hours))).await;
            assert_eq!(r, wrong, "{open} {hours}");
            let r = guess(at(hours), Some(nothing)).await;
            assert_eq!(r, wrong, "{open} {hours}");
        }
        // The right one of now still opens, so the guesses were compared with the factor in use.
        s.clock.advance(60_000);
        s.owner_again(OWNER, PASSWORD, &owner).await;
        s.clock.advance(60_000);
    }
}
