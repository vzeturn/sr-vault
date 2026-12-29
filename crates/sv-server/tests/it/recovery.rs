//! The way back in after the audit chain does not fit any more (docs/tests/sv-server.md, Recovery): the step of the people
//! with the shares on the console, and the list from which the new owner takes back what is right.
use crate::aws::{everything_in_erp, sign};
use crate::entra::START;
use crate::microsoft::{ANN, Office};
use crate::people::{DIRECTORY_PASSWORD, Person};
use crate::samples::{Disk, VALUE, World, ldap, on_disk};
use crate::support::{OPEN_LONG_ENOUGH_MS, OWNER, PASSWORD, Reply, Server, hooks};
use hyper::Method;
use serde_json::{Value, json};
use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;
use sv_core::{AuditEvent, Context};
use sv_types::Outcome;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::UnixStream;

/// The entry that says that a record may be gone and nobody knows which one. Without its head the chain cannot say that
/// nothing else is missing, so each recovery here has it.
pub const MARK: &str = "may-be-lost";
pub const NEW: &str = "new.owner";
pub const NEW_PASSWORD: &str = "a made up password of the new owner";
pub const LIST: &str = "/api/v1/recovery/unproven";
pub const CONFIRM: &str = "/api/v1/recovery/confirm";
pub const REMOVE: &str = "/api/v1/recovery/remove";
const ME: &str = "/api/v1/auth/me";
pub const METHODS: &str = "/api/v1/auth/methods";
pub const SAML_START: &str = "/api/v1/auth/saml/start";

const META: redb::TableDefinition<&[u8], &[u8]> = redb::TableDefinition::new("meta");

/// The end of the audit chain is lost while the server is off. The vault is open again after it, with `shares`.
pub async fn lose_the_head(s: Server, disk: &Disk, shares: &[String]) -> Server {
    let now = s.now();
    s.running.stop().await;
    {
        let db = redb::Database::builder()
            .create_with_backend(disk.clone())
            .unwrap();
        let tx = db.begin_write().unwrap();
        let mut meta = tx.open_table(META).unwrap();
        assert!(meta.remove(b"audit_head".as_slice()).unwrap().is_some());
        drop(meta);
        tx.commit().unwrap();
    }
    start(disk, now, shares).await
}

pub async fn start(disk: &Disk, now: i64, shares: &[String]) -> Server {
    let s = on_disk(disk).await;
    s.clock.set(now);
    let last = s.shares("/api/v1/unseal", &shares[..3]).await;
    assert_eq!(last.json()["sealed"], false, "{}", last.text());
    s
}

fn socket(s: &Server) -> PathBuf {
    sv_server::console::socket(&s.app().config.data_dir)
}

/// What the server says to one line on the socket of the console. Null: it said nothing.
async fn say(s: &Server, line: impl AsRef<[u8]>) -> Value {
    let mut c = UnixStream::connect(socket(s)).await.unwrap();
    // The server may have hung up already.
    let _ = c.write_all(line.as_ref()).await;
    let _ = c.write_all(b"\n").await;
    let mut all = Vec::new();
    let _ = c.read_to_end(&mut all).await;
    serde_json::from_slice(&all).unwrap_or_default()
}

pub async fn console(s: &Server, ask: Value) -> Value {
    say(s, ask.to_string()).await
}

pub async fn recover(s: &Server, shares: &[String], name: &str, password: &str) -> Value {
    let ask = json!({ "shares": shares, "owner_username": name, "owner_password": password });
    say(s, json!({ "recover": ask }).to_string()).await
}

/// The step on the console and the first sign-in of its owner.
pub async fn new_owner(s: &Server, shares: &[String]) -> Person {
    let done = recover(s, &shares[..3], NEW, NEW_PASSWORD).await;
    let code = done["recovered"]["enrol_code"].as_str();
    let code = code.unwrap_or_else(|| panic!("{}: {}", done["code"], done["message"]));
    s.enrol("local", NEW, NEW_PASSWORD, code).await
}

pub async fn list(p: &Person) -> Vec<Value> {
    let r = p.get(LIST).await.is(200).json();
    r["items"].as_array().unwrap().clone()
}

fn id(items: &[Value], kind: &str, name: &str) -> String {
    let mut found = items
        .iter()
        .filter(|i| i["kind"] == kind && i["name"] == name);
    let one = found.next().unwrap_or_else(|| panic!("no {kind} {name}"));
    assert!(found.next().is_none(), "{kind} {name} twice");
    one["id"].as_str().unwrap().to_owned()
}

pub async fn decide(s: &Server, p: &Person, path: &str, ids: &[String]) -> Reply {
    p.step_up(s).await;
    p.post(path, &json!({ "ids": ids })).await
}

/// All of them, and each says that it was done.
async fn confirm(s: &Server, p: &Person, ids: &[String]) {
    let done = decide(s, p, CONFIRM, ids).await.is(200).json();
    let done = done.as_array().unwrap();
    assert_eq!(done.len(), ids.len());
    for d in done {
        assert_eq!(d["done"], true, "{d}");
    }
}

/// Without the mark, which can only be removed.
fn all_ids(items: &[Value]) -> Vec<String> {
    let ids = items.iter().map(|i| i["id"].as_str().unwrap().to_owned());
    ids.filter(|i| i != MARK).collect()
}

/// The owner has looked through everything.
async fn remove_mark(s: &Server, p: &Person) {
    let mark = [MARK.to_owned()];
    let r = decide(s, p, REMOVE, &mark).await.is(200).json();
    assert_eq!(r[0]["done"], true, "{r}");
    assert!(list(p).await.iter().all(|i| i["id"] != MARK));
}

async fn recovery_of(s: &Server) -> Value {
    let r = s.client().get("/api/v1/status").await.is(200).json();
    r["recovery"].clone()
}

/// Which ways in are off. Their order means nothing.
pub async fn off(s: &Server) -> Value {
    let methods = s.client().get(METHODS).await.is(200).json();
    let mut off = methods["off_after_recovery"].as_array().unwrap().clone();
    off.sort_by_key(ToString::to_string);
    json!(off)
}

/// V1, V2, V3, V4: nothing of the file opens anything, whatever the console is told without the shares, and after the
/// step only its owner gets in.
#[tokio::test(flavor = "multi_thread")]
async fn only_the_owner_whom_the_shares_name_gets_in() {
    let w = World::new().await;
    let (session, enrolled) = (w.owner.client.headers.clone(), w.owner.clone());
    let s = lose_the_head(w.s, &w.disk, &w.shares).await;
    let mut old = s.client();
    old.headers = session;
    assert_eq!(recovery_of(&s).await, "audit_head");

    let nobody = async |why: &str| {
        s.password("local", OWNER, PASSWORD).await.fails(503, why);
        s.password("ldap", "bob", DIRECTORY_PASSWORD)
            .await
            .fails(503, why);
        let machine = s.client();
        machine
            .post("/api/v1/auth/machine", &w.machine_sign_in)
            .await
            .fails(503, why);
        old.get(ME).await.fails(503, why);
    };
    nobody("recovery").await;

    let foreign: Vec<_> = (0..3).map(|_| w.shares[0].clone()).collect();
    let mut wrong = w.shares[..3].to_vec();
    wrong[1] = wrong[1].chars().rev().collect();
    for (shares, name, password) in [
        (&[][..], NEW, NEW_PASSWORD),
        (&w.shares[..2], NEW, NEW_PASSWORD),
        (&foreign[..], NEW, NEW_PASSWORD),
        (&wrong[..], NEW, NEW_PASSWORD),
        (&w.shares[..3], "", NEW_PASSWORD),
        (&w.shares[..3], NEW, "short"),
    ] {
        let r = recover(&s, shares, name, password).await;
        assert!(r["recovered"].is_null() && r["code"].is_string(), "{r}");
        assert!(!r.to_string().contains(NEW_PASSWORD));
        assert_eq!(recovery_of(&s).await, "audit_head");
    }
    nobody("recovery").await;

    // The code is lost: the step can be done again, and only its last code counts.
    let first = recover(&s, &w.shares[..3], NEW, NEW_PASSWORD).await;
    let first = first["recovered"]["enrol_code"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(recovery_of(&s).await, Value::Null);
    let second = recover(&s, &w.shares[1..4], NEW, NEW_PASSWORD).await;
    let ticket = s.password("local", NEW, NEW_PASSWORD).await.is(200).json();
    let old_code = json!({ "ticket": ticket["ticket"], "enrol_code": first });
    s.client()
        .post("/api/v1/auth/totp/enrol", &old_code)
        .await
        .is(401);
    let code = second["recovered"]["enrol_code"].as_str().unwrap();
    let p = s.enrol("local", NEW, NEW_PASSWORD, code).await;
    p.get(ME).await.is(200);
    assert_eq!(p.get(LIST).await.is(200).json()["most_ids"], 500);

    // An owner is in, so the shares alone change nothing any more.
    let again = recover(&s, &w.shares[..3], "third.owner", NEW_PASSWORD).await;
    assert_eq!(again["code"], "conflict", "{again}");
    p.get(ME).await.is(200);

    // Of the old ones nobody: the password, the second factor, the machine and the session.
    s.password("local", OWNER, PASSWORD)
        .await
        .fails(401, "bad_credentials");
    let bob = s.password("ldap", "bob", DIRECTORY_PASSWORD).await.is(200);
    assert_eq!(bob.json()["enrolled"], false);
    s.client()
        .post("/api/v1/auth/machine", &w.machine_sign_in)
        .await
        .fails(401, "bad_credentials");
    old.get(ME).await.is(401);

    // Everything is confirmed: they are back as they were.
    // But the account of the first step stays off: the name is in use.
    let items = list(&p).await;
    let first = id(&items, "account", NEW);
    let mut ids = all_ids(&items);
    ids.retain(|i| *i != first);
    confirm(&s, &p, &ids).await;
    let only = [first];
    let r = decide(&s, &p, CONFIRM, &only).await.is(200).json();
    assert_eq!(r[0]["code"], "conflict", "{r}");
    assert_eq!(all_ids(&list(&p).await), only);
    let r = decide(&s, &p, REMOVE, &only).await.is(200).json();
    assert_eq!(r[0]["done"], true, "{r}");
    remove_mark(&s, &p).await;
    assert_eq!(list(&p).await, Vec::<Value>::new());
    s.sign_in("local", OWNER, PASSWORD, &enrolled).await.is(200);
    s.client()
        .post("/api/v1/auth/machine", &w.machine_sign_in)
        .await
        .is(200);

    // The list and the decisions are for an owner only, also when the others are back.
    for (name, who) in [
        ("admin", &w.admin),
        ("operator", &w.operator),
        ("auditor", &w.auditor),
    ] {
        let p = s.new_session(name, who).await;
        p.get(LIST).await.fails(403, "forbidden");
        p.step_up(&s).await;
        for path in [CONFIRM, REMOVE] {
            let ids = json!({ "ids": ["00000000-0000-4000-8000-000000000000"] });
            p.post(path, &ids).await.fails(403, "forbidden");
        }
    }
}

/// V7, V8, V9
#[tokio::test(flavor = "multi_thread")]
async fn the_owner_confirms_or_removes_what_the_list_shows() {
    let w = World::new().await;
    let s = lose_the_head(w.s, &w.disk, &w.shares).await;
    let p = new_owner(&s, &w.shares).await;

    // Nobody knows which times were set for the session, so the shortest hold until the owner has looked.
    s.clock.advance(5 * 60_000);
    p.get(ME).await.is(401);
    let r = s.sign_in("local", NEW, NEW_PASSWORD, &p).await.is(200);
    let p = Person::from(&s.client(), &r, p.totp.clone());
    remove_mark(&s, &p).await;
    // The step itself took away the row without a name, and the one of the setup, which is over; the mark stands in the
    // place of the first.
    assert_eq!(s.audit("collection.remove").len(), 2);

    let r = p.get(LIST).await.is(200);
    for secret in &w.planted {
        assert!(!r.text().contains(secret.as_str()), "a secret in the list");
    }
    let items = list(&p).await;
    let secret = id(&items, "secret", "erp/db");
    assert_eq!(secret, w.secret);
    let account = id(&items, "account", "second.owner");
    let (saml, microsoft) = (
        id(&items, "setting", "saml"),
        id(&items, "setting", "microsoft"),
    );
    let key = id(&items, "machine_key", "erp-app");
    let machine = id(&items, "machine", "erp-app");
    let grants: Vec<_> = items.iter().filter(|i| i["kind"] == "grant").collect();
    assert!(grants.len() >= 7, "{}", grants.len());
    assert!(grants.iter().all(|g| g["grant"]["subject"].is_string()));

    // A fresh second factor, and a list with a length.
    let one = json!({ "ids": [secret] });
    for path in [CONFIRM, REMOVE] {
        s.clock.advance(6 * 60_000);
        p.post(path, &one).await.fails(403, "step_up_required");
        decide(&s, &p, path, &[]).await.fails(400, "invalid");
        let many = vec![secret.clone(); 501];
        decide(&s, &p, path, &many).await.fails(400, "invalid");
    }
    assert_eq!(list(&p).await.len(), items.len());

    // One that is not there stops no other. Named twice it is done once. Each has its record.
    let unknown = "00000000-0000-4000-8000-000000000000".to_owned();
    let ids = [&secret, &unknown, &machine, &secret, &saml].map(Clone::clone);
    let r = decide(&s, &p, CONFIRM, &ids).await.is(200).json();
    let r: Vec<_> = r
        .as_array()
        .unwrap()
        .iter()
        .map(|r| (&r["id"], &r["done"], &r["code"]))
        .collect();
    assert_eq!(
        json!(r),
        json!([
            [secret, true, ""],
            [unknown, false, "not_found"],
            [machine, true, ""],
            [saml, true, ""],
        ])
    );
    assert_eq!(s.audit("secret.confirm").len(), 1);
    assert_eq!(s.audit("collection.confirm").len(), 2);
    // What is confirmed is not off any more, so it cannot be removed here.
    let r = decide(&s, &p, REMOVE, &[machine, account.clone(), microsoft, key])
        .await
        .is(200)
        .json();
    let r: Vec<_> = r.as_array().unwrap().iter().map(|r| &r["done"]).collect();
    assert_eq!(json!(r), json!([false, true, true, true]));
    assert_eq!(s.audit("collection.remove").len(), 2 + 3);
    let left = list(&p).await;
    assert_eq!(left.len(), items.len() - 6);
    assert!(!left.iter().any(|i| i["id"] == account.as_str()));

    // The grants, all of them away: nobody but the new owner has a right.
    let grants: Vec<_> = grants
        .iter()
        .map(|g| g["id"].as_str().unwrap().to_owned())
        .collect();
    decide(&s, &p, REMOVE, &grants).await.is(200);
    assert_eq!(s.audit("grant.delete").len(), grants.len());
    let have = p.get("/api/v1/grants").await.is(200).text();
    assert!(!have.contains(&w.bob.id), "{have}");
    p.get(ME).await.is(200);
}

/// V5: the new owner has the name of the old one. He gets nothing of the old account, and it cannot push him out.
#[tokio::test(flavor = "multi_thread")]
async fn the_name_of_an_old_account_gives_nothing() {
    let w = World::new().await;
    let old_id = w.owner.id.clone();
    let s = lose_the_head(w.s, &w.disk, &w.shares).await;
    let done = recover(&s, &w.shares[..3], OWNER, NEW_PASSWORD).await;
    let code = done["recovered"]["enrol_code"].as_str().unwrap();
    s.password("local", OWNER, PASSWORD)
        .await
        .fails(401, "bad_credentials");
    let p = s.enrol("local", OWNER, NEW_PASSWORD, code).await;
    assert_ne!(p.id, old_id);

    let items = list(&p).await;
    let old = [id(&items, "account", OWNER)];
    let r = decide(&s, &p, CONFIRM, &old).await.is(200).json();
    assert_eq!(
        (&r[0]["done"], &r[0]["code"]),
        (&json!(false), &json!("conflict"))
    );
    p.get(ME).await.is(200);
    let r = decide(&s, &p, REMOVE, &old).await.is(200).json();
    assert_eq!(r[0]["done"], true, "{r}");
    p.get(ME).await.is(200);
    s.sign_in("local", OWNER, NEW_PASSWORD, &p).await.is(200);
    s.password("local", OWNER, PASSWORD)
        .await
        .fails(401, "bad_credentials");
}

/// V10: SAML.
#[tokio::test(flavor = "multi_thread")]
async fn saml_that_is_off_says_so_until_it_is_confirmed() {
    let w = World::new().await;
    let s = lose_the_head(w.s, &w.disk, &w.shares).await;
    let p = new_owner(&s, &w.shares).await;
    // The directory was never set, and nobody can say that yet.
    assert_eq!(off(&s).await, json!(["ldap", "microsoft", "saml"]));
    s.client()
        .get(SAML_START)
        .await
        .fails(503, "off_after_recovery");
    let r = s
        .client()
        .with("content-type", "application/x-www-form-urlencoded");
    let r = r
        .send(
            Method::POST,
            "/api/v1/auth/saml/acs",
            "SAMLResponse=AA&RelayState=x",
        )
        .await;
    assert_eq!(r.header("set-cookie"), "", "{}", r.text());

    confirm(&s, &p, &[id(&list(&p).await, "setting", "saml")]).await;
    assert_eq!(off(&s).await, json!(["ldap", "microsoft"]));
    s.client().get(SAML_START).await.is(303);
    // Not used any more, and never switched on.
    let ids = [id(&list(&p).await, "setting", "microsoft")];
    decide(&s, &p, REMOVE, &ids).await.is(200);
    assert_eq!(off(&s).await, json!(["ldap", "microsoft"]));
    remove_mark(&s, &p).await;
    assert_eq!(off(&s).await, json!([]));
    s.client().get(START).await.fails(404, "not_configured");
}

/// V10: the directory and Microsoft. Without the directory every account of the tenant would come in.
#[tokio::test(flavor = "multi_thread")]
async fn microsoft_waits_for_the_directory() {
    let disk = Disk::default();
    let s = on_disk(&disk).await;
    let code = s.setup_code();
    let shares = s.set_up().await;
    let owner = s.enrol("local", OWNER, PASSWORD, &code).await;
    let o = Office::of(s, owner).await;
    o.switch_on().await;
    o.ann().await;
    let event = AuditEvent::new("settings.ldap", Outcome::Success);
    let ctx = Context::system("test");
    sv_server::settings::put(&o.s.app().vault, &ctx, "ldap", &ldap(), event).unwrap();
    o.s.app().reload_auth().unwrap();

    let s = lose_the_head(o.s, &disk, &shares).await;
    let p = new_owner(&s, &shares).await;
    assert_eq!(off(&s).await, json!(["ldap", "microsoft", "saml"]));
    let ways = async |ldap: u16, microsoft: u16| {
        let r = s.password("ldap", ANN, DIRECTORY_PASSWORD).await;
        let m = s.client().get(START).await;
        for (r, want) in [(r, ldap), (m, microsoft)] {
            assert_eq!(r.status, want, "{}", r.text());
            assert!(want < 400 || r.code() == "off_after_recovery");
        }
    };
    ways(503, 503).await;
    let items = list(&p).await;
    confirm(&s, &p, &[id(&items, "setting", "microsoft")]).await;
    ways(503, 503).await;
    assert_eq!(off(&s).await, json!(["ldap", "microsoft", "saml"]));
    confirm(&s, &p, &[id(&items, "setting", "ldap")]).await;
    ways(200, 303).await;
    assert_eq!(off(&s).await, json!(["saml"]));
    remove_mark(&s, &p).await;
    ways(200, 303).await;
    assert_eq!(off(&s).await, json!([]));

    // Ann comes back with the rest: her link, her second factor and the keys of Microsoft.
    let rest = all_ids(&list(&p).await);
    confirm(&s, &p, &rest).await;
    let o = Office {
        s,
        owner: p.clone(),
        admin: p,
        entra: o.entra,
    };
    o.signed_in(ANN).await;
}

/// V4: the storage fails at every write of the step in turn. The step again names the owner all the same.
#[tokio::test(flavor = "multi_thread")]
async fn a_step_that_stopped_half_way_can_be_done_again() {
    for n in 1..60 {
        let disk = Disk::default();
        let s = on_disk(&disk).await;
        let code = s.setup_code();
        let shares = s.set_up().await;
        s.enrol("local", OWNER, PASSWORD, &code).await;
        let s = lose_the_head(s, &disk, &shares).await;
        disk.fail_at(n);
        let first = recover(&s, &shares[..3], NEW, NEW_PASSWORD).await;
        if first["recovered"].is_object() {
            assert!(n > 4, "the step needs several writes");
            return;
        }
        let now = s.now();
        s.running.stop().await;
        disk.repair();
        let s = start(&disk, now, &shares).await;
        let r = s.password("local", OWNER, PASSWORD).await.status.as_u16();
        assert!([401, 503].contains(&r), "write {n}: {r}");
        let p = new_owner(&s, &shares).await;
        p.get(LIST).await.is(200);
        s.running.stop().await;
    }
    panic!("the step does not come to its end");
}

/// R6, V11: a write that was signed before the step is refused after it, also when its machine is confirmed.
#[tokio::test(flavor = "multi_thread")]
async fn a_signed_write_from_before_the_step_is_refused() {
    let w = World::new().await;
    everything_in_erp(&w);
    let s = lose_the_head(w.s, &w.disk, &w.shares).await;
    s.clock.advance(OPEN_LONG_ENOUGH_MS);
    let target = "secretsmanager.PutSecretValue";
    let body = |n: u32| {
        let token = format!("00000000-0000-4000-8000-{n:012}");
        json!({ "SecretId": "erp/db", "SecretString": VALUE, "ClientRequestToken": token })
            .to_string()
    };
    let kept = sign(&s.client(), &w.key, s.now(), target, &body(1));
    // Refused at that time, so no replay marker knows it.
    let r = kept.send(Method::POST, "/", body(1)).await;
    assert!(!r.status.is_success(), "{}", r.text());

    let p = new_owner(&s, &w.shares).await;
    let ids = all_ids(&list(&p).await);
    confirm(&s, &p, &ids).await;
    let r = kept.send(Method::POST, "/", body(1)).await;
    assert!(r.status.is_client_error(), "{} {}", r.status, r.text());
    s.clock.advance(OPEN_LONG_ENOUGH_MS);
    let new = sign(&s.client(), &w.key, s.now(), target, &body(2));
    new.send(Method::POST, "/", body(2)).await.is(200);
}

/// V6
#[tokio::test(flavor = "multi_thread")]
async fn the_socket_of_the_console_takes_nothing_strange() {
    let s = Server::start().await;
    let at = socket(&s);
    let mode = std::fs::metadata(&at).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    // Nothing to recover yet, and only the state is asked for.
    assert_eq!(say(&s, "{}").await["status"]["initialised"], false);
    let r = recover(&s, &[], NEW, NEW_PASSWORD).await;
    assert_eq!(r["code"], "not_initialised");
    s.set_up().await;
    let long = format!("{{\"recover\":\"{}\"}}", "a".repeat(17_000));
    for bad in [
        "",
        "{",
        "[3]",
        r#"{"recover":{"shares":["x"]}}"#,
        "\u{0}\u{0}",
    ] {
        assert_eq!(say(&s, bad).await["code"], "invalid", "{bad}");
    }
    let r = say(&s, long).await;
    assert!(r.is_null() || r["code"] == "too_large", "{r}");

    // Those who say nothing take the place of nobody for long, and one is always free below the limit.
    let mut quiet = Vec::new();
    for _ in 0..3 {
        quiet.push(UnixStream::connect(&at).await.unwrap());
    }
    // The call before may still hold its place for a moment after its answer; the quiet ones hold theirs for ten seconds.
    let mut r = say(&s, "{}").await;
    for _ in 0..20 {
        if !r.is_null() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        r = say(&s, "{}").await;
    }
    assert_eq!(r["status"]["sealed"], false);
    drop(quiet);

    // A server that was stopped hard left its socket. A file of somebody is not touched.
    let Server {
        running,
        clock,
        dir,
    } = s;
    let config = running.app.config.clone();
    running.stop().await;
    let _ = std::fs::remove_file(&at);
    drop(std::os::unix::net::UnixListener::bind(&at).unwrap());
    let running = sv_server::start(config.clone(), hooks(&clock))
        .await
        .unwrap();
    let s = Server {
        running,
        clock,
        dir,
    };
    let r = say(&s, "{}").await;
    assert_eq!(r["status"]["sealed"], true);
    let r = recover(&s, &[], NEW, NEW_PASSWORD).await;
    assert_eq!(r["code"], "sealed");
    let Server {
        running,
        clock,
        dir,
    } = s;
    running.stop().await;
    let _ = std::fs::remove_file(&at);
    std::fs::write(&at, "mine").unwrap();
    let running = sv_server::start(config, hooks(&clock)).await.unwrap();
    let s = Server {
        running,
        clock,
        dir,
    };
    s.client().get("/api/v1/status").await.is(200);
    assert_eq!(std::fs::read_to_string(&at).unwrap(), "mine");
}

/// R1: collection and key of a lasting row stand in the audit chain, so a key is a fixed name or a hash.
#[tokio::test(flavor = "multi_thread")]
async fn the_key_of_a_lasting_row_tells_nothing() {
    let w = World::new().await;
    everything_in_erp(&w);
    let s = lose_the_head(w.s, &w.disk, &w.shares).await;
    new_owner(&s, &w.shares).await;
    let rows = s.app().vault.unproven_collection(&Context::system("test"));
    let mut seen = std::collections::BTreeSet::new();
    for r in rows.unwrap() {
        let (table, key) = (r.collection.as_str(), r.item.key.as_str());
        let hash = key.len() == 64 && key.bytes().all(|b| b.is_ascii_hexdigit());
        let name = ["settings", "brand"].contains(&table)
            && key
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b"-_.".contains(&b));
        assert!(hash || name, "{table}: a key that is no hash");
        seen.insert(r.collection);
    }
    assert!(seen.len() >= 6, "{seen:?}");
}

/// R2: what happens every day writes no lasting row, over all tables, so the audit chain does not grow with it.
#[tokio::test(flavor = "multi_thread")]
async fn ordinary_use_writes_no_lasting_row() {
    let w = World::new().await;
    everything_in_erp(&w);
    let s = &w.s;
    let count = || s.audit("collection.write").len();
    let (before, all) = (count(), s.audit("auth.sign_in").len());
    assert!(before > 0, "the lasting rows of the start are recorded");
    for _ in 0..3 {
        s.clock.advance(61_000);
        s.sign_in("local", OWNER, PASSWORD, &w.owner).await.is(200);
        s.new_session("bob", &w.bob).await.get(ME).await.is(200);
        let first = s.password("local", OWNER, PASSWORD).await.is(200).json();
        let body = json!({ "ticket": first["ticket"], "code": "000000" });
        s.client().post("/api/v1/auth/totp", &body).await.is(401);
        s.password("local", OWNER, "a wrong password").await.is(401);
        let m = s.client();
        m.post("/api/v1/auth/machine", &w.machine_sign_in)
            .await
            .is(200);
        w.machine.get(ME).await;
        w.owner
            .step_up(s)
            .await
            .get("/api/v1/secrets")
            .await
            .is(200);
        for (target, body) in [
            ("GetSecretValue", json!({ "SecretId": "erp/db" })),
            (
                "PutSecretValue",
                json!({ "SecretId": "erp/db", "SecretString": VALUE,
                "ClientRequestToken": uuid::Uuid::new_v4().to_string() }),
            ),
        ] {
            let (target, body) = (format!("secretsmanager.{target}"), body.to_string());
            let c = sign(&s.client(), &w.key, s.now(), &target, &body);
            c.send(Method::POST, "/", body).await.is(200);
        }
        let app = s.app().clone();
        tokio::task::spawn_blocking(move || sv_server::background::minute(&app))
            .await
            .unwrap();
    }
    assert!(s.audit("auth.sign_in").len() > all);
    assert_eq!(count(), before);
}
