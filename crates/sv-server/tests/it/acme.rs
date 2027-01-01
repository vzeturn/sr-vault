//! Certificate by ACME: order, renewal, failures and what may be asked by whom. The cases are AC1..AC15 in
//! docs/tests/sv-server.md; the server on the other side is acme_ca.rs.
use crate::acme_ca::{Ca, Mode, TLS_ALPN, acme_digest, authority, probe};
use crate::samples::World;
use crate::setting_up::TestMachine;
use crate::support::Server;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use hyper::Method;
use serde_json::{Value, json};
use std::sync::Arc;
use sv_core::Context;
use sv_server::acme;
use sv_types::{AcmeInput, Outcome, SystemRole, Warning};

const PATH: &str = "/api/v1/tls/acme";
const NAME: &str = "vault.example.com";
const HOUR: i64 = 3_600_000;
const DAY: i64 = 24 * HOUR;
const EAB: &[u8] = b"planted-binding-key-of-32-bytes!";

async fn set_address(w: &World, names: &[&str]) {
    w.owner.step_up(&w.s).await;
    let address = json!({ "url": format!("https://{NAME}"), "names": names });
    w.owner.put("/api/v1/tls/address", &address).await.is(200);
}

/// A vault with its address, and an ACME server.
async fn world() -> (World, Arc<Ca>) {
    let w = World::new().await;
    set_address(&w, &["localhost"]).await;
    let ca = Ca::start(w.s.clock.clone(), w.s.running.address).await;
    (w, ca)
}

fn input(ca: &Ca) -> AcmeInput {
    AcmeInput {
        directory_url: ca.url.clone(),
        email: "it@example.com".into(),
        eab_key_id: String::new(),
        eab_hmac_key: String::new(),
        ca_pem: ca.pem.clone(),
    }
}

fn save(s: &Server, input: &AcmeInput) {
    blocking(|| acme::save(s.app(), &Context::system("test"), input)).unwrap();
}

/// As a handler runs: what changes a setting also opens the firewall, and waits for that.
fn blocking<T>(f: impl FnOnce() -> T) -> T {
    tokio::task::block_in_place(f)
}

/// One look at what is owed. When it returns, what the save before woke is done too.
async fn look(s: &Server) {
    acme::turn(s.app()).await;
}

async fn served(s: &Server) -> Vec<u8> {
    let seen = probe(s.running.address, NAME, &[b"http/1.1"]).await;
    seen.unwrap().leaf
}

fn names_in(leaf: &[u8]) -> Vec<String> {
    use x509_parser::prelude::GeneralName;
    let (_, cert) = x509_parser::parse_x509_certificate(leaf).unwrap();
    let names = cert.subject_alternative_name().unwrap().unwrap();
    let mut out: Vec<String> = names
        .value
        .general_names
        .iter()
        .filter_map(|n| match n {
            GeneralName::DNSName(n) => Some((*n).to_owned()),
            _ => None,
        })
        .collect();
    out.sort();
    out
}

/// What the audit says about orders: the reason of each failure, "first" or "renewal" of each success.
fn orders_told(s: &Server) -> Vec<String> {
    let mut records = s.audit("tls.acme.order");
    records.sort_by_key(|r| r.seq);
    records
        .iter()
        .map(|r| {
            let told = r.details.get("reason").or_else(|| r.details.get("kind"));
            told.cloned().unwrap_or_default()
        })
        .collect()
}

fn warnings(s: &Server) -> Vec<Warning> {
    let mut out = Vec::new();
    acme::warnings(s.app(), &mut out);
    out
}

// AC1, AC2
#[tokio::test(flavor = "multi_thread")]
async fn a_certificate_is_ordered_and_renewed_by_the_clock() {
    let (w, ca) = world().await;
    let before = served(&w.s).await;
    w.owner.step_up(&w.s).await;
    let body = json!({ "directory_url": ca.url, "email": "it@example.com", "ca_pem": ca.pem,
        "eab_key_id": "", "eab_hmac_key": "" });
    w.owner.put(PATH, &body).await.is(200);
    look(&w.s).await;

    let first = served(&w.s).await;
    assert_ne!(first, before);
    assert_eq!(first, ca.last_issued());
    assert_eq!(names_in(&first), ["localhost", NAME]);
    assert_eq!(orders_told(&w.s), ["first"]);
    let state = acme::state(w.s.app());
    assert!(state.on && state.in_use && state.error.is_empty());
    let next = state.next_order.unwrap();
    assert!((next - w.s.now() - 60 * DAY).abs() < HOUR);
    look(&w.s).await;
    assert_eq!(ca.orders(), 1);

    w.s.clock.set(next - 1_000);
    look(&w.s).await;
    assert_eq!(ca.orders(), 1);
    w.s.clock.set(next);
    look(&w.s).await;
    look(&w.s).await;
    assert_eq!(ca.orders(), 2);
    let second = served(&w.s).await;
    assert_eq!(second, ca.last_issued());
    let key = |leaf: &[u8]| {
        let (_, cert) = x509_parser::parse_x509_certificate(leaf).unwrap();
        cert.public_key().raw.to_vec()
    };
    assert_ne!(key(&first), key(&second));
    assert_eq!(orders_told(&w.s), ["first", "renewal"]);
    assert_eq!(ca.state().accounts, 1);
}

// AC3
#[tokio::test(flavor = "multi_thread")]
async fn a_refused_order_keeps_the_certificate_and_waits_longer_each_time() {
    for (mode, reason, problem) in [
        (Mode::Refuse, "refused", "rejectedIdentifier"),
        (Mode::CannotValidate, "challenge", ""),
    ] {
        let (w, ca) = world().await;
        let before = served(&w.s).await;
        ca.state().mode = mode;
        save(&w.s, &input(&ca));
        look(&w.s).await;
        let state = acme::state(w.s.app());
        assert_eq!(
            (state.error.as_str(), state.problem.as_str()),
            (reason, problem)
        );
        assert_eq!(served(&w.s).await, before);
        for (orders, hours) in [(1, 1), (2, 2), (3, 4)] {
            w.s.clock.advance(hours * HOUR - 1_000);
            look(&w.s).await;
            assert_eq!(ca.orders(), orders, "before {hours} h");
            w.s.clock.advance(1_000);
            look(&w.s).await;
            assert_eq!(ca.orders(), orders + 1, "after {hours} h");
        }
        assert_eq!(orders_told(&w.s), [reason; 4]);
        ca.state().mode = Mode::Good;
        w.s.clock.advance(8 * HOUR);
        look(&w.s).await;
        let state = acme::state(w.s.app());
        assert!(state.failing_since.is_none() && state.error.is_empty());
        assert_eq!(served(&w.s).await, ca.last_issued());
    }
}

// AC4, AC5, AC6
#[tokio::test(flavor = "multi_thread")]
async fn a_server_that_is_not_there_not_trusted_or_answers_wrongly_changes_nothing() {
    let (w, ca) = world().await;
    let before = served(&w.s).await;

    let mut away = input(&ca);
    away.directory_url = "https://127.0.0.1:1/directory".into();
    save(&w.s, &away);
    look(&w.s).await;
    assert_eq!(acme::state(w.s.app()).error, "unreachable");

    let mut stranger = input(&ca);
    stranger.ca_pem = authority().0;
    save(&w.s, &stranger);
    look(&w.s).await;
    assert_eq!(acme::state(w.s.app()).error, "trust");
    assert_eq!(ca.state().requests, 0);

    for (mode, reason) in [
        (Mode::Elsewhere, "elsewhere"),
        (Mode::MissingName, "certificate"),
        (Mode::OtherKey, "certificate"),
        (Mode::Ended, "certificate"),
    ] {
        ca.state().mode = mode;
        save(&w.s, &input(&ca));
        look(&w.s).await;
        assert_eq!(acme::state(w.s.app()).error, reason);
        assert_eq!(served(&w.s).await, before);
    }
}

// AC7
#[tokio::test(flavor = "multi_thread")]
async fn the_challenge_certificate_is_only_for_acme_tls_and_only_during_the_order() {
    let (w, ca) = world().await;
    let before = served(&w.s).await;
    let to = w.s.running.address;
    ca.state().hold = true;
    save(&w.s, &input(&ca));
    ca.reached.notified().await;

    let asked = ca.state().orders[0][0].clone();
    let answer = probe(to, &asked, &[TLS_ALPN]).await.unwrap();
    assert_eq!(answer.alpn, TLS_ALPN);
    assert!(acme_digest(&answer.leaf).is_some());
    for (name, alpn) in [
        (asked.as_str(), vec![b"http/1.1".as_slice()]),
        (asked.as_str(), vec![b"h2".as_slice()]),
        (asked.as_str(), vec![TLS_ALPN, b"http/1.1".as_slice()]),
        (asked.as_str(), vec![]),
        ("other.example.com", vec![TLS_ALPN]),
    ] {
        let seen = probe(to, name, &alpn).await;
        if let Some(seen) = seen {
            assert_eq!(seen.leaf, before, "{name} {alpn:?}");
            assert_ne!(seen.alpn, TLS_ALPN);
        }
    }
    assert_eq!(served(&w.s).await, before);

    ca.state().hold = false;
    ca.go.notify_one();
    look(&w.s).await;
    assert_eq!(served(&w.s).await, ca.last_issued());
    let names = ca.state().orders[0].clone();
    for name in names {
        let seen = probe(to, &name, &[TLS_ALPN]).await;
        assert!(seen.is_none_or(|s| s.alpn != TLS_ALPN && acme_digest(&s.leaf).is_none()));
    }
}

// AC8
#[tokio::test(flavor = "multi_thread")]
async fn external_account_binding() {
    let (w, ca) = world().await;
    ca.state().eab = Some(("kid-1".into(), EAB.to_vec()));
    let with = |id: &str, key: &str| {
        let mut all = input(&ca);
        all.eab_key_id = id.into();
        all.eab_hmac_key = key.into();
        all
    };
    let refused = |input: &AcmeInput| {
        let ctx = Context::system("test");
        assert!(blocking(|| acme::save(w.s.app(), &ctx, input)).is_err());
    };
    refused(&with("kid-1", ""));
    refused(&with("", &B64.encode(EAB)));
    refused(&with("kid-1", "not base64 !"));
    refused(&with("kid-1", &B64.encode(b"short")));
    assert!(!acme::state(w.s.app()).on);

    save(&w.s, &with("kid-1", &B64.encode([7_u8; 32])));
    look(&w.s).await;
    assert_eq!(acme::state(w.s.app()).error, "account");
    assert_eq!(ca.orders(), 0);

    save(&w.s, &with("kid-1", &B64.encode(EAB)));
    look(&w.s).await;
    assert_eq!(served(&w.s).await, ca.last_issued());
    // Saved again without the key: the stored one stays. Another key id needs its own key.
    save(&w.s, &with("kid-1", ""));
    assert!(acme::state(w.s.app()).has_eab_key);
    refused(&with("kid-2", ""));
}

// AC9
#[tokio::test(flavor = "multi_thread")]
async fn a_stop_in_the_middle_of_an_order_leaves_the_old_certificate_and_the_next_start_orders() {
    let (w, ca) = world().await;
    let before = served(&w.s).await;
    ca.state().hold = true;
    save(&w.s, &input(&ca));
    ca.reached.notified().await;
    let asked = ca.state().orders[0][0].clone();
    let seen = probe(w.s.running.address, &asked, &[TLS_ALPN]).await;
    let answer = seen.and_then(|x| acme_digest(&x.leaf));
    assert!(answer.is_some());
    {
        let mut state = ca.state();
        state.hold = false;
        state.vault = None;
    }
    let s = w.s.again().await;
    assert_eq!(served(&s).await, before);
    // The next start orders at once, so there can be an answer already: never the one of the order that was cut off.
    let seen = probe(s.running.address, &asked, &[TLS_ALPN]).await;
    assert_ne!(seen.and_then(|x| acme_digest(&x.leaf)), answer);
    // The vault is sealed now: renewal does not need it.
    ca.state().vault = Some(s.running.address);
    look(&s).await;
    assert_eq!(served(&s).await, ca.last_issued());
    assert_eq!(ca.orders(), 2);

    // A state that cannot be read is no state: it is ordered again.
    ca.state().vault = None;
    let file = s.tls_dir().join("acme-state.json");
    let s = s
        .again_after(|_| std::fs::write(&file, "{ half").unwrap())
        .await;
    ca.state().vault = Some(s.running.address);
    look(&s).await;
    assert_eq!(ca.orders(), 3);

    // Settings that cannot be read order nothing and are told.
    let file = s.tls_dir().join("acme.json");
    let s = s
        .again_after(|_| std::fs::write(&file, "{ half").unwrap())
        .await;
    look(&s).await;
    assert_eq!(ca.orders(), 3);
    assert_eq!(served(&s).await, ca.last_issued());
    let state = acme::state(s.app());
    assert_eq!((state.on, state.error.as_str()), (true, "settings"));
    assert_eq!(warnings(&s)[0].code, "acme_failing");
}

// AC10
#[tokio::test(flavor = "multi_thread")]
async fn an_order_runs_once_and_what_changed_meanwhile_wins() {
    let (w, ca) = world().await;
    let before = served(&w.s).await;
    let system = Context::system("test");
    for imported in [false, true] {
        ca.state().hold = true;
        save(&w.s, &input(&ca));
        ca.reached.notified().await;
        if imported {
            blocking(|| acme::replaced(w.s.app(), &system, || Ok(()))).unwrap();
        } else {
            blocking(|| acme::turn_off(w.s.app(), &system)).unwrap();
        }
        ca.state().hold = false;
        ca.go.notify_one();
        look(&w.s).await;
        assert_eq!(served(&w.s).await, before);
        assert!(!acme::state(w.s.app()).on);
    }
    assert_eq!(orders_told(&w.s), ["superseded", "superseded"]);

    // Saved again during an order: that order's certificate is not used, the next one is.
    ca.state().hold = true;
    save(&w.s, &input(&ca));
    ca.reached.notified().await;
    save(&w.s, &input(&ca));
    ca.state().hold = false;
    ca.go.notify_one();
    look(&w.s).await;
    assert_eq!(orders_told(&w.s)[2..], ["superseded", "first"]);
    assert_eq!(served(&w.s).await, ca.last_issued());

    let had = ca.orders();
    w.s.clock.set(acme::state(w.s.app()).next_order.unwrap());
    tokio::join!(look(&w.s), look(&w.s), look(&w.s));
    assert_eq!(ca.orders(), had + 1);
}

// AC11
#[tokio::test(flavor = "multi_thread")]
async fn a_change_of_the_address_orders_at_once() {
    let (w, ca) = world().await;
    save(&w.s, &input(&ca));
    look(&w.s).await;
    let first = served(&w.s).await;

    ca.state().mode = Mode::Refuse;
    set_address(&w, &["localhost", "vault2.example.com"]).await;
    look(&w.s).await;
    assert_eq!(acme::state(w.s.app()).error, "refused");
    assert_eq!(served(&w.s).await, first);

    // Another address again: the pause after the failure does not hold it back.
    ca.state().mode = Mode::Good;
    set_address(&w, &["localhost", "vault3.example.com"]).await;
    look(&w.s).await;
    let now = served(&w.s).await;
    assert_eq!(names_in(&now), ["localhost", NAME, "vault3.example.com"]);
}

// AC12
#[tokio::test(flavor = "multi_thread")]
async fn only_an_owner_with_a_fresh_code_changes_acme() {
    let w = World::new().await;
    let ca = Ca::start(w.s.clock.clone(), w.s.running.address).await;
    let good = json!({ "directory_url": ca.url, "email": "", "ca_pem": ca.pem,
        "eab_key_id": "", "eab_hmac_key": "" });
    let with = |name: &str, value: &str| {
        let mut body: Value = good.clone();
        body[name] = json!(value);
        body
    };
    w.owner.step_up(&w.s).await;
    // No address told yet.
    w.owner.put(PATH, &good).await.fails(400, "invalid");
    set_address(&w, &[]).await;
    for (name, value) in [
        ("directory_url", "http://ca.example.com/directory"),
        ("directory_url", "https://someone@ca.example.com/directory"),
        ("directory_url", ""),
        ("email", "no address"),
        ("ca_pem", ""),
        ("ca_pem", "junk"),
    ] {
        w.owner
            .put(PATH, &with(name, value))
            .await
            .fails(400, "invalid");
    }
    assert!(!acme::state(w.s.app()).on);

    let without_csrf = w.owner.client.without("x-csrf-token");
    without_csrf.json(Method::PUT, PATH, &good).await.is(403);
    w.admin.step_up(&w.s).await;
    w.admin.put(PATH, &good).await.is(403);
    w.admin.delete(PATH).await.is(403);
    w.bob.get(PATH).await.fails(403, "forbidden");
    w.s.client().get(PATH).await.is(401);
    w.s.clock.advance(6 * 60_000);
    w.owner.put(PATH, &good).await.is(403);
    w.owner.delete(PATH).await.is(403);
    assert!(!acme::state(w.s.app()).on);

    w.owner.step_up(&w.s).await;
    w.owner.put(PATH, &good).await.is(200);
    w.s.give_role(&w.bob, SystemRole::Auditor);
    for reader in [&w.owner, &w.admin, &w.bob] {
        assert_eq!(reader.get(PATH).await.is(200).json()["on"], true);
    }
    w.bob.delete(PATH).await.is(403);
    w.owner.delete(PATH).await.is(200);
    assert!(!acme::state(w.s.app()).on);
    let changed = w.s.audit("tls.acme");
    assert_eq!(
        changed
            .iter()
            .filter(|r| r.outcome == Outcome::Success)
            .count(),
        2
    );
}

// AC13
#[tokio::test(flavor = "multi_thread")]
async fn no_key_is_in_an_answer_or_the_audit() {
    let (w, ca) = world().await;
    let key = B64.encode(EAB);
    ca.state().eab = Some(("kid-1".into(), EAB.to_vec()));
    w.owner.step_up(&w.s).await;
    let body = json!({ "directory_url": ca.url, "email": "", "ca_pem": ca.pem,
        "eab_key_id": "kid-1", "eab_hmac_key": key });
    let saved = w.owner.put(PATH, &body).await.is(200);
    look(&w.s).await;
    let state = serde_json::to_string(&acme::state(w.s.app())).unwrap();

    let dir = w.s.tls_dir();
    let account = std::fs::read_to_string(dir.join("acme-account.json")).unwrap();
    let account: Value = serde_json::from_str(&account).unwrap();
    let account_key = account["credentials"]["key_pkcs8"].as_str().unwrap();
    let records: Vec<_> = ["tls.acme", "tls.acme.order"]
        .iter()
        .flat_map(|a| w.s.audit(a))
        .collect();
    let audit = serde_json::to_string(&records).unwrap();
    for told in [saved.text(), state, audit] {
        for secret in [key.as_str(), account_key, "PRIVATE KEY"] {
            assert!(!told.contains(secret), "{told}");
        }
    }
    #[cfg(unix)]
    for file in ["acme.json", "acme-account.json"] {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(dir.join(file))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600, "{file}");
    }
}

// AC14
#[tokio::test(flavor = "multi_thread")]
async fn a_failure_that_goes_on_is_told_once_and_a_short_certificate_is_no_alarm() {
    let (w, ca) = world().await;
    ca.state().lifetime_days = 6;
    save(&w.s, &input(&ca));
    look(&w.s).await;
    assert!(acme::short_notice(w.s.app()).unwrap() <= 2 * DAY);
    let owner = w.owner.get("/api/v1/dashboard").await.is(200);
    assert!(!owner.text().contains("tls_expiring"), "{}", owner.text());

    ca.state().mode = Mode::Refuse;
    w.s.clock.advance(4 * DAY);
    look(&w.s).await;
    // Within 7 days of the end a failure is told at once.
    assert_eq!(warnings(&w.s)[0].code, "acme_failing");
    assert_eq!(w.s.audit("tls.acme.alert").len(), 1);
    w.s.clock.advance(2 * HOUR);
    look(&w.s).await;
    assert_eq!(w.s.audit("tls.acme.alert").len(), 1);

    // A long certificate: told after 3 days of failing.
    ca.state().mode = Mode::Good;
    ca.state().lifetime_days = 200;
    save(&w.s, &input(&ca));
    look(&w.s).await;
    ca.state().mode = Mode::Refuse;
    w.s.clock.set(acme::state(w.s.app()).next_order.unwrap());
    look(&w.s).await;
    assert!(warnings(&w.s).is_empty());
    w.s.clock.advance(3 * DAY);
    look(&w.s).await;
    assert_eq!(warnings(&w.s)[0].code, "acme_failing");
    assert_eq!(w.s.audit("tls.acme.alert").len(), 2);
}

// AC15
#[tokio::test(flavor = "multi_thread")]
async fn the_firewall_opens_for_the_directory_only_while_acme_is_on() {
    let machine = Arc::new(TestMachine::default());
    let hook = machine.clone();
    let s = Server::with_hooks(|_| {}, move |h| h.machine = Some(hook)).await;
    let owner = s.owner().await;
    owner.step_up(&s).await;
    let address = json!({ "url": format!("https://{NAME}"), "names": [] });
    owner.put("/api/v1/tls/address", &address).await.is(200);
    let ca = Ca::start(s.clock.clone(), s.running.address).await;
    // An address of another machine: the vault opens no way to itself. Nobody is there.
    let to: std::net::SocketAddr = "192.0.2.10:9000".parse().unwrap();
    let mut elsewhere = input(&ca);
    elsewhere.directory_url = format!("https://{to}/directory");
    let open = || {
        let ways = machine.ways.lock().unwrap();
        ways.last().is_some_and(|w| w.contains(&to))
    };
    assert!(!open());
    save(&s, &elsewhere);
    assert!(open());
    blocking(|| acme::turn_off(s.app(), &Context::system("test"))).unwrap();
    assert!(!open());
}
