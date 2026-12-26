//! Which signing keys count: K1 to K10.
use super::*;
use serde_json::{Value, json};
use sv_auth::machine::{MachineInput, Machines};
use sv_auth::oidc::{KeyState, OidcSettings, REPORT_TTL_MS};
use sv_auth::signin::Realm;

pub const DAY: i64 = 24 * 60 * 60_000;

pub fn both() -> String {
    list(&[&MAIN, &NEXT])
}

#[tokio::test]
async fn k1_only_usable_keys_are_taken_from_a_list() {
    let w = World::new(None, T0);
    let root = w.root("root").await;
    let token = root.token.expose();
    let bad = Some(Refusal::InvalidInput);
    let short: String = list(&[&MAIN]).chars().take(200).collect();
    let many = json!({ "keys": vec![MAIN.jwk(); 51] }).to_string();
    let mut twin = NEXT.jwk();
    twin["kid"] = MAIN.kid.clone().into();
    let twins = json!({ "keys": [MAIN.jwk(), twin] }).to_string();
    let long = format!("{{\"keys\":[], \"x\":\"{}\"}}", "x".repeat(300_000));
    for text in [
        "",
        "[]",
        "{}",
        "{\"keys\":[]}",
        &short,
        &many,
        &twins,
        &long,
    ] {
        let r = w.try_report(&root, text);
        assert_eq!(why(r), bad, "{}", &text[..text.len().min(80)]);
        assert_eq!(why(w.try_accept(&root, &[], Some(text))), bad);
    }
    let weak = MAIN.pair.public_modulus_len() / 2;
    let modulus = |bytes: usize, last: u8| {
        let mut n = vec![0xC5; bytes];
        n[bytes - 1] = last;
        b64(n)
    };
    let changes: Vec<(&str, Value)> = vec![
        ("kty", "EC".into()),
        ("use", "enc".into()),
        ("alg", "RS384".into()),
        ("e", "Aw".into()),
        ("e", "AQ".into()),
        ("e", "AAEAAQ".into()),
        ("n", modulus(weak, 1).into()),
        ("n", modulus(256, 2).into()),
        ("n", modulus(2048, 1).into()),
        ("n", "".into()),
        ("n", b64([&[0u8][..], &[0xC5; 256][..]].concat()).into()),
        ("kid", "".into()),
        ("kid", "a b".into()),
        ("kid", "x".repeat(129).into()),
        (
            "issuer",
            "https://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad/v2.0".into(),
        ),
        ("cloud_instance_name", "microsoftonline.us".into()),
    ];
    for (name, value) in changes {
        let mut key = MAIN.jwk();
        key[name] = value.clone();
        let alone = json!({ "keys": [key.clone()] }).to_string();
        let r = w.s.oidc_read_keys(token, &alone);
        assert_eq!(why(r), bad, "{name}={value}");
        // Beside a good key it is left out.
        let beside = json!({ "keys": [key, NEXT.jwk()] }).to_string();
        assert_eq!(
            w.s.oidc_read_keys(token, &beside).unwrap().len(),
            1,
            "{name}={value}"
        );
    }
    // Microsoft leaves some of the names out.
    let mut key = MAIN.jwk();
    for name in ["use", "issuer", "cloud_instance_name"] {
        key.as_object_mut().unwrap().remove(name);
    }
    let r =
        w.s.oidc_read_keys(token, &json!({ "keys": [key] }).to_string());
    assert_eq!(r.unwrap()[0].fingerprint, w.fingerprint(&MAIN));
}

#[tokio::test]
async fn k2_a_key_opens_nothing_before_it_is_accepted() {
    let w = World::new(None, T0);
    let root = w.root("root").await;
    let refused = |r| {
        let e: AuthError = Result::<_, AuthError>::err(r).unwrap();
        assert_eq!(e.refusal(), Some(Refusal::OidcKeyUnknown));
        assert_eq!(e.public_code(), "oidc_key_unknown");
    };
    refused(w.come(ANN).await);
    for _ in 0..5 {
        refused(w.come(ANN).await);
    }
    assert_eq!(w.alerts.count("signing_key_unknown"), 1);
    w.clock.advance(10 * 60_000);
    // Reported is not accepted.
    let changes = w.report(&root, &list(&[&MAIN]));
    assert_eq!((changes.reported.len(), changes.accepted.len()), (1, 0));
    assert_eq!(w.alerts.count("signing_key_reported"), 1);
    refused(w.come(ANN).await);
    assert_eq!(w.alerts.count("signing_key_unknown"), 2);
    w.clock.advance(-10 * 60_000);
    w.accept(&root, &[&MAIN]);
    assert!(w.come(ANN).await.is_ok());
    // The same key id with another key behind it.
    let twin = Signer::new("main-key");
    let r = w.come_as(&twin, ANN, |_| {}).await;
    assert_eq!(why(r), Some(Refusal::OidcSignature));
    assert!(w.remove(&root, &MAIN).unwrap());
    refused(w.come(ANN).await);
}

#[tokio::test]
async fn k3_the_setup_needs_an_administrator() {
    let w = World::new(None, T0);
    let root = w.root("root").await;
    let (all, text) = (vec![w.fingerprint(&MAIN)], list(&[&MAIN]));
    // A fingerprint that nobody has seen; then nothing of the call counts.
    let more = [all.clone(), vec!["00".repeat(32)]].concat();
    let bad = Some(Refusal::InvalidInput);
    assert_eq!(why(w.try_accept(&root, &more, Some(&text))), bad);
    assert_eq!(why(w.try_accept(&root, &all, None)), bad);
    assert!(w.keys().is_empty());
    // Only what was confirmed is accepted, not the whole list.
    let done = w.try_accept(&root, &all, Some(&both())).unwrap();
    assert_eq!(done.len(), 1);
    assert_eq!(w.state(&NEXT), None);
    assert_eq!(done[0].by, [root.session.principal.id.as_str()]);
    assert_eq!(w.alerts.count("signing_key_accepted"), 1);
    let again = w.try_accept(&root, &all, Some(&text)).unwrap();
    assert!(again.is_empty());
    // A break-glass account that the policy does not call an administrator.
    let eve = w.root("eve").await;
    let mut admins = w.admins.0.lock().unwrap();
    admins.remove(&eve.session.principal.person);
    drop(admins);
    let (no, next) = (Some(Refusal::NotAdministrator), [w.fingerprint(&NEXT)]);
    assert_eq!(why(w.try_accept(&eve, &next, Some(&both()))), no);
    assert_eq!(why(w.remove(&eve, &MAIN)), no);
    assert_eq!(why(w.try_report(&eve, &both())), no);
    assert_eq!(w.state(&NEXT), None);
    assert_eq!(w.state(&MAIN), Some(KeyState::Accepted));
}

#[tokio::test]
async fn k4_one_person_is_not_two_administrators() {
    let d = Directory::new();
    let (w, root) = World::ready(Some(d.clone()), T0).await;
    let ann = w.admin(&d.password, "ann").await;
    for _ in 0..3 {
        let changes = w.report(&ann, &both());
        assert!(changes.accepted.is_empty());
        w.clock.advance(60_000);
    }
    assert_eq!(w.alerts.count("signing_key_reported"), 1);
    // An ordinary user.
    let (bob, _) = w.with_password(Realm::Directory, "bob", &d.password).await;
    let r = w.try_report(&bob, &both());
    assert_eq!(why(r), Some(Refusal::NotAdministrator));
    // Ann with her Microsoft account.
    let other_way = w.link(ANN, "ann", &d.password).await;
    let other_way = w.with_totp(other_way).await;
    assert!(w.report(&other_way, &both()).accepted.is_empty());
    // Break-glass accounts prove nobody.
    let second = w.root("second").await;
    for one in [&root, &second] {
        assert!(w.report(one, &both()).accepted.is_empty());
    }
    assert_eq!(w.state(&NEXT), Some(KeyState::Reported));
    let r = w.come_as(&NEXT, ANN, |_| {}).await;
    assert_eq!(why(r), Some(Refusal::OidcKeyUnknown));
    // Now bob is one.
    w.make_admin(&bob);
    let changes = w.report(&bob, &both());
    assert_eq!(changes.accepted.len(), 1);
    assert_eq!(changes.accepted[0].by.len(), 2);
    assert!(w.come_as(&NEXT, ANN, |_| {}).await.is_ok());
}

/// A machine has no browser and is never an administrator here.
#[tokio::test]
async fn k4_a_machine_reports_nothing() {
    let (w, _) = World::ready(None, T0).await;
    let r = at_once(w.s.oidc_report_keys("no-session", &both()));
    assert_eq!(why(r), Some(Refusal::SessionInvalid));
    let machines = Machines::new(w.store.clone(), w.clock.clone());
    let erp = MachineInput {
        name: "ERP".into(),
        allowed_cidrs: vec!["10.0.0.0/8".into()],
        cert_fingerprints: vec![],
        token_ttl_secs: 900,
    };
    let (_, given) = machines.create(&erp).unwrap();
    let secret = Secret::from(given.secret_id.as_str());
    let who = machines
        .check_secret(&given.role_id, &secret, ip(9))
        .unwrap();
    let erp = w.s.sessions().open_machine(&who).unwrap();
    w.make_admin(&erp);
    let r = w.try_report(&erp, &both());
    assert_eq!(why(r), Some(Refusal::NotAdministrator));
    assert_eq!(w.state(&NEXT), None);
}

/// K10: others can get Microsoft sign-ins of administrators through the shared app registration.
#[tokio::test]
async fn k10_a_report_needs_a_session_with_the_code_of_the_vault() {
    let d = Directory::new();
    let (w, _) = World::ready(Some(d.clone()), T0).await;
    let ann = w.link(ANN, "ann", &d.password).await;
    let bob = w.link(BOB, "bob", &d.password).await;
    let no = Some(Refusal::VaultTotpRequired);
    let e = AuthError::from(Refusal::VaultTotpRequired);
    assert_eq!(e.public_code(), "vault_totp_required");
    // Both have a factor and gave it at the link, but not in these sessions.
    for one in [&ann, &bob, &ann] {
        w.make_admin(one);
        assert_eq!(why(w.try_report(one, &both())), no);
    }
    assert_eq!(w.state(&NEXT), None, "not even noted");
    assert_eq!(w.alerts.count("signing_key_reported"), 0);
    let ann = w.with_totp(ann).await;
    assert_eq!(w.report(&ann, &both()).reported.len(), 1);
    // The other one still does not count, for a key or against one.
    let (more, less) = (both(), list(&[&NEXT]));
    for text in [&more, &less] {
        assert_eq!(why(w.try_report(&bob, text)), no);
    }
    assert_eq!(w.state(&NEXT), Some(KeyState::Reported));
    let r = w.come_as(&NEXT, ANN, |_| {}).await;
    assert_eq!(why(r), Some(Refusal::OidcKeyUnknown));
    // The browser reports in the background, so the code may be older than a step-up.
    let bob = w.with_totp(bob).await;
    w.clock.advance(6 * 60_000);
    let session = w.s.sessions().check(bob.token.expose(), false).unwrap();
    assert!(session.step_up_until.is_none());
    assert_eq!(w.report(&bob, &both()).accepted.len(), 1);
}

#[tokio::test]
async fn k5_two_administrators_bring_a_new_key() {
    let (w, _) = World::ready(None, T0).await;
    let ann = w.microsoft_admin(&MAIN, ANN).await;
    let bob = w.microsoft_admin(&MAIN, BOB).await;
    assert_eq!(w.report(&ann, &both()).reported.len(), 1);
    // Ann does not see it any more: her word is gone.
    w.report(&ann, &list(&[&MAIN]));
    assert_eq!(w.state(&NEXT), None);
    w.report(&bob, &both());
    assert_eq!(w.state(&NEXT), Some(KeyState::Reported));
    let changes = w.report(&ann, &both());
    assert_eq!(changes.accepted.len(), 1);
    assert_eq!(
        w.alerts.count("signing_key_accepted"),
        2,
        "setup and this one"
    );
    assert!(w.report(&bob, &both()).accepted.is_empty(), "nothing new");
}

/// Reports from sessions that rest on the very key do not count.
/// Two reports renew what an owner has accepted. They never begin it, also not after the last key was removed.
#[tokio::test]
async fn k5_two_reports_never_begin_the_trust() {
    let d = Directory::new();
    let w = World::new(Some(d.clone()), T0);
    let root = w.root("root").await;
    let ann = w.admin(&d.password, "ann").await;
    let bob = w.admin(&d.password, "bob").await;
    let nothing = || {
        for one in [&ann, &bob, &ann] {
            let changes = w.report(one, &both());
            assert!(changes.accepted.is_empty(), "nobody typed a code");
        }
    };
    nothing();
    assert_eq!(w.state(&MAIN), Some(KeyState::Reported));
    w.accept(&root, &[&MAIN]);
    assert_eq!(w.report(&ann, &both()).accepted.len(), 1, "a renewal");
    assert!(w.remove(&root, &MAIN).unwrap());
    assert!(w.remove(&root, &NEXT).unwrap());
    nothing();
    assert_eq!(w.state(&NEXT), Some(KeyState::Removed));
}

/// Who can come in now: only a person of this tenant, and only while there is a key to check the answer with.
#[tokio::test]
async fn k5_nobody_comes_from_microsoft_without_a_key_or_from_another_tenant() {
    let w = World::new(None, T0);
    let root = w.root("root").await;
    let comes = |id: &str| w.s.takes_from_source_of(id).unwrap();
    let ann = format!("oidc:{TENANT}|{ANN}");
    w.report(&root, &both());
    assert!(!comes(&ann), "a key that is only reported");
    w.accept(&root, &[&MAIN]);
    assert!(comes(&ann));
    let other = format!("oidc:cccccccc-bbbb-4ccc-8ddd-eeeeeeeeeeee|{ANN}");
    for id in [
        other.as_str(),
        "saml:https://idp.test|a1",
        "local:x",
        "",
        "oidc:",
    ] {
        assert!(!comes(id), "{id}");
    }
    assert!(w.remove(&root, &MAIN).unwrap());
    assert!(!comes(&ann));
}

#[tokio::test]
async fn k5_a_key_does_not_speak_for_itself() {
    let (w, root) = World::ready(None, T0).await;
    w.accept(&root, &[&NEXT]);
    let ann = w.microsoft_admin(&NEXT, ANN).await;
    let bob = w.microsoft_admin(&MAIN, BOB).await;
    let carl = w.microsoft_admin(&MAIN, CARL).await;
    // Three say that MAIN is gone, but the word of two of them rests on it.
    for one in [&bob, &carl, &ann] {
        assert!(w.report(one, &list(&[&NEXT])).removed.is_empty());
    }
    // Two say that NEXT is gone; ann rests on it, so her browser cannot bring it back.
    w.report(&bob, &list(&[&MAIN]));
    assert_eq!(w.report(&carl, &list(&[&MAIN])).removed.len(), 1);
    assert_eq!(w.state(&NEXT), None);
    assert_eq!(
        why(w.try_report(&ann, &both())),
        Some(Refusal::SessionInvalid)
    );
    assert!(w.report(&bob, &both()).accepted.is_empty());
    assert_eq!(w.report(&carl, &both()).accepted.len(), 1);
}

#[tokio::test]
async fn k5_old_reports_do_not_count() {
    let d = Directory::new();
    let (w, _) = World::ready(Some(d.clone()), T0).await;
    let ann = w.admin(&d.password, "ann").await;
    w.report(&ann, &both());
    w.clock.advance(REPORT_TTL_MS - DAY);
    let bob = w.admin(&d.password, "bob").await;
    assert_eq!(w.state(&NEXT), Some(KeyState::Reported));
    assert_eq!(w.report(&bob, &both()).accepted.len(), 1, "six days");
    let third = Signer::new("third-key");
    let all = list(&[&MAIN, &NEXT, &third]);
    assert_eq!(w.report(&bob, &all).reported.len(), 1);
    w.clock.advance(REPORT_TTL_MS);
    let carl = w.admin(&d.password, "carl").await;
    assert!(w.report(&carl, &all).accepted.is_empty(), "seven days");
    assert_eq!(w.state(&third), Some(KeyState::Reported));
}

#[tokio::test]
async fn k6_two_administrators_let_a_key_go() {
    let (w, root) = World::ready(None, T0).await;
    w.accept(&root, &[&NEXT]);
    let ann = w.microsoft_admin(&MAIN, ANN).await;
    let bob = w.microsoft_admin(&MAIN, BOB).await;
    let on_next = w.microsoft_admin(&NEXT, ANN).await;
    let only = list(&[&NEXT]);
    // MAIN is gone, but both rest on it, so they say nothing about it.
    for one in [&ann, &bob] {
        assert!(w.report(one, &only).removed.is_empty());
    }
    let ann = on_next;
    let bob = w.microsoft_admin(&NEXT, BOB).await;
    for _ in 0..2 {
        assert!(w.report(&ann, &only).removed.is_empty());
    }
    // Seen again in between: the count starts anew.
    w.report(&ann, &both());
    assert!(w.report(&bob, &only).removed.is_empty());
    assert_eq!(w.state(&MAIN), Some(KeyState::Accepted));
    assert_eq!(w.report(&ann, &only).removed.len(), 1);
    assert_eq!(w.alerts.count("signing_key_removed"), 1);
    assert_eq!(why(w.come(ANN).await), Some(Refusal::OidcKeyUnknown));
    // An empty list never says "all gone".
    let r = w.try_report(&ann, "{\"keys\":[]}");
    assert_eq!(why(r), Some(Refusal::InvalidInput));
}

#[tokio::test]
async fn k7_one_administrator_removes_a_key_at_once() {
    let d = Directory::new();
    let (w, root) = World::ready(Some(d.clone()), T0).await;
    w.accept(&root, &[&NEXT]);
    let on_main = w.link(ANN, "ann", &d.password).await;
    let on_next = w.session(&NEXT, ANN).await;
    let ticket = w.ticket(BOB).await;
    let sessions = w.s.sessions();
    assert!(w.remove(&root, &MAIN).unwrap());
    assert!(!w.remove(&root, &MAIN).unwrap());
    assert_eq!(w.alerts.count("signing_key_removed"), 1);
    assert!(sessions.check(on_main.token.expose(), true).is_err());
    assert!(sessions.check(on_next.token.expose(), true).is_ok());
    assert!(sessions.check(root.token.expose(), true).is_ok());
    let r = w.begin(&ticket, "bob", &d.password, 1).await;
    assert_eq!(why(r), Some(Refusal::TicketInvalid));
    assert_eq!(why(w.come(ANN).await), Some(Refusal::OidcKeyUnknown));
    // Microsoft still lists it, and the browsers of two administrators say so.
    let carl = w.admin(&d.password, "carl").await;
    let dora = w.admin(&d.password, "dora").await;
    for one in [&carl, &dora, &carl] {
        assert!(w.report(one, &both()).accepted.is_empty());
    }
    assert_eq!(w.state(&MAIN), Some(KeyState::Removed));
    assert_eq!(w.accept(&dora, &[&MAIN]).len(), 1);
    assert!(w.come(ANN).await.is_ok());
}

#[tokio::test]
async fn k8_nothing_is_lost_when_two_come_at_once() {
    for _ in 0..20 {
        let (w, root) = World::ready(None, T0).await;
        let ann = w.microsoft_admin(&MAIN, ANN).await;
        let bob = w.microsoft_admin(&MAIN, BOB).await;
        let accepted = std::thread::scope(|s| {
            let a = s.spawn(|| w.report(&ann, &both()).accepted.len());
            let b = s.spawn(|| w.report(&bob, &both()).accepted.len());
            a.join().unwrap() + b.join().unwrap()
        });
        assert_eq!(accepted, 1);
        std::thread::scope(|s| {
            let gone = s.spawn(|| w.remove(&root, &MAIN));
            let told = s.spawn(|| w.try_report(&ann, &both()));
            assert!(gone.join().unwrap().unwrap());
            // Her session rests on the key, so it may be closed already.
            let _ = told.join().unwrap();
        });
        assert_eq!(w.state(&MAIN), Some(KeyState::Removed));
        assert_eq!(w.state(&NEXT), Some(KeyState::Accepted));
    }
}

#[tokio::test]
async fn k9_keys_belong_to_one_registration() {
    let (w, _) = World::ready(None, T0).await;
    let other = "99999999-2222-4333-8444-555555555555";
    let base = settings();
    for changed in [
        OidcSettings {
            client_id: other.into(),
            ..base.clone()
        },
        OidcSettings {
            tenant_id: other.into(),
            ..base
        },
    ] {
        let new = World::on(w.store.clone(), None, T0, &changed);
        assert!(new.keys().is_empty());
        assert_eq!(why(new.come(ANN).await), Some(Refusal::OidcKeyUnknown));
    }
    let same = World::on(w.store.clone(), None, T0 + 3_600_000, &settings());
    assert!(same.come(ANN).await.is_ok(), "the keys outlive a restart");
}
