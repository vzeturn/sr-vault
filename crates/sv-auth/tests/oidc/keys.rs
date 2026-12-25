//! Which signing keys count: K1 to K10.
use super::*;
use serde_json::{Value, json};
use sv_auth::machine::{MachineInput, Machines};
use sv_auth::oidc::{KeyState, OidcSettings, REPORT_TTL_MS};
use sv_auth::session::NewSession;
use sv_auth::signin::Realm;

const DAY: i64 = 24 * 60 * 60_000;

fn both() -> String {
    list(&[&MAIN, &NEXT])
}

impl World {
    fn report(&self, who: &NewSession, list: &str) -> sv_auth::oidc::KeyChanges {
        self.s.oidc_report_keys(who.token.expose(), list).unwrap()
    }

    fn state(&self, key: &Signer) -> Option<KeyState> {
        let wanted = self.fingerprint(key);
        let all = self.s.oidc_keys().unwrap();
        all.iter()
            .find(|k| k.fingerprint == wanted)
            .map(|k| k.state)
    }

    /// A directory account that is an administrator, signed in with password and code.
    async fn admin(&self, d: &Directory, name: &str) -> NewSession {
        let done = self
            .with_password(Realm::Directory, name, &d.password)
            .await;
        self.make_admin(&done.0);
        done.0
    }

    /// A Microsoft account that is an administrator, without a directory, and gave the code of the vault.
    async fn microsoft_admin(&self, signer: &Signer, oid: &str) -> NewSession {
        let session = self.session(signer, oid).await;
        self.make_admin(&session);
        self.with_totp(session).await
    }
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
        let r = w.s.oidc_report_keys(token, text);
        assert_eq!(why(r), bad, "{}", &text[..text.len().min(80)]);
        assert_eq!(why(w.s.oidc_accept_keys(token, &[], Some(text))), bad);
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
        let r = w.service().read_keys(&alone);
        assert_eq!(why(r), bad, "{name}={value}");
        // Beside a good key it is left out.
        let beside = json!({ "keys": [key, NEXT.jwk()] }).to_string();
        assert_eq!(
            w.service().read_keys(&beside).unwrap().len(),
            1,
            "{name}={value}"
        );
    }
    // Microsoft leaves some of the names out.
    let mut key = MAIN.jwk();
    for name in ["use", "issuer", "cloud_instance_name"] {
        key.as_object_mut().unwrap().remove(name);
    }
    let r = w.service().read_keys(&json!({ "keys": [key] }).to_string());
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
    let gone = w.fingerprint(&MAIN);
    assert!(w.s.oidc_remove_key(root.token.expose(), &gone).unwrap());
    refused(w.come(ANN).await);
}

#[tokio::test]
async fn k3_the_setup_needs_an_administrator_with_a_step_up() {
    let w = World::new(None, T0);
    let root = w.root("root").await;
    let token = root.token.expose();
    let (all, text) = (vec![w.fingerprint(&MAIN)], list(&[&MAIN]));
    // A fingerprint that nobody has seen; then nothing of the call counts.
    let more = [all.clone(), vec!["00".repeat(32)]].concat();
    let r = w.s.oidc_accept_keys(token, &more, Some(&text));
    assert_eq!(why(r), Some(Refusal::InvalidInput));
    assert_eq!(
        why(w.s.oidc_accept_keys(token, &all, None)),
        Some(Refusal::InvalidInput)
    );
    assert!(w.s.oidc_keys().unwrap().is_empty());
    // Only what was confirmed is accepted, not the whole list.
    let done = w.s.oidc_accept_keys(token, &all, Some(&both())).unwrap();
    assert_eq!(done.len(), 1);
    assert_eq!(w.state(&NEXT), None);
    assert_eq!(done[0].by, [root.session.principal.id.as_str()]);
    assert_eq!(w.alerts.count("signing_key_accepted"), 1);
    assert!(
        w.s.oidc_accept_keys(token, &all, Some(&text))
            .unwrap()
            .is_empty()
    );
    let next = [w.fingerprint(&NEXT)];
    w.clock.advance(5 * 60_000);
    let r = w.s.oidc_accept_keys(token, &next, Some(&both()));
    assert_eq!(why(r), Some(Refusal::StepUpRequired));
    // A break-glass account that the policy does not call an administrator.
    let eve = w.root("eve").await;
    w.admins
        .0
        .lock()
        .unwrap()
        .remove(&eve.session.principal.person);
    let token = eve.token.expose();
    let no = Some(Refusal::NotAdministrator);
    assert_eq!(why(w.s.oidc_accept_keys(token, &next, Some(&both()))), no);
    assert_eq!(why(w.s.oidc_remove_key(token, &all[0])), no);
    assert_eq!(why(w.s.oidc_report_keys(token, &both())), no);
    assert_eq!(w.state(&NEXT), None);
}

#[tokio::test]
async fn k4_one_person_is_not_two_administrators() {
    let d = Directory::new();
    let (w, root) = World::ready(Some(d.clone()), T0).await;
    let ann = w.admin(&d, "ann").await;
    for _ in 0..3 {
        let changes = w.report(&ann, &both());
        assert!(changes.accepted.is_empty());
        w.clock.advance(60_000);
    }
    assert_eq!(w.alerts.count("signing_key_reported"), 1);
    // An ordinary user.
    let (bob, _) = w.with_password(Realm::Directory, "bob", &d.password).await;
    let r = w.s.oidc_report_keys(bob.token.expose(), &both());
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
    let r = w.s.oidc_report_keys("no-session", &both());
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
    let r = w.s.oidc_report_keys(erp.token.expose(), &both());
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
        assert_eq!(why(w.s.oidc_report_keys(one.token.expose(), &both())), no);
    }
    assert_eq!(w.state(&NEXT), None, "not even noted");
    assert_eq!(w.alerts.count("signing_key_reported"), 0);
    let ann = w.with_totp(ann).await;
    assert_eq!(w.report(&ann, &both()).reported.len(), 1);
    // The other one still does not count, for a key or against one.
    let (more, less) = (both(), list(&[&NEXT]));
    for text in [&more, &less] {
        assert_eq!(why(w.s.oidc_report_keys(bob.token.expose(), text)), no);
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

/// Reports from sessions that rest on the very key do not count, neither do old ones.
#[tokio::test]
async fn k5_a_key_does_not_speak_for_itself() {
    let (w, root) = World::ready(None, T0).await;
    w.accept(&root, &[&NEXT]);
    let ann = w.microsoft_admin(&NEXT, ANN).await;
    let bob = w.microsoft_admin(&MAIN, BOB).await;
    let carl = w
        .microsoft_admin(&MAIN, "c0000000-0000-4000-8000-000000000003")
        .await;
    // The key goes away through reports; the sessions stay.
    w.report(&bob, &list(&[&MAIN]));
    assert_eq!(w.report(&carl, &list(&[&MAIN])).removed.len(), 1);
    assert_eq!(w.state(&NEXT), None);
    // It comes back.
    assert_eq!(w.report(&ann, &both()).reported.len(), 1);
    assert!(
        w.report(&bob, &both()).accepted.is_empty(),
        "bob and one that does not count"
    );
    assert!(w.report(&ann, &both()).accepted.is_empty());
    assert_eq!(w.state(&NEXT), Some(KeyState::Reported));
    assert_eq!(w.report(&carl, &both()).accepted.len(), 1);
}

#[tokio::test]
async fn k5_old_reports_do_not_count() {
    let d = Directory::new();
    let (w, _) = World::ready(Some(d.clone()), T0).await;
    let ann = w.admin(&d, "ann").await;
    w.report(&ann, &both());
    w.clock.advance(REPORT_TTL_MS - DAY);
    let bob = w.admin(&d, "bob").await;
    w.clock.advance(0);
    assert_eq!(w.state(&NEXT), Some(KeyState::Reported));
    assert_eq!(w.report(&bob, &both()).accepted.len(), 1, "six days");
    let third = Signer::new("third-key");
    let all = list(&[&MAIN, &NEXT, &third]);
    assert_eq!(w.report(&bob, &all).reported.len(), 1);
    w.clock.advance(REPORT_TTL_MS);
    let carl = w.admin(&d, "carl").await;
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
    let r = w.s.oidc_report_keys(ann.token.expose(), "{\"keys\":[]}");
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
    let main = w.fingerprint(&MAIN);
    let sessions = w.s.sessions();
    // From a Microsoft session, without the code of the vault.
    w.make_admin(&on_next);
    let r = w.s.oidc_remove_key(on_next.token.expose(), &main);
    assert_eq!(why(r), Some(Refusal::StepUpRequired));
    assert!(w.s.oidc_remove_key(root.token.expose(), &main).unwrap());
    assert!(!w.s.oidc_remove_key(root.token.expose(), &main).unwrap());
    assert_eq!(w.alerts.count("signing_key_removed"), 1);
    assert!(sessions.check(on_main.token.expose(), true).is_err());
    assert!(sessions.check(on_next.token.expose(), true).is_ok());
    assert!(sessions.check(root.token.expose(), true).is_ok());
    let r =
        w.s.oidc_link(ticket.expose(), "bob", &d.password, ip(1))
            .await;
    assert_eq!(why(r), Some(Refusal::TicketInvalid));
    assert_eq!(why(w.come(ANN).await), Some(Refusal::OidcKeyUnknown));
    // Microsoft still lists it, and the browsers of two administrators say so.
    let carl = w.admin(&d, "carl").await;
    let dora = w.admin(&d, "dora").await;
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
        let main = w.fingerprint(&MAIN);
        std::thread::scope(|s| {
            let gone = s.spawn(|| w.s.oidc_remove_key(root.token.expose(), &main));
            let told = s.spawn(|| w.s.oidc_report_keys(ann.token.expose(), &both()));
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
        assert!(new.s.oidc_keys().unwrap().is_empty());
        assert_eq!(why(new.come(ANN).await), Some(Refusal::OidcKeyUnknown));
    }
    let same = World::on(w.store.clone(), None, T0 + 3_600_000, &settings());
    assert!(same.come(ANN).await.is_ok(), "the keys outlive a restart");
}
