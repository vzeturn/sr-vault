//! What holds while a change by an administrator is only half done: K18, K19 and P29. Each change writes
//! first and ends the sessions, reports and requests after it. A server can stop between the two, and
//! another one can answer in that moment.
use super::keys::both;
use super::*;
use serde_json::json;
use sv_auth::Clock;
use sv_auth::machine::{MachineInput, Machines};
use sv_auth::oidc::KeyState;
use sv_auth::session::NewSession;
use sv_auth::signin::Realm;
use sv_auth::store::{Store, Table};

const ANN_AD: &str = "ldap:corp.test|ann";
const BOB_AD: &str = "ldap:corp.test|bob";
const CARL_AD: &str = "ldap:corp.test|carl";
const OTHER_NAME: &str = "a.example@corp.test";

async fn ready() -> (Arc<World>, Arc<Directory>, NewSession) {
    let d = Directory::new();
    let (w, root) = World::ready(Some(d.clone()), T0).await;
    (Arc::new(w), d, root)
}

fn microsoft(oid: &str) -> String {
    format!("oidc:{TENANT}|{oid}")
}

/// Whose reports about the new key are open.
fn word(w: &World) -> Vec<String> {
    let wanted = w.fingerprint(&NEXT);
    let found = w.keys().into_iter().find(|k| k.fingerprint == wanted);
    found.map(|k| k.reported_by).unwrap_or_default()
}

fn confirm(w: &World, admin: &NewSession, code: &str) -> Result<(), AuthError> {
    let (token, id) = (admin.token.expose(), microsoft(ANN));
    at_once(w.s.oidc_confirm_link(token, code, &id, ANN_AD, ip(1)))
}

/// Ann asked for a link that carl may confirm.
async fn asked(w: &World, d: &Directory) -> NewSession {
    let carl = w.admin(&d.password, "carl").await;
    w.rename(ANN, OTHER_NAME);
    w.ask_link(ANN, "ann", &d.password).await;
    carl
}

#[tokio::test]
async fn k18_the_factor_is_gone_and_the_report_still_there() {
    let (w, d, _) = ready().await;
    let ann = w.admin(&d.password, "ann").await;
    let bob = w.admin(&d.password, "bob").await;
    w.report(&ann, &both());
    let w2 = w.clone();
    w.after(Table::Totp, move || {
        assert_eq!(word(&w2), [ANN_AD]);
        assert!(w2.report(&bob, &both()).accepted.is_empty());
        assert_eq!(word(&w2), [BOB_AD]);
    });
    assert!(w.s.reset_factor(ANN_AD).unwrap() && w.has_run());
    assert_eq!(w.state(&NEXT), Some(KeyState::Reported));
}

#[tokio::test]
async fn k18_the_key_is_gone_and_the_report_through_it_still_there() {
    let (w, d, root) = ready().await;
    let ann = w.link(ANN, "ann", &d.password).await;
    let ann = w.with_totp(ann).await;
    w.make_admin(&ann);
    let bob = w.admin(&d.password, "bob").await;
    w.report(&ann, &both());
    let w2 = w.clone();
    w.after(Table::OidcKeys, move || {
        assert_eq!(word(&w2), [microsoft(ANN)]);
        assert!(w2.report(&bob, &both()).accepted.is_empty());
        assert_eq!(word(&w2), [BOB_AD]);
    });
    assert!(w.remove(&root, &MAIN).unwrap() && w.has_run());
    assert_eq!(w.state(&NEXT), Some(KeyState::Reported));
}

/// Its session is open and its code is right, but the account is over.
#[tokio::test]
async fn k18_the_break_glass_account_is_off_and_its_session_open() {
    for (delete, expected) in [
        (false, Refusal::AccountDisabled),
        (true, Refusal::UnknownAccount),
    ] {
        let (w, _, _) = ready().await;
        let spare = w.root("spare").await;
        let w2 = w.clone();
        w.after(Table::LocalAccount, move || {
            let next = [w2.fingerprint(&NEXT)];
            let r = w2.try_accept(&spare, &next, Some(&both()));
            assert_eq!(why(r), Some(expected));
        });
        if delete {
            assert!(w.s.delete_local("spare").unwrap());
        } else {
            w.s.set_local_enabled("spare", false).unwrap();
        }
        assert!(w.has_run());
        assert_eq!(w.state(&NEXT), None);
    }
}

/// Bob is stopped while the directory is asked about him, and stays an administrator by the policy.
#[tokio::test]
async fn k18_the_session_ends_before_the_report_is_written() {
    let (w, d, _) = ready().await;
    let ann = w.admin(&d.password, "ann").await;
    let bob = w.admin(&d.password, "bob").await;
    w.report(&ann, &both());
    let w2 = w.clone();
    let run = move |_: &mut Principal| w2.s.withdraw(BOB_AD).unwrap();
    *d.meanwhile.lock().unwrap() = Some(Box::new(run));
    let r = w.try_report(&bob, &both());
    assert_eq!(why(r), Some(Refusal::SessionInvalid));
    assert!(d.meanwhile.lock().unwrap().is_none());
    assert_eq!(w.state(&NEXT), Some(KeyState::Reported));
    assert_eq!(word(&w), [ANN_AD]);
}

/// Whoever ended the session has looked for reports before this one was there.
#[tokio::test]
async fn k18_the_session_ends_just_after_the_report_is_written() {
    let (w, d, _) = ready().await;
    let bob = Arc::new(w.admin(&d.password, "bob").await);
    let (w2, bob2) = (w.clone(), bob.clone());
    w.after(Table::OidcKeys, move || {
        assert_eq!(word(&w2), [BOB_AD]);
        w2.s.sessions().close(bob2.token.expose()).unwrap();
    });
    let _ = w.try_report(&bob, &both());
    assert!(w.has_run());
    assert!(word(&w).is_empty());
    assert_eq!(w.state(&NEXT), None);
}

/// K19: each of them has an open session, and a right code where there is one.
#[tokio::test]
async fn k19_every_call_asks_for_the_role() {
    let (w, d, _) = ready().await;
    asked(&w, &d).await;
    let (bob, _) = w.with_password(Realm::Directory, "bob", &d.password).await;
    // The policy names only the Microsoft and directory accounts, so the directory cannot answer for the
    // groups of an assertion.
    let saml = "saml:idp.test|bob";
    let link = json!({"to": BOB_AD, "source": "Claim", "by": null, "at": T0});
    let (link, now) = (link.to_string(), w.clock.now_ms());
    let store = &w.store;
    assert!(
        store
            .insert_new(Table::PersonLink, saml, link.as_bytes(), None, now)
            .unwrap()
    );
    let none = String::new;
    let mut who = Principal::new(saml.into(), AuthMethod::Saml, none(), none(), Vec::new());
    who.person = BOB_AD.into();
    let through_saml = w.s.sessions().open_browser(who, false).unwrap();
    w.second_code(&bob);
    w.second_code(&through_saml);
    let machines = Machines::new(w.store.clone(), w.clock.clone());
    let (_, given) = machines
        .create(&MachineInput {
            name: "ERP".into(),
            allowed_cidrs: vec!["10.0.0.0/8".into()],
            cert_fingerprints: vec![],
            token_ttl_secs: 900,
        })
        .unwrap();
    let secret = Secret::from(given.secret_id.as_str());
    let erp = machines.check_secret(&given.role_id, &secret, ip(9));
    let erp = w.s.sessions().open_machine(&erp.unwrap()).unwrap();
    w.make_admin(&erp);
    let before = w.keys();
    for (name, one) in [("bob", &bob), ("saml", &through_saml), ("erp", &erp)] {
        let token = one.token.expose();
        let code = || match name {
            "erp" => "000000".to_owned(),
            _ => w.code_for(one),
        };
        let (next, main) = ([w.fingerprint(&NEXT)], w.fingerprint(&MAIN));
        let list = both();
        let fresh = code();
        let accept =
            w.s.oidc_accept_keys(token, &fresh, &next, Some(&list), ip(1));
        let accept = at_once(accept);
        for (call, r) in [
            ("keys", w.s.oidc_keys(token).map(|_| ())),
            ("read", w.s.oidc_read_keys(token, &list).map(|_| ())),
            ("accept", accept.map(|_| ())),
            ("report", w.try_report(one, &list).map(|_| ())),
            ("remove", {
                let r = w.s.oidc_remove_key(token, &code(), &main, ip(1));
                r.map(|_| ())
            }),
            ("requests", w.s.oidc_link_requests(token).map(|_| ())),
            ("confirm", confirm(&w, one, &code())),
            ("refuse", {
                let r = w.s.oidc_refuse_link(token, &microsoft(ANN), ANN_AD);
                r.map(|_| ())
            }),
        ] {
            assert_eq!(why(r), Some(Refusal::NotAdministrator), "{name} {call}");
        }
    }
    assert_eq!(w.keys(), before);
    let linked = w.s.people().person_of(&microsoft(ANN)).unwrap();
    assert_eq!(linked, microsoft(ANN));
}

/// P29: not linked and undone, but not linked at all, so nobody gets to read of a link.
#[tokio::test]
async fn p29_the_factor_is_gone_and_the_request_still_there() {
    let (w, d, _) = ready().await;
    let carl = asked(&w, &d).await;
    let w2 = w.clone();
    w.after(Table::Totp, move || {
        let r = confirm(&w2, &carl, &w2.code_for(&carl));
        assert_eq!(why(r), Some(Refusal::LinkRequestUnknown));
    });
    assert!(w.s.reset_factor(ANN_AD).unwrap() && w.has_run());
    assert_eq!(w.alerts.count("persons_linked"), 0);
}

/// P29: the factor was reset, and everything of the person ended, just before the request was there.
#[tokio::test]
async fn p29_no_request_without_a_session() {
    let (w, d, _) = ready().await;
    let carl = w.admin(&d.password, "carl").await;
    w.with_password(Realm::Directory, "ann", &d.password).await;
    w.rename(ANN, OTHER_NAME);
    let ticket = w.ticket(ANN).await;
    let first = w.begin(&ticket, "ann", &d.password, 1).await.unwrap();
    let w2 = w.clone();
    w.after(Table::LinkRequest, move || {
        let now = w2.clock.now_ms();
        assert!(w2.store.take(Table::Totp, ANN_AD, now).unwrap().is_some());
    });
    assert_eq!(why(w.second(&first)), Some(Refusal::TicketInvalid));
    assert!(w.has_run());
    let waiting = w.s.oidc_link_requests(carl.token.expose()).unwrap();
    assert!(waiting.is_empty());
    assert_eq!(w.alerts.count("link_requested"), 0);
}

/// P29: the Microsoft account becomes that of the administrator while the request of ann still waits.
#[tokio::test]
async fn p29_the_administrator_is_the_microsoft_account() {
    let (w, d, _) = ready().await;
    let carl = asked(&w, &d).await;
    w.rename(ANN, "carl@corp.test");
    let w2 = w.clone();
    w.after(Table::PersonLink, move || {
        let linked = w2.s.people().person_of(&microsoft(ANN)).unwrap();
        assert_eq!(linked, CARL_AD);
        let r = confirm(&w2, &carl, &w2.code_for(&carl));
        assert_eq!(why(r), Some(Refusal::ApproverIsRequester));
    });
    w.ask_link(ANN, "carl", &d.password).await;
    assert!(w.has_run());
}
