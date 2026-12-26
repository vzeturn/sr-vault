//! Links that an administrator has to confirm, and the ticket for a link: P18 to P23 and P25.
use super::*;
use sv_auth::Clock;
use sv_auth::oidc::{LINK_REQUEST_TTL_MS, LinkRequest, OidcSettings};
use sv_auth::session::{LinkResult, NewSession};
use sv_auth::signin::{OidcOutcome, Realm};
use sv_auth::store::MemoryStore;

const ANN_AD: &str = "ldap:corp.test|ann";
const BOB_AD: &str = "ldap:corp.test|bob";
const CARL_AD: &str = "ldap:corp.test|carl";
const OTHER_NAME: &str = "a.example@corp.test";

fn microsoft(oid: &str) -> String {
    format!("oidc:{TENANT}|{oid}")
}

impl World {
    /// With a right code in the call.
    fn confirm_link(&self, admin: &NewSession, oid: &str, account: &str) -> Result<(), AuthError> {
        self.confirm_with(admin, &self.code_for(admin), oid, account)
    }

    fn confirm_with(
        &self,
        admin: &NewSession,
        code: &str,
        oid: &str,
        account: &str,
    ) -> Result<(), AuthError> {
        let (token, id) = (admin.token.expose(), microsoft(oid));
        at_once(self.s.oidc_confirm_link(token, code, &id, account, ip(1)))
    }

    fn waiting(&self, admin: &NewSession) -> Vec<LinkRequest> {
        self.s.oidc_link_requests(admin.token.expose()).unwrap()
    }

    fn is_linked(&self, oid: &str) -> bool {
        self.s.people().person_of(&microsoft(oid)).unwrap() != microsoft(oid)
    }
}

/// Carl is an administrator. Ann gave password and code, but her Microsoft account has another name.
async fn asked() -> (World, Arc<Directory>, NewSession) {
    let d = Directory::new();
    let (w, _) = World::ready(Some(d.clone()), T0).await;
    let carl = w.admin(&d.password, "carl").await;
    w.rename(ANN, OTHER_NAME);
    let ann = w.ask_link(ANN, "ann", &d.password).await;
    assert!(matches!(ann.link, Some(LinkResult::Waiting { .. })));
    (w, d, carl)
}

/// P18, all of it: unit tests in names.rs.
#[tokio::test]
async fn p18_names_that_agree_need_nobody_else() {
    let d = Directory::new();
    d.change("ann", |a| a.mail = Some("ann.example@mail.test".into()));
    let pairs = OidcSettings {
        equal_suffixes: vec![["Example.test".into(), "corp.test".into()]],
        ..settings()
    };
    for (settings, name, made) in [
        (settings(), "ANN@Corp.test", true),
        (settings(), "Ann.Example@mail.test", true),
        (settings(), "ann@example.test", false),
        (pairs.clone(), "ann@example.test", true),
        (pairs.clone(), "bob@example.test", false),
        (pairs.clone(), "ann@mail.test", false),
        (pairs, "\u{0430}nn@corp.test", false),
        (settings(), "ann", false),
        (settings(), "", false),
    ] {
        let store = Arc::new(MemoryStore::default());
        let w = World::on(store, Some(d.clone()), T0, &settings);
        w.accept(&w.root("root").await, &[&MAIN]);
        w.rename(ANN, name);
        let ticket = w.ticket(ANN).await;
        let first = w.begin(&ticket, "ann", &d.password, 1).await.unwrap();
        let shown = first.link.as_ref().unwrap();
        assert_eq!(shown.needs_administrator, !made, "{name}");
        let new = w.second(&first).unwrap();
        assert_eq!(new.link == Some(LinkResult::Made), made, "{name}");
        assert_eq!(w.is_linked(ANN), made, "{name}");
    }
}

#[tokio::test]
async fn p19_other_names_wait_for_an_administrator() {
    let d = Directory::new();
    let (w, root) = World::ready(Some(d.clone()), T0).await;
    w.rename(ANN, OTHER_NAME);
    let ticket = w.ticket(ANN).await;
    let first = w.begin(&ticket, "ann", &d.password, 1).await.unwrap();
    // Both names are there before the code is typed.
    let shown = first.link.clone().unwrap();
    assert!(shown.needs_administrator);
    let name = shown.microsoft.microsoft.unwrap().name;
    assert_eq!(name.as_deref(), Some(OTHER_NAME));
    assert_eq!(first.principal.login, "ann@corp.test");
    // The password alone asks for nothing.
    assert!(w.waiting(&root).is_empty());
    assert_eq!(w.alerts.count("link_requested"), 0);
    // With the code the person gets the session of the directory account, and nothing more.
    let new = w.second(&first).unwrap();
    let ends_at = w.clock.now_ms() + LINK_REQUEST_TTL_MS;
    assert_eq!(new.link, Some(LinkResult::Waiting { ends_at }));
    let who = &new.session.principal;
    assert_eq!((who.id.as_str(), who.microsoft.is_none()), (ANN_AD, true));
    assert!(!w.is_linked(ANN));
    assert_eq!(w.alerts.count("persons_linked"), 0);
    let told = w.alerts.0.lock().unwrap().last().cloned();
    let expected = sv_auth::Alert::LinkRequested {
        identity: microsoft(ANN),
        person: ANN_AD.into(),
        ends_at,
    };
    assert_eq!(told, Some(expected));
    let all = w.waiting(&root);
    assert_eq!(all.len(), 1);
    let one = &all[0];
    assert_eq!(
        (one.microsoft.as_str(), one.account.as_str()),
        (&*microsoft(ANN), ANN_AD)
    );
    assert_eq!(one.microsoft_name.as_deref(), Some(OTHER_NAME));
    assert_eq!(
        (one.account_login.as_str(), one.ends_at),
        ("ann@corp.test", ends_at)
    );
    // Microsoft alone still opens only the link.
    w.ticket(ANN).await;
    // A name that is no plain one is not shown as one.
    w.rename(BOB, "b\u{043E}b@corp.test");
    w.ask_link(BOB, "bob", &d.password).await;
    let all = w.waiting(&root);
    let of_bob = all.iter().find(|r| r.account == BOB_AD).unwrap();
    assert_eq!(of_bob.microsoft_name, None);
}

#[tokio::test]
async fn p20_who_may_confirm() {
    let (w, d, carl) = asked().await;
    let (bob, _) = w.with_password(Realm::Directory, "bob", &d.password).await;
    let r = w.confirm_link(&bob, ANN, ANN_AD);
    assert_eq!(why(r), Some(Refusal::NotAdministrator));
    // The person, who happens to be an administrator, and the same with a break-glass account.
    let ann = w.admin(&d.password, "ann").await;
    let r = w.confirm_link(&ann, ANN, ANN_AD);
    assert_eq!(why(r), Some(Refusal::ApproverIsRequester));
    let spare = w.root("spare").await;
    let r = w.confirm_link(&spare, ANN, ANN_AD);
    assert_eq!(why(r), Some(Refusal::PersonsNotLinked));
    for code in ["", "000000"] {
        let r = w.confirm_with(&carl, code, ANN, ANN_AD);
        assert_eq!(why(r), Some(Refusal::BadTotp));
    }
    let unknown = Some(Refusal::LinkRequestUnknown);
    assert_eq!(why(w.confirm_link(&carl, BOB, ANN_AD)), unknown);
    assert_eq!(why(w.confirm_link(&carl, ANN, BOB_AD)), unknown);
    assert!(!w.is_linked(ANN));
    assert_eq!(w.waiting(&carl).len(), 1);
    w.confirm_link(&carl, ANN, ANN_AD).unwrap();
    let told = w.alerts.0.lock().unwrap().last().cloned();
    let expected = sv_auth::Alert::PersonsLinked {
        identity: microsoft(ANN),
        person: ANN_AD.into(),
        by: Some(CARL_AD.into()),
    };
    assert_eq!(told, Some(expected));
    assert_eq!(why(w.confirm_link(&carl, ANN, ANN_AD)), unknown);
    assert!(w.waiting(&carl).is_empty());
    // Now Microsoft is enough, with the other name.
    let new = w.session(&MAIN, ANN).await;
    assert_eq!(new.session.principal.person, ANN_AD);
    assert_eq!(new.session.principal.login, "ann@corp.test");
}

/// P20: an administrator who came through Microsoft can do it as well, with the code of the vault.
#[tokio::test]
async fn p20_confirmed_through_microsoft() {
    let (w, d, _) = asked().await;
    let bob = w.link(BOB, "bob", &d.password).await;
    w.make_admin(&bob);
    w.confirm_link(&bob, ANN, ANN_AD).unwrap();
    assert!(w.is_linked(ANN));
}

#[tokio::test]
async fn p20_a_request_ends() {
    let unknown = Some(Refusal::LinkRequestUnknown);
    let (w, d, _) = asked().await;
    w.clock.advance(LINK_REQUEST_TTL_MS);
    let carl = w.admin(&d.password, "carl").await;
    assert!(w.waiting(&carl).is_empty());
    assert_eq!(why(w.confirm_link(&carl, ANN, ANN_AD)), unknown);
    // A newer one of the same person takes the place of the older one.
    let (w, d, carl) = asked().await;
    w.rename(DORA, "somebody@corp.test");
    w.ask_link(DORA, "ann", &d.password).await;
    assert_eq!(w.waiting(&carl).len(), 1);
    assert_eq!(why(w.confirm_link(&carl, ANN, ANN_AD)), unknown);
    w.confirm_link(&carl, DORA, ANN_AD).unwrap();
    assert!(w.is_linked(DORA) && !w.is_linked(ANN));
}

#[tokio::test]
async fn p20_two_administrators_at_once() {
    for _ in 0..30 {
        let (w, d, carl) = asked().await;
        let bob = w.admin(&d.password, "bob").await;
        let (one, two) = (w.code_for(&carl), w.code_for(&bob));
        let good = std::thread::scope(|s| {
            let a = s.spawn(|| w.confirm_with(&carl, &one, ANN, ANN_AD).is_ok());
            let b = s.spawn(|| w.confirm_with(&bob, &two, ANN, ANN_AD).is_ok());
            usize::from(a.join().unwrap()) + usize::from(b.join().unwrap())
        });
        assert_eq!((good, w.alerts.count("persons_linked")), (1, 1));
        assert!(w.is_linked(ANN));
    }
}

type Change = fn(&World, &Directory, &NewSession);

/// What can go away between the request and the link.
const CHANGES: [(&str, Change); 5] = [
    ("factor reset", |w, _, _| {
        assert!(w.s.reset_factor(ANN_AD).unwrap());
    }),
    ("key removed", |w, d, _| {
        let dora = at_once(w.admin(&d.password, "dora"));
        assert!(w.remove(&dora, &MAIN).unwrap());
    }),
    ("account disabled", |_, d, _| {
        d.change("ann", |a| a.closed = Some(Refusal::AccountDisabled));
    }),
    ("administrator withdrawn", |w, _, carl| {
        w.admins.0.lock().unwrap().remove(CARL_AD);
        w.s.withdraw(CARL_AD).unwrap();
        assert!(w.s.sessions().check(carl.token.expose(), true).is_err());
    }),
    ("other account linked", |w, d, _| {
        w.rename(DORA, "ann@corp.test");
        let new = at_once(w.ask_link(DORA, "ann", &d.password));
        assert_eq!(new.link, Some(LinkResult::Made));
    }),
];

#[tokio::test]
async fn p21_changes_before_the_confirmation() {
    for (name, change) in CHANGES {
        let (w, d, carl) = asked().await;
        change(&w, &d, &carl);
        assert!(w.confirm_link(&carl, ANN, ANN_AD).is_err(), "{name}");
        assert!(!w.is_linked(ANN), "{name}");
        // And nothing is left that could be confirmed when all is well again.
        let kept = ["administrator withdrawn", "account disabled"].contains(&name);
        d.change("ann", |a| a.closed = None);
        let bob = w.admin(&d.password, "bob").await;
        assert_eq!(w.confirm_link(&bob, ANN, ANN_AD).is_ok(), kept, "{name}");
    }
}

#[tokio::test]
async fn p21_changes_during_the_confirmation() {
    for (name, change) in CHANGES {
        let (w, d, carl) = asked().await;
        let (w, carl) = (Arc::new(w), Arc::new(carl));
        // While the directory is asked about the administrator.
        let (w2, d2, carl2) = (w.clone(), d.clone(), carl.clone());
        let run = move |_: &mut Principal| change(&w2, &d2, &carl2);
        let code = w.code_for(&carl);
        *d.meanwhile.lock().unwrap() = Some(Box::new(run));
        let r = w.confirm_with(&carl, &code, ANN, ANN_AD);
        assert!(d.meanwhile.lock().unwrap().is_none());
        assert!(r.is_err() && !w.is_linked(ANN), "{name}");
    }
    // The link is made already.
    for (name, change) in &CHANGES[..2] {
        let (w, d, carl) = asked().await;
        let (w, carl, change) = (Arc::new(w), Arc::new(carl), *change);
        let (w2, d2, carl2) = (w.clone(), d.clone(), carl.clone());
        let run = move || change(&w2, &d2, &carl2);
        *w.alerts.1.lock().unwrap() = Some(("persons_linked", Box::new(run)));
        assert!(w.confirm_link(&carl, ANN, ANN_AD).is_err(), "{name}");
        assert!(!w.is_linked(ANN), "{name}");
        let told = w.alerts.0.lock().unwrap().clone();
        let of = |code: &str| told.iter().position(|a| a.code() == code).unwrap();
        assert!(of("persons_linked") < of("persons_unlinked"), "{name}");
    }
}

#[tokio::test]
async fn p21_nothing_is_lost_while_somebody_does_not_answer() {
    let (w, d, carl) = asked().await;
    d.down.store(true, Ordering::SeqCst);
    let r = w.confirm_link(&carl, ANN, ANN_AD);
    assert!(matches!(r, Err(AuthError::Unavailable(_))));
    d.down.store(false, Ordering::SeqCst);
    // Switched off, or another app registration: this one does not count there.
    for changed in [
        OidcSettings {
            enabled: false,
            ..settings()
        },
        OidcSettings {
            client_id: BOB.into(),
            ..settings()
        },
    ] {
        let other = World::on(w.store.clone(), Some(d.clone()), w.clock.now_ms(), &changed);
        other.make_admin(&carl);
        let r = other.confirm_with(&carl, &w.code_for(&carl), ANN, ANN_AD);
        assert!(r.is_err() && !w.is_linked(ANN));
    }
}

#[tokio::test]
async fn p22_an_administrator_refuses() {
    let (w, d, carl) = asked().await;
    let refuse = || {
        let (token, id) = (carl.token.expose(), microsoft(ANN));
        w.s.oidc_refuse_link(token, &id, ANN_AD).unwrap()
    };
    assert!(refuse());
    assert!(!refuse());
    assert_eq!(w.alerts.count("link_refused"), 1);
    let r = w.confirm_link(&carl, ANN, ANN_AD);
    assert_eq!(why(r), Some(Refusal::LinkRequestUnknown));
    w.ask_link(ANN, "ann", &d.password).await;
    w.confirm_link(&carl, ANN, ANN_AD).unwrap();
}

/// P23: ann holds a good token of bob, from the shared app registration or because bob is signed in at
/// Microsoft on this computer. State, nonce and cookie are hers, and so are password and code.
#[tokio::test]
async fn p23_the_microsoft_account_of_somebody_else() {
    let d = Directory::new();
    let (w, _) = World::ready(Some(d.clone()), T0).await;
    let carl = w.admin(&d.password, "carl").await;
    let ann = w.ask_link(BOB, "ann", &d.password).await;
    assert!(matches!(ann.link, Some(LinkResult::Waiting { .. })));
    // Bob is nobody else because of it, and his own link needs no administrator.
    w.ticket(BOB).await;
    let bob = w.link(BOB, "bob", &d.password).await;
    assert_eq!(bob.session.principal.person, BOB_AD);
    // What ann asked for is over, also for an administrator who does not look closely.
    let r = w.confirm_link(&carl, BOB, ANN_AD);
    assert_eq!(why(r), Some(Refusal::LinkRequestUnknown));
    // And when bob is linked first there is no request at all.
    w.rename(ANN, OTHER_NAME);
    let ticket = w.ticket(ANN).await;
    let r = w.begin(&ticket, "bob", &d.password, 1).await;
    assert_eq!(why(r), Some(Refusal::PersonConflict));
}

#[tokio::test]
async fn p25_the_ticket_belongs_to_the_browser() {
    let d = Directory::new();
    let (w, _) = World::ready(Some(d.clone()), T0).await;
    let round = w.start();
    let token = MAIN.token(&w.claims(ANN, &round));
    // Slow at Microsoft: the cookie of the start would end before the ticket.
    w.clock.advance(9 * 60_000);
    let done = w.finish(&round, &token).await.unwrap();
    let OidcOutcome::LinkNeeded {
        ticket, set_cookie, ..
    } = done
    else {
        panic!("linked")
    };
    let cookie = set_cookie.expose();
    assert!(cookie.starts_with(&format!("__Host-sv-oidc={};", round.browser)));
    for part in ["; Secure;", "; HttpOnly;", "Max-Age=600"] {
        assert!(cookie.contains(part), "{part}");
    }
    let begin = async |browser: &str| {
        let ticket = Ticket {
            secret: ticket.clone(),
            browser: browser.into(),
        };
        w.begin(&ticket, "ann", &d.password, 1).await
    };
    w.clock.advance(4 * 60_000);
    for _ in 0..5 {
        for other in ["", "x", w.start().browser.as_str()] {
            let r = begin(other).await;
            assert_eq!(why(r), Some(Refusal::OidcBrowserMismatch));
        }
    }
    let first = begin(&round.browser).await.unwrap();
    assert!(w.second(&first).is_ok());
}
