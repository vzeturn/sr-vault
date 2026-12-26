//! A lasting record is damaged or gone: L1 to L13 of docs/tests/sv-auth.md. The thing that needs the
//! record is refused, and the break-glass account with its two factors always gets in.
use super::*;
use sv_auth::machine::{MachineInput, Machines};
use sv_auth::oidc::AccountChoice;
use sv_auth::session::NewSession;
use sv_auth::signin::Realm;
use sv_auth::store::Table;

const ANN_AD: &str = "ldap:corp.test|ann";
const BOB_AD: &str = "ldap:corp.test|bob";
const CARL_AD: &str = "ldap:corp.test|carl";

fn microsoft(oid: &str) -> String {
    format!("oidc:{TENANT}|{oid}")
}

async fn ready() -> (World, Arc<Directory>, NewSession) {
    let d = Directory::new();
    let (w, root) = World::ready(Some(d.clone()), T0).await;
    (w, d, root)
}

fn damaged<T>(done: Result<T, AuthError>) -> bool {
    done.is_err_and(|e| e.public_code() == "record_damaged")
}

/// One record holds all signing keys of the application.
fn lose_keys(w: &World) {
    w.lose(Table::OidcKeys, &format!("{TENANT}|{CLIENT}"));
}

fn is_open(w: &World, of: &NewSession) -> bool {
    w.s.sessions().check(of.token.expose(), true).is_ok()
}

async fn ad(w: &World, d: &Directory, name: &str) -> NewSession {
    let done = w.with_password(Realm::Directory, name, &d.password).await;
    done.0
}

/// L1: the last way in stays open, with both factors and as nobody else.
#[tokio::test]
async fn l1_a_lost_link_does_not_close_break_glass() {
    let (w, _, _) = ready().await;
    let password = Secret::new("a long enough password 7".into());
    w.local.create("spare", password.clone()).await.unwrap();
    let (before, _) = w.with_password(Realm::BreakGlass, "spare", &password).await;
    let own = before.session.principal.id;
    w.lose(Table::PersonLink, &own);

    let enter = || w.s.password(Realm::BreakGlass, "spare", &password, ip(1));
    let first = enter().await.unwrap();
    assert!(first.enrolled, "the password alone opens nothing");
    assert_eq!(first.principal.person, own, "as itself");
    let wrong = w.s.second_factor(first.ticket.expose(), "000000", ip(1));
    assert!(wrong.is_err());
    let again = enter().await.unwrap();
    let session = w.second(&again).unwrap();
    assert_eq!(session.session.principal.person, own);
}

/// L2: who a person is cannot be said, so nobody gets in under a guess.
#[tokio::test]
async fn l2_a_lost_link_refuses_everybody_else() {
    let (w, d, _) = ready().await;
    w.link(ANN, "ann", &d.password).await;
    let first = w.s.password(Realm::Directory, "ann", &d.password, ip(1));
    let waiting = first.await.unwrap();
    w.lose(Table::PersonLink, ANN_AD);
    let first = w.s.password(Realm::Directory, "ann", &d.password, ip(1));
    assert!(damaged(first.await));
    assert!(damaged(w.second(&waiting)), "also between the factors");

    w.take_out(Table::PersonLink, ANN_AD);
    w.lose(Table::PersonLink, &microsoft(ANN));
    assert!(damaged(w.come(ANN).await), "through Microsoft");
    w.with_password(Realm::Directory, "ann", &d.password).await;
}

/// L3: a password is no way around a second factor whose record is damaged, and neither is a code of an
/// administrator. Only an owner opens the way to a new enrolment.
#[tokio::test]
async fn l3_a_lost_factor_is_not_the_same_as_none() {
    let (w, d, _) = ready().await;
    ad(&w, &d, "ann").await;
    let enter = || w.s.password(Realm::Directory, "ann", &d.password, ip(1));
    let waiting = enter().await.unwrap();
    let ticket = waiting.ticket.expose();
    w.lose(Table::Totp, ANN_AD);

    assert!(damaged(enter().await), "the password alone");
    assert!(damaged(w.s.issue_enrol_code(ANN_AD)), "a new enrolment");
    assert!(w.s.enrol_begin(ticket, "00000000", ip(1)).is_err());
    let code = w.code_of(ANN_AD);
    assert!(damaged(w.s.second_factor(ticket, &code, ip(1))));
    assert!(damaged(w.s.totp().is_enrolled(ANN_AD)));
    ad(&w, &d, "bob").await;

    w.take_out(Table::Totp, ANN_AD);
    let first = enter().await.unwrap();
    assert!(!first.enrolled);
    let guess = w.s.enrol_begin(first.ticket.expose(), "00000000", ip(1));
    assert!(guess.is_err(), "still only with a code of an administrator");
    let again = enter().await.unwrap();
    w.second(&again).unwrap();
}

/// L4: whether the other account has a link already cannot be said.
#[tokio::test]
async fn l4_no_new_link_while_the_list_is_not_whole() {
    let (w, d, root) = ready().await;
    let admin = root.token.expose();
    w.link(ANN, "ann", &d.password).await;
    w.link(CARL, "carl", &d.password).await;
    w.lose(Table::PersonLink, &microsoft(CARL));

    let other = "saml:https://idp.test/|bob";
    assert!(damaged(w.s.link_persons(admin, other, BOB_AD)), "by hand");
    let ticket = w.ticket(BOB).await;
    let done = match w.begin(&ticket, "bob", &d.password, 1).await {
        Ok(first) => w.second(&first),
        Err(e) => Err(e),
    };
    assert!(damaged(done), "through Microsoft");
    let person = |id: &str| w.s.people().person_of(id).unwrap();
    assert_eq!(person(&microsoft(BOB)), microsoft(BOB));
    assert_eq!(person(BOB_AD), BOB_AD);
    assert_eq!(person(&microsoft(ANN)), ANN_AD, "what was there stays");
    w.session(&MAIN, ANN).await;

    w.take_out(Table::PersonLink, &microsoft(CARL));
    w.link(BOB, "bob", &d.password).await;
}

/// L5: the check after the write counts too.
#[tokio::test]
async fn l5_a_link_that_cannot_be_checked_does_not_stay() {
    let (w, d, _) = ready().await;
    let ticket = w.ticket(BOB).await;
    let first = w.begin(&ticket, "bob", &d.password, 1).await.unwrap();
    let other = w.twin(None);
    w.after(Table::PersonLink, move || {
        other.lose(Table::PersonLink, CARL_AD);
    });
    assert!(damaged(w.second(&first)));
    assert!(w.has_run());
    let person = w.s.people().person_of(&microsoft(BOB)).unwrap();
    assert_eq!(person, microsoft(BOB));
}

/// L6: the service starts and everybody else gets in.
#[tokio::test]
async fn l6_lost_signing_keys_switch_only_microsoft_off() {
    let (w, d, root) = ready().await;
    let ann = w.link(ANN, "ann", &d.password).await;
    assert!(is_open(&w, &ann));
    lose_keys(&w);

    let next = w.twin(Some(d.clone()));
    assert!(!is_open(&next, &ann), "it rests on a key nobody knows");
    assert!(is_open(&next, &root));
    let start = next
        .s
        .oidc_start(ip(1), None, None, AccountChoice::SignedIn);
    let reason = start.err().unwrap();
    let off = matches!(reason, AuthError::Unavailable("signing_keys_damaged"));
    assert!(off, "{reason}");
    assert!(damaged(next.s.oidc_keys(root.token.expose())));
    let accept = next.try_accept(&root, &[next.fingerprint(&NEXT)], Some(&list(&[&NEXT])));
    assert!(accept.is_err(), "nothing is written over it");
    ad(&next, &d, "ann").await;
}

/// L7: what ends the rights of somebody does not wait for the keys.
#[tokio::test]
async fn l7_lost_signing_keys_do_not_stop_a_withdrawal() {
    let (w, d, root) = ready().await;
    w.link(ANN, "ann", &d.password).await;
    lose_keys(&w);

    let first = ad(&w, &d, "ann").await;
    assert!(
        w.s.unlink_person(root.token.expose(), &microsoft(ANN))
            .unwrap()
    );
    assert!(!is_open(&w, &first), "the link is gone");
    let second = ad(&w, &d, "ann").await;
    w.s.withdraw(ANN_AD).unwrap();
    assert!(!is_open(&w, &second), "withdrawn");
    let third = ad(&w, &d, "ann").await;
    assert!(w.s.reset_factor(ANN_AD).unwrap());
    assert!(!is_open(&w, &third), "the factor is reset");
}

/// L7: a damaged factor ends the sessions too, and the administrator learns about it.
#[tokio::test]
async fn l7_a_lost_factor_that_is_reset_ends_the_sessions() {
    let (w, d, _) = ready().await;
    let ann = ad(&w, &d, "ann").await;
    w.lose(Table::Totp, ANN_AD);
    assert!(damaged(w.s.reset_factor(ANN_AD)));
    assert!(!is_open(&w, &ann));
}

/// L7: nobody can say who the person is, so the sessions of the account itself end at least.
#[tokio::test]
async fn l7_a_withdrawal_with_a_lost_link_ends_what_it_can() {
    let (w, d, _) = ready().await;
    let ann = ad(&w, &d, "ann").await;
    w.lose(Table::PersonLink, ANN_AD);
    assert!(damaged(w.s.withdraw(ANN_AD)));
    assert!(!is_open(&w, &ann));
}

/// L8: only this one account is closed, and its password is not called wrong.
#[tokio::test]
async fn l8_a_lost_local_account_closes_only_itself() {
    let (w, _, _) = ready().await;
    let password = Secret::new("a long enough password 7".into());
    for name in ["spare", "other"] {
        w.local.create(name, password.clone()).await.unwrap();
    }
    w.lose(Table::LocalAccount, "spare");
    let wrong = Secret::new("quite another password 8".into());
    let try_with = |name, password, n| w.s.password(Realm::BreakGlass, name, password, ip(n));
    let right = why(try_with("spare", &password, 1).await);
    assert_eq!(right, Some(Refusal::AccountUnreadable));
    for n in 2..30 {
        let refused = why(try_with("spare", &wrong, n).await);
        assert_eq!(refused, Some(Refusal::AccountUnreadable));
    }
    assert_eq!(w.alerts.count("wrong_passwords"), 0);
    w.with_password(Realm::BreakGlass, "other", &password).await;
    for n in 2..30 {
        assert!(try_with("other", &wrong, n).await.is_err());
    }
    assert!(w.alerts.count("wrong_passwords") > 0, "the count works");
}

/// L9: an administrator is judged by the own account.
#[tokio::test]
async fn l9_another_lost_account_does_not_stop_the_keys() {
    let (w, _, root) = ready().await;
    let password = Secret::new("a long enough password 7".into());
    w.local.create("spare", password).await.unwrap();
    w.lose(Table::LocalAccount, "spare");
    assert_eq!(w.accept(&root, &[&NEXT]).len(), 1);
}

/// L10: the word of somebody who cannot be looked up now neither counts nor is lost.
#[tokio::test]
async fn l10_a_report_waits_until_its_author_can_be_looked_up() {
    let (w, d, _) = ready().await;
    let ann = w.admin(&d.password, "ann").await;
    let bob = w.admin(&d.password, "bob").await;
    let both = list(&[&MAIN, &NEXT]);
    w.report(&ann, &both);
    w.lose(Table::PersonLink, ANN_AD);
    assert!(w.report(&bob, &both).accepted.is_empty());
    assert!(damaged(w.try_report(&ann, &both)), "her own word");
    w.take_out(Table::PersonLink, ANN_AD);
    assert_eq!(w.report(&bob, &both).accepted.len(), 1);
}

fn machine(name: &str) -> MachineInput {
    MachineInput {
        name: name.into(),
        allowed_cidrs: vec!["10.0.0.0/8".into()],
        cert_fingerprints: vec![],
        token_ttl_secs: 900,
    }
}

/// L11: a list with a hole is not shown as if it were whole.
#[tokio::test]
async fn l11_no_list_is_shown_with_a_hole() {
    let (w, d, root) = ready().await;
    let machines = Machines::new(w.store.clone(), w.clock.clone());
    let (erp, _) = machines.create(&machine("erp")).unwrap();
    let (web, _) = machines.create(&machine("web")).unwrap();
    w.link(ANN, "ann", &d.password).await;
    let requests = || w.s.oidc_link_requests(root.token.expose());
    assert_eq!(requests().unwrap().len(), 0);

    w.lose(Table::LocalAccount, "spare");
    w.lose(Table::Machine, &erp.id);
    w.lose(Table::PersonLink, CARL_AD);
    w.lose(Table::LinkRequest, "somebody");
    assert!(damaged(w.local.list()));
    assert!(damaged(machines.list()));
    assert!(damaged(machines.get(&erp.id)));
    assert!(machines.get(&web.id).unwrap().is_some());
    assert!(damaged(w.s.people().list()));
    assert!(damaged(requests()));
}

/// L12: a machine that is deleted is gone, whatever happened to the records of the others.
#[tokio::test]
async fn l12_a_machine_is_deleted_beside_damaged_records() {
    let (w, _, _) = ready().await;
    let machines = Machines::new(w.store.clone(), w.clock.clone());
    let (erp, own) = machines.create(&machine("erp")).unwrap();
    let show = || machines.check_secret(&own.role_id, &own.secret_id.as_str().into(), ip(1));
    let who = show().unwrap();
    let session = w.s.sessions().open_machine(&who).unwrap();
    machines.issue_temporary(&who).unwrap();
    let token = session.token.expose();
    let session = w.s.sessions().check(token, true).unwrap();
    assert!(machines.check_session(&session, ip(1)).is_ok());

    w.lose(Table::MachineIndex, "somebody else");
    w.lose(Table::AwsKey, "somebody else");
    assert!(machines.delete(&erp.id).unwrap());
    assert_eq!(why(show()), Some(Refusal::UnknownAccount));
    assert!(machines.check_session(&session, ip(1)).is_err());
    assert!(!machines.delete(&erp.id).unwrap());
}

/// L13: nobody approves for somebody who may be the same person.
#[tokio::test]
async fn l13_no_approval_beside_a_lost_link() {
    let (w, _, _) = ready().await;
    w.lose(Table::PersonLink, ANN_AD);
    let people = w.s.people();
    assert!(damaged(people.same_or_unlinked_person(ANN_AD, BOB_AD)));
    assert!(damaged(people.same_or_unlinked_person(BOB_AD, ANN_AD)));
}
