//! A lasting record is damaged or gone: L1 to L13 of docs/tests/sv-auth.md. The thing that needs the
//! record is refused, and the break-glass account with its two factors always gets in.
use super::*;
use sv_auth::session::NewSession;
use sv_auth::signin::Realm;
use sv_auth::store::Table;

const ANN_AD: &str = "ldap:corp.test|ann";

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
