//! A key opens every account, also that of an owner. So administrators without an owner bring none in: K20 to K23.
use super::keys::{DAY, both};
use super::keys_now::{ANN_AD, BOB_AD, ready};
use super::*;
use sv_auth::oidc::KeyState;

/// K20: an administrator who is no owner accepts no key by hand. It costs nothing, and removing one stays theirs.
#[tokio::test]
async fn k20_an_administrator_accepts_no_key_by_hand() {
    let (w, d, root) = ready().await;
    let ann = w.admin(&d.password, "ann").await;
    w.no_owner(ANN_AD);
    w.report(&ann, &both());
    let (text, next) = (both(), [w.fingerprint(&NEXT)]);
    for list in [None, Some(text.as_str())] {
        let r = w.try_accept(&ann, &next, list);
        assert_eq!(why(r), Some(Refusal::NotOwner));
        assert_eq!(w.state(&NEXT), Some(KeyState::Reported));
    }
    // Also not one that is accepted already: that would be a word that keeps it.
    let r = w.try_accept(&ann, &[w.fingerprint(&MAIN)], None);
    assert_eq!(why(r), Some(Refusal::NotOwner));
    // The code was not used up by the refusals.
    w.admins.1.lock().unwrap().clear();
    assert_eq!(w.try_accept(&ann, &next, None).unwrap().len(), 1);
    // Closing needs no owner.
    w.no_owner(ANN_AD);
    w.clock.advance(60_000);
    assert!(w.remove(&ann, &NEXT).unwrap());
    // The emergency account is an owner, and nobody else is asked.
    let third = Signer::new("third-key");
    d.down.store(true, Ordering::SeqCst);
    w.accept(&root, &[&third]);
    assert_eq!(w.state(&third), Some(KeyState::Accepted));
}

/// K21: two administrators report the same key. It waits, and the answer names it.
#[tokio::test]
async fn k21_two_administrators_without_an_owner_wait_for_one() {
    let (w, d, root) = ready().await;
    let ann = w.admin(&d.password, "ann").await;
    let bob = w.admin(&d.password, "bob").await;
    w.no_owner(ANN_AD);
    w.no_owner(BOB_AD);
    let one = w.report(&ann, &both());
    assert!(one.accepted.is_empty() && one.waiting.is_empty());
    for who in [&bob, &ann, &bob] {
        let done = w.report(who, &both());
        assert!(done.accepted.is_empty());
        assert_eq!(done.waiting.len(), 1);
        assert_eq!(done.waiting[0].fingerprint, w.fingerprint(&NEXT));
        assert_eq!(w.state(&NEXT), Some(KeyState::Reported));
        assert_eq!(w.word_of(&NEXT).len(), 2);
    }
    // Two of them still take one away that is gone at Microsoft.
    w.accept(&root, &[&NEXT]);
    assert!(w.report(&ann, &list(&[&MAIN])).removed.is_empty());
    assert_eq!(w.report(&bob, &list(&[&MAIN])).removed.len(), 1);
}

/// K22: with an owner among them it goes on by itself, whoever comes first, also as the third.
#[tokio::test]
async fn k22_an_owner_among_the_reports_is_enough() {
    for (first, second) in [("ann", "bob"), ("bob", "ann")] {
        let (w, d, _root) = ready().await;
        w.no_owner(ANN_AD);
        let first = w.admin(&d.password, first).await;
        let second = w.admin(&d.password, second).await;
        assert!(w.report(&first, &both()).accepted.is_empty());
        let done = w.report(&second, &both());
        assert_eq!((done.accepted.len(), done.waiting.len()), (1, 0));
    }
    let (w, d, _root) = ready().await;
    w.no_owner(ANN_AD);
    w.no_owner(BOB_AD);
    for name in ["ann", "bob"] {
        let who = w.admin(&d.password, name).await;
        assert!(w.report(&who, &both()).accepted.is_empty(), "{name}");
    }
    let carl = w.admin(&d.password, "carl").await;
    assert_eq!(w.report(&carl, &both()).accepted.len(), 1);
}

/// K23: what counts is who is an owner when the second report comes, not who was one when the first came.
#[tokio::test]
async fn k23_an_owner_of_yesterday_is_none() {
    type Change = fn(&World, &Directory);
    let ways: [(&str, Change); 4] = [
        ("only an administrator now", |w, _| w.no_owner(ANN_AD)),
        ("role lost", |w, _| w.dismiss(ANN_AD)),
        ("withdrawn", |w, _| {
            w.s.withdraw(ANN_AD).unwrap();
        }),
        ("account disabled", |_, d| {
            d.change("ann", |a| a.closed = Some(Refusal::AccountDisabled));
        }),
    ];
    for (name, change) in ways {
        let (w, d, _root) = ready().await;
        let ann = w.admin(&d.password, "ann").await;
        w.report(&ann, &both());
        change(&w, &d);
        w.clock.advance(6 * DAY);
        let bob = w.admin(&d.password, "bob").await;
        w.no_owner(BOB_AD);
        assert!(w.report(&bob, &both()).accepted.is_empty(), "{name}");
        assert_eq!(w.state(&NEXT), Some(KeyState::Reported), "{name}");
    }
    // The other way round: who became an owner after the report counts as one.
    let (w, d, _root) = ready().await;
    let ann = w.admin(&d.password, "ann").await;
    w.no_owner(ANN_AD);
    w.report(&ann, &both());
    w.admins.1.lock().unwrap().clear();
    let bob = w.admin(&d.password, "bob").await;
    w.no_owner(BOB_AD);
    assert_eq!(w.report(&bob, &both()).accepted.len(), 1);
}
