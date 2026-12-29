//! Ways that exist only during the setup of a vault (ADR 0006): the server has checked its own proof before it calls them.
use super::*;

const HOUR: i64 = 3600;

/// The nearest whole step is told: a code is good for half a minute.
fn about(found: Option<i64>, hours: i64) {
    let found = found.unwrap();
    assert!((found - hours * HOUR).abs() <= 30, "{found} for {hours} h");
}

#[tokio::test]
async fn a_proven_enrolment_needs_the_ticket_of_a_password() {
    let w = world();
    for wrong in ["", "x", w.password.expose()] {
        assert_eq!(why(w.s.ticket_of(wrong)), Some(Refusal::TicketInvalid));
        assert_eq!(why(w.s.enrol_proven(wrong)), Some(Refusal::TicketInvalid));
    }
    let first = w.first("ann").await;
    let ticket = first.ticket.expose();
    assert_eq!(w.s.ticket_of(ticket).unwrap(), ANN);
    let start = w.s.enrol_proven(ticket).unwrap();
    // It was good once, and the enrolment is not finished with it.
    assert_eq!(why(w.s.enrol_proven(ticket)), Some(Refusal::TicketInvalid));
    assert_eq!(w.s.ticket_of(start.ticket.expose()).unwrap(), ANN);
    let again = w.s.enrol_proven(start.ticket.expose());
    assert_eq!(why(again), Some(Refusal::TicketInvalid));
    assert!(!w.first("ann").await.enrolled);
}

#[tokio::test]
async fn a_proven_enrolment_ends_the_factor_before() {
    let w = world();
    let (old, secret) = w.enrol("ann").await;
    let (other, _) = w.enrol("bob").await;
    let first = w.first("ann").await;
    assert!(first.enrolled);
    let start = w.s.enrol_proven(first.ticket.expose()).unwrap();
    assert!(w.s.sessions().check(old.token.expose(), true).is_err());
    assert!(w.s.sessions().check(other.token.expose(), true).is_ok());
    let fresh = start.enrolment.secret_base32.expose();
    assert_ne!(fresh, secret);
    let ticket = start.ticket.expose();
    assert!(w.s.enrol_confirm(ticket, &w.code(&secret), ip(1)).is_err());
    w.s.enrol_confirm(ticket, &w.code(fresh), ip(1)).unwrap();
}

#[tokio::test]
async fn first_digits_of_another_time_tell_the_difference_and_open_nothing() {
    let w = world();
    let first = w.first("ann").await;
    let start = w.s.enrol_proven(first.ticket.expose()).unwrap();
    let secret = start.enrolment.secret_base32.expose();
    let at = |hours: i64| code_for_tests(secret, w.clock.now_ms() + hours * HOUR * 1000).unwrap();
    let ticket = start.ticket.expose();
    for hours in [-25, -7, -1, 1, 7, 25] {
        about(w.s.enrolment_off_by(ticket, &at(hours)).unwrap(), hours);
    }
    for none in [&at(0), &at(40), "", "12345", "abcdef", "1234567"] {
        assert_eq!(w.s.enrolment_off_by(ticket, none).unwrap(), None, "{none}");
    }
    // The answer used nothing up and let nobody in.
    assert!(w.s.enrol_confirm(ticket, &at(7), ip(1)).is_err());
    assert!(w.s.enrol_confirm(ticket, &at(0), ip(1)).is_ok());
    assert_eq!(w.s.enrolment_off_by(ticket, &at(7)).unwrap(), None);
}

/// PA15: with the password alone nobody finds the digits of a later time.
#[tokio::test]
async fn digits_of_a_factor_in_use_never_tell_the_time() {
    let w = world();
    let (_, secret) = w.enrol("ann").await;
    let ann = w.first("ann").await;
    // A person without a factor, whose password is right: nothing has been shown yet.
    let bob = w.first("bob").await;
    for hours in [-25, -7, -1, 0, 1, 7, 25] {
        let code = code_for_tests(&secret, w.clock.now_ms() + hours * HOUR * 1000).unwrap();
        for ticket in [ann.ticket.expose(), bob.ticket.expose(), "no ticket", ""] {
            let said = w.s.enrolment_off_by(ticket, &code).unwrap();
            assert_eq!(said, None, "{hours} h");
        }
    }
}

#[tokio::test]
async fn after_the_clock_was_set_back_the_next_digits_work() {
    let w = world();
    w.clock.advance(10 * HOUR * 1000);
    let (_, secret) = w.enrol("ann").await;
    w.clock.advance(-10 * HOUR * 1000);
    let ticket = w.first("ann").await.ticket;
    let early = w.s.second_factor(ticket.expose(), &w.code(&secret), ip(1));
    assert_eq!(why(early), Some(Refusal::TotpReplayed));
    w.s.clock_was_set(ANN).unwrap();
    let ticket = w.first("ann").await.ticket;
    let code = w.code(&secret);
    w.s.second_factor(ticket.expose(), &code, ip(1)).unwrap();
    // The same digits are still good for one time only, also when the clock is said to be set again.
    w.s.clock_was_set(ANN).unwrap();
    let ticket = w.first("ann").await.ticket;
    let again = w.s.second_factor(ticket.expose(), &code, ip(1));
    assert_eq!(why(again), Some(Refusal::TotpReplayed));
}

#[tokio::test]
async fn an_owner_that_was_reset_is_told() {
    let w = world();
    w.s.owner_was_reset("root");
    let told = w.alerts.0.lock().unwrap();
    assert!(
        told.iter()
            .any(|a| matches!(a, Alert::OwnerReset { account } if account == "root"))
    );
}
