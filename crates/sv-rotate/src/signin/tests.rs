use super::*;

const MINUTE: TimeMs = 60_000;
fn step(
    s: &mut SignIns,
    id: &str,
    hold: bool,
    limit: Limit,
    value: Option<&str>,
    at: TimeMs,
) -> Answer {
    let step = SignInStep::Reserve {
        id: id.into(),
        hold,
        limit,
        value: value.map(str::to_owned),
        remembers_ms: 30 * MINUTE,
        in_flight_ms: MINUTE,
    };
    s.apply(&step, at)
}
fn reserve(s: &mut SignIns, id: &str, value: &str, at: TimeMs) -> Answer {
    step(s, id, false, Limit::ACCOUNT, Some(value), at)
}
fn typed(s: &mut SignIns, id: &str, at: TimeMs) -> Answer {
    step(s, id, false, Limit::ACCOUNT, None, at)
}
fn settle(s: &mut SignIns, id: &str, outcome: Outcome, at: TimeMs) {
    let step = SignInStep::Settle {
        id: id.into(),
        outcome,
        in_flight_ms: MINUTE,
    };
    s.apply(&step, at);
}
fn refuse(s: &mut SignIns, id: &str, value: &str, at: TimeMs) {
    assert_eq!(reserve(s, id, value, at), Answer::Go);
    settle(s, id, Outcome::Refused, at);
}
const NEVER: Answer = Answer::Stop { next: None };
fn at_minute(n: TimeMs) -> Answer {
    Answer::Stop {
        next: Some(n * MINUTE),
    }
}

#[test]
fn two_refusals_with_one_value_are_the_end() {
    let mut s = SignIns::default();
    refuse(&mut s, "a", "1", 0);
    refuse(&mut s, "b", "1", 1);
    for at in [2, 40 * MINUTE, 400 * 24 * 60 * MINUTE] {
        assert_eq!(reserve(&mut s, "c", "1", at), NEVER);
    }
    s.apply(&SignInStep::Clear, 5);
    assert_eq!(reserve(&mut s, "c", "1", 6), Answer::Go);
}

/// The target still counts the refusals of the old value, and starts its time again at each.
#[test]
fn a_new_value_waits_until_the_target_has_forgotten() {
    let mut s = SignIns::default();
    refuse(&mut s, "a", "1", 0);
    refuse(&mut s, "b", "1", 20 * MINUTE);
    for at in [21, 30, 49] {
        assert_eq!(reserve(&mut s, "c", "2", at * MINUTE), at_minute(50));
    }
    refuse(&mut s, "c", "2", 50 * MINUTE);
    refuse(&mut s, "d", "2", 51 * MINUTE);
    assert_eq!(reserve(&mut s, "e", "3", 52 * MINUTE), at_minute(81));
    // Time does not make a refused value right, also when it comes back.
    for value in ["1", "2"] {
        assert_eq!(reserve(&mut s, "e", value, 500 * MINUTE), NEVER);
    }
    assert_eq!(reserve(&mut s, "e", "3", 81 * MINUTE), Answer::Go);
}

#[test]
fn the_rotation_account_stops_at_the_first_refusal() {
    let rotation =
        |s: &mut SignIns, id, value, at| step(s, id, false, Limit::ROTATION, Some(value), at);
    let mut s = SignIns::default();
    assert_eq!(rotation(&mut s, "a", "1", 0), Answer::Go);
    settle(&mut s, "a", Outcome::Refused, 0);
    for at in [1, 90 * MINUTE] {
        assert_eq!(rotation(&mut s, "b", "1", at), NEVER);
    }
    // A new value may be tried at once: with it there are two at most.
    assert_eq!(rotation(&mut s, "b", "2", MINUTE), Answer::Go);
    settle(&mut s, "b", Outcome::Refused, MINUTE);
    assert_eq!(rotation(&mut s, "c", "2", MINUTE), NEVER);
    assert_eq!(rotation(&mut s, "c", "3", 2 * MINUTE), at_minute(31));
}

#[test]
fn an_attempt_that_was_never_settled_counts() {
    let mut s = SignIns::default();
    assert_eq!(reserve(&mut s, "a", "1", 0), Answer::Go);
    assert_eq!(reserve(&mut s, "b", "1", 0), Answer::Go);
    // First they may be under way, then they are lost.
    assert_eq!(reserve(&mut s, "c", "1", 10), Answer::Wait);
    assert_eq!(reserve(&mut s, "c", "1", MINUTE), NEVER);
    assert_eq!(reserve(&mut s, "c", "1", 90 * MINUTE), NEVER);
    assert_eq!(reserve(&mut s, "c", "2", MINUTE), at_minute(31));
}

#[test]
fn a_success_ends_what_was_before_it_and_nothing_else() {
    let mut s = SignIns::default();
    refuse(&mut s, "a", "1", 0);
    assert_eq!(reserve(&mut s, "ok", "1", 1), Answer::Go);
    settle(&mut s, "ok", Outcome::Accepted, 2);
    assert!(s.tries.is_empty());

    // Two at the same time: the refusal can have come after the success.
    reserve(&mut s, "ok", "1", 3);
    reserve(&mut s, "b", "1", 3);
    settle(&mut s, "ok", Outcome::Accepted, 4);
    assert_eq!(s.tries.len(), 1);
    settle(&mut s, "b", Outcome::Refused, 5);
    assert_eq!(s.tries[0].state, TryState::Refused);
    settle(&mut s, "b", Outcome::NotJudged, 5);

    // One that died a minute ago is not on its way any more.
    reserve(&mut s, "dead", "1", 6);
    reserve(&mut s, "ok", "1", 2 * MINUTE);
    settle(&mut s, "ok", Outcome::Accepted, 2 * MINUTE);
    assert!(s.tries.is_empty());
}

/// The run was killed between the change and its proof: no password was sent, so nothing
/// counts.
#[test]
fn room_that_is_kept_counts_only_while_the_change_can_take() {
    let hold = |s: &mut SignIns, id, at| step(s, id, true, Limit::ACCOUNT, Some("new"), at);
    let mut s = SignIns::default();
    refuse(&mut s, "a", "old", 0);
    assert_eq!(hold(&mut s, "proof", 1), Answer::Go);
    assert_eq!(reserve(&mut s, "check", "old", 2), Answer::Wait);
    // The room becomes the sign-in, and then it counts for good.
    assert_eq!(reserve(&mut s, "proof", "new", 3), Answer::Go);
    assert_eq!(reserve(&mut s, "check", "new", 4), Answer::Wait);
    let next = Some(31 * MINUTE + 3);
    assert_eq!(
        reserve(&mut s, "check", "new", 2 * MINUTE),
        Answer::Stop { next }
    );
    settle(&mut s, "proof", Outcome::NotJudged, 2 * MINUTE);

    assert_eq!(hold(&mut s, "late", 3 * MINUTE), Answer::Go);
    assert_eq!(reserve(&mut s, "check", "old", 5 * MINUTE), Answer::Go);
    // Somebody else has taken the room.
    assert_eq!(reserve(&mut s, "late", "old", 7 * MINUTE), NEVER);
}

/// The store has the step and its answer was lost, so it comes once more.
#[test]
fn a_repeated_step_counts_once() {
    let mut s = SignIns::default();
    for _ in 0..3 {
        assert_eq!(reserve(&mut s, "a", "1", 0), Answer::Go);
    }
    for _ in 0..3 {
        settle(&mut s, "a", Outcome::Refused, 1);
    }
    assert_eq!(s.tries.len(), 1);
    assert_eq!(reserve(&mut s, "b", "1", 2), Answer::Go);
    for _ in 0..3 {
        settle(&mut s, "b", Outcome::Accepted, 3);
    }
    assert!(s.tries.is_empty());
}

/// The clock of the vault was set back: nothing is forgotten too early.
#[test]
fn a_clock_that_jumps_back_frees_nothing() {
    let mut s = SignIns::default();
    for id in ["a", "b"] {
        assert_eq!(typed(&mut s, id, 500 * MINUTE), Answer::Go);
        settle(&mut s, id, Outcome::Refused, 500 * MINUTE);
    }
    assert_eq!(typed(&mut s, "c", MINUTE), at_minute(530));
}

#[test]
fn a_server_that_gave_no_answer_is_asked_again_later() {
    let mut s = SignIns::default();
    for id in ["a", "b"] {
        reserve(&mut s, id, "1", 0);
        settle(&mut s, id, Outcome::NoAnswer, 0);
    }
    assert_eq!(reserve(&mut s, "c", "1", 1), at_minute(30));
    assert_eq!(reserve(&mut s, "c", "1", 30 * MINUTE), Answer::Go);
}

/// A person who mistypes a password must not stop the rotations for good.
#[test]
fn a_typed_value_says_nothing_about_the_stored_one() {
    let mut s = SignIns::default();
    for id in ["a", "b"] {
        assert_eq!(typed(&mut s, id, 0), Answer::Go);
        settle(&mut s, id, Outcome::Refused, 0);
    }
    assert_eq!(typed(&mut s, "c", 1), at_minute(30));
    assert_eq!(reserve(&mut s, "c", "1", 1), at_minute(30));
    refuse(&mut s, "c", "1", 30 * MINUTE);
    assert_eq!(s.tries.len(), 1, "what has ended is gone");
}

#[test]
fn what_counts_as_a_refusal() {
    use Outcome::{Accepted, NoAnswer, NotJudged, Refused};
    use Stage::{MayBeSent, NothingSent};
    for (stage, code, good, outcome) in [
        (MayBeSent, None, true, Accepted),
        (Stage::Accepted, Some("password_policy"), false, Accepted),
        (Stage::Accepted, Some("password_rejected"), false, Refused),
        (MayBeSent, Some("password_rejected"), true, Refused),
        (MayBeSent, Some("unreachable"), false, NoAnswer),
        (MayBeSent, Some("something new"), false, NoAnswer),
        (NothingSent, Some("unreachable"), false, NotJudged),
        (MayBeSent, Some("account_blocked"), false, NotJudged),
    ] {
        assert_eq!(judge(stage, code, good), outcome, "{code:?}");
    }
}
