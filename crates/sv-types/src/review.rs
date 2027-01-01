//! Periodic review of the access rights: every grant is looked at by an owner, and kept or taken away.
use crate::*;

tags!(ReviewAnswer { Keep, Remove });
dto!(
    /// GET and PUT /settings/reviews
    pub struct ReviewSettings {
        /// A review is due so many days after the last one that was finished. 0: no reminder.
        every_days: u32,
    }
);
dto!(
    /// One grant as it was when the review began.
    pub struct ReviewLine {
        grant: Grant,
        /// Last use of the machine or last sign-in of the person. None: never, a group, or not known.
        last_used: Option<TimeMs>,
        answer: Option<ReviewAnswer>,
        decided_by: Option<String>,
        decided_at: Option<TimeMs>,
        note: Option<String>,
        /// Somebody decided about a right of their own, because there is no other owner.
        own: bool,
        /// The grant changed or went away by another way while the review was open.
        #[serde(default)]
        gone: bool,
    }
);
dto!(
    /// GET /reviews/{id}
    pub struct Review {
        id: Id,
        title: String,
        started_at: TimeMs,
        started_by: String,
        due_at: TimeMs,
        finished_at: Option<TimeMs>,
        finished_by: Option<String>,
        lines: Vec<ReviewLine>,
    }
);
dto!(
    pub struct ReviewRow {
        id: Id,
        title: String,
        started_at: TimeMs,
        due_at: TimeMs,
        finished_at: Option<TimeMs>,
        finished_by: Option<String>,
        lines: u32,
        open: u32,
        removed: u32,
    }
);
dto!(
    /// GET /reviews
    pub struct Reviews {
        settings: ReviewSettings,
        /// When the next one has to be finished. None: no reminder.
        next_due: Option<TimeMs>,
        items: Vec<ReviewRow>,
    }
);
dto!(
    /// POST /reviews
    pub struct ReviewStart {
        title: String,
        /// 1 to 90.
        days: u32,
    }
);
dto!(
    /// POST /reviews/{id}/decide. The answer is the review.
    pub struct ReviewDecision {
        /// The right as the page showed it. Another one than the stored is refused: nobody keeps what they did not see.
        grant: Grant,
        answer: ReviewAnswer,
        note: Option<String>,
    }
);
