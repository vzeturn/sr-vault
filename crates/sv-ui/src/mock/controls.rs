//! Made-up evidence of the controls.
use super::data::Store;
use sv_types::*;

const DAY: i64 = 86_400_000;

impl Store {
    /// The time of the newest made-up backup stands for now.
    fn then(&self) -> i64 {
        self.backups.first().map_or(0, |b| b.created_at)
    }

    pub(super) fn chain_check(&self) -> ChainCheck {
        ChainCheck {
            time: self.then() - DAY / 4,
            ok: true,
            checked: 1204,
            first_bad_seq: None,
            compared: true,
        }
    }

    pub(super) fn drills(&self) -> Drills {
        let record = DrillRecord {
            time: self.then() - 20 * DAY,
            who: "Demo Owner".into(),
            backup_id: "b-1".into(),
            backup_time: self.then() - 21 * DAY,
            ok: true,
            why: String::new(),
            secrets: 42,
            versions: 97,
            grants: 12,
            accounts: 3,
            audit_records: 1100,
            duration_ms: 4200,
        };
        Drills {
            records: vec![record],
            every_days: 90,
            overdue: false,
        }
    }

    pub(super) fn separation(&self) -> Separation {
        let line = SeparationLine {
            person_id: "p-1".into(),
            person: "Demo Owner".into(),
            rule: "one_owner".into(),
            detail: String::new(),
            since: Some(self.then() - 200 * DAY),
            kept_at: None,
        };
        Separation {
            as_of: self.then(),
            lines: vec![line],
        }
    }
}
