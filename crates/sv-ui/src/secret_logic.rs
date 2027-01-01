//! Labels of versions, the waiting time of a deletion, and the list query. Tested on the host.
use crate::util::query;
use std::ops::RangeInclusive;

/// Days a removed secret can still be restored.
pub const WAIT_DAYS: RangeInclusive<u32> = 7..=30;
const DAY_MS: i64 = 86_400_000;

/// A label a person put on a version, not one of the stages of the vault.
pub fn own_label(stage: &str) -> bool {
    !stage.starts_with("AWS")
}

/// The choice of the list; anything else is the longest time.
pub fn wait_days(chosen: &str) -> u32 {
    chosen
        .parse()
        .ok()
        .filter(|d| WAIT_DAYS.contains(d))
        .unwrap_or(*WAIT_DAYS.end())
}

/// When a secret removed now is gone for good.
pub fn purge_day(now: i64, days: u32) -> i64 {
    now.saturating_add(i64::from(days).saturating_mul(DAY_MS))
}

/// The query of the list: the usual parts, then the tag, the words of the description and "removed ones".
pub fn list_query(usual: &[(&str, &str)], tag: &str, words: &str, removed: bool) -> String {
    let mut all = usual.to_vec();
    all.extend([
        ("tag", tag.trim()),
        ("words", words.trim()),
        ("deleted", if removed { "true" } else { "" }),
    ]);
    query(&all)
}

/// What the dialog of "use this version again" says beside the usual sentence.
pub fn use_again_notes(stages: &[String], rotated: bool) -> Vec<crate::i18n::L> {
    let mut notes = Vec::new();
    if stages.iter().any(|s| s == "AWSPENDING") {
        notes.push(crate::k!(life.use_never));
    }
    if rotated {
        notes.push(crate::k!(life.use_service));
    }
    notes
}
