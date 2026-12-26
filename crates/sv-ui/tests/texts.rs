//! Both catalogues are complete and say the same.
use sv_ui::i18n::all_texts;

/// Names that are the same in both languages.
const SAME: &[&str] = &[
    "way_rest",
    "way_aws",
    "drv_mssql",
    "drv_postgres",
    "drv_mysql",
    "drv_ad",
    "drv_linux",
    "drv_webhook",
    "net_vlan",
    "sha256",
    // Written like this in Microsoft Entra.
    "tenant",
    "client",
    "a_microsoft",
];

fn marks(text: &str) -> Vec<&str> {
    let mut m: Vec<&str> = text
        .split('{')
        .skip(1)
        .filter_map(|p| p.split_once('}'))
        .map(|(n, _)| n)
        .collect();
    m.sort_unstable();
    m.dedup();
    m
}

#[test]
fn both_languages_are_complete() {
    assert!(all_texts().len() > 500);
    for (key, vi, en) in all_texts() {
        assert!(
            !vi.trim().is_empty() && !en.trim().is_empty(),
            "{key} is blank"
        );
        assert_eq!(vi.trim(), *vi, "{key} has blanks around it");
        assert_eq!(en.trim(), *en, "{key} has blanks around it");
        assert_eq!(marks(vi), marks(en), "{key} has different marks");
        assert_eq!(
            vi == en,
            SAME.contains(key),
            "{key} is not translated, or is translated and listed as the same"
        );
        assert!(
            en.is_ascii(),
            "{key}: the English text has special characters"
        );
    }
}

#[test]
fn vietnamese_has_diacritics() {
    // Words that are written without any. A new text without diacritics has to be looked at and added here.
    const NONE: &[&str] = &["look", "page_next", "time_in", "sens_high", "release_for"];
    let plain: Vec<&str> = all_texts()
        .iter()
        .filter(|(_, vi, _)| vi.is_ascii())
        .map(|(k, ..)| *k)
        .filter(|k| !SAME.contains(k))
        .collect();
    assert_eq!(plain, NONE);
}
