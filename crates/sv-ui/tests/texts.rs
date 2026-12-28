//! Both catalogues are complete and say the same.
use std::collections::BTreeSet;
use std::path::Path;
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

/// Every .rs file under a folder of the workspace, without the files that only hold tests.
fn sources(dir: &Path, into: &mut Vec<String>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for path in entries.flatten().map(|e| e.path()) {
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if path.is_dir() && name != "tests" {
            sources(&path, into);
        } else if name.ends_with(".rs") && !name.ends_with("tests.rs") {
            into.extend(std::fs::read_to_string(&path).ok());
        }
    }
}

/// The names written after `before` in the text: small letters, "_" and ".", closed by a quote.
fn names<'a>(text: &'a str, before: &'a str) -> impl Iterator<Item = &'a str> {
    text.split(before).skip(1).filter_map(|rest| {
        let (name, _) = rest.split_once('"')?;
        let plain = |c: char| c.is_ascii_lowercase() || c == '_' || c == '.';
        (!name.is_empty() && name.chars().all(plain)).then_some(name)
    })
}

/// The audit page shows words, not names, for everything the server and the console write.
#[test]
fn every_written_action_has_words() {
    const KINDS: &[&str] = &[
        "secret",
        "auth",
        "approval",
        "rotation",
        "grant",
        "machine",
        "account",
        "person",
        "settings",
        "audit",
        "vault",
        "recovery",
        "backup",
        "store",
        "tls",
        "setup",
        "owner",
        "collection",
        "access",
        "http",
        "aws",
    ];
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut server = Vec::new();
    for of in ["sv-server", "sv-core", "sv-auth"] {
        sources(&crates.join(of).join("src"), &mut server);
    }
    // Written like an action, but names of files and of example hosts are left out below.
    let mut written = BTreeSet::new();
    for text in &server {
        for kind in KINDS {
            for rest in names(text, &format!("\"{kind}.")) {
                let action = format!("{kind}.{rest}");
                let file = action == "vault.db" || action.starts_with("vault.redb");
                if !file && !action.ends_with(".example") {
                    written.insert(action);
                }
            }
        }
    }
    let mut console = Vec::new();
    sources(&crates.join("sv-appliance/src/sysd"), &mut console);
    for text in &console {
        written.extend(names(text, ".event(\"").map(|e| format!("appliance.{e}")));
    }
    assert!(written.len() > 60, "the scan found too little: {written:?}");
    let without: Vec<&String> = written
        .iter()
        .filter(|a| sv_ui::actions::words(a).is_none())
        .collect();
    assert!(
        without.is_empty(),
        "no words on the audit page for {without:?}"
    );
}

#[test]
fn a_person_who_mistyped_a_code_is_not_alarmed() {
    let said = all_texts().iter().find(|(k, ..)| *k == "wrong_codes_what");
    assert!(said.is_some_and(|(_, vi, en)| {
        vi.starts_with("Nếu chính bạn gõ nhầm thì không cần làm gì.")
            && en.starts_with("If you mistyped it yourself, there is nothing to do.")
    }));
}
