//! The account the vault holds itself has one name, the local account, wherever a person reads: the manuals,
//! the console and the data of the made-up server. The texts of the pages are held in src/i18n/mod.rs.
// It reads the files of this repository: a file that cannot be read fails the test.
#![allow(clippy::expect_used)]
use std::path::{Path, PathBuf};

const OTHER_NAMES: [&str; 4] = [
    "tài khoản khẩn cấp",
    "truy cập khẩn cấp",
    "emergency account",
    "emergency access",
];

fn files(dir: &Path, ending: &str) -> Vec<PathBuf> {
    let found: Vec<PathBuf> = std::fs::read_dir(dir)
        .expect("the folder is there")
        .map(|e| e.expect("an entry").path())
        .filter(|p| p.extension().is_some_and(|x| x == ending))
        .collect();
    assert!(!found.is_empty(), "nothing to read in {}", dir.display());
    found
}

#[test]
fn a_person_reads_one_name_for_the_local_account() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut read = files(&root.join("docs/manual"), "md");
    read.push(root.join("README.md"));
    read.extend(files(&root.join("crates/sv-appliance/src"), "rs"));
    read.extend(files(&root.join("crates/sv-ui/src/mock"), "rs"));
    let mut found = Vec::new();
    for file in read {
        let text = std::fs::read_to_string(&file).expect("text");
        for (number, line) in text.lines().enumerate() {
            // A comment is read by nobody who uses the product.
            if file.extension().is_some_and(|x| x == "rs") && line.trim_start().starts_with("//") {
                continue;
            }
            let low = line.to_lowercase();
            if OTHER_NAMES.iter().any(|n| low.contains(n)) {
                found.push(format!("{}:{}", file.display(), number + 1));
            }
        }
    }
    assert!(found.is_empty(), "{found:#?}");
}
