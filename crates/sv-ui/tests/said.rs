//! What the server says as a reason must have a Vietnamese sentence in the page.
#![allow(clippy::unwrap_used)]
use std::path::{Path, PathBuf};
use sv_types::SystemRole;
use sv_ui::i18n::Lang;
use sv_ui::route::Route;
use sv_ui::said::{list, said};
use sv_ui::util::{host_of, names_cover};

/// Sentences with a code of their own, for programs, or of parts that the page never shows.
const NOT_SHOWN: &[&str] = &[
    "aws",
    "appliance.rs",
    "auth.rs",
    "dashboard.rs",
    "denials.rs",
    "error.rs",
    "tls.rs",
    // The texts of the evidence file, each written there in both languages.
    "words.rs",
];

fn sources(folder: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(folder).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_str().unwrap();
        if NOT_SHOWN.contains(&name) {
        } else if path.is_dir() {
            sources(&path, out);
        } else if name.ends_with(".rs") {
            out.push(path);
        }
    }
}

/// The texts of the source that are sentences: a capital letter or a place first, a full stop at the end.
fn sentences(source: &str) -> Vec<String> {
    let source = source.split("#[cfg(test)]").next().unwrap();
    let code: Vec<&str> = source
        .lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .collect();
    let code = code.join("\n");
    let mut out = vec![];
    let mut rest = code.as_str();
    while let Some((_, after)) = rest.split_once('"') {
        let mut text = String::new();
        let mut signs = after.char_indices();
        let mut end = after.len();
        while let Some((at, sign)) = signs.next() {
            match sign {
                '"' => {
                    end = at + 1;
                    break;
                }
                '\\' => match signs.next() {
                    Some((_, '\n')) => {
                        let left = signs.as_str().trim_start();
                        let skipped = signs.as_str().len() - left.len();
                        for _ in 0..skipped {
                            signs.next();
                        }
                    }
                    Some((_, c)) => text.push(c),
                    None => {}
                },
                c => text.push(c),
            }
        }
        rest = &after[end..];
        let first = text.starts_with(|c: char| c.is_ascii_uppercase() || c == '{');
        if first && text.ends_with('.') && text.contains(' ') {
            out.push(text);
        }
    }
    out
}

/// "{url}: works." and "{}: works." are the same pattern.
fn without_names(text: &str) -> String {
    let mut out = String::new();
    let mut inside = false;
    for c in text.chars() {
        match c {
            '{' => {
                inside = true;
                out.push('{');
            }
            '}' => inside = false,
            _ if inside => {}
            c => out.push(c),
        }
    }
    out
}

#[test]
fn every_reason_of_the_server_is_translated() {
    let mut files = vec![];
    let server = Path::new(env!("CARGO_MANIFEST_DIR")).join("../sv-server/src");
    sources(&server, &mut files);
    let known: Vec<String> = list().map(|(en, _)| without_names(en)).collect();
    let all: Vec<String> = files
        .iter()
        .flat_map(|f| sentences(&std::fs::read_to_string(f).unwrap()))
        .collect();
    assert!(all.len() > 60, "the search finds only {}", all.len());
    let missing: Vec<&String> = all
        .iter()
        .filter(|s| !known.contains(&without_names(s)))
        .collect();
    assert!(missing.is_empty(), "no Vietnamese for: {missing:#?}");
}

#[test]
fn parts_that_differ_are_kept() {
    let vi = |t: &str| said(Lang::Vi, t);
    let down = "ldaps://dc:636: no answer (timeout). Check that the name dc is right, that the server listens on port 636, \
                that its certificate is from this CA and for this name, and that a firewall between the vault and the \
                server lets TCP port 636 through.";
    let text = vi(&format!("ldaps://a:636: works.\n{down}")).unwrap();
    assert!(
        text.starts_with("ldaps://a:636: hoạt động tốt. ldaps://dc:636: không trả lời (timeout).")
    );
    assert_eq!(
        said(Lang::En, "This is your own account.").as_deref(),
        Some("This is your own account.")
    );
    // A port that differs between the two places, an unknown sentence, nothing.
    assert_eq!(vi(&down.replace("TCP port 636", "TCP port 1")), None);
    assert_eq!(vi("This is your own account.\n<b>made up</b>"), None);
    assert_eq!(vi(""), None);
    // The place for the user name is part of the sentence.
    assert!(
        vi("LDAP: the user filter must be valid and hold {user}")
            .unwrap()
            .contains("{user}")
    );
}

/// The texts of the machine identities come from the library for sign-in and from the first page.
#[test]
fn the_texts_of_machine_identities_have_a_pair() {
    let vi = |text: &str| said(Lang::Vi, text);
    let auth = Path::new(env!("CARGO_MANIFEST_DIR")).join("../sv-auth/src");
    let read = |name: &str| std::fs::read_to_string(auth.join(name)).unwrap();
    let jwt = read("machine/jwt.rs");
    let mut asked: Vec<String> = after(&jwt, "refused(")
        .iter()
        .map(|t| format!("token sign-in: {t}"))
        .collect();
    assert!(asked.len() >= 10, "{asked:?}");
    for file in ["machine.rs", "machine/limits.rs"] {
        let text = read(file);
        asked.extend(after(&text, "AuthError::Config("));
        asked.extend(after(&text, "AuthError::Conflict("));
    }
    let missing: Vec<_> = asked.iter().filter(|t| vi(t).is_none()).collect();
    assert!(missing.is_empty(), "{missing:#?}");
    for text in [
        "The secret id of the machine ci 1 has ended.",
        "The secret id of the machine ci 1 ends within a day.",
        "The secret id of the machine ci 1 ends in 5 days.",
    ] {
        assert!(vi(text).unwrap().contains("máy ci 1 "), "{text}");
    }
}

/// The text that is the first thing after every `call`.
fn after(source: &str, call: &str) -> Vec<String> {
    source
        .split(call)
        .skip(1)
        .filter_map(|rest| rest.trim_start().strip_prefix('"')?.split_once('"'))
        .map(|(text, _)| text.to_owned())
        .collect()
}

#[test]
fn the_menu_has_no_page_that_is_closed_to_the_person() {
    let open = |route: &str, roles: &[SystemRole]| Route::parse(route).open_to(roles);
    for closed in [
        "#/machines",
        "#/audit",
        "#/access",
        "#/system",
        "#/settings",
    ] {
        assert!(!open(closed, &[]), "{closed} for staff");
        assert!(open(closed, &[SystemRole::Owner]), "{closed} for the owner");
    }
    assert!(open("#/secrets", &[]) && open("#/approvals", &[]));
}

#[test]
fn a_certificate_covers_the_address_in_the_browser_or_it_does_not() {
    let names = [
        "vault.corp.example".to_owned(),
        "*.lab.example".to_owned(),
        "192.0.2.6".to_owned(),
    ];
    let covers = |origin| names_cover(&names, host_of(origin));
    assert!(covers("https://VAULT.corp.example"));
    assert!(covers("https://a.lab.example:8443"));
    assert!(covers("https://192.0.2.6:8444"));
    assert!(!covers("https://a.b.lab.example"));
    assert!(!covers("https://lab.example"));
    assert!(!covers("https://192.0.2.60"));
    assert_eq!(host_of("https://[2001:db8::1]:8443"), "2001:db8::1");
}
