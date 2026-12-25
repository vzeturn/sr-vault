//! The search proved with planted examples of every kind. The examples are put together here, so that this file is no finding itself.
#![allow(clippy::unwrap_used, clippy::panic)]
use super::*;

struct Repo(Scratch);

impl Repo {
    fn new() -> Self {
        let r = Self(Scratch::new().unwrap());
        r.git(&["init", "-q", "-b", "main"]);
        r.commit("README.md", "made up\n", "first");
        r
    }
    fn git(&self, args: &[&str]) {
        let who = [
            "-c",
            "user.name=tester",
            "-c",
            "user.email=1+tester@users.noreply.github.com",
        ];
        let own = [
            "-c",
            "commit.gpgsign=false",
            "-c",
            "core.hooksPath=/dev/null",
        ];
        git(&self.0.0, &[&who[..], &own[..], args].concat()).unwrap();
    }
    fn commit(&self, file: &str, text: &str, message: &str) {
        std::fs::write(self.0.0.join(file), text).unwrap();
        self.git(&["add", "-A"]);
        self.git(&["commit", "-q", "-m", message]);
    }
    fn find(&self, words: &[&str]) -> String {
        let words: Vec<String> = words.iter().map(|w| w.to_string()).collect();
        let all = find(&self.0.0, &words).unwrap();
        all.into_iter().collect::<Vec<_>>().join("\n")
    }
}

/// Rule and text of every kind of leak.
fn planted() -> Vec<(&'static str, String)> {
    let key = [
        "MC4CAQAwBQYDK2VwBCIE",
        "IJ1hsZ3v7VpguoRK9JLs",
        "LMREScVpezKpGXA7rAMc",
        "rn9g",
    ]
    .concat();
    vec![
        (
            "private-key",
            format!(
                "-----BEGIN {0} KEY-----\n{key}\n-----END {0} KEY-----",
                "PRIVATE"
            ),
        ),
        (
            "github-pat",
            format!("{}_{}", "ghp", "x7Kq2mZ9vB4nT6wR1sL8dF3gH5jP0cY7uE2a"),
        ),
        ("sv-home-path", format!("/{}/{}/work", "Users", "somebody")),
        ("sv-home-path", format!("/{}/{}/work", "home", "somebody")),
        (
            "sv-home-path",
            format!("C:\\{}\\{}\\work", "Users", "somebody"),
        ),
        ("sv-mail-address", format!("some.body{}gmail.com", '@')),
        ("sv-tracker-code", format!("see {}-{}", "PROJ", 4711)),
        (
            "sv-private-repository",
            format!("https://github.com/{}/{}", "vzeturn", "other-thing"),
        ),
        (
            "sv-private-network-name",
            format!("box.tail1234.{}.net", "ts"),
        ),
        (
            "sv-private-network-name",
            format!("http://{}.77.12.9:8080", 100),
        ),
    ]
}

#[test]
#[ignore = "needs gitleaks"]
fn a_clean_repository_is_clean() {
    let r = Repo::new();
    r.commit(
        "ok.md",
        "ann@example.test, name@corp.example, /home/runner, SHA-256, INC-1042, CVE-2026-12345, 10.0.0.20, \
         https://github.com/vzeturn/sr-vault/releases and vzeturn/sr-vault.git\n",
        "docs: text\n\nCo-Authored-By: Claude <noreply@anthropic.com>",
    );
    assert_eq!(r.find(&["somebody"]), "");
}

#[test]
#[ignore = "needs gitleaks"]
fn every_kind_is_found_in_a_file_and_its_text_is_not_shown() {
    for (rule, text) in planted() {
        let r = Repo::new();
        r.commit("a.txt", &format!("line\n{text}\n"), "text");
        let f = r.find(&[]);
        assert!(f.contains(&format!("{rule}  a.txt:")), "{rule}: {f:?}");
        assert!(text.lines().all(|l| !f.contains(l)), "{rule} is shown");
    }
}

#[test]
#[ignore = "needs gitleaks"]
fn every_kind_is_found_in_a_message() {
    for (rule, text) in planted() {
        let r = Repo::new();
        r.commit("a.txt", "x", &format!("feat: x\n\n{text}"));
        let f = r.find(&[]);
        assert!(
            f.contains(&format!("{rule}  message or person")),
            "{rule}: {f:?}"
        );
    }
}

#[test]
#[ignore = "needs gitleaks"]
fn a_leak_that_a_later_commit_removed_is_still_found() {
    let (rule, text) = planted().remove(5);
    let r = Repo::new();
    r.commit("a.txt", &text, "one");
    r.commit("a.txt", "nothing", "two");
    assert!(r.find(&[]).contains(rule));
}

#[test]
#[ignore = "needs gitleaks"]
fn a_leak_that_only_a_merge_commit_brings_is_found() {
    let (rule, text) = planted().remove(5);
    let r = Repo::new();
    r.git(&["checkout", "-q", "-b", "side"]);
    r.commit("b.txt", "x", "side");
    r.git(&["checkout", "-q", "main"]);
    r.commit("c.txt", "x", "main");
    r.git(&["merge", "-q", "--no-commit", "side"]);
    r.commit(
        "d.txt",
        &text,
        "Merge pull request #1 from vzeturn/feat/side",
    );
    let f = r.find(&[]);
    assert!(f.contains(&format!("{rule}  d.txt")), "{f:?}");
    assert!(!f.contains("message"), "{f:?}");
}

#[test]
#[ignore = "needs gitleaks"]
fn the_address_of_an_author_is_found() {
    let r = Repo::new();
    let who = format!("Some Body <some.body{}gmail.com>", '@');
    std::fs::write(r.0.0.join("a"), "x").unwrap();
    r.git(&["add", "-A"]);
    r.git(&["commit", "-q", "-m", "x", "--author", &who]);
    assert!(r.find(&[]).contains("sv-mail-address  message or person"));
}

#[test]
#[ignore = "needs gitleaks"]
fn private_words_are_found_everywhere_and_never_shown() {
    let r = Repo::new();
    r.commit(
        "a.txt",
        "The host Zauberberg is ours\nzauberbergs are not\n",
        "one",
    );
    r.commit("b.txt", "x", "feat: for ZAUBERBERG");
    r.commit("zauberberg.md", "x", "three");
    let f = r.find(&["nothing", "zauberberg"]);
    assert_eq!(f.lines().count(), 3, "{f}");
    assert!(f.contains("private word 2  a.txt"), "{f}");
    assert!(f.contains("private word 2  message or person"), "{f}");
    assert!(f.contains("private word 2  a file name"), "{f}");
    assert!(!f.to_lowercase().contains("zauberberg"), "{f}");
    assert_eq!(r.find(&["auberberg"]), "", "only whole words count");
}

#[test]
fn the_word_list_is_not_empty_by_accident() {
    assert!(words("\n# only a remark\n").is_err());
    assert!(words("ab").is_err());
    assert_eq!(words("# x\n Ánh Dương \n\n").unwrap(), ["ánh dương"]);
}

#[test]
#[ignore = "needs gitleaks"]
fn a_shallow_copy_is_refused() {
    let r = Repo::new();
    r.commit("a", "x", "two");
    let to = Scratch::new().unwrap();
    let from = format!("file://{}", r.0.0.display());
    let copy = to.0.join("copy");
    git(
        &to.0,
        &[
            "clone",
            "-q",
            "--depth=1",
            &from,
            &copy.display().to_string(),
        ],
    )
    .unwrap();
    assert!(find(&copy, &[]).is_err());
}
