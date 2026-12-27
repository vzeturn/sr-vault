#![allow(clippy::unwrap_used, clippy::panic)]
use super::*;
use crate::run::Scratch;

#[test]
fn only_real_versions_are_release_tags() {
    assert_eq!(version_of("v1.2.3").unwrap().to_string(), "1.2.3");
    assert_eq!(version_of("v1.2.3-rc.1").unwrap().pre.as_str(), "rc.1");
    for bad in [
        "1.2.3",
        "v1.2",
        "v1.2.3-",
        "v01.2.3",
        "v1.2.3+x",
        "v1.2.3;id",
        "v",
        "",
        "vv1.2.3",
        "v1.2.3 ",
    ] {
        assert!(version_of(bad).is_err(), "{bad}");
    }
}

#[test]
fn a_tag_beside_main_or_beside_the_checkout_is_refused() {
    let d = Scratch::new().unwrap();
    let run = |args: &[&str]| {
        let who = [
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@example.test",
            "-c",
            "commit.gpgsign=false",
        ];
        git(&d.0, &[&who[..], args].concat()).unwrap()
    };
    let commit = |text: &str| {
        run(&["commit", "-q", "--allow-empty", "-m", text]);
    };
    run(&["init", "-q", "-b", "main"]);
    commit("one");
    run(&["tag", "v0.1.0"]);
    assert!(
        on_main(&d.0, "v0.1.0").is_err(),
        "without origin/main nothing is known"
    );
    commit("two");
    run(&["update-ref", "refs/remotes/origin/main", "HEAD"]);
    assert!(
        on_main(&d.0, "v0.1.0").is_err(),
        "the tag is another commit"
    );
    run(&["checkout", "-q", "v0.1.0"]);
    on_main(&d.0, "v0.1.0").unwrap();
    run(&["checkout", "-q", "-b", "side"]);
    commit("three");
    run(&["-c", "tag.gpgsign=false", "tag", "-a", "-m", "x", "v0.1.1"]);
    assert!(
        on_main(&d.0, "v0.1.1").is_err(),
        "the tag is on another branch"
    );
    run(&["update-ref", "refs/remotes/origin/main", "HEAD"]);
    on_main(&d.0, "v0.1.1").unwrap();
    assert!(on_main(&d.0, "v9.9.9").is_err(), "no such tag");
}

/// The text form as openssl writes it. The kind is put in here, so that this file is no finding of the leak search.
fn pem(key: &[u8]) -> String {
    let kind = ["PRIVATE", "KEY"].join(" ");
    let text = STANDARD.encode(key);
    format!("-----BEGIN {kind}-----\n{text}\n-----END {kind}-----\n")
}

fn pair() -> (String, Vec<u8>) {
    let (key, signed) = choose("", None).unwrap();
    assert!(!signed);
    let public = Ed25519KeyPair::from_pkcs8(&key).unwrap();
    let der = [&KEY_HEAD[..], public.public_key().as_ref()].concat();
    (pem(&key), der)
}

#[test]
fn the_key_and_its_public_half_come_together_or_not_at_all() {
    let ((secret, public), (_, other)) = (pair(), pair());
    assert!(choose(&secret, Some(&public)).unwrap().1);
    assert!(choose(&secret, Some(&other)).is_err());
    assert!(choose(&secret, None).is_err());
    assert!(choose("", Some(&public)).is_err());
    for bad in ["%%%", "AAAA"] {
        let e = choose(bad, Some(&public)).unwrap_err().to_string();
        assert!(!e.contains(bad), "{e}");
    }
}

#[test]
fn the_form_that_openssl_writes_is_accepted() {
    // PKCS#8 version 1 without the public half, as "openssl genpkey" makes it: head and 32 bytes.
    let head = [
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ];
    let bytes = [&head[..], &[7; 32]].concat();
    let public = Ed25519KeyPair::from_pkcs8(&bytes).unwrap();
    let public = [&KEY_HEAD[..], public.public_key().as_ref()].concat();
    assert!(choose(&pem(&bytes), Some(&public)).unwrap().1);
}

#[test]
fn a_key_is_never_written_into_the_repository_or_over_another() {
    let d = Scratch::new().unwrap();
    let repository = d.0.join("repository");
    fs::create_dir(&repository).unwrap();
    // The environment of the test has no secret, so a key for one run is made.
    assert!(key(&repository, &repository.join("a/key.p8")).is_err());
    let place = d.0.join("outside/key.p8");
    key(&repository, &place).unwrap();
    assert!(key(&repository, &place).is_err());
    let mode =
        std::os::unix::fs::PermissionsExt::mode(&fs::metadata(&place).unwrap().permissions());
    assert_eq!(mode & 0o777, 0o600);
}

struct Dist(Scratch, Ed25519KeyPair);

impl Dist {
    fn new(signed: bool) -> Self {
        let (key, _) = choose("", None).unwrap();
        let d = Self(
            Scratch::new().unwrap(),
            Ed25519KeyPair::from_pkcs8(&key).unwrap(),
        );
        fs::create_dir_all(d.0.0.join("dist")).unwrap();
        fs::create_dir_all(d.0.0.join("docs")).unwrap();
        d.put("sr-vault-1.0.0-amd64.iso", "iso");
        d.put(
            "sr-vault-1.0.0-amd64.cdx.json",
            r#"{"bomFormat":"CycloneDX","specVersion":"1.6","serialNumber":"urn:uuid:1","components":[{}]}"#,
        );
        if signed {
            d.put("sr-vault-1.0.0.svu", "bundle");
        }
        d.sums();
        d
    }
    fn put(&self, name: &str, text: &str) {
        fs::write(self.0.0.join("dist").join(name), text).unwrap();
    }
    /// As the build tool does it: always signed, with whatever key it was given.
    fn sums(&self) {
        let dist = self.0.0.join("dist");
        let mut text = String::new();
        for e in fs::read_dir(&dist).unwrap() {
            let p = e.unwrap().path();
            let name = p.file_name().unwrap().to_str().unwrap().to_owned();
            if name.starts_with("sr-vault-") {
                let sum = digest(&SHA256, &fs::read(p).unwrap());
                let hex: String = sum.as_ref().iter().map(|b| format!("{b:02x}")).collect();
                text += &format!("{hex}  {name}\n");
            }
        }
        let der = [&KEY_HEAD[..], self.1.public_key().as_ref()].concat();
        fs::write(dist.join("SHA256SUMS.sig"), self.1.sign(text.as_bytes())).unwrap();
        fs::write(dist.join("release-key.der"), &der).unwrap();
        fs::write(self.0.0.join(PUBLIC_KEY), der).unwrap();
        fs::write(dist.join("SHA256SUMS"), text).unwrap();
    }
    fn collect(&self, signed: bool) -> Res<Vec<String>> {
        let to = self.0.0.join("to");
        let _ = fs::remove_dir_all(&to);
        collect(&self.0.0, &self.0.0.join("dist"), &to, "1.0.0", signed)?;
        let mut names: Vec<String> = fs::read_dir(to)?
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        Ok(names)
    }
}

#[test]
fn the_files_of_a_release_are_complete() {
    let iso = [
        "SHA256SUMS",
        "sr-vault-1.0.0-amd64.cdx.json",
        "sr-vault-1.0.0-amd64.iso",
    ];
    assert_eq!(Dist::new(false).collect(false).unwrap(), iso);
    let all = [
        "SHA256SUMS",
        "SHA256SUMS.sig",
        "release-key.der",
        iso[1],
        iso[2],
        "sr-vault-1.0.0.svu",
    ];
    assert_eq!(Dist::new(true).collect(true).unwrap(), all);
}

#[test]
fn a_wrong_file_stops_the_release() {
    assert!(
        Dist::new(true).collect(false).is_err(),
        "a bundle without the release key"
    );
    assert!(
        Dist::new(false).collect(true).is_err(),
        "no bundle with the release key"
    );

    let d = Dist::new(false);
    d.put("sr-vault-1.0.0-amd64.iso", "another");
    assert!(d.collect(false).is_err(), "wrong sum");

    let d = Dist::new(false);
    d.put("sr-vault-0.9.0-amd64.iso", "old");
    d.sums();
    assert!(d.collect(false).is_err(), "a file of another version");

    let d = Dist::new(false);
    fs::remove_file(d.0.0.join("dist/sr-vault-1.0.0-amd64.iso")).unwrap();
    d.sums();
    assert!(d.collect(false).is_err(), "no ISO");

    for (list, why) in [
        (
            r#"{"bomFormat":"CycloneDX","specVersion":"1.6","serialNumber":"urn:uuid:1","components":[]}"#,
            "an empty list of parts",
        ),
        (
            r#"{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{}]}"#,
            "a list without a serial number",
        ),
        (
            r#"{"bomFormat":"CycloneDX","serialNumber":"urn:uuid:1","components":[{}]}"#,
            "a list without the version of the format",
        ),
    ] {
        let d = Dist::new(false);
        d.put("sr-vault-1.0.0-amd64.cdx.json", list);
        d.sums();
        assert!(d.collect(false).is_err(), "{why}");
    }

    let d = Dist::new(true);
    fs::write(d.0.0.join("dist/SHA256SUMS.sig"), [0; 64]).unwrap();
    assert!(d.collect(true).is_err(), "wrong signature");

    let d = Dist::new(true);
    fs::write(d.0.0.join(PUBLIC_KEY), pair().1).unwrap();
    assert!(
        d.collect(true).is_err(),
        "another key than the one in the repository"
    );
}

#[test]
fn the_notes_say_whether_updates_are_possible() {
    let t = fs::read_to_string(crate::root().join(".github/release-notes.md")).unwrap();
    let all = |v: &str, s: bool| notes(&t, v, s).unwrap();
    for text in [
        all("1.2.3", true),
        all("1.2.3", false),
        all("0.1.0-rc.1", false),
    ] {
        assert!(
            !text.contains("{version}") && !text.contains("<!--"),
            "{text}"
        );
        assert!(text.contains("gh attestation verify"));
    }
    assert!(all("1.2.3", true).contains("sr-vault-1.2.3.svu"));
    assert!(!all("1.2.3", false).contains(".svu"));
    assert!(all("1.2.3", false).contains("no update bundle"));
    assert!(all("1.2.3-rc.1", false).contains("pre-release"));
    assert!(!all("1.2.3", false).contains("pre-release"));
    // Only an official release may hold real secrets, whatever its number.
    assert!(all("0.1.0-rc.1", true).contains("Do not store real secrets"));
    assert!(!all("0.1.0", true).contains("Do not store real secrets"));
    // What is switched off and what nobody tried stands in every release.
    for v in ["0.1.0-rc.1", "0.1.0"] {
        let text = all(v, true);
        assert!(text.contains("## Not in this version") && text.contains("## What was not tried"));
    }
}

#[test]
fn a_broken_template_is_an_error() {
    for bad in [
        "<!-- if other -->\n<!-- end -->",
        "<!-- if signed -->",
        "<!-- if signed -->\n<!-- if signed -->\n<!-- end -->",
        "<!-- end -->",
    ] {
        assert!(notes(bad, "1.0.0", true).is_err(), "{bad}");
    }
}
