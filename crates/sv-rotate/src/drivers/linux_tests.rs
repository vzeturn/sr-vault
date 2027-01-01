use super::*;

/// What the fixed script of the driver prints; a section can be changed, failed or left out.
struct Server {
    sections: Vec<(&'static str, i32, String)>,
}

impl Server {
    fn new() -> Self {
        let passwd = "root:x:0:0:root:/root:/bin/bash\n\
            daemon:x:1:1::/usr/sbin:/usr/sbin/nologin\n\
            nobody:x:65534:65534::/nonexistent:/usr/sbin/nologin\n\
            toor:x:0:1005::/root:/bin/sh\n\
            low:x:999:999::/h/low:/bin/sh\n\
            app:x:1001:1001::/h/app:/bin/sh\n\
            rot:x:1002:1002::/h/rot:/bin/sh\n";
        let group = "root:x:0:\nsudo:x:27:\nwheel:x:10:\ndocker:x:998:\napp:x:1001:\n";
        let age = "Last password change\t: 2026-12-01\n\
            Password expires\t: never\nPassword inactive\t: never\nAccount expires\t: never\n";
        let s = |name, body: &str| (name, 0, body.to_owned());
        Self {
            sections: vec![
                s("passwd", passwd),
                s("group", group),
                s("defs", "UID_MIN 1000\n"),
                s("os", "PRETTY_NAME=\"Debian GNU/Linux 13 (trixie)\"\n"),
                s("now", "1798761600\n"),
                s("uid", "1002\n"),
                s("mounts", "overlay / overlay rw,relatime 0 0\n"),
                s("getent", "app:x:1001:1001::/h/app:/bin/sh\n"),
                s("ids", "1001\n"),
                s("names", "app\n"),
                s("right", "/usr/sbin/chpasswd\n"),
                s("state", "app P 2026-12-01 0 99999 7 -1\n"),
                s("age", age),
                s("rules", "User app is not allowed to run sudo on box.\n"),
            ],
        }
    }
    fn set(mut self, name: &str, rc: i32, body: &str) -> Self {
        for s in &mut self.sections {
            if s.0 == name {
                s.1 = rc;
                s.2 = body.to_owned();
            }
        }
        self
    }
    fn without(mut self, name: &str) -> Self {
        self.sections.retain(|s| s.0 != name);
        self
    }
    fn account(self, name: &str, uid: u32) -> Self {
        let line = format!("{name}:x:{uid}:{uid}::/:/bin/sh\n");
        self.set("getent", 0, &line)
            .set("ids", 0, &format!("{uid}\n"))
            .set("names", 0, &format!("{name}\n"))
    }
    fn text(&self) -> String {
        self.sections
            .iter()
            .map(|(n, rc, body)| format!("@@{n}\n{body}\n@@rc {rc}\n"))
            .collect()
    }
    fn codes(&self, account: &str) -> Vec<&'static str> {
        let deny = DenyList::checked(["payroll"]).unwrap();
        judge(&self.text(), account, "rot", &deny)
            .refusals
            .iter()
            .map(|e| e.code)
            .collect()
    }
    fn first(&self, account: &str) -> Option<&'static str> {
        self.codes(account).first().copied()
    }
}

#[test]
fn a_plain_account_is_accepted() {
    assert_eq!(Server::new().codes("app"), Vec::<&str>::new());
}

#[test]
fn attack_a_strange_name_or_password_is_refused() {
    let long = "a".repeat(33);
    for name in [
        "", "a:b", "a\nroot", "a\rb", "a\0", "a b", " app", "app ", "-app", ".app", "1app", "a'b",
        "a\"b", "a;b", "a$(id)", "a`id`", "a|b", "a*", "a/b", "ap\u{e9}", "app$", &long,
    ] {
        assert!(account_name(name).is_err(), "{name:?}");
    }
    for name in ["app", "App", "_svc", "a.b-c_d9", &long[1..]] {
        assert!(account_name(name).is_ok(), "{name:?}");
    }
    for bad in ["", "a\nb", "a\rb", "a\0b"] {
        assert!(password(bad).is_err());
    }
    assert!(password("Aa1-:'\" $`\\").is_ok());
}

#[test]
fn attack_protected_accounts_are_never_changed() {
    let s = Server::new();
    assert_eq!(s.first("root"), Some("privileged_account"));
    assert_eq!(s.first("payroll"), Some("denied_account"));
    assert_eq!(s.first("sa"), Some("denied_account"));
    assert_eq!(s.first("rot"), Some("privileged_account"));
    for (name, uid) in [("toor", 0), ("low", 999), ("daemon", 1), ("nobody", 65534)] {
        let s = Server::new().account(name, uid);
        assert_eq!(s.first(name), Some("privileged_account"), "{name}");
    }
    // A higher UID_MIN of the server counts.
    let s = Server::new().set("defs", 0, "UID_MIN\t5000\n");
    assert_eq!(s.first("app"), Some("privileged_account"));
    // A lower one does not open the system accounts.
    let s = Server::new()
        .set("defs", 0, "UID_MIN 100\n")
        .account("low", 999);
    assert_eq!(s.first("low"), Some("privileged_account"));
    for group in [
        "sudo",
        "wheel",
        "admin",
        "root",
        "docker",
        "lxd",
        "incus",
        "incus-admin",
        "libvirt",
        "disk",
        "kmem",
        "shadow",
        "staff",
    ] {
        let s = Server::new().set("names", 0, &format!("app {group}\n"));
        assert_eq!(s.first("app"), Some("privileged_account"), "{group}");
        let s = Server::new().set("group", 0, &format!("{group}:x:50:bob,app\n"));
        assert_eq!(s.first("app"), Some("privileged_account"), "{group}");
    }
    let s = Server::new().set("ids", 0, "1001 0\n");
    assert_eq!(s.first("app"), Some("privileged_account"));
    let s = Server::new().set(
        "rules",
        0,
        "User app may run the following commands on box:\n",
    );
    assert_eq!(s.first("app"), Some("privileged_account"));
    // The rotation account is root itself.
    // The same uid under another name: its password opens the same account.
    let twin = Server::new().set(
        "passwd",
        0,
        "root:x:0:0::/root:/bin/sh\napp:x:1001:1001::/:/bin/sh\nother:x:1001:1001::/:/bin/sh\n\
         rot:x:1002:1002::/:/bin/sh\n",
    );
    assert_eq!(twin.first("app"), Some("privileged_account"));
    let s = Server::new().set("uid", 0, "0\n");
    assert_eq!(s.first("app"), Some("denied_account"));
    // Not in the file: an account of a directory.
    let s = Server::new().account("ldapuser", 20001);
    assert_eq!(s.first("ldapuser"), Some("account_not_found"));
    // Names are case sensitive.
    assert_eq!(Server::new().first("App"), Some("account_not_found"));
    for state in [
        "app L 2026-12-01 0 99999 7 -1\n",
        "app LK x\n",
        "app NP x\n",
    ] {
        let s = Server::new().set("state", 0, state);
        assert_eq!(s.first("app"), Some("account_disabled"), "{state}");
    }
    let s = Server::new().set(
        "age",
        0,
        "Account expires\t: 1970-01-02\nPassword inactive\t: never\n",
    );
    assert_eq!(s.first("app"), Some("account_disabled"));
    let s = Server::new().set(
        "age",
        0,
        "Account expires\t: 2027-01-01\nPassword inactive\t: never\n",
    );
    assert_eq!(s.first("app"), Some("account_disabled"));
    let s = Server::new().set(
        "age",
        0,
        "Account expires\t: never\nPassword inactive\t: 2026-06-01\n",
    );
    assert_eq!(s.first("app"), Some("account_disabled"));
    let s = Server::new().set(
        "age",
        0,
        "Account expires\t: 2027-01-02\nPassword inactive\t: never\n",
    );
    assert_eq!(s.first("app"), None);
    let s = Server::new().set(
        "mounts",
        0,
        "o / overlay rw 0 0\nt /etc ext4 ro,nosuid 0 0\n",
    );
    assert_eq!(s.first("app"), Some("read_only"));
    let s = Server::new().set("right", 1, "");
    assert_eq!(s.first("app"), Some("missing_right"));
}

#[test]
fn what_cannot_be_read_is_refused() {
    for name in [
        "passwd", "group", "defs", "now", "uid", "mounts", "getent", "ids", "names", "state", "age",
    ] {
        assert!(
            !Server::new().without(name).codes("app").is_empty(),
            "{name} missing"
        );
        assert!(
            !Server::new().set(name, 1, "").codes("app").is_empty(),
            "{name} failed"
        );
        assert!(
            !Server::new().set(name, 0, "").codes("app").is_empty(),
            "{name} empty"
        );
    }
    for state in ["app ? x\n", "other P x\n", "app\n"] {
        let s = Server::new().set("state", 0, state);
        assert!(!s.codes("app").is_empty(), "{state}");
    }
    let s = Server::new().set(
        "age",
        0,
        "Account expires\t: soon\nPassword inactive\t: never\n",
    );
    assert!(!s.codes("app").is_empty());
    let s = Server::new().set("defs", 0, "UID_MIN many\n");
    assert!(!s.codes("app").is_empty());
    let s = Server::new().set("getent", 0, "app:x:1009:1009::/:/bin/sh\n");
    assert!(!s.codes("app").is_empty());
    let twice = "root:x:0:0::/:/bin/sh\napp:x:1001:1001::/:/bin/sh\napp:x:0:0::/:/bin/sh\n";
    assert!(
        !Server::new()
            .set("passwd", 0, twice)
            .codes("app")
            .is_empty()
    );
    // Sudo rules that cannot be read can hide a way to root.
    assert!(!Server::new().set("rules", 1, "").codes("app").is_empty());
}

#[test]
fn only_some_answers_prove_no_change() {
    // As the server says it: several lines, and the password it may repeat.
    let password = crate::secret::Secret::new("made-up-Passw0rd-1");
    let scrubber = crate::scrub::Scrubber::new([&password]);
    let said = clean_lines(
        &scrubber,
        "warning: made-up-Passw0rd-1\nchpasswd: cannot lock /etc/passwd; try again later.\n",
    );
    assert!(!said.contains("Passw0rd"));
    assert_eq!(change_answer(Some(1), &said).unwrap_err().code, "read_only");
    let said = clean_lines(&scrubber, "x\nsv is not in the sudoers file.\n");
    assert_eq!(
        change_answer(Some(1), &said).unwrap_err().code,
        "missing_right"
    );
    assert!(change_answer(Some(0), "").is_ok());
    let code = |exit, text: &str| change_answer(exit, text).unwrap_err();
    let rule = "BAD PASSWORD: The password is shorter than 200 characters\n\
        chpasswd: (line 1, user app) password not changed\n";
    assert_eq!(code(Some(1), rule).code, "password_policy");
    assert!(code(Some(1), rule).message.contains("shorter than 200"));
    assert_eq!(
        code(Some(1), "sudo: a password is required\n").code,
        "missing_right"
    );
    assert_eq!(
        code(
            Some(1),
            "Sorry, user rot is not allowed to execute it as root on box.\n"
        )
        .code,
        "missing_right"
    );
    assert_eq!(
        code(
            Some(1),
            "chpasswd: cannot lock /etc/passwd; try again later.\n"
        )
        .code,
        "read_only"
    );
    for (exit, text) in [
        (
            Some(1),
            "chpasswd: (line 1, user app) password not changed\n",
        ),
        (Some(1), ""),
        (Some(143), "Terminated\n"),
        (None, ""),
        (None, "BAD PASSWORD: x\n"),
        // A warning to root: the password may have been changed all the same.
        (Some(1), "BAD PASSWORD: The password is too simple\n"),
    ] {
        let e = code(exit, text);
        assert_eq!(
            e.certainty,
            crate::driver::Certainty::Unknown,
            "{exit:?} {text}"
        );
    }
}
