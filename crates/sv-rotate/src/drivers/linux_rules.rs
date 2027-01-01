//! What the Linux driver decides from the texts of a server. No input or output here. What cannot be
//! read is refused.
use crate::driver::{DenyList, DriverError};
use crate::scrub::Scrubber;
use std::collections::BTreeMap;

/// Below this the accounts belong to the system, whatever UID_MIN of the server says.
const MIN_UID: u64 = 1000;
const NOBODY: [u64; 2] = [65_534, 65_535];
/// Groups whose members are root in all but name: by sudo, by a container or machine with the disk of
/// the host, by the raw disk or memory, or by reading the password hashes.
const POWERFUL: [&str; 13] = [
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
];
const MAX_NAME: usize = 32;

/// Reads everything with one fixed command. The account name comes on standard input and is only
/// used in double quotes. It holds no single quote, so that it can stand in single quotes.
pub(crate) const LOOK: &str = r#"export LC_ALL=C PATH=/usr/sbin:/usr/bin:/sbin:/bin
IFS= read -r u || exit 9
p() { echo "@@$1"; shift; "$@" 2>/dev/null </dev/null; printf "\n@@rc %s\n" "$?"; }
p passwd cat /etc/passwd
p group cat /etc/group
p defs cat /etc/login.defs
p os cat /etc/os-release
p now date +%s
p uid id -u
p mounts cat /proc/mounts
p getent getent passwd -- "$u"
p ids id -G -- "$u"
p names id -Gn -- "$u"
p right sudo -n -l /usr/sbin/chpasswd
p state sudo -n /usr/bin/passwd -S "$u"
p age sudo -n /usr/bin/chage -i -l "$u"
p rules sudo -n /usr/bin/sudo -n -l -U "$u""#;

/// The sections that the script printed: exit code and text.
struct Report(BTreeMap<String, (i32, String)>);

impl Report {
    fn parse(text: &str) -> Self {
        let mut out = BTreeMap::new();
        let mut open: Option<(&str, Vec<&str>)> = None;
        for line in text.lines() {
            if let Some(rc) = line.strip_prefix("@@rc ") {
                if let (Some((name, body)), Ok(rc)) = (open.take(), rc.trim().parse()) {
                    out.insert(name.to_owned(), (rc, body.join("\n")));
                }
            } else if let Some(name) = line.strip_prefix("@@") {
                open = Some((name, Vec::new()));
            } else if let Some((_, body)) = &mut open {
                body.push(line);
            }
        }
        Self(out)
    }

    /// The text of a command that succeeded and said something.
    fn ok(&self, name: &str) -> Option<&str> {
        match self.0.get(name) {
            Some((0, body)) if !body.trim().is_empty() => Some(body.trim_end()),
            _ => None,
        }
    }
}

/// What the check of one account found.
#[derive(Default)]
pub(crate) struct Verdict {
    pub exists: Option<bool>,
    pub enabled: Option<bool>,
    pub privileged: Option<bool>,
    /// The sudo right to change a password.
    pub right: Option<bool>,
    /// Why this account is not changed, the most important reason first.
    pub refusals: Vec<DriverError>,
    pub notices: Vec<(&'static str, &'static str)>,
}

impl Verdict {
    fn refuse(&mut self, code: &'static str, message: impl Into<String>) {
        self.refusals.push(DriverError::refused(code, message));
    }
    fn unreadable(&mut self, what: &str) {
        self.refuse(
            "refused",
            format!("{what} cannot be read on the server, so the account is not changed"),
        );
    }
    fn privileged(&mut self, message: &'static str) {
        self.privileged = Some(true);
        self.refuse("privileged_account", message);
    }
}

/// A portable user name: letters, digits, dot, dash, underscore; it starts with a letter or `_`.
pub(crate) fn account_name(name: &str) -> Result<(), DriverError> {
    let mut chars = name.chars();
    let first = chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_');
    let rest = chars.all(|c| c.is_ascii_alphanumeric() || "._-".contains(c));
    if first && rest && name.len() <= MAX_NAME {
        return Ok(());
    }
    Err(DriverError::refused(
        "account_not_found",
        "an account of Linux is named with at most 32 letters, digits, dots, dashes and \
         underscores, and starts with a letter or underscore",
    ))
}

/// The line for chpasswd holds one name and one password: no line break and no NUL.
pub(crate) fn password(value: &str) -> Result<(), DriverError> {
    if value.is_empty() || value.contains(['\0', '\r', '\n']) {
        return Err(DriverError::refused(
            "password_policy",
            "the password is empty or holds a line break or NUL",
        ));
    }
    Ok(())
}

struct Entry {
    uid: u64,
    gid: u64,
}

/// The one line of this name. Two lines of one name are not an account anybody can rely on.
fn entries(passwd: &str, account: &str) -> Vec<Option<Entry>> {
    passwd
        .lines()
        .filter_map(|line| {
            let mut field = line.split(':');
            if field.next() != Some(account) {
                return None;
            }
            let uid = field.nth(1).and_then(|v| v.parse().ok());
            let gid = field.next().and_then(|v| v.parse().ok());
            Some(match (uid, gid) {
                (Some(uid), Some(gid)) => Some(Entry { uid, gid }),
                _ => None,
            })
        })
        .collect()
}

/// `UID_MIN` of login.defs. No line means the usual 1000; a line that is no number is not a guess.
fn uid_min(defs: &str) -> Option<u64> {
    let mut min = MIN_UID;
    for line in defs.lines() {
        let mut words = line.split_whitespace();
        if words.next() == Some("UID_MIN") {
            min = words.next()?.parse::<u64>().ok()?.max(MIN_UID);
        }
    }
    Some(min)
}

/// Days since 1970 of a date `2027-01-31`.
fn day_of(date: &str) -> Option<i64> {
    let mut parts = date.split('-').map(|p| p.parse::<i64>().ok());
    let (year, month, day) = (parts.next()??, parts.next()??, parts.next()??);
    if parts.next().is_some()
        || !(1..=9999).contains(&year)
        || !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
    {
        return None;
    }
    // Years that start in March, so that the leap day is the last day.
    let year = if month <= 2 { year - 1 } else { year };
    let era = year / 400;
    let of_era = year - era * 400;
    let of_year = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    Some(era * 146_097 + of_era * 365 + of_era / 4 - of_era / 100 + of_year - 719_468)
}

/// A value of `chage -l`: `None` when it cannot be read.
fn aged<'a>(chage: &'a str, label: &str) -> Option<&'a str> {
    let line = chage.lines().find(|l| l.starts_with(label))?;
    line.split_once(':').map(|(_, v)| v.trim())
}

/// `/etc`, or the root file system that holds it, is mounted read-only.
fn etc_read_only(mounts: &str) -> bool {
    let options = |point: &str| {
        mounts
            .lines()
            .filter_map(|l| {
                let mut f = l.split_whitespace();
                (f.nth(1) == Some(point)).then(|| f.nth(1)).flatten()
            })
            .next_back()
    };
    options("/etc")
        .or_else(|| options("/"))
        .is_none_or(|o| o.split(',').any(|o| o == "ro"))
}

/// Everything that speaks against a change of `account` by the rotation account `rotation`.
pub(crate) fn judge(text: &str, account: &str, rotation: &str, deny: &DenyList) -> Verdict {
    let report = Report::parse(text);
    let mut out = Verdict::default();
    if let Err(e) = deny.check(account) {
        out.refusals.push(e);
    }
    let me = report.ok("uid").and_then(|t| t.trim().parse::<u64>().ok());
    match me {
        None => out.unreadable("the user id of the rotation account"),
        Some(0) => out.refuse(
            "denied_account",
            "the rotation account is root itself; use an account of its own with the sudo right",
        ),
        Some(_) => {}
    }
    account_facts(&report, account, rotation, me, &mut out);
    match report.ok("mounts").map(etc_read_only) {
        None => out.unreadable("the list of file systems"),
        Some(true) => out.refuse("read_only", "the file system of /etc is read-only"),
        Some(false) => {}
    }
    right_facts(&report, account, &mut out);
    if out.privileged.is_none()
        && out.exists == Some(true)
        && report.ok("ids").is_some()
        && report.ok("group").is_some()
    {
        out.privileged = Some(false);
    }
    out
}

fn account_facts(
    report: &Report,
    account: &str,
    rotation: &str,
    me: Option<u64>,
    out: &mut Verdict,
) {
    if account == "root" {
        out.privileged("root is never changed");
    }
    if account == rotation {
        out.privileged("the rotation account is not changed here");
    }
    // A passwd without root was not read whole.
    let Some(passwd) = report
        .ok("passwd")
        .filter(|t| entries(t, "root").len() == 1)
    else {
        return out.unreadable("/etc/passwd");
    };
    let mut found = entries(passwd, account);
    if found.is_empty() {
        out.exists = Some(false);
        return out.refuse(
            "account_not_found",
            "the account is not in /etc/passwd; accounts of a directory are not changed",
        );
    }
    let (1, Some(Some(entry))) = (found.len(), found.pop()) else {
        return out.unreadable("the one line of the account in /etc/passwd");
    };
    out.exists = Some(true);
    let resolved = report.ok("getent").map(|t| entries(t, account));
    if !matches!(resolved.as_deref(), Some([Some(e)]) if e.uid == entry.uid) {
        out.unreadable("the account as the server resolves it (getent)");
    }
    if entry.uid == 0 {
        out.privileged("an account with user id 0 is root and is never changed");
    }
    // Two names of one user id are one account for the server: the rights of the other one count too.
    let shared = passwd.lines().any(|line| {
        let mut field = line.split(':');
        field.next() != Some(account)
            && field.nth(1).and_then(|v| v.parse().ok()) == Some(entry.uid)
    });
    if shared {
        out.privileged("another account has the same user id");
    }
    if Some(entry.uid) == me {
        out.privileged("the account has the user id of the rotation account");
    }
    match report.ok("defs").and_then(uid_min) {
        None => out.unreadable("UID_MIN of /etc/login.defs"),
        Some(min) if entry.uid < min || NOBODY.contains(&entry.uid) => {
            out.privileged("system accounts are never changed");
        }
        Some(_) => {}
    }
    group_facts(report, account, &entry, out);
    state_facts(report, account, out);
}

fn group_facts(report: &Report, account: &str, entry: &Entry, out: &mut Verdict) {
    let (Some(groups), Some(ids), Some(names)) =
        (report.ok("group"), report.ok("ids"), report.ok("names"))
    else {
        return out.unreadable("the groups of the account");
    };
    let listed = groups.lines().any(|line| {
        let mut f = line.split(':');
        let name = f.next().unwrap_or_default();
        let gid = f.nth(1).and_then(|v| v.parse::<u64>().ok());
        POWERFUL.contains(&name)
            && (gid == Some(entry.gid)
                || f.next().is_some_and(|m| m.split(',').any(|m| m == account)))
    });
    let named = names.split_whitespace().any(|g| POWERFUL.contains(&g));
    let zero = entry.gid == 0 || ids.split_whitespace().any(|g| g == "0");
    if listed || named || zero {
        out.privileged("members of a group that leads to root (sudo, wheel, docker, disk, shadow and the like) are never changed");
    }
}

fn state_facts(report: &Report, account: &str, out: &mut Verdict) {
    let state = report.ok("state").and_then(|t| {
        let mut words = t.split_whitespace();
        (words.next() == Some(account))
            .then(|| words.next())
            .flatten()
    });
    match state {
        Some("P" | "PS") => out.enabled = Some(true),
        Some("L" | "LK" | "NP") => {
            out.enabled = Some(false);
            out.refuse(
                "account_disabled",
                "the account is locked or has no password",
            );
        }
        // Without the right there is nothing to read; that refusal is told by the right.
        _ => out.unreadable("whether the account is locked (sudo /usr/bin/passwd -S)"),
    }
    let today = report
        .ok("now")
        .and_then(|t| t.trim().parse::<i64>().ok())
        .map(|s| s.div_euclid(86_400));
    if today.is_none() {
        out.unreadable("the date of the server (date)");
    }
    let age = report.ok("age");
    for (label, message) in [
        ("Account expires", "the account has expired"),
        (
            "Password inactive",
            "the account is closed because its password was not changed in time",
        ),
    ] {
        let value = age.and_then(|a| aged(a, label));
        match (value, value.and_then(day_of), today) {
            (Some("never" | "password must be changed"), _, _) => {}
            (_, Some(day), Some(today)) if day > today => {}
            (_, Some(_), Some(_)) => {
                out.enabled = Some(false);
                out.refuse("account_disabled", message);
            }
            _ => out.unreadable("the expiry date of the account (sudo /usr/bin/chage -l)"),
        }
    }
}

fn right_facts(report: &Report, account: &str, out: &mut Verdict) {
    out.right = report.0.get("right").map(|(rc, _)| *rc == 0);
    if out.right != Some(true) {
        // First: without the right the other reads fail too.
        out.refusals.insert(
            0,
            DriverError::refused(
                "missing_right",
                "the rotation account has no sudo right without password for /usr/sbin/chpasswd",
            ),
        );
    }
    let rules = report.ok("rules").unwrap_or_default();
    if rules.contains("may run the following commands") {
        out.privileged("the account has a sudo rule");
    } else if !rules.contains(&format!("User {account} is not allowed to run sudo")) {
        out.unreadable("the sudo rules of the account (sudo /usr/bin/sudo -l -U)");
    }
}

/// `PRETTY_NAME` of os-release, and the version of OpenSSH that the server showed.
pub(crate) fn version(text: &str, ident: Option<&str>) -> Option<String> {
    let report = Report::parse(text);
    let system = report.ok("os")?.lines().find_map(|l| {
        let name = l.strip_prefix("PRETTY_NAME=")?.trim_matches('"');
        (!name.is_empty()).then(|| crate::tls::plain(name))
    })?;
    let ssh = ident
        .and_then(|i| i.strip_prefix("SSH-2.0-"))
        .and_then(|i| i.split_whitespace().next());
    Some(match ssh {
        Some(ssh) => format!("{system}, {}", crate::tls::plain(ssh)),
        None => system,
    })
}

/// What the command said, without the secrets and still line by line: `clean` alone turns line
/// breaks into spaces.
pub(crate) fn clean_lines(scrubber: &Scrubber, said: &str) -> String {
    let lines: Vec<String> = said.lines().take(50).map(|l| scrubber.clean(l)).collect();
    lines.join("\n")
}

/// What the end of chpasswd proves. Only an answer that shows that nothing was written is
/// "not applied". `said` must already be cleaned of passwords.
pub(crate) fn change_answer(exit: Option<u32>, said: &str) -> Result<(), DriverError> {
    match exit {
        Some(0) => return Ok(()),
        None => return Err(unknown("the server did not say how the command ended")),
        Some(_) => {}
    }
    if let Some(line) = said
        .lines()
        .find(|l| l.contains("BAD PASSWORD") || l.contains("has been already used"))
        // The rule alone can be a warning only.
        .filter(|_| said.lines().any(|l| l.contains("password not changed")))
    {
        return Err(DriverError::refused(
            "password_policy",
            format!(
                "the password rule of the server refused the new password: {}",
                crate::tls::plain(line)
            ),
        ));
    }
    let sudo = said.lines().any(|l| {
        (l.starts_with("sudo: ")
            && [
                "a password is required",
                "a terminal is required",
                "command not found",
            ]
            .iter()
            .any(|s| l.contains(s)))
            || (l.starts_with("Sorry, user ") && l.contains("is not allowed to execute"))
            || l.ends_with("is not in the sudoers file.")
    });
    if sudo {
        return Err(DriverError::refused(
            "missing_right",
            "sudo did not let the rotation account run /usr/sbin/chpasswd",
        ));
    }
    if said.lines().any(|l| {
        l.starts_with("chpasswd: ") && (l.contains("cannot lock") || l.contains("cannot open"))
    }) {
        return Err(DriverError::refused(
            "read_only",
            "the password files of the server cannot be written now",
        ));
    }
    Err(unknown(
        "chpasswd ended with an error that does not show whether the password was changed",
    ))
}

fn unknown(message: &str) -> DriverError {
    DriverError::unknown(message)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "linux_tests.rs"]
mod tests;
