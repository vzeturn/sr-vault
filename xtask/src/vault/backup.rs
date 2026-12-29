//! A backup as a person takes it home, and the way back from it on a machine that was just installed.
use super::servers::Person;
use super::{THRESHOLD, Vault, call, call_as, give, next_code, raw, status, text, wanted};
use crate::Res;
use crate::vm::Host;
use serde_json::{Value, json};
use std::cell::Cell;
use std::time::{Duration, Instant};
use sv_appliance::secret::{SecretText, code};

const FILE: &str = "/vm/backup.bin";
const CUT: &str = "/vm/backup-cut.bin";
const SHARES: &str = "restore/shares";
const PLAIN: &str = "Accept: application/json";
const AUDITOR: &str = "auditor";

/// The file goes to the new machine with the setup code from its console.
fn upload(h: &Host, setup_code: &str, file: &str) -> Res<(String, Value)> {
    h.c.run(&["rm", "-f", "/vm/cookies"])?;
    let code = format!("x-setup-code: {setup_code}");
    let data = format!("@{file}");
    let out =
        h.c.output(&[
            "curl",
            "-ks",
            "-m",
            "300",
            "-H",
            &code,
            "-H",
            "Content-Type: application/octet-stream",
            "--data-binary",
            &data,
            "-w",
            "\n%{http_code}",
            "https://127.0.0.1:8050/api/v1/restore/new",
        ])
        .map_err(|_| "restore/new: no answer")?;
    let (answer, status) = out.rsplit_once('\n').unwrap_or(("", &out));
    let answer = serde_json::from_str(answer).unwrap_or_default();
    Ok((status.to_string(), answer))
}

fn answered(what: &str, got: &str, wanted: &str) -> Res<()> {
    if got == wanted {
        return Ok(());
    }
    Err(format!("{what}: status {got}, not {wanted}").into())
}

/// Nothing waits for shares and there is still no vault.
fn still_empty(h: &Host) -> Res<()> {
    wanted(&call(h, "restore", None)?, "waiting", false)?;
    wanted(&status(h)?, "initialised", false)
}

fn wanted_roles(me: &Value) -> Res<()> {
    if me["roles"] == json!([AUDITOR]) {
        return Ok(());
    }
    Err(format!("the roles of the auditor are {}", me["roles"]).into())
}

/// Is there a record of this action, about this name where one is given?
fn recorded(h: &Host, action: &str, name: Option<&str>) -> Res<()> {
    let page = call(h, &format!("audit?action={action}"), None)?;
    let all = page["items"].as_array().ok_or("no records")?;
    if all
        .iter()
        .any(|r| name.is_none_or(|n| r["target_name"] == n))
    {
        return Ok(());
    }
    Err(format!("the audit has no record {action}").into())
}

impl Vault {
    /// A second person with a role: made by the owner, signed in once with an own password and second factor.
    pub fn new_auditor(&self, h: &Host) -> Res<Person> {
        let password = code(4)?;
        let csrf = self.owner(h)?;
        let body = json!({ "username": AUDITOR, "display": "Auditor", "roles": [AUDITOR], "password": password.expose(),
            "enabled": true });
        let made = call_as(h, "local-accounts", Some(&body), &csrf)?;
        h.c.run(&["rm", "-f", "/vm/cookies"])?;
        let way = "auth/local";
        let login = json!({ "username": AUDITOR, "password": password.expose() });
        let first = call(h, way, Some(&login))?;
        let ticket = json!({ "ticket": first["ticket"], "enrol_code": made["enrol_code"] });
        let begun = call(h, "auth/totp/enrol", Some(&ticket))?;
        let person = Person {
            way,
            login,
            factor: SecretText::new(text(&begun, "secret_base32")?.into()),
            step: Cell::new(0),
        };
        let code = next_code(h, person.factor.expose(), &person.step)?;
        let answer = json!({ "ticket": begun["ticket"], "code": code });
        call(h, "auth/totp", Some(&answer))?;
        Ok(person)
    }

    /// The second person signs in as before, reads the unbroken audit from before the backup, and gets no more than the role gives.
    pub fn auditor_as_before(&self, h: &Host, person: &Person) -> Res<()> {
        person.signs_in(h)?;
        let me = call(h, "auth/me", None)?;
        wanted_roles(&me)?;
        let report = call(h, "audit/verify", None)?;
        if report["state"] != "not_compared" {
            return Err(format!("the chain of the audit is {}", report["state"]).into());
        }
        recorded(h, "account.create", Some(AUDITOR))?;
        recorded(h, "backup.restored", None)?;
        let (status, _) = raw(h, "GET", "local-accounts", None, PLAIN)?;
        answered("the accounts for an auditor", &status, "403")
    }

    /// The owner makes a backup and downloads it. It is the file whose size and SHA-256 the page shows.
    pub fn take_backup(&self, h: &Host) -> Res<()> {
        let csrf = self.owner(h)?;
        let made = call_as(h, "backup", Some(&json!({})), &csrf)?;
        let url = format!(
            "https://127.0.0.1:8050/api/v1/backups/{}/file",
            text(&made, "id")?
        );
        h.c.run(&["rm", "-f", FILE, CUT])?;
        let status = h.c.output(&[
            "curl",
            "-ks",
            "-m",
            "300",
            "-b",
            "/vm/cookies",
            "-o",
            FILE,
            "-w",
            "%{http_code}",
            &url,
        ])?;
        answered("the download of the backup", &status, "200")?;
        let sum = h.c.output(&["sha256sum", FILE])?;
        let size = h.c.output(&["stat", "-c", "%s", FILE])?;
        if sum.split_whitespace().next() != made["sha256"].as_str()
            || size.trim().parse().ok() != made["bytes"].as_u64()
        {
            return Err("the downloaded backup is not the file that the page describes".into());
        }
        Ok(())
    }

    /// Without the setup code of the console the new machine takes no file.
    pub fn restore_needs_the_code(&self, h: &Host) -> Res<()> {
        still_empty(h)?;
        for wrong in ["", "AAAAA-AAAAA-AAAAA-AAAAA"] {
            let (status, _) = upload(h, wrong, FILE)?;
            answered("a backup with a wrong setup code", &status, "403")?;
        }
        still_empty(h)
    }

    /// A download that broke off: found with the last share, and the machine stays as it was.
    pub fn cut_backup_changes_nothing(&self, h: &Host, setup_code: &str) -> Res<()> {
        h.c.run(&["cp", FILE, CUT])?;
        h.c.run(&["truncate", "-s", "-40", CUT])?;
        let (status, _) = upload(h, setup_code, CUT)?;
        answered("the head of a cut backup", &status, "200")?;
        let (last, first) = self.shares[..usize::from(THRESHOLD)]
            .split_last()
            .ok_or("no shares")?;
        give(h, SHARES, first)?;
        let (status, _) = raw(h, "POST", SHARES, Some(&json!({ "share": last })), PLAIN)?;
        answered("the last share of a cut backup", &status, "400")?;
        still_empty(h)
    }

    /// Too few shares and a mistyped one do nothing; with enough of them the server starts again and has the vault, closed.
    pub fn restore(&self, h: &Host, setup_code: &str) -> Res<()> {
        let (status_given, answer) = upload(h, setup_code, FILE)?;
        answered("the backup", &status_given, "200")?;
        wanted(&answer, "waiting", true)?;
        let (last, first) = self.shares[..usize::from(THRESHOLD)]
            .split_last()
            .ok_or("no shares")?;
        wanted(&give(h, SHARES, first)?, "done", false)?;
        let typo = json!({ "share": format!("{last}A") });
        let (status_given, _) = raw(h, "POST", SHARES, Some(&typo), PLAIN)?;
        answered("a mistyped share", &status_given, "400")?;
        wanted(&status(h)?, "initialised", false)?;
        let done = call(h, SHARES, Some(&json!({ "share": last })))?;
        wanted(&done, "done", true)?;
        let end = Instant::now() + h.scale(120);
        loop {
            std::thread::sleep(Duration::from_secs(1));
            let now = status(h)?;
            if now["initialised"] == true {
                return wanted(&now, "sealed", true);
            }
            if Instant::now() > end {
                return Err("the server does not come back with the restored vault".into());
            }
        }
    }

    /// The setup code of the new machine is worth nothing after the restore.
    pub fn code_is_over(&self, h: &Host, setup_code: &str) -> Res<()> {
        let (status, _) = upload(h, setup_code, FILE)?;
        answered("the old setup code after the restore", &status, "409")
    }

    /// The dashboard tells that a backup was put back, until the owner has looked it through.
    pub fn restore_is_reviewed(&self, h: &Host) -> Res<()> {
        let told = || -> Res<bool> {
            let page = call(h, "dashboard", None)?;
            let all = page["warnings"].as_array().ok_or("no warnings")?;
            Ok(all.iter().any(|w| w["code"] == "restored"))
        };
        let csrf = self.owner(h)?;
        if !told()? {
            return Err("the dashboard does not tell of the restore".into());
        }
        call_as(h, "restore/reviewed", Some(&json!({})), &csrf)?;
        if told()? {
            return Err("the notice of the restore stays after the review".into());
        }
        Ok(())
    }
}
