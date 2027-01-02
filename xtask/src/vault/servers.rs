//! The directory and the log server of the settings, as the owner and a person of the directory use them.
use super::{Vault, call, call_as, next_code, raw, send, session, text};
use crate::Res;
use crate::vm::Host;
use serde_json::{Value, json};
use std::cell::Cell;
use std::time::{Duration, Instant};
use sv_appliance::secret::SecretText;

/// Somebody who signs in with the password of the directory and a second factor of the vault.
pub struct Person {
    login: Value,
    factor: SecretText,
    step: Cell<u64>,
}

impl Person {
    pub fn signs_in(&self, h: &Host) -> Res<()> {
        h.c.run(&["rm", "-f", "/vm/cookies"])?;
        let first = call(h, "auth/ldap", Some(&self.login))?;
        let code = next_code(h, self.factor.expose(), &self.step)?;
        let answer = json!({ "ticket": first["ticket"], "code": code });
        let me = call(h, "auth/totp", Some(&answer))?;
        text(&me, "csrf").map(drop)
    }

    /// The first step, with this password or with the right one: what the caller is told.
    pub fn first_step(&self, h: &Host, password: Option<&str>) -> Res<String> {
        h.c.run(&["rm", "-f", "/vm/cookies"])?;
        let mut login = self.login.clone();
        if let Some(other) = password {
            login["password"] = other.into();
        }
        told(h, "auth/ldap", &login)
    }

    /// The right password, then a code in which every digit is another one.
    pub fn wrong_code(&self, h: &Host) -> Res<String> {
        h.c.run(&["rm", "-f", "/vm/cookies"])?;
        let first = call(h, "auth/ldap", Some(&self.login))?;
        let wrong: String = next_code(h, self.factor.expose(), &self.step)?
            .chars()
            .map(|c| if c == '9' { '0' } else { '9' })
            .collect();
        let answer = json!({ "ticket": first["ticket"], "code": wrong });
        told(h, "auth/totp", &answer)
    }
}

/// The status and the public name of the reason: all that somebody who is refused learns.
fn told(h: &Host, path: &str, body: &Value) -> Res<String> {
    let (status, answer) = raw(h, "POST", path, Some(body), "Accept: application/json")?;
    let answer: Value = serde_json::from_str(&answer).unwrap_or_default();
    Ok(format!(
        "{status} {}",
        answer["code"].as_str().unwrap_or("")
    ))
}

/// The details of the newest audit record of this action that has this one. The owner is signed in.
fn newest(h: &Host, action: &str, detail: &str) -> Res<(String, Value)> {
    let path = format!("audit?action={action}");
    let (status, answer) = raw(h, "GET", &path, None, "Accept: application/json")?;
    let page: Value = serde_json::from_str(&answer).unwrap_or_default();
    let record = page["items"]
        .as_array()
        .and_then(|all| {
            all.iter()
                .filter(|r| r["details"].get(detail).is_some())
                .max_by_key(|r| r["seq"].as_u64())
        })
        .map(|r| r["details"].clone())
        .unwrap_or_default();
    Ok((status, record))
}

impl Vault {
    fn owner(&self, h: &Host) -> Res<String> {
        let (_, csrf) = session(h, self.password.expose(), self.factor.expose(), &self.step)?;
        Ok(csrf)
    }

    /// The owner saves these settings: the path and the value of each.
    pub fn save(&self, h: &Host, settings: &[(&str, Value)]) -> Res<()> {
        let csrf = self.owner(h)?;
        for (path, value) in settings {
            send(h, "PUT", path, Some(value), &csrf)?;
        }
        Ok(())
    }

    /// Somebody tries to sign in through a directory that cannot answer.
    pub fn nobody_gets_in(&self, h: &Host, name: &str, password: &str) -> Res<()> {
        let login = json!({ "username": name, "password": password });
        let (status, _) = raw(
            h,
            "POST",
            "auth/ldap",
            Some(&login),
            "Accept: application/json",
        )?;
        if status == "200" {
            return Err("a sign-in without the directory".into());
        }
        Ok(())
    }

    /// What the test of a settings page says.
    pub fn test(&self, h: &Host, path: &str, value: &Value) -> Res<(bool, String)> {
        let csrf = self.owner(h)?;
        let answer = call_as(h, &format!("{path}/test"), Some(value), &csrf)?;
        Ok((answer["ok"] == true, text(&answer, "message")?.to_owned()))
    }

    /// The first sign-in of a person of the directory: the owner gives a code, the person sets up the second factor.
    pub fn new_person(&self, h: &Host, name: &str, domain: &str, password: &str) -> Res<Person> {
        let login = json!({ "username": name, "password": password });
        h.c.run(&["rm", "-f", "/vm/cookies"])?;
        call(h, "auth/ldap", Some(&login))?;
        let csrf = self.owner(h)?;
        // The vault knows a person of a domain by the full name.
        let body = json!({ "username": format!("{name}@{domain}") });
        let given = call_as(h, "auth/enrol-codes", Some(&body), &csrf)?;
        h.c.run(&["rm", "-f", "/vm/cookies"])?;
        let first = call(h, "auth/ldap", Some(&login))?;
        let ticket = json!({ "ticket": first["ticket"], "enrol_code": given["code"] });
        let begun = call(h, "auth/totp/enrol", Some(&ticket))?;
        let person = Person {
            login,
            factor: SecretText::new(text(&begun, "secret_base32")?.into()),
            step: Cell::new(0),
        };
        let code = next_code(h, person.factor.expose(), &person.step)?;
        let answer = json!({ "ticket": begun["ticket"], "code": code });
        call(h, "auth/totp", Some(&answer))?;
        Ok(person)
    }

    /// Why the newest refused sign-in was refused, as the audit tells the owner. The sign-in of the owner is newer, and
    /// has no reason.
    pub fn refused_for(&self, h: &Host, action: &str) -> Res<String> {
        self.owner(h)?;
        let (_, record) = newest(h, action, "why")?;
        text(&record, "why").map(str::to_owned)
    }

    /// Waits until the newest record about the ways out of the machine says this.
    pub fn ways_are(&self, h: &Host, wanted: &str) -> Res<()> {
        self.owner(h)?;
        let end = Instant::now() + h.scale(120);
        loop {
            let (status, record) = newest(h, "appliance.firewall.outbound", "detail")?;
            let newest = &record["detail"];
            if *newest == wanted {
                return Ok(());
            }
            if Instant::now() > end {
                return Err(format!(
                    "audit (status {status}): the ways are {newest}, not {wanted:?}"
                )
                .into());
            }
            std::thread::sleep(Duration::from_secs(2));
        }
    }
}
