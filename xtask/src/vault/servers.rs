//! The directory and the log server of the settings, as the owner and a person of the directory use them.
use super::{Vault, call, call_as, next_code, raw, send, session, text};
use crate::Res;
use crate::vm::Host;
use serde_json::{Value, json};
use std::cell::Cell;
use std::time::{Duration, Instant};
use sv_appliance::secret::SecretText;

/// Somebody who signs in with a password and a second factor of the vault.
pub struct Person {
    /// Where the password is known: "auth/ldap" or "auth/local".
    pub(super) way: &'static str,
    pub(super) login: Value,
    pub(super) factor: SecretText,
    pub(super) step: Cell<u64>,
}

impl Person {
    pub fn signs_in(&self, h: &Host) -> Res<()> {
        h.c.run(&["rm", "-f", "/vm/cookies"])?;
        let first = call(h, self.way, Some(&self.login))?;
        let code = next_code(h, self.factor.expose(), &self.step)?;
        let answer = json!({ "ticket": first["ticket"], "code": code });
        let me = call(h, "auth/totp", Some(&answer))?;
        text(&me, "csrf").map(drop)
    }
}

impl Vault {
    pub(super) fn owner(&self, h: &Host) -> Res<String> {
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
            way: "auth/ldap",
            login,
            factor: SecretText::new(text(&begun, "secret_base32")?.into()),
            step: Cell::new(0),
        };
        let code = next_code(h, person.factor.expose(), &person.step)?;
        let answer = json!({ "ticket": begun["ticket"], "code": code });
        call(h, "auth/totp", Some(&answer))?;
        Ok(person)
    }

    /// Waits until the newest record about the ways out of the machine says this.
    pub fn ways_are(&self, h: &Host, wanted: &str) -> Res<()> {
        self.owner(h)?;
        let end = Instant::now() + h.scale(120);
        let path = "audit?action=appliance.firewall.outbound";
        loop {
            let (status, answer) = raw(h, "GET", path, None, "Accept: application/json")?;
            let page: Value = serde_json::from_str(&answer).unwrap_or_default();
            let newest = page["items"]
                .as_array()
                .and_then(|all| all.iter().max_by_key(|r| r["seq"].as_u64()))
                .map(|r| r["details"]["detail"].clone())
                .unwrap_or_default();
            if newest == wanted {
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
