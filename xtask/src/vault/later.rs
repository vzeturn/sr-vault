//! What the later groups ask of the server: a vault of an earlier version, set up as far as the group needs it.
use super::{
    OWNER, THRESHOLD, Vault, call, call_as, code_now, enrol, give, keep, phone_time, raw, session,
    status, text, wanted,
};
use crate::Res;
use crate::vm::Host;
use serde_json::{Value, json};
use std::cell::Cell;
use std::time::{Duration, Instant};
use sv_appliance::secret::{SecretText, code};

/// Six digits that are not the ones of the phone.
fn other_code(right: &str) -> String {
    let mut digits = right.chars();
    let first = digits
        .next()
        .and_then(|c| c.to_digit(10))
        .and_then(|d| char::from_digit((d + 5) % 10, 10));
    first.into_iter().chain(digits).collect()
}

/// The seconds that the server names when six right digits fit another time than its own. `None` for any other answer.
pub(super) fn seconds_named(answer: &str) -> Option<i64> {
    let v: Value = serde_json::from_str(answer).ok()?;
    if v["code"] != "clock_differs" {
        return None;
    }
    let (_, rest) = v["message"].as_str()?.split_once("fit a time ")?;
    rest.split_once(" seconds")?.0.parse().ok()
}

/// What `setup/clock` takes: the time of the phone, in milliseconds.
fn clock_of_the_phone(h: &Host, setup_code: &str) -> Res<Value> {
    Ok(json!({ "setup_code": setup_code, "time": phone_time(h)? * 1000 }))
}

/// The call that the setup code would open, after the finish.
fn refused_as_finished(h: &Host, path: &str, body: &Value) -> Res<()> {
    let (status, answer) = raw(h, "POST", path, Some(body), "Accept: application/json")?;
    if status == "409" && answer.contains("The setup is finished.") {
        return Ok(());
    }
    Err(format!("{path} after the finish: status {status}, not refused as finished").into())
}

impl Vault {
    /// The stuck installation: the owner was made, the second factor was begun and its code never came right, so nobody
    /// has ever signed in.
    pub fn stuck(h: &Host, setup_code: &str) -> Res<Self> {
        let vault = Self::made(h, setup_code)?;
        h.c.run(&["rm", "-f", "/vm/cookies"])?;
        let login = json!({ "username": OWNER, "password": vault.password.expose() });
        let first = call(h, "auth/local", Some(&login))?;
        let ticket = json!({ "ticket": first["ticket"], "enrol_code": setup_code });
        let begun = call(h, "auth/totp/enrol", Some(&ticket))?;
        let right = code_now(h, text(&begun, "secret_base32")?)?;
        let answer = json!({ "ticket": begun["ticket"], "code": other_code(&right) });
        let (status, _) = raw(
            h,
            "POST",
            "auth/totp",
            Some(&answer),
            "Accept: application/json",
        )?;
        if status != "401" {
            return Err(format!("a wrong first code: status {status}, not 401").into());
        }
        Ok(vault)
    }

    /// The same vault for a second copy of the machine.
    pub fn copy(&self) -> Self {
        Self {
            shares: self.shares.clone(),
            program: self.program.clone(),
            value: SecretText::new(self.value.expose().into()),
            password: SecretText::new(self.password.expose().into()),
            factor: SecretText::new(self.factor.expose().into()),
            step: Cell::new(self.step.get()),
        }
    }

    /// After the upgrade: the shares of before open it, and the setup is open again.
    pub fn opens_for_setup(&self, h: &Host) -> Res<()> {
        wanted(&status(h)?, "sealed", true)?;
        give(h, "unseal", &self.shares[..usize::from(THRESHOLD)])?;
        let open = status(h)?;
        wanted(&open, "sealed", false)?;
        wanted(&open, "setup_open", true)
    }

    /// A vault in use, made by the calls that 0.1.0-rc.2 takes: an owner who has signed in, a secret, a program, settings.
    pub fn in_use(h: &Host, setup_code: &str) -> Res<Self> {
        let mut vault = Self::made(h, setup_code)?;
        vault.factor = enrol(h, vault.password.expose(), setup_code, &vault.step)?;
        let (me, csrf) = session(
            h,
            vault.password.expose(),
            vault.factor.expose(),
            &vault.step,
        )?;
        vault.program = keep(h, &me, &csrf, vault.value.expose())?;
        vault.read(h)?;
        Ok(vault)
    }

    /// A password that the owner types for the first time.
    pub fn new_password() -> Res<SecretText> {
        Ok(code(4)?)
    }

    /// The key shares, to type at the console.
    pub fn shares(&self) -> &[String] {
        &self.shares
    }

    /// Signs the owner in and keeps the cookies of that session aside.
    pub fn keep_session(&self, h: &Host) -> Res<()> {
        session(h, self.password.expose(), self.factor.expose(), &self.step)?;
        h.c.run(&["cp", "/vm/cookies", "/vm/cookies.old"])?;
        self.kept_session_answers(h, "200")
    }

    /// What the session that was kept aside gets now.
    fn kept_session_answers(&self, h: &Host, wanted: &str) -> Res<()> {
        h.c.run(&["cp", "/vm/cookies.old", "/vm/cookies"])?;
        let (status, _) = raw(h, "GET", "secrets", None, "Accept: application/json")?;
        if status != wanted {
            return Err(format!("the old session: status {status}, not {wanted}").into());
        }
        Ok(())
    }

    /// The first code of the phone is right and the server, `ahead` seconds ahead of the phone, says by how much.
    pub fn clock_is_named(&self, h: &Host, setup_code: &str, ahead: i64) -> Res<()> {
        h.c.run(&["rm", "-f", "/vm/cookies"])?;
        let login = json!({ "username": OWNER, "password": self.password.expose() });
        let first = call(h, "auth/local", Some(&login))?;
        let ticket = json!({ "ticket": first["ticket"], "enrol_code": setup_code });
        let begun = call(h, "auth/totp/enrol", Some(&ticket))?;
        let right = code_now(h, text(&begun, "secret_base32")?)?;
        let answer = json!({ "ticket": begun["ticket"], "code": right });
        let header = "Accept: application/json";
        let (status, refusal) = raw(h, "POST", "auth/totp", Some(&answer), header)?;
        match seconds_named(&refusal) {
            Some(seconds) if status == "409" && (seconds + ahead).abs() <= 120 => Ok(()),
            named => Err(format!(
                "a clock {ahead} seconds ahead: status {status}, the server names {named:?}"
            )
            .into()),
        }
    }

    /// The setup code, and only the right one, sets the clock of the machine to the time of the phone.
    pub fn set_the_clock(h: &Host, setup_code: &str) -> Res<()> {
        let wrong = clock_of_the_phone(h, "AAAAA-AAAAA-AAAAA-AAAAA")?;
        if call(h, "setup/clock", Some(&wrong)).is_ok() {
            return Err("the server set the clock with a wrong setup code".into());
        }
        call(h, "setup/clock", Some(&clock_of_the_phone(h, setup_code)?))?;
        Ok(())
    }

    /// Waits until the server of a machine that restarts answers again, closed.
    pub fn restarted(h: &Host) -> Res<()> {
        let end = Instant::now() + h.scale(300);
        while !call(h, "status", None).is_ok_and(|s| s["sealed"] == true) {
            if Instant::now() > end {
                return Err("the machine did not come back from its restart".into());
            }
            std::thread::sleep(Duration::from_secs(1));
        }
        Ok(())
    }

    /// The shares open the vault, and nothing else is asked of it.
    pub fn open_only(&self, h: &Host) -> Res<()> {
        give(h, "unseal", &self.shares[..usize::from(THRESHOLD)])?;
        wanted(&status(h)?, "sealed", false)
    }

    pub fn clock_cannot_be_set_after_finish(&self, h: &Host, setup_code: &str) -> Res<()> {
        refused_as_finished(h, "setup/clock", &clock_of_the_phone(h, setup_code)?)
    }

    /// The right password and the right code of the phone, and no entry: the server has another time.
    pub fn phone_refused(&self, h: &Host) -> Res<()> {
        h.c.run(&["rm", "-f", "/vm/cookies"])?;
        let login = json!({ "username": OWNER, "password": self.password.expose() });
        let first = call(h, "auth/local", Some(&login))?;
        let code = code_now(h, self.factor.expose())?;
        let answer = json!({ "ticket": first["ticket"], "code": code });
        let header = "Accept: application/json";
        let (status, _) = raw(h, "POST", "auth/totp", Some(&answer), header)?;
        if status != "401" {
            return Err(format!("a code on a wrong clock: status {status}, not 401").into());
        }
        Ok(())
    }

    /// The time server has been asked; the clock takes a moment to follow. A person tries again now and then, and gets
    /// in soon after: what was refused on the wrong clock keeps nobody out for the hours that the clock went back.
    pub fn signs_in_once_the_clock_is_right(&self, h: &Host) -> Res<()> {
        let end = Instant::now() + h.scale(180);
        loop {
            match session(h, self.password.expose(), self.factor.expose(), &self.step) {
                Ok(_) => return Ok(()),
                Err(e) if Instant::now() > end => return Err(e),
                Err(_) => std::thread::sleep(Duration::from_secs(5)),
            }
        }
    }

    /// The owner lets the server test a log server. What is behind the address does not matter here, so the answer that
    /// it does not work is fine.
    pub fn test_log_server(&self, h: &Host, host: &str, port: u16) -> Res<()> {
        let (_, csrf) = session(h, self.password.expose(), self.factor.expose(), &self.step)?;
        // Any certificate will do. The one of the server itself is at hand.
        let (status, ca) = raw(h, "GET", "tls/ca", None, "Accept: */*")?;
        if status != "200" {
            return Err(format!("the certificate of the CA: status {status}").into());
        }
        let log = json!({ "enabled": true, "host": host, "port": port, "ca_pem": ca });
        let answer = call_as(h, "settings/syslog/test", Some(&log), &csrf)?;
        wanted(&answer, "ok", false)
    }

    /// Nothing has changed for the owner: the session, the password and the second factor still work.
    pub fn owner_unchanged(&self, h: &Host) -> Res<()> {
        self.kept_session_answers(h, "200")?;
        self.owner_again(h)
    }

    /// The session and the password of before open nothing.
    pub fn owner_has_ended(&self, h: &Host) -> Res<()> {
        self.kept_session_answers(h, "401")?;
        h.c.run(&["rm", "-f", "/vm/cookies"])?;
        let login = json!({ "username": OWNER, "password": self.password.expose() });
        let (status, _) = raw(
            h,
            "POST",
            "auth/local",
            Some(&login),
            "Accept: application/json",
        )?;
        if status != "401" {
            return Err(format!("the old password: status {status}, not 401").into());
        }
        Ok(())
    }

    /// The new password and the code shown at the console: the second factor of before is gone, a new one is set up.
    pub fn take_over(&mut self, h: &Host, password: SecretText, enrolment_code: &str) -> Res<()> {
        h.c.run(&["rm", "-f", "/vm/cookies"])?;
        let login = json!({ "username": OWNER, "password": password.expose() });
        let first = call(h, "auth/local", Some(&login))?;
        wanted(&first, "enrolled", false)?;
        let old = code_now(h, self.factor.expose())?;
        let answer = json!({ "ticket": first["ticket"], "code": old });
        let (status, _) = raw(
            h,
            "POST",
            "auth/totp",
            Some(&answer),
            "Accept: application/json",
        )?;
        if status == "200" {
            return Err("the old second factor still signs in".into());
        }
        self.factor = enrol(h, password.expose(), enrolment_code, &self.step)?;
        self.password = password;
        Ok(())
    }

    /// Secret, program, settings and the account of the owner are as they were.
    pub fn all_kept(&self, h: &Host) -> Res<()> {
        self.read(h)?;
        self.owner_again(h)
    }

    /// No setup is open and the setup code opens nothing.
    pub fn stays_strict(&self, h: &Host, setup_code: &str) -> Res<()> {
        wanted(&status(h)?, "setup_open", false)?;
        wanted(&call(h, "setup/progress", None)?, "open", false)?;
        let owner = json!({ "setup_code": setup_code, "owner_username": OWNER, "owner_password": self.password.expose() });
        refused_as_finished(h, "setup/owner", &owner)
    }
}

#[cfg(test)]
mod tests {
    use super::{other_code, seconds_named};

    #[test]
    fn a_wrong_code_has_six_digits_and_is_never_the_right_one() {
        assert_eq!(other_code("012345"), "512345");
        assert_eq!(other_code("912345"), "412345");
    }

    #[test]
    fn the_difference_of_the_clock_is_read_with_its_sign_and_from_no_other_answer() {
        let answer = |code: &str, seconds: &str| {
            format!(
                r#"{{"code":"{code}","message":"The six digits fit a time {seconds} seconds from the clock of the server.","request_id":"r"}}"#
            )
        };
        assert_eq!(
            seconds_named(&answer("clock_differs", "-25200")),
            Some(-25200)
        );
        assert_eq!(
            seconds_named(&answer("clock_differs", "+25230")),
            Some(25230)
        );
        assert_eq!(seconds_named(&answer("bad_code", "-25200")), None);
        assert_eq!(seconds_named(&answer("clock_differs", "many")), None);
        assert_eq!(
            super::super::refusal(&answer("clock_differs", "-25200")),
            " (clock_differs, -25200 seconds)"
        );
        assert_eq!(
            super::super::refusal(r#"{"code":"conflict","message":"SECRET"}"#),
            " (conflict)"
        );
        assert_eq!(super::super::refusal("SECRET"), " (no name)");
        assert_eq!(
            seconds_named(r#"{"code":"clock_differs","message":"Wrong."}"#),
            None
        );
        assert_eq!(seconds_named(""), None);
    }
}
