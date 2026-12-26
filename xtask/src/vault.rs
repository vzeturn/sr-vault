//! The real server in the machine: set up over its API as the browser does it, later opened again with the same shares.
//! All values are made up here and die with the machine.
use crate::Res;
use crate::vm::Host;
use serde_json::{Value, json};
use std::cell::Cell;
use std::time::{Duration, Instant};
use sv_appliance::secret::{SecretText, code};
use totp_rs::{Algorithm, Builder};

const SHARES: u8 = 5;
const THRESHOLD: u8 = 3;
const OWNER: &str = "owner";
const SECRET: &str = "test/db";

pub struct Vault {
    shares: Vec<String>,
    /// Role and secret id of the program that may use the secret.
    program: Value,
    value: SecretText,
    /// The sign-in of the owner, to see after a later start that the account is still there.
    password: SecretText,
    factor: SecretText,
    /// Time step of the last code used: the server takes a code once.
    step: Cell<u64>,
}

/// Settings unlike the defaults: a start that lost them shows it.
fn chosen() -> [(&'static str, Value); 2] {
    [
        (
            "settings/session",
            json!({ "idle_minutes": 17, "absolute_hours": 9, "step_up_minutes": 7 }),
        ),
        ("settings/sso", json!({ "auto_sign_in": false })),
    ]
}

fn settings_kept(h: &Host) -> Res<()> {
    for (path, value) in chosen() {
        let got = call(h, path, None)?;
        if got != value {
            return Err(format!("{path} is {got}, not {value} as it was set").into());
        }
    }
    Ok(())
}

/// One call over HTTPS. The cookies stay between the calls: the server collects shares for each browser. An error never shows the body.
fn call(h: &Host, path: &str, body: Option<&Value>) -> Res<Value> {
    call_as(h, path, body, "Accept: application/json")
}

/// `header`: what proves who calls, beside the cookies.
fn call_as(h: &Host, path: &str, body: Option<&Value>, header: &str) -> Res<Value> {
    let method = if body.is_some() { "POST" } else { "GET" };
    send(h, method, path, body, header)
}

fn send(h: &Host, method: &str, path: &str, body: Option<&Value>, header: &str) -> Res<Value> {
    let url = format!("https://127.0.0.1:8050/api/v1/{path}");
    let mut a = vec![
        "curl",
        "-ks",
        "-m",
        "60",
        "-X",
        method,
        "-b",
        "/vm/cookies",
        "-c",
    ];
    a.extend(["/vm/cookies", "-H", header, "-w", "\n%{http_code}"]);
    let text = body.map(ToString::to_string);
    if let Some(t) = &text {
        a.extend(["-H", "Content-Type: application/json", "-d", t]);
    }
    a.push(&url);
    let out = h.c.output(&a).map_err(|_| format!("{path}: no answer"))?;
    let (answer, status) = out.rsplit_once('\n').unwrap_or(("", &out));
    if status != "200" {
        return Err(format!("{path}: status {status}").into());
    }
    Ok(serde_json::from_str(answer)?)
}

/// Waits for the server, which starts after the console.
fn status(h: &Host) -> Res<Value> {
    let end = Instant::now() + h.scale(60);
    loop {
        match call(h, "status", None) {
            Err(e) if Instant::now() > end => return Err(e),
            Err(_) => std::thread::sleep(Duration::from_secs(1)),
            done => return done,
        }
    }
}

fn give(h: &Host, path: &str, shares: &[String]) -> Res<Value> {
    h.c.run(&["rm", "-f", "/vm/cookies"])?;
    let mut last = Value::Null;
    for s in shares {
        last = call(h, path, Some(&json!({ "share": s })))?;
    }
    Ok(last)
}

fn text<'a>(v: &'a Value, name: &str) -> Res<&'a str> {
    v[name]
        .as_str()
        .ok_or_else(|| format!("the answer has no {name}").into())
}

/// The code that the app on the phone shows now. The time is the one of the container, like the clock of the machine.
fn code_now(h: &Host, secret_base32: &str) -> Res<String> {
    let now: u64 = h.c.output(&["date", "+%s"])?.trim().parse()?;
    let bad = "the server gave a second factor that cannot be used";
    let secret = totp_rs::Secret::try_from_base32(secret_base32).map_err(|_| bad)?;
    let totp = Builder::new()
        .with_algorithm(Algorithm::SHA1)
        .with_digits(6)
        .with_step_duration(30)
        .with_secret(secret.as_bytes().to_vec())
        .with_account_name(OWNER)
        .build()
        .map_err(|_| bad)?;
    Ok(totp.generate(now).to_string())
}

/// A code of a later time step than the last one used.
fn next_code(h: &Host, secret_base32: &str, used: &Cell<u64>) -> Res<String> {
    loop {
        let step = h.c.output(&["date", "+%s"])?.trim().parse::<u64>()? / 30;
        if step > used.get() {
            used.set(step);
            return code_now(h, secret_base32);
        }
        std::thread::sleep(Duration::from_secs(1));
    }
}

fn wanted(v: &Value, name: &str, value: bool) -> Res<()> {
    if v[name] == value {
        return Ok(());
    }
    Err(format!("the server says {name} = {}, not {value}", v[name]).into())
}

/// The owner signs in with the password, enrols the second factor with the setup code, keeps a secret, looks at it and makes a
/// program that may use it, then changes settings. Gives the credentials of the program and the second factor.
fn keep(
    h: &Host,
    password: &str,
    setup_code: &str,
    value: &str,
    step: &Cell<u64>,
) -> Res<(Value, SecretText)> {
    h.c.run(&["rm", "-f", "/vm/cookies"])?;
    let first = call(
        h,
        "auth/local",
        Some(&json!({ "username": OWNER, "password": password })),
    )?;
    let ticket = json!({ "ticket": first["ticket"], "enrol_code": setup_code });
    let begun = call(h, "auth/totp/enrol", Some(&ticket))?;
    let factor = SecretText::new(text(&begun, "secret_base32")?.into());
    let code = next_code(h, factor.expose(), step)?;
    let answer = json!({ "ticket": begun["ticket"], "code": code });
    let me = call(h, "auth/totp", Some(&answer))?;
    if me["roles"] != json!(["owner"]) {
        return Err("the person of the setup is not the owner".into());
    }
    let csrf = format!("X-CSRF-Token: {}", text(&me, "csrf")?);
    let post = |path: &str, body: &Value| call_as(h, path, Some(body), &csrf);
    let grant = |kind: &str, subject: &Value, rights: &[&str]| {
        let body = json!({ "subject_kind": kind, "subject": subject, "subject_display": "", "folder": "test",
            "capabilities": rights, "system_role": null, "expires_at": null });
        post("grants", &body)
    };
    grant("user", &me["id"], &["list", "reveal", "write"])?;
    let made = post(
        "secrets",
        &json!({ "name": SECRET, "kind": "login", "sensitivity": "normal", "description": "", "tags": {},
            "expires_at": null, "require_reason": false, "require_approval": false,
            "values": { "username": "app", "password": value } }),
    )?;
    let path = format!("secrets/{}/reveal", text(&made, "id")?);
    let shown = post(
        &path,
        &json!({ "fields": [], "reason": null, "version": null }),
    )?;
    if shown["values"]["password"] != value {
        return Err("the owner sees another value than the one that was kept".into());
    }
    let made = post(
        "machines",
        &json!({ "name": "app", "allowed_cidrs": ["10.0.2.0/24"], "cert_fingerprints": [], "token_ttl_secs": 600,
            "enabled": true }),
    )?;
    grant("machine", &made["machine"]["id"], &["use"])?;
    for (path, chosen) in chosen() {
        send(h, "PUT", path, Some(&chosen), &csrf)?;
    }
    settings_kept(h)?;
    let c = &made["credentials"];
    // The program has no cookies.
    h.c.run(&["rm", "-f", "/vm/cookies"])?;
    let program = json!({ "role_id": c["role_id"], "secret_id": c["secret_id"] });
    Ok((program, factor))
}

impl Vault {
    /// `setup_code`: the setup code from the console.
    pub fn set_up(h: &Host, setup_code: &str) -> Res<Self> {
        wanted(&status(h)?, "initialised", false)?;
        let password = code(4)?;
        let mut input = json!({
            "setup_code": "AAAAA-AAAAA-AAAAA-AAAAA", "shares": SHARES, "threshold": THRESHOLD, "auto_unseal": false,
            "owner_username": OWNER, "owner_password": password.expose(),
        });
        if call(h, "init", Some(&input)).is_ok() {
            return Err("the server took a wrong setup code".into());
        }
        input["setup_code"] = setup_code.into();
        let answer = call(h, "init", Some(&input))?;
        let shares: Vec<String> = serde_json::from_value(answer["shares"].clone())?;
        if shares.len() != usize::from(SHARES) {
            return Err("wrong number of shares".into());
        }
        let last = give(h, "init/confirm", &shares[..usize::from(THRESHOLD)])?;
        wanted(&last, "done", true)?;
        wanted(&status(h)?, "sealed", false)?;
        let value = code(4)?;
        let step = Cell::new(0);
        let (program, factor) = keep(h, password.expose(), setup_code, value.expose(), &step)?;
        let vault = Self {
            shares,
            program,
            value,
            password,
            factor,
            step,
        };
        vault.read(h)?;
        Ok(vault)
    }

    /// The program signs in and reads its secret, as every application does.
    fn read(&self, h: &Host) -> Res<()> {
        let mut wrong = self.program.clone();
        wrong["secret_id"] = "wrong".into();
        if call(h, "auth/machine", Some(&wrong)).is_ok() {
            return Err("the server took a wrong secret id".into());
        }
        let path = format!("app/secrets/{SECRET}");
        if call(h, &path, None).is_ok() {
            return Err("the secret was given without a token".into());
        }
        let token = call(h, "auth/machine", Some(&self.program))?;
        let header = format!("Authorization: Bearer {}", text(&token, "token")?);
        let answer = call_as(h, &path, None, &header)?;
        if answer["values"]["password"] != self.value.expose() {
            return Err("the program got another value than the one that was kept".into());
        }
        Ok(())
    }

    /// Password and second factor still open a session of the owner, who finds the settings as they were.
    fn owner_again(&self, h: &Host) -> Res<()> {
        let me = self.sign_in(h)?;
        if me["roles"] != json!(["owner"]) {
            return Err("the account of the owner is not the one of before".into());
        }
        settings_kept(h)
    }

    /// The owner with password and second factor. The session stays in the cookies.
    fn sign_in(&self, h: &Host) -> Res<Value> {
        h.c.run(&["rm", "-f", "/vm/cookies"])?;
        let login = json!({ "username": OWNER, "password": self.password.expose() });
        let first = call(h, "auth/local", Some(&login))?;
        let code = next_code(h, self.factor.expose(), &self.step)?;
        let answer = json!({ "ticket": first["ticket"], "code": code });
        call(h, "auth/totp", Some(&answer))
    }

    /// Closes the open vault as the owner. `give` puts one share in at the console; enough of them open it again.
    pub fn open_at_console(&self, h: &Host, give: &mut dyn FnMut(&str) -> Res<()>) -> Res<()> {
        let me = self.sign_in(h)?;
        let csrf = format!("X-CSRF-Token: {}", text(&me, "csrf")?);
        send(h, "POST", "seal", None, &csrf)?;
        wanted(&status(h)?, "sealed", true)?;
        for share in &self.shares[..usize::from(THRESHOLD)] {
            give(share)?;
        }
        wanted(&status(h)?, "sealed", false)?;
        self.read(h)
    }

    /// After a start the same vault is there and closed; too few shares leave it closed, enough open it, and the secret, the
    /// account of the owner and the settings are as before.
    pub fn unseal(&self, h: &Host) -> Res<()> {
        let before = status(h)?;
        wanted(&before, "initialised", true)?;
        wanted(&before, "sealed", true)?;
        let shares = &self.shares[self.shares.len() - usize::from(THRESHOLD)..];
        give(h, "unseal", &shares[1..])?;
        wanted(&status(h)?, "sealed", true)?;
        give(h, "unseal", shares)?;
        wanted(&status(h)?, "sealed", false)?;
        self.read(h)?;
        self.owner_again(h)
    }
}
