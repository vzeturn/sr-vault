//! The real server in the machine: set up over its API as the browser does it, later opened again with the same shares.
//! All values are made up here and die with the machine.
use crate::Res;
use crate::vm::Host;
use serde_json::{Value, json};
use std::time::{Duration, Instant};
use sv_appliance::secret::code;

const SHARES: u8 = 5;
const THRESHOLD: u8 = 3;

pub struct Vault {
    shares: Vec<String>,
}

/// One call over HTTPS. The cookies stay between the calls: the server collects shares for each browser. An error never shows the body.
fn call(h: &Host, path: &str, body: Option<&Value>) -> Res<Value> {
    let url = format!("https://127.0.0.1:8050/api/v1/{path}");
    let mut a = vec!["curl", "-ks", "-m", "60", "-b", "/vm/cookies", "-c"];
    a.extend(["/vm/cookies", "-w", "\n%{http_code}"]);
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

fn wanted(v: &Value, name: &str, value: bool) -> Res<()> {
    if v[name] == value {
        return Ok(());
    }
    Err(format!("the server says {name} = {}, not {value}", v[name]).into())
}

impl Vault {
    /// `setup_code`: the setup code from the console.
    pub fn set_up(h: &Host, setup_code: &str) -> Res<Self> {
        wanted(&status(h)?, "initialised", false)?;
        let mut input = json!({
            "setup_code": "AAAAA-AAAAA-AAAAA-AAAAA", "shares": SHARES, "threshold": THRESHOLD, "auto_unseal": false,
            "owner_username": "owner", "owner_password": code(4)?.expose(),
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
        Ok(Self { shares })
    }

    /// After a start the same vault is there and closed; too few shares leave it closed, enough open it.
    pub fn unseal(&self, h: &Host) -> Res<()> {
        let before = status(h)?;
        wanted(&before, "initialised", true)?;
        wanted(&before, "sealed", true)?;
        let shares = &self.shares[self.shares.len() - usize::from(THRESHOLD)..];
        give(h, "unseal", &shares[1..])?;
        wanted(&status(h)?, "sealed", true)?;
        give(h, "unseal", shares)?;
        wanted(&status(h)?, "sealed", false)
    }
}
