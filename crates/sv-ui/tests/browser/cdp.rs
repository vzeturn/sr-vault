//! A Chromium and the DevTools protocol over two pipes: as much of it as these tests need, without a crate for it.
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{Receiver, channel};
use std::time::Duration;

pub type Out<T = ()> = Result<T, String>;

pub fn text<E: std::fmt::Display>(what: &str) -> impl Fn(E) -> String + '_ {
    move |e| format!("{what}: {e}")
}

/// What an address outside of the vault answers. Everything else outside is refused and reported.
pub struct Reply {
    pub start: String,
    /// 0: nobody answers at all.
    pub status: u16,
    pub kind: &'static str,
    pub body: String,
}

/// A request of the page to an address outside of the vault.
pub struct Call {
    pub method: String,
    pub url: String,
    pub body: String,
    pub headers: Value,
}

pub struct Browser {
    child: Child,
    to: ChildStdin,
    from: Receiver<Value>,
    last: u64,
    home: PathBuf,
    pub replies: Vec<Reply>,
    pub calls: Vec<Call>,
    /// Errors and warnings of the page, refused addresses, dialogs of the browser.
    pub noise: Vec<String>,
}

impl Browser {
    /// The program reads commands from descriptor 3 and writes answers to 4, so a shell puts the pipes there.
    pub fn start(program: &Path, home: PathBuf) -> Out<Self> {
        std::fs::create_dir_all(&home).map_err(text("profile"))?;
        let more = std::env::var("SV_BROWSER_ARGS").unwrap_or_default();
        let mut child = Command::new("sh")
            .arg("-c")
            .arg(r#"exec "$0" "$@" 3<&0 4>&1 </dev/null >/dev/null 2>&1"#)
            .arg(program)
            .args([
                "--headless",
                "--remote-debugging-pipe",
                "--no-first-run",
                "--no-default-browser-check",
                "--disable-background-networking",
                "--disable-component-update",
                "--disable-extensions",
                "--disable-sync",
                "--disable-gpu",
                "--force-color-profile=srgb",
                "--hide-scrollbars",
                "--password-store=basic",
                "--use-mock-keychain",
            ])
            .arg(format!("--user-data-dir={}", home.display()))
            .args(more.split_whitespace())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .map_err(text("browser"))?;
        let (to, answers) = (child.stdin.take(), child.stdout.take());
        let (Some(to), Some(answers)) = (to, answers) else {
            return Err("the browser has no pipes".into());
        };
        let (tell, from) = channel();
        std::thread::spawn(move || {
            for message in BufReader::new(answers).split(0) {
                let Some(v) = message.ok().and_then(|m| serde_json::from_slice(&m).ok()) else {
                    return;
                };
                if tell.send(v).is_err() {
                    return;
                }
            }
        });
        Ok(Self {
            child,
            to,
            from,
            last: 0,
            home,
            replies: vec![],
            calls: vec![],
            noise: vec![],
        })
    }

    fn send(&mut self, session: &str, method: &str, params: Value) -> Out<u64> {
        self.last += 1;
        let mut message = json!({"id": self.last, "method": method, "params": params});
        if !session.is_empty() {
            message["sessionId"] = session.into();
        }
        let mut bytes = message.to_string().into_bytes();
        bytes.push(0);
        self.to
            .write_all(&bytes)
            .and_then(|()| self.to.flush())
            .map_err(text(method))?;
        Ok(self.last)
    }

    /// An empty session means the browser itself.
    pub fn call(&mut self, session: &str, method: &str, params: Value) -> Out<Value> {
        let id = self.send(session, method, params)?;
        loop {
            let mut v = self
                .from
                .recv_timeout(Duration::from_secs(40))
                .map_err(text(method))?;
            if v["id"] == id {
                return match v.get("error") {
                    Some(e) => Err(format!("{method}: {}", e["message"])),
                    None => Ok(v["result"].take()),
                };
            }
            self.event(&v)?;
        }
    }

    fn event(&mut self, v: &Value) -> Out {
        let p = &v["params"];
        let session = v["sessionId"].as_str().unwrap_or_default();
        let line = |v: &Value| v.as_str().unwrap_or_default().to_owned();
        match v["method"].as_str().unwrap_or_default() {
            "Fetch.requestPaused" => self.outside(session, p)?,
            "Runtime.consoleAPICalled" => {
                let kind = line(&p["type"]);
                if ["error", "warning", "assert"].contains(&kind.as_str()) {
                    self.noise.push(format!("console {kind}: {}", p["args"]));
                }
            }
            "Runtime.exceptionThrown" => {
                self.noise
                    .push(format!("exception: {}", p["exceptionDetails"]));
            }
            "Log.entryAdded" => {
                let e = &p["entry"];
                if e["level"] == "error" || e["level"] == "warning" {
                    self.noise
                        .push(format!("log: {} {}", line(&e["text"]), line(&e["url"])));
                }
            }
            "Page.javascriptDialogOpening" => {
                self.noise
                    .push(format!("browser dialog: {}", line(&p["message"])));
                let no = json!({"accept": false});
                self.send(session, "Page.handleJavaScriptDialog", no)?;
            }
            "Inspector.targetCrashed" => return Err("the page crashed".into()),
            _ => {}
        }
        Ok(())
    }

    fn outside(&mut self, session: &str, p: &Value) -> Out {
        let get = |k: &str| p["request"][k].as_str().unwrap_or_default().to_owned();
        let (url, method) = (get("url"), get("method"));
        self.calls.push(Call {
            method: method.clone(),
            url: url.clone(),
            body: get("postData"),
            headers: p["request"]["headers"].clone(),
        });
        let id = &p["requestId"];
        match self.replies.iter().rfind(|r| url.starts_with(&r.start)) {
            Some(r) if r.status > 0 => {
                let answer = json!({
                    "requestId": id,
                    "responseCode": r.status,
                    "responseHeaders": [
                        {"name": "Content-Type", "value": r.kind},
                        {"name": "Access-Control-Allow-Origin", "value": "*"},
                    ],
                    "body": to_base64(r.body.as_bytes()),
                });
                self.send(session, "Fetch.fulfillRequest", answer)?;
            }
            known => {
                if known.is_none() {
                    self.noise.push(format!("outside: {method} {url}"));
                }
                let no = json!({"requestId": id, "errorReason": "ConnectionRefused"});
                self.send(session, "Fetch.failRequest", no)?;
            }
        }
        Ok(())
    }
}

impl Drop for Browser {
    fn drop(&mut self) {
        // Best effort: a browser that is gone already is what we want.
        let _ = self.send("", "Browser.close", json!({}));
        for _ in 0..40 {
            if matches!(self.child.try_wait(), Ok(Some(_))) {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.home);
    }
}

const LETTERS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub fn to_base64(bytes: &[u8]) -> String {
    let mut out = String::new();
    for c in bytes.chunks(3) {
        let n = c
            .iter()
            .chain([0, 0].iter())
            .take(3)
            .fold(0usize, |n, b| n << 8 | usize::from(*b));
        for i in 0..4 {
            out.push(if i <= c.len() {
                char::from(LETTERS[n >> (18 - 6 * i) & 63])
            } else {
                '='
            });
        }
    }
    out
}

pub fn from_base64(text: &str) -> Out<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len() / 4 * 3);
    let (mut n, mut bits) = (0usize, 0);
    for b in text.bytes().filter(|b| *b != b'=') {
        let v = LETTERS
            .iter()
            .position(|l| *l == b)
            .ok_or("this is no base64")?;
        n = (n << 6 | v) & 0xffff;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((n >> bits & 0xff) as u8);
        }
    }
    Ok(out)
}

#[test]
fn base64_there_and_back() -> Out {
    for (plain, coded) in [("", ""), ("a", "YQ=="), ("ab", "YWI="), ("abc", "YWJj")] {
        assert_eq!(to_base64(plain.as_bytes()), coded);
        assert_eq!(from_base64(coded)?, plain.as_bytes());
    }
    assert!(from_base64("?").is_err());
    Ok(())
}
