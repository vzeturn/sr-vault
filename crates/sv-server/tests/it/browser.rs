//! The built UI in a real browser against the real program: its own process, its configuration file, real clock, limits of an
//! installation. Run by hand, see docs/tests/sv-server.md, "Browser". The browser is driven over a pipe, so no driver
//! program and no open port is needed.
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};
use std::io::{BufRead as _, BufReader, Write as _};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{Receiver, RecvTimeoutError, channel};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const BROWSER: &str = "SV_TEST_BROWSER";
/// A folder for one picture of each page. Without it none are made.
const PICTURES: &str = "SV_TEST_PICTURES";
const PASSWORD: &str = "made-up horse battery 41";
const SECRET: &str = "demo/billing-db";
const VALUE: &str = "made-up <b>value</b> & \"42\" \u{1ebf}";
/// Long, because the password hash is slow in a build without optimisation.
const PATIENCE: Duration = Duration::from_secs(90);

struct Vaultd {
    child: Child,
    config: PathBuf,
    data: PathBuf,
    base: String,
}
impl Vaultd {
    fn new(dir: &Path) -> Self {
        let free = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = free.local_addr().unwrap().port();
        drop(free);
        let (config, data) = (dir.join("sr-vaultd.toml"), dir.join("data"));
        let text = format!(
            "listen = \"127.0.0.1:{port}\"\nlisten_client_cert = \"127.0.0.1:0\"\ndata_dir = {:?}\n\
             temp_dir = {:?}\ntemp_on_data_disk = true\ntls_names = [\"localhost\"]\nmemory_lock = false\n",
            data.display().to_string(),
            dir.join("temp").display().to_string()
        );
        std::fs::write(&config, text).unwrap();
        let base = format!("https://localhost:{port}/");
        Self {
            child: Self::run(&config, port),
            config,
            data,
            base,
        }
    }
    fn run(config: &Path, port: u16) -> Child {
        let mut child = Command::new(env!("CARGO_BIN_EXE_sr-vaultd"))
            .arg("--config")
            .arg(config)
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let start = Instant::now();
        while std::net::TcpStream::connect(("127.0.0.1", port)).is_err() {
            assert!(child.try_wait().unwrap().is_none(), "the server ended");
            assert!(start.elapsed() < PATIENCE, "the server does not listen");
            std::thread::sleep(Duration::from_millis(100));
        }
        child
    }
    fn restart(&mut self) {
        self.stop();
        let port = self.base.trim_end_matches('/').rsplit(':').next().unwrap();
        self.child = Self::run(&self.config, port.parse().unwrap());
    }
    /// As the service manager does it.
    fn stop(&mut self) {
        let id = self.child.id().to_string();
        let asked = Command::new("kill").args(["-TERM", &id]).status().unwrap();
        assert!(asked.success());
        let start = Instant::now();
        while self.child.try_wait().unwrap().is_none() {
            assert!(start.elapsed() < PATIENCE, "the server does not stop");
            std::thread::sleep(Duration::from_millis(100));
        }
    }
    /// The server ends by itself after a restore; the service manager starts it again.
    fn comes_back(&mut self) {
        let start = Instant::now();
        while self.child.try_wait().unwrap().is_none() {
            assert!(start.elapsed() < PATIENCE, "the server does not end");
            std::thread::sleep(Duration::from_millis(100));
        }
        let port = self.base.trim_end_matches('/').rsplit(':').next().unwrap();
        self.child = Self::run(&self.config, port.parse().unwrap());
    }
    /// What the browser is told to accept: the key of this certificate and no other.
    fn key_hash(&self) -> String {
        let pem = std::fs::read(self.data.join("tls/server.pem")).unwrap();
        let (_, pem) = x509_parser::pem::parse_x509_pem(&pem).unwrap();
        let cert = pem.parse_x509().unwrap();
        let hash = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, cert.public_key().raw);
        STANDARD.encode(hash.as_ref())
    }
}
impl Drop for Vaultd {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct Browser {
    child: Child,
    to: ChildStdin,
    from: Receiver<Value>,
    session: String,
    last: u64,
    base: String,
    pictures: Option<PathBuf>,
    /// Requests to another host than the server, errors of the page and broken rules of the content policy.
    bad: Vec<String>,
    /// Status and path of every answer that is an error.
    errors: Vec<(u64, String)>,
}
impl Browser {
    fn start(dir: &Path, server: &Vaultd) -> Self {
        let program = std::env::var(BROWSER).expect("SV_TEST_BROWSER names a Chromium");
        // The browser reads its orders from file 3 and answers on file 4.
        let mut child = Command::new("sh")
            .args([
                "-c",
                "exec \"$0\" \"$@\" 3<&0 4>&1 </dev/null >/dev/null 2>&1",
            ])
            .arg(program)
            .args(["--headless", "--remote-debugging-pipe", "--no-first-run"])
            .args(["--disable-background-networking", "--window-size=1280,900"])
            // Without these a Chromium on macOS waits for the key chain of the person before it loads a page.
            .args(["--use-mock-keychain", "--password-store=basic"])
            .arg(format!("--user-data-dir={}", dir.join("browser").display()))
            .arg(format!(
                "--ignore-certificate-errors-spki-list={}",
                server.key_hash()
            ))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let (to, out) = (child.stdin.take().unwrap(), child.stdout.take().unwrap());
        let (tell, from) = channel();
        std::thread::spawn(move || {
            let mut out = BufReader::new(out);
            let mut one = Vec::new();
            while out.read_until(0, &mut one).is_ok_and(|n| n > 0) {
                one.pop();
                let Ok(message) = serde_json::from_slice(&one) else {
                    break;
                };
                if tell.send(message).is_err() {
                    break;
                }
                one.clear();
            }
        });
        let mut b = Self {
            child,
            to,
            from,
            session: String::new(),
            last: 0,
            base: server.base.clone(),
            pictures: std::env::var_os(PICTURES).map(PathBuf::from),
            bad: Vec::new(),
            errors: Vec::new(),
        };
        let page = b.order("Target.createTarget", json!({ "url": "about:blank" }));
        let open = json!({ "targetId": page["targetId"], "flatten": true });
        let session = b.order("Target.attachToTarget", open);
        b.session = session["sessionId"].as_str().unwrap().to_owned();
        for part in ["Page", "Runtime", "Log", "Network"] {
            b.order(&format!("{part}.enable"), json!({}));
        }
        b.order("Page.navigate", json!({ "url": b.base }));
        b
    }

    fn order(&mut self, method: &str, params: Value) -> Value {
        self.last += 1;
        let mut order = json!({ "id": self.last, "method": method, "params": params });
        if !self.session.is_empty() {
            order["sessionId"] = json!(self.session);
        }
        let mut text = serde_json::to_vec(&order).unwrap();
        text.push(0);
        self.to.write_all(&text).unwrap();
        let end = Instant::now() + PATIENCE;
        loop {
            let left = end.saturating_duration_since(Instant::now());
            let message = match self.from.recv_timeout(left) {
                Ok(m) => m,
                Err(RecvTimeoutError::Timeout) => panic!("no answer to {method}"),
                Err(RecvTimeoutError::Disconnected) => panic!("the browser ended at {method}"),
            };
            if message["id"] == self.last {
                assert!(message["error"].is_null(), "{method}: {}", message["error"]);
                return message["result"].clone();
            }
            self.note(&message);
        }
    }

    fn note(&mut self, message: &Value) {
        let p = &message["params"];
        let path = |url: &str| url.strip_prefix(&self.base).map(str::to_owned);
        match message["method"].as_str().unwrap_or_default() {
            "Network.requestWillBeSent" => {
                let url = p["request"]["url"].as_str().unwrap_or_default();
                let inside = ["data:", "blob:"].iter().any(|x| url.starts_with(x));
                if path(url).is_none() && !inside {
                    self.bad.push(format!("asked for {url}"));
                }
            }
            "Network.responseReceived" => {
                let r = &p["response"];
                let (status, url) = (r["status"].as_u64(), r["url"].as_str());
                if let (Some(status @ 400..), Some(path)) = (status, url.and_then(path)) {
                    self.errors.push((status, path));
                }
            }
            "Runtime.exceptionThrown" => {
                self.bad.push(p["exceptionDetails"].to_string());
            }
            "Log.entryAdded" => {
                let e = &p["entry"];
                // Answers with an error are looked at above.
                if e["level"] == "error" && e["source"] != "network" {
                    self.bad.push(e["text"].to_string());
                }
            }
            _ => {}
        }
    }

    fn js(&mut self, code: &str) -> Value {
        let r = self.order(
            "Runtime.evaluate",
            json!({ "expression": code, "returnByValue": true, "awaitPromise": true }),
        );
        assert!(
            r["exceptionDetails"].is_null(),
            "{code}: {}",
            r["exceptionDetails"]
        );
        r["result"]["value"].clone()
    }
    /// Waits for a value that is not null and not false.
    fn wait(&mut self, code: &str) -> Value {
        let start = Instant::now();
        loop {
            let v = self.js(code);
            if !v.is_null() && v != false {
                return v;
            }
            if start.elapsed() > PATIENCE {
                self.picture("failed");
                let seen = self.js("document.body.innerText.slice(0, 1500)");
                // Made-up data only, so the page may be shown.
                panic!(
                    "waited for {code}\n{seen}\n{:?}\n{:?}",
                    self.bad, self.errors
                );
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
    /// Clicks with the mouse, once nothing lies over the element any more. element is JavaScript.
    fn click(&mut self, element: &str) {
        let at = self.wait(&format!(
            "(() => {{ const e = {element}; if (!e || e.disabled) return null; e.scrollIntoView({{ block: 'center' }});
              const r = e.getBoundingClientRect(), x = r.x + r.width / 2, y = r.y + r.height / 2;
              const top = document.elementFromPoint(x, y);
              return r.width && top && (e.contains(top) || top.contains(e)) ? [x, y] : null; }})()"
        ));
        for kind in ["mouseMoved", "mousePressed", "mouseReleased"] {
            let button =
                json!({ "type": kind, "x": at[0], "y": at[1], "button": "left", "clickCount": 1 });
            self.order("Input.dispatchMouseEvent", button);
        }
    }
    /// A button or link by its text or its name for screen readers; in the open dialog when there is one.
    fn press(&mut self, text: &str) {
        self.click(&format!(
            "[...(document.querySelector('dialog[open], [role=dialog]') ?? document).querySelectorAll('button, a')]
             .find(e => e.textContent.trim() === {0} || e.ariaLabel === {0})",
            json!(text)
        ));
    }
    fn type_in(&mut self, element: &str, text: &str) {
        self.click(element);
        self.js(&format!("{element}.select()"));
        self.order("Input.insertText", json!({ "text": text }));
        self.wait(&format!("{element}.value === {}", json!(text)));
    }
    fn fill(&mut self, id: &str, text: &str) {
        self.type_in(&format!("document.getElementById({})", json!(id)), text);
    }
    /// The button that sends the form of this field.
    fn send(&mut self, id: &str) {
        self.click(&format!(
            "document.getElementById({})?.form.querySelector('[type=submit]')",
            json!(id)
        ));
    }
    fn go(&mut self, page: &str) {
        self.press(page);
        self.wait("document.getElementById('page-title')");
    }
    fn sees(&mut self, text: &str) {
        self.wait(&format!(
            "document.body.textContent.includes({})",
            json!(text)
        ));
    }
    fn picture(&mut self, name: &str) {
        let Some(dir) = self.pictures.clone() else {
            return;
        };
        std::fs::create_dir_all(&dir).unwrap();
        // Each page on a phone and on a desktop, light and dark.
        for (width, theme) in [
            (390, "light"),
            (390, "dark"),
            (1440, "light"),
            (1440, "dark"),
        ] {
            self.order(
                "Emulation.setDeviceMetricsOverride",
                json!({ "width": width, "height": 900, "deviceScaleFactor": 1, "mobile": false }),
            );
            self.order(
                "Emulation.setEmulatedMedia",
                json!({ "features": [{ "name": "prefers-color-scheme", "value": theme }] }),
            );
            // The page reads the wish of the system once, when it opens.
            self.js(&format!(
                "document.documentElement.setAttribute('data-color-scheme', '{theme}')"
            ));
            let r = self.order("Page.captureScreenshot", json!({ "format": "png" }));
            let data = STANDARD.decode(r["data"].as_str().unwrap()).unwrap();
            std::fs::write(dir.join(format!("{name}-{width}-{theme}.png")), data).unwrap();
        }
        self.order("Emulation.clearDeviceMetricsOverride", json!({}));
    }
    /// Puts a file into a file field, as a person who picks it.
    fn pick(&mut self, id: &str, file: &Path) {
        let field = self.order(
            "Runtime.evaluate",
            json!({ "expression": format!("document.getElementById({})", json!(id)) }),
        );
        self.order(
            "DOM.setFileInputFiles",
            json!({ "files": [file.display().to_string()], "objectId": field["result"]["objectId"] }),
        );
    }
}
impl Drop for Browser {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// The app on the phone. Every code works once, and the server takes the next one a little early.
struct Phone {
    key: String,
    used: i64,
}
impl Phone {
    fn code(&mut self) -> String {
        const STEP: i64 = 30;
        loop {
            let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
            let now = i64::try_from(now.as_secs()).unwrap() / STEP;
            let step = now.max(self.used + 1);
            if step <= now + 1 {
                self.used = step;
                return sv_auth::totp::code_for_tests(&self.key, step * STEP * 1000).unwrap();
            }
            std::thread::sleep(Duration::from_millis(200));
        }
    }
}

fn password_step(b: &mut Browser) {
    b.press("Emergency access");
    b.fill("user", "owner");
    b.fill("pass", PASSWORD);
    b.send("pass");
}

#[test]
#[ignore = "needs a Chromium in SV_TEST_BROWSER and a server built with SV_UI_DIST"]
fn the_ui_from_the_setup_to_the_audit() {
    let dir = tempfile::tempdir().unwrap();
    let mut server = Vaultd::new(dir.path());
    let b = &mut Browser::start(dir.path(), &server);
    let setup_code = std::fs::read_to_string(server.data.join("setup-code")).unwrap();
    let setup_code = setup_code.trim();

    // B1: setup. The shares are shown once and typed back.
    b.press("EN, English");
    b.fill("setup-code", setup_code);
    b.fill("owner-pass", PASSWORD);
    b.fill("owner-again", PASSWORD);
    b.picture("1-setup");
    b.send("setup-code");
    let list = "(() => { const s = [...document.querySelectorAll('ol.shares li code')].map(e => e.textContent); return s.length ? s : null })()";
    let shares: Vec<String> = serde_json::from_value(b.wait(list)).unwrap();
    assert_eq!(shares.len(), 5);
    b.click("document.getElementById('kept')");
    b.press("Continue: enter them back");
    for (n, share) in shares.iter().take(3).enumerate() {
        b.fill("back-share", share);
        b.send("back-share");
        if n < 2 {
            b.wait("document.getElementById('back-share').value === ''");
        }
    }
    b.press("Emergency access");

    // B2: after a restart the vault is sealed, and other shares than those above open it.
    server.restart();
    b.order("Page.reload", json!({}));
    for (n, share) in shares.iter().skip(2).enumerate() {
        b.fill("share", share);
        if n == 1 {
            b.picture("2-unseal");
        }
        b.send("share");
        if n < 2 {
            b.wait("document.getElementById('share').value === ''");
        }
    }

    // B3: first sign-in of the owner sets the second factor up, the next one asks for it.
    password_step(b);
    b.fill("enrol-code", setup_code);
    b.send("enrol-code");
    let key = b.wait("document.querySelector('details code')?.textContent");
    let key = key.as_str().unwrap().split_whitespace().collect();
    let mut phone = Phone { key, used: 0 };
    b.fill("totp", &phone.code());
    b.send("totp");
    b.press("Sign out");
    password_step(b);
    b.wait("document.getElementById('totp') && !document.querySelector('details')");
    b.fill("totp", "000000");
    b.send("totp");
    b.wait("[...document.querySelectorAll('form [role=alert]')].some(e => e.textContent)");
    b.fill("totp", &phone.code());
    b.picture("3-code");
    b.send("totp");

    // B4: the role of an owner opens no folder. The owner gives a right on all of them.
    b.go("Access");
    b.press("Give access");
    b.js("(() => { const s = document.getElementById('g-kind');
        s.selectedIndex = [...s.options].findIndex(o => o.text === 'User');
        s.dispatchEvent(new Event('change', { bubbles: true })); })()");
    b.fill("g-subject", "owner");
    for right in ["View values", "Create and edit"] {
        let right = json!(right);
        b.click(&format!(
            "[...document.querySelectorAll('label.pill')].find(e => e.textContent.trim() === {right})"
        ));
    }
    b.send("g-subject");
    b.wait("!document.getElementById('g-subject')");
    b.sees("All folders");
    b.picture("4-access");

    // B5: a secret is made, and shown after a reason.
    b.go("Secrets");
    b.press("Add secret");
    b.fill("s-name", SECRET);
    let value = |n: u8| {
        format!("document.querySelectorAll('.value-edit')[{n}]?.querySelectorAll('input')[1]")
    };
    b.type_in(&value(0), "billing");
    b.type_in(&value(1), VALUE);
    b.click("document.getElementById('s-reason')");
    b.send("s-name");
    b.wait("!document.getElementById('s-name')");
    let row = "[...document.querySelectorAll('.values .value')]
        .find(e => e.querySelector('.value-name').textContent.includes('password'))";
    b.wait(&format!("{row}?.querySelector('.masked')"));
    let hidden = b.js(&format!(
        "!document.documentElement.outerHTML.includes({})",
        json!("made-up")
    ));
    assert_eq!(
        hidden, true,
        "the value is on the page before it was asked for"
    );
    b.click(&format!(
        "[...{row}.querySelectorAll('button')].find(e => e.textContent.trim() === 'Show')"
    ));
    b.fill("reason", "a look at the invoices");
    b.send("reason");
    let shown = b.wait(&format!("{row}.querySelector('pre.shown')?.textContent"));
    assert_eq!(shown, VALUE);
    b.picture("5-secret");

    // B6: both are in the audit log, with the person and the reason, without the value.
    b.go("Audit log");
    for action in ["Created a secret", "Viewed a value"] {
        let words = json!(["owner", action, SECRET, "Success"]);
        b.wait(&format!(
            "[...document.querySelectorAll('tr')].some(r => {words}.every(w => r.textContent.includes(w)))"
        ));
    }
    b.picture("6-audit");
    b.click("[...document.querySelectorAll('tr button')].find(e => e.closest('tr').textContent.includes('Viewed a value'))");
    b.sees("a look at the invoices");
    assert_eq!(b.js("document.body.textContent.includes('made-up')"), false);
    b.press("Close");

    // B8: a backup is made on the page of the system, and the daily backup has its page.
    b.go("System");
    b.press("Back up now");
    let backup = {
        let start = Instant::now();
        loop {
            let found = std::fs::read_dir(server.data.join("backups"))
                .into_iter()
                .flatten()
                .flatten()
                .map(|e| e.path())
                .find(|p| p.extension().is_some_and(|x| x == "svbak"));
            if let Some(found) = found {
                break found;
            }
            assert!(start.elapsed() < PATIENCE, "no backup was made");
            std::thread::sleep(Duration::from_millis(100));
        }
    };
    b.wait("document.querySelector('details.restore')");
    b.picture("7-system");
    b.js("location.hash = '#/settings/backup'");
    b.wait("document.getElementById('backup-keep')");
    b.picture("8-daily-backup");

    // B9: the backup is put back over the vault in use, with the shares of that vault.
    b.go("System");
    b.click("document.querySelector('details.restore summary')");
    b.pick("restore-file", &backup);
    b.fill("restore-word", "RESTORE");
    b.press("Restore");
    b.wait("document.getElementById('share')");
    b.picture("9-restore-shares");
    for (n, share) in shares.iter().take(3).enumerate() {
        b.fill("share", share);
        b.send("share");
        if n < 2 {
            b.wait("document.getElementById('share').value === ''");
        }
    }
    server.comes_back();
    // The page sees by itself that the server is back, and goes to the unseal page.
    b.wait("location.hash === '#/' && document.getElementById('share')");
    for (n, share) in shares.iter().take(3).enumerate() {
        b.fill("share", share);
        b.send("share");
        if n < 2 {
            b.wait("document.getElementById('share').value === ''");
        }
    }
    password_step(b);
    b.fill("totp", &phone.code());
    b.send("totp");
    b.wait("document.getElementById('page-title')");
    b.sees("A backup was put back");
    b.picture("10-restored");
    b.press("I have looked through these");
    b.wait("!document.body.textContent.includes('A backup was put back')");
    b.go("Secrets");
    b.sees("billing-db");

    // B7: nothing from another host, nothing against the content policy, no page that broke.
    assert!(b.bad.is_empty(), "{:#?}", b.bad);
    b.errors.sort();
    b.errors.dedup();
    println!("answers with an error: {:?}", b.errors);
    for (status, path) in &b.errors {
        let path = path.split('?').next().unwrap();
        let expected = match status {
            // Not signed in yet; the wrong code.
            401 => ["api/v1/auth/me", "api/v1/auth/totp"].contains(&path),
            // Asked while the vault is still sealed after the restore.
            503 => ["api/v1/auth/me", "api/v1/auth/methods"].contains(&path),
            // Parts of the interface whose routes the server gets later.
            404 => ["api/v1/dashboard", "api/v1/brand"].contains(&path),
            _ => false,
        };
        assert!(expected, "{status} for {path}");
    }
}
