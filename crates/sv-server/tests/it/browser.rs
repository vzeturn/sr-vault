//! The built UI in a real browser against the real program: its own process, its configuration file, real clock, limits of an
//! installation. Run by hand, see docs/tests/sv-server.md, "Browser". The browser is driven over a pipe, so no driver
//! program and no open port is needed.
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};
use std::io::{BufRead as _, BufReader, Write as _};
use std::net::TcpListener;
use std::os::unix::net::UnixListener;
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
/// The password of the owner who is made anew, and of the person who gets an account.
const PASSWORD_ANEW: &str = "made-up horse battery 42";
const PERSON: &str = "made-up-person";
const PERSON_PASSWORD: &str = "made-up horse battery 43";

/// Stands for the root helper of an appliance: answers on a socket and notes what it was asked to do.
struct Helper {
    socket: PathBuf,
    asked: Receiver<Value>,
}
impl Helper {
    fn start(dir: &Path) -> Self {
        let socket = dir.join("helper");
        let listener = UnixListener::bind(&socket).unwrap();
        let (tell, asked) = channel();
        std::thread::spawn(move || {
            for stream in listener.incoming().map_while(Result::ok) {
                let tell = tell.clone();
                std::thread::spawn(move || {
                    let mut out = stream.try_clone().unwrap();
                    for line in BufReader::new(stream).lines().map_while(Result::ok) {
                        let request: Value = serde_json::from_str(&line).unwrap();
                        let answer = if request == "restart" {
                            tell.send(request).unwrap();
                            json!("done")
                        } else if request.get("events").is_some() {
                            json!({ "events": [] })
                        } else {
                            json!({ "error": { "code": "invalid", "message": "not in this test" } })
                        };
                        if writeln!(out, "{answer}").is_err() {
                            break;
                        }
                    }
                });
            }
        });
        Self { socket, asked }
    }
}

struct Vaultd {
    child: Child,
    config: PathBuf,
    data: PathBuf,
    base: String,
    helper: Option<PathBuf>,
}
impl Vaultd {
    fn new(dir: &Path) -> Self {
        Self::with(dir, None)
    }
    /// With the socket of a root helper the server takes itself for an appliance.
    fn with(dir: &Path, helper: Option<PathBuf>) -> Self {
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
            child: Self::run(&config, port, helper.as_deref()),
            config,
            data,
            base,
            helper,
        }
    }
    fn run(config: &Path, port: u16, helper: Option<&Path>) -> Child {
        let mut command = Command::new(env!("CARGO_BIN_EXE_sr-vaultd"));
        // Never the helper of the machine that runs the test.
        command.env_remove("SV_SYSD_SOCKET");
        if let Some(socket) = helper {
            command.env("SV_SYSD_SOCKET", socket);
        }
        let mut child = command
            .arg("--config")
            .arg(config)
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let start = Instant::now();
        while std::net::TcpStream::connect(("127.0.0.1", port)).is_err() {
            if let Some(status) = child.try_wait().unwrap() {
                panic!("the server ended: {status}");
            }
            assert!(start.elapsed() < PATIENCE, "the server does not listen");
            std::thread::sleep(Duration::from_millis(100));
        }
        child
    }
    fn restart(&mut self) {
        self.stop();
        let port = self.base.trim_end_matches('/').rsplit(':').next().unwrap();
        self.child = Self::run(&self.config, port.parse().unwrap(), self.helper.as_deref());
    }
    /// What the console shows. It is there again a moment after the setup was started from nothing.
    fn setup_code(&self) -> String {
        let start = Instant::now();
        loop {
            match std::fs::read_to_string(self.data.join("setup-code")) {
                Ok(code) if !code.trim().is_empty() => return code.trim().to_owned(),
                _ => assert!(start.elapsed() < PATIENCE, "no setup code"),
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
    fn shows_a_setup_code(&self) -> bool {
        self.data.join("setup-code").exists()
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
        self.child = Self::run(&self.config, port.parse().unwrap(), self.helper.as_deref());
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
    #[track_caller]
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
        // Each page on a phone and on a desktop, light and dark, and the whole page at the width of a laptop.
        for (width, theme) in [
            (1280, "light"),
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
            let shot = json!({ "format": "png", "captureBeyondViewport": width == 1280 });
            let r = self.order("Page.captureScreenshot", shot);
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

fn password_step(b: &mut Browser, name: &str, password: &str) {
    b.fill("user", name);
    b.fill("pass", password);
    b.send("pass");
}

/// The words of the sign-in and help pages that the walk reads, each in one place.
const ENROL_WHO: &str =
    "An administrator makes it under Access, People, button Create enrolment code.";
const ENROL_WITHOUT: &str = "No code, or an old one: ask an administrator for a new one.";

/// The guide shows this step.
#[track_caller]
fn step(b: &mut Browser, n: u8) {
    b.wait(&format!(
        "document.querySelector('p.step-of')?.textContent.startsWith('Bước {n} trên 6')"
    ));
}

/// After "start again" the server ends, the service manager starts it again, and the page goes on to step 1 by
/// itself. Nobody presses anything, and the page never says that it cannot reach the server.
fn started_again(b: &mut Browser, server: &mut Vaultd) {
    server.comes_back();
    let retry =
        "[...document.querySelectorAll('button')].find(e => e.textContent.trim() === 'Thử lại')";
    b.wait(&format!(
        "!!{retry} || !!document.querySelector('p.step-of')?.textContent.startsWith('Bước 1 ')"
    ));
    if b.js(&format!("!!{retry}")) == true {
        b.picture("again-server-away");
        panic!("after start again the page says that it cannot reach the server");
    }
    step(b, 1);
}

/// The server refused what was just sent, with this answer and no other. It is taken off the list B7 looks at.
fn refusal(b: &mut Browser, status: u64, path: &str) {
    refused(b);
    let at = b.errors.iter().position(|(s, p)| *s == status && p == path);
    let at = at.unwrap_or_else(|| panic!("no {status} for {path} in {:?}", b.errors));
    b.errors.remove(at);
}

/// The form says why it did nothing.
fn refused(b: &mut Browser) {
    b.wait("[...document.querySelectorAll('form [role=alert]')].some(e => e.textContent)");
}

fn absent(b: &mut Browser, id: &str) -> bool {
    b.js(&format!("!document.getElementById('{id}')")) == true
}

/// Step 1 as typed: the setup code and the password of the owner, twice.
fn send_keys(b: &mut Browser, setup_code: &str) {
    b.fill("setup-code", setup_code);
    b.fill("owner-pass", PASSWORD);
    b.fill("owner-again", PASSWORD);
    b.send("setup-code");
}

/// The five shares, shown once after step 1.
fn shares_shown(b: &mut Browser) -> Vec<String> {
    let list = "(() => { const s = [...document.querySelectorAll('ol.shares li code')].map(e => e.textContent); return s.length ? s : null })()";
    let shares: Vec<String> = serde_json::from_value(b.wait(list)).unwrap();
    assert_eq!(shares.len(), 5);
    shares
}

/// Whether the browser would ask before it leaves the page.
const ASKS: &str = "!window.dispatchEvent(new Event('beforeunload', { cancelable: true }))";

fn shares_kept(b: &mut Browser) {
    // The only time they are seen: the page says so, and the browser asks before it drops them.
    b.sees("Khoan đóng hoặc tải lại trang này.");
    b.wait(ASKS);
    b.click("document.getElementById('kept')");
    b.press("Tiếp tục: nhập lại để kiểm tra");
    step(b, 2);
    // Closing is harmless again, and who kept nothing reads the way out. Nobody has a password to forget yet.
    b.wait(&format!("!({ASKS})"));
    b.sees("Chưa kịp cất các mảnh khóa?");
    b.sees("Làm lại từ đầu");
    b.wait("!document.body.innerText.includes('Quên mật khẩu hoặc mất điện thoại?')");
}

fn type_back(b: &mut Browser, shares: &[String]) {
    for (n, share) in shares.iter().take(3).enumerate() {
        b.fill("back-share", share);
        b.send("back-share");
        if n < 2 {
            b.wait("document.getElementById('back-share').value === ''");
        }
    }
}

/// Steps 1 and 2.
fn keys(b: &mut Browser, setup_code: &str) -> Vec<String> {
    step(b, 1);
    send_keys(b, setup_code);
    let shares = shares_shown(b);
    shares_kept(b);
    type_back(b, &shares);
    shares
}

/// Three shares, on the page a sealed vault shows.
fn unseal(b: &mut Browser, shares: &[String], picture: Option<&str>) {
    for (n, share) in shares.iter().take(3).enumerate() {
        b.fill("share", share);
        if let (2, Some(name)) = (n, picture) {
            b.picture(name);
        }
        b.send("share");
        if n < 2 {
            b.wait("document.getElementById('share').value === ''");
        }
    }
}

/// The name and password of the owner in the guide; `setup_code` where the step asks for it.
fn guide_sign_in(b: &mut Browser, name: &str, password: &str, setup_code: Option<&str>) {
    b.fill("guide-user", name);
    b.fill("guide-pass", password);
    match setup_code {
        Some(code) => b.fill("guide-code", code),
        None => assert!(absent(b, "guide-code"), "the setup code is asked for"),
    }
    b.send("guide-user");
}

/// The phone scans the code the page shows.
fn scan(b: &mut Browser) -> Phone {
    let key = b.wait("document.querySelector('details code')?.textContent");
    Phone {
        key: key.as_str().unwrap().split_whitespace().collect(),
        used: 0,
    }
}

fn send_code(b: &mut Browser, phone: &mut Phone) {
    let code = phone.code();
    b.fill("totp", &code);
    b.send("totp");
}

fn code_asked_without_a_scan(b: &mut Browser) {
    b.wait("document.getElementById('totp') && !document.querySelector('svg.qr')");
}

/// Step 6 to the end: until here the console shows the setup code, afterwards none.
fn finish(b: &mut Browser, server: &Vaultd, picture: Option<&str>) {
    step(b, 6);
    b.sees("Đã kiểm tra xong:");
    assert!(
        server.shows_a_setup_code(),
        "the code is gone before the finish"
    );
    if let Some(name) = picture {
        b.picture(name);
    }
    b.press("Hoàn tất cài đặt");
    b.wait("!document.querySelector('p.step-of') && document.getElementById('page-title')");
    assert!(!server.shows_a_setup_code(), "the code outlives the finish");
}

#[test]
#[ignore = "needs a Chromium in SV_TEST_BROWSER and a server built with SV_UI_DIST"]
fn the_ui_from_the_setup_to_the_audit() {
    // One test, three walks side by side: each has its own server, data folder and browser.
    std::thread::scope(|walks| {
        // Named, so a failure says which walk it was.
        for (name, walk) in [
            ("B10", a_closed_browser_goes_on_where_it_stopped as fn()),
            ("B11-B12", start_again_and_a_lost_phone_still_reach_the_end),
        ] {
            let thread = std::thread::Builder::new().name(name.into());
            thread.spawn_scoped(walks, walk).unwrap();
        }
        from_the_setup_to_the_audit();
    });
}

/// B1 to B9 and B13: every step to the finish, the vault in use, a second person.
fn from_the_setup_to_the_audit() {
    let dir = tempfile::tempdir().unwrap();
    let mut server = Vaultd::new(dir.path());
    let b = &mut Browser::start(dir.path(), &server);
    let setup_code = server.setup_code();

    // B1: step 1, the vault is made with the setup code; step 2, three shares are typed back.
    step(b, 1);
    send_keys(b, "made-up-wrong-code");
    refusal(b, 403, "api/v1/init");
    step(b, 1);
    b.picture("01-keys-refused");
    send_keys(b, &setup_code);
    let shares = shares_shown(b);
    b.picture("02-shares");
    shares_kept(b);
    b.fill("back-share", "made-up-wrong-share");
    b.send("back-share");
    refusal(b, 400, "api/v1/init/confirm");
    step(b, 2);
    b.picture("03-type-back");
    type_back(b, &shares);

    // B2: step 3, the second factor; step 4, the restart at the machine, and three other shares open the vault.
    step(b, 3);
    let mut phone = scan(b);
    b.picture("04-factor");
    send_code(b, &mut phone);
    step(b, 4);
    b.sees("Trang này không khởi động lại được máy chủ.");
    b.picture("05-restart");
    server.restart();
    // The page says to wait, so it goes on by itself.
    unseal(b, &shares[2..], Some("06-unseal"));

    // B3: step 5, signed in again; step 6, the finish.
    step(b, 5);
    b.picture("07-sign-in-again");
    guide_sign_in(b, "owner", PASSWORD, None);
    code_asked_without_a_scan(b);
    b.fill("totp", "000000");
    b.send("totp");
    refusal(b, 401, "api/v1/auth/totp");
    b.picture("08-wrong-code");
    send_code(b, &mut phone);
    finish(b, &server, Some("09-finish"));
    b.picture("10-finished");
    b.press("EN, English");

    // B4: the role of an owner opens no folder. The owner gives a right on all of them.
    // The page of the secrets says so before a form is filled in for nothing, and the form for the right is ready.
    b.go("Secrets");
    b.sees("Give yourself access first");
    b.picture("11-first-right");
    b.press("Give me access");
    b.wait("document.getElementById('g-subject')?.value === 'owner'");
    b.picture("11-first-right-form");
    b.send("g-subject");
    b.wait("!document.getElementById('g-subject')");
    b.sees("No secrets here yet");
    b.go("Access");
    b.sees("All folders");
    b.picture("11-access");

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
    b.picture("12-secret");

    // B6: both are in the audit log, with the person and the reason, without the value.
    b.go("Audit log");
    for action in ["Created a secret", "Viewed a value"] {
        let words = json!(["owner", action, SECRET, "Success"]);
        b.wait(&format!(
            "[...document.querySelectorAll('tr')].some(r => {words}.every(w => r.textContent.includes(w)))"
        ));
    }
    b.picture("13-audit");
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
    b.picture("14-system");
    b.js("location.hash = '#/settings/backup'");
    b.wait("document.getElementById('backup-keep')");
    b.picture("15-daily-backup");

    // B9: the backup is put back over the vault in use, with the shares of that vault.
    b.go("System");
    b.click("document.querySelector('details.restore summary')");
    b.pick("restore-file", &backup);
    b.fill("restore-word", "RESTORE");
    b.press("Restore");
    b.wait("document.getElementById('share')");
    b.picture("16-restore-shares");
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
    password_step(b, "owner", PASSWORD);
    b.fill("totp", &phone.code());
    b.send("totp");
    b.wait("document.getElementById('page-title')");
    b.sees("A backup was put back");
    b.picture("17-restored");
    b.press("I have looked through these");
    b.wait("!document.body.textContent.includes('A backup was put back')");
    b.go("Secrets");
    b.sees("billing-db");
    assert!(
        !server.shows_a_setup_code(),
        "a setup code after the restore"
    );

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

    // B13: a new account made on the page shows its enrolment code at once.
    b.go("Access");
    b.press("Local accounts");
    b.press("Add account");
    b.fill("a-user", PERSON);
    b.fill("a-shown", "An Made Up");
    b.fill("a-pass", PERSON_PASSWORD);
    b.send("a-user");
    let code = b.wait("document.querySelector('dialog[open] .code code')?.textContent");
    let code = code.as_str().unwrap().trim().to_owned();
    // An empty code would be in every text.
    assert!(!code.is_empty(), "the code is there at once");
    let text = b.wait("document.querySelector('dialog[open] pre.send')?.textContent");
    assert!(text.as_str().unwrap().contains(&code), "the text to send");
    assert!(text.as_str().unwrap().contains(PERSON), "the name to send");
    b.picture("18-new-account");
    b.press("Close");
    b.press("Sign out");

    // With the password alone the person is told what is needed and who gives it.
    b.errors.clear();
    password_step(b, PERSON, PERSON_PASSWORD);
    b.wait("document.getElementById('enrol-code')");
    b.sees(ENROL_WHO);
    b.sees(ENROL_WITHOUT);
    b.picture("19-enrol");
    // The setup code of this installation opens nothing any more.
    b.fill("enrol-code", &setup_code);
    b.send("enrol-code");
    refusal(b, 401, "api/v1/auth/totp/enrol");
    assert!(absent(b, "totp"), "the setup code led to the second factor");
    b.picture("20-setup-code-refused");
    b.fill("enrol-code", &code);
    b.send("enrol-code");
    let mut theirs = scan(b);
    send_code(b, &mut theirs);
    b.wait("document.getElementById('page-title')");
    b.picture("21-new-person");
    // They have no right yet, and the page does not claim that the vault is empty.
    b.go("Secrets");
    b.sees("Nothing here that you may see");
    b.picture("22-new-person-secrets");
    b.press("Sign out");
    password_step(b, PERSON, PERSON_PASSWORD);
    code_asked_without_a_scan(b);
    send_code(b, &mut theirs);
    b.wait("document.getElementById('page-title')");
    assert!(b.bad.is_empty(), "{:#?}", b.bad);
    // The owner left the page on Access, which this person may not read.
    b.errors.retain(|(status, path)| {
        let path = path.split('?').next().unwrap();
        !matches!(
            (status, path),
            (401, "api/v1/auth/me") | (403, "api/v1/grants")
        )
    });
    assert!(b.errors.is_empty(), "{:?}", b.errors);
}

/// A browser that knows nothing, as after it was closed.
fn open(dir: &Path, n: u8, server: &Vaultd) -> Browser {
    Browser::start(&dir.join(format!("visit-{n}")), server)
}

/// B10.
fn a_closed_browser_goes_on_where_it_stopped() {
    let dir = tempfile::tempdir().unwrap();
    let helper = Helper::start(dir.path());
    let mut server = Vaultd::with(dir.path(), Some(helper.socket.clone()));
    let setup_code = server.setup_code();

    // B10: closed after step 1, the shares kept and none typed back.
    let shares = {
        let b = &mut open(dir.path(), 1, &server);
        step(b, 1);
        send_keys(b, &setup_code);
        let shares = shares_shown(b);
        shares_kept(b);
        shares
    };
    // Step 2 in the next browser; closed after step 3.
    let mut phone = {
        let b = &mut open(dir.path(), 2, &server);
        step(b, 2);
        b.picture("closed-after-step-1");
        type_back(b, &shares);
        step(b, 3);
        b.picture("closed-step-3-asks");
        guide_sign_in(b, "owner", PASSWORD, Some(&setup_code));
        let mut phone = scan(b);
        send_code(b, &mut phone);
        step(b, 4);
        phone
    };
    // Step 4 with the root helper: the page restarts the server. Closed while the vault is sealed.
    {
        let b = &mut open(dir.path(), 3, &server);
        step(b, 4);
        b.picture("closed-after-step-3");
        b.fill("restart-code", &setup_code);
        b.press("Khởi động lại máy chủ");
        let asked = helper.asked.recv_timeout(PATIENCE);
        assert_eq!(asked.expect("the helper was asked to restart"), "restart");
        server.restart();
        b.wait("document.getElementById('share')");
    }
    {
        let b = &mut open(dir.path(), 4, &server);
        b.wait("document.getElementById('share')");
        b.picture("closed-after-restart");
        unseal(b, &shares, None);
        step(b, 5);
    }
    // Step 5: name, password and code, no setup code. Closed after it.
    {
        let b = &mut open(dir.path(), 5, &server);
        step(b, 5);
        b.picture("closed-after-unseal");
        guide_sign_in(b, "owner", PASSWORD, None);
        code_asked_without_a_scan(b);
        send_code(b, &mut phone);
        step(b, 6);
    }
    let b = &mut open(dir.path(), 6, &server);
    step(b, 6);
    b.picture("closed-after-step-5");
    guide_sign_in(b, "owner", PASSWORD, None);
    code_asked_without_a_scan(b);
    send_code(b, &mut phone);
    finish(b, &server, None);
}

/// B11 and B12.
fn start_again_and_a_lost_phone_still_reach_the_end() {
    let dir = tempfile::tempdir().unwrap();
    let mut server = Vaultd::new(dir.path());
    let first = server.setup_code();

    // B11: closed with the shares on the screen. Without them, "start again" is the way, with the setup code.
    {
        let b = &mut open(dir.path(), 1, &server);
        step(b, 1);
        send_keys(b, &first);
        shares_shown(b);
    }
    let b = &mut open(dir.path(), 2, &server);
    step(b, 2);
    b.press("Làm lại từ đầu");
    b.wait("document.getElementById('again-code')");
    b.picture("again-after-closing");
    b.fill("again-code", &first);
    b.press("Tạo kho mới");
    started_again(b, &mut server);
    let second = server.setup_code();
    assert_ne!(first, second);

    // Start again in step 3. The page knows the setup code, so it is not asked for.
    keys(b, &second);
    step(b, 3);
    let lost = scan(b);
    b.press("Làm lại từ đầu");
    b.wait("document.querySelector('dialog[open]')");
    assert!(absent(b, "again-code"), "the setup code is asked for again");
    b.picture("again-in-step-3");
    b.press("Tạo kho mới");
    started_again(b, &mut server);
    let third = server.setup_code();
    assert_ne!(second, third);
    send_keys(b, &second);
    refused(b);
    let shares = keys(b, &third);
    step(b, 3);
    let mut phone = scan(b);
    assert_ne!(phone.key, lost.key);
    send_code(b, &mut phone);
    step(b, 4);
    server.restart();
    b.order("Page.reload", json!({}));
    unseal(b, &shares, None);
    step(b, 5);

    // B12: the phone is lost before the finish. The owner is made anew with the setup code.
    b.press("Quên mật khẩu hoặc mất điện thoại?");
    b.fill("owner-code", &third);
    b.fill("new-owner", "chu-moi");
    b.fill("new-owner-pass", PASSWORD_ANEW);
    b.fill("new-owner-again", PASSWORD_ANEW);
    b.picture("owner-anew");
    b.press("Tạo lại");
    b.wait("!document.getElementById('new-owner')");
    step(b, 3);
    b.picture("owner-anew-done");
    // Another browser: the old name and password are no account any more, the new ones are.
    let b = &mut open(dir.path(), 3, &server);
    step(b, 3);
    guide_sign_in(b, "owner", PASSWORD, Some(&third));
    refused(b);
    assert!(absent(b, "totp"), "the old owner is still there");
    guide_sign_in(b, "chu-moi", PASSWORD_ANEW, Some(&third));
    let mut anew = scan(b);
    assert_ne!(anew.key, phone.key);
    send_code(b, &mut anew);
    step(b, 4);
    server.restart();
    b.order("Page.reload", json!({}));
    unseal(b, &shares, None);
    step(b, 5);
    guide_sign_in(b, "chu-moi", PASSWORD_ANEW, None);
    code_asked_without_a_scan(b);
    send_code(b, &mut anew);
    finish(b, &server, None);
}
