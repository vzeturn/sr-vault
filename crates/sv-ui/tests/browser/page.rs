//! One window of the browser, with the steps of a person and the measurements.
//! The page side is src/mock/probe.rs; here are only a few expressions that the protocol has to evaluate.
use crate::cdp::{Browser, Out, Reply, from_base64, text};
use crate::serve::Server;
use serde_json::{Value, json};
use std::path::PathBuf;
use std::time::{Duration, Instant};

/// Longer than any answer of the mock and any movement of the page.
const PATIENCE: Duration = Duration::from_secs(8);
/// Nothing may change for so long before a page is measured. The mock answers after 120 ms.
const CALM: Duration = Duration::from_millis(260);

const STATE: &str = "[document.documentElement.outerHTML.length, document.fonts.status, \
    document.querySelectorAll('.skeleton, [aria-busy=true]').length, document.getAnimations().filter(a => \
    a.playState === 'running' && a.effect && a.effect.getComputedTiming().endTime < 1e5).length].join()";
/// What a finding shows: the window on top, or the page without its frame.
const FRONT: &str = "([...document.querySelectorAll('dialog[open]')].pop() ?? document.querySelector('main') ?? document.body).innerText";
const AXE: &str = "axe.run(document, {runOnly: ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa', 'best-practice']})\
    .then(r => r.violations.map(v => 'axe ' + v.id + ' (' + v.impact + ') x' + v.nodes.length + ': ' + \
    v.nodes.slice(0, 2).map(n => n.html.slice(0, 150) + ' ' + n.any.map(c => c.message).join('; ')).join(' || ')))";

/// Paths of the run, from the environment.
pub struct Kit {
    pub axe: String,
    pub shots: Option<PathBuf>,
}

pub struct Page<'a> {
    b: &'a mut Browser,
    kit: &'a Kit,
    pub server: &'a Server,
    session: String,
    context: String,
    name: String,
    /// Noise that belongs to the case.
    expected: Vec<&'static str>,
    pub found: Vec<String>,
    pub checks: usize,
}

impl<'a> Page<'a> {
    /// A window of its own: nothing stored, nothing of another case.
    pub fn new(b: &'a mut Browser, kit: &'a Kit, server: &'a Server, name: &str) -> Out<Self> {
        b.replies.clear();
        b.calls.clear();
        b.noise.clear();
        server.take_asked();
        let id = |v: Value, k: &str| v[k].as_str().unwrap_or_default().to_owned();
        let context = id(
            b.call("", "Target.createBrowserContext", json!({}))?,
            "browserContextId",
        );
        let rights = json!({
            "origin": server.base,
            "browserContextId": context,
            "permissions": ["clipboardReadWrite", "clipboardSanitizedWrite"],
        });
        b.call("", "Browser.grantPermissions", rights)?;
        let blank = json!({"url": "about:blank", "browserContextId": context});
        let target = id(b.call("", "Target.createTarget", blank)?, "targetId");
        let join = json!({"targetId": target, "flatten": true});
        let session = id(b.call("", "Target.attachToTarget", join)?, "sessionId");
        let mut p = Page {
            b,
            kit,
            server,
            session,
            context,
            name: name.to_owned(),
            expected: vec!["integrity"],
            found: vec![],
            checks: 0,
        };
        for method in ["Page.enable", "Runtime.enable", "Log.enable"] {
            p.call(method, json!({}))?;
        }
        p.call(
            "Fetch.enable",
            json!({"patterns": [{"urlPattern": "https://*"}, {"urlPattern": "wss://*"}]}),
        )?;
        p.call(
            "Emulation.setFocusEmulationEnabled",
            json!({"enabled": true}),
        )?;
        p.size(1280)?;
        p.look("light")?;
        Ok(p)
    }

    fn call(&mut self, method: &str, params: Value) -> Out<Value> {
        self.b.call(&self.session, method, params)
    }

    pub fn size(&mut self, width: u32) -> Out {
        let height = match width {
            0..=599 => 844,
            600..=999 => 1024,
            1000..=1599 => 800,
            _ => 1080,
        };
        let size =
            json!({"width": width, "height": height, "deviceScaleFactor": 1, "mobile": false});
        self.call("Emulation.setDeviceMetricsOverride", size)?;
        Ok(())
    }

    /// For the page that is open and for the ones that follow.
    pub fn look(&mut self, look: &str) -> Out {
        let media = json!({"features": [{"name": "prefers-color-scheme", "value": look}]});
        self.call("Emulation.setEmulatedMedia", media)?;
        self.eval(&format!(
            "document.documentElement.setAttribute('data-color-scheme', '{look}')"
        ))?;
        Ok(())
    }

    pub fn eval(&mut self, expression: &str) -> Out<Value> {
        let ask = json!({"expression": expression, "awaitPromise": true, "returnByValue": true, "userGesture": true});
        let mut v = self.call("Runtime.evaluate", ask)?;
        match v.get("exceptionDetails") {
            Some(e) => Err(format!(
                "{}: {}",
                expression.chars().take(80).collect::<String>(),
                e["exception"]["description"]
            )),
            None => Ok(v["result"]["value"].take()),
        }
    }
    pub fn eval_text(&mut self, expression: &str) -> Out<String> {
        Ok(match self.eval(expression)? {
            Value::String(s) => s,
            Value::Null => String::new(),
            other => other.to_string(),
        })
    }

    /// Asks the page side of the tests.
    pub fn probe(&mut self, what: &str, a: &str, b: &str) -> Out<String> {
        self.eval_text(&format!(
            "probe({}, {}, {})",
            json!(what),
            json!(a),
            json!(b)
        ))
    }

    /// While a page is being changed there is nothing to ask: such an error means "not yet".
    pub fn until(&mut self, mut there: impl FnMut(&mut Self) -> Out<bool>) -> bool {
        self.within(PATIENCE, &mut there)
    }
    pub fn within(
        &mut self,
        time: Duration,
        there: &mut dyn FnMut(&mut Self) -> Out<bool>,
    ) -> bool {
        let end = Instant::now() + time;
        loop {
            if there(self).unwrap_or(false) {
                return true;
            }
            if Instant::now() > end {
                return false;
            }
            std::thread::sleep(Duration::from_millis(40));
        }
    }
    pub fn wait(&mut self, ms: u64) -> Out {
        std::thread::sleep(Duration::from_millis(ms));
        // Also takes in what happened in between.
        self.eval("0").map(drop)
    }

    /// Loads a page of the vault, from its start.
    pub fn open(&mut self, address: &str) -> Out {
        self.open_at_once(address)?;
        self.rest()
    }
    /// The same without waiting until the page has come to rest.
    pub fn open_at_once(&mut self, address: &str) -> Out {
        let url = format!("{}{address}", self.server.base);
        self.eval("window.before = 1")?;
        let v = self.call("Page.navigate", json!({"url": url}))?;
        if let Some(e) = v["errorText"].as_str().filter(|e| !e.is_empty()) {
            return Err(format!("{address}: {e}"));
        }
        if v.get("loaderId").is_none() {
            // Only the part behind # is new. A reload that comes before it would load the old address again.
            if !self.until(|p| Ok(p.address()? == url)) {
                return Err(format!("{address}: the browser stayed where it was"));
            }
            self.call("Page.reload", json!({}))?;
        }
        self.loaded(address)
    }
    pub fn reload(&mut self) -> Out {
        self.eval("window.before = 1")?;
        self.call("Page.reload", json!({}))?;
        self.loaded("reload")?;
        self.rest()
    }
    fn loaded(&mut self, address: &str) -> Out {
        const READY: &str = "!window.before && document.readyState === 'complete' && !document.getElementById('boot')";
        if !self.within(Duration::from_secs(60), &mut |p| Ok(p.eval(READY)? == true)) {
            return Err(format!("{address}: the app did not start"));
        }
        Ok(())
    }
    /// The page changes its own address: waits for the new document.
    pub fn arrives(&mut self, part: &str) -> Out {
        let found = self.until(|p| {
            let ready = "document.readyState === 'complete' && !document.getElementById('boot') ? location.href : ''";
            Ok(p.eval_text(ready)?.contains(part))
        });
        if !found {
            let here = self.address()?;
            return Err(format!("did not get to {part}, but to {here}"));
        }
        self.rest()
    }
    pub fn address(&mut self) -> Out<String> {
        self.eval_text("location.href")
    }
    pub fn go(&mut self, hash: &str) -> Out {
        self.eval(&format!("location.hash = {}", json!(hash)))?;
        self.rest()
    }

    /// Until the page has come to rest. A page with a countdown never does, so this ends in any case.
    pub fn rest(&mut self) -> Out {
        let end = Instant::now() + Duration::from_secs(3);
        let (mut last, mut since) = (String::new(), Instant::now());
        while Instant::now() < end {
            let now = self.eval_text(STATE).unwrap_or_default();
            if now != last {
                (last, since) = (now, Instant::now());
            } else if since.elapsed() > CALM && last.ends_with(",loaded,0,0") {
                break;
            }
            std::thread::sleep(Duration::from_millis(30));
        }
        Ok(())
    }

    pub fn text(&mut self) -> Out<String> {
        self.probe("text", "", "")
    }
    pub fn has(&mut self, text: &str) -> Out<bool> {
        Ok(self.text()?.contains(text))
    }
    pub fn sees(&mut self, text: &str) -> bool {
        self.until(|p| p.has(text))
    }
    pub fn count(&mut self, selector: &str) -> Out<usize> {
        let n = self.probe("count", selector, "")?;
        n.parse().map_err(text(selector))
    }
    pub fn appears(&mut self, selector: &str) -> Out {
        if self.until(|p| Ok(p.count(selector)? > 0)) {
            Ok(())
        } else {
            Err(format!("{selector} did not appear"))
        }
    }
    pub fn vanishes(&mut self, selector: &str) -> bool {
        self.until(|p| Ok(p.count(selector)? == 0))
    }
    pub fn texts(&mut self, selector: &str) -> Out<Vec<String>> {
        let all = self.probe("texts", selector, "")?;
        Ok(all.lines().map(str::to_owned).collect())
    }

    /// Presses the last button or link of this name in the window on top.
    pub fn press(&mut self, name: &str) -> Out {
        self.press_in(name, "")
    }
    /// The same inside of the line that holds all these texts, separated by "|".
    pub fn press_in(&mut self, name: &str, line: &str) -> Out {
        if self.until(|p| Ok(p.probe("press", name, line)? == "done")) {
            self.rest()
        } else {
            Err(format!("nothing to press: {name} {line}"))
        }
    }
    pub fn can_press(&mut self, name: &str) -> Out<bool> {
        Ok(self.probe("able", name, "")? == "yes")
    }
    pub fn fill(&mut self, id: &str, text: &str) -> Out {
        if self.until(|p| Ok(p.probe("fill", id, text)? == "done")) {
            Ok(())
        } else {
            Err(format!("no field {id}"))
        }
    }
    pub fn value(&mut self, id: &str) -> Out<String> {
        self.probe("value", id, "")
    }
    /// A box or a switch.
    pub fn tick(&mut self, id: &str) -> Out {
        self.eval(&format!("document.getElementById({}).click()", json!(id)))?;
        self.rest()
    }
    /// A field that sends by itself when it is full, or with the Enter key.
    pub fn code(&mut self, id: &str, code: &str) -> Out {
        self.fill(id, code)?;
        self.wait(200)?;
        if self.probe("value", id, "")? == code {
            self.eval(&format!("document.getElementById({}).focus()", json!(id)))?;
            self.key("Enter", 0)?;
        }
        self.rest()
    }
    /// Files for one field, by the number of the field on the page.
    pub fn choose_file(&mut self, field: usize, path: &std::path::Path) -> Out {
        let ask = json!({"expression": format!("document.querySelectorAll('input[type=file]')[{field}]")});
        let v = self.call("Runtime.evaluate", ask)?;
        let what = json!({"files": [path], "objectId": v["result"]["objectId"]});
        self.call("DOM.setFileInputFiles", what)?;
        self.rest()
    }

    /// Modifiers: 2 is Ctrl, 8 is Shift.
    pub fn key(&mut self, key: &str, modifiers: u8) -> Out {
        let (code, number, text) = match key {
            "Enter" => ("Enter", 13, "\r"),
            "Tab" => ("Tab", 9, ""),
            "Escape" => ("Escape", 27, ""),
            "Shift" => ("ShiftLeft", 16, ""),
            "k" => ("KeyK", 75, ""),
            _ => return Err(format!("unknown key {key}")),
        };
        for kind in ["keyDown", "keyUp"] {
            let mut press = json!({"type": kind, "key": key, "code": code, "modifiers": modifiers,
                "windowsVirtualKeyCode": number});
            if kind == "keyDown" && !text.is_empty() {
                press["text"] = text.into();
            }
            self.call("Input.dispatchKeyEvent", press)?;
        }
        Ok(())
    }
    pub fn write(&mut self, text: &str) -> Out {
        self.call("Input.insertText", json!({"text": text}))?;
        self.rest()
    }
    /// The clock of the page jumps ahead; the page looks at it twice a second.
    pub fn later(&mut self, seconds: u32) -> Out {
        self.probe("later", &(seconds * 1000).to_string(), "")?;
        self.wait(700)?;
        self.rest()
    }

    pub fn reply(&mut self, start: &str, status: u16, body: &str) {
        let kind = if body.starts_with('{') {
            "application/json"
        } else {
            "text/html"
        };
        self.b.replies.push(Reply {
            start: start.to_owned(),
            status,
            kind,
            body: body.to_owned(),
        });
    }
    /// Requests to addresses outside of the vault: method, address, body, headers.
    pub fn take_calls(&mut self) -> Vec<crate::cdp::Call> {
        std::mem::take(&mut self.b.calls)
    }
    pub fn has_called(&self, part: &str) -> bool {
        self.b.calls.iter().any(|c| c.url.contains(part))
    }
    pub fn expect_noise(&mut self, part: &'static str) {
        self.expected.push(part);
    }

    pub fn ok(&mut self, what: &str, good: bool) {
        self.checks += 1;
        if !good {
            let shown = self
                .eval_text(FRONT)
                .unwrap_or_default()
                .replace('\n', " / ");
            let shown: String = shown.chars().take(700).collect();
            self.found
                .push(format!("{}: {what}   [page: {shown}]", self.name));
        }
        let _ = self.save(&format!("failed-{}-{}", self.name, self.checks), !good);
        eprintln!(
            "{} {}: {what}",
            if good { "pass" } else { "FAIL" },
            self.name
        );
    }

    fn save(&mut self, name: &str, wanted: bool) -> Out {
        let Some(folder) = self.kit.shots.as_ref().filter(|_| wanted) else {
            return Ok(());
        };
        let path = folder.join(format!("{name}.png"));
        let v = self.call("Page.captureScreenshot", json!({"format": "png"}))?;
        let picture = from_base64(v["data"].as_str().unwrap_or_default())?;
        std::fs::write(&path, picture).map_err(text("picture"))
    }

    /// Measures the page as it is: places of all texts and fields, and the rules for accessibility.
    pub fn audit(&mut self, name: &str) -> Out {
        self.rest()?;
        self.save(name, true)?;
        self.checks += 1;
        for l in self.measure()? {
            eprintln!("FAIL {name}: {l}");
            self.found.push(format!("{name}: {l}"));
        }
        Ok(())
    }
    /// What is wrong with the places and with the accessibility of what is on the screen now.
    pub fn measure(&mut self) -> Out<Vec<String>> {
        let mut lines: Vec<String> = self
            .probe("measure", "", "")?
            .lines()
            .map(str::to_owned)
            .collect();
        if self.eval("typeof window.axe")? == "undefined" {
            let axe = self.kit.axe.clone();
            self.eval(&format!("{axe}\n;0"))?;
        }
        let rules: Vec<String> = serde_json::from_value(self.eval(AXE)?).map_err(text("axe"))?;
        lines.extend(rules);
        Ok(lines)
    }

    /// What was found, with everything the page complained about.
    pub fn close(mut self) -> Out<(usize, Vec<String>)> {
        self.eval("0")?;
        let gone = json!({"browserContextId": self.context});
        self.b.call("", "Target.disposeBrowserContext", gone)?;
        let mut noise = std::mem::take(&mut self.b.noise);
        noise.retain(|n| !self.expected.iter().any(|e| n.contains(e)));
        noise.sort();
        noise.dedup();
        for n in noise {
            let n: String = n.chars().take(500).collect();
            eprintln!("FAIL {}: {n}", self.name);
            self.found.push(format!("{}: {n}", self.name));
        }
        Ok((self.checks, self.found))
    }
}
