//! A Chromium in the container of the test machine, driven over a pipe: it clicks and types as a person does.
use crate::Res;
use crate::vm::Host;
use serde_json::{Value, json};
use std::io::{BufRead as _, BufReader, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin};
use std::sync::mpsc::{Receiver, channel};
use std::time::{Duration, Instant};

pub struct Browser<'a> {
    h: &'a Host,
    child: Child,
    to: ChildStdin,
    from: Receiver<Value>,
    session: String,
    last: u64,
    base: String,
    pictures: PathBuf,
    patience: Duration,
    /// Requests to another host, errors of the page and broken rules of the content policy.
    bad: Vec<String>,
}

impl Drop for Browser<'_> {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = self.h.c.succeeds(&["pkill", "-9", "chromium"]);
    }
}

impl<'a> Browser<'a> {
    /// An empty browser on the first page. Downloads go to the folder `downloads`, pictures to `pictures` on this machine.
    pub fn open(h: &'a Host, port: u16, downloads: &str, pictures: &Path) -> Res<Self> {
        h.c.run(&["rm", "-rf", "/vm/browser", downloads])?;
        h.c.run(&["mkdir", "-p", downloads])?;
        // The browser reads its orders from file 3 and answers on file 4.
        let mut child = h.c.spawn(&[
            "sh",
            "-c",
            "exec \"$0\" \"$@\" 3<&0 4>&1 </dev/null >/dev/null 2>&1",
            "chromium",
            "--headless",
            "--no-sandbox",
            "--disable-gpu",
            "--no-first-run",
            "--disable-background-networking",
            "--ignore-certificate-errors",
            "--window-size=1280,900",
            "--user-data-dir=/vm/browser",
            "--remote-debugging-pipe",
        ])?;
        let to = child.stdin.take().ok_or("no way to the browser")?;
        let out = child.stdout.take().ok_or("no way from the browser")?;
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
            h,
            child,
            to,
            from,
            session: String::new(),
            last: 0,
            base: format!("https://127.0.0.1:{port}/"),
            pictures: pictures.to_owned(),
            patience: h.scale(120),
            bad: Vec::new(),
        };
        let allow = json!({ "behavior": "allow", "downloadPath": downloads });
        b.order("Browser.setDownloadBehavior", allow)?;
        let page = b.order("Target.createTarget", json!({ "url": "about:blank" }))?;
        let open = json!({ "targetId": page["targetId"], "flatten": true });
        let session = b.order("Target.attachToTarget", open)?;
        b.session = session["sessionId"].as_str().ok_or("no page")?.to_owned();
        for part in ["Page", "Runtime", "Log", "Network"] {
            b.order(&format!("{part}.enable"), json!({}))?;
        }
        b.order("Page.navigate", json!({ "url": b.base }))?;
        Ok(b)
    }

    fn order(&mut self, method: &str, params: Value) -> Res<Value> {
        self.last += 1;
        let mut order = json!({ "id": self.last, "method": method, "params": params });
        if !self.session.is_empty() {
            order["sessionId"] = json!(self.session);
        }
        let mut text = serde_json::to_vec(&order)?;
        text.push(0);
        self.to.write_all(&text)?;
        let end = Instant::now() + self.patience;
        loop {
            let left = end.saturating_duration_since(Instant::now());
            let message = self
                .from
                .recv_timeout(left)
                .map_err(|e| format!("the browser does not answer to {method}: {e}"))?;
            if message["id"] == self.last {
                if message["error"].is_null() {
                    return Ok(message["result"].clone());
                }
                return Err(format!("{method}: {}", message["error"]["message"]).into());
            }
            self.note(&message);
        }
    }

    fn note(&mut self, message: &Value) {
        self.bad.extend(fault(&self.base, message));
    }

    /// Nothing from another host, nothing against the content policy, no page that broke.
    pub fn was_clean(&self) -> Res<()> {
        if self.bad.is_empty() {
            return Ok(());
        }
        Err(self.bad.join("; ").into())
    }

    fn js(&mut self, code: &str) -> Res<Value> {
        let ask = json!({ "expression": code, "returnByValue": true, "awaitPromise": true });
        let r = self.order("Runtime.evaluate", ask)?;
        if r["exceptionDetails"].is_null() {
            return Ok(r["result"]["value"].clone());
        }
        Err("the page refused a question of the test".into())
    }

    /// Waits for a value that is not null and not false. `what` is for the report, so it holds no secret.
    pub fn wait(&mut self, what: &str, code: &str) -> Res<Value> {
        let end = Instant::now() + self.patience;
        loop {
            let v = self.js(code)?;
            if !v.is_null() && v != false {
                return Ok(v);
            }
            if Instant::now() > end {
                self.picture("failed")?;
                // Headings and messages only: fields and lists may hold what was typed.
                let seen = self.js(
                    "[...document.querySelectorAll('h1, h2, [role=alert], [role=status]')].map(e => e.textContent.trim()).join(' | ')",
                )?;
                return Err(format!("the page never came to: {what}; it shows {seen}").into());
            }
            std::thread::sleep(Duration::from_millis(200));
        }
    }

    /// Clicks with the mouse, once nothing lies over the element any more. `element` is JavaScript.
    fn click(&mut self, what: &str, element: &str) -> Res<()> {
        let place = format!(
            "(() => {{ const e = {element}; if (!e || e.disabled) return null; e.scrollIntoView({{ block: 'center' }});
              const r = e.getBoundingClientRect(), x = r.x + r.width / 2, y = r.y + r.height / 2;
              const top = document.elementFromPoint(x, y);
              return r.width && top && (e.contains(top) || top.contains(e)) ? [x, y] : null; }})()"
        );
        let at = self.wait(what, &place)?;
        for kind in ["mouseMoved", "mousePressed", "mouseReleased"] {
            let button =
                json!({ "type": kind, "x": at[0], "y": at[1], "button": "left", "clickCount": 1 });
            self.order("Input.dispatchMouseEvent", button)?;
        }
        Ok(())
    }

    /// A button, link or foldable part by the text on it; in the open dialog when there is one.
    pub fn press(&mut self, text: &str) -> Res<()> {
        let element = format!(
            "[...(document.querySelector('dialog[open], [role=dialog]') ?? document).querySelectorAll('button, a, summary')]
             .find(e => e.textContent.trim() === {0} || e.ariaLabel === {0})",
            json!(text)
        );
        self.click(&format!("a button \"{text}\""), &element)
    }

    pub fn fill(&mut self, id: &str, text: &str) -> Res<()> {
        let element = format!("document.getElementById({})", json!(id));
        self.click(&format!("the field {id}"), &element)?;
        self.js(&format!("{element}.select()"))?;
        self.order("Input.insertText", json!({ "text": text }))?;
        let typed = format!("{element}?.value === {}", json!(text));
        self.wait(&format!("the field {id} with what was typed"), &typed)?;
        Ok(())
    }

    /// The button that sends the form of this field.
    pub fn send(&mut self, id: &str) -> Res<()> {
        let element = format!(
            "document.getElementById({})?.form.querySelector('[type=submit]')",
            json!(id)
        );
        self.click(&format!("the button that sends {id}"), &element)
    }

    pub fn sees(&mut self, text: &str) -> Res<()> {
        let there = format!("document.body.textContent.includes({})", json!(text));
        self.wait(&format!("the words \"{text}\""), &there)?;
        Ok(())
    }

    /// Puts a file of the container into a file field, as a person who picks it.
    pub fn pick(&mut self, id: &str, file: &str) -> Res<()> {
        self.wait(
            &format!("the field {id}"),
            &format!("!!document.getElementById({})", json!(id)),
        )?;
        let ask = json!({ "expression": format!("document.getElementById({})", json!(id)) });
        let field = self.order("Runtime.evaluate", ask)?;
        let files = json!({ "files": [file], "objectId": field["result"]["objectId"] });
        self.order("DOM.setFileInputFiles", files).map(drop)
    }

    /// The page as it is now, for a person to look at.
    pub fn picture(&mut self, name: &str) -> Res<()> {
        let shot = self.order("Page.captureScreenshot", json!({ "format": "png" }))?;
        let data = shot["data"].as_str().ok_or("no picture")?;
        let mut c = self.h.c.spawn(&["sh", "-c", "base64 -d > /vm/page.png"])?;
        c.stdin
            .take()
            .ok_or("no way to the container")?
            .write_all(data.as_bytes())?;
        if !c.wait()?.success() {
            return Err("the picture was not written".into());
        }
        let to = self.pictures.join(format!("page-{name}.png"));
        self.h.c.copy_out("/vm/page.png", &to)
    }
}

/// A request to another host than `base`, an error of the page or a broken rule of the content policy.
fn fault(base: &str, message: &Value) -> Option<String> {
    let p = &message["params"];
    match message["method"].as_str()? {
        "Network.requestWillBeSent" => {
            let url = p["request"]["url"].as_str().unwrap_or_default();
            let own = [base, "data:", "blob:", "about:"];
            (!own.iter().any(|x| url.starts_with(x))).then(|| format!("asked for {url}"))
        }
        "Runtime.exceptionThrown" => Some(p["exceptionDetails"]["text"].to_string()),
        "Log.entryAdded" => {
            let e = &p["entry"];
            (e["level"] == "error" && e["source"] != "network").then(|| e["text"].to_string())
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::fault;
    use serde_json::{Value, json};

    fn seen(method: &str, params: &Value) -> bool {
        let message = json!({ "method": method, "params": params });
        fault("https://127.0.0.1:8050/", &message).is_some()
    }

    #[test]
    fn a_request_to_another_host_is_a_fault() {
        let ask = |url: &str| json!({ "request": { "url": url } });
        let sent = "Network.requestWillBeSent";
        assert!(!seen(sent, &ask("https://127.0.0.1:8050/api/v1/status")));
        assert!(!seen(sent, &ask("data:font/woff2;base64,AA")));
        for url in [
            "https://fonts.example.org/a.css",
            "https://127.0.0.1:80501/",
        ] {
            assert!(seen(sent, &ask(url)), "{url}");
        }
    }

    #[test]
    fn a_broken_page_and_a_broken_rule_are_faults_and_a_refused_call_is_none() {
        let thrown = json!({ "exceptionDetails": { "text": "Uncaught" } });
        assert!(seen("Runtime.exceptionThrown", &thrown));
        let entry = |source: &str, level: &str| json!({ "entry": { "source": source, "level": level, "text": "x" } });
        assert!(seen("Log.entryAdded", &entry("security", "error")));
        assert!(!seen("Log.entryAdded", &entry("network", "error")));
        assert!(!seen("Log.entryAdded", &entry("other", "info")));
        assert!(!seen("Page.loadEventFired", &json!({})));
    }
}
