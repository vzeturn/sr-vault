//! The page in a real browser, against the mock API: every flow, and every screen measured in four widths and two looks.
//! The tests are ignored in a normal run, because they need a browser and a build. README.md of this crate has the command.
//!
//! SV_BROWSER: path of a Chromium or its headless shell. SV_DIST: a build with the feature "mock".
//! SV_RELEASE: a release build. SV_AXE: axe.min.js of axe-core. SV_SHOTS: folder for pictures, not needed.
//! SV_PARTS=release: the screens as a release shows them, without the parts that are switched off.
//! SV_ONLY: only the cases with this text in their name. SV_BROWSER_ARGS: more arguments, for example --no-sandbox.
mod cdp;
mod keys;
mod layout;
mod microsoft;
mod page;
mod parts;
mod ready;
mod serve;
mod signin;
mod vault;
mod work;

use cdp::{Browser, Out, text};
use page::{Kit, Page};
use serve::Server;
use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

/// One browser with its servers. Several work side by side, each on its own cases.
pub struct Run<'a> {
    b: Browser,
    kit: &'a Kit,
    server: Server,
    /// Does not allow the Microsoft page to connect to Microsoft.
    shut: Server,
    checks: usize,
    found: Vec<String>,
}

pub type Case = (&'static str, fn(&mut Run) -> Out);

impl Run<'_> {
    pub fn page(&mut self, name: &str, f: impl FnOnce(&mut Page) -> Out) -> Out {
        self.on(false, name, f)
    }
    pub fn on(&mut self, shut: bool, name: &str, f: impl FnOnce(&mut Page) -> Out) -> Out {
        let server = if shut { &self.shut } else { &self.server };
        let mut p = Page::new(&mut self.b, self.kit, server, name)?;
        if let Err(e) = f(&mut p) {
            p.ok(&format!("stopped: {e}"), false);
        }
        let (checks, found) = p.close()?;
        self.checks += checks;
        self.found.extend(found);
        Ok(())
    }
}

fn path(name: &str) -> Out<PathBuf> {
    let path = std::env::var_os(name).ok_or(format!("{name} is not set"))?;
    std::fs::canonicalize(path).map_err(text(name))
}

/// Runs the cases on several browsers and lists everything that was found.
fn all(dist: &str, cases: &[Case]) -> Out {
    let (browser, dist) = (path("SV_BROWSER")?, path(dist)?);
    let kit = Kit {
        axe: std::fs::read_to_string(path("SV_AXE")?).map_err(text("axe"))?,
        shots: std::env::var_os("SV_SHOTS").map(PathBuf::from),
    };
    if let Some(f) = &kit.shots {
        std::fs::create_dir_all(f).map_err(text("pictures"))?;
    }
    let only = std::env::var("SV_ONLY").unwrap_or_default();
    let cases: Vec<&Case> = cases.iter().filter(|(n, _)| n.contains(&only)).collect();
    let next = AtomicUsize::new(0);
    let total = Mutex::new((0, vec![]));
    let work = |number: usize| -> Out {
        let name = format!("sv-ui-browser-{}-{number}", std::process::id());
        let mut run = Run {
            b: Browser::start(&browser, std::env::temp_dir().join(name))?,
            kit: &kit,
            server: Server::start(dist.clone(), true)?,
            shut: Server::start(dist.clone(), false)?,
            checks: 0,
            found: vec![],
        };
        let mut end = Ok(());
        while let Some((name, case)) = cases.get(next.fetch_add(1, Ordering::Relaxed)) {
            end = case(&mut run).map_err(|e| format!("{name}: {e}"));
            if end.is_err() {
                break;
            }
        }
        if let Ok(mut t) = total.lock() {
            t.0 += run.checks;
            t.1.append(&mut run.found);
        }
        end
    };
    let broken: Vec<String> = std::thread::scope(|s| {
        let threads: Vec<_> = (0..cases.len().min(4))
            .map(|n| s.spawn(move || work(n)))
            .collect();
        let ends = threads.into_iter().map(|t| t.join());
        ends.filter_map(|e| match e {
            Ok(end) => end.err(),
            Err(_) => Some("a thread stopped".into()),
        })
        .collect()
    });
    let (checks, mut found) = total.into_inner().map_err(text("result"))?;
    found.extend(broken);
    eprintln!(
        "{} cases, {checks} checks, {} findings",
        cases.len(),
        found.len()
    );
    assert!(found.is_empty(), "\n{}", found.join("\n"));
    assert!(checks > 0, "nothing was checked");
    Ok(())
}

#[test]
#[ignore = "needs a browser and a mock build"]
fn flows() -> Out {
    let cases: Vec<Case> = [
        vault::CASES,
        work::CASES,
        signin::CASES,
        microsoft::CASES,
        ready::CASES,
        parts::CASES,
    ]
    .concat();
    all("SV_DIST", &cases)
}

#[test]
#[ignore = "needs a browser and a mock build"]
fn every_screen_measured() -> Out {
    all("SV_DIST", &layout::cases())
}

/// Case 17: the build that is shipped starts under the CSP, and has no mock.
#[test]
#[ignore = "needs a browser and a release build"]
fn release_build() -> Out {
    fn start(run: &mut Run) -> Out {
        run.page("release", |p| {
            // The test server has no vault behind it.
            p.expect_noise("502 (Bad Gateway)");
            p.open("/?mock=empty")?;
            let asked = p.server.take_asked();
            p.ok(
                "asks the server, not a mock",
                asked.iter().any(|a| a == "/api/v1/status"),
            );
            let away = p.until(|p| {
                let text = p.eval_text("document.body.innerText")?;
                Ok(text.contains("Không kết nối được với máy chủ"))
            });
            p.ok("says that the server is away", away);
            let probe = p.eval("typeof window.probe")?;
            p.ok("no page side of the tests", probe == "undefined");
            Ok(())
        })
    }
    all("SV_RELEASE", &[("release", start)])
}
