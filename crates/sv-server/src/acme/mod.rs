//! The certificate of this server by ACME (RFC 8555) with tls-alpn-01, fetched again before it ends. Settings, account
//! and progress are private files beside the TLS files, not records of the vault: a sealed vault renews too.
mod challenge;
mod http;
mod order;

pub use challenge::{ALPN, Challenges};

use crate::error::Fail;
use crate::setup::remove;
use crate::state::App;
use crate::tls::{read_private, write_private};
use base64::Engine as _;
use base64::engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig};
use base64::engine::{DecodePaddingMode, general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;
use sv_core::{AuditEvent, Context};
use sv_types::{AcmeInput, AcmeState, Outcome, Severity, TimeMs, Warning};
use tokio::sync::{Notify, watch};
use zeroize::{Zeroize as _, Zeroizing};

const SETTINGS: &str = "acme.json";
const ACCOUNT: &str = "acme-account.json";
const PROGRESS: &str = "acme-state.json";

const SAVE: &str = "tls.acme";
const ORDER_ACTION: &str = "tls.acme.order";
const ALERT: &str = "tls.acme.alert";

const HOUR: i64 = 3_600_000;
const DAY: i64 = 24 * HOUR;
/// The longest a whole order may take.
const ORDER: Duration = Duration::from_secs(300);
/// How often it is looked whether something is owed.
const LOOK: Duration = Duration::from_secs(60);
/// Shorter binding keys are no keys.
const KEY_MIN: usize = 16;

#[derive(Default)]
pub struct Acme {
    /// The answers that the listener gives while an order is open.
    pub challenges: Challenges,
    /// Something changed: look now.
    pub wake: Notify,
    /// One change of the files at a time.
    files: Mutex<()>,
    /// One order at a time.
    running: tokio::sync::Mutex<()>,
    /// Read once, then this is what counts: a disk that cannot be written does not start an order every minute.
    progress: Mutex<Option<Progress>>,
}

fn held<T>(lock: &Mutex<T>) -> MutexGuard<'_, T> {
    lock.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What the owner saved. One file, written in one step, so the key and its id always belong together.
#[derive(Clone, Serialize, Deserialize)]
struct Settings {
    directory_url: String,
    email: String,
    eab_key_id: String,
    /// base64url; empty without external account binding.
    eab_key: String,
    ca_pem: String,
    /// New at every save: an order of older settings is not used.
    revision: String,
}

impl Drop for Settings {
    fn drop(&mut self) {
        self.eab_key.zeroize();
    }
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default)]
struct Progress {
    /// Of the certificate that came by ACME, with the directory and names it was ordered with.
    fingerprint: String,
    directory: String,
    issued_names: Vec<String>,
    renew_at: TimeMs,
    not_before: TimeMs,
    not_after: TimeMs,
    /// The names of the last attempt that failed.
    tried_names: Vec<String>,
    failures: u32,
    failing_since: Option<TimeMs>,
    next_try: TimeMs,
    error: String,
    problem: String,
    alerted: bool,
}

impl Progress {
    fn settle(&mut self) {
        self.failures = 0;
        self.failing_since = None;
        self.next_try = 0;
        self.tried_names.clear();
        self.error.clear();
        self.problem.clear();
        self.alerted = false;
    }
}

/// Why an order gave no certificate: a fixed word, and the kind of problem that the server told.
struct Reason {
    code: &'static str,
    problem: String,
}

impl Reason {
    fn new(code: &'static str) -> Self {
        Self {
            code,
            problem: String::new(),
        }
    }
}

struct Job {
    settings: Settings,
    names: Vec<String>,
    binding_key: Option<Zeroizing<Vec<u8>>>,
    /// Nothing can be sent, and this is why.
    blocked: Option<&'static str>,
}

enum Saved {
    Off,
    On(Settings),
    /// There is something, and what it says is not known. Nothing is ordered until it is saved again or turned off.
    Broken,
}

fn saved(app: &App) -> Saved {
    let file = app.tls.dir().join(SETTINGS);
    if matches!(file.try_exists(), Ok(false)) {
        return Saved::Off;
    }
    let text = read_private(&file).ok();
    match text.and_then(|t| serde_json::from_str(&t).ok()) {
        Some(settings) => Saved::On(settings),
        None => Saved::Broken,
    }
}

fn progress(app: &App) -> Progress {
    held(&app.acme.progress)
        .get_or_insert_with(|| {
            let text = read_private(&app.tls.dir().join(PROGRESS)).ok();
            text.and_then(|t| serde_json::from_str(&t).ok())
                .unwrap_or_default()
        })
        .clone()
}

/// Callers hold the lock of the files.
fn keep(app: &App, new: Progress) {
    let written = serde_json::to_vec(&new)
        .map_err(std::io::Error::from)
        .and_then(|text| write_private(&app.tls.dir().join(PROGRESS), &text));
    if let Err(e) = written {
        tracing::error!(kind = %e.kind(), "the progress of ACME cannot be written");
    }
    *held(&app.acme.progress) = Some(new);
}

/// The names the certificate is for, in the order they are compared in. None told: empty.
fn names(app: &App) -> Vec<String> {
    let mut names = app.tls.address.told_names();
    names.sort();
    names
}

fn in_use(app: &App) -> String {
    app.tls
        .info()
        .map(|i| i.fingerprint_sha256)
        .unwrap_or_default()
}

fn record(app: &App, ctx: &Context, event: AuditEvent) -> Result<(), Fail> {
    app.vault.record(ctx, event)?;
    Ok(())
}

/// For what the vault does by itself: the work goes on where the record cannot be written.
fn note(app: &App, event: AuditEvent) {
    if let Err(e) = record(app, &Context::system("acme"), event) {
        tracing::error!(code = e.code, "a record about ACME cannot be written");
    }
}

fn valid_email(email: &str) -> bool {
    let plain = |c: char| !c.is_whitespace() && !c.is_control() && !"<>,;:\"".contains(c);
    let parts: Vec<&str> = email.split('@').collect();
    email.len() <= 254
        && email.chars().all(plain)
        && matches!(parts.as_slice(), [a, b] if !a.is_empty() && !b.is_empty())
}

/// The binding key as CAs hand it out: base64url, with or without padding, or the older alphabet.
fn decode_key(text: &str) -> Option<Zeroizing<Vec<u8>>> {
    const EITHER: GeneralPurposeConfig =
        GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent);
    let url = GeneralPurpose::new(&base64::alphabet::URL_SAFE, EITHER);
    let standard = GeneralPurpose::new(&base64::alphabet::STANDARD, EITHER);
    let key = url.decode(text).or_else(|_| standard.decode(text));
    key.ok().map(Zeroizing::new).filter(|k| k.len() >= KEY_MIN)
}

/// Checks and saves. The certificate is ordered right after, by [`run`].
pub fn save(app: &App, ctx: &Context, input: &AcmeInput) -> Result<AcmeState, Fail> {
    let bad = |why| Err(Fail::invalid_because(why));
    if names(app).is_empty() {
        return bad("Set the address of this server first: the certificate is for it.");
    }
    let directory_url = input.directory_url.trim();
    if http::directory(directory_url).is_none() {
        return bad("The directory address starts with https:// and holds no user name and no #.");
    }
    let email = input.email.trim();
    if !email.is_empty() && !valid_email(email) {
        return bad("That is no e-mail address.");
    }
    let id = input.eab_key_id.trim();
    if id.len() > 256 || !id.chars().all(|c| c.is_ascii_graphic()) {
        return bad("The key id of the external account binding is not valid.");
    }
    let ca_pem = input.ca_pem.trim();
    if ca_pem.len() > 64 * 1024 || http::roots(ca_pem).is_none() {
        return bad(
            "Paste the certificate of the CA that signed the certificate of the ACME server, as PEM.",
        );
    }
    {
        let _files = held(&app.acme.files);
        let typed = input.eab_hmac_key.trim();
        let eab_key = match (id.is_empty(), typed.is_empty()) {
            (true, true) => String::new(),
            (true, false) => return bad("A binding key needs its key id."),
            (false, true) => match saved(app) {
                Saved::On(old) if old.eab_key_id == id && !old.eab_key.is_empty() => {
                    old.eab_key.clone()
                }
                _ => return bad("Type the binding key of this key id."),
            },
            (false, false) => match decode_key(typed) {
                Some(key) => URL_SAFE_NO_PAD.encode(&*key),
                None => return bad("The binding key is base64 and at least 16 bytes long."),
            },
        };
        let new = Settings {
            directory_url: directory_url.to_owned(),
            email: email.to_owned(),
            eab_key_id: id.to_owned(),
            eab_key,
            ca_pem: ca_pem.to_owned(),
            revision: uuid::Uuid::new_v4().to_string(),
        };
        let event = |outcome| {
            AuditEvent::new(SAVE, outcome)
                .detail("on", true)
                .detail("directory", directory_url)
                .detail("eab_key_id", id)
        };
        record(app, ctx, event(Outcome::Success))?;
        let written = serde_json::to_vec(&new)
            .map(Zeroizing::new)
            .map_err(std::io::Error::from)
            .and_then(|text| write_private(&app.tls.dir().join(SETTINGS), &text));
        if let Err(e) = written {
            record(app, ctx, event(Outcome::Failure))?;
            return Err(crate::dispatch::disk(e));
        }
        // Tried again at once. A failure that goes on keeps its beginning, for the alert.
        let mut now = progress(app);
        now.next_try = 0;
        now.error.clear();
        now.problem.clear();
        keep(app, now);
    }
    crate::outbound::refresh(app);
    app.acme.wake.notify_one();
    Ok(state(app))
}

/// The certificate in use stays; nothing is renewed any more.
pub fn turn_off(app: &App, ctx: &Context) -> Result<AcmeState, Fail> {
    off(app, ctx, &held(&app.acme.files), "turned off")?;
    crate::outbound::refresh(app);
    Ok(state(app))
}

/// A certificate from outside takes the place of ACME. No order that is under way can come after it.
pub fn replaced<T>(
    app: &App,
    ctx: &Context,
    exchange: impl FnOnce() -> Result<T, Fail>,
) -> Result<T, Fail> {
    let done = {
        let files = held(&app.acme.files);
        let done = exchange()?;
        off(app, ctx, &files, "certificate imported")?;
        done
    };
    crate::outbound::refresh(app);
    Ok(done)
}

/// Nothing to do when it is off already. `why` goes to the audit.
fn off(app: &App, ctx: &Context, _files: &MutexGuard<'_, ()>, why: &str) -> Result<(), Fail> {
    if matches!(saved(app), Saved::Off) {
        return Ok(());
    }
    let event = |outcome| {
        AuditEvent::new(SAVE, outcome)
            .detail("on", false)
            .detail("reason", why)
    };
    record(app, ctx, event(Outcome::Success))?;
    // The settings go first: whatever stays after them does nothing.
    if let Err(e) = remove(&app.tls.dir().join(SETTINGS)) {
        record(app, ctx, event(Outcome::Failure))?;
        return Err(crate::dispatch::disk(e));
    }
    for file in [ACCOUNT, PROGRESS] {
        if let Err(e) = remove(&app.tls.dir().join(file)) {
            tracing::warn!(kind = %e.kind(), file, "a file of ACME stays");
        }
    }
    *held(&app.acme.progress) = Some(Progress::default());
    Ok(())
}

#[must_use]
pub fn state(app: &App) -> AcmeState {
    let s = match saved(app) {
        Saved::Off => return AcmeState::default(),
        Saved::Broken => {
            return AcmeState {
                on: true,
                error: "settings".into(),
                ..AcmeState::default()
            };
        }
        Saved::On(s) => s,
    };
    let p = progress(app);
    let current = !p.fingerprint.is_empty() && p.fingerprint == in_use(app);
    let next = if p.failures > 0 {
        Some(p.next_try).filter(|t| *t > 0)
    } else {
        current.then_some(p.renew_at)
    };
    AcmeState {
        on: true,
        directory_url: s.directory_url.clone(),
        email: s.email.clone(),
        eab_key_id: s.eab_key_id.clone(),
        has_eab_key: !s.eab_key.is_empty(),
        ca_pem: s.ca_pem.clone(),
        in_use: current,
        next_order: next,
        failing_since: p.failing_since,
        error: p.error,
        problem: p.problem,
    }
}

/// The server the outbound firewall lets the vault reach.
#[must_use]
pub fn server(app: &App) -> Option<crate::outbound::Server> {
    match saved(app) {
        Saved::On(s) => http::directory(&s.directory_url),
        _ => None,
    }
}

/// Two thirds of the life. For 90 days and more that is at least 30 days before the end. A certificate that is near its
/// end already is not ordered again at once.
fn renew_at(not_before: TimeMs, not_after: TimeMs, now: TimeMs) -> TimeMs {
    let life = not_after.saturating_sub(not_before).max(0);
    let due = not_before.saturating_add(life / 3 * 2);
    due.max(now.saturating_add((life / 3).min(HOUR)))
}

/// 1 h after the first failure, doubling to a day. A certificate that ends soon is tried more often: an eighth of the
/// time left, and at least every 5 minutes to 1 h.
fn pause(failures: u32, left: Option<i64>) -> i64 {
    let usual = (HOUR << failures.saturating_sub(1).min(5)).min(DAY);
    let soon = left.map_or(DAY, |l| (l / 8).clamp(HOUR / 12, DAY));
    usual.min(soon)
}

/// After a failure, for the same names. A wait longer than the longest one means the clock was set back.
fn paused(p: &Progress, names: &[String], now: TimeMs) -> bool {
    p.failures > 0 && p.tried_names == names && now < p.next_try && p.next_try - now <= DAY
}

/// Looks once whether a certificate is owed, and orders it. The answer of [`run`] to time and to changes.
pub async fn turn(app: &Arc<App>) {
    let _one = app.acme.running.lock().await;
    let a = Arc::clone(app);
    let Ok(Some(job)) = tokio::task::spawn_blocking(move || prepare(&a)).await else {
        return;
    };
    let done = tokio::time::timeout(ORDER, order::run(app, &job)).await;
    let done = done.unwrap_or_else(|_| Err(Reason::new("timeout")));
    let a = Arc::clone(app);
    if tokio::task::spawn_blocking(move || finish(&a, &job, done))
        .await
        .is_err()
    {
        tracing::error!("the end of an ACME order stopped with a panic");
    }
}

fn prepare(app: &App) -> Option<Job> {
    let job = owed(app);
    alert(app);
    if job.is_some() {
        crate::outbound::refresh(app);
    }
    job
}

fn owed(app: &App) -> Option<Job> {
    let _files = held(&app.acme.files);
    let Saved::On(settings) = saved(app) else {
        return None;
    };
    let names = names(app);
    let mut p = progress(app);
    let now = app.now();
    let changed = p.directory != settings.directory_url
        || p.issued_names != names
        || p.fingerprint != in_use(app);
    if !changed && now < p.renew_at {
        // What failed is not wanted any more, for example the settings are the old ones again.
        if p.failures > 0 {
            p.settle();
            keep(app, p);
        }
        return None;
    }
    if paused(&p, &names, now) {
        return None;
    }
    let binding_key = decode_key(&settings.eab_key);
    let blocked = if names.is_empty() {
        Some("address")
    } else if !settings.eab_key_id.is_empty() && binding_key.is_none() {
        Some("settings")
    } else {
        None
    };
    Some(Job {
        settings,
        names,
        binding_key,
        blocked,
    })
}

fn finish(app: &App, job: &Job, done: Result<order::Issued, Reason>) {
    {
        let _files = held(&app.acme.files);
        let same = matches!(saved(app), Saved::On(s) if s.revision == job.settings.revision);
        if !same || names(app) != job.names {
            // Saved again, turned off, or another address since the order began: its certificate is not wanted.
            let event = AuditEvent::new(ORDER_ACTION, Outcome::Failure)
                .detail("reason", "superseded")
                .detail("names", job.names.join(", "));
            note(app, event);
            app.acme.wake.notify_one();
            return;
        }
        match done {
            Ok(issued) => {
                if let Err(reason) = install(app, job, &issued) {
                    failed(app, job, &reason);
                }
            }
            Err(reason) => failed(app, job, &reason),
        }
    }
    alert(app);
}

/// The record comes first: without it the certificate in use stays.
fn install(app: &App, job: &Job, issued: &order::Issued) -> Result<(), Reason> {
    let mut p = progress(app);
    let renewal = !p.fingerprint.is_empty() && p.fingerprint == in_use(app);
    let event = AuditEvent::new(ORDER_ACTION, Outcome::Success)
        .detail("kind", if renewal { "renewal" } else { "first" })
        .detail("names", job.names.join(", "))
        .detail("directory", job.settings.directory_url.as_str())
        .detail("not_after", issued.not_after);
    record(app, &Context::system("acme"), event).map_err(|_| Reason::new("audit"))?;
    app.tls.install(&issued.pem).map_err(|e| {
        tracing::error!(error = %e, "the new certificate cannot be stored");
        Reason::new("files")
    })?;
    p.settle();
    p.fingerprint = in_use(app);
    p.directory.clone_from(&job.settings.directory_url);
    p.issued_names.clone_from(&job.names);
    p.not_before = issued.not_before;
    p.not_after = issued.not_after;
    p.renew_at = renew_at(issued.not_before, issued.not_after, app.now());
    keep(app, p);
    Ok(())
}

fn failed(app: &App, job: &Job, reason: &Reason) {
    let event = AuditEvent::new(ORDER_ACTION, Outcome::Failure)
        .detail("reason", reason.code)
        .detail("problem", reason.problem.as_str())
        .detail("names", job.names.join(", "))
        .detail("directory", job.settings.directory_url.as_str());
    note(app, event);
    tracing::warn!(reason = reason.code, problem = %reason.problem, "no certificate by ACME");
    let mut p = progress(app);
    let now = app.now();
    p.failures = p.failures.saturating_add(1);
    p.failing_since.get_or_insert(now);
    p.next_try = now.saturating_add(pause(p.failures, left(app)));
    p.tried_names.clone_from(&job.names);
    reason.code.clone_into(&mut p.error);
    p.problem.clone_from(&reason.problem);
    keep(app, p);
}

/// Time left of the certificate in use.
fn left(app: &App) -> Option<i64> {
    app.tls.info().ok().map(|i| i.not_after - app.now())
}

/// Failing for 3 days, or so long that the certificate in use ends within 7: somebody has to look.
fn overdue(app: &App, p: &Progress) -> bool {
    p.failures > 0
        && (p.failing_since.is_some_and(|t| app.now() - t >= 3 * DAY)
            || left(app).is_none_or(|l| l <= 7 * DAY))
}

/// Told once for each time it goes wrong.
fn alert(app: &App) {
    let _files = held(&app.acme.files);
    if !matches!(saved(app), Saved::On(_)) {
        return;
    }
    let mut p = progress(app);
    if p.alerted || !overdue(app, &p) {
        return;
    }
    note(
        app,
        AuditEvent::new(ALERT, Outcome::Failure).detail("reason", p.error.as_str()),
    );
    tracing::warn!(reason = %p.error, "the certificate by ACME has not been renewed for a while");
    p.alerted = true;
    keep(app, p);
}

/// For the dashboard.
pub fn warnings(app: &App, out: &mut Vec<Warning>) {
    let (severity, message) = match saved(app) {
        Saved::Off => return,
        Saved::Broken => (
            Severity::Warning,
            "The saved settings of ACME cannot be read, so the certificate is not renewed.",
        ),
        Saved::On(_) => {
            if !overdue(app, &progress(app)) {
                return;
            }
            let soon = left(app).is_none_or(|l| l <= 7 * DAY);
            (
                if soon {
                    Severity::Critical
                } else {
                    Severity::Warning
                },
                "The certificate cannot be fetched by ACME. The one in use stays until its end.",
            )
        }
    };
    out.push(Warning {
        severity,
        code: "acme_failing".into(),
        message: message.into(),
    });
}

/// A certificate by ACME that is renewed in time may live for hours: how near its end is worth a warning.
#[must_use]
pub fn short_notice(app: &App) -> Option<i64> {
    let Saved::On(_) = saved(app) else {
        return None;
    };
    let p = progress(app);
    let life = p.not_after - p.not_before;
    (p.failures == 0 && p.fingerprint == in_use(app)).then(|| (life / 4).min(7 * DAY))
}

/// Ends with the server. An order that is open then ends at once, and its challenge answers with it.
pub async fn run(app: Arc<App>, mut stopped: watch::Receiver<bool>) {
    let mut ticks = tokio::time::interval(LOOK);
    loop {
        tokio::select! {
            _ = stopped.wait_for(|s| *s) => return,
            _ = ticks.tick() => {}
            () = app.acme.wake.notified() => {}
        }
        tokio::select! {
            _ = stopped.wait_for(|s| *s) => return,
            () = turn(&app) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{DAY, HOUR, Progress, decode_key, pause, paused, renew_at, valid_email};
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;

    #[test]
    fn renewal_at_two_thirds_and_never_later_than_30_days_before_the_end() {
        for days in [90, 91, 180, 397] {
            let end = days * DAY;
            let due = renew_at(0, end, 0);
            assert_eq!(due, end / 3 * 2);
            assert!(end - due >= 30 * DAY, "{days}");
        }
        assert_eq!(renew_at(0, DAY, 0), DAY / 3 * 2);
    }

    #[test]
    fn a_certificate_near_its_end_is_not_ordered_again_at_once() {
        assert_eq!(renew_at(0, 90 * DAY, 89 * DAY), 89 * DAY + HOUR);
        assert_eq!(renew_at(0, HOUR, HOUR), HOUR + HOUR / 3);
        // An end before the start is no life at all: due at the start.
        assert_eq!(renew_at(DAY, 0, 5), DAY);
    }

    #[test]
    fn the_wait_doubles_to_a_day() {
        let hours: Vec<i64> = (1..9).map(|n| pause(n, None) / HOUR).collect();
        assert_eq!(hours, [1, 2, 4, 8, 16, 24, 24, 24]);
        assert_eq!(pause(u32::MAX, None), DAY);
        assert_eq!(pause(u32::MAX, Some(30 * DAY)), DAY);
    }

    #[test]
    fn a_certificate_that_ends_soon_is_tried_more_often() {
        assert_eq!(pause(4, Some(8 * HOUR)), HOUR);
        assert_eq!(pause(9, Some(DAY)), 3 * HOUR);
        assert_eq!(pause(1, Some(8 * DAY)), HOUR);
        assert_eq!(pause(4, Some(0)), HOUR / 12);
        assert_eq!(pause(4, Some(-DAY)), HOUR / 12);
    }

    #[test]
    fn a_pause_ends_with_other_names_and_with_a_clock_set_back() {
        let names = vec!["vault.example.com".to_owned()];
        let p = Progress {
            failures: 1,
            tried_names: names.clone(),
            next_try: 10 * DAY + HOUR,
            ..Progress::default()
        };
        assert!(paused(&p, &names, 10 * DAY));
        assert!(!paused(&p, &names, 10 * DAY + HOUR));
        assert!(!paused(&p, &[], 10 * DAY));
        assert!(!paused(&p, &names, 0));
    }

    #[test]
    fn a_binding_key_is_base64_and_long_enough() {
        let made_up: Vec<u8> = (0..16).collect();
        let key = URL_SAFE_NO_PAD.encode(made_up);
        assert_eq!(decode_key(&key).map(|k| k.len()), Some(16));
        assert_eq!(decode_key(&format!("{key}==")).map(|k| k.len()), Some(16));
        for bad in [
            "",
            "AAEC",
            "not base64 at all, but long",
            "@@@@@@@@@@@@@@@@@@@@@@@@",
        ] {
            assert!(decode_key(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn an_email_is_one_address() {
        assert!(valid_email("it@example.com"));
        for bad in [
            "",
            "it",
            "it@",
            "@example.com",
            "a@b@c",
            "a b@example.com",
            "a@b,c@d",
        ] {
            assert!(!valid_email(bad), "{bad}");
        }
    }
}
