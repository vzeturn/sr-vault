//! Copies outside the machine (docs/outside-copies.md): the daily backups and one signed file of
//! audit records a month go to the SFTP server of the customer. The vault only adds files there.
use crate::config_changes::{Change, Step, Write};
use crate::error::Fail;
use crate::state::App;
use crate::{backup, outbound, settings};
use aws_lc_rs::digest::{Context as Sha, SHA256};
use axum::response::Response;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::{Read, Seek};
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::sync::Arc;
use std::time::Duration;
use sv_core::{AuditEvent, Context};
use sv_rotate::secret::Secret;
use sv_rotate::sftp::{self, Failed, Place, Remote, SignIn};
use sv_types::Outcome;
use sv_types::outside::{OutsideCopy, OutsidePut, OutsideSettings, OutsideView};
use time::{Date, Month, OffsetDateTime};
use tokio::io::{AsyncRead, AsyncSeek};
use tokio::sync::watch;
use zeroize::{Zeroize, Zeroizing};

const SETTINGS: &str = "outside";
const SECRET: &str = "outside_secret";
const STATE: &str = "outside_state";
const COPY: &str = "outside.copy";
const MINUTE: i64 = 60_000;
const LONGEST_WAIT: i64 = 24 * 60;
/// The longest wait for one answer of the server.
pub(crate) const STEP: Duration = Duration::from_secs(20);

#[derive(Default)]
pub struct Outside {
    /// Held while files are sent.
    one: tokio::sync::Mutex<()>,
}

/// Kept apart from the settings: no route gives any of it back.
#[derive(Default, Serialize, Deserialize)]
struct Hidden {
    #[serde(default)]
    password: String,
    #[serde(default)]
    seed: Option<[u8; 32]>,
}

impl Drop for Hidden {
    fn drop(&mut self) {
        self.password.zeroize();
        self.seed.zeroize();
    }
}

#[derive(Clone, Default, Serialize, Deserialize)]
struct State {
    #[serde(default)]
    copies: Vec<OutsideCopy>,
    #[serde(default)]
    failures: u32,
    #[serde(default)]
    next_at: i64,
    #[serde(default)]
    last_error: Option<String>,
    /// The newest month that is closed, and its last record.
    #[serde(default)]
    archived: Option<(i32, u8, u64)>,
    /// The newest month whose file is there.
    #[serde(default)]
    sent_month: Option<(i32, u8)>,
}

fn stored(app: &App) -> Result<OutsideSettings, Fail> {
    Ok(settings::get(&app.vault, SETTINGS)?.unwrap_or_default())
}

fn hidden(app: &App) -> Result<Hidden, Fail> {
    Ok(settings::get(&app.vault, SECRET)?.unwrap_or_default())
}

/// A damaged note only means that files are sent again, which changes nothing there.
fn state(app: &App) -> Result<State, Fail> {
    let mut state: State = settings::readable(&app.vault, STATE)?.unwrap_or_default();
    // Only a month that is over is closed: else the clock ran ahead. The records after the last
    // one sent go with the next month, so none is lost.
    let this = month_of(app.now());
    if let Some((year, month, seq)) = state.archived
        && (year, month) >= this
    {
        let sent = state.sent_month.filter(|sent| *sent < this);
        let (year, month) = sent.unwrap_or_else(|| previous_month(this));
        state.archived = Some((year, month, seq));
    }
    Ok(state)
}

fn save_state(app: &App, ctx: &Context, state: &State, event: AuditEvent) -> Result<(), Fail> {
    settings::put(&app.vault, ctx, STATE, state, event)
}

/// Whether copies go to another machine.
pub fn on(app: &App) -> Result<bool, Fail> {
    Ok(stored(app)?.enabled)
}

/// For the dashboard: how often in a row, from the second time on.
pub fn failing(app: &App) -> Result<Option<u32>, Fail> {
    if !stored(app)?.enabled {
        return Ok(None);
    }
    Ok(Some(state(app)?.failures).filter(|n| *n >= 2))
}

/// The server of the target, for the list of addresses that the vault may reach.
pub(crate) fn server(app: &App) -> Option<(String, u16)> {
    let s = stored(app).ok()?;
    (!s.host.is_empty()).then_some((s.host, s.port))
}

pub fn view(app: &App) -> Result<OutsideView, Fail> {
    let (s, h, state) = (stored(app)?, hidden(app)?, state(app)?);
    Ok(OutsideView {
        settings: s,
        has_password: !h.password.is_empty(),
        public_key: h.seed.as_ref().and_then(sftp::public_line),
        copies: state.copies,
        failures: state.failures,
        last_error: state.last_error,
        archived: state.sent_month.map(|(y, m)| format!("{y:04}-{m:02}")),
    })
}

pub fn check_address(host: &str, port: u16) -> Result<(), Fail> {
    let fine = |b: u8| b.is_ascii_alphanumeric() || b".-:".contains(&b);
    if host.is_empty() || host.len() > 253 || !host.bytes().all(fine) || port == 0 {
        return Err(Fail::invalid_because("This is not a host name and a port."));
    }
    Ok(())
}

fn check(s: &OutsideSettings) -> Result<(), Fail> {
    check_address(&s.host, s.port)?;
    let user = !s.user.is_empty() && s.user.len() <= 64;
    if !user || s.user.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(Fail::invalid_because("This is not a user name."));
    }
    if !sftp::good_directory(&s.directory) {
        return Err(Fail::invalid_because("The directory may not hold \"..\"."));
    }
    Ok(())
}

/// Saves the target. `host_key` is what a person confirmed; without it nothing is sent. `asked` gives the record of the
/// change, or the answer when a second person has to approve it first.
pub fn save(
    app: &App,
    ctx: &Context,
    new: &OutsidePut,
    asked: impl FnOnce(Change<'_, OutsidePut>) -> Result<Step, Fail>,
) -> Result<Option<Response>, Fail> {
    let s = &new.settings;
    check(s)?;
    if s.enabled && s.host_key.is_empty() {
        return Err(Fail::invalid_because(
            "Confirm the host key of the server first.",
        ));
    }
    let _one = app.changes();
    let old = stored(app)?;
    let mut h = hidden(app)?;
    let before = OutsidePut {
        settings: old.clone(),
        password: Some(h.password.clone()),
    };
    let same = (&old.host, old.port, &old.user) == (&s.host, s.port, &s.user);
    match &new.password {
        Some(p) if p.len() > 512 => return Err(Fail::invalid()),
        Some(p) => {
            h.password.zeroize();
            h.password.clone_from(p);
        }
        // A password goes only to the server for which it was typed.
        None if !same => h.password.zeroize(),
        None => {}
    }
    if s.enabled && s.by_key && h.seed.is_none() {
        return Err(Fail::invalid_because("Make the key of the vault first."));
    }
    if s.enabled && !s.by_key && h.password.is_empty() {
        return Err(Fail::invalid_because("Type the password of the account."));
    }
    let after = OutsidePut {
        settings: s.clone(),
        password: Some(h.password.clone()),
    };
    let write: Write = match asked(Change {
        what: SETTINGS,
        old: &before,
        new: &after,
        secrets: &["password"],
        refs: &[],
        file: None,
    })? {
        Step::Held(answer) => return Ok(Some(answer)),
        Step::Write(write) => write,
    };
    let event = AuditEvent::new("settings.outside", Outcome::Success)
        .detail("enabled", s.enabled)
        .detail("host", &s.host)
        .detail("port", u64::from(s.port))
        .detail("user", &s.user)
        .detail("host_key", &s.host_key);
    let mut ops = vec![settings::op(SETTINGS, s)?, settings::op(SECRET, &h)?];
    // Another place has none of the files yet, and is worth a try at once. Another host key is a server built again.
    let mut state = state(app)?;
    if !same || (&old.directory, &old.host_key) != (&s.directory, &s.host_key) {
        state = State::default();
    }
    (state.failures, state.next_at, state.last_error) = (0, 0, None);
    // The first month to send is fixed now: a server that is away over the end of a month loses none.
    if s.enabled && state.archived.is_none() {
        let first = previous_month(month_of(app.now()));
        let start = month_start(first).ok_or_else(Fail::internal)?;
        let (y, m) = previous_month(first);
        state.archived = Some((y, m, last_before(app, start)?));
    }
    ops.push(settings::op(STATE, &state)?);
    let event = write.mark(event);
    ops.extend(write.ops);
    app.vault.kv_write(ctx, ops, vec![event])?;
    outbound::refresh(app);
    Ok(None)
}

/// A new key of the vault; the old one is gone then. Gives the public line.
pub fn make_key(app: &App, ctx: &Context) -> Result<String, Fail> {
    let (seed, line) = sftp::new_key().ok_or_else(Fail::internal)?;
    let _one = app.changes();
    let mut h = hidden(app)?;
    h.seed = Some(*seed);
    let event = AuditEvent::new("settings.outside_key", Outcome::Success).detail("public", &line);
    settings::put(&app.vault, ctx, SECRET, &h, event)?;
    Ok(line)
}

/// Is this an address of the vault itself? A UDP socket "connected" to it sends nothing.
fn ourselves(ip: IpAddr) -> bool {
    let any: IpAddr = match ip {
        IpAddr::V4(_) => std::net::Ipv4Addr::UNSPECIFIED.into(),
        IpAddr::V6(_) => std::net::Ipv6Addr::UNSPECIFIED.into(),
    };
    let own = UdpSocket::bind(SocketAddr::new(any, 0))
        .and_then(|s| s.connect((ip, 9)).and_then(|()| s.local_addr()));
    sv_rotate::tls::leads_back(ip) || own.is_ok_and(|a| a.ip() == ip)
}

/// The address to connect to: resolved once, and never the vault itself.
pub(crate) async fn reach(host: &str, port: u16) -> Result<String, Failed> {
    let failed = |why: &str| Failed {
        step: "address",
        why: why.to_owned(),
    };
    let found = tokio::time::timeout(STEP, tokio::net::lookup_host((host, port))).await;
    let mut found = match found {
        Ok(Ok(all)) => all.map(|a| a.ip()),
        _ => return Err(failed("the host name cannot be resolved")),
    };
    found
        .find(|ip| !ourselves(*ip))
        .map(|ip| ip.to_string())
        .ok_or_else(|| failed("the host name leads back to the vault or to no server"))
}

async fn connect(s: &OutsideSettings, h: &Hidden) -> Result<Remote, Failed> {
    // The key was chosen: without one the password does not go out in its place.
    let how = if s.by_key {
        let seed = h.seed.as_ref().ok_or_else(|| Failed {
            step: "sign in",
            why: "there is no key of the vault; make it first".to_owned(),
        })?;
        let mut copy = Zeroizing::new([0_u8; 32]);
        copy.copy_from_slice(seed);
        SignIn::Key(copy)
    } else {
        SignIn::Password(Secret::new(h.password.clone()))
    };
    let place = Place {
        host: reach(&s.host, s.port).await?,
        port: s.port,
        user: s.user.clone(),
        directory: s.directory.clone(),
        host_key: s.host_key.clone(),
        local: false,
    };
    Remote::connect(&place, how, STEP).await
}

/// The button "Test": writes 1 KiB and compares it. True: the content was read back.
pub async fn test(app: &App) -> Result<Result<bool, Failed>, Fail> {
    let (s, h) = (stored(app)?, hidden(app)?);
    check(&s)?;
    let remote = match connect(&s, &h).await {
        Ok(r) => r,
        Err(e) => return Ok(Err(e)),
    };
    let done = remote.test(app.now()).await;
    remote.close().await;
    Ok(done)
}

/// Where the files go: [`Remote`], or a folder of a test.
pub trait Sink: Sync {
    fn put<R>(
        &self,
        name: &str,
        stamp: i64,
        data: &mut R,
        size: u64,
        sha256: &str,
    ) -> impl Future<Output = Result<bool, Failed>> + Send
    where
        R: AsyncRead + AsyncSeek + Unpin + Send;
}

impl Sink for Remote {
    async fn put<R>(
        &self,
        name: &str,
        stamp: i64,
        data: &mut R,
        size: u64,
        sha256: &str,
    ) -> Result<bool, Failed>
    where
        R: AsyncRead + AsyncSeek + Unpin + Send,
    {
        Remote::put(self, name, stamp, data, size, sha256).await
    }
}

fn month_of(ms: i64) -> (i32, u8) {
    let t = OffsetDateTime::from_unix_timestamp(ms.div_euclid(1000));
    let t = t.unwrap_or(OffsetDateTime::UNIX_EPOCH);
    (t.year(), u8::from(t.month()))
}

fn next_month((y, m): (i32, u8)) -> (i32, u8) {
    if m >= 12 { (y + 1, 1) } else { (y, m + 1) }
}

fn previous_month((y, m): (i32, u8)) -> (i32, u8) {
    if m <= 1 { (y - 1, 12) } else { (y, m - 1) }
}

fn month_start((y, m): (i32, u8)) -> Option<i64> {
    let date = Date::from_calendar_date(y, Month::try_from(m).ok()?, 1).ok()?;
    Some(date.midnight().assume_utc().unix_timestamp() * 1000)
}

/// The month whose records are to be sent next, if it is over.
fn month_due(state: &State, now: i64) -> Option<(i32, u8)> {
    let this = month_of(now);
    let next = match state.archived {
        Some((y, m, _)) => next_month((y, m)),
        None => previous_month(this),
    };
    (next < this).then_some(next)
}

fn waiting(app: &App, state: &State) -> Result<Vec<sv_types::admin::BackupInfo>, Fail> {
    let all = backup::scheduled(app).map_err(crate::dispatch::disk)?;
    let sent: BTreeMap<&str, ()> = state.copies.iter().map(|c| (c.id.as_str(), ())).collect();
    Ok(all
        .into_iter()
        .filter(|b| !sent.contains_key(b.id.as_str()))
        .collect())
}

/// Is there anything to send now?
pub fn due(app: &App) -> Result<bool, Fail> {
    if !stored(app)?.enabled {
        return Ok(false);
    }
    let state = state(app)?;
    let now = app.now();
    // A try that is further away than the longest wait was noted while the clock ran ahead.
    let waits = now < state.next_at && state.next_at - now <= LONGEST_WAIT * MINUTE;
    Ok(!waits && (month_due(&state, now).is_some() || !waiting(app, &state)?.is_empty()))
}

/// The number of the last record before this time; 0 if there is none.
/// Asked with the rights of the vault: who approves a setting may have no right to read the records.
fn last_before(app: &App, ms: i64) -> Result<u64, Fail> {
    let filter = sv_core::AuditFilter {
        to: Some(ms - 1),
        ..sv_core::AuditFilter::default()
    };
    let ctx = Context::system("outside");
    let page = app.vault.audit_query(&ctx, &filter, None, 1)?;
    Ok(page.items.first().map_or(0, |r| r.seq))
}

/// The signed export of the records of one month, in a file without a name. None: it has no records.
fn month_file(
    app: &App,
    ctx: &Context,
    from: u64,
    through: u64,
) -> Result<Option<(std::fs::File, u64, String)>, Fail> {
    if through < from {
        return Ok(None);
    }
    let disk = crate::dispatch::disk;
    let dir = app.config.backups();
    crate::tls::private_dir(&dir).map_err(disk)?;
    let mut file = tempfile::tempfile_in(&dir).map_err(disk)?;
    let mut out = std::io::BufWriter::new(&mut file);
    app.vault.audit_export_part(ctx, from, through, &mut out)?;
    out.into_inner().map_err(|e| disk(e.into_error()))?;
    file.rewind().map_err(disk)?;
    let mut sha = Sha::new(&SHA256);
    let mut buf = vec![0; 64 * 1024];
    let mut size = 0;
    loop {
        let n = file.read(&mut buf).map_err(disk)?;
        if n == 0 {
            break;
        }
        sha.update(buf.get(..n).unwrap_or_default());
        size += n as u64;
    }
    let sha256 = sha
        .finish()
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    Ok(Some((file, size, sha256)))
}

fn name_of_backup(b: &sv_types::admin::BackupInfo) -> String {
    let t = OffsetDateTime::from_unix_timestamp(b.created_at.div_euclid(1000));
    let t = t.unwrap_or(OffsetDateTime::UNIX_EPOCH);
    let (y, mo, d) = (t.year(), u8::from(t.month()), t.day());
    let (h, mi, s) = (t.hour(), t.minute(), t.second());
    let print: String = b.sha256.chars().take(12).collect();
    format!("sr-vault-{y:04}{mo:02}{d:02}T{h:02}{mi:02}{s:02}Z-{print}.svbak")
}

fn internal(step: &'static str, f: &Fail) -> Failed {
    Failed {
        step,
        why: format!("the vault could not do its part ({})", f.code),
    }
}

/// Is the run still for the target that is set, and are the copies still on?
fn current(app: &App, run: &OutsideSettings) -> Result<bool, Fail> {
    let s = stored(app)?;
    Ok(s.enabled
        && (&s.host, s.port, &s.user, &s.directory, &s.host_key)
            == (
                &run.host,
                run.port,
                &run.user,
                &run.directory,
                &run.host_key,
            ))
}

/// Writes only for a run that is still current. False: it is not, and nothing was written.
fn noted(
    app: &App,
    run: &OutsideSettings,
    write: impl FnOnce() -> Result<(), Fail>,
) -> Result<bool, Fail> {
    let _one = app.changes();
    if !current(app, run)? {
        return Ok(false);
    }
    write()?;
    Ok(true)
}

/// Sends what waits, the oldest first, and notes every file. A backup that cannot be sent is noted
/// and the next one goes on; the first such failure is given back. Months close in order, so a month
/// that cannot be sent holds back the later ones.
pub async fn send<S: Sink>(app: &Arc<App>, sink: &S) -> Result<(), Failed> {
    let run = stored(app).map_err(|f| internal("state", &f))?;
    send_for(app, sink, &run).await
}

/// `run`: the settings that `sink` was made with. It ends without a word when they are not set any more.
async fn send_for<S: Sink>(app: &Arc<App>, sink: &S, run: &OutsideSettings) -> Result<(), Failed> {
    let ctx = Context::system("outside");
    let of_state = |f: Fail| internal("state", &f);
    let mut state = state(app).map_err(of_state)?;
    let all = backup::scheduled(app).map_err(|_| Failed {
        step: "backups",
        why: "the folder of the backups cannot be read".to_owned(),
    })?;
    state.copies.retain(|c| all.iter().any(|b| b.id == c.id));
    let mut failed = None;
    for b in waiting(app, &state).map_err(|f| internal("backups", &f))? {
        if !current(app, run).map_err(of_state)? {
            return Ok(());
        }
        let name = name_of_backup(&b);
        let put = match backup::open(app, &b.id) {
            Ok(file) => {
                let mut data = tokio::fs::File::from_std(file);
                sink.put(&name, app.now(), &mut data, b.bytes, &b.sha256)
                    .await
            }
            Err(f) => Err(internal("backups", &f)),
        };
        let go_on = match put {
            Ok(checked) => {
                state.copies.push(OutsideCopy {
                    id: b.id.clone(),
                    at: app.now(),
                    checked,
                });
                done(app, &ctx, run, &state, &name, checked)
            }
            Err(why) => {
                let go_on = not_sent(app, &ctx, run, &name, &why);
                failed.get_or_insert(why);
                go_on
            }
        };
        if !go_on.map_err(of_state)? {
            return Ok(());
        }
    }
    while let Some((year, month)) = month_due(&state, app.now()) {
        if !current(app, run).map_err(of_state)? {
            return Ok(());
        }
        let bounds = month_start((year, month)).zip(month_start(next_month((year, month))));
        let (start, end) = bounds.ok_or_else(|| internal("archive", &Fail::internal()))?;
        let (app2, ctx2) = (app.clone(), ctx.clone());
        let after = state.archived.map(|(_, _, seq)| seq);
        let made = tokio::task::spawn_blocking(move || {
            let after = match after {
                Some(seq) => seq,
                None => last_before(&app2, start)?,
            };
            let through = last_before(&app2, end)?.max(after);
            Ok::<_, Fail>((month_file(&app2, &ctx2, after + 1, through)?, through))
        });
        let (file, through) = made
            .await
            .map_err(|_| internal("archive", &Fail::internal()))?
            .map_err(|f| internal("archive", &f))?;
        let Some((file, size, sha256)) = file else {
            state.archived = Some((year, month, through));
            let event = AuditEvent::new(COPY, Outcome::Success).detail("no_records", true);
            let write = || save_state(app, &ctx, &state, event);
            if !noted(app, run, write).map_err(of_state)? {
                return Ok(());
            }
            continue;
        };
        let print: String = sha256.chars().take(12).collect();
        let name = format!("sr-vault-audit-{year:04}-{month:02}-{print}.jsonl");
        let mut data = tokio::fs::File::from_std(file);
        match sink.put(&name, app.now(), &mut data, size, &sha256).await {
            Ok(checked) => {
                state.archived = Some((year, month, through));
                state.sent_month = Some((year, month));
                if !done(app, &ctx, run, &state, &name, checked).map_err(of_state)? {
                    return Ok(());
                }
            }
            Err(why) => {
                if !not_sent(app, &ctx, run, &name, &why).map_err(of_state)? {
                    return Ok(());
                }
                failed.get_or_insert(why);
                break;
            }
        }
    }
    if let Some(why) = failed {
        return Err(why);
    }
    // Only a run without any failure ends the count: a file that sticks keeps the warning.
    if state.failures > 0 || state.last_error.is_some() {
        (state.failures, state.next_at, state.last_error) = (0, 0, None);
        let event = AuditEvent::new(COPY, Outcome::Success).detail("all_sent", true);
        let write = || save_state(app, &ctx, &state, event);
        noted(app, run, write).map_err(of_state)?;
    }
    Ok(())
}

fn done(
    app: &App,
    ctx: &Context,
    run: &OutsideSettings,
    state: &State,
    name: &str,
    checked: bool,
) -> Result<bool, Fail> {
    let event = AuditEvent::new(COPY, Outcome::Success)
        .detail("file", name)
        .detail("checked", checked);
    noted(app, run, || save_state(app, ctx, state, event))
}

/// The record of one file that did not go; the count is for the run (`note_failure`).
fn not_sent(
    app: &App,
    ctx: &Context,
    run: &OutsideSettings,
    name: &str,
    why: &Failed,
) -> Result<bool, Fail> {
    let event = AuditEvent::new(COPY, Outcome::Failure)
        .detail("file", name)
        .detail("step", why.step)
        .detail("why", &why.why);
    noted(app, run, || Ok(app.vault.record(ctx, event).map(drop)?))
}

/// Notes a failure and waits longer each time: 1, 2, 4 minutes and so on, at most a day.
pub fn note_failure(app: &App, why: &Failed) -> Result<(), Fail> {
    note_failure_for(app, &stored(app)?, why)
}

fn note_failure_for(app: &App, run: &OutsideSettings, why: &Failed) -> Result<(), Fail> {
    let ctx = Context::system("outside");
    let write = || {
        let mut state = state(app)?;
        state.failures = state.failures.saturating_add(1);
        let wait = (1_i64 << (state.failures - 1).min(11)).min(LONGEST_WAIT);
        state.next_at = app.now() + wait * MINUTE;
        state.last_error = Some(why.to_string());
        let event = AuditEvent::new(COPY, Outcome::Failure)
            .detail("step", why.step)
            .detail("why", &why.why);
        save_state(app, &ctx, &state, event)
    };
    noted(app, run, write).map(drop)
}

fn ready(app: &App) -> bool {
    let status = app.vault.status();
    !status.sealed
        && status.recovery.is_none()
        && status.shares_confirmed
        && !app.backups.replaced()
}

async fn turn(app: &Arc<App>) -> Result<(), Fail> {
    let Ok(_one) = app.outside.one.try_lock() else {
        return Ok(());
    };
    if !ready(app) || !due(app)? {
        return Ok(());
    }
    let (s, h) = (stored(app)?, hidden(app)?);
    let sent = match connect(&s, &h).await {
        Ok(remote) => {
            let sent = send_for(app, &remote, &s).await;
            remote.close().await;
            sent
        }
        Err(e) => Err(e),
    };
    if let Err(why) = sent {
        tracing::warn!(step = why.step, "the copy outside the machine failed");
        note_failure_for(app, &s, &why)?;
    }
    Ok(())
}

/// Looks every minute. It runs beside the other work: a server that is slow holds nothing up.
pub async fn run(app: Arc<App>, mut stopped: watch::Receiver<bool>) {
    loop {
        tokio::select! {
            () = tokio::time::sleep(Duration::from_secs(60)) => {}
            _ = stopped.changed() => return,
        }
        tokio::select! {
            turned = turn(&app) => if let Err(f) = turned {
                tracing::warn!(code = f.code, "the copy outside the machine was not looked at");
            },
            _ = stopped.changed() => return,
        }
    }
}
