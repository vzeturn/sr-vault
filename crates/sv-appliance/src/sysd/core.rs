//! State of the helper and the answers to requests.
use super::events::Events;
use super::host::{Paths, Real, boot_ms, interfaces, lease_dns, wall_ms};
use super::update::{Job, read_env, valid_upload_name, with_esp, write_env};
use super::{note, unlock};
use crate::cmd::Runner;
use crate::commit::{Commit, CommitError, Outcome};
use crate::config::{Ipv4, NetConfig, SystemConfig};
use crate::firewall::{Bans, ban_element};
use crate::proto::{
    Change, DataState, ErrorCode, Request, Response, Role, Status, UpdateSource, UpdateState,
    Verdict,
};
use crate::secret::{SecretText, password};
use crate::slots::{Boot, ESP, Slot};
use crate::store;
use crate::values::Invalid;
use semver::Version;
use std::fs;
use std::io;
use std::net::IpAddr;
use std::path::PathBuf;

const LOGIN_MS: u64 = 5 * 60 * 1000;

/// What happens after the answer was sent.
#[derive(Debug)]
pub enum After {
    Nothing,
    Power(&'static str),
    Update(Job),
}

type Answer = Result<(Response, After), Response>;

fn error(code: ErrorCode, message: impl Into<String>) -> Response {
    Response::Error {
        code,
        message: message.into(),
    }
}
fn failed(e: impl ToString) -> Response {
    error(ErrorCode::Failed, e.to_string())
}
fn done() -> Answer {
    Ok((Response::Done, After::Nothing))
}
impl From<Invalid> for Response {
    fn from(e: Invalid) -> Self {
        error(ErrorCode::Invalid, e.to_string())
    }
}
impl From<CommitError> for Response {
    fn from(e: CommitError) -> Self {
        let code = match e {
            CommitError::Invalid(_) | CommitError::WrongAddress => ErrorCode::Invalid,
            CommitError::Busy => ErrorCode::Busy,
            CommitError::NoSuchChange => ErrorCode::NotFound,
            CommitError::Apply(_) | CommitError::Store(_) => ErrorCode::Failed,
        };
        error(code, e.to_string())
    }
}

pub struct Core<R: Runner> {
    pub runner: R,
    pub paths: Paths,
    pub boot: Boot,
    pub version: Version,
    /// An update is being written.
    pub busy: bool,
    /// False in unit tests.
    pub live: bool,
    commit: Option<Commit>,
    data: DataState,
    data_key: &'static str,
    pub(super) slot: Slot,
    other_usable: bool,
    update: UpdateState,
    bans: Bans,
    last: Option<NetConfig>,
    pub(super) events: Events,
    /// DHCP name servers that the firewall lets through.
    dns: Vec<IpAddr>,
    ticks: u32,
    wrong: u32,
    next_login: u64,
    break_glass: Option<i64>,
}

impl<R: Runner> Core<R> {
    pub fn new(runner: R, paths: Paths, boot: Boot) -> Self {
        let version = fs::read_to_string(&paths.version)
            .ok()
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or(Version::new(0, 0, 0));
        Self {
            slot: boot.slot,
            runner,
            paths,
            boot,
            version,
            busy: false,
            live: true,
            commit: None,
            data: DataState::Locked,
            data_key: "key_file",
            other_usable: false,
            update: UpdateState::None,
            bans: Bans::default(),
            last: None,
            events: Events::default(),
            dns: vec![],
            ticks: 0,
            wrong: 0,
            next_login: 0,
            break_glass: None,
        }
    }

    /// At the start of the service: never fails, the console must come up in every case.
    pub fn start(&mut self) {
        match with_esp(
            &self.runner,
            &self.boot.id.device(ESP),
            &self.paths.esp,
            read_env,
        ) {
            Ok(env) => {
                self.slot = env.slot().unwrap_or(self.boot.slot);
                self.other_usable = env.other_usable();
            }
            Err(e) => note(&format!("boot settings: {e}")),
        }
        match unlock::automatic(&self.runner, &self.boot.id) {
            Ok(kind) => {
                self.data_key = kind;
                self.opened();
                if kind == "tpm" {
                    self.complete_policy();
                }
            }
            Err((kind, e)) => {
                self.data_key = kind;
                note(&format!("the data partition stays closed: {e}"));
            }
        }
    }

    /// The first start from the disk. A failure is tried again at the next start.
    fn complete_policy(&mut self) {
        match unlock::complete_policy(&self.runner, &self.boot.id) {
            Ok(false) => {}
            Ok(true) => self.event("tpm.bind", "system", true, "registers 4, 7 and 9".into()),
            Err(e) => self.event("tpm.bind", "system", false, e),
        }
    }

    fn state_file(&self, name: &str) -> PathBuf {
        PathBuf::from(&self.paths.state).join(name)
    }
    fn run_file(&self, name: &str) -> PathBuf {
        PathBuf::from(&self.paths.run).join(name)
    }

    /// /data is mounted: read the state and apply the settings.
    pub fn opened(&mut self) {
        self.data = DataState::Open;
        match Events::load(self.state_file("events.jsonl")) {
            Ok(e) => self.events = e,
            Err(e) => note(&format!("events: {e}")),
        }
        self.after_update_start();
        let dir = PathBuf::from(&self.paths.state);
        let loaded = self.with_host(|h| Commit::load(dir, h));
        match loaded {
            Ok((commit, outcomes)) => {
                self.commit = Some(commit);
                self.outcomes(outcomes);
            }
            Err(e) => {
                self.data = DataState::Damaged;
                if let Err(e) = self.with_host(|h| h.write_vaultd(None)) {
                    note(&e);
                }
                self.event("settings.load", "system", false, e.to_string());
            }
        }
        // Not started by the boot itself: its folders are on /data, and a boot that waits for /data waits for this service.
        if let Err(e) = self.runner.run(
            "systemctl",
            &["--no-block", "start", "sr-vaultd.service"],
            None,
        ) {
            note(&format!("sr-vaultd: {e}"));
        }
    }

    /// Compares what the last run wanted with the slot that really started.
    fn after_update_start(&mut self) {
        let saved = store::read_json::<UpdateState>(&self.state_file("update.json"))
            .unwrap_or(None)
            .unwrap_or(UpdateState::None);
        let elsewhere = self.not_current();
        let new = match saved {
            UpdateState::Ready { version } | UpdateState::Trial { version } if elsewhere => {
                UpdateState::Trial { version }
            }
            UpdateState::Ready { version } | UpdateState::Trial { version }
                if version == self.version.to_string() =>
            {
                UpdateState::Active { version }
            }
            UpdateState::Ready { version } | UpdateState::Trial { version } => {
                self.event(
                    "update.return",
                    "system",
                    false,
                    format!(
                        "version {version} was not healthy, {} is back",
                        self.version
                    ),
                );
                UpdateState::Returned { version }
            }
            UpdateState::Writing { version } => UpdateState::Failed {
                message: format!("writing version {version} was interrupted"),
            },
            other => other,
        };
        if elsewhere && !matches!(new, UpdateState::Trial { .. }) {
            // No update asked for this start, so nothing confirms it: the next start uses the current version again.
            let detail = format!("version {} runs for this start only", self.version);
            self.event("update.previous_once", "system", true, detail);
        }
        self.set_update(new);
    }

    pub fn set_update(&mut self, s: UpdateState) {
        if let Err(e) = store::write_json(&self.state_file("update.json"), &s) {
            note(&format!("update state: {e}"));
        }
        self.update = s;
    }
    /// Another slot runs than the current one: the other one must not be overwritten and its TPM entry stays.
    pub fn not_current(&self) -> bool {
        self.boot.slot != self.slot
    }
    /// A start that an update asked for. Only such a start is ever confirmed.
    pub fn in_trial(&self) -> bool {
        self.not_current()
            && matches!(
                self.update,
                UpdateState::Ready { .. } | UpdateState::Trial { .. }
            )
    }
    pub fn data_locked(&self) -> bool {
        self.data == DataState::Locked
    }
    pub fn uses_tpm(&self) -> bool {
        self.data_key == "tpm"
    }
    pub fn data_open(&self) -> bool {
        self.data == DataState::Open
    }

    pub fn keep_trial(&mut self) -> io::Result<()> {
        if !self.in_trial() {
            return Err(io::Error::other("this start is not a trial of an update"));
        }
        let slot = self.boot.slot;
        with_esp(
            &self.runner,
            &self.boot.id.device(ESP),
            &self.paths.esp,
            |esp| {
                let mut env = read_env(esp)?;
                env.set_slot(slot, true);
                write_env(esp, &env)
            },
        )?;
        self.slot = slot;
        self.other_usable = true;
        self.event(
            "update.active",
            "system",
            true,
            format!("version {}", self.version),
        );
        self.set_update(UpdateState::Active {
            version: self.version.to_string(),
        });
        Ok(())
    }

    /// The first setup is open as long as the server keeps this file. It belongs to the server, so a link is not followed and only the
    /// form of a code is shown: a server that somebody took over cannot bring other files or commands of the terminal to the console.
    fn setup_code(&self) -> Option<SecretText> {
        if self.data != DataState::Open {
            return None;
        }
        let code =
            store::read_owned_by_others(&PathBuf::from(&self.paths.vault).join("setup-code"), 64)
                .ok()
                .and_then(|b| String::from_utf8(b).ok())?;
        let code = SecretText::new(code);
        let text = code.expose().trim_end();
        let good = !text.is_empty()
            && text
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'-');
        good.then(|| SecretText::new(text.to_owned()))
    }

    fn with_host<T>(&mut self, f: impl FnOnce(&mut Real<'_, R>) -> T) -> T {
        f(&mut Real {
            runner: &self.runner,
            paths: &self.paths,
            bans: &self.bans,
            last: &mut self.last,
            live: self.live,
        })
    }

    /// Runs a step of the commit-confirm machine.
    fn with_commit<T>(
        &mut self,
        f: impl FnOnce(&mut Commit, &mut Real<'_, R>) -> T,
    ) -> Result<T, Response> {
        let mut c = self.commit.take().ok_or_else(|| {
            error(
                ErrorCode::Failed,
                "the settings are damaged, set them again at the console",
            )
        })?;
        let out = self.with_host(|h| f(&mut c, h));
        self.commit = Some(c);
        Ok(out)
    }

    /// Events must not be lost silently, but a full disk must not stop the way back to the old settings either.
    pub fn event(&mut self, action: &str, by: &str, ok: bool, detail: String) {
        note(&format!(
            "{action} by {by}: {}: {detail}",
            if ok { "ok" } else { "failed" }
        ));
        if let Err(e) = self.events.add(wall_ms(), action, by, ok, detail) {
            note(&format!("event could not be saved: {e}"));
        }
    }

    fn outcomes(&mut self, list: impl IntoIterator<Item = Outcome>) {
        for o in list {
            match o {
                Outcome::Returned { change_id } => self.event(
                    "network.return",
                    "system",
                    true,
                    format!("change {change_id} was not confirmed, the old settings are back"),
                ),
                Outcome::Finished { change_id } => self.event(
                    "network.confirm",
                    "system",
                    true,
                    format!("change {change_id}, finished after a restart"),
                ),
                Outcome::Recovered => self.event(
                    "settings.load",
                    "system",
                    false,
                    "the settings file was damaged, the copy before it is in use".into(),
                ),
            }
        }
    }

    pub fn tick(&mut self) {
        self.bans.expire(boot_ms());
        if self.break_glass.is_some_and(|t| t <= wall_ms()) {
            self.close_break_glass();
        }
        if let Ok(Some(o)) = self.with_commit(|c, h| c.tick(h)) {
            self.outcomes([o]);
        }
        self.ticks = self.ticks.wrapping_add(1);
        if self.ticks.is_multiple_of(10) {
            self.follow_lease();
        }
    }

    fn follow_lease(&mut self) {
        let Some(c) = self.commit.as_ref().map(|c| c.active().clone()) else {
            return;
        };
        if c.network.ipv4 == Ipv4::Dhcp && c.network.dns.is_empty() {
            let now = lease_dns(&self.paths.netif);
            if now != self.dns && self.with_host(|h| h.load_firewall(&c)).is_ok() {
                self.dns = now;
            }
        }
    }

    fn close_break_glass(&mut self) {
        self.break_glass = None;
        if let Err(e) = store::remove(&self.run_file("break-glass.json")) {
            note(&format!("break-glass: {e}"));
        }
    }

    pub fn handle(&mut self, role: Role, login_until: &mut u64, r: Request) -> (Response, After) {
        let logged_in = boot_ms() < *login_until;
        match r.allowed(role, logged_in) {
            Verdict::Yes => {}
            // The console password lies on the locked partition. Whoever sees this screen can reset the machine anyway.
            Verdict::Login
                if self.data_locked() && matches!(r, Request::Restart | Request::PowerOff) => {}
            Verdict::Login => {
                return (
                    error(ErrorCode::LoginNeeded, "the console password is needed"),
                    After::Nothing,
                );
            }
            Verdict::No => return (error(ErrorCode::Denied, "not allowed"), After::Nothing),
        }
        if self.data == DataState::Locked && !r.works_locked() {
            return (
                error(ErrorCode::Locked, "the data partition is not open"),
                After::Nothing,
            );
        }
        if logged_in {
            *login_until = boot_ms() + LOGIN_MS;
        }
        let by = if role == Role::Vault {
            "vault"
        } else {
            "console"
        };
        self.act(by, login_until, r)
            .unwrap_or_else(|e| (e, After::Nothing))
    }

    fn act(&mut self, by: &str, login_until: &mut u64, r: Request) -> Answer {
        match r {
            Request::Status => Ok((Response::Status(Box::new(self.status())), After::Nothing)),
            Request::Interfaces => Ok((
                Response::Interfaces(interfaces(&self.runner)),
                After::Nothing,
            )),
            Request::GetConfig => {
                let c = self
                    .commit
                    .as_ref()
                    .ok_or_else(|| failed("the settings are damaged"))?;
                Ok((
                    Response::Config(Box::new(c.active().clone())),
                    After::Nothing,
                ))
            }
            Request::SetConfig { config } => {
                self.probe_new(&config)?;
                let what = describe(&config);
                match self.with_commit(|c, h| c.begin(h, *config))? {
                    Ok(p) => {
                        self.event(
                            "network.change",
                            by,
                            true,
                            format!("change {}: {what}", p.change_id),
                        );
                        Ok((
                            Response::Pending(Change {
                                change_id: p.change_id,
                                confirm_before: p.confirm_before,
                            }),
                            After::Nothing,
                        ))
                    }
                    Err(e) => {
                        self.event("network.change", by, false, format!("{what}: {e}"));
                        Err(e.into())
                    }
                }
            }
            Request::SetConfigNow { config } => self.set_now(by, *config),
            Request::Confirm {
                change_id,
                local_ip,
            } => {
                self.with_commit(|c, h| c.confirm(h, &change_id, local_ip))??;
                self.event("network.confirm", by, true, format!("change {change_id}"));
                done()
            }
            Request::CancelChange { change_id } => {
                self.with_commit(|c, h| c.cancel(h, &change_id))??;
                self.event(
                    "network.return",
                    by,
                    true,
                    format!("change {change_id} was cancelled"),
                );
                done()
            }
            Request::Probe { interface, address } => Ok((
                Response::Free(self.probe(interface.as_str(), address.addr())?),
                After::Nothing,
            )),
            Request::Ban { ip, seconds } => {
                let own: Vec<IpAddr> = interfaces(&self.runner)
                    .iter()
                    .flat_map(|i| &i.addresses)
                    .filter_map(|a| a.split('/').next()?.parse().ok())
                    .collect();
                self.bans.add(ip.to_canonical(), seconds, boot_ms(), &own)?;
                self.runner
                    .run(
                        "nft",
                        &["-f", "-"],
                        Some(ban_element(ip.to_canonical(), seconds).as_bytes()),
                    )
                    .map_err(failed)?;
                done()
            }
            Request::Unban { ip } => {
                if !self.bans.remove(ip.to_canonical()) {
                    return Err(error(ErrorCode::NotFound, "this address is not banned"));
                }
                let c = self
                    .commit
                    .as_ref()
                    .map(|c| c.active().clone())
                    .ok_or_else(|| failed("the settings are damaged"))?;
                self.with_host(|h| h.load_firewall(&c)).map_err(failed)?;
                self.event("firewall.unban", by, true, ip.to_string());
                done()
            }
            Request::Bans => Ok((Response::Bans(self.bans.list(boot_ms())), After::Nothing)),
            Request::ApplyUpdate {
                source,
                allow_downgrade,
            } => {
                if self.busy || self.not_current() {
                    return Err(error(ErrorCode::Busy, "another update is not finished"));
                }
                if matches!(&source, UpdateSource::Uploaded(n) if !valid_upload_name(n)) {
                    return Err(error(ErrorCode::Invalid, "bad file name"));
                }
                self.busy = true;
                self.other_usable = false;
                self.event(
                    "update.start",
                    by,
                    true,
                    format!("downgrade allowed: {allow_downgrade}"),
                );
                Ok((
                    Response::Done,
                    After::Update(Job {
                        source,
                        allow_downgrade,
                    }),
                ))
            }
            Request::PreviousSlot => {
                if self.busy || self.not_current() || !self.other_usable {
                    return Err(error(
                        ErrorCode::Failed,
                        "there is no previous version to go back to",
                    ));
                }
                let slot = self.boot.slot.other();
                with_esp(
                    &self.runner,
                    &self.boot.id.device(ESP),
                    &self.paths.esp,
                    |esp| {
                        let mut env = read_env(esp)?;
                        env.set_slot(slot, true);
                        write_env(esp, &env)
                    },
                )
                .map_err(failed)?;
                self.event(
                    "update.previous",
                    by,
                    true,
                    format!("slot {}", slot.letter()),
                );
                self.set_update(UpdateState::None);
                Ok((Response::Done, After::Power("reboot")))
            }
            Request::Restart => self.power(by, "reboot"),
            Request::PowerOff => self.power(by, "poweroff"),
            Request::Login { password } => self.login(login_until, &password),
            Request::SetConsolePassword { new } => {
                password::check_rules(new.expose())
                    .map_err(|e| error(ErrorCode::Invalid, format!("the password {e}")))?;
                let hash = password::hash(new.expose()).map_err(failed)?;
                store::write_json(&self.state_file("console.json"), &hash).map_err(failed)?;
                self.event("console.password", by, true, String::new());
                done()
            }
            Request::UnlockData { recovery_key } => {
                if self.data != DataState::Locked {
                    return Err(error(
                        ErrorCode::Failed,
                        "the data partition is already open",
                    ));
                }
                self.slow_down()?;
                let keep_other = self.not_current();
                if let Err(e) =
                    unlock::with_recovery(&self.runner, &self.boot.id, &recovery_key, keep_other)
                {
                    note(&format!("recovery key: {e}"));
                    return Err(self.wrong_answer());
                }
                self.wrong = 0;
                self.opened();
                self.event("data.unlock", by, true, "recovery key".into());
                done()
            }
            Request::BreakGlass { minutes } => {
                if !(1..=60).contains(&minutes) {
                    return Err(error(ErrorCode::Invalid, "from 1 to 60 minutes"));
                }
                let until = wall_ms() + i64::from(minutes) * 60_000;
                let text = format!("{{\"until\":{until}}}\n");
                store::write_bytes(&self.run_file("break-glass.json"), text.as_bytes(), 0o644)
                    .map_err(failed)?;
                self.break_glass = Some(until);
                self.event("break_glass.open", by, true, format!("{minutes} minutes"));
                done()
            }
            Request::SetupCode => Ok((Response::SetupCode(self.setup_code()), After::Nothing)),
            Request::Events { after } => {
                Ok((Response::Events(self.events.after(after)), After::Nothing))
            }
        }
    }

    /// Also the way out when the settings files are damaged.
    fn set_now(&mut self, by: &str, config: SystemConfig) -> Answer {
        config.check()?;
        self.probe_new(&config)?;
        let what = describe(&config);
        let result = if self.commit.is_some() {
            self.with_commit(|c, h| c.set_now(h, config))?
                .map_err(Response::from)
        } else {
            let dir = PathBuf::from(&self.paths.state);
            store::write_json(&dir.join("config.json"), &config)
                .and_then(|()| self.with_host(|h| Commit::load(dir, h)))
                .map(|(c, _)| {
                    self.commit = Some(c);
                    self.data = DataState::Open;
                })
                .map_err(failed)
        };
        self.event("network.change", by, result.is_ok(), what);
        result.and_then(|()| done())
    }

    fn power(&mut self, by: &str, verb: &'static str) -> Answer {
        if self.busy {
            return Err(error(ErrorCode::Busy, "an update is being written"));
        }
        self.event(
            if verb == "reboot" {
                "system.restart"
            } else {
                "system.power_off"
            },
            by,
            true,
            String::new(),
        );
        Ok((Response::Done, After::Power(verb)))
    }

    fn slow_down(&self) -> Result<(), Response> {
        let now = boot_ms();
        if now < self.next_login {
            return Err(error(
                ErrorCode::Busy,
                format!("wait {} seconds", (self.next_login - now).div_ceil(1000)),
            ));
        }
        Ok(())
    }
    /// 1, 2, 4 ... 60 seconds. Never a lock for good: that would keep the owner out.
    fn wrong_answer(&mut self) -> Response {
        self.next_login = boot_ms() + (1000u64 << self.wrong.min(6)).min(60_000);
        self.wrong = self.wrong.saturating_add(1);
        error(ErrorCode::WrongPassword, "wrong password or key")
    }

    fn login(&mut self, login_until: &mut u64, typed: &SecretText) -> Answer {
        self.slow_down()?;
        let hash = store::read_json::<String>(&self.state_file("console.json"))
            .map_err(failed)?
            .unwrap_or_default();
        if !password::verify(typed.expose(), &hash) {
            let e = self.wrong_answer();
            self.event("console.login", "console", false, String::new());
            return Err(e);
        }
        self.wrong = 0;
        *login_until = boot_ms() + LOGIN_MS;
        self.event("console.login", "console", true, String::new());
        done()
    }

    fn probe(&self, interface: &str, ip: std::net::Ipv4Addr) -> Result<bool, Response> {
        super::super::install::address_free(&self.runner, interface, ip).map_err(failed)
    }

    /// Refuses a new address that another machine already uses. On a new VLAN networkd checks it later itself.
    fn probe_new(&self, c: &SystemConfig) -> Result<(), Response> {
        c.check()?;
        let old = self
            .commit
            .as_ref()
            .and_then(|x| x.active().network.static_ip());
        if let Some(ip) = c.network.static_ip()
            && old != Some(ip)
            && c.network.vlan.is_none()
            && interfaces(&self.runner)
                .iter()
                .any(|i| i.name == c.network.interface.as_str() && i.up)
            && !self.probe(c.network.interface.as_str(), ip)?
        {
            return Err(error(
                ErrorCode::Invalid,
                format!("address {ip} is already used by another machine"),
            ));
        }
        Ok(())
    }

    fn status(&self) -> Status {
        let active = self.commit.as_ref().map(Commit::active);
        Status {
            version: self.version.to_string(),
            hostname: active
                .map(|c| c.network.hostname.to_string())
                .unwrap_or_default(),
            language: store::read_json(&self.state_file("language.json"))
                .ok()
                .flatten()
                .unwrap_or_default(),
            slot: self.boot.slot,
            other_slot_usable: self.other_usable && !self.not_current(),
            data: self.data,
            data_key: self.data_key.into(),
            interfaces: interfaces(&self.runner),
            pending: self
                .commit
                .as_ref()
                .and_then(Commit::pending)
                .map(|p| Change {
                    change_id: p.change_id.clone(),
                    confirm_before: p.confirm_before,
                }),
            settings_applied: self.commit.as_ref().is_some_and(Commit::applied),
            update: self.update.clone(),
            vault_running: self
                .runner
                .run("systemctl", &["is-active", "sr-vaultd.service"], None)
                .is_ok(),
            failed_units: self
                .runner
                .run(
                    "systemctl",
                    &["list-units", "--failed", "--plain", "--no-legend"],
                    None,
                )
                .unwrap_or_default()
                .lines()
                .filter_map(|l| l.split_ascii_whitespace().next())
                .take(10)
                .map(String::from)
                .collect(),
            setup_open: self.setup_code().is_some(),
            break_glass_until: self.break_glass,
        }
    }
}

fn describe(c: &SystemConfig) -> String {
    let n = &c.network;
    let ip = match &n.ipv4 {
        Ipv4::Dhcp => "DHCP".to_owned(),
        Ipv4::Static {
            address,
            gateway: Some(g),
        } => format!("{address} gateway {g}"),
        Ipv4::Static {
            address,
            gateway: None,
        } => address.to_string(),
    };
    format!(
        "{} {ip}, host {}, {} client networks, {} destinations",
        n.interface,
        n.hostname,
        c.firewall.clients.len(),
        c.firewall.outbound.len()
    )
}
