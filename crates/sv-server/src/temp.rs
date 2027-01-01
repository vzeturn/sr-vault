//! Files that live as long as one request: the exports on their way out and the uploads on their way in.
//!
//! They are written at the speed of a caller, so they get a directory of their own with a size of its own. On the disk
//! of the database a slow or greedy reader could fill it, and a vault without space cannot write its audit chain.
use crate::config::{Config, ConfigError};
use crate::dispatch::disk;
use crate::error::Fail;
use crate::limits::Place;
use crate::space::{self, Room};
use crate::state::StartError;
use axum::http::StatusCode;
use std::collections::HashSet;
use std::fs::File;
use std::io::{self, Seek as _, Write};
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

const PREFIX: &str = "sr-vault-";
/// At one time over all people, for each kind. One person has one of a kind.
const JOBS: usize = 4;

/// There while somebody has sealed the vault by hand. In memory: a restart of the server keeps it, one of the machine does not, so a server
/// that crashes does not undo an emergency seal (docs/adr/0009).
#[must_use]
pub fn sealed_by_hand(config: &Config) -> PathBuf {
    config.temp_dir.join("sealed-by-hand")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    Export,
    Upload,
    /// A backup that is brought back. It stays on the disk of the vault, so it is written there and leaves the reserve.
    Restore,
    /// A backup on its way out. The file is there already, only its place is held.
    Backup,
}

#[derive(Default)]
struct State {
    bytes: u64,
    running: HashSet<(Kind, String)>,
}

/// See [`Temp::hold`].
pub struct HeldSpace {
    of: Arc<Temp>,
    bytes: u64,
}

impl Drop for HeldSpace {
    fn drop(&mut self) {
        let mut s = self.of.state();
        s.bytes = s.bytes.saturating_sub(self.bytes);
    }
}

pub struct Temp {
    dir: PathBuf,
    max: u64,
    /// The disk of the vault, for [`Kind::Restore`], and what stays free there.
    data: (PathBuf, u64),
    /// For files on their way out, from the first byte on the disk to the last one. Uploads have the limit of their
    /// request.
    time: Duration,
    state: Mutex<State>,
}

impl Temp {
    /// Looks at the directory before the server takes a request. What a crash left there is removed.
    pub fn open(config: &Config) -> Result<Arc<Self>, StartError> {
        let wrong = |text| StartError::Config(ConfigError::Wrong(text));
        let dir = &config.temp_dir;
        crate::tls::private_dir(dir)?;
        let is = std::fs::symlink_metadata(dir)?;
        if !is.is_dir() || is.mode() & 0o077 != 0 {
            return Err(wrong(
                "temp_dir must be a directory that only this user can open",
            ));
        }
        let same_disk = is.dev() == std::fs::metadata(&config.data_dir)?.dev();
        if same_disk && !config.temp_on_data_disk {
            return Err(wrong(
                "temp_dir must not be on the file system of data_dir (or say temp_on_data_disk = true on a test machine)",
            ));
        }
        for old in std::fs::read_dir(dir)? {
            let old = old?;
            if old.file_name().to_string_lossy().starts_with(PREFIX) {
                std::fs::remove_file(old.path())?;
            }
        }
        Ok(Arc::new(Self {
            dir: dir.clone(),
            max: config.temp_bytes,
            data: (config.data_dir.clone(), space::reserve(config)),
            time: Duration::from_millis(config.limits.download_ms),
            state: Mutex::default(),
        }))
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Bytes in use now.
    #[must_use]
    pub fn used(&self) -> u64 {
        self.state().bytes
    }

    /// Room for working files that are not made through [`Self::begin`]. Given back when it is dropped.
    pub fn hold(self: &Arc<Self>, bytes: u64) -> Result<HeldSpace, Fail> {
        let mut s = self.state();
        let all = s.bytes.checked_add(bytes).filter(|n| *n <= self.max);
        s.bytes = all.ok_or_else(Fail::overloaded)?;
        Ok(HeldSpace {
            of: Arc::clone(self),
            bytes,
        })
    }

    /// One of the few places. It is given back when it is dropped.
    fn job(self: &Arc<Self>, kind: Kind, who: &str) -> Result<Job, Fail> {
        let key = (kind, who.to_owned());
        {
            let mut s = self.state();
            if s.running.contains(&key) {
                return Err(Fail::new(
                    StatusCode::CONFLICT,
                    "conflict",
                    "Another file of yours is still on its way. Wait for its end.",
                ));
            }
            if s.running.iter().filter(|(k, _)| *k == kind).count() >= JOBS {
                return Err(Fail::overloaded());
            }
            s.running.insert(key.clone());
        }
        Ok(Job {
            of: Arc::clone(self),
            key,
            bytes: 0,
            end: Instant::now() + self.time,
            full: false,
            room: None,
        })
    }

    /// An empty file for `who`, an id of a person or a machine.
    pub fn begin(self: &Arc<Self>, kind: Kind, who: &str) -> Result<Temporary, Fail> {
        let mut job = self.job(kind, who)?;
        let (mut dir, mut prefix) = (&self.dir, PREFIX);
        if kind == Kind::Restore {
            job.room = Some(Room::new(&self.data.0, self.data.1).map_err(disk)?);
            (dir, prefix) = (&self.data.0, crate::setup::UPLOAD);
        }
        let file = tempfile::Builder::new().prefix(prefix).tempfile_in(dir);
        let file = file.map_err(disk)?;
        Ok(Temporary { file, job })
    }

    /// A file that stays, for the way out: with a place, a time and the place in the pool of the request.
    pub fn lend(
        self: &Arc<Self>,
        kind: Kind,
        who: &str,
        file: File,
        pool: Option<Arc<Place>>,
    ) -> Result<Outgoing, Fail> {
        let job = self.job(kind, who)?;
        let (file, end) = (Arc::new(file), job.end);
        let held = Held {
            _file: None,
            _job: job,
            _pool: pool,
        };
        Ok(Outgoing { file, held, end })
    }
}

/// The place of one file: its person, its kind and its bytes.
struct Job {
    of: Arc<Temp>,
    key: (Kind, String),
    bytes: u64,
    end: Instant,
    full: bool,
    /// Set: written to the disk of the vault, and not counted among the bytes here.
    room: Option<Room>,
}

impl Job {
    fn grow(&mut self, more: u64) -> io::Result<()> {
        if let Some(room) = &mut self.room {
            return room.take(more);
        }
        // One export leaves room for another one.
        let share = match self.key.0 {
            Kind::Export if Instant::now() >= self.end => {
                return Err(io::ErrorKind::TimedOut.into());
            }
            Kind::Export => self.of.max / 2,
            _ => self.of.max,
        };
        let mut s = self.of.state();
        if self.bytes.saturating_add(more) > share || s.bytes.saturating_add(more) > self.of.max {
            self.full = true;
            return Err(io::ErrorKind::QuotaExceeded.into());
        }
        s.bytes += more;
        self.bytes += more;
        Ok(())
    }
}

impl Drop for Job {
    fn drop(&mut self) {
        let mut s = self.of.state();
        s.bytes = s.bytes.saturating_sub(self.bytes);
        s.running.remove(&self.key);
    }
}

/// A file that counts what is written to it, and is removed when it is dropped.
pub struct Temporary {
    // The file goes before its place is free.
    file: tempfile::NamedTempFile,
    job: Job,
}

impl Temporary {
    #[must_use]
    pub fn path(&self) -> &Path {
        self.file.path()
    }

    /// Refuses early what was announced and cannot fit.
    pub fn expect(&self, bytes: u64) -> io::Result<()> {
        match &self.job.room {
            Some(_) => space::check(&self.job.of.data.0, bytes, self.job.of.data.1),
            None if bytes > self.job.of.max => Err(io::ErrorKind::QuotaExceeded.into()),
            None => Ok(()),
        }
    }

    /// It could not grow any more. For a writer in between that hides the reason.
    #[must_use]
    pub const fn full(&self) -> bool {
        self.job.full
    }

    /// For the way out, from the first byte: with its size, its place and the place in the pool of the request.
    pub fn outgoing(mut self, pool: Option<Arc<Place>>) -> io::Result<(u64, Outgoing)> {
        self.file.flush()?;
        let size = self.file.stream_position()?;
        self.file.rewind()?;
        let (end, file) = (self.job.end, Arc::new(self.file.reopen()?));
        let held = Held {
            _file: Some(self.file),
            _job: self.job,
            _pool: pool,
        };
        Ok((size, Outgoing { file, held, end }))
    }
}

impl Write for Temporary {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.job.grow(data.len() as u64)?;
        self.file.write_all(data)?;
        Ok(data.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

struct Held {
    // The file goes before its place is free.
    _file: Option<tempfile::NamedTempFile>,
    _job: Job,
    _pool: Option<Arc<Place>>,
}

/// What [`crate::wipe::FileBody`] sends, and what it holds for that long.
pub struct Outgoing {
    pub(crate) file: Arc<File>,
    #[allow(dead_code, reason = "held for its drop")]
    held: Held,
    pub(crate) end: Instant,
}

/// There is no space for this file.
#[must_use]
pub const fn too_much() -> Fail {
    Fail::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "too_much",
        "There is no space for this file now. Ask for less, or try again later.",
    )
}
/// The answer for a file that cannot be written.
pub fn broken(e: io::Error) -> Fail {
    match e.kind() {
        io::ErrorKind::QuotaExceeded => too_much(),
        io::ErrorKind::TimedOut => Fail::too_slow(),
        _ => disk(e),
    }
}
