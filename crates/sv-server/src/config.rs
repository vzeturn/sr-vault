//! Settings that are needed before the vault is open. Everything else lives encrypted in the vault
//! ([`crate::settings`]).
use crate::limits::Rate;
use serde::Deserialize;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use sv_auth::cidr::Cidr;

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub listen: SocketAddr,
    /// Second listener that asks for a client certificate. Kept apart, because a browser that is asked for one
    /// shows a confusing dialog. Serves only the calls of applications.
    pub listen_client_cert: Option<SocketAddr>,
    pub data_dir: PathBuf,
    /// For exports and uploads while they are on their way. A directory of its own on another file system than
    /// `data_dir`, so that nobody can fill the disk of the vault with them: a tmpfs or a small partition.
    pub temp_dir: PathBuf,
    /// Room in `temp_dir` for all of them. One export gets at most half of it.
    pub temp_bytes: u64,
    /// Lets `temp_dir` be on the file system of `data_dir`. For test machines only.
    pub temp_on_data_disk: bool,
    /// Folder of the backups. Without it: "backups" in `data_dir`.
    pub backup_dir: Option<PathBuf>,
    /// Older backups are removed after a new one is complete.
    pub keep_backups: usize,
    /// Backups, uploads and restores leave this much of the disk free, so that the vault can go on writing.
    pub disk_reserve_mib: u64,
    /// Names and addresses in the certificate of the internal CA.
    pub tls_names: Vec<String>,
    /// Only from these addresses is `X-Forwarded-For` believed. Normally empty.
    pub trusted_proxies: Vec<String>,
    /// Keep all memory out of swap. Needs LimitMEMLOCK=infinity in the service unit.
    pub memory_lock: bool,
    /// Filter for the log, for example "info" or "sv_server=debug".
    pub log: String,
    pub limits: Limits,
}

impl Default for Config {
    fn default() -> Self {
        let any = IpAddr::V6(Ipv6Addr::UNSPECIFIED);
        Self {
            listen: SocketAddr::new(any, 443),
            listen_client_cert: Some(SocketAddr::new(any, 8443)),
            data_dir: PathBuf::from("/var/lib/sr-vault"),
            temp_dir: PathBuf::from("/run/sr-vault"),
            temp_bytes: 512 * 1024 * 1024,
            temp_on_data_disk: false,
            backup_dir: None,
            keep_backups: 7,
            disk_reserve_mib: 512,
            tls_names: vec!["localhost".into()],
            trusted_proxies: Vec::new(),
            memory_lock: true,
            log: "info".into(),
            limits: Limits::default(),
        }
    }
}

/// SPEC section 9. Times in milliseconds.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Limits {
    pub connections: usize,
    pub connections_per_ip: usize,
    pub new_connections: Rate,
    pub handshakes: usize,
    pub handshakes_per_ip: usize,
    pub handshake_ms: u64,
    /// From the first byte of a request to the end of its headers.
    pub header_ms: u64,
    pub body_ms: u64,
    /// One request in all, without uploads and downloads.
    pub request_ms: u64,
    pub upload_ms: u64,
    /// One file that goes out, from the begin of its making to its last byte. At most one hour (SPEC section 10).
    pub download_ms: u64,
    /// A new connection that sends no request.
    pub first_request_ms: u64,
    pub idle_ms: u64,
    /// Used instead of the two above while three quarters of the connections are taken.
    pub idle_under_pressure_ms: u64,
    pub connection_age_ms: u64,
    pub header_bytes: usize,
    pub body_bytes: usize,
    /// Memory for all request bodies that are held at one time.
    pub bodies_total_bytes: usize,
    pub h2_streams: u32,
    /// Resets of streams that still ran, per connection, before the connection is closed.
    pub h2_resets: u32,
    /// An address that breaks a protocol limit may not connect for this long.
    pub penalty_ms: u64,
    /// Requests of one address, all kinds together.
    pub requests: Rate,
    pub sign_ins: Rate,
    /// Sign-ins of machines from one address, right or wrong. Many applications can stand behind one address.
    pub machine_sign_ins: Rate,
    pub person: Rate,
    pub machine: Rate,
    pub pool_open: usize,
    pub pool_ui: usize,
    pub pool_machine: usize,
    pub pool_sign_in: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            connections: 4096,
            connections_per_ip: 128,
            new_connections: Rate::new(30, 100),
            handshakes: 64,
            handshakes_per_ip: 16,
            handshake_ms: 5_000,
            header_ms: 5_000,
            body_ms: 10_000,
            request_ms: 30_000,
            upload_ms: 1_800_000,
            download_ms: 900_000,
            first_request_ms: 10_000,
            idle_ms: 75_000,
            idle_under_pressure_ms: 5_000,
            connection_age_ms: 3_600_000,
            header_bytes: 32 * 1024,
            body_bytes: 1024 * 1024,
            bodies_total_bytes: 64 * 1024 * 1024,
            h2_streams: 64,
            h2_resets: 100,
            penalty_ms: 10_000,
            requests: Rate::new(300, 1_000),
            sign_ins: Rate::new(2, 30),
            machine_sign_ins: Rate::new(10, 100),
            person: Rate::new(50, 300),
            machine: Rate::new(200, 1_000),
            pool_open: 64,
            pool_ui: 32,
            pool_machine: 128,
            pool_sign_in: 24,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("cannot read the configuration: {0}")]
    Read(#[from] std::io::Error),
    #[error("configuration: {0}")]
    Parse(#[from] toml::de::Error),
    #[error("configuration: {0}")]
    Wrong(&'static str),
}

impl Config {
    /// A missing file means the default settings; a file with a fault stops the start.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let config = match std::fs::read_to_string(path) {
            Ok(text) => toml::from_str(&text)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Self::default(),
            Err(e) => return Err(e.into()),
        };
        config.check()?;
        Ok(config)
    }

    pub fn check(&self) -> Result<(), ConfigError> {
        let l = &self.limits;
        let sizes = [
            l.connections,
            l.connections_per_ip,
            l.handshakes,
            l.handshakes_per_ip,
            l.pool_open,
            l.pool_ui,
            l.pool_machine,
            l.pool_sign_in,
            l.body_bytes,
        ];
        let times = [
            l.handshake_ms,
            l.header_ms,
            l.body_ms,
            l.request_ms,
            l.upload_ms,
            l.download_ms,
            l.first_request_ms,
            l.idle_ms,
            l.idle_under_pressure_ms,
            l.connection_age_ms,
        ];
        let rates = [
            l.new_connections,
            l.requests,
            l.sign_ins,
            l.machine_sign_ins,
            l.person,
            l.machine,
        ];
        if sizes.contains(&0)
            || times.contains(&0)
            || l.h2_streams == 0
            || rates.iter().any(|r| r.per_second == 0 || r.burst == 0)
        {
            return Err(ConfigError::Wrong("a limit of 0 would stop all service"));
        }
        if l.header_bytes < 8192 || l.bodies_total_bytes < l.body_bytes {
            return Err(ConfigError::Wrong(
                "header_bytes from 8192, bodies_total_bytes from body_bytes",
            ));
        }
        if l.pool_open + l.pool_ui + l.pool_machine + l.pool_sign_in > 400 {
            return Err(ConfigError::Wrong("the pools together: at most 400"));
        }
        if l.download_ms > 3_600_000 {
            return Err(ConfigError::Wrong("download_ms: at most one hour"));
        }
        if self.temp_bytes < 1024 * 1024 {
            return Err(ConfigError::Wrong("temp_bytes: at least 1 MiB"));
        }
        let (temp, data) = (&self.temp_dir, &self.data_dir);
        if temp.starts_with(data) || data.starts_with(temp) {
            return Err(ConfigError::Wrong(
                "temp_dir and data_dir must not be inside each other",
            ));
        }
        if self.tls_names.is_empty() {
            return Err(ConfigError::Wrong("tls_names must hold a name or address"));
        }
        if self.keep_backups == 0 {
            return Err(ConfigError::Wrong("keep_backups: at least 1"));
        }
        self.proxies().map(|_| ())
    }

    #[must_use]
    pub fn backups(&self) -> PathBuf {
        let normal = || self.data_dir.join("backups");
        self.backup_dir.clone().unwrap_or_else(normal)
    }

    pub fn proxies(&self) -> Result<Vec<Cidr>, ConfigError> {
        self.trusted_proxies
            .iter()
            .map(|c| Cidr::parse(c).map_err(|_| ConfigError::Wrong("trusted_proxies")))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn defaults_are_valid_and_faults_stop_the_start() {
        Config::default().check().unwrap();
        for bad in [
            "limits.pool_ui = 0",
            "limits.idle_ms = 0",
            "limits.requests = { per_second = 0, burst = 5 }",
            "trusted_proxies = [\"everything\"]",
            "tls_names = []",
            "keep_backups = 0",
            "limits.pool_machine = 5000",
            "limits.download_ms = 0",
            "limits.download_ms = 3600001",
            "temp_bytes = 0",
            "temp_dir = \"/var/lib/sr-vault\"",
            "temp_dir = \"/var/lib/sr-vault/tmp\"",
        ] {
            let c: Config = toml::from_str(bad).unwrap();
            assert!(c.check().is_err(), "{bad}");
        }
        assert!(toml::from_str::<Config>("listenn = \"0.0.0.0:1\"").is_err());
    }

    #[test]
    fn a_missing_file_gives_the_defaults_and_a_broken_one_does_not() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sr-vaultd.toml");
        assert_eq!(Config::load(&path).unwrap().listen.port(), 443);
        std::fs::write(&path, "listen = 5").unwrap();
        assert!(Config::load(&path).is_err());
    }
}
