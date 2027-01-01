//! New files on an SFTP server of the customer (docs/outside-copies.md). Nothing here removes a file
//! or writes over one: a file is written under a new name as `.part`, renamed (which refuses a name
//! that is taken) and read back. The trust in the server is that of the Linux driver: its host key is
//! pinned, and nothing of the sign-in goes out before the key is accepted.
use crate::driver::{DriverError, Presented, Target};
use crate::drivers::linux_ssh::{self, OPT_HOST_KEY, Session};
use crate::secret::{Login, Secret};
use aws_lc_rs::digest::{Context as Sha, SHA256};
use russh::keys::PrivateKey;
use russh::keys::ssh_key::private::Ed25519Keypair;
use russh_sftp::client::SftpSession;
use russh_sftp::client::error::Error as SftpError;
use russh_sftp::protocol::{OpenFlags, StatusCode};
use std::collections::BTreeMap;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncSeekExt, AsyncWrite, AsyncWriteExt};
use zeroize::Zeroizing;

const CHUNK: usize = 64 * 1024;
const TEST_BYTES: usize = 1024;

/// Where the files go.
#[derive(Debug, Clone)]
pub struct Place {
    pub host: String,
    pub port: u16,
    pub user: String,
    /// Empty: where the account begins.
    pub directory: String,
    /// `ssh-ed25519 SHA256:...`, confirmed by a person. Empty: nobody signs in.
    pub host_key: String,
    /// The server may be on this machine: only tests and the example set it.
    pub local: bool,
}

pub enum SignIn {
    Password(Secret),
    /// The seed of an Ed25519 key that [`new_key`] made.
    Key(Zeroizing<[u8; 32]>),
}

/// A step that did not work, in words for an administrator. Holds nothing of the sign-in.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{step}: {why}")]
pub struct Failed {
    pub step: &'static str,
    pub why: String,
}

fn failed(step: &'static str, why: impl Into<String>) -> Failed {
    Failed {
        step,
        why: why.into(),
    }
}

fn private(seed: &[u8; 32]) -> PrivateKey {
    PrivateKey::from(Ed25519Keypair::from_seed(seed))
}

/// The public line of the key with this seed, as `authorized_keys` takes it.
#[must_use]
pub fn public_line(seed: &[u8; 32]) -> Option<String> {
    let mut key = private(seed).public_key().clone();
    key.set_comment("sr-vault");
    key.to_openssh().ok()
}

/// A new seed and its public line. None: the system gave no random bytes.
#[must_use]
pub fn new_key() -> Option<(Zeroizing<[u8; 32]>, String)> {
    let mut seed = Zeroizing::new([0_u8; 32]);
    aws_lc_rs::rand::fill(seed.as_mut_slice()).ok()?;
    let line = public_line(&seed)?;
    Some((seed, line))
}

/// A directory of the settings: no `..`, no control characters.
#[must_use]
pub fn good_directory(text: &str) -> bool {
    text.len() <= 255 && !text.chars().any(char::is_control) && text.split('/').all(|p| p != "..")
}

fn good_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 200
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
}

fn target(place: &Place) -> Target {
    let options = BTreeMap::from([(OPT_HOST_KEY.to_owned(), place.host_key.clone())]);
    Target {
        instance: format!("{}:{}", place.host, place.port),
        host: place.host.clone(),
        port: place.port,
        options,
        local: place.local,
    }
}

/// The host key that the server shows. No user name and no password is sent.
pub async fn host_key(place: &Place, limit: Duration) -> Result<Presented, DriverError> {
    linux_ssh::probe(&target(place), limit).await
}

pub struct Remote {
    sftp: SftpSession,
    ssh: Option<Session>,
    directory: String,
    /// The longest wait for one answer of the server.
    limit: Duration,
}

impl Remote {
    pub async fn connect(place: &Place, how: SignIn, limit: Duration) -> Result<Self, Failed> {
        let of = |e: DriverError| failed("sign in", e.to_string());
        let target = target(place);
        let ssh = match how {
            SignIn::Password(password) => {
                let login = Login {
                    username: place.user.clone(),
                    password,
                };
                Session::signed_in(&target, &login, limit).await
            }
            SignIn::Key(seed) => {
                Session::signed_in_with_key(&target, &place.user, private(&seed), limit).await
            }
        }
        .map_err(of)?;
        let stream = ssh.subsystem("sftp", limit).await.map_err(of)?;
        let mut remote = Self::over(stream, &place.directory, limit).await?;
        remote.ssh = Some(ssh);
        Ok(remote)
    }

    /// SFTP over a stream that is there already.
    pub async fn over<S>(stream: S, directory: &str, limit: Duration) -> Result<Self, Failed>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        if !good_directory(directory) {
            return Err(failed("directory", "the directory may not hold \"..\""));
        }
        let sftp = within(limit, "start SFTP", SftpSession::new(stream)).await?;
        sftp.set_timeout(limit.as_secs().max(1));
        Ok(Self {
            sftp,
            ssh: None,
            directory: directory.to_owned(),
            limit,
        })
    }

    pub async fn close(self) {
        tokio::time::timeout(Duration::from_secs(2), self.sftp.close())
            .await
            .ok();
        if let Some(ssh) = self.ssh {
            ssh.close().await;
        }
    }

    fn path(&self, name: &str) -> String {
        match self.directory.as_str() {
            "" => name.to_owned(),
            d => format!("{}/{name}", d.trim_end_matches('/')),
        }
    }

    /// The size of what has this name; a link counts as itself. None: nothing has it.
    async fn there(&self, path: &str) -> Result<Option<(u64, bool)>, Failed> {
        match tokio::time::timeout(self.limit, self.sftp.symlink_metadata(path)).await {
            Ok(Ok(m)) => Ok(Some((m.len(), m.is_regular()))),
            Ok(Err(SftpError::Status(s))) if s.status_code == StatusCode::NoSuchFile => Ok(None),
            Ok(Err(e)) => Err(failed("look", said(&e))),
            Err(_) => Err(failed("look", "the server did not answer in time")),
        }
    }

    /// SHA-256 of the file on the server, never reading more than it should hold.
    /// None: the server does not let the vault read it.
    async fn hash_of(&self, path: &str, size: u64) -> Result<Option<String>, Failed> {
        let opened = tokio::time::timeout(self.limit, self.sftp.open(path)).await;
        let mut file = match opened {
            Ok(Ok(f)) => f,
            Ok(Err(SftpError::Status(s))) if s.status_code == StatusCode::PermissionDenied => {
                return Ok(None);
            }
            Ok(Err(e)) => return Err(failed("read back", said(&e))),
            Err(_) => return Err(failed("read back", "the server did not answer in time")),
        };
        let mut sha = Sha::new(&SHA256);
        let mut buf = vec![0; CHUNK];
        let mut total = 0_u64;
        loop {
            let read = tokio::time::timeout(self.limit, file.read(&mut buf)).await;
            let n = read
                .map_err(|_| failed("read back", "the server did not answer in time"))?
                .map_err(|_| failed("read back", "the file cannot be read"))?;
            if n == 0 {
                break;
            }
            total += n as u64;
            if total > size {
                return Err(failed(
                    "read back",
                    "the server gives more than was written",
                ));
            }
            sha.update(buf.get(..n).unwrap_or_default());
        }
        if total != size {
            return Err(failed(
                "read back",
                "the server gives less than was written",
            ));
        }
        Ok(Some(hex(sha.finish().as_ref())))
    }

    /// Puts `size` bytes with this SHA-256 under `name`. A file of this name with this content counts
    /// as done; one with another content stays and is an error. `stamp` makes the name of the part
    /// new, so what an earlier try left behind is not in the way. True: the content was read back.
    pub async fn put<R>(
        &self,
        name: &str,
        stamp: i64,
        data: &mut R,
        size: u64,
        sha256: &str,
    ) -> Result<bool, Failed>
    where
        R: AsyncRead + AsyncSeekExt + Unpin,
    {
        if !good_name(name) {
            return Err(failed("name", "the file name is not allowed"));
        }
        let path = self.path(name);
        if let Some((found, regular)) = self.there(&path).await? {
            if regular && found == size {
                // None: the account may not read. The size is all there is to compare, as after a write.
                match self.hash_of(&path, size).await? {
                    None => return Ok(false),
                    Some(found) if found == sha256 => return Ok(true),
                    Some(_) => {}
                }
            }
            return Err(failed(
                "rename",
                "a file of this name is there with another content; it stays",
            ));
        }
        let part = self.path(&format!("{name}.{stamp}.part"));
        let flags = OpenFlags::CREATE | OpenFlags::EXCLUDE | OpenFlags::WRITE;
        let opened = self.sftp.open_with_flags(part.as_str(), flags);
        let mut file = within(self.limit, "create the file", opened).await?;
        data.rewind()
            .await
            .map_err(|_| failed("read", "the local file cannot be read"))?;
        let mut sha = Sha::new(&SHA256);
        let mut buf = vec![0; CHUNK];
        let mut total = 0_u64;
        loop {
            let n = data
                .read(&mut buf)
                .await
                .map_err(|_| failed("read", "the local file cannot be read"))?;
            if n == 0 {
                break;
            }
            let chunk = buf.get(..n).unwrap_or_default();
            sha.update(chunk);
            total += n as u64;
            stream_step(self.limit, file.write_all(chunk)).await?;
        }
        // The answers to all writes are in only after this.
        stream_step(self.limit, file.shutdown()).await?;
        if total != size || hex(sha.finish().as_ref()) != sha256 {
            return Err(failed("read", "the local file changed while it was sent"));
        }
        let renamed = self.sftp.rename(part.as_str(), path.as_str());
        within(self.limit, "rename", renamed).await?;
        match self.there(&path).await? {
            Some((found, true)) if found == size => {}
            _ => {
                return Err(failed(
                    "check",
                    "the file on the server is not the one written",
                ));
            }
        }
        match self.hash_of(&path, size).await? {
            Some(found) if found == sha256 => Ok(true),
            Some(_) => Err(failed("read back", "the content on the server differs")),
            None => Ok(false),
        }
    }

    /// Writes a new file of 1 KiB and compares it. It stays: the vault removes nothing.
    pub async fn test(&self, stamp: i64) -> Result<bool, Failed> {
        let mut data = vec![0_u8; TEST_BYTES];
        aws_lc_rs::rand::fill(&mut data).map_err(|_| failed("test", "no random bytes"))?;
        let mut sha = Sha::new(&SHA256);
        sha.update(&data);
        let sha256 = hex(sha.finish().as_ref());
        let name = format!("sr-vault-test-{stamp}.bin");
        let mut data = std::io::Cursor::new(data);
        self.put(&name, stamp, &mut data, TEST_BYTES as u64, &sha256)
            .await
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The text of a server is not passed on; its status code says enough.
fn said(e: &SftpError) -> &'static str {
    match e {
        SftpError::Status(s) => match s.status_code {
            StatusCode::NoSuchFile => "no such file or directory on the server",
            StatusCode::PermissionDenied => "the server does not allow this to the account",
            StatusCode::OpUnsupported => "the server cannot do this",
            _ => "the server refused it; is the disk full, or the name taken?",
        },
        SftpError::Timeout => "the server did not answer in time",
        _ => "the connection to the server failed",
    }
}

async fn within<T>(
    limit: Duration,
    step: &'static str,
    work: impl Future<Output = Result<T, SftpError>>,
) -> Result<T, Failed> {
    match tokio::time::timeout(limit, work).await {
        Ok(Ok(v)) => Ok(v),
        Ok(Err(e)) => Err(failed(step, said(&e))),
        Err(_) => Err(failed(step, "the server did not answer in time")),
    }
}

async fn stream_step<T>(
    limit: Duration,
    work: impl Future<Output = std::io::Result<T>>,
) -> Result<T, Failed> {
    match tokio::time::timeout(limit, work).await {
        Ok(Ok(v)) => Ok(v),
        Ok(Err(_)) => Err(failed(
            "write",
            "the server did not take the data; is its disk full?",
        )),
        Err(_) => Err(failed("write", "the server did not answer in time")),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
#[path = "sftp_tests.rs"]
mod tests;
