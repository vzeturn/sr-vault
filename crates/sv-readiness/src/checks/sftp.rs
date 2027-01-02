//! The backup target over SFTP: host key, sign-in with a key, write, read back, remove, free space.
use crate::checks::capped::Full;
use crate::checks::directory::dial;
use crate::checks::{Bench, STEP, within};
use crate::facts::{Check, Fact, Fault, Observation, Seen, Why};
use russh::client::{self, AuthResult, Handle};
use russh::keys::{HashAlg, PrivateKeyWithHashAlg, PublicKeyOrCertificate, decode_secret_key};
use russh_sftp::client::SftpSession;
use russh_sftp::client::error::Error;
use russh_sftp::protocol::{OpenFlags, StatusCode};
use std::fmt;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use zeroize::Zeroizing;

/// Sign-in with a key only: a check sends no password. Ed25519 or ECDSA, without a passphrase.
#[derive(Clone)]
pub struct SftpLogin {
    user: String,
    key: Zeroizing<String>,
}

impl SftpLogin {
    /// `key`: the private key as OpenSSH or PKCS#8 text.
    pub fn new(user: impl Into<String>, key: Zeroizing<String>) -> Self {
        Self {
            user: user.into(),
            key,
        }
    }
}

impl fmt::Debug for SftpLogin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SftpLogin(..)")
    }
}

/// Always the same name: if a check was stopped half way, the next one removes the file.
const TEST_FILE: &str = ".sr-vault-readiness";

#[derive(Default)]
struct HostKey {
    print: Option<String>,
    refused: bool,
}

struct Pin {
    pinned: Option<String>,
    seen: Arc<Mutex<HostKey>>,
}

impl client::Handler for Pin {
    type Error = russh::Error;
    async fn check_server_key(
        &mut self,
        shown: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        // Certificates are not asked for, so one is not a key we know.
        let PublicKeyOrCertificate::PublicKey { key, .. } = shown else {
            return Ok(false);
        };
        let print = key.fingerprint(HashAlg::Sha256).to_string();
        let good = self.pinned.as_ref() == Some(&print);
        let mut seen = self.seen.lock().unwrap_or_else(PoisonError::into_inner);
        seen.print = Some(print);
        seen.refused = !good;
        Ok(good)
    }
}

/// Connects and compares the host key. No user name was sent yet.
async fn connect(
    b: &Bench,
    to: &[SocketAddr],
    pinned: Option<String>,
) -> (Result<(Handle<Pin>, Full), Fault>, Option<String>) {
    let (stream, full) = match dial(&*b.wire, to).await {
        Ok(s) => s,
        Err(f) => return (Err(f), None),
    };
    let seen = Arc::new(Mutex::new(HostKey::default()));
    let known = pinned.is_some();
    let handler = Pin {
        pinned,
        seen: seen.clone(),
    };
    let mut config = client::Config::default();
    config.inactivity_timeout = Some(Duration::from_secs(10));
    let session = within(STEP, async {
        client::connect_stream(Arc::new(config), stream, handler)
            .await
            .map_err(|e| match e {
                russh::Error::IO(e) => crate::checks::wire::io_fault(&e),
                russh::Error::Disconnect | russh::Error::HUP => Fault::ConnectionClosed,
                _ => Fault::SshFailed,
            })
    })
    .await;
    let mut seen = seen.lock().unwrap_or_else(PoisonError::into_inner);
    let session = match session {
        Ok(s) => Ok((s, full)),
        Err(_) if seen.refused && known => Err(Fault::HostKeyChanged),
        Err(_) if seen.refused => Err(Fault::HostKeyUnknown),
        Err(f) => Err(full.or(f)),
    };
    (session, seen.print.take())
}

async fn sign_in(session: &mut Handle<Pin>, login: &SftpLogin) -> Result<(), Fault> {
    // What is wrong with the key is not said to anyone but its owner.
    let key = decode_secret_key(&login.key, None).map_err(|_| Fault::SignInRefused)?;
    let key = PrivateKeyWithHashAlg::new(Arc::new(key), None);
    let result = session.authenticate_publickey(login.user.as_str(), key);
    match result.await {
        Ok(AuthResult::Success) => Ok(()),
        Ok(AuthResult::Failure { .. }) => Err(Fault::SignInRefused),
        Err(_) => Err(Fault::SshFailed),
    }
}

async fn open_sftp(session: &Handle<Pin>) -> Result<SftpSession, Fault> {
    let lost = |_: russh::Error| Fault::SshFailed;
    let channel = session.channel_open_session().await.map_err(lost)?;
    channel
        .request_subsystem(true, "sftp")
        .await
        .map_err(lost)?;
    let config = russh_sftp::client::Config {
        max_packet_len: 64 << 10,
        request_timeout_secs: 4,
        ..Default::default()
    };
    SftpSession::new_with_config(channel.into_stream(), config)
        .await
        .map_err(|_| Fault::SshFailed)
}

fn sftp_fault(e: &Error) -> Fault {
    match e {
        Error::Status(s) => match s.status_code {
            StatusCode::NoSuchFile => Fault::PathNotFound,
            // OpenSSH says "failure" for a read-only or full disk.
            StatusCode::PermissionDenied | StatusCode::Failure => Fault::NotPermitted,
            _ => Fault::BadAnswer,
        },
        Error::Timeout => Fault::TimedOut,
        Error::IO(_) => Fault::ConnectionClosed,
        _ => Fault::BadAnswer,
    }
}

async fn write_and_remove(sftp: &SftpSession, folder: &str) -> Result<(), Fault> {
    let lost = |e: Error| sftp_fault(&e);
    let name = format!("{}/{TEST_FILE}", folder.trim_end_matches('/'));
    match sftp.remove_file(name.as_str()).await {
        Err(e) if sftp_fault(&e) != Fault::PathNotFound => return Err(sftp_fault(&e)),
        _ => {}
    }
    let content = format!(
        "Test file of the vault, may be deleted. {}\n",
        uuid::Uuid::new_v4()
    );
    let flags = OpenFlags::CREATE | OpenFlags::EXCLUDE | OpenFlags::WRITE;
    let mut file = sftp
        .open_with_flags(name.as_str(), flags)
        .await
        .map_err(lost)?;
    let written = async {
        file.write_all(content.as_bytes()).await?;
        file.shutdown().await
    };
    let written = written.await.map_err(|_| Fault::NotPermitted);
    let back = match written {
        Ok(()) => sftp.read(name.as_str()).await.map_err(lost),
        Err(f) => Err(f),
    };
    // The file goes in every case.
    let removed = sftp.remove_file(name.as_str()).await.map_err(lost);
    if back? != content.as_bytes() {
        return Err(Fault::BadAnswer);
    }
    removed
}

async fn space(sftp: &SftpSession, folder: &str) -> Seen {
    match sftp.fs_info(folder).await {
        Ok(Some(s)) => Seen::Fact(Fact::BackupSpace {
            free_mib: s.blocks_avail.saturating_mul(s.fragment_size) >> 20,
        }),
        Ok(None) => Seen::NotTested(Why::NotSupported),
        Err(e) => Seen::Fault(sftp_fault(&e)),
    }
}

pub(crate) async fn backup(
    b: &Bench,
    to: &[SocketAddr],
    host_key: Option<String>,
    login: Option<SftpLogin>,
    path: &str,
) -> Vec<Observation> {
    let (session, print) = connect(b, to, host_key).await;
    let answer = |mut first: Observation, write: Seen, space: Seen| {
        first.host_key.clone_from(&print);
        vec![
            first,
            b.saw(Check::BackupWrite, write),
            b.saw(Check::BackupSpace, space),
        ]
    };
    let failed = |f| {
        let after = || Seen::NotTested(Why::StepBefore);
        answer(b.fault(Check::BackupTarget, f), after(), after())
    };
    let (mut session, full) = match session {
        Ok(s) => s,
        Err(f) => return failed(f),
    };
    let Some(login) = login else {
        let none = || Seen::NotTested(Why::NoLogin);
        return answer(b.fact(Fact::BackupTarget), none(), none());
    };
    let sftp = match within(STEP, sign_in(&mut session, &login)).await {
        Ok(()) => within(STEP, open_sftp(&session)).await,
        Err(f) => Err(f),
    };
    let sftp = match sftp {
        Ok(s) => s,
        Err(f) => return failed(full.or(f)),
    };
    let first = b.fact(Fact::BackupTarget);
    let folder = path.trim();
    if folder.is_empty() || folder.len() > 1024 || folder.chars().any(char::is_control) {
        let bad = Seen::Fault(Fault::PathNotFound);
        return answer(first, bad, Seen::NotTested(Why::StepBefore));
    }
    let write = match within(STEP, write_and_remove(&sftp, folder)).await {
        Ok(()) => Seen::Fact(Fact::BackupWrite),
        Err(f) => Seen::Fault(full.or(f)),
    };
    let space = within(STEP, async { Ok(space(&sftp, folder).await) })
        .await
        .unwrap_or_else(Seen::Fault);
    // Everything is known; a failed goodbye says nothing new.
    let _ = tokio::time::timeout(Duration::from_secs(1), sftp.close()).await;
    answer(first, write, space)
}
