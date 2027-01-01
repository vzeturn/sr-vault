//! The SSH side of the Linux driver: the pinned host key, one sign-in with a password, one command
//! with its input. Nothing of the sign-in goes out before the host key is accepted. Only modern
//! algorithms are offered: no SHA-1, no CBC, no group1 or group14-sha1.
//!
//! AWS-LC does the AEAD ciphers here; the key exchange and the check of the host key are the Rust
//! code of russh (see docs/fips.md).
use crate::driver::{DriverError, Presented, Target};
use crate::secret::Login;
use crate::tls;
use russh::client::{self, AuthResult, Handle, KeyboardInteractiveAuthResponse as Asked};
use russh::keys::PublicKeyOrCertificate;
use russh::keys::ssh_key::{Algorithm, EcdsaCurve, HashAlg, PublicKey};
use russh::{ChannelMsg, Disconnect, MethodKind, Preferred, cipher, kex, mac};
use std::borrow::Cow;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;
use zeroize::Zeroizing;

/// SHA-256 fingerprints of the host key, as `ssh-keygen -l` prints them, with or without the kind
/// in front: `ssh-ed25519 SHA256:...`. Several in one text; `host:port=...` for one instance.
pub const OPT_HOST_KEY: &str = "host_key_sha256";
pub(crate) const OPTIONS: [&str; 1] = [OPT_HOST_KEY];

/// More than any answer of the fixed commands.
const MAX_OUTPUT: usize = 1 << 20;
const KINDS: [&str; 4] = [
    "ssh-ed25519",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "rsa",
];

const KEX: &[kex::Name] = &[
    kex::CURVE25519,
    kex::CURVE25519_PRE_RFC_8731,
    kex::ECDH_SHA2_NISTP256,
    kex::ECDH_SHA2_NISTP384,
    kex::EXTENSION_SUPPORT_AS_CLIENT,
    kex::EXTENSION_OPENSSH_STRICT_KEX_AS_CLIENT,
];
const CIPHERS: &[cipher::Name] = &[
    cipher::CHACHA20_POLY1305,
    cipher::AES_256_GCM,
    cipher::AES_128_GCM,
];
const MACS: &[mac::Name] = &[mac::HMAC_SHA512_ETM, mac::HMAC_SHA256_ETM];

fn kind_of(algorithm: &Algorithm) -> Option<&'static str> {
    match algorithm {
        Algorithm::Ed25519 => Some(KINDS[0]),
        Algorithm::Ecdsa {
            curve: EcdsaCurve::NistP256,
        } => Some(KINDS[1]),
        Algorithm::Ecdsa {
            curve: EcdsaCurve::NistP384,
        } => Some(KINDS[2]),
        Algorithm::Rsa { .. } => Some(KINDS[3]),
        _ => None,
    }
}

/// The signature algorithms that are offered; for RSA only with SHA-2.
fn host_keys() -> [Algorithm; 5] {
    [
        Algorithm::Ed25519,
        Algorithm::Ecdsa {
            curve: EcdsaCurve::NistP256,
        },
        Algorithm::Ecdsa {
            curve: EcdsaCurve::NistP384,
        },
        Algorithm::Rsa {
            hash: Some(HashAlg::Sha512),
        },
        Algorithm::Rsa {
            hash: Some(HashAlg::Sha256),
        },
    ]
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Pin {
    kind: Option<&'static str>,
    print: String,
}

fn parse_pin(text: &str) -> Option<Pin> {
    let mut words = text.split_whitespace();
    let (first, second) = (words.next()?, words.next());
    let (kind, print) = match second {
        Some(print) => (Some(*KINDS.iter().find(|k| **k == first)?), print),
        None => (None, first),
    };
    let digest = print.strip_prefix("SHA256:")?.trim_end_matches('=');
    let good = digest.len() == 43
        && digest
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "+/".contains(c));
    (words.next().is_none() && good).then(|| Pin {
        kind,
        print: format!("SHA256:{digest}"),
    })
}

/// The pins that count for this instance. No pin is an error: a server is never trusted on sight.
pub(crate) fn pins_for(target: &Target) -> Result<Vec<Pin>, DriverError> {
    let bad = || DriverError::config("the host key fingerprint must be SHA256:... in Base64");
    let mut pins = Vec::new();
    let text = target.option(OPT_HOST_KEY).unwrap_or_default();
    for one in text.split([',', '\n']).map(str::trim) {
        match one.split_once('=') {
            Some((name, pin)) if !name.contains("SHA256:") => {
                let pin = parse_pin(pin).ok_or_else(bad)?;
                let name = name.trim().to_ascii_lowercase();
                if name == target.instance || name == target.host {
                    pins.push(pin);
                }
            }
            _ if one.is_empty() => {}
            _ => pins.push(parse_pin(one).ok_or_else(bad)?),
        }
    }
    if pins.is_empty() {
        return Err(DriverError::config(
            "there is no host key fingerprint for this server",
        ));
    }
    Ok(pins)
}

/// With a kind in every pin only that kind is asked for, so that the server shows the pinned key.
fn preferred(pins: Option<&[Pin]>) -> Preferred {
    let mut keys: Vec<Algorithm> = host_keys().into();
    if let Some(pins) = pins.filter(|p| p.iter().all(|p| p.kind.is_some())) {
        keys.retain(|a| pins.iter().any(|p| p.kind == kind_of(a)));
    }
    Preferred {
        kex: Cow::Borrowed(KEX),
        key: Cow::Owned(keys),
        cipher: Cow::Borrowed(CIPHERS),
        mac: Cow::Borrowed(MACS),
        ..Preferred::DEFAULT
    }
}

/// The names of every algorithm that is offered, for the tests.
#[cfg(test)]
pub(crate) fn offered() -> Vec<String> {
    let p = preferred(None);
    let mut out: Vec<String> = p.key.iter().map(ToString::to_string).collect();
    out.extend(p.kex.iter().map(|n| n.as_ref().to_owned()));
    out.extend(p.cipher.iter().map(|n| n.as_ref().to_owned()));
    out.extend(p.mac.iter().map(|n| n.as_ref().to_owned()));
    out
}

#[derive(Default, Clone)]
struct Seen {
    kind: &'static str,
    print: String,
    ident: Option<String>,
    cipher: Option<String>,
    refused: bool,
}

fn lock(seen: &Mutex<Seen>) -> MutexGuard<'_, Seen> {
    seen.lock().unwrap_or_else(PoisonError::into_inner)
}

pub(crate) struct HostKey {
    /// `None` only to show the key; nothing is signed in then.
    pins: Option<Vec<Pin>>,
    seen: Arc<Mutex<Seen>>,
}

impl HostKey {
    fn accepts(&self, key: &PublicKey) -> bool {
        let Some(kind) = kind_of(&key.algorithm()) else {
            return false;
        };
        let print = key.fingerprint(HashAlg::Sha256).to_string();
        let accepted = self.pins.as_ref().is_none_or(|pins| {
            pins.iter()
                .any(|p| p.print == print && p.kind.is_none_or(|k| k == kind))
        });
        let mut seen = lock(&self.seen);
        seen.kind = kind;
        seen.print = print;
        seen.refused = !accepted;
        accepted
    }
}

impl client::Handler for HostKey {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        match key {
            PublicKeyOrCertificate::PublicKey { key, .. } => Ok(self.accepts(key)),
            // Certificates of host keys need an authority that nobody set up here.
            PublicKeyOrCertificate::Certificate(_) => Ok(false),
        }
    }

    async fn kex_done(
        &mut self,
        _shared_secret: Option<&[u8]>,
        names: &russh::Names,
        session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        let ident = String::from_utf8_lossy(session.remote_sshid()).into_owned();
        let mut seen = lock(&self.seen);
        seen.ident = Some(tls::plain(&ident));
        seen.cipher = Some(format!("SSH {}", names.client_cipher.as_ref()));
        Ok(())
    }
}

/// One connection, after the host key was accepted.
pub(crate) struct Session {
    handle: Handle<HostKey>,
    seen: Arc<Mutex<Seen>>,
}

/// What a command said. No exit code: the server did not say how it ended.
pub(crate) struct Ran {
    pub exit: Option<u32>,
    // Wiped after use: a server can repeat a password that it refused.
    pub out: Zeroizing<Vec<u8>>,
    pub err: Zeroizing<Vec<u8>>,
}

fn lost(e: &russh::Error) -> DriverError {
    DriverError::unreachable(format!(
        "the SSH connection failed: {}",
        tls::plain(&e.to_string())
    ))
}

async fn open(
    target: &Target,
    pins: Option<Vec<Pin>>,
    limit: Duration,
) -> Result<Session, DriverError> {
    let mut config = client::Config::default();
    config.preferred = preferred(pins.as_deref());
    let stream = tls::dial(target, limit).await?;
    let seen = Arc::new(Mutex::new(Seen::default()));
    let host = HostKey {
        pins,
        seen: seen.clone(),
    };
    let connect = client::connect_stream(Arc::new(config), stream, host);
    let connected = tokio::time::timeout(limit, connect)
        .await
        .map_err(|_| DriverError::unreachable("no SSH connection: time-out"))?;
    match connected {
        Ok(handle) => Ok(Session { handle, seen }),
        Err(_) if lock(&seen).refused => Err(DriverError::refused(
            "host_key_not_trusted",
            "the host key of the server is not the confirmed one",
        )),
        Err(russh::Error::NoCommonAlgo { kind, .. }) => Err(DriverError::refused(
            "tls_not_offered",
            format!(
                "the server offers no algorithm that the vault takes ({kind:?}): it needs modern \
                 OpenSSH settings, or shows a host key of another kind than the confirmed one"
            ),
        )),
        Err(e) => Err(lost(&e)),
    }
}

/// The host key that the server shows. No user name and no password is sent.
pub(crate) async fn probe(target: &Target, limit: Duration) -> Result<Presented, DriverError> {
    let session = open(target, None, limit).await?;
    let seen = lock(&session.seen).clone();
    session.close().await;
    Ok(Presented {
        instance: target.instance.clone(),
        fingerprint: format!("{} {}", seen.kind, seen.print),
        version: seen.ident,
        certificate: None,
    })
}

fn no_sign_in(message: &str) -> DriverError {
    DriverError::refused("account_blocked", message)
}

impl Session {
    /// Connects, checks the pinned key and signs in with one try of the password.
    pub(crate) async fn signed_in(
        target: &Target,
        login: &Login,
        limit: Duration,
    ) -> Result<Self, DriverError> {
        let mut session = open(target, Some(pins_for(target)?), limit).await?;
        match tokio::time::timeout(limit, session.sign_in(login)).await {
            Ok(Ok(())) => Ok(session),
            Ok(Err(e)) => {
                session.close().await;
                Err(e)
            }
            Err(_) => Err(DriverError::unreachable("the sign-in ran out of time")),
        }
    }

    /// The same with a key instead of a password, for [`crate::sftp`].
    pub(crate) async fn signed_in_with_key(
        target: &Target,
        user: &str,
        key: russh::keys::PrivateKey,
        limit: Duration,
    ) -> Result<Self, DriverError> {
        let mut session = open(target, Some(pins_for(target)?), limit).await?;
        let key = russh::keys::PrivateKeyWithHashAlg::new(Arc::new(key), None);
        let answer =
            tokio::time::timeout(limit, session.handle.authenticate_publickey(user, key)).await;
        let failed = match answer {
            Ok(Ok(AuthResult::Success)) => return Ok(session),
            Ok(Ok(AuthResult::Failure { .. })) => {
                DriverError::refused("key_rejected", "the server refused the key of the vault")
            }
            Ok(Err(e)) => lost(&e),
            Err(_) => DriverError::unreachable("the sign-in ran out of time"),
        };
        session.close().await;
        Err(failed)
    }

    /// A channel that speaks the named subsystem of the server.
    pub(crate) async fn subsystem(
        &self,
        name: &str,
        limit: Duration,
    ) -> Result<russh::ChannelStream<client::Msg>, DriverError> {
        let start = async {
            let mut channel = self.handle.channel_open_session().await?;
            channel.request_subsystem(true, name).await?;
            while let Some(message) = channel.wait().await {
                match message {
                    ChannelMsg::Success => return Ok(Some(channel.into_stream())),
                    ChannelMsg::Failure => break,
                    _ => {}
                }
            }
            Ok::<_, russh::Error>(None)
        };
        match tokio::time::timeout(limit, start).await {
            Ok(Ok(Some(stream))) => Ok(stream),
            Ok(Ok(None)) => Err(DriverError::refused(
                "subsystem_refused",
                "the server does not offer SFTP to this account",
            )),
            Ok(Err(e)) => Err(lost(&e)),
            Err(_) => Err(DriverError::unreachable(
                "the server did not answer in time",
            )),
        }
    }

    /// Protocol and cipher of this connection.
    pub(crate) fn encryption(&self) -> Option<String> {
        lock(&self.seen).cipher.clone()
    }

    /// The version line of the server.
    pub(crate) fn ident(&self) -> Option<String> {
        lock(&self.seen).ident.clone()
    }

    async fn sign_in(&mut self, login: &Login) -> Result<(), DriverError> {
        let user = login.username.as_str();
        let unproven = || {
            DriverError::refused(
                "password_not_checked",
                "the server let the account in without asking for its password",
            )
        };
        let rejected = || {
            DriverError::refused(
                "password_rejected",
                "the server refused the user name and password",
            )
        };
        let more = "the server asks for more than a password for this account";
        // Asks which ways there are; no password is in this message.
        let methods = match self
            .handle
            .authenticate_none(user)
            .await
            .map_err(|e| lost(&e))?
        {
            AuthResult::Success => return Err(unproven()),
            AuthResult::Failure {
                remaining_methods, ..
            } => remaining_methods,
        };
        if methods.contains(&MethodKind::Password) {
            let password = login.password.expose();
            return match self
                .handle
                .authenticate_password(user, password)
                .await
                .map_err(|e| lost(&e))?
            {
                AuthResult::Success => Ok(()),
                AuthResult::Failure {
                    partial_success: true,
                    ..
                } => Err(no_sign_in(more)),
                AuthResult::Failure { .. } => Err(rejected()),
            };
        }
        if !methods.contains(&MethodKind::KeyboardInteractive) {
            return Err(no_sign_in(
                "the server does not take a password from this account",
            ));
        }
        let mut answered = false;
        let mut asked = self
            .handle
            .authenticate_keyboard_interactive_start(user, None::<String>)
            .await
            .map_err(|e| lost(&e))?;
        // A few rounds: PAM may send notes without a question.
        for _ in 0..4 {
            let answers = match asked {
                Asked::Success if answered => return Ok(()),
                Asked::Success => return Err(unproven()),
                Asked::Failure {
                    partial_success, ..
                } if answered && !partial_success => return Err(rejected()),
                Asked::Failure { .. } => return Err(no_sign_in(more)),
                Asked::InfoRequest { prompts, .. } => match prompts.as_slice() {
                    [] => Vec::new(),
                    // Only a question for a password gets it: a code of a second factor is asked for in the same way.
                    [one]
                        if !one.echo
                            && !answered
                            && one.prompt.to_lowercase().contains("password") =>
                    {
                        answered = true;
                        vec![login.password.expose().to_owned()]
                    }
                    // A second question, or one whose answer would be shown: nothing is sent.
                    _ => return Err(no_sign_in(more)),
                },
            };
            asked = self
                .handle
                .authenticate_keyboard_interactive_respond(answers)
                .await
                .map_err(|e| lost(&e))?;
        }
        Err(no_sign_in(more))
    }

    /// Runs one fixed command and writes `input` to it. `Err`: the input never left the vault.
    /// `Ok` without an exit code: it may or may not have arrived and done its work.
    pub(crate) async fn run(
        &self,
        command: &'static str,
        input: &[u8],
        limit: Duration,
    ) -> Result<Ran, DriverError> {
        let start = async {
            let mut channel = self.handle.channel_open_session().await?;
            channel.exec(true, command).await?;
            loop {
                match channel.wait().await {
                    Some(ChannelMsg::Success) => return Ok(Some(channel)),
                    Some(ChannelMsg::Failure | ChannelMsg::Close) | None => return Ok(None),
                    Some(_) => {}
                }
            }
        };
        let mut channel = tokio::time::timeout(limit, start)
            .await
            .map_err(|_| DriverError::unreachable("the server did not start the command in time"))?
            .map_err(|e: russh::Error| lost(&e))?
            .ok_or_else(|| {
                DriverError::refused(
                    "refused",
                    "the server does not run commands for this account",
                )
            })?;
        let mut ran = Ran {
            exit: None,
            // All at once: a buffer that grows leaves copies behind.
            out: Zeroizing::new(Vec::with_capacity(MAX_OUTPUT)),
            err: Zeroizing::new(Vec::with_capacity(MAX_OUTPUT)),
        };
        // From here on the input may have arrived.
        let rest = async {
            channel.data(input).await?;
            channel.eof().await?;
            while let Some(message) = channel.wait().await {
                match message {
                    ChannelMsg::Data { data } => keep(&mut ran.out, &data),
                    ChannelMsg::ExtendedData { data, .. } => keep(&mut ran.err, &data),
                    ChannelMsg::ExitStatus { exit_status } => ran.exit = Some(exit_status),
                    ChannelMsg::Close => break,
                    _ => {}
                }
            }
            Ok::<(), russh::Error>(())
        };
        // An exit code that arrived counts, whatever happened to the connection after it.
        match tokio::time::timeout(limit, rest).await {
            Ok(Ok(())) | Ok(Err(_)) | Err(_) => {}
        }
        Ok(ran)
    }

    pub(crate) async fn close(self) {
        let bye = self
            .handle
            .disconnect(Disconnect::ByApplication, "done", "en");
        // A server that is gone needs no goodbye.
        tokio::time::timeout(Duration::from_secs(2), bye).await.ok();
    }
}

fn keep(into: &mut Vec<u8>, data: &[u8]) {
    let room = MAX_OUTPUT.saturating_sub(into.len());
    into.extend_from_slice(data.get(..room).unwrap_or(data));
}
