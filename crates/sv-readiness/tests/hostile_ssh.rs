#![cfg(feature = "checks")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! H10 and H11: a made-up SSH server that notes what it hears.
mod net;
use net::*;
use russh::keys::ssh_key::{Algorithm, LineEnding};
use russh::keys::{HashAlg, PrivateKey};
use russh::server::{self, Auth, VerifiedPublicKey};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use sv_readiness::checks::{Request, RunReport, SftpLogin};
use sv_readiness::facts::*;
use zeroize::Zeroizing;

const USER: &str = "made-up-user";

fn new_key() -> PrivateKey {
    PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap()
}
fn text(key: &PrivateKey) -> String {
    key.to_openssh(LineEnding::LF).unwrap().to_string()
}
fn login(key: &str) -> Option<SftpLogin> {
    Some(SftpLogin::new(USER, Zeroizing::new(key.to_owned())))
}

struct Ears {
    heard: Arc<Mutex<Vec<String>>>,
    /// Lets everybody in, and then has no SFTP.
    open: bool,
}
impl server::Handler for Ears {
    type Error = russh::Error;
    async fn auth_none(&mut self, user: &str) -> Result<Auth, Self::Error> {
        self.heard.lock().unwrap().push(format!("none {user}"));
        Ok(Auth::reject())
    }
    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        self.heard
            .lock()
            .unwrap()
            .push(format!("password {user} {password}"));
        Ok(Auth::reject())
    }
    async fn auth_publickey(
        &mut self,
        user: &str,
        _: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        self.heard.lock().unwrap().push(format!("key {user}"));
        Ok(if self.open {
            Auth::Accept
        } else {
            Auth::reject()
        })
    }
}

/// Fingerprint, what the server heard, and the report.
async fn ask(
    pin: impl Fn(&str) -> Option<String>,
    login: Option<SftpLogin>,
    open: bool,
) -> (String, Vec<String>, RunReport) {
    let key = new_key();
    let print = key.public_key().fingerprint(HashAlg::Sha256).to_string();
    let mut config = server::Config::default();
    config.keys = vec![key];
    config.auth_rejection_time = Duration::from_millis(10);
    let config = Arc::new(config);
    let heard = Arc::new(Mutex::new(Vec::new()));
    let ears = heard.clone();
    let real = serve(move |s| {
        let (config, heard) = (config.clone(), ears.clone());
        async move {
            if let Ok(session) = server::run_stream(config, s, Ears { heard, open }).await {
                let _ = session.await;
            }
        }
    });
    let net = Net::new();
    net.lead("10.9.0.6:22", real.await);
    let ask = Request::Backup {
        host: "10.9.0.6".into(),
        port: 22,
        host_key: pin(&print),
        login,
        path: "backup".into(),
    };
    let r = net.run(vec![ask]).await;
    let heard = heard.lock().unwrap().clone();
    (print, heard, r)
}

#[tokio::test]
async fn h10_the_host_key_comes_first() {
    let key = text(&new_key());
    let (print, heard, r) = ask(|_| None, login(&key), true).await;
    assert_eq!(fault(&r, Check::BackupTarget), Fault::HostKeyUnknown);
    assert_eq!(
        find(&r, Check::BackupTarget).host_key.as_ref(),
        Some(&print)
    );
    assert!(heard.is_empty(), "{heard:?}");

    let other = new_key()
        .public_key()
        .fingerprint(HashAlg::Sha256)
        .to_string();
    let (print, heard, r) = ask(|_| Some(other.clone()), login(&key), true).await;
    assert_eq!(fault(&r, Check::BackupTarget), Fault::HostKeyChanged);
    assert_eq!(
        find(&r, Check::BackupTarget).host_key.as_ref(),
        Some(&print)
    );
    assert!(heard.is_empty(), "{heard:?}");

    let (_, heard, r) = ask(|p| Some(p.into()), None, true).await;
    assert_eq!(fact(&r, Check::BackupTarget), &Fact::BackupTarget);
    assert_eq!(
        find(&r, Check::BackupWrite).seen,
        Seen::NotTested(Why::NoLogin)
    );
    assert!(heard.is_empty(), "{heard:?}");
}

#[tokio::test]
async fn h10_h11_a_refused_key() {
    let key = text(&new_key());
    let (_, heard, r) = ask(|p| Some(p.into()), login(&key), false).await;
    assert_eq!(fault(&r, Check::BackupTarget), Fault::SignInRefused);
    assert_eq!(heard, [format!("key {USER}")]);
    // Nothing of the login is in the report.
    let all = format!(
        "{r:?} {} {:?}",
        serde_json::to_string(&r).unwrap(),
        login(&key)
    );
    assert!(!all.contains(USER) && !all.contains("PRIVATE KEY"));
    let secret = key.lines().nth(2).unwrap();
    assert!(!all.contains(secret));

    // A key that cannot be read never leaves the vault, not even as a sign-in.
    for junk in [
        "",
        "hello",
        "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----",
    ] {
        let (_, heard, r) = ask(|p| Some(p.into()), login(junk), true).await;
        assert_eq!(fault(&r, Check::BackupTarget), Fault::SignInRefused);
        assert!(heard.is_empty());
    }
    // Signed in, but no SFTP there.
    let (_, _, r) = ask(|p| Some(p.into()), login(&key), true).await;
    let f = fault(&r, Check::BackupTarget);
    assert!(matches!(f, Fault::SshFailed | Fault::TimedOut), "{f:?}");
}
