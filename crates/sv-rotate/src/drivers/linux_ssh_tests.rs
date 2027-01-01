//! The Linux driver against an SSH server inside the test process, which counts what reaches it.
use super::*;
use crate::driver::Certainty;
use crate::secret::Secret;
use russh::keys::ssh_key::HashAlg;
use russh::keys::ssh_key::private::{Ed25519Keypair, PrivateKey};
use russh::server::{self, Auth};
use russh::{Channel, ChannelId, MethodKind, MethodSet};
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use tokio::net::TcpListener;

const ADMIN: &str = "admin-made-up-1";
const NEW: &str = "New-made-up-2:' $x";

/// What the server asks for at sign-in.
#[derive(Clone, Copy, PartialEq)]
enum Ways {
    Password,
    /// So many hidden questions at once, then another round of one when `again`.
    Questions {
        count: usize,
        again: bool,
    },
    /// One hidden question for the code of a second factor.
    Code,
}

#[derive(Clone, Copy)]
enum Change {
    Done,
    /// The line arrives, then the channel ends without an exit code.
    Cut,
}

#[derive(Default)]
struct Log {
    sign_in_messages: u32,
    passwords: Vec<String>,
    commands: Vec<String>,
    input: Vec<u8>,
}

#[derive(Clone)]
struct Fake {
    ways: Ways,
    change: Change,
    log: Arc<Mutex<Log>>,
    running: Vec<u8>,
    rounds: u32,
}

const REPORT: &str = "@@passwd\nroot:x:0:0::/root:/bin/sh\napp:x:1001:1001::/:/bin/sh\n\
rot:x:1002:1002::/:/bin/sh\n\n@@rc 0\n@@group\nroot:x:0:\n@@rc 0\n@@defs\nUID_MIN 1000\n@@rc 0\n\
@@os\nPRETTY_NAME=\"Test 1\"\n@@rc 0\n@@now\n1798761600\n@@rc 0\n@@uid\n1002\n@@rc 0\n\
@@mounts\no / overlay rw 0 0\n@@rc 0\n@@getent\napp:x:1001:1001::/:/bin/sh\n@@rc 0\n@@ids\n1001\n\
@@rc 0\n@@names\napp\n@@rc 0\n@@right\n/usr/sbin/chpasswd\n@@rc 0\n@@state\napp P x\n@@rc 0\n\
@@age\nPassword inactive\t: never\nAccount expires\t: never\n@@rc 0\n@@rules\n\
User app is not allowed to run sudo on t.\n@@rc 0\n";

impl Fake {
    fn reject(&self) -> Auth {
        let method = match self.ways {
            Ways::Password => MethodKind::Password,
            Ways::Questions { .. } | Ways::Code => MethodKind::KeyboardInteractive,
        };
        Auth::Reject {
            proceed_with_methods: Some(MethodSet::from(&[method][..])),
            partial_success: false,
        }
    }
    fn ask(text: &'static str, count: usize) -> Auth {
        Auth::Partial {
            name: Cow::Borrowed(""),
            instructions: Cow::Borrowed(""),
            prompts: vec![(Cow::Borrowed(text), false); count].into(),
        }
    }
}

impl server::Handler for Fake {
    type Error = russh::Error;

    async fn auth_none(&mut self, _user: &str) -> Result<Auth, Self::Error> {
        self.log.lock().unwrap().sign_in_messages += 1;
        Ok(self.reject())
    }

    async fn auth_password(&mut self, _user: &str, password: &str) -> Result<Auth, Self::Error> {
        let mut log = self.log.lock().unwrap();
        log.sign_in_messages += 1;
        log.passwords.push(password.to_owned());
        drop(log);
        Ok(if password == ADMIN {
            Auth::Accept
        } else {
            self.reject()
        })
    }

    async fn auth_keyboard_interactive<'a>(
        &'a mut self,
        _user: &str,
        _submethods: &str,
        response: Option<server::Response<'a>>,
    ) -> Result<Auth, Self::Error> {
        let (text, count, again) = match self.ways {
            Ways::Questions { count, again } => ("Password: ", count, again),
            Ways::Code => ("Verification code: ", 1, false),
            Ways::Password => return Ok(self.reject()),
        };
        let answers: Vec<String> = response
            .into_iter()
            .flatten()
            .map(|a| String::from_utf8_lossy(&a).into_owned())
            .collect();
        let right = answers.first().is_some_and(|a| a == ADMIN);
        let mut log = self.log.lock().unwrap();
        log.sign_in_messages += 1;
        log.passwords.extend(answers);
        drop(log);
        self.rounds += 1;
        Ok(match self.rounds {
            1 => Self::ask(text, count),
            2 if again => Self::ask(text, 1),
            _ if right => Auth::Accept,
            _ => self.reject(),
        })
    }

    async fn channel_open_session(
        &mut self,
        _channel: Channel<server::Msg>,
        reply: server::ChannelOpenHandle,
        _session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        self.running = data.to_vec();
        let command = String::from_utf8_lossy(data).into_owned();
        self.log.lock().unwrap().commands.push(command);
        session.channel_success(channel)
    }

    async fn data(
        &mut self,
        _channel: ChannelId,
        data: &[u8],
        _session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        if self.running == CHANGE.as_bytes() {
            self.log.lock().unwrap().input.extend_from_slice(data);
        }
        Ok(())
    }

    async fn channel_eof(
        &mut self,
        channel: ChannelId,
        session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        let change = self.running == CHANGE.as_bytes();
        if !change {
            session.data(channel, REPORT.as_bytes().to_vec())?;
        }
        if !change || matches!(self.change, Change::Done) {
            session.exit_status_request(channel, 0)?;
        }
        session.close(channel)
    }
}

fn key(seed: u8) -> PrivateKey {
    PrivateKey::from(Ed25519Keypair::from_seed(&[seed; 32]))
}

fn print_of(key: &PrivateKey) -> String {
    format!(
        "ssh-ed25519 {}",
        key.public_key().fingerprint(HashAlg::Sha256)
    )
}

async fn serve(ways: Ways, change: Change) -> (Target, Arc<Mutex<Log>>) {
    let log = Arc::new(Mutex::new(Log::default()));
    let fake = Fake {
        ways,
        change,
        log: log.clone(),
        running: Vec::new(),
        rounds: 0,
    };
    let mut config = server::Config::default();
    config.keys = vec![key(7)];
    config.auth_rejection_time = Duration::ZERO;
    config.auth_rejection_time_initial = Some(Duration::ZERO);
    let config = Arc::new(config);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let (config, fake) = (config.clone(), fake.clone());
            tokio::spawn(async move {
                if let Ok(running) = server::run_stream(config, stream, fake).await {
                    running.await.ok();
                }
            });
        }
    });
    (target(port, Some(&print_of(&key(7)))), log)
}

fn target(port: u16, pin: Option<&str>) -> Target {
    let mut options = BTreeMap::new();
    if let Some(pin) = pin {
        options.insert(ssh::OPT_HOST_KEY.to_owned(), pin.to_owned());
    }
    let mut target = Target::one("127.0.0.1", port, &options).unwrap();
    target.local = true;
    target
}

fn driver() -> LinuxDriver {
    LinuxDriver::new(DenyList::default())
}

fn login(name: &str, password: &str) -> Login {
    Login::new(name, Secret::new(password))
}

async fn change(target: &Target, admin: &Login) -> Result<(), DriverError> {
    let new = Secret::new(NEW);
    let change = crate::driver::Change {
        access: Access::Admin(admin),
        account: "app",
        new: &new,
        change_id: "1",
    };
    driver().set(target, change).await
}

#[tokio::test]
async fn attack_the_password_goes_only_to_standard_input() {
    let (target, log) = serve(Ways::Password, Change::Done).await;
    change(&target, &login("rot", ADMIN)).await.unwrap();
    let log = log.lock().unwrap();
    assert_eq!(log.input, format!("app:{NEW}\n").as_bytes());
    assert_eq!(log.commands.len(), 2);
    assert_eq!(log.commands[1], "sudo -n /usr/sbin/chpasswd");
    assert!(log.commands.iter().all(|c| !c.contains("made-up")));
    assert_eq!(log.passwords, [ADMIN]);
}

#[tokio::test]
async fn a_cut_after_the_line_is_unknown() {
    let (target, log) = serve(Ways::Password, Change::Cut).await;
    let e = change(&target, &login("rot", ADMIN)).await.unwrap_err();
    assert_eq!(e.certainty, Certainty::Unknown, "{e}");
    assert!(!log.lock().unwrap().input.is_empty());
}

#[tokio::test]
async fn attack_a_wrong_host_key_gets_no_sign_in() {
    let (good, log) = serve(Ways::Password, Change::Done).await;
    let wrong = target(good.port, Some(&print_of(&key(8))));
    let e = change(&wrong, &login("rot", ADMIN)).await.unwrap_err();
    assert_eq!(e.code, "host_key_not_trusted");
    assert_eq!(e.certainty, Certainty::NotApplied);
    let tried = driver().test(&wrong, &login("app", ADMIN)).await;
    assert!(matches!(tried, TestOutcome::Unreachable(_)), "{tried:?}");
    // The right digest with another kind of key is another key.
    let kind = print_of(&key(7)).replace("ssh-ed25519", "rsa");
    let other = target(good.port, Some(&kind));
    assert!(change(&other, &login("rot", ADMIN)).await.is_err());
    // No pin, or one that cannot be read: never trusted on sight.
    for pin in [None, Some("SHA256:short"), Some("x=")] {
        let e = change(&target(good.port, pin), &login("rot", ADMIN)).await;
        assert_eq!(e.unwrap_err().code, "config", "{pin:?}");
    }
    assert_eq!(log.lock().unwrap().sign_in_messages, 0);
    // The probe shows the key and signs nothing in.
    let shown = driver().probe(&target(good.port, None)).await.unwrap();
    assert_eq!(shown.fingerprint, print_of(&key(7)));
    assert_eq!(log.lock().unwrap().sign_in_messages, 0);
}

#[tokio::test]
async fn attack_only_one_password_question_is_answered() {
    let two = Ways::Questions {
        count: 2,
        again: false,
    };
    let (target, log) = serve(two, Change::Done).await;
    let tried = driver().test(&target, &login("app", ADMIN)).await;
    assert!(matches!(tried, TestOutcome::Blocked(_)), "{tried:?}");
    assert!(log.lock().unwrap().passwords.is_empty());

    let (target, log) = serve(Ways::Code, Change::Done).await;
    let tried = driver().test(&target, &login("app", ADMIN)).await;
    assert!(matches!(tried, TestOutcome::Blocked(_)), "{tried:?}");
    assert!(log.lock().unwrap().passwords.is_empty());

    let factor = Ways::Questions {
        count: 1,
        again: true,
    };
    let (target, log) = serve(factor, Change::Done).await;
    let tried = driver().test(&target, &login("app", ADMIN)).await;
    assert!(matches!(tried, TestOutcome::Blocked(_)), "{tried:?}");
    assert_eq!(log.lock().unwrap().passwords, [ADMIN]);

    let one = Ways::Questions {
        count: 1,
        again: false,
    };
    let (target, log) = serve(one, Change::Done).await;
    let tried = driver().test(&target, &login("app", ADMIN)).await;
    assert_eq!(tried, TestOutcome::Accepted);
    let tried = driver().test(&target, &login("app", "wrong-made-up")).await;
    assert!(!matches!(tried, TestOutcome::Accepted), "{tried:?}");
    assert_eq!(log.lock().unwrap().passwords.len(), 2);

    let (target, _) = serve(Ways::Password, Change::Done).await;
    let tried = driver().test(&target, &login("app", "wrong-made-up")).await;
    assert_eq!(tried, TestOutcome::Rejected);
}

#[test]
fn attack_old_algorithms_are_not_offered() {
    let offered = ssh::offered();
    assert!(offered.contains(&"rsa-sha2-256".to_owned()));
    for old in ["ssh-rsa", "ssh-dss"] {
        assert!(!offered.contains(&old.to_owned()), "{old}");
    }
    for name in &offered {
        assert!(!name.ends_with("sha1") && !name.ends_with("-cbc"), "{name}");
        assert!(
            !name.contains("group1") && !name.contains("hmac-sha1"),
            "{name}"
        );
    }
}

#[test]
fn one_server_one_name_one_owner() {
    let driver = driver();
    let (one, two) = (target(22, None), target(2222, None));
    assert_eq!(
        driver.account_key(&one, "app"),
        driver.account_key(&one, "app")
    );
    assert_ne!(
        driver.account_key(&one, "app"),
        driver.account_key(&one, "App")
    );
    assert_ne!(
        driver.account_key(&one, "app"),
        driver.account_key(&two, "app")
    );
    assert!(!driver.capabilities().multi_instance);
}

#[test]
fn the_change_command_has_no_variable_part() {
    assert_eq!(CHANGE, "sudo -n /usr/sbin/chpasswd");
    assert!(!LOOK.contains('\''), "LOOK stands in single quotes");
    assert_eq!(&change_line("app", "p:w")[..], b"app:p:w\n");
}
