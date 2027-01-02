//! Root helper: starts, opens the data partition, applies the settings, then answers typed requests on a socket.
mod clock;
mod core;
mod events;
mod host;
mod outbound;
mod root_key;
pub(crate) mod unlock;
mod update;

use self::core::After;
pub use self::core::Core;
pub use self::host::Paths;

use crate::cmd::{Runner, System};
use crate::proto::{ErrorCode, MAX_LINE, Request, Response, Role};
use crate::slots::Boot;
use crate::{UID_CONSOLE, UID_VAULT};
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixDatagram, UnixListener, UnixStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;
use zeroize::Zeroize;

const MAX_CLIENTS: usize = 24;

/// Lines go to the journal; no request content is ever part of them.
#[allow(clippy::print_stderr)]
pub fn note(text: &str) {
    eprintln!("sv-sysd: {text}");
}

pub fn peer_uid(s: &UnixStream) -> io::Result<u32> {
    #[cfg(target_os = "linux")]
    {
        let c = nix::sys::socket::getsockopt(s, nix::sys::socket::sockopt::PeerCredentials)?;
        Ok(c.uid())
    }
    #[cfg(not(target_os = "linux"))]
    {
        Ok(nix::unistd::getpeereid(s)?.0.as_raw())
    }
}

/// Root counts as nobody: no part of the product talks to the helper as root.
pub fn role_of(uid: u32) -> Option<Role> {
    match uid {
        UID_VAULT => Some(Role::Vault),
        UID_CONSOLE => Some(Role::Console),
        _ => None,
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn answer(s: &mut UnixStream, r: &Response) -> io::Result<()> {
    let mut b = serde_json::to_vec(r)?;
    b.push(b'\n');
    let done = s.write_all(&b);
    b.zeroize();
    done
}

/// One connection, one request after the other.
pub fn serve_one<R: Runner>(
    core: &Mutex<Core<R>>,
    stream: UnixStream,
    role: Option<Role>,
    act: &dyn Fn(After),
) -> io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(600)))?;
    stream.set_write_timeout(Some(Duration::from_secs(10)))?;
    let mut out = stream.try_clone()?;
    let Some(role) = role else {
        return answer(
            &mut out,
            &Response::Error {
                code: ErrorCode::Denied,
                message: "not allowed".into(),
            },
        );
    };
    let mut input = BufReader::new(stream);
    let mut login_until = 0u64;
    loop {
        let mut line = Vec::new();
        (&mut input)
            .take(MAX_LINE + 1)
            .read_until(b'\n', &mut line)?;
        if line.is_empty() {
            return Ok(());
        }
        if line.len() as u64 > MAX_LINE || line.last() != Some(&b'\n') {
            return answer(
                &mut out,
                &Response::Error {
                    code: ErrorCode::BadRequest,
                    message: "the request is too long or cut off".into(),
                },
            );
        }
        let request = serde_json::from_slice::<Request>(&line);
        line.zeroize();
        let (response, after) = match request {
            // The text of the parser error could repeat what was sent.
            Err(_) => (
                Response::Error {
                    code: ErrorCode::BadRequest,
                    message: "unknown request".into(),
                },
                After::Nothing,
            ),
            Ok(r) => lock(core).handle(role, &mut login_until, r),
        };
        answer(&mut out, &response)?;
        act(after);
    }
}

/// Tells systemd that the service is ready.
fn notify(text: &str) {
    if let Some(path) = std::env::var_os("NOTIFY_SOCKET")
        && let Ok(s) = UnixDatagram::unbound()
    {
        let _ = s.send_to(text.as_bytes(), path);
    }
}

pub fn run() -> io::Result<()> {
    let boot = Boot::from_cmdline(&fs::read_to_string("/proc/cmdline")?)
        .ok_or_else(|| io::Error::other("this is not an installed SR Vault"))?;
    let core = Arc::new(Mutex::new(Core::new(System, Paths::system(), boot)));
    {
        let mut c = lock(&core);
        for (path, mode) in [
            ("/run/sv", 0o755),
            (c.paths.networkd.as_str(), 0o755),
            (c.paths.timesyncd.as_str(), 0o755),
        ] {
            fs::create_dir_all(path)?;
            fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
        }
        c.start();
    }
    let _ = fs::remove_file(crate::SOCKET);
    let listener = UnixListener::bind(crate::SOCKET)?;
    // Everybody may connect, only two user ids get an answer.
    fs::set_permissions(crate::SOCKET, fs::Permissions::from_mode(0o666))?;
    notify("READY=1");

    let ticking = core.clone();
    std::thread::spawn(move || {
        loop {
            std::thread::sleep(Duration::from_millis(500));
            lock(&ticking).tick();
        }
    });
    let trial = core.clone();
    std::thread::spawn(move || update::watch_trial(&trial));

    let clients = Arc::new(AtomicUsize::new(0));
    for stream in listener.incoming() {
        let Ok(stream) = stream else { continue };
        let role = peer_uid(&stream).ok().and_then(role_of);
        if role.is_none() || clients.fetch_add(1, Ordering::SeqCst) >= MAX_CLIENTS {
            if role.is_some() {
                clients.fetch_sub(1, Ordering::SeqCst);
            }
            let mut s = stream;
            let _ = s.set_write_timeout(Some(Duration::from_millis(200)));
            let code = if role.is_none() {
                ErrorCode::Denied
            } else {
                ErrorCode::Busy
            };
            let _ = answer(
                &mut s,
                &Response::Error {
                    code,
                    message: "not possible".into(),
                },
            );
            continue;
        }
        let (core, clients) = (core.clone(), clients.clone());
        std::thread::spawn(move || {
            let worker = core.clone();
            let act = move |a: After| match a {
                After::Nothing => {}
                After::Power(verb) => {
                    std::thread::spawn(move || {
                        std::thread::sleep(Duration::from_millis(700));
                        if let Err(e) = System.run("systemctl", &[verb], None) {
                            note(&e.to_string());
                        }
                    });
                }
                After::Update(job) => {
                    let core = worker.clone();
                    std::thread::spawn(move || update::work(&core, &job));
                }
            };
            let _ = serve_one(&core, stream, role, &act);
            clients.fetch_sub(1, Ordering::SeqCst);
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    mod session;
}
