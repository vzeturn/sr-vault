//! The socket of the console program. It is the way in when nobody can sign in: whoever may use it is already the user of
//! the server or root on this machine, and the shares are asked for all the same.
//!
//! One line of JSON in, one line out, see `sv_types::recovery::ConsoleRequest`. The log gets the codes of refusals only.
use crate::error::Fail;
use crate::routes::system::state_of;
use crate::state::App;
use crate::{recovery, reset_owner, ways_back};
use std::io::{self, ErrorKind};
use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use sv_types::recovery::{ConsoleAnswer, ConsoleRequest};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio::time::{sleep, timeout};
use zeroize::Zeroizing;

const MOST_BYTES: usize = 16 * 1024;
const MOST_CALLS: usize = 4;
const TIME: Duration = Duration::from_secs(10);

#[must_use]
pub fn socket(dir: &Path) -> PathBuf {
    dir.join("console.sock")
}

/// The folder is private to the user of the server, and so is the socket.
fn bind(path: &Path) -> io::Result<(UnixListener, u32)> {
    match std::fs::symlink_metadata(path) {
        // Of a server that was stopped hard. Another one cannot run: the vault has a lock.
        Ok(m) if m.file_type().is_socket() => std::fs::remove_file(path)?,
        Ok(_) => return Err(ErrorKind::AlreadyExists.into()),
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let listener = UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok((listener, std::fs::symlink_metadata(path)?.uid()))
}

/// The socket and the user who owns it.
pub struct Open(UnixListener, u32);

/// Before the server says that it runs, so that the console program finds the socket with its rights set.
/// None: a line in the log. Everything else works without it.
#[must_use]
pub fn open(app: &App) -> Option<Open> {
    bind(&socket(&app.config.data_dir))
        .map(|(listener, own)| Open(listener, own))
        .inspect_err(|e| {
            tracing::error!(kind = %e.kind(), "the console program cannot reach the server");
        })
        .ok()
}

pub async fn run(app: Arc<App>, at: Option<Open>, mut stopped: watch::Receiver<bool>) {
    let Some(Open(listener, own)) = at else {
        return;
    };
    let path = socket(&app.config.data_dir);
    let mut open = JoinSet::new();
    loop {
        let got = tokio::select! {
            _ = stopped.wait_for(|s| *s) => break,
            got = listener.accept() => got,
            Some(_) = open.join_next(), if !open.is_empty() => continue,
        };
        match got {
            Ok((stream, _)) if may(&stream, own) && open.len() < MOST_CALLS => {
                let app = Arc::clone(&app);
                open.spawn(async move {
                    // Too slow or gone: nobody is left to tell.
                    let _ = serve(app, stream).await;
                });
            }
            Ok(_) => tracing::warn!("a call of the console was refused"),
            Err(e) => {
                tracing::warn!(kind = %e.kind(), "accept on the console socket failed");
                sleep(Duration::from_millis(100)).await;
            }
        }
    }
    let _ = timeout(TIME, async { while open.join_next().await.is_some() {} }).await;
    let _ = std::fs::remove_file(&path);
}

fn may(stream: &UnixStream, own: u32) -> bool {
    stream
        .peer_cred()
        .is_ok_and(|c| c.uid() == own || c.uid() == 0)
}

async fn serve(app: Arc<App>, mut stream: UnixStream) -> io::Result<()> {
    let line = timeout(TIME, read(&mut stream)).await??;
    let answer = tokio::task::spawn_blocking(move || answer(&app, line))
        .await
        .map_err(io::Error::other)?;
    timeout(TIME, async {
        stream.write_all(&answer).await?;
        stream.shutdown().await
    })
    .await?
}

/// None: longer than any request can be.
async fn read(stream: &mut UnixStream) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
    // Room for all, so that it never moves and leaves a copy behind.
    let mut all = Zeroizing::new(vec![0; MOST_BYTES]);
    let mut n = 0;
    while n < MOST_BYTES {
        let got = stream.read(&mut all[n..]).await?;
        let end = all[n..n + got].iter().position(|b| *b == b'\n');
        n += got;
        if got == 0 || end.is_some() {
            all.truncate(n);
            return Ok(Some(all));
        }
    }
    Ok(None)
}

fn answer(app: &App, line: Option<Zeroizing<Vec<u8>>>) -> Zeroizing<Vec<u8>> {
    let done = || {
        let line = line.ok_or_else(Fail::too_large)?;
        let mut request: ConsoleRequest =
            serde_json::from_slice(&line).map_err(|_| Fail::invalid())?;
        match (request.recover.take(), request.reset_owner.take()) {
            (None, None) => Ok(None),
            (Some(r), None) => recovery::accept(app, r).map(Some),
            (None, Some(r)) => reset_owner::accept(app, r).map(Some),
            (Some(_), Some(_)) => Err(Fail::invalid()),
        }
    };
    let (recovered, fail) = match done() {
        Ok(r) => (r, None),
        Err(f) => {
            tracing::warn!(code = f.code, "a step on the console was refused");
            (None, Some(f))
        }
    };
    let answer = ConsoleAnswer {
        status: state_of(app, &app.vault.status()),
        // After the step, so that it says what is open now.
        ways: ways_back::for_console(app),
        recovered,
        code: fail.as_ref().map(|f| f.code.to_owned()),
        message: fail.map(|f| f.message.to_string()),
    };
    let mut out = Zeroizing::new(Vec::with_capacity(4096));
    if serde_json::to_writer(&mut *out, &answer).is_err() {
        out.clear();
    }
    out.push(b'\n');
    out
}
