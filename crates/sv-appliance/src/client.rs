//! Client of sv-sysd. Blocking: in async code call it through `tokio::task::spawn_blocking`.
use crate::proto::{ErrorCode, MAX_LINE, Request, Response};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;
use zeroize::Zeroize;

#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    #[error("the system helper does not answer: {0}")]
    Io(#[from] io::Error),
    #[error("{message}")]
    Refused { code: ErrorCode, message: String },
    #[error("unexpected answer from the system helper")]
    Protocol,
}

pub struct Client {
    stream: BufReader<UnixStream>,
}

impl Client {
    pub fn connect(path: impl AsRef<Path>) -> Result<Self, ClientError> {
        // A change of the network or a probe takes some seconds.
        Self::connect_within(path, Duration::from_secs(60))
    }

    /// Every answer has to come within `limit`.
    pub fn connect_within(path: impl AsRef<Path>, limit: Duration) -> Result<Self, ClientError> {
        let s = UnixStream::connect(path)?;
        s.set_read_timeout(Some(limit))?;
        s.set_write_timeout(Some(Duration::from_secs(10)))?;
        Ok(Self {
            stream: BufReader::new(s),
        })
    }

    /// `Response::Error` comes back as `ClientError::Refused`. After an `Io` error connect again.
    pub fn call(&mut self, request: &Request) -> Result<Response, ClientError> {
        let mut line = serde_json::to_vec(request).map_err(|_| ClientError::Protocol)?;
        line.push(b'\n');
        let sent = self.stream.get_mut().write_all(&line);
        line.zeroize();
        sent?;
        let mut answer = Vec::new();
        // Answers with many bans or events are larger than requests.
        (&mut self.stream)
            .take(MAX_LINE * 64)
            .read_until(b'\n', &mut answer)?;
        if answer.is_empty() {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
        }
        let r = serde_json::from_slice(&answer).map_err(|_| ClientError::Protocol);
        answer.zeroize();
        match r? {
            Response::Error { code, message } => Err(ClientError::Refused { code, message }),
            r => Ok(r),
        }
    }
}
