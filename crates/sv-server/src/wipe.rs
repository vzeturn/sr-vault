//! Bodies of answers. Buffers for secrets on their way in and out are wiped on drop, and growing one leaves no copy
//! behind; large files go out piece by piece.
use crate::temp::Outgoing;
use axum::body::{Body, HttpBody};
use bytes::Bytes;
use serde::Serialize;
use std::fs::File;
use std::io::{self, Read as _};
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll, ready};
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

/// A growing buffer. A plain `Vec` leaves the old content in freed memory each time it moves.
#[derive(Default)]
pub struct Wiped(Zeroizing<Vec<u8>>);

impl Wiped {
    #[must_use]
    pub fn with_capacity(n: usize) -> Self {
        Self(Zeroizing::new(Vec::with_capacity(n)))
    }
    pub fn push(&mut self, data: &[u8]) {
        let need = self.0.len() + data.len();
        if need > self.0.capacity() {
            let mut bigger = Vec::with_capacity(need.max(self.0.capacity() * 2).max(256));
            bigger.extend_from_slice(&self.0);
            self.0 = Zeroizing::new(bigger);
        }
        self.0.extend_from_slice(data);
    }
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    #[must_use]
    pub fn into_inner(self) -> Zeroizing<Vec<u8>> {
        self.0
    }
}

impl io::Write for Wiped {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.push(data);
        Ok(data.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// JSON of an answer that may hold a secret.
pub fn json<T: Serialize>(value: &T) -> Result<Body, serde_json::Error> {
    let mut out = Wiped::with_capacity(1024);
    serde_json::to_writer(&mut out, value)?;
    Ok(Body::from(Bytes::from_owner(out.into_inner())))
}

/// A file as the body of an answer. One piece at a time is in memory, read on a thread that may wait for the disk.
///
/// How fast it goes out is up to the caller. So the file, its space and its place in the pool belong to the body and
/// are given back at its end, when the caller goes away, or when the time is over, also while nobody asks for more.
pub struct FileBody {
    from: Arc<Mutex<Option<Outgoing>>>,
    reading: Option<JoinHandle<io::Result<Vec<u8>>>>,
    clock: JoinHandle<()>,
}

impl FileBody {
    /// Must be called inside the runtime; its blocking threads are.
    #[must_use]
    pub fn new(file: Outgoing) -> Self {
        let end = file.end;
        let from = Arc::new(Mutex::new(Some(file)));
        let held = Arc::clone(&from);
        let clock = tokio::spawn(async move {
            tokio::time::sleep_until(end.into()).await;
            if release(&held) {
                tracing::warn!("a file went out too slowly and was broken off");
            }
        });
        Self {
            from,
            reading: None,
            clock,
        }
    }
}

fn release(held: &Mutex<Option<Outgoing>>) -> bool {
    let file = held.lock().unwrap_or_else(PoisonError::into_inner).take();
    file.is_some()
}

impl Drop for FileBody {
    fn drop(&mut self) {
        self.clock.abort();
        release(&self.from);
    }
}

fn piece(mut file: &File) -> io::Result<Vec<u8>> {
    let mut buf = vec![0; 64 * 1024];
    let n = file.read(&mut buf)?;
    buf.truncate(n);
    Ok(buf)
}

impl HttpBody for FileBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<io::Result<hyper::body::Frame<Bytes>>>> {
        loop {
            if let Some(task) = &mut self.reading {
                let read = ready!(Pin::new(task).poll(cx));
                self.reading = None;
                let data = read.map_err(io::Error::other).flatten()?;
                if data.is_empty() {
                    release(&self.from);
                    return Poll::Ready(None);
                }
                return Poll::Ready(Some(Ok(hyper::body::Frame::data(data.into()))));
            }
            let from = self.from.lock().unwrap_or_else(PoisonError::into_inner);
            let file = from.as_ref().map(|o| Arc::clone(&o.file));
            drop(from);
            // Never an end like any other: the caller must see that something is missing.
            let Some(file) = file else {
                return Poll::Ready(Some(Err(io::ErrorKind::TimedOut.into())));
            };
            self.reading = Some(tokio::task::spawn_blocking(move || piece(&file)));
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn grows_and_keeps_the_content() {
        let mut w = Wiped::default();
        let mut want = Vec::new();
        for n in 0..5000_u32 {
            w.push(&n.to_be_bytes());
            want.extend(n.to_be_bytes());
        }
        assert_eq!(*w.into_inner(), want);
    }
}
