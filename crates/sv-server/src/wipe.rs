//! Bodies of answers. Buffers for secrets on their way in and out are wiped on drop, and growing one leaves no copy
//! behind; large files go out piece by piece.
use axum::body::{Body, HttpBody};
use bytes::Bytes;
use serde::Serialize;
use std::fs::File;
use std::io::{self, Read as _};
use std::pin::Pin;
use std::task::{Context, Poll, ready};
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

type Piece = io::Result<(File, Vec<u8>)>;

/// A file as the body of an answer. One piece at a time is in memory, read on a thread that may wait for the disk.
pub struct FileBody(Step);
enum Step {
    Next(Option<File>),
    Reading(tokio::task::JoinHandle<Piece>),
}

impl FileBody {
    #[must_use]
    pub fn new(file: File) -> Self {
        Self(Step::Next(Some(file)))
    }
}

fn piece(mut file: File) -> Piece {
    let mut buf = vec![0; 64 * 1024];
    let n = file.read(&mut buf)?;
    buf.truncate(n);
    Ok((file, buf))
}

impl HttpBody for FileBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<io::Result<hyper::body::Frame<Bytes>>>> {
        loop {
            match &mut self.0 {
                Step::Next(file) => {
                    let Some(file) = file.take() else {
                        return Poll::Ready(None);
                    };
                    self.0 = Step::Reading(tokio::task::spawn_blocking(move || piece(file)));
                }
                Step::Reading(task) => {
                    let read = ready!(Pin::new(task).poll(cx));
                    self.0 = Step::Next(None);
                    let (file, data) = read.map_err(io::Error::other).flatten()?;
                    if data.is_empty() {
                        return Poll::Ready(None);
                    }
                    self.0 = Step::Next(Some(file));
                    return Poll::Ready(Some(Ok(hyper::body::Frame::data(data.into()))));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[tokio::test]
    async fn a_file_goes_out_whole() {
        use http_body_util::BodyExt as _;
        use std::io::{Seek as _, Write as _};
        for size in [0, 1, 64 * 1024, 200_001] {
            let want: Vec<u8> = (0..size).map(|n: u32| n.to_le_bytes()[0]).collect();
            let mut f = tempfile::tempfile().unwrap();
            f.write_all(&want).unwrap();
            f.rewind().unwrap();
            let got = FileBody::new(f).collect().await.unwrap().to_bytes();
            assert!(got == want, "{size}");
        }
    }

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
