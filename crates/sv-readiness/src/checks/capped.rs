//! A connection that gives at most so many bytes. Every connection of a check goes through it.
use crate::facts::Fault;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll, ready};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

pub(crate) struct Capped<S> {
    inner: S,
    left: usize,
    full: Full,
}

/// Says afterwards whether the limit was reached. The libraries in between may hide the error.
#[derive(Clone, Default)]
pub(crate) struct Full(Arc<AtomicBool>);

impl Full {
    pub fn or(&self, fault: Fault) -> Fault {
        if self.0.load(Ordering::Relaxed) {
            Fault::TooLarge
        } else {
            fault
        }
    }
}

impl<S> Capped<S> {
    pub fn new(inner: S, limit: usize) -> (Self, Full) {
        let full = Full::default();
        let this = Self {
            inner,
            left: limit,
            full: full.clone(),
        };
        (this, full)
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Capped<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.left == 0 {
            self.full.0.store(true, Ordering::Relaxed);
            return Poll::Ready(Err(io::ErrorKind::InvalidData.into()));
        }
        let size = self.left.min(buf.remaining());
        let mut part = ReadBuf::new(buf.initialize_unfilled_to(size));
        ready!(Pin::new(&mut self.inner).poll_read(cx, &mut part))?;
        let n = part.filled().len();
        buf.advance(n);
        self.left -= n;
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Capped<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, data)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
