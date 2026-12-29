//! What a connection does now, and when it has to end. hyper and h2 limit sizes and counts; the clocks are here.
use crate::config::Limits;
use axum::body::Bytes;
use http_body_util::BodyExt as _;
use hyper::body::{Body, Frame, Incoming, SizeHint};
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering::Relaxed};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::runtime::Handle;
use tokio::sync::Notify;
use tokio::time::timeout;

/// Why a connection is closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum End {
    /// No misuse: finish what runs, then close.
    Gentle,
    Slow,
    /// The address may not connect for a moment.
    Misuse,
}

pub struct Activity {
    born: Instant,
    http1: bool,
    requests: AtomicU64,
    running: AtomicU32,
    /// Milliseconds since `born`.
    last: AtomicU64,
    /// Start of the headers that are arriving (HTTP/1), 0 for none.
    head: AtomicU64,
    /// Refused bodies whose rest still arrives (HTTP/1): these bytes are no headers.
    rests: AtomicU32,
    /// Requests that the client gave up while they ran.
    given_up: AtomicU32,
    /// Answers 429 in a row.
    limited: AtomicU32,
    pub leaving: AtomicBool,
    max_given_up: u32,
    /// Rings as soon as there is misuse.
    pub alarm: Notify,
}

impl Activity {
    #[must_use]
    pub fn new(http1: bool, limits: &Limits) -> Arc<Self> {
        Arc::new(Self {
            max_given_up: limits.h2_resets,
            alarm: Notify::new(),
            born: Instant::now(),
            http1,
            requests: AtomicU64::new(0),
            running: AtomicU32::new(0),
            last: AtomicU64::new(0),
            head: AtomicU64::new(0),
            rests: AtomicU32::new(0),
            given_up: AtomicU32::new(0),
            limited: AtomicU32::new(0),
            leaving: AtomicBool::new(false),
        })
    }
    fn now(&self) -> u64 {
        u64::try_from(self.born.elapsed().as_millis()).unwrap_or(u64::MAX)
    }
    fn touch(&self) {
        self.last.store(self.now(), Relaxed);
    }
    fn data_arrived(&self) {
        if self.http1 && self.running.load(Relaxed) == 0 && self.rests.load(Relaxed) == 0 {
            let _ = self
                .head
                .compare_exchange(0, self.now().max(1), Relaxed, Relaxed);
        }
    }
    /// The headers of a request are complete.
    #[must_use]
    pub fn begin(self: &Arc<Self>) -> Running {
        self.requests.fetch_add(1, Relaxed);
        self.running.fetch_add(1, Relaxed);
        self.head.store(0, Relaxed);
        self.touch();
        Running {
            of: Arc::clone(self),
            answered: false,
        }
    }

    fn misused(&self) -> bool {
        self.given_up.load(Relaxed) > self.max_given_up || self.limited.load(Relaxed) > MAX_LIMITED
    }

    /// Looked at about once a second.
    pub fn verdict(&self, l: &Limits, pressure: bool) -> Option<End> {
        let now = self.now();
        if self.misused() {
            return Some(End::Misuse);
        }
        let head = self.head.load(Relaxed);
        if head > 0 && now.saturating_sub(head) > l.header_ms {
            return Some(End::Slow);
        }
        let quiet = now.saturating_sub(self.last.load(Relaxed));
        if self.running.load(Relaxed) > 0 {
            // The handler has its own limit, so here the client does not read its answer.
            return (quiet > l.request_ms + l.body_ms).then_some(End::Slow);
        }
        let mut allowed = if self.requests.load(Relaxed) == 0 {
            l.first_request_ms
        } else {
            l.idle_ms
        };
        if pressure {
            allowed = allowed.min(l.idle_under_pressure_ms);
        }
        (quiet > allowed || now > l.connection_age_ms).then_some(End::Gentle)
    }
}

/// A client that ignores 429 so often gets a closed door instead of answers.
const MAX_LIMITED: u32 = 200;

/// One request, from the end of its headers to the end of its answer.
pub struct Running {
    of: Arc<Activity>,
    answered: bool,
}

impl Running {
    pub fn answered(&mut self, status: hyper::StatusCode) {
        self.answered = true;
        self.of.touch();
        if status == hyper::StatusCode::TOO_MANY_REQUESTS {
            self.of.limited.fetch_add(1, Relaxed);
        } else {
            self.of.limited.store(0, Relaxed);
        }
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        if !self.answered {
            self.of.given_up.fetch_add(1, Relaxed);
        }
        self.of.touch();
        self.of.running.fetch_sub(1, Relaxed);
        if self.of.misused() {
            self.of.alarm.notify_one();
        }
    }
}

/// What is still read of a body after the request was refused.
const REST_BYTES: usize = 2 * 1024 * 1024;

/// The body of a request. Every part that arrives counts as activity.
///
/// A refusal can be ready while the client still sends. Closing the connection then could cost the client the
/// answer, so the rest is read and thrown away, up to a limit of bytes and time.
pub struct Sent {
    /// None after its end.
    inner: Option<Incoming>,
    activity: Arc<Activity>,
    /// How long the rest may take, None: it is not read.
    patience: Option<Duration>,
}

impl Sent {
    /// `asks`: the client sends the body only after the server has begun to read it.
    pub fn new(body: Incoming, activity: &Arc<Activity>, asks: bool, limits: &Limits) -> Self {
        Self {
            inner: Some(body),
            activity: Arc::clone(activity),
            // In HTTP/2 a refused stream ends alone, the connection stays.
            patience: (activity.http1 && !asks).then(|| Duration::from_millis(limits.body_ms)),
        }
    }
}

impl Body for Sent {
    type Data = Bytes;
    type Error = hyper::Error;
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, hyper::Error>>> {
        let Some(body) = &mut self.inner else {
            return Poll::Ready(None);
        };
        let got = Pin::new(body).poll_frame(cx);
        match &got {
            Poll::Pending => return got,
            Poll::Ready(Some(Ok(_))) => {}
            Poll::Ready(Some(Err(_)) | None) => self.inner = None,
        }
        self.activity.touch();
        got
    }
    fn is_end_stream(&self) -> bool {
        self.inner.as_ref().is_none_or(Body::is_end_stream)
    }
    fn size_hint(&self) -> SizeHint {
        match &self.inner {
            Some(body) => body.size_hint(),
            None => SizeHint::with_exact(0),
        }
    }
}

impl Drop for Sent {
    fn drop(&mut self) {
        if self.is_end_stream() {
            return;
        }
        let (Some(body), Some(patience)) = (self.inner.take(), self.patience) else {
            return;
        };
        // Without a runtime there is no connection any more.
        let Ok(runtime) = Handle::try_current() else {
            return;
        };
        let activity = Arc::clone(&self.activity);
        activity.rests.fetch_add(1, Relaxed);
        runtime.spawn(async move {
            let _ = timeout(patience, throw_away(body)).await;
            activity.rests.fetch_sub(1, Relaxed);
        });
    }
}

async fn throw_away(mut body: Incoming) {
    let mut left = REST_BYTES;
    while let Some(Ok(frame)) = body.frame().await {
        let size = frame.data_ref().map_or(0, Bytes::len);
        match left.checked_sub(size) {
            Some(n) => left = n,
            None => return,
        }
    }
}

/// The body of an answer. Every part that leaves counts as activity.
pub struct Watched<B> {
    inner: Pin<Box<B>>,
    activity: Arc<Activity>,
    /// The request ends when the answer is sent.
    _running: Running,
}

impl<B> Watched<B> {
    pub fn answer(body: B, running: Running) -> Self {
        Self {
            inner: Box::pin(body),
            activity: Arc::clone(&running.of),
            _running: running,
        }
    }
}

impl<B: Body<Data = Bytes>> Body for Watched<B> {
    type Data = Bytes;
    type Error = B::Error;
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, B::Error>>> {
        let got = self.inner.as_mut().poll_frame(cx);
        if got.is_ready() {
            self.activity.touch();
        }
        got
    }
    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }
    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

/// The decrypted stream. Sees when the first bytes of new HTTP/1 headers arrive.
pub struct Stream<S> {
    pub inner: S,
    pub activity: Arc<Activity>,
}

impl<S: AsyncRead + Unpin> AsyncRead for Stream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let got = Pin::new(&mut self.inner).poll_read(cx, buf);
        if buf.filled().len() > before {
            self.activity.data_arrived();
        }
        got
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Stream<S> {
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

/// As the body type of the router.
pub fn boxed<B>(body: B) -> axum::body::Body
where
    B: Body<Data = Bytes> + Send + 'static,
    B::Error: std::error::Error + Send + Sync + 'static,
{
    axum::body::Body::new(body.map_err(axum::Error::new))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn limits() -> Limits {
        Limits {
            header_ms: 20,
            first_request_ms: 60,
            idle_ms: 200,
            idle_under_pressure_ms: 10,
            ..Limits::default()
        }
    }

    #[test]
    fn slow_headers_end_before_an_idle_connection_does() {
        let a = Activity::new(true, &limits());
        assert_eq!(a.verdict(&limits(), false), None);
        a.data_arrived();
        std::thread::sleep(Duration::from_millis(30));
        assert_eq!(a.verdict(&limits(), false), Some(End::Slow));
        let mut r = a.begin();
        assert_eq!(a.verdict(&limits(), false), None);
        r.answered(hyper::StatusCode::OK);
        drop(r);
        std::thread::sleep(Duration::from_millis(70));
        assert_eq!(a.verdict(&limits(), false), None);
        assert_eq!(a.verdict(&limits(), true), Some(End::Gentle));
    }

    #[test]
    fn many_given_up_requests_are_misuse() {
        let a = Activity::new(false, &limits());
        for _ in 0..=limits().h2_resets {
            drop(a.begin());
        }
        assert_eq!(a.verdict(&limits(), false), Some(End::Misuse));
    }
}
