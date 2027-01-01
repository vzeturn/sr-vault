//! TLS for SQL Server. In TDS 7.x the TLS handshake travels inside pre-login packets. The client
//! crate does this too, but only with a CA file, so fingerprints of self-signed certificates are
//! not possible there. This module does pre-login and TLS itself and hands the client a stream
//! that is encrypted from the first to the last byte. The client is told "no encryption", because
//! there must not be a second TLS layer inside.
use crate::driver::{DriverError, Presented, Target};
use crate::tls::{self, TlsTrust};
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll, Waker, ready};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;

const HEADER: usize = 8;
const PACKET: usize = 4096;
const PRELOGIN: u8 = 0x12;
const REPLY: u8 = 0x04;
const END_OF_MESSAGE: u8 = 0x01;
const ENCRYPT_ON: u8 = 1;
const ENCRYPT_NOT_SUPPORTED: u8 = 2;
const ENCRYPT_REQUIRED: u8 = 3;
/// TDS 7.x servers speak TLS 1.2 inside pre-login packets. TLS 1.3 needs TDS 8.
const VERSIONS: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS12];

pub type SqlStream = Answered<TlsStream<Framed<TcpStream>>>;

pub fn trust(target: &Target) -> Result<TlsTrust, DriverError> {
    TlsTrust::new(target, VERSIONS)
}

/// Encrypted stream for the client, and the text about the session.
pub async fn connect(
    target: &Target,
    trust: &TlsTrust,
    limit: Duration,
) -> Result<(SqlStream, String), DriverError> {
    let mut tcp = tls::dial(target, limit).await?;
    let version = prelogin(&mut tcp).await?;
    let done = Arc::new(AtomicBool::new(false));
    let stream = trust.connect(Framed::new(tcp, done.clone())).await?;
    done.store(true, Ordering::Release);
    let text = tls::session_text(&stream);
    let answer = message(REPLY, &options(version, ENCRYPT_NOT_SUPPORTED));
    Ok((Answered::new(stream, answer), text))
}

/// The certificate and the version of a SQL Server, for an admin to compare and save.
pub async fn peek(target: &Target, limit: Duration) -> Result<Presented, DriverError> {
    let read = async {
        let mut tcp = tls::dial(target, limit).await?;
        let v = prelogin(&mut tcp).await?;
        let mut shown = tls::peek(target, Framed::new(tcp, Arc::default()), VERSIONS).await?;
        let build = u16::from_be_bytes([v[2], v[3]]);
        shown.version = Some(format!("{}.{}.{build}", v[0], v[1]));
        Ok(shown)
    };
    tokio::time::timeout(limit, read)
        .await
        .unwrap_or_else(|_| Err(DriverError::unreachable("time-out")))
}

/// Asks for encryption of the whole session. Returns the version bytes of the server.
async fn prelogin(tcp: &mut TcpStream) -> Result<[u8; 6], DriverError> {
    let lost = |e: io::Error| DriverError::unreachable(format!("pre-login failed: {e}"));
    let ask = message(PRELOGIN, &options([0; 6], ENCRYPT_ON));
    tcp.write_all(&ask).await.map_err(lost)?;
    let mut body = Vec::new();
    loop {
        let mut head = [0u8; HEADER];
        tcp.read_exact(&mut head).await.map_err(lost)?;
        let size = usize::from(u16::from_be_bytes([head[2], head[3]]));
        if head[0] != REPLY || size < HEADER || body.len() > PACKET {
            return Err(DriverError::unreachable("the server does not speak TDS"));
        }
        let at = body.len();
        body.resize(at + size - HEADER, 0);
        tcp.read_exact(&mut body[at..]).await.map_err(lost)?;
        if head[1] & END_OF_MESSAGE != 0 {
            break;
        }
    }
    let encryption = option(&body, 1).and_then(|v| v.first().copied());
    if !matches!(encryption, Some(ENCRYPT_ON | ENCRYPT_REQUIRED)) {
        return Err(DriverError::refused(
            "tls_not_offered",
            "the server does not offer encryption; no password was sent",
        ));
    }
    option(&body, 0)
        .and_then(|v| v.try_into().ok())
        .ok_or_else(|| DriverError::unreachable("the server does not speak TDS"))
}

fn options(version: [u8; 6], encryption: u8) -> Vec<u8> {
    // Two entries of 5 bytes, the end mark, then the data.
    let mut out = vec![0, 0, 11, 0, 6, 1, 0, 17, 0, 1, 0xff];
    out.extend(version);
    out.push(encryption);
    out
}

fn option(body: &[u8], token: u8) -> Option<&[u8]> {
    let entry = body
        .as_chunks::<5>()
        .0
        .iter()
        .take_while(|e| e[0] != 0xff)
        .find(|e| e[0] == token)?;
    let at = usize::from(u16::from_be_bytes([entry[1], entry[2]]));
    let len = usize::from(u16::from_be_bytes([entry[3], entry[4]]));
    body.get(at..at + len)
}

fn message(kind: u8, body: &[u8]) -> Vec<u8> {
    let size = u16::try_from(body.len() + HEADER).unwrap_or(u16::MAX);
    let [hi, lo] = size.to_be_bytes();
    let mut out = vec![kind, END_OF_MESSAGE, hi, lo, 0, 0, 1, 0];
    out.extend_from_slice(body);
    out
}

/// Puts TLS records into pre-login packets until `done` is set, then passes bytes through.
pub struct Framed<S> {
    io: S,
    done: Arc<AtomicBool>,
    out: Vec<u8>,
    sending: Vec<u8>,
    sent: usize,
    head: [u8; HEADER],
    head_len: usize,
    body_left: usize,
}

impl<S> Framed<S> {
    fn new(io: S, done: Arc<AtomicBool>) -> Self {
        Self {
            io,
            done,
            out: Vec::new(),
            sending: Vec::new(),
            sent: 0,
            head: [0; HEADER],
            head_len: 0,
            body_left: 0,
        }
    }
}

impl<S: AsyncWrite + Unpin> Framed<S> {
    fn poll_send(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            while self.sent < self.sending.len() {
                let n = ready!(Pin::new(&mut self.io).poll_write(cx, &self.sending[self.sent..]))?;
                if n == 0 {
                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                }
                self.sent += n;
            }
            self.sending.clear();
            self.sent = 0;
            if self.out.is_empty() {
                return Poll::Ready(Ok(()));
            }
            let out = std::mem::take(&mut self.out);
            let mut parts = out.chunks(PACKET - HEADER).peekable();
            while let Some(part) = parts.next() {
                let mut packet = message(PRELOGIN, part);
                if parts.peek().is_some() {
                    packet[1] = 0;
                }
                self.sending.extend(packet);
            }
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Framed<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let me = &mut *self;
        while me.body_left == 0 {
            if me.head_len == 0 && me.done.load(Ordering::Acquire) {
                return Pin::new(&mut me.io).poll_read(cx, buf);
            }
            let mut rest = ReadBuf::new(&mut me.head[me.head_len..]);
            ready!(Pin::new(&mut me.io).poll_read(cx, &mut rest))?;
            let n = rest.filled().len();
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
            me.head_len += n;
            if me.head_len == HEADER {
                let size = usize::from(u16::from_be_bytes([me.head[2], me.head[3]]));
                if !matches!(me.head[0], PRELOGIN | REPLY) || size < HEADER {
                    return Poll::Ready(Err(io::ErrorKind::InvalidData.into()));
                }
                me.head_len = 0;
                me.body_left = size - HEADER;
            }
        }
        let room = me.body_left.min(buf.remaining());
        let mut part = ReadBuf::new(buf.initialize_unfilled_to(room));
        ready!(Pin::new(&mut me.io).poll_read(cx, &mut part))?;
        let n = part.filled().len();
        buf.advance(n);
        me.body_left -= n;
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Framed<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let me = &mut *self;
        if me.done.load(Ordering::Acquire) {
            ready!(me.poll_send(cx))?;
            return Pin::new(&mut me.io).poll_write(cx, data);
        }
        me.out.extend_from_slice(data);
        Poll::Ready(Ok(data.len()))
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_send(cx))?;
        Pin::new(&mut self.io).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_send(cx))?;
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

/// Takes the pre-login message of the client and answers it from memory; the real one was done
/// before TLS. Everything after it goes through unchanged.
pub struct Answered<S> {
    io: S,
    answer: Vec<u8>,
    given: usize,
    question: Vec<u8>,
    asked: bool,
    waiting: Option<Waker>,
}

impl<S> Answered<S> {
    fn new(io: S, answer: Vec<u8>) -> Self {
        Self {
            io,
            answer,
            given: 0,
            question: Vec::new(),
            asked: false,
            waiting: None,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Answered<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let me = &mut *self;
        if me.given == me.answer.len() {
            return Pin::new(&mut me.io).poll_read(cx, buf);
        }
        if !me.asked {
            me.waiting = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let rest = &me.answer[me.given..];
        let n = rest.len().min(buf.remaining());
        buf.put_slice(&rest[..n]);
        me.given += n;
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Answered<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let me = &mut *self;
        if me.asked {
            return Pin::new(&mut me.io).poll_write(cx, data);
        }
        let need = if me.question.len() < HEADER {
            HEADER - me.question.len()
        } else {
            let size = usize::from(u16::from_be_bytes([me.question[2], me.question[3]]));
            size.saturating_sub(me.question.len())
        };
        let n = need.min(data.len());
        me.question.extend_from_slice(&data[..n]);
        if me.question.len() == HEADER && me.question[0] != PRELOGIN {
            return Poll::Ready(Err(io::ErrorKind::InvalidData.into()));
        }
        let size = me.question.get(2..4).map_or(usize::MAX, |s| {
            usize::from(u16::from_be_bytes([s[0], s[1]]))
        });
        if me.question.len() >= HEADER && me.question.len() >= size {
            me.asked = true;
            if let Some(w) = me.waiting.take() {
                w.wake();
            }
        }
        Poll::Ready(Ok(n))
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prelogin_options_are_read_with_bounds() {
        let body = options([16, 0, 1, 2, 3, 4], ENCRYPT_ON);
        assert_eq!(option(&body, 0), Some(&[16u8, 0, 1, 2, 3, 4][..]));
        assert_eq!(option(&body, 1), Some(&[ENCRYPT_ON][..]));
        assert_eq!(option(&body, 4), None);
        assert_eq!(option(&[1, 0xff, 0xff, 0xff, 0xff, 0xff], 1), None);
        assert_eq!(option(&[], 1), None);
    }

    #[tokio::test]
    async fn handshake_bytes_are_framed_and_later_bytes_are_not() {
        let (a, b) = tokio::io::duplex(1 << 20);
        let done = Arc::new(AtomicBool::new(false));
        let mut left = Framed::new(a, done.clone());
        let mut right = Framed::new(b, done.clone());
        let data: Vec<u8> = (0..10_000u32).map(|n| n.to_le_bytes()[0]).collect();
        assert!(left.write_all(&data).await.is_ok() && left.flush().await.is_ok());
        let mut got = vec![0u8; data.len()];
        assert!(right.read_exact(&mut got).await.is_ok());
        assert_eq!(got, data);
        done.store(true, Ordering::Release);
        assert!(left.write_all(b"plain").await.is_ok() && left.flush().await.is_ok());
        let mut got = [0u8; 5];
        assert!(right.io.read_exact(&mut got).await.is_ok());
        assert_eq!(&got, b"plain");
    }
}
