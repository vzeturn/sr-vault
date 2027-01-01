//! The connection to PostgreSQL. TLS is the one of `crate::tls`: a confirmed certificate or a given CA, and
//! never a session without it. The only sign-in is SCRAM-SHA-256 bound to that TLS session, so the server
//! gets neither the password nor a hash of it, and a server that lets everybody in does not count.
use crate::driver::{DriverError, Presented, Target};
use crate::scrub::Scrubber;
use crate::secret::Login;
use crate::signin::mark;
use crate::tls::{self, TlsTrust};
use aws_lc_rs::digest;
use std::error::Error as _;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::task::JoinHandle;
use tokio_postgres::config::{ChannelBinding, SslMode};
use tokio_postgres::tls::{ChannelBinding as Binding, TlsConnect, TlsStream};
use tokio_postgres::{Client, Config};
use x509_parser::signature_algorithm::SignatureAlgorithm;

/// The server gives up before `Timeouts::command` ends, so a change that waits is not made later behind the
/// back of the vault.
const OPTIONS: &str = "-c search_path=pg_catalog -c lock_timeout=20s -c statement_timeout=25s";

/// "Do you speak TLS?", the first message of the protocol.
const SSL_REQUEST: [u8; 8] = [0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f];

pub fn trust(target: &Target) -> Result<TlsTrust, DriverError> {
    TlsTrust::new(target, tls::VERSIONS)
}

/// One signed-in session.
pub struct Session {
    pub client: Client,
    /// Protocol and cipher.
    pub encryption: String,
    task: JoinHandle<()>,
}
impl Session {
    /// Says goodbye to the server; a connection that does not end is cut.
    pub async fn close(self) {
        let Self { client, task, .. } = self;
        drop(client);
        let cut = task.abort_handle();
        if tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .is_err()
        {
            cut.abort();
        }
    }

    /// For a session that gave no answer: nothing more is waited for.
    pub fn cut(self) {
        self.task.abort();
    }
}

pub async fn connect(
    target: &Target,
    login: &Login,
    database: &str,
    limit: Duration,
) -> Result<Session, DriverError> {
    let trust = trust(target)?;
    mark::nothing_sent();
    let scrub = Scrubber::new([&login.password]);
    let sign_in = async {
        let tcp = tls::dial(target, limit).await?;
        let shown = Arc::new(OnceLock::new());
        let pinned = Pinned {
            trust,
            shown: shown.clone(),
        };
        let mut config = Config::new();
        config
            .host(&target.host)
            .user(&login.username)
            .password(login.password.expose())
            .dbname(database)
            .ssl_mode(SslMode::Require)
            .channel_binding(ChannelBinding::Require)
            .application_name("SR Vault")
            .options(OPTIONS);
        let (client, connection) = config
            .connect_raw(tcp, pinned)
            .await
            .map_err(|e| why(&e, &scrub))?;
        mark::accepted();
        let task = tokio::spawn(async move {
            // A broken connection shows at the next query.
            connection.await.ok();
        });
        Ok(Session {
            client,
            encryption: shown.get().cloned().unwrap_or_default(),
            task,
        })
    };
    tokio::time::timeout(limit, sign_in)
        .await
        .unwrap_or_else(|_| Err(DriverError::unreachable("sign-in: time-out")))
}

/// Why there is no session.
fn why(error: &tokio_postgres::Error, scrub: &Scrubber) -> DriverError {
    if let Some(answer) = error.as_db_error() {
        let text = scrub.clean(&tls::plain(answer.message()));
        return match answer.code().code() {
            "42501" => DriverError::refused(
                "missing_right",
                "the account has no CONNECT right on the database",
            ),
            "28P01" => DriverError::refused("password_rejected", "the server refused the sign-in"),
            // No rule for this host, no right to sign in, too many sessions, no such database.
            "28000" | "53300" | "3D000" => DriverError::refused(
                "account_blocked",
                format!("the server does not let this account in: {text}"),
            ),
            _ => DriverError::unreachable(format!("the server answers: {text}")),
        };
    }
    let cause = error.source();
    if let Some(e) = cause.and_then(|c| c.downcast_ref::<DriverError>()) {
        return e.clone();
    }
    let cause = cause.map(ToString::to_string).unwrap_or_default();
    match cause.as_str() {
        "server does not support TLS" => {
            DriverError::refused("tls_not_offered", "the server does not offer TLS")
        }
        // The library stops before it sends anything of the password.
        "server did not use channel binding"
        | "unsupported authentication method"
        | "unsupported SASL mechanism" => {
            mark::nothing_sent();
            DriverError::refused(
                "password_not_checked",
                "the server asks for a sign-in that the vault does not use: it must be \
                 scram-sha-256 over TLS (not md5, clear text or trust)",
            )
        }
        _ => DriverError::unreachable(scrub.clean(&format!("no session: {error}: {cause}"))),
    }
}

/// The certificate of a server, for an admin to compare and save. PostgreSQL tells its version only after a
/// sign-in.
pub async fn peek(target: &Target, limit: Duration) -> Result<Presented, DriverError> {
    let read = async {
        let mut tcp = tls::dial(target, limit).await?;
        let gone = |e: io::Error| DriverError::unreachable(format!("no answer: {e}"));
        tcp.write_all(&SSL_REQUEST).await.map_err(gone)?;
        // One byte and no more: what follows must be the TLS handshake.
        if tcp.read_u8().await.map_err(gone)? != b'S' {
            return Err(DriverError::refused(
                "tls_not_offered",
                "the server does not offer TLS",
            ));
        }
        tls::peek(target, tcp, tls::VERSIONS).await
    };
    tokio::time::timeout(limit, read)
        .await
        .unwrap_or_else(|_| Err(DriverError::unreachable("time-out")))
}

struct Pinned {
    trust: TlsTrust,
    shown: Arc<OnceLock<String>>,
}
impl TlsConnect<TcpStream> for Pinned {
    type Stream = Bound;
    type Error = DriverError;
    type Future = Pin<Box<dyn Future<Output = Result<Bound, DriverError>> + Send>>;

    fn connect(self, stream: TcpStream) -> Self::Future {
        Box::pin(async move {
            let inner = self.trust.connect(stream).await?;
            let presented = inner.get_ref().1.peer_certificates();
            let hash = presented.and_then(|c| c.first());
            let hash = hash.and_then(|c| end_point_hash(c));
            self.shown.set(tls::session_text(&inner)).ok();
            mark::password_next();
            Ok(Bound { inner, hash })
        })
    }
}

/// RFC 5929 "tls-server-end-point": the certificate, hashed as its signature is; SHA-256 where the signature
/// uses MD5 or SHA-1. None (for example Ed25519): no binding, and so no sign-in.
fn end_point_hash(cert: &[u8]) -> Option<Vec<u8>> {
    let (_, parsed) = x509_parser::parse_x509_certificate(cert).ok()?;
    let signature = &parsed.signature_algorithm;
    let algorithm = match signature.algorithm.to_id_string().as_str() {
        // RSA with MD5, SHA-1, SHA-256; ECDSA with SHA-1, SHA-256.
        "1.2.840.113549.1.1.4"
        | "1.2.840.113549.1.1.5"
        | "1.2.840.113549.1.1.11"
        | "1.2.840.10045.4.1"
        | "1.2.840.10045.4.3.2" => &digest::SHA256,
        "1.2.840.113549.1.1.12" | "1.2.840.10045.4.3.3" => &digest::SHA384,
        "1.2.840.113549.1.1.13" | "1.2.840.10045.4.3.4" => &digest::SHA512,
        "1.2.840.113549.1.1.10" => {
            let Ok(SignatureAlgorithm::RSASSA_PSS(pss)) = SignatureAlgorithm::try_from(signature)
            else {
                return None;
            };
            match pss.hash_algorithm_oid().to_id_string().as_str() {
                "1.3.14.3.2.26" | "2.16.840.1.101.3.4.2.1" => &digest::SHA256,
                "2.16.840.1.101.3.4.2.2" => &digest::SHA384,
                "2.16.840.1.101.3.4.2.3" => &digest::SHA512,
                _ => return None,
            }
        }
        _ => return None,
    };
    Some(digest::digest(algorithm, cert).as_ref().to_vec())
}

struct Bound {
    inner: tokio_rustls::client::TlsStream<TcpStream>,
    hash: Option<Vec<u8>>,
}
impl TlsStream for Bound {
    fn channel_binding(&self) -> Binding {
        match &self.hash {
            Some(h) => Binding::tls_server_end_point(h.clone()),
            None => Binding::none(),
        }
    }
}
impl AsyncRead for Bound {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}
impl AsyncWrite for Bound {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "postgres_tls_tests.rs"]
mod tests;
