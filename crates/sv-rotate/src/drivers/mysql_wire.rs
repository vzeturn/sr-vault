//! The small part of the MySQL client protocol that a rotation needs: greeting, TLS, sign-in with
//! mysql_native_password or caching_sha2_password, and COM_QUERY in text form. MariaDB speaks the same.
//!
//! Own code because `mysql_async` builds its TLS settings itself and takes neither our verifier nor a
//! ready stream (docs/rotation.md). TLS is the one of `crate::tls`; before its certificate is accepted
//! the server has got only the 36 bytes that ask for TLS: no name, no password, no hash.
use crate::driver::{DriverError, Presented, Target};
use crate::scrub::Scrubber;
use crate::secret::Login;
use crate::signin::mark;
use crate::tls::{self, TlsTrust};
use aws_lc_rs::digest;
use std::io;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;
use zeroize::Zeroizing;

/// No answer to anything the vault asks is near this.
const MAX_PACKET: usize = 64 * 1024;
const MAX_COLUMNS: u64 = 64;
const MAX_ROWS: usize = 20_000;
const MAX_ANSWER: usize = 4 * 1024 * 1024;

const LONG_PASSWORD: u32 = 0x1;
const LONG_FLAG: u32 = 0x4;
const PROTOCOL_41: u32 = 0x200;
const SSL: u32 = 0x800;
const TRANSACTIONS: u32 = 0x2000;
const SECURE_CONNECTION: u32 = 0x8000;
const PLUGIN_AUTH: u32 = 0x8_0000;
/// Neither several statements at once nor "send me a local file" is ever asked for.
const CAPABILITIES: u32 =
    LONG_PASSWORD | LONG_FLAG | PROTOCOL_41 | SSL | TRANSACTIONS | SECURE_CONNECTION | PLUGIN_AUTH;
const NEEDED: u32 = PROTOCOL_41 | SECURE_CONNECTION | PLUGIN_AUTH;
/// utf8mb4_general_ci, on MySQL and MariaDB.
const UTF8MB4: u8 = 45;

pub const NATIVE: &str = "mysql_native_password";
pub const CACHING_SHA2: &str = "caching_sha2_password";

const OK: u8 = 0x00;
const MORE: u8 = 0x01;
const LOCAL_INFILE: u8 = 0xfb;
const EOF: u8 = 0xfe;
const ERR: u8 = 0xff;

/// One row in text form; None is NULL.
pub type Row = Vec<Option<String>>;

/// What a statement ended with.
#[derive(Debug)]
pub enum QueryError {
    /// The server answered with an error.
    Server { code: u16, message: String },
    /// No answer, or one that cannot be read.
    Lost(String),
}

fn gone(e: &io::Error) -> DriverError {
    DriverError::unreachable(format!("no answer: {e}"))
}
fn garbled() -> DriverError {
    DriverError::unreachable("the server sent something that is not the MySQL protocol")
}

/// One packet. The length is looked at before anything is reserved for it.
pub async fn read_packet<S: AsyncRead + Unpin>(
    stream: &mut S,
) -> Result<(u8, Vec<u8>), DriverError> {
    let mut head = [0u8; 4];
    stream.read_exact(&mut head).await.map_err(|e| gone(&e))?;
    let length = u32::from_le_bytes([head[0], head[1], head[2], 0]) as usize;
    if length == 0 || length > MAX_PACKET {
        return Err(DriverError::unreachable(
            "the server sent a packet of a size that no answer of it has",
        ));
    }
    let mut body = vec![0; length];
    stream.read_exact(&mut body).await.map_err(|e| gone(&e))?;
    Ok((head[3], body))
}

async fn write_packet<S: AsyncWrite + Unpin>(
    stream: &mut S,
    sequence: u8,
    body: &[u8],
) -> Result<(), DriverError> {
    let length = u32::try_from(body.len())
        .ok()
        .filter(|l| *l < 0xff_ffff)
        .ok_or_else(|| DriverError::config("the statement is too long"))?;
    let mut out = Zeroizing::new(Vec::with_capacity(body.len() + 4));
    out.extend_from_slice(&length.to_le_bytes()[..3]);
    out.push(sequence);
    out.extend_from_slice(body);
    stream.write_all(&out).await.map_err(|e| gone(&e))?;
    stream.flush().await.map_err(|e| gone(&e))
}

/// Reads the parts of one packet; anything that is not there is an error, never a panic.
struct Parts<'a>(&'a [u8]);
impl<'a> Parts<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (head, tail) = self.0.split_at_checked(n)?;
        self.0 = tail;
        Some(head)
    }
    fn byte(&mut self) -> Option<u8> {
        self.take(1).map(|b| b[0])
    }
    fn number(&mut self, bytes: usize) -> Option<u64> {
        let b = self.take(bytes)?;
        Some(b.iter().rev().fold(0, |a, b| a << 8 | u64::from(*b)))
    }
    /// A text that ends with a zero byte, or with the packet.
    fn text(&mut self) -> &'a [u8] {
        let end = self.0.iter().position(|b| *b == 0);
        let head = &self.0[..end.unwrap_or(self.0.len())];
        self.0 = end.map_or(&[][..], |e| &self.0[e + 1..]);
        head
    }
    /// "Length encoded integer". None inside: NULL.
    fn length(&mut self) -> Option<Option<u64>> {
        Some(match self.byte()? {
            0xfb => None,
            0xfc => Some(self.number(2)?),
            0xfd => Some(self.number(3)?),
            0xfe => Some(self.number(8)?),
            0xff => return None,
            n => Some(u64::from(n)),
        })
    }
}

fn row(body: &[u8], columns: u64) -> Option<Row> {
    let mut parts = Parts(body);
    let mut out = Vec::new();
    for _ in 0..columns {
        out.push(match parts.length()? {
            None => None,
            Some(n) => {
                let value = parts.take(usize::try_from(n).ok()?)?;
                Some(String::from_utf8(value.to_vec()).ok()?)
            }
        });
    }
    parts.0.is_empty().then_some(out)
}

/// The number and the text of an error packet.
fn server_error(body: &[u8]) -> (u16, String) {
    let mut parts = Parts(body.get(1..).unwrap_or_default());
    let code = parts.number(2).and_then(|n| u16::try_from(n).ok());
    let mut text = parts.0;
    if text.first() == Some(&b'#') {
        text = text.get(6..).unwrap_or_default();
    }
    (
        code.unwrap_or(0),
        String::from_utf8_lossy(text).into_owned(),
    )
}

/// What the server says before TLS. Nothing protects it.
struct Greeting {
    version: String,
    capabilities: u32,
    nonce: Vec<u8>,
    plugin: String,
}

fn greeting(body: &[u8]) -> Option<Greeting> {
    let mut parts = Parts(body);
    if parts.byte()? != 10 {
        return None;
    }
    let version = String::from_utf8_lossy(parts.text()).into_owned();
    parts.take(4)?; // number of the connection
    let mut nonce = parts.take(8)?.to_vec();
    parts.take(1)?;
    let low = parts.number(2)?;
    parts.take(3)?; // character set, status
    let high = parts.number(2)?;
    let capabilities = u32::try_from(high << 16 | low).ok()?;
    let nonce_length = usize::from(parts.byte()?);
    parts.take(10)?;
    let rest = nonce_length.saturating_sub(8).max(13);
    let second = parts.take(rest)?;
    nonce.extend_from_slice(second.strip_suffix(&[0]).unwrap_or(second));
    let plugin = String::from_utf8_lossy(parts.text()).into_owned();
    Some(Greeting {
        version,
        capabilities,
        nonce,
        plugin,
    })
}

/// Reads the greeting and refuses a server without TLS before a single byte went to it.
async fn greet(tcp: &mut TcpStream) -> Result<Greeting, DriverError> {
    let (sequence, body) = read_packet(tcp).await?;
    if body[0] == ERR {
        let (code, text) = server_error(&body);
        return Err(DriverError::unreachable(format!(
            "the server answers: {code} {}",
            tls::plain(&text)
        )));
    }
    let greeting = greeting(&body)
        .filter(|_| sequence == 0)
        .ok_or_else(garbled)?;
    if greeting.capabilities & SSL == 0 {
        return Err(DriverError::refused(
            "tls_not_offered",
            "the server does not offer TLS",
        ));
    }
    if greeting.capabilities & NEEDED != NEEDED {
        return Err(DriverError::refused(
            "version",
            "this server is too old for the vault",
        ));
    }
    Ok(greeting)
}

/// The start of both messages of the client: what it can do, the largest packet, the character set.
fn client_head() -> Vec<u8> {
    let mut out = Vec::with_capacity(32);
    out.extend_from_slice(&CAPABILITIES.to_le_bytes());
    out.extend_from_slice(&(MAX_PACKET as u32).to_le_bytes());
    out.push(UTF8MB4);
    out.extend_from_slice(&[0; 23]);
    out
}

fn sha(algorithm: &'static digest::Algorithm, parts: &[&[u8]]) -> Zeroizing<Vec<u8>> {
    let mut context = digest::Context::new(algorithm);
    for part in parts {
        context.update(part);
    }
    Zeroizing::new(context.finish().as_ref().to_vec())
}

/// SHA-1 of SHA-1: what mysql_native_password keeps of a password.
pub fn native_stage2(password: &str) -> Zeroizing<Vec<u8>> {
    let sha1 = &digest::SHA1_FOR_LEGACY_USE_ONLY;
    let stage1 = sha(sha1, &[password.as_bytes()]);
    sha(sha1, &[&stage1])
}

/// What proves the password to the server without holding it. None: a plugin the vault does not speak.
pub fn scramble(plugin: &str, password: &str, nonce: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let (mut out, mask) = match plugin {
        NATIVE => {
            let sha1 = &digest::SHA1_FOR_LEGACY_USE_ONLY;
            let stage2 = native_stage2(password);
            (
                sha(sha1, &[password.as_bytes()]),
                sha(sha1, &[nonce, &stage2]),
            )
        }
        CACHING_SHA2 => {
            let stage1 = sha(&digest::SHA256, &[password.as_bytes()]);
            let stage2 = sha(&digest::SHA256, &[&stage1]);
            let mask = sha(&digest::SHA256, &[&stage2, nonce]);
            (stage1, mask)
        }
        _ => return None,
    };
    for (byte, mask) in out.iter_mut().zip(mask.iter()) {
        *byte ^= mask;
    }
    Some(out)
}

/// One signed-in connection.
pub struct Conn<S = TlsStream<TcpStream>> {
    stream: S,
    /// Protocol and cipher.
    pub encryption: String,
    /// An answer was not read to its end: what comes next could be taken for the answer to another
    /// statement. Nothing more is sent.
    broken: bool,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Conn<S> {
    fn new(stream: S, encryption: String) -> Self {
        Self {
            stream,
            encryption,
            broken: false,
        }
    }

    /// Sends one statement and reads its whole answer. The caller puts a time limit around it; when
    /// that ends the reading half way, the connection stays broken.
    pub async fn query(&mut self, statement: &str) -> Result<Vec<Row>, QueryError> {
        if self.broken {
            return Err(QueryError::Lost(
                "an earlier answer was not read to its end; nothing was sent".into(),
            ));
        }
        self.broken = true;
        let answer = self.ask(statement).await;
        self.broken = matches!(answer, Err(QueryError::Lost(_)));
        answer
    }

    async fn ask(&mut self, statement: &str) -> Result<Vec<Row>, QueryError> {
        let lost = |e: DriverError| QueryError::Lost(e.message);
        let mut command = Zeroizing::new(Vec::with_capacity(statement.len() + 1));
        command.push(0x03);
        command.extend_from_slice(statement.as_bytes());
        write_packet(&mut self.stream, 0, &command)
            .await
            .map_err(lost)?;
        let (_, first) = read_packet(&mut self.stream).await.map_err(lost)?;
        match first[0] {
            OK => return Ok(Vec::new()),
            ERR => return Err(refusal(&first)),
            LOCAL_INFILE => return Err(lost(garbled())),
            _ => {}
        }
        let mut parts = Parts(&first);
        let columns = parts.length().flatten();
        let columns = columns
            .filter(|c| *c > 0 && *c <= MAX_COLUMNS && parts.0.is_empty())
            .ok_or_else(|| lost(garbled()))?;
        // The descriptions of the columns and the mark behind them.
        for _ in 0..=columns {
            read_packet(&mut self.stream).await.map_err(lost)?;
        }
        let (mut rows, mut size) = (Vec::new(), 0);
        loop {
            let (_, body) = read_packet(&mut self.stream).await.map_err(lost)?;
            match body[0] {
                ERR => return Err(refusal(&body)),
                EOF if body.len() < 9 => return Ok(rows),
                _ => {}
            }
            size += body.len();
            if rows.len() >= MAX_ROWS || size > MAX_ANSWER {
                return Err(QueryError::Lost("the answer is too long".into()));
            }
            rows.push(row(&body, columns).ok_or_else(|| lost(garbled()))?);
        }
    }

    /// Says goodbye; a connection that does not end is dropped.
    pub async fn close(mut self) {
        let end = async {
            write_packet(&mut self.stream, 0, &[0x01]).await.ok();
            self.stream.shutdown().await.ok();
        };
        tokio::time::timeout(Duration::from_secs(1), end).await.ok();
    }
}

fn refusal(body: &[u8]) -> QueryError {
    let (code, message) = server_error(body);
    QueryError::Server { code, message }
}

/// TLS, then the sign-in of `user`. The password goes over the wire only inside TLS whose certificate
/// was accepted, and only as the two known plugins ask for it.
pub async fn connect(
    target: &Target,
    user: &str,
    login: &Login,
    limit: Duration,
) -> Result<Conn, DriverError> {
    let trust = TlsTrust::new(target, tls::VERSIONS)?;
    mark::nothing_sent();
    let password = login.password.expose();
    if password.is_empty() || password.contains('\0') || user.is_empty() || user.contains('\0') {
        return Err(DriverError::refused(
            "password_not_checked",
            "an empty name or password, or one with a NUL sign, is never sent",
        ));
    }
    let scrub = Scrubber::new([&login.password]);
    let sign_in = async {
        let mut tcp = tls::dial(target, limit).await?;
        let greeting = greet(&mut tcp).await?;
        write_packet(&mut tcp, 1, &client_head()).await?;
        let mut stream = trust.connect(tcp).await?;
        let encryption = tls::session_text(&stream);
        authenticate(&mut stream, &greeting, user, password, &scrub).await?;
        mark::accepted();
        Ok(Conn::new(stream, encryption))
    };
    tokio::time::timeout(limit, sign_in)
        .await
        .unwrap_or_else(|_| Err(DriverError::unreachable("sign-in: time-out")))
}

fn not_spoken() -> DriverError {
    DriverError::refused(
        "password_not_checked",
        "the server asks for a sign-in that the vault does not use: it must be \
         caching_sha2_password or mysql_native_password",
    )
}

async fn authenticate<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    greeting: &Greeting,
    user: &str,
    password: &str,
    scrub: &Scrubber,
) -> Result<(), DriverError> {
    // A server that names another plugin asks to switch after the first answer.
    let mut plugin = if greeting.plugin == CACHING_SHA2 {
        CACHING_SHA2
    } else {
        NATIVE
    };
    let proof = scramble(plugin, password, &greeting.nonce).ok_or_else(not_spoken)?;
    let mut answer = Zeroizing::new(client_head());
    answer.extend_from_slice(user.as_bytes());
    answer.push(0);
    answer.push(u8::try_from(proof.len()).map_err(|_| garbled())?);
    answer.extend_from_slice(&proof);
    answer.extend_from_slice(plugin.as_bytes());
    answer.push(0);
    mark::password_next();
    write_packet(stream, 2, &answer).await?;
    let (mut switched, mut sent_whole) = (false, false);
    loop {
        let (sequence, body) = read_packet(stream).await?;
        let next = sequence.wrapping_add(1);
        match body[0] {
            OK => return Ok(()),
            ERR => {
                let (code, text) = server_error(&body);
                return Err(sign_in_error(code, &scrub.clean(&tls::plain(&text))));
            }
            EOF if !switched => {
                switched = true;
                let mut parts = Parts(&body[1..]);
                plugin = match parts.text() {
                    p if p == NATIVE.as_bytes() => NATIVE,
                    p if p == CACHING_SHA2.as_bytes() => CACHING_SHA2,
                    _ => return Err(not_spoken()),
                };
                let nonce = parts.0.strip_suffix(&[0]).unwrap_or(parts.0);
                let proof = scramble(plugin, password, nonce).ok_or_else(not_spoken)?;
                write_packet(stream, next, &proof).await?;
            }
            // 3: the server knew the password from before. OK follows.
            MORE if plugin == CACHING_SHA2 && body.get(1..) == Some(&[3]) => {}
            // 4: it asks for the password itself. That is what TLS with a trusted certificate is for.
            MORE if plugin == CACHING_SHA2 && body.get(1..) == Some(&[4]) && !sent_whole => {
                sent_whole = true;
                let mut whole = Zeroizing::new(password.as_bytes().to_vec());
                whole.push(0);
                write_packet(stream, next, &whole).await?;
            }
            _ => return Err(not_spoken()),
        }
    }
}

/// Why the server did not let the account in.
fn sign_in_error(code: u16, text: &str) -> DriverError {
    match code {
        1045 => DriverError::refused("password_rejected", "the server refused the sign-in"),
        // Too many connections, host blocked or not allowed, limits of the account, password expired,
        // account locked (MySQL 3118, MariaDB 4151) or blocked after failed sign-ins (3955).
        1040 | 1044 | 1129 | 1130 | 1203 | 1226 | 1820 | 1862 | 3118 | 3955 | 4151 => {
            DriverError::refused(
                "account_blocked",
                format!("the server does not let this account in: {code} {text}"),
            )
        }
        _ => DriverError::unreachable(format!("the server answers: {code} {text}")),
    }
}

/// The certificate of a server, for an admin to compare and save. No name and no password is sent.
pub async fn peek(target: &Target, limit: Duration) -> Result<Presented, DriverError> {
    let read = async {
        let mut tcp = tls::dial(target, limit).await?;
        let greeting = greet(&mut tcp).await?;
        write_packet(&mut tcp, 1, &client_head()).await?;
        let mut presented = tls::peek(target, tcp, tls::VERSIONS).await?;
        presented.version = Some(tls::plain(&greeting.version));
        Ok(presented)
    };
    tokio::time::timeout(limit, read)
        .await
        .unwrap_or_else(|_| Err(DriverError::unreachable("time-out")))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "mysql_wire_tests.rs"]
mod tests;
