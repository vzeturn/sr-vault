//! Can the vault itself read the signing keys of Microsoft, directly or through a proxy?
use crate::checks::capped::Full;
use crate::checks::directory::dial;
use crate::checks::target::Host;
use crate::checks::wire::io_fault;
use crate::checks::{Bench, STEP, now_ms, tls, within};
use crate::facts::{Check, Fact, Fault, Observation, Seen, Why};
use http_body_util::{BodyExt, Empty, LengthLimitError, Limited};
use hyper::body::Bytes;
use hyper::{Request, StatusCode, header};
use hyper_util::rt::TokioIo;
use rustls::RootCertStore;
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::pin::pin;
use std::time::UNIX_EPOCH;
use sv_types::TimeMs;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Cloud {
    #[default]
    Global,
    UsGov,
    China,
}

impl Cloud {
    pub const fn host(self) -> &'static str {
        match self {
            Self::Global => "login.microsoftonline.com",
            Self::UsGov => "login.microsoftonline.us",
            Self::China => "login.partner.microsoftonline.cn",
        }
    }
}

/// Tenant id or domain; goes into an address, so nothing else is let through.
pub(crate) fn tenant_name(text: &str) -> Option<String> {
    match Host::parse(text) {
        Ok(Host::Name(n)) => Some(n),
        _ => None,
    }
}

const MAX_BODY: usize = 256 << 10;
const MAX_HEAD: usize = 8 << 10;

struct Answer {
    keys: u32,
    clock: Option<TimeMs>,
}

#[derive(Deserialize)]
struct KeySet {
    keys: Vec<serde::de::IgnoredAny>,
}

async fn fetch<S>(stream: S, host: &str, tenant: &str) -> Result<Answer, Fault>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let request = Request::get(format!("/{tenant}/discovery/v2.0/keys"))
        .header(header::HOST, host)
        .header(header::ACCEPT, "application/json")
        .header(header::CONNECTION, "close")
        .body(Empty::<Bytes>::new())
        .map_err(|_| Fault::Internal)?;
    let lost = |_: hyper::Error| Fault::BadAnswer;
    let (mut sender, connection) = hyper::client::conn::http1::Builder::new()
        .max_buf_size(64 << 10)
        .handshake(TokioIo::new(stream))
        .await
        .map_err(lost)?;
    let exchange = async {
        let answer = sender.send_request(request).await.map_err(|e| {
            if e.is_incomplete_message() || e.is_canceled() {
                Fault::ConnectionClosed
            } else {
                Fault::BadAnswer
            }
        })?;
        // A redirect is not followed: it would lead to an address that nobody was shown.
        match answer.status() {
            StatusCode::OK => {}
            StatusCode::BAD_REQUEST | StatusCode::NOT_FOUND => return Err(Fault::TenantUnknown),
            _ => return Err(Fault::BadAnswer),
        }
        let clock = answer
            .headers()
            .get(header::DATE)
            .and_then(|d| httpdate::parse_http_date(d.to_str().ok()?).ok())
            .and_then(|d| d.duration_since(UNIX_EPOCH).ok())
            .and_then(|d| TimeMs::try_from(d.as_millis()).ok());
        let body = Limited::new(answer.into_body(), MAX_BODY)
            .collect()
            .await
            .map_err(|e| {
                if e.is::<LengthLimitError>() {
                    Fault::TooLarge
                } else {
                    Fault::ConnectionClosed
                }
            })?
            .to_bytes();
        let set: KeySet = serde_json::from_slice(&body).map_err(|_| Fault::BadAnswer)?;
        Ok(Answer {
            keys: u32::try_from(set.keys.len()).unwrap_or(u32::MAX),
            clock,
        })
    };
    // Driven here and not in a task, so that nothing goes on when the check is stopped.
    let (mut connection, mut exchange) = (pin!(connection), pin!(exchange));
    let mut open = true;
    loop {
        tokio::select! {
            biased;
            r = &mut exchange => return r,
            _ = &mut connection, if open => open = false,
        }
    }
}

/// Asks the proxy for a way to the host. Reads the answer byte by byte, so that nothing of what
/// follows is taken for the certificate exchange.
async fn through_proxy<S>(stream: &mut S, host: &str) -> Result<(), Fault>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let ask = format!("CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n");
    stream
        .write_all(ask.as_bytes())
        .await
        .map_err(|e| io_fault(&e))?;
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() >= MAX_HEAD {
            return Err(Fault::TooLarge);
        }
        head.push(stream.read_u8().await.map_err(|e| io_fault(&e))?);
        if !b"HTTP/1.".starts_with(&head[..head.len().min(7)]) {
            return Err(Fault::BadAnswer);
        }
    }
    // "HTTP/1.1 200 ..."
    match head.get(8..12) {
        Some([b' ', b'2', _, _]) => Ok(()),
        Some(b" 407") => Err(Fault::ProxyWantsSignIn),
        Some([b' ', b'1'..=b'5', _, _]) => Err(Fault::ProxyRefused),
        _ => Err(Fault::BadAnswer),
    }
}

async fn ask(
    b: &Bench,
    to: &[SocketAddr],
    check: Check,
    cloud: Cloud,
    tenant: &str,
    roots: RootCertStore,
) -> (Result<(Answer, TimeMs), Fault>, Option<crate::CertSeen>) {
    let host = cloud.host();
    let (mut stream, full): (_, Full) = match dial(&*b.wire, to).await {
        Ok(s) => s,
        Err(f) => return (Err(f), None),
    };
    if check == Check::MsVaultProxy {
        let asked = within(STEP, through_proxy(&mut stream, host)).await;
        if let Err(f) = asked {
            return (Err(full.or(f)), None);
        }
    }
    let name = Host::Name(host.into());
    let (stream, cert) = match tls::handshake(stream, &full, &name, Some(roots)).await {
        (Ok(s), cert) => (s, cert),
        (Err(f), cert) => return (Err(f), cert),
    };
    let before = now_ms();
    let answer = within(STEP, fetch(stream, host, tenant)).await;
    let middle = before + (now_ms() - before) / 2;
    (answer.map(|a| (a, middle)).map_err(|f| full.or(f)), cert)
}

/// `check`: `MsVaultDirect` or `MsVaultProxy`.
pub(crate) async fn keys(
    b: &Bench,
    to: &[SocketAddr],
    check: Check,
    cloud: Cloud,
    tenant: &str,
    roots: RootCertStore,
) -> Vec<Observation> {
    let (answer, cert) = ask(b, to, check, cloud, tenant, roots).await;
    let (mut first, clock) = match answer {
        Ok((a, middle)) => {
            let fact = match check {
                Check::MsVaultProxy => Fact::MsVaultProxy { keys: a.keys },
                _ => Fact::MsVaultDirect { keys: a.keys },
            };
            // Whole seconds: on average half a second has passed since.
            let clock = a.clock.map_or(Seen::NotTested(Why::NotSupported), |c| {
                Seen::Fact(Fact::MsClock {
                    offset_ms: c.saturating_add(500).saturating_sub(middle),
                })
            });
            (b.fact(fact), clock)
        }
        Err(f) => (b.fault(check, f), Seen::NotTested(Why::StepBefore)),
    };
    first.cert = cert;
    vec![first, b.saw(Check::MsClock, clock)]
}
