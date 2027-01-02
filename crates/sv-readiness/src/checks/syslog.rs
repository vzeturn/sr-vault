//! Syslog over TLS (RFC 5425) with one test message (RFC 5424).
use crate::checks::directory::dial;
use crate::checks::target::Host;
use crate::checks::wire::io_fault;
use crate::checks::{Bench, STEP, tls, within};
use crate::facts::{Check, Fact, Fault, Observation, Why};
use rustls::RootCertStore;
use std::net::SocketAddr;
use std::time::Duration;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// A server that refuses the message closes the connection within this time. Syslog has no receipt.
const LISTEN: Duration = Duration::from_millis(800);

/// Facility "log audit", severity "informational".
fn message(sender: &str, id: &str) -> String {
    let sender: String = sender
        .chars()
        .filter(char::is_ascii_graphic)
        .take(255)
        .collect();
    let sender = if sender.is_empty() { "-" } else { &sender };
    let at = OffsetDateTime::now_utc()
        .replace_nanosecond(0)
        .unwrap_or(OffsetDateTime::UNIX_EPOCH)
        .format(&Rfc3339)
        .unwrap_or_else(|_| "-".into());
    let text =
        format!("<110>1 {at} {sender} sr-vault - readiness - Test message of the vault: {id}");
    format!("{} {text}", text.len())
}

async fn send<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S, text: &str) -> Result<(), Fault> {
    let sent = async {
        stream.write_all(text.as_bytes()).await?;
        stream.flush().await
    };
    within(STEP, async { sent.await.map_err(|e| io_fault(&e)) }).await?;
    let mut answer = [0u8; 64];
    match tokio::time::timeout(LISTEN, stream.read(&mut answer)).await {
        // Nothing came, as it should be. Some servers say hello; that is no refusal either.
        Err(_) | Ok(Ok(1..)) => Ok(()),
        Ok(Ok(0) | Err(_)) => Err(Fault::ConnectionClosed),
    }
}

pub(crate) async fn log_target(
    b: &Bench,
    to: &[SocketAddr],
    host: &Host,
    roots: Option<RootCertStore>,
    sender: &str,
) -> Vec<Observation> {
    let failed = |f, cert| {
        let mut o = b.fault(Check::LogConnection, f);
        o.cert = cert;
        vec![o, b.not_tested(Check::LogMessage, Why::StepBefore)]
    };
    let (stream, full) = match dial(&*b.wire, to).await {
        Ok(s) => s,
        Err(f) => return failed(f, None),
    };
    let (mut stream, cert) = match tls::handshake(stream, &full, host, roots).await {
        (Ok(s), cert) => (s, cert),
        (Err(f), cert) => return failed(f, cert),
    };
    let mut connection = b.fact(Fact::LogConnection);
    connection.cert = cert;
    let id = format!(
        "readiness-{}",
        &uuid::Uuid::new_v4().simple().to_string()[..12]
    );
    let sent = send(&mut stream, &message(sender, &id)).await;
    // The answer to the message is known; a failed goodbye says nothing new.
    let _ = tokio::time::timeout(LISTEN, stream.shutdown()).await;
    let second = match sent {
        Ok(()) => b.fact(Fact::LogMessage { id }),
        Err(f) => b.fault(Check::LogMessage, full.or(f)),
    };
    vec![connection, second]
}

#[cfg(test)]
mod tests {
    use super::message;

    #[test]
    fn one_frame_whatever_the_name_is() {
        for name in ["vault.example.test", "", "a b\n<0>1 evil", "\u{e9}"] {
            let m = message(name, "id-1");
            let (length, text) = m.split_once(' ').unwrap_or_default();
            assert_eq!(length.parse(), Ok(text.len()));
            assert!(
                text.starts_with("<110>1 2") && text.ends_with(": id-1"),
                "{text}"
            );
            assert!(!text.contains('\n'));
            assert_eq!(text.split(' ').nth(3), Some("sr-vault"));
        }
    }
}
