//! LDAPS and StartTLS of one domain controller, its certificate and its clock.
use crate::checks::capped::{Capped, Full};
use crate::checks::target::Host;
use crate::checks::wire::{Wire, io_fault};
use crate::checks::{Bench, STEP, ldap, now_ms, tls, within};
use crate::facts::{CertSeen, Check, Fact, Fault, Observation, Seen, Why};
use rustls::RootCertStore;
use std::net::SocketAddr;
use tokio::net::TcpStream;

/// More than any honest answer of the small questions that checks ask.
pub(crate) const MAX_BYTES: usize = 512 << 10;

/// The first address that answers.
pub(crate) async fn dial(
    wire: &dyn Wire,
    to: &[SocketAddr],
) -> Result<(Capped<TcpStream>, Full), Fault> {
    let mut last = Fault::Unreachable;
    for a in to {
        let connect = async { wire.tcp(*a).await.map_err(|e| io_fault(&e)) };
        match within(STEP, connect).await {
            Ok(stream) => return Ok(Capped::new(stream, MAX_BYTES)),
            Err(f) => last = f,
        }
    }
    Err(last)
}

async fn talk(
    b: &Bench,
    to: &[SocketAddr],
    host: &Host,
    roots: Option<RootCertStore>,
    start_tls: bool,
) -> (Result<Option<i64>, Fault>, Option<CertSeen>) {
    let mut stream = match dial(&*b.wire, to).await {
        Ok((mut stream, full)) => {
            if start_tls {
                let asked = within(STEP, ldap::start_tls(&mut stream)).await;
                if let Err(f) = asked {
                    return (Err(full.or(f)), None);
                }
            }
            let (stream, cert) = tls::handshake(stream, &full, host, roots).await;
            match stream {
                Ok(s) => (s, full, cert),
                Err(f) => return (Err(f), cert),
            }
        }
        Err(f) => return (Err(f), None),
    };
    let before = now_ms();
    let answer = within(STEP, ldap::root_entry(&mut stream.0)).await;
    let middle = before + (now_ms() - before) / 2;
    // The directory gives whole seconds: on average half a second has passed since.
    let offset = answer
        .map(|clock| clock.map(|c| c.saturating_add(500).saturating_sub(middle)))
        .map_err(|f| stream.1.or(f));
    (offset, stream.2)
}

/// `check`: `Ldaps` or `StartTls`.
pub(crate) async fn controller(
    b: &Bench,
    to: &[SocketAddr],
    host: &Host,
    roots: Option<RootCertStore>,
    check: Check,
) -> Vec<Observation> {
    let start_tls = check == Check::StartTls;
    let (answer, cert) = talk(b, to, host, roots, start_tls).await;
    let good = if start_tls {
        Fact::StartTls
    } else {
        Fact::Ldaps
    };
    let (mut first, clock) = match answer {
        Ok(Some(offset_ms)) => (b.fact(good), Seen::Fact(Fact::DirectoryClock { offset_ms })),
        Ok(None) => (b.fact(good), Seen::NotTested(Why::NotSupported)),
        Err(f) => (b.fault(check, f), Seen::NotTested(Why::StepBefore)),
    };
    first.cert = cert;
    let mut out = vec![first];
    // One line about the clock is enough: that of LDAPS, and StartTLS only adds what it knows.
    if !start_tls || matches!(clock, Seen::Fact(_)) {
        out.push(b.saw(Check::DirectoryClock, clock));
    }
    out
}
