//! Deviation of the clock against a time server (SNTP over a connected socket).
use crate::checks::wire::io_fault;
use crate::checks::{Bench, within};
use crate::facts::{Check, Fact, Fault, Observation};
use sntpc::{Error, NtpContext, NtpResult, NtpUdpSocket, StdTimestampGen, get_time};
use std::net::SocketAddr;
use std::sync::Mutex;
use std::time::Duration;
use tokio::net::UdpSocket;

const SAMPLES: usize = 3;
const WAIT: Duration = Duration::from_millis(1500);

/// The socket is connected, so the system drops what other addresses send.
struct Connected {
    socket: UdpSocket,
    to: SocketAddr,
    fault: Mutex<Option<Fault>>,
}

impl Connected {
    fn lost(&self, e: &std::io::Error) -> Error {
        if let Ok(mut f) = self.fault.lock() {
            *f = Some(io_fault(e));
        }
        Error::Network
    }
}

impl NtpUdpSocket for Connected {
    async fn send_to(&self, buf: &[u8], _: SocketAddr) -> sntpc::Result<usize> {
        self.socket.send(buf).await.map_err(|e| self.lost(&e))
    }
    async fn recv_from(&self, buf: &mut [u8]) -> sntpc::Result<(usize, SocketAddr)> {
        let n = self.socket.recv(buf).await.map_err(|e| self.lost(&e))?;
        Ok((n, self.to))
    }
}

async fn sample(b: &Bench, to: SocketAddr) -> Result<NtpResult, Fault> {
    // A new port for each sample.
    let socket = Connected {
        socket: b.wire.udp(to).await.map_err(|e| io_fault(&e))?,
        to,
        fault: Mutex::new(None),
    };
    let context = NtpContext::new(StdTimestampGen::default());
    let result = get_time(to, &socket, context).await;
    let seen = socket.fault.lock().ok().and_then(|f| *f);
    let answer = result.map_err(|e| match (e, seen) {
        (Error::Network, Some(f)) => f,
        (Error::KissOfDeath(_), _) => Fault::Refused,
        (
            Error::UnsynchronizedClock
            | Error::IncorrectStratumHeaders
            | Error::ExcessiveRootDistance,
            _,
        ) => Fault::NotSynchronised,
        _ => Fault::BadAnswer,
    })?;
    if answer.leap_indicator() == 3 || !(1..16).contains(&answer.stratum()) {
        return Err(Fault::NotSynchronised);
    }
    Ok(answer)
}

/// The sample with the shortest way counts.
async fn measure(b: &Bench, to: &[SocketAddr]) -> Result<Fact, Fault> {
    let mut last = Fault::Unreachable;
    for a in to {
        let mut best: Option<NtpResult> = None;
        for _ in 0..SAMPLES {
            match within(WAIT, sample(b, *a)).await {
                Ok(s) if best.as_ref().is_none_or(|b| s.roundtrip() < b.roundtrip()) => {
                    best = Some(s);
                }
                Ok(_) => {}
                Err(f) => {
                    last = f;
                    if !matches!(f, Fault::TimedOut) {
                        break;
                    }
                }
            }
        }
        if let Some(s) = best {
            return Ok(Fact::TimeServer {
                offset_ms: s.offset() / 1000,
                stratum: s.stratum(),
            });
        }
    }
    Err(last)
}

pub(crate) async fn time_server(b: &Bench, to: &[SocketAddr]) -> Vec<Observation> {
    vec![match measure(b, to).await {
        Ok(fact) => b.fact(fact),
        Err(f) => b.fault(Check::TimeServer, f),
    }]
}
