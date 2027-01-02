#![allow(dead_code)]
//! Made-up servers on this machine. The checks see made-up addresses, so every rule about addresses
//! stays on; only the last step, the connection, is led to 127.0.0.1.
use async_trait::async_trait;
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair, SanType};
use rustls::ServerConfig;
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use sv_readiness::checks::wire::ServiceHost;
use sv_readiness::checks::{
    Caller, Checker, CheckerConfig, Outbound, OutboundError, OutboundRule, Request, Run, RunReport,
    Wire,
};
use sv_readiness::facts::*;
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio_rustls::TlsAcceptor;

pub const OWN: &str = "10.9.0.5";

pub fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}
pub fn at(s: &str) -> SocketAddr {
    s.parse().unwrap()
}

/// The firewall of the tests: remembers what is open.
#[derive(Default)]
pub struct Wall {
    pub open: Mutex<Vec<OutboundRule>>,
    pub opened: Mutex<Vec<OutboundRule>>,
    /// Behaviour of `open`: "", "fail", "hang", "late", "panic".
    pub mode: Mutex<&'static str>,
    pub closing_fails: AtomicUsize,
}

#[async_trait]
impl Outbound for Wall {
    async fn open(&self, rule: &OutboundRule) -> Result<(), OutboundError> {
        let mode = *self.mode.lock().unwrap();
        match mode {
            "late" => tokio::time::sleep(Duration::from_millis(5300)).await,
            "panic" => panic!("made up"),
            _ => {}
        }
        // Also a failed opening may have left something.
        self.open.lock().unwrap().push(rule.clone());
        self.opened.lock().unwrap().push(rule.clone());
        match mode {
            "fail" => Err(OutboundError),
            "hang" => std::future::pending().await,
            _ => Ok(()),
        }
    }
    async fn close(&self, rule: &OutboundRule) -> Result<(), OutboundError> {
        let fail = |n: usize| n.checked_sub(1);
        if self
            .closing_fails
            .try_update(Ordering::SeqCst, Ordering::SeqCst, fail)
            .is_ok()
        {
            return Err(OutboundError);
        }
        self.open.lock().unwrap().retain(|r| r.id != rule.id);
        Ok(())
    }
}

impl Wall {
    pub fn is_shut(&self) -> bool {
        self.open.lock().unwrap().is_empty()
    }
    pub fn opened(&self) -> Vec<SocketAddr> {
        let mut all: Vec<_> = self.opened.lock().unwrap().iter().map(|r| r.to).collect();
        all.sort_unstable();
        all
    }
}

#[derive(Default)]
pub struct Net {
    pub wall: Arc<Wall>,
    pub names: Mutex<HashMap<String, Vec<IpAddr>>>,
    pub services: Mutex<HashMap<String, Vec<ServiceHost>>>,
    pub own: Mutex<Option<Vec<IpAddr>>>,
    pub real: Mutex<HashMap<SocketAddr, SocketAddr>>,
    pub dialed: Mutex<Vec<SocketAddr>>,
    pub looked_up: AtomicUsize,
    /// Makes the check itself panic.
    pub panics: std::sync::atomic::AtomicBool,
    /// The system never hands out a UDP socket.
    pub hangs: std::sync::atomic::AtomicBool,
}

impl Net {
    pub fn new() -> Arc<Self> {
        let net = Self::default();
        *net.own.lock().unwrap() = Some(vec![ip(OWN), ip("127.0.0.1")]);
        Arc::new(net)
    }
    pub fn name(&self, name: &str, ips: &[&str]) {
        let ips = ips.iter().map(|i| ip(i)).collect();
        self.names.lock().unwrap().insert(name.into(), ips);
    }
    pub fn lead(&self, shown: &str, real: SocketAddr) {
        self.real.lock().unwrap().insert(at(shown), real);
    }
    fn way(&self, to: SocketAddr) -> io::Result<SocketAddr> {
        self.dialed.lock().unwrap().push(to);
        // The firewall is shut unless the check opened it for this address.
        if !self.wall.open.lock().unwrap().iter().any(|r| r.to == to) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let real = self.real.lock().unwrap().get(&to).copied();
        real.ok_or(io::ErrorKind::ConnectionRefused.into())
    }
    pub fn checker(self: &Arc<Self>) -> Checker {
        Checker::new(CheckerConfig {
            wire: self.clone(),
            outbound: self.wall.clone(),
            source: Source::Vault,
            own: vec![ip("10.9.0.250")],
            root: PathBuf::from("/nowhere"),
        })
    }
    pub async fn start(self: &Arc<Self>, requests: Vec<Request>) -> Run {
        let c = self.checker();
        let plan = c.plan(Caller::Background, requests).await.unwrap();
        c.start(plan).unwrap()
    }
    /// Runs it to the end; afterwards the firewall is always shut.
    pub async fn run(self: &Arc<Self>, requests: Vec<Request>) -> RunReport {
        let report = self.start(requests).await.finished().await;
        assert!(report.finished && report.done == report.total);
        assert!(self.wall.is_shut(), "a rule stayed open");
        assert!(report.observations.iter().all(Observation::is_valid));
        report
    }
}

#[async_trait]
impl Wire for Net {
    async fn tcp(&self, to: SocketAddr) -> io::Result<TcpStream> {
        assert!(!self.panics.load(Ordering::SeqCst), "made up");
        TcpStream::connect(self.way(to)?).await
    }
    async fn udp(&self, to: SocketAddr) -> io::Result<UdpSocket> {
        let real = self.way(to)?;
        if self.hangs.load(Ordering::SeqCst) {
            return std::future::pending().await;
        }
        let s = UdpSocket::bind("127.0.0.1:0").await?;
        s.connect(real).await?;
        Ok(s)
    }
    async fn addresses(&self, name: &str) -> Result<Vec<IpAddr>, Fault> {
        self.looked_up.fetch_add(1, Ordering::SeqCst);
        let all = self.names.lock().unwrap();
        all.get(name).cloned().ok_or(Fault::NameNotFound)
    }
    async fn services(&self, name: &str) -> Result<Vec<ServiceHost>, Fault> {
        let all = self.services.lock().unwrap();
        all.get(name).cloned().ok_or(Fault::NameNotFound)
    }
    async fn names(&self, address: IpAddr) -> Result<Vec<String>, Fault> {
        let all = self.names.lock().unwrap();
        let found: Vec<_> = all
            .iter()
            .filter(|(_, a)| a.contains(&address))
            .map(|(n, _)| n.clone())
            .collect();
        if found.is_empty() {
            Err(Fault::NameNotFound)
        } else {
            Ok(found)
        }
    }
    fn own_addresses(&self) -> io::Result<Vec<IpAddr>> {
        self.own
            .lock()
            .unwrap()
            .clone()
            .ok_or(io::ErrorKind::Other.into())
    }
}

/// A TCP server; `talk` gets every connection.
pub async fn serve<F>(talk: impl Fn(TcpStream) -> F + Send + 'static) -> SocketAddr
where
    F: Future<Output = ()> + Send + 'static,
{
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = l.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            tokio::spawn(talk(s));
        }
    });
    address
}

pub struct Ca {
    pub pem: String,
    issuer: CertifiedIssuer<'static, KeyPair>,
}

impl Ca {
    pub fn new(name: &str) -> Self {
        let mut p = CertificateParams::default();
        p.distinguished_name.push(rcgen::DnType::CommonName, name);
        p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let issuer = CertifiedIssuer::self_signed(p, KeyPair::generate().unwrap()).unwrap();
        let pem = issuer.pem();
        Self { pem, issuer }
    }
    /// Certificate as PEM, and a server that shows it.
    pub fn leaf(&self, change: impl FnOnce(&mut CertificateParams)) -> (String, TlsAcceptor) {
        let mut p = CertificateParams::default();
        p.distinguished_name
            .push(rcgen::DnType::CommonName, "made up");
        p.not_before = rcgen::date_time_ymd(2020, 1, 1);
        p.not_after = rcgen::date_time_ymd(2099, 1, 1);
        change(&mut p);
        let key = KeyPair::generate().unwrap();
        let cert = p.signed_by(&key, &self.issuer).unwrap();
        let der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert.der().clone()], der)
            .unwrap();
        (cert.pem(), TlsAcceptor::from(Arc::new(config)))
    }
    pub fn server(&self, name: &str) -> TlsAcceptor {
        let name = name.to_owned();
        self.leaf(|p| p.subject_alt_names = vec![dns(&name)]).1
    }
}

pub fn dns(name: &str) -> SanType {
    SanType::DnsName(name.try_into().unwrap())
}

pub fn find(r: &RunReport, check: Check) -> &Observation {
    let found = r.observations.iter().find(|o| o.check == check);
    found.unwrap_or_else(|| panic!("no {check:?} in {:#?}", r.observations))
}
pub fn fault(r: &RunReport, check: Check) -> Fault {
    match find(r, check).seen {
        Seen::Fault(f) => f,
        ref other => panic!("{check:?}: {other:?}"),
    }
}
pub fn fact(r: &RunReport, check: Check) -> &Fact {
    match &find(r, check).seen {
        Seen::Fact(f) => f,
        other => panic!("{check:?}: {other:?}"),
    }
}

pub fn log_target(host: &str, ca: Option<&Ca>) -> Request {
    Request::LogTarget {
        host: host.into(),
        port: 6514,
        ca_pem: ca.map(|c| c.pem.clone()),
        sender: "vault.example.test".into(),
    }
}
pub fn directory(host: &str, ca: Option<&Ca>) -> Request {
    Request::Directory {
        domain: None,
        hosts: vec![host.into()],
        ca_pem: ca.map(|c| c.pem.clone()),
    }
}
pub fn time_servers(hosts: &[&str]) -> Request {
    Request::TimeServers {
        hosts: hosts.iter().map(|h| (*h).into()).collect(),
    }
}
