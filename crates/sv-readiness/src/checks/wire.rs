//! The way out: connections, names and the vault's own addresses. A trait, so that tests can use
//! made-up addresses while every rule about addresses stays on.
use crate::checks::target::Host;
use crate::facts::Fault;
use async_trait::async_trait;
use hickory_resolver::TokioResolver;
use hickory_resolver::config::{
    ConnectionConfig, LookupIpStrategy, NameServerConfig, ResolveHosts, ResolverConfig,
};
use hickory_resolver::net::NetError;
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::proto::rr::{RData, RecordType};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;
use tokio::net::{TcpStream, UdpSocket};

/// One server of a service record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceHost {
    pub name: String,
    pub port: u16,
    pub priority: u16,
}

#[async_trait]
pub trait Wire: Send + Sync + 'static {
    async fn tcp(&self, to: SocketAddr) -> io::Result<TcpStream>;
    /// Connected, so that only this address can answer.
    async fn udp(&self, to: SocketAddr) -> io::Result<UdpSocket>;
    async fn addresses(&self, name: &str) -> Result<Vec<IpAddr>, Fault>;
    async fn services(&self, name: &str) -> Result<Vec<ServiceHost>, Fault>;
    async fn names(&self, address: IpAddr) -> Result<Vec<String>, Fault>;
    /// Every address of this machine at this moment. An error refuses every target.
    fn own_addresses(&self) -> io::Result<Vec<IpAddr>>;
}

/// The real one. The names come only from the given DNS servers, never from a hosts file.
pub struct SystemWire {
    dns: TokioResolver,
}

impl SystemWire {
    pub fn new(dns_servers: &[SocketAddr]) -> Result<Self, Fault> {
        let servers = dns_servers
            .iter()
            .map(|s| {
                let mut ways = vec![ConnectionConfig::udp(), ConnectionConfig::tcp()];
                for w in &mut ways {
                    w.port = s.port();
                }
                NameServerConfig::new(s.ip(), false, ways)
            })
            .collect();
        let config = ResolverConfig::from_parts(None, Vec::new(), servers);
        let mut builder =
            TokioResolver::builder_with_config(config, TokioRuntimeProvider::default());
        let o = builder.options_mut();
        o.timeout = Duration::from_secs(2);
        o.attempts = 1;
        o.cache_size = 0;
        o.use_hosts_file = ResolveHosts::Never;
        o.ip_strategy = LookupIpStrategy::Ipv4AndIpv6;
        let dns = builder.build().map_err(|_| Fault::DnsFailed)?;
        Ok(Self { dns })
    }
}

fn dns_fault(e: &NetError) -> Fault {
    if e.is_no_records_found() || e.is_nx_domain() {
        Fault::NameNotFound
    } else {
        Fault::DnsFailed
    }
}

/// A name from the DNS in the form that `Host` allows, or nothing.
fn clean(name: &str) -> Option<String> {
    match Host::parse(name) {
        Ok(Host::Name(n)) => Some(n),
        _ => None,
    }
}

#[async_trait]
impl Wire for SystemWire {
    async fn tcp(&self, to: SocketAddr) -> io::Result<TcpStream> {
        let stream = TcpStream::connect(to).await?;
        stream.set_nodelay(true)?;
        Ok(stream)
    }

    async fn udp(&self, to: SocketAddr) -> io::Result<UdpSocket> {
        let any: IpAddr = if to.is_ipv4() {
            Ipv4Addr::UNSPECIFIED.into()
        } else {
            Ipv6Addr::UNSPECIFIED.into()
        };
        let socket = UdpSocket::bind((any, 0)).await?;
        socket.connect(to).await?;
        Ok(socket)
    }

    async fn addresses(&self, name: &str) -> Result<Vec<IpAddr>, Fault> {
        let found = self
            .dns
            .lookup_ip(format!("{name}."))
            .await
            .map_err(|e| dns_fault(&e))?;
        Ok(found.iter().take(16).collect())
    }

    async fn services(&self, name: &str) -> Result<Vec<ServiceHost>, Fault> {
        let found = self
            .dns
            .lookup(format!("{name}."), RecordType::SRV)
            .await
            .map_err(|e| dns_fault(&e))?;
        let hosts = found.answers().iter().filter_map(|r| match &r.data {
            RData::SRV(s) => Some(ServiceHost {
                name: clean(&s.target.to_ascii())?,
                port: s.port,
                priority: s.priority,
            }),
            _ => None,
        });
        Ok(hosts.take(256).collect())
    }

    async fn names(&self, address: IpAddr) -> Result<Vec<String>, Fault> {
        let found = self
            .dns
            .reverse_lookup(address)
            .await
            .map_err(|e| dns_fault(&e))?;
        let names = found.answers().iter().filter_map(|r| match &r.data {
            RData::PTR(p) => clean(&p.0.to_ascii()),
            _ => None,
        });
        Ok(names.take(16).collect())
    }

    fn own_addresses(&self) -> io::Result<Vec<IpAddr>> {
        Ok(if_addrs::get_if_addrs()?.iter().map(|i| i.ip()).collect())
    }
}

pub(crate) fn io_fault(e: &io::Error) -> Fault {
    use io::ErrorKind as K;
    match e.kind() {
        K::ConnectionRefused => Fault::Refused,
        K::TimedOut => Fault::TimedOut,
        K::UnexpectedEof | K::ConnectionReset | K::ConnectionAborted | K::BrokenPipe => {
            Fault::ConnectionClosed
        }
        K::InvalidData => Fault::BadAnswer,
        _ => Fault::Unreachable,
    }
}
