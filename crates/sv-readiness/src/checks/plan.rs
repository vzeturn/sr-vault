//! What a run would contact. Made first and shown; the run then contacts only these addresses.
use crate::checks::microsoft::{Cloud, tenant_name};
use crate::checks::outbound::Protocol;
use crate::checks::sftp::SftpLogin;
use crate::checks::target::{Host, TargetPolicy};
use crate::checks::wire::Wire;
use crate::checks::{Bench, STEP, tls};
use crate::facts::{Check, Fact, Fault, Observation, Seen, Source, Why};
use rustls::RootCertStore;
use serde::Serialize;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use sv_types::{Id, SystemRole};
use tokio::time::Instant;
use uuid::Uuid;

/// Who asks. Taken from the session by the server, never from the request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Caller {
    Person {
        id: Id,
        roles: Vec<SystemRole>,
    },
    /// The run of the vault itself; only for targets that are configured already.
    Background,
}

impl Caller {
    pub(crate) fn may_check(&self) -> bool {
        match self {
            Self::Background => true,
            Self::Person { roles, .. } => roles
                .iter()
                .any(|r| matches!(r, SystemRole::Owner | SystemRole::Admin)),
        }
    }
}

/// One thing to check. Names and addresses are as an administrator entered them.
#[derive(Debug, Clone)]
pub enum Request {
    /// The machine this program runs on; the folder is where the data of the vault is.
    Machine {
        data_dir: PathBuf,
    },
    Network {
        interface: String,
        dhcp: bool,
    },
    /// Before a static address is set.
    AddressFree {
        address: String,
    },
    Gateway {
        address: String,
    },
    /// Do the name and the address of the vault belong together in the DNS?
    VaultName {
        name: String,
        address: IpAddr,
    },
    TimeServers {
        hosts: Vec<String>,
    },
    /// The controllers that the DNS names for the domain, and those that were entered.
    Directory {
        domain: Option<String>,
        hosts: Vec<String>,
        ca_pem: Option<String>,
    },
    /// The certificate that the vault shows, without its key.
    Certificate {
        chain_pem: String,
        name: String,
        ca_pem: Option<String>,
    },
    LogTarget {
        host: String,
        port: u16,
        ca_pem: Option<String>,
        /// Name of the vault in the test message.
        sender: String,
    },
    Backup {
        host: String,
        port: u16,
        /// "SHA256:...". Without it the run ends after reading the key, so that a person can compare it.
        host_key: Option<String>,
        login: Option<SftpLogin>,
        path: String,
    },
    MicrosoftDirect {
        cloud: Cloud,
        tenant: String,
        /// For a firewall that opens TLS. Added to the public ones.
        extra_ca_pem: Option<String>,
    },
    MicrosoftProxy {
        host: String,
        port: u16,
        cloud: Cloud,
        tenant: String,
        extra_ca_pem: Option<String>,
    },
}

/// One line to show before the click, and to write into the audit log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PlannedTarget {
    pub checks: Vec<Check>,
    /// As entered, or as the DNS of the entered domain names it.
    pub host: String,
    pub addresses: Vec<IpAddr>,
    pub port: u16,
    pub protocol: Protocol,
}

pub(crate) struct Endpoint {
    pub host: Host,
    pub to: Vec<SocketAddr>,
    pub protocol: Protocol,
}

pub(crate) enum Work {
    Machine(PathBuf),
    Network {
        interface: String,
        dhcp: bool,
    },
    Neighbour(Check),
    VaultName {
        name: String,
        address: IpAddr,
    },
    Certificate {
        chain_pem: String,
        name: String,
        ca_pem: Option<String>,
    },
    TimeServer,
    /// `Ldaps` or `StartTls`.
    Controller(Check, Option<RootCertStore>),
    LogTarget {
        roots: Option<RootCertStore>,
        sender: String,
    },
    Backup {
        host_key: Option<String>,
        login: Option<SftpLogin>,
        path: String,
    },
    Microsoft {
        check: Check,
        cloud: Cloud,
        tenant: String,
        roots: RootCertStore,
    },
}

pub(crate) struct Job {
    pub checks: Vec<Check>,
    pub endpoint: Option<Endpoint>,
    pub work: Work,
}

/// Cannot be cloned or read from outside: one plan is one run.
pub struct Plan {
    pub id: Uuid,
    pub by: Caller,
    pub(crate) made: Instant,
    pub(crate) jobs: Vec<Job>,
    /// What is known already: names that do not exist, addresses that are not allowed.
    pub(crate) known: Vec<Observation>,
}

impl fmt::Debug for Plan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Plan")
            .field("id", &self.id)
            .field("targets", &self.targets())
            .finish_non_exhaustive()
    }
}

impl Plan {
    /// A plan is good for this long; after that the names are looked up again.
    pub const LASTS: Duration = Duration::from_secs(600);

    pub fn targets(&self) -> Vec<PlannedTarget> {
        let shown = |j: &Job| {
            let e = j.endpoint.as_ref()?;
            Some(PlannedTarget {
                checks: j.checks.clone(),
                host: e.host.to_string(),
                addresses: e.to.iter().map(SocketAddr::ip).collect(),
                port: e.to.first()?.port(),
                protocol: e.protocol,
            })
        };
        self.jobs.iter().filter_map(shown).collect()
    }

    /// Points that were decided without contacting anything.
    pub fn known(&self) -> &[Observation] {
        &self.known
    }
}

const MAX_JOBS: usize = 40;
const MAX_HOSTS: usize = crate::MAX_DIRECTORY_SERVERS;
const MAX_ADDRESSES: usize = 4;
const MAX_TEXT: usize = 256 << 10;
/// For all names of one plan.
const LOOKUPS: Duration = Duration::from_secs(20);

pub(crate) struct TooMany;

struct Planner {
    wire: Arc<dyn Wire>,
    from: Source,
    /// None: the own addresses cannot be read, so nothing can be allowed.
    policy: Option<TargetPolicy>,
    until: Instant,
    jobs: Vec<Job>,
    known: Vec<Observation>,
}

pub(crate) async fn make(
    wire: Arc<dyn Wire>,
    from: Source,
    policy: Option<TargetPolicy>,
    by: Caller,
    requests: Vec<Request>,
) -> Result<Plan, TooMany> {
    if requests.len() > MAX_JOBS {
        return Err(TooMany);
    }
    let until = Instant::now() + LOOKUPS;
    let mut p = Planner {
        wire,
        from,
        policy,
        until,
        jobs: Vec::new(),
        known: Vec::new(),
    };
    for r in requests {
        p.add(r).await?;
        if p.jobs.len() > MAX_JOBS {
            return Err(TooMany);
        }
    }
    Ok(Plan {
        id: Uuid::new_v4(),
        by,
        made: Instant::now(),
        jobs: p.jobs,
        known: p.known,
    })
}

/// The first check has the fault, the others were not reached.
pub(crate) fn failed(b: &Bench, checks: &[Check], fault: Fault) -> Vec<Observation> {
    checks
        .iter()
        .enumerate()
        .map(|(n, c)| match n {
            0 => b.fault(*c, fault),
            _ => b.not_tested(*c, Why::StepBefore),
        })
        .collect()
}

fn entered_roots(pem: Option<&str>) -> Result<Option<RootCertStore>, Fault> {
    match pem.filter(|p| !p.trim().is_empty()) {
        Some(p) if p.len() > MAX_TEXT => Err(Fault::CaInvalid),
        Some(p) => tls::roots(p).map(Some),
        None => Ok(None),
    }
}

fn microsoft_roots(extra: Option<&str>) -> Result<RootCertStore, Fault> {
    let mut roots = entered_roots(extra)?.unwrap_or_else(RootCertStore::empty);
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    Ok(roots)
}

impl Planner {
    fn bench(&self, target: Option<String>) -> Bench {
        Bench::new(self.wire.clone(), self.from, target)
    }

    fn fail(&mut self, target: String, checks: &[Check], fault: Fault) {
        let seen = failed(&self.bench(Some(target)), checks, fault);
        self.known.extend(seen);
    }

    fn local(&mut self, checks: &[Check], work: Work) {
        self.jobs.push(Job {
            checks: checks.to_vec(),
            endpoint: None,
            work,
        });
    }

    async fn until<T>(&self, work: impl Future<Output = Result<T, Fault>>) -> Result<T, Fault> {
        let end = self.until.min(Instant::now() + STEP);
        tokio::time::timeout_at(end, work)
            .await
            .unwrap_or(Err(Fault::DnsFailed))
    }

    /// The addresses that may be contacted. Refused ones are left out; if none is left, that is the
    /// answer.
    async fn resolve(&self, host: &Host) -> Result<Vec<IpAddr>, Fault> {
        let policy = self.policy.as_ref().ok_or(Fault::Internal)?;
        let found = match host {
            Host::Ip(ip) => vec![*ip],
            Host::Name(n) => self.until(self.wire.addresses(n)).await?,
        };
        let mut good = Vec::new();
        let mut refused = None;
        for ip in found {
            match policy.check(ip) {
                Ok(ip) if !good.contains(&ip) => good.push(ip),
                Ok(_) => {}
                Err(f) => refused = Some(f),
            }
        }
        good.truncate(MAX_ADDRESSES);
        if good.is_empty() {
            return Err(refused.unwrap_or(Fault::NameNotFound));
        }
        Ok(good)
    }

    async fn target(
        &mut self,
        host: &str,
        port: u16,
        protocol: Protocol,
        checks: &[Check],
        work: Result<Work, Fault>,
    ) {
        let host = match Host::parse(host) {
            Ok(h) => h,
            Err(f) => return self.fail(tls::clean(host), checks, f),
        };
        let name = host.with_port(port);
        if port == 0 {
            return self.fail(name, checks, Fault::AddressInvalid);
        }
        match (self.resolve(&host).await, work) {
            (Err(f), _) | (_, Err(f)) => self.fail(name, checks, f),
            (Ok(ips), Ok(work)) => self.jobs.push(Job {
                checks: checks.to_vec(),
                endpoint: Some(Endpoint {
                    host,
                    to: ips.iter().map(|ip| SocketAddr::new(*ip, port)).collect(),
                    protocol,
                }),
                work,
            }),
        }
    }

    async fn add(&mut self, request: Request) -> Result<(), TooMany> {
        use Protocol::{Tcp, Udp};
        match request {
            Request::Machine { data_dir } => self.local(
                &[
                    Check::Processor,
                    Check::Cores,
                    Check::Memory,
                    Check::DiskSize,
                    Check::DiskDelay,
                    Check::Firmware,
                    Check::SecureBoot,
                    Check::Tpm,
                    Check::Hypervisor,
                ],
                Work::Machine(data_dir),
            ),
            Request::Network { interface, dhcp } => self.local(
                &[Check::Link, Check::Mtu, Check::StaticAddress],
                Work::Network { interface, dhcp },
            ),
            Request::AddressFree { address } => {
                self.neighbour(&address, Check::AddressFree).await;
            }
            Request::Gateway { address } => self.neighbour(&address, Check::Gateway).await,
            Request::VaultName { name, address } => {
                let checks = [Check::DnsForward, Check::DnsReverse];
                match Host::parse(&name) {
                    Ok(Host::Name(name)) => {
                        self.local(&checks, Work::VaultName { name, address });
                    }
                    _ => {
                        let seen = failed(&self.bench(None), &checks, Fault::AddressInvalid);
                        self.known.extend(seen);
                    }
                }
            }
            Request::TimeServers { hosts } => {
                if hosts.len() > MAX_HOSTS {
                    return Err(TooMany);
                }
                for h in hosts {
                    let work = Ok(Work::TimeServer);
                    self.target(&h, 123, Udp, &[Check::TimeServer], work).await;
                }
            }
            Request::Directory {
                domain,
                hosts,
                ca_pem,
            } => {
                if hosts.len() > MAX_HOSTS {
                    return Err(TooMany);
                }
                let roots = entered_roots(ca_pem.as_deref());
                for host in self.controllers(domain, hosts).await {
                    for (check, port) in [(Check::Ldaps, 636), (Check::StartTls, 389)] {
                        let checks = match check {
                            Check::Ldaps => &[Check::Ldaps, Check::DirectoryClock][..],
                            _ => &[Check::StartTls][..],
                        };
                        let work = roots.clone().map(|r| Work::Controller(check, r));
                        self.target(&host, port, Tcp, checks, work).await;
                    }
                }
            }
            Request::Certificate {
                chain_pem,
                name,
                ca_pem,
            } => {
                let checks = [Check::CertChain, Check::CertName, Check::CertExpiry];
                if chain_pem.len() > MAX_TEXT || ca_pem.as_ref().is_some_and(|c| c.len() > MAX_TEXT)
                {
                    let seen = failed(&self.bench(None), &checks, Fault::TooLarge);
                    self.known.extend(seen);
                } else {
                    let work = Work::Certificate {
                        chain_pem,
                        name,
                        ca_pem,
                    };
                    self.local(&checks, work);
                }
            }
            Request::LogTarget {
                host,
                port,
                ca_pem,
                sender,
            } => {
                let work =
                    entered_roots(ca_pem.as_deref()).map(|roots| Work::LogTarget { roots, sender });
                let checks = [Check::LogConnection, Check::LogMessage];
                self.target(&host, port, Tcp, &checks, work).await;
            }
            Request::Backup {
                host,
                port,
                host_key,
                login,
                path,
            } => {
                let work = Work::Backup {
                    host_key,
                    login,
                    path,
                };
                let checks = [Check::BackupTarget, Check::BackupWrite, Check::BackupSpace];
                self.target(&host, port, Tcp, &checks, Ok(work)).await;
            }
            Request::MicrosoftDirect {
                cloud,
                tenant,
                extra_ca_pem,
            } => {
                let check = Check::MsVaultDirect;
                let work = microsoft(check, cloud, &tenant, extra_ca_pem.as_deref());
                let checks = [check, Check::MsClock];
                self.target(cloud.host(), 443, Tcp, &checks, work).await;
            }
            Request::MicrosoftProxy {
                host,
                port,
                cloud,
                tenant,
                extra_ca_pem,
            } => {
                let check = Check::MsVaultProxy;
                let work = microsoft(check, cloud, &tenant, extra_ca_pem.as_deref());
                let checks = [check, Check::MsClock];
                self.target(&host, port, Tcp, &checks, work).await;
            }
        }
        Ok(())
    }

    /// Port 9 ("discard") only makes the system ask the network for the address.
    async fn neighbour(&mut self, address: &str, check: Check) {
        let ip = match Host::parse(address) {
            Ok(Host::Ip(ip)) => ip,
            _ => return self.fail(tls::clean(address), &[check], Fault::AddressInvalid),
        };
        let own = self.policy.as_ref().is_some_and(|p| p.is_own(ip));
        if own && check == Check::AddressFree {
            let b = self.bench(Some(ip.to_string()));
            self.known.push(b.not_tested(check, Why::OwnAddress));
            return;
        }
        match self.resolve(&Host::Ip(ip)).await {
            Err(f) => self.fail(ip.to_string(), &[check], f),
            Ok(_) => self.jobs.push(Job {
                checks: vec![check],
                endpoint: Some(Endpoint {
                    host: Host::Ip(ip),
                    to: vec![SocketAddr::new(ip, 9)],
                    protocol: Protocol::Udp,
                }),
                work: Work::Neighbour(check),
            }),
        }
    }

    /// Counts all controllers of the domain, and gives back the ones to test: those that were given. A name that
    /// only the answer of the DNS server holds was shown to nobody, so it is counted and not contacted.
    async fn controllers(&mut self, domain: Option<String>, hosts: Vec<String>) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        let mut add = |name: &str| {
            let name = Host::parse(name).map_or_else(|_| name.to_owned(), |h| h.to_string());
            if !out.contains(&name) {
                out.push(name);
            }
        };
        hosts.iter().for_each(|h| add(h));
        let Some(domain) = domain else {
            let count = u32::try_from(out.len()).unwrap_or(u32::MAX);
            let seen = self.bench(None).fact(Fact::Controllers { count });
            self.known.push(seen);
            return out;
        };
        let found = match Host::parse(&domain) {
            Ok(Host::Name(d)) => {
                let service = format!("_ldap._tcp.dc._msdcs.{d}");
                self.until(self.wire.services(&service)).await
            }
            Ok(Host::Ip(_)) => Err(Fault::AddressInvalid),
            Err(f) => Err(f),
        };
        let seen = match found {
            Ok(mut found) => {
                found.sort_by(|a, b| (a.priority, &a.name).cmp(&(b.priority, &b.name)));
                found.dedup_by(|a, b| a.name == b.name);
                let count = u32::try_from(found.len()).unwrap_or(u32::MAX);
                Seen::Fact(Fact::Controllers { count })
            }
            Err(f) => Seen::Fault(f),
        };
        let b = self.bench(Some(tls::clean(&domain)));
        self.known.push(b.saw(Check::Controllers, seen));
        out
    }
}

fn microsoft(check: Check, cloud: Cloud, tenant: &str, extra: Option<&str>) -> Result<Work, Fault> {
    Ok(Work::Microsoft {
        check,
        cloud,
        tenant: tenant_name(tenant).ok_or(Fault::TenantUnknown)?,
        roots: microsoft_roots(extra)?,
    })
}
