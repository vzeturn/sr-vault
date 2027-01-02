//! What was seen: by the vault, by a browser, or reported by another part of the vault.
use serde::{Deserialize, Serialize};
use sv_types::{Id, TimeMs};

macro_rules! ids { ($(#[$m:meta])* $n:ident { $($(#[$vm:meta])* $v:ident = $id:literal),* $(,)? }) => {
    $(#[$m])*
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
    pub enum $n { $($(#[$vm])* #[serde(rename = $id)] $v),* }
    impl $n {
        pub const ALL: &'static [$n] = &[$($n::$v),*];
        /// The name in JSON and in text keys.
        pub const fn id(self) -> &'static str { match self { $($n::$v => $id),* } }
    }
}; }
pub(crate) use ids;

ids!(
    /// "Not tested" is a state of its own and never counts as ok.
    State {
        Ok = "ok",
        Warning = "warning",
        Failed = "failed",
        NotTested = "not_tested",
        NotNeeded = "not_needed",
    }
);
ids!(
    /// Who saw it. The two viewpoints "vault" and "browser" are never mixed.
    Source {
        Installer = "installer",
        Vault = "vault",
        Browser = "browser",
        Services = "services",
        People = "people",
    }
);
ids!(Area {
    Machine = "machine",
    Network = "network",
    Time = "time",
    Microsoft = "microsoft",
    Directory = "directory",
    Certificate = "certificate",
    LogTarget = "log_target",
    Backup = "backup",
    Services = "services",
    People = "people",
});
ids!(Check {
    Processor = "processor",
    Cores = "cores",
    Memory = "memory",
    DiskSize = "disk_size",
    DiskDelay = "disk_delay",
    Firmware = "firmware",
    SecureBoot = "secure_boot",
    Tpm = "tpm",
    Hypervisor = "hypervisor",
    Link = "link",
    StaticAddress = "static_address",
    AddressFree = "address_free",
    Gateway = "gateway",
    DnsForward = "dns_forward",
    DnsReverse = "dns_reverse",
    Mtu = "mtu",
    TimeServer = "time_server",
    DirectoryClock = "directory_clock",
    MsSignInPage = "ms_sign_in_page",
    MsKeys = "ms_keys",
    MsTenant = "ms_tenant",
    MsClock = "ms_clock",
    MsTestSignIn = "ms_test_sign_in",
    MsVaultDirect = "ms_vault_direct",
    MsVaultProxy = "ms_vault_proxy",
    Controllers = "controllers",
    Ldaps = "ldaps",
    StartTls = "start_tls",
    ServiceAccount = "service_account",
    Groups = "groups",
    CertName = "cert_name",
    CertChain = "cert_chain",
    CertExpiry = "cert_expiry",
    CertBrowser = "cert_browser",
    LogConnection = "log_connection",
    LogMessage = "log_message",
    BackupTarget = "backup_target",
    BackupWrite = "backup_write",
    BackupSpace = "backup_space",
    RestoreTest = "restore_test",
    Services = "services",
    Administrators = "administrators",
    Approvers = "approvers",
    BreakGlass = "break_glass",
    KeyShares = "key_shares",
});
ids!(Arch {
    X86_64 = "x86_64",
    Aarch64 = "aarch64",
    Other = "other",
});
ids!(Hypervisor {
    HyperV = "hyper_v",
    Vmware = "vmware",
    /// Proxmox VE is KVM too.
    Kvm = "kvm",
    VirtualBox = "virtual_box",
    Xen = "xen",
    /// A real machine, or a hypervisor that does not show itself.
    None = "none",
});
ids!(
    /// Why a check did not succeed. Never holds a text of the other side.
    Fault {
        TimedOut = "timed_out",
        Refused = "refused",
        Unreachable = "unreachable",
        NameNotFound = "name_not_found",
        DnsFailed = "dns_failed",
        AddressInvalid = "address_invalid",
        /// The vault itself, link-local, metadata service of a cloud and the like.
        AddressForbidden = "address_forbidden",
        RuleNotOpened = "rule_not_opened",
        ConnectionClosed = "connection_closed",
        TooLarge = "too_large",
        BadAnswer = "bad_answer",
        TlsNotTrusted = "tls_not_trusted",
        TlsWrongName = "tls_wrong_name",
        TlsExpired = "tls_expired",
        TlsNotYetValid = "tls_not_yet_valid",
        TlsFailed = "tls_failed",
        CaInvalid = "ca_invalid",
        StartTlsRefused = "start_tls_refused",
        NotSynchronised = "not_synchronised",
        HostKeyUnknown = "host_key_unknown",
        HostKeyChanged = "host_key_changed",
        SshFailed = "ssh_failed",
        SignInRefused = "sign_in_refused",
        NotPermitted = "not_permitted",
        PathNotFound = "path_not_found",
        ProxyRefused = "proxy_refused",
        ProxyWantsSignIn = "proxy_wants_sign_in",
        TenantUnknown = "tenant_unknown",
        RedirectAddress = "redirect_address",
        ConsentMissing = "consent_missing",
        NotAssigned = "not_assigned",
        ClientIdUnknown = "client_id_unknown",
        /// A job of the vault that ran by itself, such as the last copy or restore drill, failed.
        LastRunFailed = "last_run_failed",
        Internal = "internal",
    }
);
ids!(
    /// Why there is no result.
    Why {
        Never = "never",
        Outdated = "outdated",
        Cancelled = "cancelled",
        NotSupported = "not_supported",
        /// An earlier step failed.
        StepBefore = "step_before",
        NoLogin = "no_login",
        OwnAddress = "own_address",
        NoTimeSource = "no_time_source",
        OtherNetwork = "other_network",
        /// The report does not fit the check, or came from a source that cannot know it.
        Invalid = "invalid",
    }
);

/// A measured value. Offsets are "reference clock minus clock of the vault".
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Fact {
    Processor {
        arch: Arch,
        aes: bool,
    },
    Cores {
        count: u32,
    },
    Memory {
        mib: u64,
    },
    DiskSize {
        gib: u64,
    },
    /// 95 of 100 small writes were safe on the disk within this time.
    DiskDelay {
        p95_us: u64,
    },
    Firmware {
        uefi: bool,
    },
    SecureBoot {
        on: bool,
    },
    Tpm {
        present: bool,
    },
    Hypervisor {
        found: Hypervisor,
    },
    Link {
        up: bool,
    },
    StaticAddress {
        fixed: bool,
    },
    AddressFree {
        free: bool,
    },
    Gateway {
        answers: bool,
    },
    DnsForward {
        matches: bool,
    },
    DnsReverse {
        matches: bool,
    },
    Mtu {
        bytes: u32,
    },
    TimeServer {
        offset_ms: i64,
        stratum: u8,
    },
    DirectoryClock {
        offset_ms: i64,
    },
    MsSignInPage {
        reachable: bool,
    },
    MsKeys {
        count: u32,
    },
    MsTenant {
        found: bool,
    },
    MsClock {
        offset_ms: i64,
    },
    /// The vault itself checked the token of a sign-in. A browser cannot report this.
    MsTestSignIn,
    MsVaultDirect {
        keys: u32,
    },
    MsVaultProxy {
        keys: u32,
    },
    Controllers {
        count: u32,
    },
    Ldaps,
    StartTls,
    ServiceAccount,
    Groups {
        direct: u32,
        nested: u32,
    },
    CertName {
        matches: bool,
    },
    CertChain {
        trusted: bool,
        self_issued: bool,
    },
    CertExpiry {
        days: i64,
    },
    CertBrowser {
        trusted: bool,
    },
    LogConnection,
    /// Sent; syslog has no receipt. The id is the text to look for on the log server.
    LogMessage {
        id: String,
    },
    BackupTarget,
    BackupWrite,
    BackupSpace {
        free_mib: u64,
    },
    /// None: never done.
    RestoreTest {
        days_ago: Option<u32>,
    },
    Services {
        ready: u32,
        needs_check: u32,
        other: u32,
    },
    Administrators {
        count: u32,
    },
    Approvers {
        count: u32,
    },
    BreakGlass {
        enrolled: u32,
    },
    KeyShares {
        confirmed: u8,
        total: u8,
    },
}

impl Fact {
    pub const fn check(&self) -> Check {
        match self {
            Self::Processor { .. } => Check::Processor,
            Self::Cores { .. } => Check::Cores,
            Self::Memory { .. } => Check::Memory,
            Self::DiskSize { .. } => Check::DiskSize,
            Self::DiskDelay { .. } => Check::DiskDelay,
            Self::Firmware { .. } => Check::Firmware,
            Self::SecureBoot { .. } => Check::SecureBoot,
            Self::Tpm { .. } => Check::Tpm,
            Self::Hypervisor { .. } => Check::Hypervisor,
            Self::Link { .. } => Check::Link,
            Self::StaticAddress { .. } => Check::StaticAddress,
            Self::AddressFree { .. } => Check::AddressFree,
            Self::Gateway { .. } => Check::Gateway,
            Self::DnsForward { .. } => Check::DnsForward,
            Self::DnsReverse { .. } => Check::DnsReverse,
            Self::Mtu { .. } => Check::Mtu,
            Self::TimeServer { .. } => Check::TimeServer,
            Self::DirectoryClock { .. } => Check::DirectoryClock,
            Self::MsSignInPage { .. } => Check::MsSignInPage,
            Self::MsKeys { .. } => Check::MsKeys,
            Self::MsTenant { .. } => Check::MsTenant,
            Self::MsClock { .. } => Check::MsClock,
            Self::MsTestSignIn => Check::MsTestSignIn,
            Self::MsVaultDirect { .. } => Check::MsVaultDirect,
            Self::MsVaultProxy { .. } => Check::MsVaultProxy,
            Self::Controllers { .. } => Check::Controllers,
            Self::Ldaps => Check::Ldaps,
            Self::StartTls => Check::StartTls,
            Self::ServiceAccount => Check::ServiceAccount,
            Self::Groups { .. } => Check::Groups,
            Self::CertName { .. } => Check::CertName,
            Self::CertChain { .. } => Check::CertChain,
            Self::CertExpiry { .. } => Check::CertExpiry,
            Self::CertBrowser { .. } => Check::CertBrowser,
            Self::LogConnection => Check::LogConnection,
            Self::LogMessage { .. } => Check::LogMessage,
            Self::BackupTarget => Check::BackupTarget,
            Self::BackupWrite => Check::BackupWrite,
            Self::BackupSpace { .. } => Check::BackupSpace,
            Self::RestoreTest { .. } => Check::RestoreTest,
            Self::Services { .. } => Check::Services,
            Self::Administrators { .. } => Check::Administrators,
            Self::Approvers { .. } => Check::Approvers,
            Self::BreakGlass { .. } => Check::BreakGlass,
            Self::KeyShares { .. } => Check::KeyShares,
        }
    }
}

impl Check {
    pub const fn area(self) -> Area {
        use Check::*;
        match self {
            Processor | Cores | Memory | DiskSize | DiskDelay | Firmware | SecureBoot | Tpm
            | Hypervisor => Area::Machine,
            Link | StaticAddress | AddressFree | Gateway | DnsForward | DnsReverse | Mtu => {
                Area::Network
            }
            TimeServer | DirectoryClock => Area::Time,
            MsSignInPage | MsKeys | MsTenant | MsClock | MsTestSignIn | MsVaultDirect
            | MsVaultProxy => Area::Microsoft,
            Controllers | Ldaps | StartTls | ServiceAccount | Groups => Area::Directory,
            CertName | CertChain | CertExpiry | CertBrowser => Area::Certificate,
            LogConnection | LogMessage => Area::LogTarget,
            BackupTarget | BackupWrite | BackupSpace | RestoreTest => Area::Backup,
            Services => Area::Services,
            Administrators | Approvers | BreakGlass | KeyShares => Area::People,
        }
    }

    /// Whether this source can know the answer. A report from another one counts as not tested.
    pub const fn may_come_from(self, source: Source) -> bool {
        use Check::*;
        match source {
            Source::Installer => matches!(self.area(), Area::Machine | Area::Network | Area::Time),
            Source::Browser => matches!(
                self,
                MsSignInPage | MsKeys | MsTenant | MsClock | MsTestSignIn | CertBrowser
            ),
            Source::Services => matches!(self, Services),
            Source::People => matches!(self.area(), Area::People),
            Source::Vault => !matches!(
                self,
                MsSignInPage
                    | MsKeys
                    | MsTenant
                    | CertBrowser
                    | Services
                    | Administrators
                    | Approvers
                    | BreakGlass
                    | KeyShares
            ),
        }
    }
}

/// What a certificate says about itself. Shown so that a person can compare it; proves nothing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertSeen {
    pub subject: String,
    pub issuer: String,
    pub names: Vec<String>,
    pub not_after: TimeMs,
    pub fingerprint_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Seen {
    Fact(Fact),
    Fault(Fault),
    NotTested(Why),
    NotNeeded,
}

/// One answer of one check. Holds no secret and no text of the other side except [`CertSeen`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Observation {
    pub check: Check,
    pub from: Source,
    /// The administrator whose browser reported it.
    pub reporter: Option<Id>,
    /// Name and port that were tested, when there can be several.
    pub target: Option<String>,
    pub at: TimeMs,
    pub took_ms: u32,
    pub seen: Seen,
    pub cert: Option<CertSeen>,
    /// SHA-256 fingerprint of an SSH host key, "SHA256:...".
    pub host_key: Option<String>,
}

impl Observation {
    pub fn new(check: Check, from: Source, at: TimeMs, seen: Seen) -> Self {
        Self {
            check,
            from,
            reporter: None,
            target: None,
            at,
            took_ms: 0,
            seen,
            cert: None,
            host_key: None,
        }
    }

    /// For facts from outside: rotation services, people, restore tests, a sign-in that was checked.
    pub fn fact(from: Source, at: TimeMs, fact: Fact) -> Self {
        Self::new(fact.check(), from, at, Seen::Fact(fact))
    }

    pub fn fault(check: Check, from: Source, at: TimeMs, fault: Fault) -> Self {
        Self::new(check, from, at, Seen::Fault(fault))
    }

    #[must_use]
    pub fn on(mut self, target: impl Into<String>) -> Self {
        self.target = Some(target.into());
        self
    }

    #[must_use]
    pub fn by(mut self, reporter: impl Into<Id>) -> Self {
        self.reporter = Some(reporter.into());
        self
    }

    /// The fact belongs to the check, and the source can know it.
    pub fn is_valid(&self) -> bool {
        let fits = match &self.seen {
            Seen::Fact(f) => {
                f.check() == self.check
                    && !(self.from == Source::Browser && matches!(f, Fact::MsTestSignIn))
            }
            _ => true,
        };
        fits && self.check.may_come_from(self.from)
    }
}
