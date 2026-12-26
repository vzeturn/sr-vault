//! What an installation needs to know, from the unattended file or from the screens. Both go through the same checks.
use crate::config::{FirewallConfig, SystemConfig, from_api};
use crate::disks::Disk;
use crate::secret::{SecretText, normal_code, password};
use crate::ui::Lang;
use crate::values::{Invalid, TimeZone, invalid};
use ipnet::IpNet;
use serde::Deserialize;

/// Label of the second medium and the file on it.
pub const LABEL: &str = "SVSETUP";
pub const FILE: &str = "sv-setup.toml";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Finish {
    #[default]
    Reboot,
    PowerOff,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TpmChoice {
    /// Use a TPM 2.0 when the machine has one.
    #[default]
    Auto,
    Off,
}

/// sv-setup.toml. See docs/unattended.md.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetupFile {
    pub version: u32,
    #[serde(default)]
    pub language: Lang,
    /// Device path or serial number of the disk that is erased.
    pub disk: String,
    /// Must repeat `disk` when that disk is not empty.
    pub erase: Option<String>,
    pub console_password: Option<SecretText>,
    pub console_password_hash: Option<String>,
    #[serde(default)]
    pub serial_console: bool,
    #[serde(default)]
    pub tpm: TpmChoice,
    pub recovery_key: Option<SecretText>,
    pub timezone: String,
    #[serde(default)]
    pub finish: Finish,
    pub network: NetworkPart,
    #[serde(default)]
    pub firewall: FirewallPart,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkPart {
    /// May be missing when the machine has exactly one network card.
    pub interface: Option<String>,
    pub hostname: String,
    #[serde(default)]
    pub dhcp: bool,
    pub address: Option<String>,
    pub gateway: Option<String>,
    #[serde(default)]
    pub dns: Vec<String>,
    #[serde(default)]
    pub search_domains: Vec<String>,
    #[serde(default)]
    pub ntp: Vec<String>,
    pub vlan: Option<u16>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FirewallPart {
    #[serde(default)]
    pub clients: Vec<IpNet>,
    #[serde(default)]
    pub admins: Vec<IpNet>,
}

/// Checked and complete.
#[derive(Debug, Clone)]
pub struct Plan {
    pub language: Lang,
    pub disk: Disk,
    /// PHC string (Argon2id).
    pub password_hash: String,
    pub serial_console: bool,
    pub config: SystemConfig,
    /// Set when the data partition is bound to the TPM.
    pub recovery_key: Option<SecretText>,
    pub finish: Finish,
    /// SHA-256 of the setup file, so that the same file never installs twice on the same disk.
    pub source: Option<String>,
}

pub fn parse(text: &str) -> Result<SetupFile, Invalid> {
    // Only the place of the error: the message of the parser can repeat a line with a password.
    let f: SetupFile = toml::from_str(text).map_err(|e| {
        let line = e.span().map_or(0, |s| {
            text.get(..s.start)
                .unwrap_or_default()
                .lines()
                .count()
                .max(1)
        });
        invalid(
            "sv-setup.toml",
            format!(
                "cannot be read, look near line {line} (unknown name, missing value or wrong type)"
            ),
        )
    })?;
    if f.version != 1 {
        return Err(invalid("version", "must be 1"));
    }
    Ok(f)
}

impl SetupFile {
    /// `cards` are the network cards of this machine.
    pub fn system_config(&self, cards: &[String]) -> Result<SystemConfig, Invalid> {
        let n = &self.network;
        let interface = match (&n.interface, cards) {
            (Some(i), _) if cards.contains(i) => i.clone(),
            (Some(i), _) => {
                return Err(invalid(
                    "interface",
                    format!("there is no network card {i}"),
                ));
            }
            (None, [one]) => one.clone(),
            (None, _) => {
                return Err(invalid(
                    "interface",
                    format!(
                        "must be named, this machine has {} network cards",
                        cards.len()
                    ),
                ));
            }
        };
        if n.dhcp && (n.address.is_some() || n.gateway.is_some()) {
            return Err(invalid(
                "dhcp",
                "cannot be used together with address or gateway",
            ));
        }
        let api = sv_types::NetworkSettings {
            interface,
            hostname: n.hostname.clone(),
            dhcp: n.dhcp,
            address: n.address.clone(),
            gateway: n.gateway.clone(),
            dns: n.dns.clone(),
            search_domains: n.search_domains.clone(),
            ntp: n.ntp.clone(),
            vlan: n.vlan,
        };
        let firewall = FirewallConfig {
            clients: self.firewall.clients.clone(),
            admins: self.firewall.admins.clone(),
            ..Default::default()
        };
        let c = SystemConfig {
            network: from_api(&api, None)?,
            firewall,
            timezone: TimeZone::parse(&self.timezone)?,
        };
        c.check()?;
        Ok(c)
    }

    pub fn password_hash(&self) -> Result<String, Invalid> {
        match (&self.console_password, &self.console_password_hash) {
            (None, Some(h)) if password::acceptable(h) => Ok(h.clone()),
            (None, Some(_)) => Err(invalid(
                "console_password_hash",
                "must be an Argon2id string with at least m=19456",
            )),
            (Some(p), None) => {
                password::check_rules(p.expose()).map_err(|e| invalid("console_password", e))?;
                password::hash(p.expose()).map_err(|e| invalid("console_password", e.to_string()))
            }
            _ => Err(invalid(
                "console_password",
                "give either console_password or console_password_hash",
            )),
        }
    }

    /// The recovery key to use, or None when the key file on the disk is used.
    /// `no_tpm`: why this machine has no usable TPM.
    pub fn recovery(&self, no_tpm: Option<&str>) -> Result<Option<SecretText>, Invalid> {
        if self.tpm == TpmChoice::Off {
            return Ok(None);
        }
        if let Some(cause) = no_tpm {
            return Err(invalid(
                "tpm",
                format!(
                    "\"auto\" needs a usable TPM, but {cause}. Give the machine UEFI and a TPM 2.0, or write tpm = \"off\": then the disk key lies on the disk"
                ),
            ));
        }
        let key = self.recovery_key.as_ref().ok_or_else(|| {
            invalid("recovery_key", "is needed because this machine has a TPM: without it a changed boot setting would lock the data for good (or set tpm = \"off\")")
        })?;
        let key = normal_code(key.expose());
        if key
            .expose()
            .chars()
            .filter(char::is_ascii_alphanumeric)
            .count()
            < 24
        {
            return Err(invalid(
                "recovery_key",
                "must have at least 24 letters and digits",
            ));
        }
        let mut seen: Vec<char> = key
            .expose()
            .chars()
            .filter(char::is_ascii_alphanumeric)
            .collect();
        seen.sort_unstable();
        seen.dedup();
        // A key made by the installer has 24 to 40 characters out of 32; fewer than 8 different ones is a typed pattern.
        if seen.len() < 8 {
            return Err(invalid(
                "recovery_key",
                "has too few different characters to be safe: use a key made by a random generator",
            ));
        }
        Ok(Some(key))
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::secret::code;

    pub fn sample() -> String {
        format!(
            "version = 1\nlanguage = \"en\"\ndisk = \"S1\"\nconsole_password = \"{}\"\ntimezone = \"Asia/Ho_Chi_Minh\"\n\
             [network]\nhostname = \"vault\"\naddress = \"10.0.0.20/24\"\ngateway = \"10.0.0.1\"\ndns = [\"10.0.0.2\"]\n[firewall]\nclients = [\"10.0.0.0/8\"]\n",
            code(4).unwrap().expose()
        )
    }

    #[test]
    fn complete_file() {
        let f = parse(&sample()).unwrap();
        let c = f.system_config(&["eth0".into()]).unwrap();
        assert_eq!(
            (c.network.interface.as_str(), c.firewall.clients.len()),
            ("eth0", 1)
        );
        assert!(password::acceptable(&f.password_hash().unwrap()));
        // The sample asks for "auto".
        assert!(f.recovery(Some("this machine has no TPM 2.0")).is_err());
    }

    #[test]
    fn auto_without_a_usable_tpm_is_refused_with_the_cause() {
        let key = code(6).unwrap();
        let with = |extra: String| parse(&format!("{extra}{}", sample())).unwrap();
        for extra in [
            String::new(),
            format!("recovery_key = \"{}\"\n", key.expose()),
            "tpm = \"auto\"\n".to_string(),
        ] {
            for cause in [
                "this machine has no TPM 2.0",
                "this machine did not start with UEFI",
            ] {
                let e = with(extra.clone()).recovery(Some(cause)).unwrap_err();
                assert!(e.to_string().contains(cause), "{e}");
            }
        }
        assert_eq!(
            with("tpm = \"off\"\n".into())
                .recovery(Some("this machine has no TPM 2.0"))
                .unwrap(),
            None
        );
    }

    #[test]
    fn a_recovery_key_that_anybody_guesses_is_refused() {
        for text in ["A".repeat(24), "AB".repeat(12), "ABCDEFG".repeat(4)] {
            let f = parse(&format!("recovery_key = \"{text}\"\n{}", sample())).unwrap();
            assert!(f.recovery(None).is_err(), "{text}");
        }
    }

    #[test]
    fn refused_files() {
        let cards = ["eth0".to_string()];
        let change =
            |a: &str, b: &str| parse(&sample().replace(a, b)).and_then(|f| f.system_config(&cards));
        for (a, b) in [
            ("version = 1", "version = 2"),
            ("[network]", "extra = 1\n[network]"),
            ("10.0.0.20/24", "10.0.0.20"),
            ("10.0.0.1\"", "10.9.0.1\""),
            ("Asia/Ho_Chi_Minh", "../etc/passwd"),
            ("\"vault\"", "\"a b\""),
            ("[network]", "[network]\ndhcp = true"),
            ("[network]", "[network]\ninterface = \"eth7\""),
            ("disk = \"S1\"\n", ""),
        ] {
            assert!(change(a, b).is_err(), "{a} -> {b}");
        }
        assert!(
            parse(&sample())
                .unwrap()
                .system_config(&["eth0".into(), "eth1".into()])
                .is_err()
        );
        assert!(parse(&sample()).unwrap().system_config(&[]).is_err());
    }

    #[test]
    fn password_and_tpm_rules() {
        let f = |extra: &str| {
            parse(&sample().replace("[network]", &format!("{extra}\n[network]"))).unwrap()
        };
        assert!(
            f("console_password_hash = \"x\"").password_hash().is_err(),
            "both given"
        );
        assert!(f("").recovery(None).is_err(), "TPM without recovery key");
        assert!(f("tpm = \"off\"").recovery(None).unwrap().is_none());
        assert!(f("recovery_key = \"ABCD\"").recovery(None).is_err());
        assert!(
            f(&format!("recovery_key = \"{}\"", code(8).unwrap().expose()))
                .recovery(None)
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn parser_errors_do_not_show_the_password() {
        let s = sample();
        let secret = s
            .lines()
            .find(|l| l.starts_with("console_password"))
            .unwrap()
            .split('"')
            .nth(1)
            .unwrap()
            .to_owned();
        let broken = s.replace(&format!("\"{secret}\""), &format!("\"{secret}"));
        assert!(!parse(&broken).unwrap_err().to_string().contains(&secret));
    }
}
