//! Made-up settings and audit records.
use super::data::{DAY, MINUTE, PEOPLE, hash, list, tags};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use sv_types::admin::BackupSettings;
use sv_types::*;

pub fn network() -> NetworkSettings {
    NetworkSettings {
        interface: "eth0".into(),
        hostname: "vault.corp.example".into(),
        dhcp: false,
        address: Some("10.0.0.20/24".into()),
        gateway: Some("10.0.0.1".into()),
        dns: list(&["10.0.0.5", "10.0.0.6"]),
        search_domains: list(&["corp.example"]),
        ntp: list(&["10.0.0.5"]),
        vlan: None,
    }
}

pub fn settings(now: i64, microsoft: bool) -> BTreeMap<String, Value> {
    [
        (
            "saml",
            json!(SamlSettings {
                enabled: false,
                label: "Microsoft".into(),
                entity_id: "https://vault.corp.example/saml".into(),
                acs_url: "https://vault.corp.example/api/v1/auth/saml/acs".into(),
                idp_metadata_xml: "<EntityDescriptor entityID=\"https://sts.windows.net/11111111-2222-4333-8444-555555555555/\"/>"
                    .into(),
                group_attribute: "http://schemas.microsoft.com/ws/2008/06/identity/claims/role"
                    .into(),
                object_guid_claim: String::new(),
                idp_cert_expiry: vec![now + 41 * DAY],
                step_up_tolerance_seconds: 30,
            }),
        ),
        (
            "microsoft",
            json!(MicrosoftSettings {
                enabled: microsoft,
                label: "Microsoft".into(),
                tenant_id: super::auth::TENANT.into(),
                client_id: super::auth::CLIENT.into(),
                redirect_uri: "https://vault.corp.example/signin/microsoft".into(),
                fetch_keys: false,
            }),
        ),
        ("sso", json!(SsoSettings { auto_sign_in: true })),
        (
            "ldap",
            json!(LdapSettings {
                mode: LdapMode::Always,
                urls: list(&[
                    "ldaps://dc01.corp.example:636",
                    "ldaps://dc02.corp.example:636"
                ]),
                start_tls: false,
                ca_pem: String::new(),
                bind_dn: "CN=svc-vault,OU=Services,DC=corp,DC=example".into(),
                bind_password: None,
                base_dn: "DC=corp,DC=example".into(),
                user_filter: "(sAMAccountName={user})".into(),
                group_base_dn: "OU=Groups,DC=corp,DC=example".into(),
            }),
        ),
        (
            "session",
            json!(SessionSettings {
                idle_minutes: 10,
                absolute_hours: 8,
                step_up_minutes: 5
            }),
        ),
        (
            "ntp",
            json!(NtpSettings {
                servers: list(&["10.0.0.5", "10.0.0.6"])
            }),
        ),
        (
            "firewall",
            json!(FirewallSettings {
                ui_subnets: list(&["10.0.0.0/16"]),
                app_subnets: list(&["10.0.4.0/24", "10.0.7.0/24"]),
                admin_subnets: list(&["10.0.1.0/24"]),
            }),
        ),
        (
            "backup",
            json!(BackupSettings {
                enabled: true,
                hour: 1,
                minute: 0,
                keep: 7
            }),
        ),
        (
            "syslog",
            json!(SyslogSettings {
                enabled: true,
                host: "siem.corp.example".into(),
                port: 6514,
                ca_pem: String::new()
            }),
        ),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_owned(), v))
    .collect()
}

pub fn audit(now: i64) -> Vec<AuditRecord> {
    use Outcome::{Denied, Failure, Success};
    /// minutes ago, who (4 and up are machines), action, target, outcome, reason
    type Line = (
        i64,
        usize,
        &'static str,
        &'static str,
        Outcome,
        Option<&'static str>,
    );
    const LINES: &[Line] = &[
        (2, 4, "app.read", "erp/prod/connection", Success, None),
        (
            6,
            1,
            "approval.request",
            "erp/prod/sql-sa",
            Success,
            Some("Khôi phục cơ sở dữ liệu ERP sau sự cố mất điện, phiếu INC-1042"),
        ),
        (9, 1, "secret.reveal", "erp/prod/sql-sa", Denied, None),
        (14, 0, "auth.sign_in", "", Success, None),
        (
            31,
            2,
            "secret.reveal",
            "kho-du-lieu/pg-bao-cao",
            Success,
            None,
        ),
        (44, 5, "app.read", "erp/prod/sql-app", Success, None),
        (52, 3, "auth.sign_in", "", Denied, None),
        (53, 3, "auth.sign_in", "", Success, None),
        (
            61,
            6,
            "rotation.run",
            "ha-tang/ad/svc-backup",
            Failure,
            None,
        ),
        (
            95,
            2,
            "secret.reveal",
            "erp/prod/sql-app",
            Success,
            Some("Kiểm tra lỗi kết nối của dịch vụ nền"),
        ),
        (180, 0, "grant.update", "erp/test", Success, None),
        (
            240,
            0,
            "secret.update",
            "web/thanh-toan/webhook",
            Success,
            None,
        ),
        (300, 6, "backup.create", "", Success, None),
        (
            420,
            1,
            "secret.create",
            "web/thanh-toan/webhook",
            Success,
            None,
        ),
        (700, 0, "settings.change", "syslog", Success, None),
    ];
    let n = LINES.len() as u64;
    LINES
        .iter()
        .enumerate()
        .map(|(i, (ago, who, action, target, outcome, reason))| {
            let seq = 18_240 + n - i as u64;
            let (actor_kind, actor_id, shown) = match who {
                0..=3 => (
                    ActorKind::User,
                    PEOPLE[*who].0.to_owned(),
                    PEOPLE[*who].1.to_owned(),
                ),
                6 => (ActorKind::System, "system".into(), "SR Vault".into()),
                x => (
                    ActorKind::Machine,
                    format!("m-{}", x - 3),
                    format!("erp-web-0{}", x - 3),
                ),
            };
            AuditRecord {
                seq,
                time: now - ago * MINUTE,
                actor_kind,
                actor_id,
                actor_display: shown,
                method: match (actor_kind, *action) {
                    (ActorKind::Machine, _) => Some(AuthMethod::SigV4),
                    (ActorKind::User, "auth.sign_in") if *who == 3 => Some(AuthMethod::Ldap),
                    (ActorKind::User, _) => Some(AuthMethod::Saml),
                    _ => None,
                },
                source_ip: (actor_kind != ActorKind::System)
                    .then(|| format!("10.0.{}.{}", if *who > 3 { 4 } else { 1 }, 11 + who)),
                session_id: None,
                request_id: format!("r-{seq}"),
                action: (*action).into(),
                target_id: None,
                target_name: (!target.is_empty()).then(|| (*target).to_owned()),
                outcome: *outcome,
                reason: reason.map(Into::into),
                details: if *action == "secret.reveal" {
                    tags(&[("fields", "password")])
                } else {
                    BTreeMap::new()
                },
                prev_hash: hash(seq - 1),
                hash: hash(seq),
            }
        })
        .collect()
}
