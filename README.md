# SR Vault
An on-prem secrets vault for IT and development teams and their applications: one ISO, one VM, no internet needed. Written in Rust.

> **Status:** see [Releases](https://github.com/vzeturn/sr-vault/releases). A pre-release (`-rc`) is for trying out only; do not store real secrets in it. The notes of each release name the parts that are switched off and what was not tried.

Planned for version 1:
- Credentials, service accounts, connection strings, API keys, certificates
- Sign-in with SAML 2.0 (Microsoft Entra ID), LDAPS with TOTP as the fallback, and local emergency accounts
- REST API and an endpoint compatible with AWS Secrets Manager
- Password rotation: SQL Server first, then PostgreSQL, MySQL, Active Directory, Linux, webhooks
- Tamper-evident audit log designed after NIST SP 800-53 and SP 800-92 (no certification is claimed)
- Static IP at install time and at any time later

Installation: [docs/manual/install.md](docs/manual/install.md) (English, Tiếng Việt). Checks and releases: [docs/ci.md](docs/ci.md).

Design: [docs/SPEC.md](docs/SPEC.md). Security reports: [SECURITY.md](SECURITY.md). Licence: [Apache-2.0](LICENSE); trademarks are excluded, see [NOTICE](NOTICE).
