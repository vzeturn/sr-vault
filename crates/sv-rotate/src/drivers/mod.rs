//! One module per kind of target. SQL Server, PostgreSQL, MySQL, MariaDB, Active Directory (Samba, not Windows)
//! and Linux accounts over SSH have run against real servers.
pub mod ad;
mod ad_conn;
mod ad_rules;
pub mod linux;
mod linux_rules;
pub(crate) mod linux_ssh;
pub mod mssql;
mod mssql_sql;
pub mod mysql;
mod mysql_sql;
mod mysql_wire;
pub mod postgres;
mod postgres_sql;
pub mod postgres_tls;
pub mod tds;
