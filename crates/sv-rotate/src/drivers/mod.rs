//! One module per kind of target. SQL Server, PostgreSQL and Active Directory (Samba, not Windows)
//! have run against real servers.
pub mod ad;
mod ad_conn;
mod ad_rules;
pub mod mssql;
mod mssql_sql;
pub mod postgres;
mod postgres_sql;
pub mod postgres_tls;
pub mod tds;
