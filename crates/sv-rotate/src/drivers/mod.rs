//! One module per kind of target. SQL Server and PostgreSQL have run against real servers.
pub mod mssql;
mod mssql_sql;
pub mod postgres;
mod postgres_sql;
pub mod postgres_tls;
pub mod tds;
