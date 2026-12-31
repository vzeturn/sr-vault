//! One module per kind of target. Only SQL Server has run against a real server.
pub mod mssql;
mod mssql_sql;
pub mod tds;
