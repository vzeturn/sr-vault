//! The genuine libraries and tools of AWS against this server (docs/tests/sv-server.md, AP5 to AP8). Each runs in a
//! container of its own; the server is the one of these tests, with its own CA and made-up data. Run by hand:
//! `cargo test -p sv-server --test it aws_clients -- --ignored --nocapture`, see docs/manual/aws-clients.md.
mod agent;
mod bench;
mod dotnet;
mod go;
mod java;
mod jdbc;
mod kubernetes;
mod node;
mod python;
mod rust;
mod scripting;
mod terraform;

use bench::Bench;

/// What every SDK has to pass.
const LIFECYCLE: &[&str] = &[
    "create",
    "get",
    "put",
    "version_stage",
    "describe",
    "list_pages_filter",
    "update_stage",
    "tags",
    "delete_window",
    "restore",
    "batch_get",
    "access_denied",
    "not_found",
    "throttle_retry",
];
/// What every caching library has to pass.
const CACHE: &[&str] = &["cache_hit", "cache_refresh"];
