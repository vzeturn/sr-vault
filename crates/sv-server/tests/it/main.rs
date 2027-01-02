//! Tests against a running server over real TLS connections. The cases are listed in docs/tests/sv-server.md.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stdout
)]
mod access_requests;
mod acme;
mod acme_ca;
mod acme_real;
mod address;
mod alarm;
mod auto_unseal;
mod aws;
mod aws_clients;
mod config_changes;
mod controls;
mod directory_check;
mod evidence;
mod evidence_gaps;
mod idp;
mod machine_identity;
mod network;
mod outside;
mod pages;
mod people;
mod pg_bench;
mod readiness;
mod readiness_repair;
mod retention;
mod reviews;
mod rights;
mod rotation;
mod rotation_again;
mod rotation_open;
mod rotation_pg;
mod rotation_rules;
mod rotation_sql;
mod rotation_ways;
mod samples;
mod second_person;
mod secret_labels;
mod secret_rules;
mod setting_up;
mod sign_in_rules;
mod signer;
mod sql_bench;
mod support;
mod table;
mod token_real;
mod use_in_code;
mod watch;
