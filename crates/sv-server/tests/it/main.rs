//! Tests against a running server over real TLS connections. The cases are listed in docs/tests/sv-server.md.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stdout
)]
mod acme;
mod acme_ca;
mod acme_real;
mod address;
mod aws;
mod idp;
mod machine_identity;
mod pages;
mod people;
mod rights;
mod samples;
mod setting_up;
mod signer;
mod support;
mod table;
mod token_real;
mod use_in_code;
