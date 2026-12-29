//! Tests against a running server over real TLS connections. The cases are listed in docs/tests/sv-server.md.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stdout
)]
mod admin;
mod appliance;
mod attacks;
mod auth;
mod aws;
mod aws_sdk;
mod backup;
mod brand;
mod browser;
mod confirm;
mod connections;
mod entra;
mod first_owner;
mod flood;
mod foundation;
mod guards;
mod idp;
mod lost;
mod lost_auth;
mod microsoft;
mod microsoft_people;
mod microsoft_sign_in;
mod outbound;
mod outside;
mod owner_attacks;
mod owners;
mod people;
mod recovery;
mod refusals;
mod restored;
mod rights;
mod samples;
mod secrets;
mod setting_up;
mod setting_up_attacks;
mod settings;
mod support;
mod syslog;
mod table;
mod tls;
mod ways_back;
mod withdrawals;
