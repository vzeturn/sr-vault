//! Measures how the vault behaves with many secrets: `cargo run --release --example many_secrets -- DIR 1000 10000`.
//! DIR must be on the disk that is to be measured (a new vault file is made there and removed).
#![allow(clippy::print_stdout, clippy::unwrap_used)]
use std::{
    collections::BTreeMap,
    hint::black_box,
    path::Path,
    time::{Duration, Instant},
};
use sv_core::*;
use sv_types::*;

const READS: usize = 2_000;
const LISTS: usize = 200;

fn main() {
    let mut args = std::env::args().skip(1);
    let dir = args.next().unwrap_or_else(|| ".".into());
    let sizes: Vec<usize> = args.map(|a| a.parse().unwrap()).collect();
    println!("secrets | what | median | p95 | p99 | longest");
    for n in sizes {
        let file = Path::new(&dir).join(format!("many-{}-{n}.db", std::process::id()));
        measure(&file, n);
        std::fs::remove_file(&file).unwrap();
    }
}

fn measure(file: &Path, n: usize) {
    let vault = Vault::open(file, Options::default()).unwrap();
    let sys = Context::system("bench");
    let shares = vault.init(&sys, ShareOptions::default()).unwrap();
    for s in &shares[..3] {
        vault.confirm_share(&sys, s.expose(), None).unwrap();
    }
    vault.put_grant(&sys, everything()).unwrap();
    row(
        n,
        "create",
        times(n, |i| {
            vault.create_secret(&sys, secret(i), None).unwrap();
        }),
    );
    let person = person();
    row(
        n,
        "read a value by name",
        times(READS, |i| {
            let name = SecretRef::Name(name(i * 7919 % n));
            let found = vault.get_secret(&person, &name).unwrap();
            vault.reveal(&person, &found.meta.id, &ask()).unwrap();
        }),
    );
    let list = |what: &str, q: Option<&str>| {
        let filter = SecretFilter {
            q: q.map(str::to_owned),
            ..SecretFilter::default()
        };
        row(
            n,
            what,
            times(LISTS, |_| {
                black_box(vault.list_secrets(&person, &filter, None, 100).unwrap());
            }),
        );
    };
    list("first 100 of the list", None);
    list("search, many hits", Some("app/7/"));
    list("search, no hit", Some("not-there"));
    let whole = times(1, |_| {
        let mut copy = Vec::new();
        vault.backup(&sys, &mut copy).unwrap();
        println!("{n} | size of a backup: {} KiB", copy.len() >> 10);
    });
    row(n, "backup", whole);
    drop(vault);
    println!(
        "{n} | size of the file: {} KiB",
        std::fs::metadata(file).unwrap().len() >> 10
    );
    let mut again = None;
    row(
        n,
        "open the file and unseal",
        times(1, |_| {
            let vault = Vault::open(file, Options::default()).unwrap();
            for s in &shares[..3] {
                vault.unseal_share(&sys, s.expose()).unwrap();
            }
            again = Some(vault);
        }),
    );
    let all = SecretFilter::default();
    let first = again.unwrap().list_secrets(&person, &all, None, 1).unwrap();
    assert_eq!(first.items.len(), 1);
}

fn times(n: usize, mut work: impl FnMut(usize)) -> Vec<Duration> {
    let one = |i| {
        let start = Instant::now();
        work(i);
        start.elapsed()
    };
    let mut all: Vec<Duration> = (0..n).map(one).collect();
    all.sort();
    all
}

fn row(n: usize, what: &str, t: Vec<Duration>) {
    let at = |p: usize| t[(t.len() * p / 100).min(t.len() - 1)];
    println!(
        "{n} | {what} | {:.2?} | {:.2?} | {:.2?} | {:.2?}",
        at(50),
        at(95),
        at(99),
        at(100)
    );
}

fn name(i: usize) -> String {
    format!("app/{}/{i}", i % 20)
}

fn secret(i: usize) -> SecretInput {
    let value = uuid::Uuid::new_v4().to_string();
    SecretInput {
        name: name(i),
        kind: SecretKind::Login,
        sensitivity: Sensitivity::Normal,
        description: "made up for the measurement".into(),
        tags: BTreeMap::from([("team".to_owned(), format!("t{}", i % 50))]),
        expires_at: None,
        require_reason: false,
        require_approval: false,
        values: Some(BTreeMap::from([("password".to_owned(), value)])),
    }
}

fn everything() -> Grant {
    Grant {
        id: String::new(),
        subject_kind: SubjectKind::User,
        subject: "ann".into(),
        subject_display: "Ann".into(),
        folder: "/".into(),
        capabilities: vec![Capability::List, Capability::Reveal],
        system_role: None,
        expires_at: None,
    }
}

fn person() -> Context {
    Context {
        actor: Actor::user("ann", "Ann", AuthMethod::Ldap),
        source_ip: Some("10.0.0.9".into()),
        session_id: Some("s-1".into()),
        request_id: "bench".into(),
    }
}

fn ask() -> RevealRequest {
    RevealRequest {
        fields: Vec::new(),
        reason: None,
        version: None,
    }
}
