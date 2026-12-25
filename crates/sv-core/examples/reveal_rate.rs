//! Measures reveals with a durable audit record for each: `cargo run --release --example reveal_rate -- DIR`.
//! DIR must be on the disk that is to be measured (a new vault file is made there and removed).
#![allow(clippy::print_stdout, clippy::unwrap_used)]
use std::{
    collections::BTreeMap,
    sync::{Arc, Barrier},
    time::{Duration, Instant},
};
use sv_core::*;
use sv_types::*;

const ROUNDS: usize = 30;

fn percentile(sorted: &[Duration], p: usize) -> Duration {
    sorted[(sorted.len() * p / 100).min(sorted.len() - 1)]
}

fn main() {
    let dir = std::env::args().nth(1).unwrap_or_else(|| ".".into());
    let file = std::path::Path::new(&dir).join(format!("bench-{}.db", std::process::id()));
    let vault = Arc::new(Vault::open(&file, Options::default()).unwrap());
    let sys = Context::system("bench");
    vault.init(&sys, ShareOptions::default()).unwrap();
    let ids = Arc::new(fill(&vault, &sys));
    println!("rounds {ROUNDS} per row, {} secrets", ids.len());
    println!("callers | reveals/s median (slowest round) | latency median | p95 | p99");
    for callers in [1usize, 16, 64, 256] {
        let each = if callers == 1 {
            100
        } else {
            2000 / callers + 10
        };
        let mut rates = Vec::new();
        let mut times = Vec::new();
        for _ in 0..ROUNDS {
            let (took, mut t) = round(&vault, &ids, callers, each);
            rates.push((callers * each) as f64 / took.as_secs_f64());
            times.append(&mut t);
        }
        rates.sort_by(f64::total_cmp);
        times.sort();
        println!(
            "{callers:>7} | {:.0} ({:.0}) | {:.2?} | {:.2?} | {:.2?}",
            rates[ROUNDS / 2],
            rates[0],
            percentile(&times, 50),
            percentile(&times, 95),
            percentile(&times, 99),
        );
    }
    let start = Instant::now();
    let check = vault.audit_verify(&sys, None).unwrap();
    println!(
        "audit chain ok: {}, {} records checked in {:.2?}",
        check.ok,
        check.checked,
        start.elapsed()
    );
    println!(
        "file: {} MiB",
        std::fs::metadata(&file).unwrap().len() >> 20
    );
    drop(vault);
    std::fs::remove_file(&file).unwrap();
}

/// 1,000 secrets with run-time values; "ann" may read them all.
fn fill(vault: &Vault, sys: &Context) -> Vec<String> {
    let grant = Grant {
        id: String::new(),
        subject_kind: SubjectKind::User,
        subject: "ann".into(),
        subject_display: "Ann".into(),
        folder: "/".into(),
        capabilities: vec![Capability::List, Capability::Reveal],
        system_role: None,
        expires_at: None,
    };
    vault.put_grant(sys, grant).unwrap();
    (0..1000)
        .map(|n| {
            let value = uuid::Uuid::new_v4().to_string();
            let input = SecretInput {
                name: format!("app/{}/{n}", n % 20),
                kind: SecretKind::Login,
                sensitivity: Sensitivity::Normal,
                description: String::new(),
                tags: BTreeMap::new(),
                expires_at: None,
                require_reason: false,
                require_approval: false,
                values: Some(BTreeMap::from([("password".to_owned(), value)])),
            };
            vault.create_secret(sys, input, None).unwrap().meta.id
        })
        .collect()
}

fn round(
    vault: &Arc<Vault>,
    ids: &Arc<Vec<String>>,
    callers: usize,
    each: usize,
) -> (Duration, Vec<Duration>) {
    let gate = Arc::new(Barrier::new(callers + 1));
    let threads: Vec<_> = (0..callers)
        .map(|c| {
            let (vault, ids, gate) = (vault.clone(), ids.clone(), gate.clone());
            std::thread::spawn(move || {
                let ctx = Context {
                    actor: Actor::user("ann", "Ann", AuthMethod::Ldap),
                    source_ip: Some("10.0.0.9".into()),
                    session_id: Some("s-1".into()),
                    request_id: "bench".into(),
                };
                let ask = RevealRequest {
                    fields: Vec::new(),
                    reason: None,
                    version: None,
                };
                gate.wait();
                (0..each)
                    .map(|n| {
                        let start = Instant::now();
                        let id = &ids[(c * 31 + n) % ids.len()];
                        vault.reveal(&ctx, id, &ask).unwrap();
                        start.elapsed()
                    })
                    .collect::<Vec<_>>()
            })
        })
        .collect();
    gate.wait();
    let start = Instant::now();
    let times = threads
        .into_iter()
        .flat_map(|t| t.join().unwrap())
        .collect();
    (start.elapsed(), times)
}
