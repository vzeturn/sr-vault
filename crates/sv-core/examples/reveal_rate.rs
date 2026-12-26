//! Measures reveals and writes of new values, each with a durable audit record: `cargo run --release --example reveal_rate -- DIR`.
//! DIR must be on the disk that is to be measured (a new vault file is made there and removed).
#![allow(clippy::print_stdout, clippy::unwrap_used)]
use std::{
    collections::BTreeMap,
    sync::{
        Barrier,
        atomic::{AtomicUsize, Ordering},
    },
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
    let vault = Vault::open(&file, Options::default()).unwrap();
    let sys = Context::system("bench");
    let shares = vault.init(&sys, ShareOptions::default()).unwrap();
    for s in &shares[..3] {
        vault.confirm_share(&sys, s.expose(), None).unwrap();
    }
    let ids = fill(&vault, &sys);
    println!("rounds {ROUNDS} per row, {} secrets", ids.len());
    table("reveals/s", |callers| {
        let each = match callers {
            1 => 100,
            n => 2000 / n + 10,
        };
        round(callers, each, |c, n| {
            let id = &ids[(c * 31 + n) % ids.len()];
            vault.reveal(&ann(), id, &ask()).unwrap();
        })
    });
    // Evenly over all secrets, because one keeps at most 100 versions of a day.
    let next = AtomicUsize::new(0);
    table("writes/s", |callers| {
        let each = match callers {
            1 => 20,
            16 => 10,
            64 => 10,
            _ => 4,
        };
        round(callers, each, |_, _| {
            let id = &ids[next.fetch_add(1, Ordering::Relaxed) % ids.len()];
            let value = uuid::Uuid::new_v4().to_string();
            let new = NewVersion {
                values: SecretValues::new(BTreeMap::from([("password".to_owned(), value)])),
                ..NewVersion::default()
            };
            vault.put_version(&sys, id, new, None).unwrap();
        })
    });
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
    let counted = vault.audit_counts(&sys, 0).unwrap();
    // One call looks at 200,000 records and says so.
    assert_eq!(counted.complete, check.checked < 200_000);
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

fn ann() -> Context {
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

type Round = (f64, Vec<Duration>);

/// One row for 1, 16, 64 and 256 callers at once.
fn table(what: &str, one: impl Fn(usize) -> Round) {
    println!("callers | {what} median (slowest round) | latency median | p95 | p99");
    for callers in [1usize, 16, 64, 256] {
        let mut rates = Vec::new();
        let mut times = Vec::new();
        for _ in 0..ROUNDS {
            let (rate, mut t) = one(callers);
            rates.push(rate);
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
}

/// Operations per second and the time of each.
fn round(callers: usize, each: usize, work: impl Fn(usize, usize) + Sync) -> Round {
    let gate = Barrier::new(callers + 1);
    std::thread::scope(|s| {
        let (gate, work) = (&gate, &work);
        let one = |c: usize| {
            s.spawn(move || {
                gate.wait();
                let timed = |n: usize| {
                    let start = Instant::now();
                    work(c, n);
                    start.elapsed()
                };
                (0..each).map(timed).collect::<Vec<_>>()
            })
        };
        let threads: Vec<_> = (0..callers).map(one).collect();
        gate.wait();
        let start = Instant::now();
        let times = threads.into_iter().flat_map(|t| t.join().unwrap());
        let times: Vec<Duration> = times.collect();
        (
            (callers * each) as f64 / start.elapsed().as_secs_f64(),
            times,
        )
    })
}
