//! Runs every sample for real: a test server for the vault with its own CA, one container for each language, and real
//! databases. It runs in a container itself, beside the others in a network that has no way out; see harness/README.md.
//! Everything is made up. Nothing here is shipped.
mod cases;
mod databases;
mod docker;
mod pki;
mod report;
mod server;
mod sigv4;

use cases::Case;
use databases::Databases;
use docker::{docker, exec};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use sv_samples::{Engine, Lang};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

pub type Failure = Box<dyn std::error::Error + Send + Sync>;
pub type Result<T, E = Failure> = std::result::Result<T, E>;

/// Beside the databases and containers of other jobs on the machine, not instead of them.
const BUILDS: usize = 2;
const RUNS: usize = 6;

struct Options {
    lang: Option<Lang>,
    filter: String,
    /// The folder with the programs that call the samples.
    drivers: PathBuf,
    /// The volume that all containers see.
    work: PathBuf,
}

fn options() -> Result<Options> {
    let mut o = Options {
        lang: None,
        filter: String::new(),
        drivers: "/harness".into(),
        work: "/work".into(),
    };
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        let value = args.next().ok_or(format!("{a} needs a value"))?;
        match a.as_str() {
            "--lang" => o.lang = Some(Lang::from_key(&value).ok_or("unknown language")?),
            "--filter" => o.filter = value,
            _ => return Err(format!("unknown argument {a}; known: --lang, --filter").into()),
        }
    }
    Ok(o)
}

#[tokio::main]
#[allow(clippy::print_stdout)]
async fn main() -> Result<()> {
    let o = options()?;
    docker::clean().await?;
    let done = run(&o).await;
    docker::clean().await?;
    let outcomes = done?;
    print!("{}", report::table(&outcomes));
    std::fs::write(o.work.join("results.md"), report::table(&outcomes))?;
    match outcomes.iter().all(|o| o.why.is_none()) && !outcomes.is_empty() {
        true => Ok(()),
        false => Err("not every sample passed".into()),
    }
}

pub struct Outcome {
    pub case: Arc<Case>,
    /// None: passed.
    pub why: Option<String>,
}

async fn run(o: &Options) -> Result<Vec<Outcome>> {
    // SimplySql refuses a database whose CA has no revocation list. The other languages must do without.
    let list = o.lang.is_none_or(|l| l == Lang::PowerShell);
    let pki = pki::Pki::new(&o.work.join("pki"), list)?;
    let cases: Vec<Arc<Case>> = cases::all(&pki)?
        .into_iter()
        .filter(|c| o.lang.is_none_or(|l| l == c.lang) && c.id.contains(&o.filter))
        .map(Arc::new)
        .collect();
    say(&format!("{} runs", cases.len()));
    for lang in Lang::ALL {
        let old = o.work.join(lang.key());
        if old.exists() {
            std::fs::remove_dir_all(old)?;
        }
    }
    for c in &cases {
        prepare(o, c)?;
    }
    let mut by_lang: BTreeMap<Lang, Vec<Arc<Case>>> = BTreeMap::new();
    for c in &cases {
        by_lang.entry(c.lang).or_default().push(c.clone());
    }

    let needs = |e: Engine| cases.iter().any(|c| c.engine == Some(e));
    let databases = Arc::new(Databases::default());
    let state = Arc::new(server::State::new(&cases, databases.clone()));
    server::start(&pki, state.clone()).await?;
    docker::network(&o.work).await?;

    // PostgreSQL and MySQL together, and SQL Server alone after them: it needs the most memory.
    let first: Vec<Engine> = [Engine::Postgres, Engine::MySql]
        .into_iter()
        .filter(|e| needs(*e))
        .collect();
    let (started, containers) = tokio::join!(
        start_databases(&databases, &first, &cases),
        containers(o, &by_lang)
    );
    started?;
    let ready = containers?;
    let mut outcomes = Vec::new();
    let mut now = Vec::new();
    let mut later = Vec::new();
    for c in &cases {
        if let Some(why) = ready.get(&c.lang) {
            outcomes.push(Outcome {
                case: c.clone(),
                why: Some(why.clone()),
            });
        } else if c.engine == Some(Engine::SqlServer) {
            later.push(c.clone());
        } else {
            now.push(c.clone());
        }
    }
    outcomes.extend(run_all(now, &state).await?);
    if !later.is_empty() {
        for e in first {
            databases.stop(e).await?;
        }
        start_databases(&databases, &[Engine::SqlServer], &cases).await?;
        outcomes.extend(run_all(later, &state).await?);
    }
    let strangers = state.requests_to_strangers();
    if strangers > 0 {
        return Err(
            format!("{strangers} requests reached a server that must not be trusted").into(),
        );
    }
    outcomes.sort_by(|a, b| (a.case.lang, &a.case.id).cmp(&(b.case.lang, &b.case.id)));
    Ok(outcomes)
}

async fn start_databases(d: &Databases, engines: &[Engine], cases: &[Arc<Case>]) -> Result<()> {
    for &e in engines {
        d.start(e).await?;
    }
    for &e in engines {
        d.ready(e).await?;
        d.accounts(e, cases).await?;
        say(&format!("{} is ready", e.key()));
    }
    Ok(())
}

/// Writes the sample as it is, and the program that calls it.
fn prepare(o: &Options, c: &Case) -> Result<()> {
    let dir = o.work.join(c.lang.key()).join(&c.id);
    std::fs::create_dir_all(&dir)?;
    std::fs::write(dir.join(&c.sample.file), &c.sample.code)?;
    let (folder, end, name) = match c.lang {
        Lang::CSharp | Lang::CSharpFramework => ("csharp", "cs", "Main"),
        Lang::Java => ("java", "java", "Main"),
        Lang::Python => ("python", "py", "main"),
        Lang::Node => ("node", "ts", "main"),
        Lang::Go => ("go", "go", "main"),
        Lang::Php => ("php", "php", "main"),
        Lang::Rust => ("rust", "rs", "main"),
        Lang::PowerShell => ("powershell", "ps1", "main"),
        Lang::Bash => ("bash", "sh", "main"),
    };
    let file = o.drivers.join(folder).join(format!("driver.{end}"));
    let text = std::fs::read_to_string(&file).map_err(|e| format!("{}: {e}", file.display()))?;
    std::fs::write(dir.join(format!("{name}.{end}")), driver(&text, &c.words()))?;
    Ok(())
}

/// One driver serves all secrets of a language. A line "@db,mysql|postgres text" stays only for a case that has the
/// word "db" and one of the other two; a line without "@" stays always.
fn driver(text: &str, words: &[&str]) -> String {
    let keep = |line: &str| {
        let Some(rest) = line.strip_prefix('@') else {
            return Some(format!("{line}\n"));
        };
        let (when, rest) = rest.split_once(' ').unwrap_or((rest, ""));
        let all = when
            .split(',')
            .all(|w| w.split('|').any(|w| words.contains(&w)));
        all.then(|| format!("{rest}\n"))
    };
    text.lines().filter_map(keep).collect()
}

/// Builds the image of each language, starts it and builds the programs. Gives back what did not build.
async fn containers(
    o: &Options,
    by_lang: &BTreeMap<Lang, Vec<Arc<Case>>>,
) -> Result<BTreeMap<Lang, String>> {
    let places = Arc::new(Semaphore::new(BUILDS));
    let mut jobs = JoinSet::new();
    for &lang in by_lang.keys() {
        let (places, drivers) = (places.clone(), o.drivers.clone());
        jobs.spawn(async move {
            let _place = places.acquire_owned().await?;
            Ok::<_, Failure>((lang, container(lang, &drivers).await?))
        });
    }
    let mut broken = BTreeMap::new();
    while let Some(done) = jobs.join_next().await {
        let (lang, why) = done??;
        say(&format!(
            "{} is {}",
            lang.key(),
            if why.is_some() { "NOT built" } else { "built" }
        ));
        if let Some(why) = why {
            say(&why);
            broken.insert(lang, why);
        }
    }
    Ok(broken)
}

async fn container(lang: Lang, drivers: &Path) -> Result<Option<String>> {
    let (key, name) = (lang.key(), docker::name(lang.key()));
    let image = format!("sv-samples-{key}");
    let folder = drivers.join(key);
    let long = Duration::from_secs(1800);
    let built = docker(
        &[
            "build",
            "--quiet",
            "--tag",
            &image,
            &folder.to_string_lossy(),
        ],
        None,
        long,
    )
    .await?;
    if built.code != 0 {
        return Ok(Some(format!("image: {}", built.last_lines())));
    }
    let work = format!("{}:/work", docker::volume());
    docker(
        &[
            "run",
            "--detach",
            "--name",
            &name,
            "--network",
            docker::NETWORK,
            "--volume",
            &work,
            "--memory",
            "4g",
            "--init",
            "--entrypoint",
            "sleep",
            &image,
            "infinity",
        ],
        None,
        long,
    )
    .await?
    .good()?;
    let trust = "cp /work/pki/ca.pem /usr/local/share/ca-certificates/made-up.crt && update-ca-certificates";
    exec(&name, "/", &[], &["sh", "-c", trust], long)
        .await?
        .good()?;
    let dir = format!("/work/{key}");
    let has = exec(&name, "/", &[], &["test", "-x", "/harness/build"], long).await?;
    if has.code != 0 {
        return Ok(None);
    }
    let built = exec(&name, &dir, &[], &["/harness/build"], long).await?;
    Ok((built.code != 0).then(|| format!("build: {}", built.last_lines())))
}

async fn run_all(cases: Vec<Arc<Case>>, state: &Arc<server::State>) -> Result<Vec<Outcome>> {
    let places = Arc::new(Semaphore::new(RUNS));
    let mut jobs = JoinSet::new();
    for case in cases {
        let (places, state) = (places.clone(), state.clone());
        jobs.spawn(async move {
            let _place = places.acquire_owned().await?;
            let env: Vec<_> = case
                .env()
                .into_iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect();
            let (key, name) = (case.lang.key(), docker::name(case.lang.key()));
            let dir = format!("/work/{key}/{}", case.id);
            let found = exec(
                &name,
                &dir,
                &env,
                &["/harness/case"],
                Duration::from_secs(180),
            )
            .await?;
            let why = case.judge(&found, state.reads(&case));
            Ok::<_, Failure>(Outcome { case, why })
        });
    }
    let mut out = Vec::new();
    while let Some(done) = jobs.join_next().await {
        let done = done??;
        if let Some(why) = &done.why {
            say(&format!(
                "FAILED {} {}: {why}",
                done.case.lang.key(),
                done.case.id
            ));
        }
        out.push(done);
    }
    Ok(out)
}

#[allow(clippy::print_stderr)]
pub fn say(text: &str) {
    eprintln!("{text}");
}
