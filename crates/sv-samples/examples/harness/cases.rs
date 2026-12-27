//! Every run: which sample, which made-up secret, and what must come out.
use crate::docker::Output;
use crate::pki::Pki;
use crate::{Result, databases, server};
use aws_lc_rs::rand;
use std::collections::BTreeMap;
use sv_samples::{Engine, Impossible, Lang, Note, Request, Sample, SecretKind, Way, sample};

pub type Values = BTreeMap<String, String>;

/// A run that must fail, because the application may not trust or may not read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trap {
    /// The machine has no right to read this secret.
    Denied,
    /// The certificate of the vault is from a CA that nobody trusts.
    Stranger,
    /// The certificate of the vault is for another name.
    WrongName,
    /// The certificate of the database is for another name.
    DatabaseName,
}

pub struct Case {
    pub id: String,
    pub lang: Lang,
    pub way: Way,
    pub rotating: bool,
    /// The column in the table.
    pub what: &'static str,
    pub engine: Option<Engine>,
    pub sample: Sample,
    pub driver: &'static str,
    /// It signs in to a system itself, so it notices a refusal; the others are asked for a fresh value.
    pub signs_in: bool,
    pub name: String,
    /// Before and after the rotation.
    pub values: [Values; 2],
    pub trap: Option<Trap>,
    /// The database account, its first two passwords and one that the vault does not learn.
    pub account: String,
    pub passwords: [String; 3],
    expected: Vec<Vec<String>>,
    reads: usize,
}

pub fn random() -> Result<String> {
    let mut b = [0u8; 12];
    rand::fill(&mut b).map_err(|_| "no random bytes")?;
    Ok(b.iter().map(|b| format!("{b:02x}")).collect())
}

/// Letters that break a careless connection string, command line or JSON text.
const NASTY: &str = r#"Aa1 '"\;{}$(x)%41&#=@/:?+|<>^!~,.*[]é"#;
const NASTY_NAME: &str =
    "it's \"$HOME\" \\back %41 {x} $(id) `id` \u{2019}\u{201a} ?a=b&c#d;+@=~ \u{ea}";

struct Kind {
    what: &'static str,
    driver: &'static str,
    kind: SecretKind,
    engine: Option<Engine>,
    trap: Option<Trap>,
}

fn kinds(lang: Lang, way: Way, rotating: bool) -> Vec<Kind> {
    let mut out = Vec::new();
    let mut add = |what, driver, kind, engine, trap| {
        out.push(Kind {
            what,
            driver,
            kind,
            engine,
            trap,
        })
    };
    use SecretKind::*;
    add(
        "SQL Server account",
        "db",
        Login,
        Some(Engine::SqlServer),
        None,
    );
    add(
        "PostgreSQL account",
        "db",
        Login,
        Some(Engine::Postgres),
        None,
    );
    add("MySQL account", "db", Login, Some(Engine::MySql), None);
    add(
        "SQL Server string",
        "db",
        ConnectionString,
        Some(Engine::SqlServer),
        None,
    );
    add(
        "PostgreSQL string",
        "db",
        ConnectionString,
        Some(Engine::Postgres),
        None,
    );
    add(
        "MySQL string",
        "db",
        ConnectionString,
        Some(Engine::MySql),
        None,
    );
    add("API key", "api", ApiKey, None, None);
    add("Certificate", "cert", Certificate, None, None);
    add("SSH key", "ssh", SshKey, None, None);
    add("Fields", "fields", Login, None, None);
    add("Note", "fields", Note, None, None);
    add("Hostile names", "fields", KeyValue, None, None);
    if rotating {
        return out;
    }
    if way == Way::Aws {
        add("Plain text", "fields", KeyValue, None, None);
    }
    add(
        "No right: refused",
        "fields",
        Login,
        None,
        Some(Trap::Denied),
    );
    add(
        "Unknown CA: refused",
        "fields",
        Login,
        None,
        Some(Trap::Stranger),
    );
    add(
        "Other host name: refused",
        "fields",
        Login,
        None,
        Some(Trap::WrongName),
    );
    if way == Way::Rest {
        let trap = Some(Trap::DatabaseName);
        add(
            "SQL Server with other name: refused",
            "db",
            Login,
            Some(Engine::SqlServer),
            trap,
        );
        add(
            "PostgreSQL with other name: refused",
            "db",
            Login,
            Some(Engine::Postgres),
            trap,
        );
        add(
            "MySQL with other name: refused",
            "db",
            Login,
            Some(Engine::MySql),
            trap,
        );
    }
    let _ = lang;
    out
}

pub fn all(pki: &Pki) -> Result<Vec<Case>> {
    let mut out = Vec::new();
    for &lang in Lang::ALL {
        for &way in Way::ALL {
            for rotating in [false, true] {
                for kind in kinds(lang, way, rotating) {
                    out.extend(case(pki, lang, way, rotating, kind, out.len())?);
                }
            }
        }
    }
    Ok(out)
}

fn map(pairs: &[(&str, &str)]) -> Values {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect()
}

fn case(
    pki: &Pki,
    lang: Lang,
    way: Way,
    rotating: bool,
    k: Kind,
    no: usize,
) -> Result<Option<Case>> {
    let slug: String = k
        .what
        .chars()
        .filter_map(|c| match c {
            ' ' => Some('-'),
            ':' => None,
            c => Some(c.to_ascii_lowercase()),
        })
        .collect();
    let id = format!(
        "{}-{slug}-{}",
        way.key(),
        if rotating { "rotating" } else { "once" }
    );
    let account = format!("app_{no}");
    let string = k.kind == SecretKind::ConnectionString;
    let password = || -> Result<String> {
        Ok(match string {
            true => format!("Aa1-{}", random()?),
            false => format!("{NASTY}{}", random()?),
        })
    };
    let passwords = [password()?, password()?, password()?];
    let mut name = format!("demo/{}/{id}", lang.key());
    let nasty_field = NASTY_NAME;
    let value = |i: usize| -> Values {
        match (k.kind, k.engine) {
            (SecretKind::ConnectionString, Some(e)) => {
                let text = databases::string(lang, e, &account, &passwords[i]);
                map(&[("connection_string", &text)])
            }
            (SecretKind::ApiKey, _) => map(&[(
                "api_key",
                &format!("made-up-{}", &passwords[i][NASTY.len()..]),
            )]),
            (SecretKind::Certificate, _) => {
                let c = &pki.clients[i];
                map(&[("certificate", &c.certificate), ("private_key", &c.key)])
            }
            (SecretKind::SshKey, _) => map(&[
                ("username", "deploy"),
                ("private_key", &pki.ssh[i].private_key),
            ]),
            (SecretKind::Note, _) => map(&[("text", &passwords[i])]),
            (SecretKind::KeyValue, _) if k.what == "Plain text" => {
                map(&[("SecretString", &passwords[i])])
            }
            (SecretKind::KeyValue, _) => map(&[(nasty_field, &passwords[i]), ("other", "x")]),
            _ => map(&[("username", &account), ("password", &passwords[i])]),
        }
    };
    let values = [value(0), value(1)];
    if k.what == "Hostile names" {
        name = format!("demo/{NASTY_NAME}/{}/{id}", lang.key());
    }
    let port = server::PORT;
    let origin = match k.trap {
        Some(Trap::Stranger) => format!("https://stranger.test:{port}"),
        Some(Trap::WrongName) => format!("https://wrongname.test:{port}"),
        _ => format!("https://vault.test:{port}"),
    };
    let fields: Vec<&str> = match k.kind {
        SecretKind::KeyValue => values[0]
            .keys()
            .map(String::as_str)
            .filter(|f| *f != "other")
            .collect(),
        _ => values[0].keys().map(String::as_str).collect(),
    };
    let made = sample(&Request {
        lang,
        way,
        kind: k.kind,
        engine: k.engine,
        origin: &origin,
        name: &name,
        fields: &fields,
        rotating,
    });
    let sample = match made {
        Err(Impossible::ConnectionStringIsArgument) => return Ok(None),
        other => other?,
    };

    // What each call must show: the values of the version, or "refused".
    let shown = |i: usize| -> Vec<String> {
        let mut lines: Vec<String> = match k.driver {
            "db" => vec![account.clone()],
            "api" => vec![format!("hello {}", i + 1)],
            "ssh" => vec![pki.ssh[i].public.clone()],
            "cert" => vec![format!("demo-client-{}", i + 1)],
            _ => fields
                .iter()
                .map(|f| format!("{f}\t{}", values[i][*f]))
                .collect(),
        };
        lines.sort();
        lines
    };
    let signs_in = matches!(k.driver, "db" | "api") || (k.driver == "cert" && lang == Lang::Bash);
    let refused = vec!["refused".to_owned()];
    let (expected, reads) = match (k.trap, rotating, signs_in) {
        // It asks the vault and gets a refusal, or goes no further than the database.
        (Some(Trap::Denied | Trap::DatabaseName), ..) => (vec![], 1),
        (Some(Trap::Stranger | Trap::WrongName), ..) => (vec![], 0),
        (None, false, _) => (vec![shown(0)], 1),
        // Before, kept, after a rotation, and with a password that the vault does not know: one more read, not more.
        (None, true, true) => (vec![shown(0), shown(0), shown(1), refused], 3),
        // Before, kept, still kept after a rotation, fresh.
        (None, true, false) => (vec![shown(0), shown(0), shown(0), shown(1)], 2),
    };
    Ok(Some(Case {
        id,
        lang,
        way,
        rotating,
        what: k.what,
        engine: k.engine,
        sample,
        driver: k.driver,
        signs_in,
        name,
        values,
        trap: k.trap,
        account,
        passwords,
        expected,
        reads,
    }))
}

impl Case {
    /// The words that choose the lines of the driver.
    pub fn words(&self) -> [&'static str; 4] {
        let turns = if self.rotating { "rot" } else { "once" };
        let how = if self.signs_in { "signs" } else { "value" };
        [self.driver, turns, how, self.engine.map_or("", Engine::key)]
    }

    /// One word for the addresses of the test server.
    pub fn key(&self) -> String {
        format!("{}-{}", self.lang.key(), self.id)
    }

    /// Everything that the application gets from outside.
    pub fn env(&self) -> Vec<(&'static str, String)> {
        let ca = "/work/pki/ca.pem".to_owned();
        let at = format!("https://vault.test:{}", server::PORT);
        let tell = |what: &str| {
            format!(
                "curl --fail --silent --show-error --cacert {ca} --request POST {at}/control/{what}/{}",
                self.key()
            )
        };
        let system = if self.driver == "cert" { "cert" } else { "api" };
        let mut env = vec![
            ("CASE", self.id.clone()),
            ("ROTATE", tell("rotate")),
            ("BREAK", tell("break")),
        ];
        let elsewhere = match self.trap {
            Some(Trap::DatabaseName) => "elsewhere-",
            _ => "",
        };
        if let Some(e) = self.engine {
            env.push(("SQL", databases::facts(e).1.to_owned()));
        }
        // What the notes do not name is not there: a sample that needs it fails.
        for note in &self.sample.notes {
            match (note, self.engine) {
                (Note::MachineKeys, _) => env.extend([
                    ("SRV_ROLE_ID", server::ROLE_ID.to_owned()),
                    ("SRV_SECRET_ID", server::SECRET_ID.to_owned()),
                ]),
                (Note::AwsKeys, _) => env.extend([
                    ("AWS_ACCESS_KEY_ID", server::KEY_ID.to_owned()),
                    ("AWS_SECRET_ACCESS_KEY", server::KEY.to_owned()),
                ]),
                (Note::TrustFile, _) => env.push(("SRV_CA_FILE", ca.clone())),
                (Note::TrustNode, _) => env.push(("NODE_EXTRA_CA_CERTS", ca.clone())),
                (Note::DatabaseTrustPostgres, _) => env.push(("PGSSLROOTCERT", ca.clone())),
                (Note::DatabaseTrustFile, _) => env.push(("DB_CA_FILE", ca.clone())),
                (Note::ApiAddress, _) => {
                    env.push(("API_URL", format!("{at}/demo/{system}/{}", self.key())));
                }
                (Note::DatabaseAddress, Some(e)) => env.extend([
                    ("DB_HOST", format!("{elsewhere}{}", databases::facts(e).0)),
                    ("DB_NAME", "demo".to_owned()),
                ]),
                _ => {}
            }
        }
        env
    }

    /// None: exactly what must come out came out, and the vault was asked exactly as often as it must be.
    pub fn judge(&self, found: &Output, reads: usize) -> Option<String> {
        let mut blocks: Vec<Vec<String>> = Vec::new();
        for line in found.out.lines() {
            match (line, blocks.last_mut()) {
                ("==", _) => blocks.push(Vec::new()),
                (_, Some(b)) => b.push(line.to_owned()),
                (_, None) => return Some(self.hide(&format!("unexpected output: {line}"))),
            }
        }
        for b in &mut blocks {
            b.sort();
            if self.driver == "cert" {
                // Each language writes the name of the owner in its own way.
                for line in b.iter_mut().filter(|l| l.contains("CN=")) {
                    *line = line
                        .rsplit("CN=")
                        .next()
                        .unwrap_or_default()
                        .trim()
                        .to_owned();
                }
            }
        }
        let must_fail = self.expected.is_empty();
        let good = blocks == self.expected && (found.code == 0) != must_fail && found.code != 124;
        if good && reads == self.reads {
            return None;
        }
        let blocks: Vec<_> = blocks.iter().map(|b| b.join(" / ")).collect();
        Some(self.hide(&format!(
            "exit {}, {reads} reads instead of {}, shown: {blocks:?}\n{}",
            found.code,
            self.reads,
            Output { code: 0, out: String::new(), err: found.err.clone() }.last_lines()
        )))
    }

    /// Made up or not, no value goes into a log.
    fn hide(&self, text: &str) -> String {
        let mut text = text.to_owned();
        for v in self.passwords.iter().map(String::as_str).chain(
            self.values
                .iter()
                .flat_map(|v| v.values())
                .map(String::as_str),
        ) {
            if v.len() > 8 {
                text = text.replace(v, "***");
            }
        }
        text
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn cases() -> Vec<Case> {
        let dir = std::env::temp_dir().join(format!("sv-samples-{}", random().unwrap()));
        let cases = Pki::new(&dir, true).and_then(|p| all(&p));
        std::fs::remove_dir_all(dir).unwrap();
        cases.unwrap()
    }
    fn find<'a>(cases: &'a [Case], id: &str) -> &'a Case {
        cases
            .iter()
            .find(|c| c.lang == Lang::Go && c.id == id)
            .unwrap()
    }
    fn output(code: i32, out: &str) -> Output {
        Output {
            code,
            out: out.to_owned(),
            err: String::new(),
        }
    }

    /// A harness that passes everything would be worth nothing: each way to be wrong, once.
    #[test]
    fn only_the_right_result_passes() {
        let cases = cases();
        let c = find(&cases, "rest-mysql-account-rotating");
        let a = &c.account;
        let right = format!("==\n{a}\n==\n{a}\n==\n{a}\n==\nrefused\n");
        assert_eq!(c.judge(&output(0, &right), 3), None);
        for (code, out, reads) in [
            (0, right.as_str(), 4),
            (0, &right, 2),
            (1, &right, 3),
            (0, "", 3),
            (0, &right.replace("refused", a), 3),
            (0, &right.replacen(a, "root", 1), 3),
            (0, &right.replacen("==\n", "", 1), 3),
            (0, &format!("{right}==\n{a}\n"), 3),
        ] {
            assert!(
                c.judge(&output(code, out), reads).is_some(),
                "{code} {out} {reads}"
            );
        }

        let trap = find(&cases, "rest-unknown-ca-refused-once");
        assert_eq!(trap.judge(&output(1, ""), 0), None);
        for (code, out, reads) in [(0, "", 0), (1, "", 1), (1, "==\nx\n", 0), (124, "", 0)] {
            assert!(
                trap.judge(&output(code, out), reads).is_some(),
                "{code} {out} {reads}"
            );
        }
    }

    #[test]
    fn a_failure_shows_no_value() {
        let cases = cases();
        let c = find(&cases, "rest-api-key-once");
        let value = &c.values[0]["api_key"];
        let mut o = output(1, &format!("==\n{value}\n"));
        o.err.clone_from(value);
        let why = c.judge(&o, 1).unwrap();
        assert!(why.contains("***") && !why.contains(value.as_str()));
    }

    #[test]
    fn every_case_is_there_once() {
        let cases = cases();
        let keys: std::collections::BTreeSet<_> = cases.iter().map(Case::key).collect();
        let names: std::collections::BTreeSet<_> = cases.iter().map(|c| &c.name).collect();
        assert_eq!((keys.len(), names.len()), (cases.len(), cases.len()));
        // 58 for each language, and Bash without the 12 connection strings.
        assert_eq!(cases.len(), 10 * 58 - 12);
    }
}
