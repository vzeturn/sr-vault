//! Puts the pieces of a sample together.
use crate::{Lang, Plan, Way, escape};

/// Fills every «KEY» of a template in one pass, so a value that looks like a key stays as it is.
pub fn fill(template: &str, values: &[(&str, &str)]) -> String {
    let mut out = String::with_capacity(template.len() + 128);
    let mut rest = template;
    while let Some((before, after)) = rest.split_once('«') {
        out.push_str(before);
        let Some((key, tail)) = after.split_once('»') else {
            debug_assert!(false, "a key without end");
            break;
        };
        let value = values.iter().find(|(k, _)| *k == key);
        debug_assert!(value.is_some(), "no value for {key}");
        out.push_str(value.map_or("", |(_, v)| v));
        rest = tail;
    }
    out.push_str(rest);
    out
}

/// The strings that name the vault and the secret, in one language.
pub struct Names {
    /// The address, for example "https://vault.corp.example"
    pub origin: String,
    /// "/api/v1/app/secrets/..."
    pub path: String,
    /// The name as the AWS endpoint takes it
    pub name: String,
    /// The fields, with ", " between them
    pub fields: String,
}

impl Names {
    pub fn new(lang: Lang, plan: &Plan) -> Self {
        let q = |s: &str| escape::quote(lang, s);
        let fields: Vec<_> = plan.fields.iter().map(|f| q(f)).collect();
        Self {
            origin: q(plan.origin),
            path: q(&format!("/api/v1/app/secrets/{}", escape::path(plan.name))),
            name: q(plan.name),
            fields: fields.join(", "),
        }
    }
    pub fn fill(&self, template: &str) -> String {
        fill(
            template,
            &[
                ("ORIGIN", &self.origin),
                ("PATH", &self.path),
                ("NAME", &self.name),
                ("FIELDS", &self.fields),
            ],
        )
    }
}

/// The pieces that a sample is made of. Each language orders them.
#[derive(Default)]
pub struct Pieces {
    imports: Vec<&'static str>,
    packages: Vec<&'static str>,
}

impl Pieces {
    /// One import in each line.
    pub fn import(&mut self, lines: &'static str) {
        self.imports.extend(lines.lines().filter(|l| !l.is_empty()));
    }
    pub fn package(&mut self, names: &[&'static str]) {
        for n in names {
            if !self.packages.contains(n) {
                self.packages.push(n);
            }
        }
    }
    /// In order, each once.
    pub fn imports(&mut self) -> &[&'static str] {
        self.imports.sort_unstable();
        self.imports.dedup();
        &self.imports
    }
    /// "command package package", or nothing.
    pub fn install(&self, command: &str) -> String {
        match self.packages.is_empty() {
            true => String::new(),
            false => format!("{command} {}", self.packages.join(" ")),
        }
    }
    /// One line for each package.
    pub fn install_lines(&self, command: &str) -> String {
        let lines: Vec<_> = self
            .packages
            .iter()
            .map(|p| format!("{command}{p}"))
            .collect();
        lines.join("\n")
    }
}

/// The text of the way in use.
pub fn by_way<T>(plan: &Plan, rest: T, aws: T) -> T {
    match plan.way {
        Way::Rest => rest,
        Way::Aws => aws,
    }
}

/// The pieces with an empty line between them and one newline at the end.
pub fn join(pieces: &[String]) -> String {
    let mut out = String::new();
    for p in pieces
        .iter()
        .map(|p| p.trim_matches('\n'))
        .filter(|p| !p.is_empty())
    {
        if !out.is_empty() {
            out.push_str("\n\n");
        }
        out.push_str(p);
    }
    out.push('\n');
    out
}
